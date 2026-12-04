// Package fleet is the service layer. The web app, the JSON API, the CLI,
// and the MCP server all go through it, so permission checks and account
// isolation live in one place.
package fleet

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"gorm.io/gorm"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/crypto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// HelperSource returns the esa-helper binary for a GOARCH.
type HelperSource func(arch string) ([]byte, error)

// Notifier delivers alert messages. internal/notify implements it.
type Notifier interface {
	Send(ctx context.Context, ch store.NotifyChannel, config []byte, msg Message) error
}

// Message is one notification.
type Message struct {
	Title    string
	Body     string
	Severity string // info | warning | critical
	Resolved bool
	URL      string
	// Kind and ServerID let a maintenance window skip ordinary notices.
	// host_key and new_key are never skipped.
	Kind     string
	ServerID int64
	// Summary marks a summary message (the Monday digest, the daily
	// warning summary). It is sent at once, never held for a summary.
	Summary bool
}

// Deps are the service's collaborators.
type Deps struct {
	Store     *store.Store
	Box       *crypto.Box
	Pool      *remote.Pool
	Helpers   HelperSource
	Notifier  Notifier
	PublicURL *url.URL
	// AllowedEmails limits sign-in to these lowercase addresses. Empty allows everyone.
	AllowedEmails []string
	// Signup lets anyone create an email and password account. When it is
	// off, only the first user of an empty database can sign up.
	Signup bool
	// AllowPrivateNetworks lets SSH, certificate, and notification targets be
	// private or loopback addresses. Link-local, metadata, multicast, and
	// unspecified addresses are always refused.
	AllowPrivateNetworks bool
	// PollConcurrency is how many servers PollAll contacts at once. Zero uses 64.
	PollConcurrency int
	// SSHConnectTimeout bounds the TCP connect of SSH dials. Zero uses
	// remote.DefaultConnectTimeout.
	SSHConnectTimeout time.Duration
	// MaxServersPerAccount caps servers per account. Zero uses 500.
	MaxServersPerAccount int
	// MaxOrgsPerUser caps organizations one user can own, not counting
	// their personal space. Zero uses 20.
	MaxOrgsPerUser int
	// AdvisoryFeed is a local JSON file of exact affected package versions.
	// Empty means matching is off. The control plane never downloads it.
	AdvisoryFeed string
	// Scanner is the path of a Grype binary for the daily scan. Empty is off.
	Scanner string
	// AuditRetention is how long audit rows are kept. Zero keeps them until
	// the account is deleted. A space admin cannot set this.
	AuditRetention  time.Duration
	ReportRetention time.Duration
	// AuditHoldUntil stops pruning until this time. Zero means no hold.
	// A space admin cannot set this.
	AuditHoldUntil time.Time
	// MetricsRawRetention and MetricsHourlyRetention say how long metric
	// samples and hourly averages are kept. Zero uses 48 hours and 90 days.
	MetricsRawRetention    time.Duration
	MetricsHourlyRetention time.Duration
	// KeptLoginTTL is how long a login kept with keepLogin is used before
	// it is deleted. Zero uses store.DefaultKeptLoginTTL.
	KeptLoginTTL time.Duration
	Logger       *slog.Logger
	// AuthMail sends confirmation and password-reset messages. Nil leaves
	// those flows off.
	AuthMail AuthMailer
}

// Service implements every fleet operation.
type Service struct {
	store     *store.Store
	db        *gorm.DB
	box       *crypto.Box
	pool      *remote.Pool
	helpers   HelperSource
	notifier  Notifier
	publicURL *url.URL
	allowed   map[string]bool
	signup    bool
	// allowPrivate mirrors Deps.AllowPrivateNetworks.
	allowPrivate bool
	// Limits from Deps, with defaults applied.
	pollConcurrency int
	connectTimeout  time.Duration
	maxServers      int
	maxOrgs         int
	rawRetention    time.Duration
	hourlyRetention time.Duration
	log             *slog.Logger
	authMail        AuthMailer
	now             func() time.Time

	// baseCtx outlives requests; background runs use it.
	baseCtx context.Context
	runs    sync.WaitGroup

	signerMu sync.Mutex
	signers  map[int64]*accountSigner
	// loginSigners caches rotated login keys by AccountLoginKey id.
	loginSigners map[int64]*accountSigner

	// serverLocks serialises maintenance runs per server.
	serverLocks sync.Map // int64 -> *sync.Mutex
	holderOnce  sync.Once
	holderID    string
	// helperTried holds when the helper's capabilities were last asked for,
	// per server, so an unreachable server is not asked on every poll.
	helperTried sync.Map // int64 -> time.Time

	// exposureBudget is how many exposure reports this poll cycle may start.
	exposureBudget atomic.Int32
	// watchBudget is the same for scheduled watch checks.
	watchBudget atomic.Int32
	// watchLocks holds one mutex per server id for the watch check.
	watchLocks   sync.Map
	defenceLocks sync.Map
	// alertLocks holds one mutex per server id for alert evaluation.
	alertLocks   sync.Map
	advisoryFeed string
	scanner      string
	// scanDBAt is when the scanner's database was last updated.
	scanDBAt        time.Time
	auditRetention  time.Duration
	reportRetention time.Duration
	auditHoldUntil  time.Time
	keptLoginTTL    time.Duration
}

// New returns a Service.
func New(baseCtx context.Context, d Deps) *Service {
	allowed := make(map[string]bool, len(d.AllowedEmails))
	for _, e := range d.AllowedEmails {
		allowed[e] = true
	}
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		store: d.Store, db: d.Store.DB(), box: d.Box, pool: d.Pool, helpers: d.Helpers,
		notifier: d.Notifier, publicURL: d.PublicURL, allowed: allowed, signup: d.Signup, allowPrivate: d.AllowPrivateNetworks, log: log,
		authMail:        d.AuthMail,
		pollConcurrency: orDefault(d.PollConcurrency, defaultPollConcurrency),
		connectTimeout:  orDefault(d.SSHConnectTimeout, remote.DefaultConnectTimeout),
		maxServers:      orDefault(d.MaxServersPerAccount, maxServers),
		advisoryFeed:    d.AdvisoryFeed,
		scanner:         d.Scanner,
		auditRetention:  d.AuditRetention,
		reportRetention: d.ReportRetention,
		auditHoldUntil:  d.AuditHoldUntil,
		maxOrgs:         orDefault(d.MaxOrgsPerUser, maxOrgsPerUser),
		rawRetention:    orDefault(d.MetricsRawRetention, defaultRawRetention),
		hourlyRetention: orDefault(d.MetricsHourlyRetention, defaultHourlyRetention),
		keptLoginTTL:    orDefault(d.KeptLoginTTL, store.DefaultKeptLoginTTL),
		now:             func() time.Time { return time.Now().UTC() }, baseCtx: baseCtx,
		signers: map[int64]*accountSigner{}, loginSigners: map[int64]*accountSigner{},
	}
}

func orDefault[T int | time.Duration](v, def T) T {
	if v > 0 {
		return v
	}
	return def
}

// Wait blocks until background runs started by the service have finished.
func (s *Service) Wait() { s.runs.Wait() }

// go runs fn in the background, tracked by Wait.
func (s *Service) background(fn func(ctx context.Context)) {
	s.runs.Add(1)
	go func() {
		defer s.runs.Done()
		// Background SSH dials (runs resumed after a restart, ...) use the address policy too.
		fn(s.netCtx(s.baseCtx))
	}()
}

// audit writes an audit entry. Failures are logged, not returned.
func (s *Service) audit(ctx context.Context, q *store.Queries, a Actor, action, target string, detail map[string]any) {
	if q == nil {
		q = s.store.Queries
	}
	if a.TokenID != 0 {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["token_id"] = a.TokenID
	}
	var body []byte
	if len(detail) > 0 {
		if b, err := json.Marshal(detail); err == nil {
			body = b
		}
	}
	err := q.InsertAudit(ctx, store.AuditEntry{
		AccountID: store.OptionalID(a.AccountID),
		UserID:    store.OptionalID(a.UserID),
		Action:    action,
		Target:    target,
		Detail:    string(body),
		Source:    string(a.Source),
	})
	if err != nil {
		s.log.Error("write audit log", "action", action, "err", err)
	}
}

// member checks the actor still belongs to their account.
func (s *Service) member(ctx context.Context, a Actor) error {
	if a.Source == SourceSystem {
		return nil
	}
	if _, err := s.Membership(ctx, a.UserID, a.AccountID); err != nil {
		return err
	}
	return nil
}

// scoped returns a query limited to the actor's account. Every read of an
// account-owned table starts here.
func (s *Service) scoped(ctx context.Context, a Actor) *gorm.DB {
	return s.db.WithContext(ctx).Where("account_id = ?", a.AccountID)
}
