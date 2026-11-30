package fleet

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/netguard"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	maxAuditSinks = 5
	// Rows per webhook POST or syslog connection, and batches per
	// destination in one run of the job.
	auditExportBatch   = 100
	auditExportBatches = 20
	auditExportLease   = 2 * time.Minute
	auditExportBackoff = 30 * time.Second
	auditExportMaxWait = time.Hour
	defaultSyslogPort  = 6514
)

// AuditExporter delivers audit exports. internal/notify implements it with
// connections that go through the address policy.
type AuditExporter interface {
	// PostSigned POSTs body to an https URL with a timestamp header and an
	// HMAC-SHA256 signature over the timestamp and body.
	PostSigned(ctx context.Context, url string, secret, body []byte) error
	// SendSyslog writes octet-counted frames over TLS.
	SendSyslog(ctx context.Context, host string, port int, frames [][]byte) error
}

// AuditSinkConfig is the sealed configuration of a destination.
type AuditSinkConfig struct {
	URL    string `json:"url,omitempty"`
	Secret string `json:"secret,omitempty"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
}

// AuditSinkView is a destination without its secrets.
type AuditSinkView struct {
	ID              int64
	Name            string
	Kind            string
	Enabled         bool
	Target          string
	DeliveredID     int64
	Pending         int64
	LastDeliveredAt *time.Time
	LastError       string
	Failures        int
	NextAttemptAt   *time.Time
	CreatedAt       time.Time
}

// AuditSinkInput is a new destination.
type AuditSinkInput struct {
	Name string
	Kind string
	URL  string
	Host string
	Port int
}

// AuditSinkUpdate changes a destination. Nil fields stay as they are.
type AuditSinkUpdate struct {
	Name         *string
	Enabled      *bool
	RotateSecret bool
}

func auditSinkContext(id int64) string { return "audit_sink:" + strconv.FormatInt(id, 10) }

func newSinkSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "esa_whsec_" + base64.RawURLEncoding.EncodeToString(b)
}

// checkLiteral refuses an address the outbound policy would refuse anyway,
// so the owner hears about it now instead of at the first delivery. Names
// are checked when they are dialled.
func (s *Service) checkLiteral(field, host string) error {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	if err := netguard.Check(ip, s.allowPrivate); err != nil {
		return invalid(field, "%s", err.Error())
	}
	return nil
}

func (s *Service) auditSinkConfig(in AuditSinkInput) (AuditSinkConfig, error) {
	switch in.Kind {
	case "webhook":
		raw := strings.TrimSpace(in.URL)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || len(raw) > 2000 {
			return AuditSinkConfig{}, invalid("url", "enter an https URL")
		}
		if u.User != nil {
			return AuditSinkConfig{}, invalid("url", "the URL must not hold a user name or password")
		}
		if err := s.checkLiteral("url", u.Hostname()); err != nil {
			return AuditSinkConfig{}, err
		}
		return AuditSinkConfig{URL: u.String(), Secret: newSinkSecret()}, nil
	case "syslog":
		host, err := validHost(in.Host)
		if err != nil {
			return AuditSinkConfig{}, err
		}
		port := in.Port
		if port == 0 {
			port = defaultSyslogPort
		}
		if port < 1 || port > 65535 {
			return AuditSinkConfig{}, invalid("port", "must be between 1 and 65535")
		}
		if err := s.checkLiteral("host", host); err != nil {
			return AuditSinkConfig{}, err
		}
		return AuditSinkConfig{Host: host, Port: port}, nil
	}
	return AuditSinkConfig{}, invalid("kind", "kind must be webhook or syslog")
}

func sinkTarget(kind string, c AuditSinkConfig) string {
	if kind == "webhook" {
		if u, err := url.Parse(c.URL); err == nil {
			// The path and query can hold a token; show the host only.
			return u.Host
		}
		return ""
	}
	return c.Host + ":" + strconv.Itoa(c.Port)
}

func (s *Service) openSink(r store.AuditSink) (AuditSinkConfig, error) {
	var c AuditSinkConfig
	raw, err := s.box.Open(r.ConfigEnc, auditSinkContext(r.ID))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(raw, &c)
	return c, err
}

func (s *Service) sinkView(ctx context.Context, db *gorm.DB, r store.AuditSink) (AuditSinkView, error) {
	v := AuditSinkView{
		ID: r.ID, Name: r.Name, Kind: r.Kind, Enabled: r.Enabled, DeliveredID: r.DeliveredID,
		LastDeliveredAt: r.LastDeliveredAt, LastError: r.LastError, Failures: r.Failures,
		NextAttemptAt: r.NextAttemptAt, CreatedAt: r.CreatedAt,
	}
	if c, err := s.openSink(r); err == nil {
		v.Target = sinkTarget(r.Kind, c)
	}
	err := db.WithContext(ctx).Model(&store.AuditEntry{}).
		Where("account_id = ? AND id > ?", r.AccountID, r.DeliveredID).Count(&v.Pending).Error
	return v, err
}

// ListAuditSinks returns the account's audit export destinations. Owner only.
func (s *Service) ListAuditSinks(ctx context.Context, a Actor) ([]AuditSinkView, error) {
	if err := a.can(RoleOwner, ScopeRead); err != nil {
		return nil, err
	}
	var rows []store.AuditSink
	if err := s.scoped(ctx, a).Order("name, id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]AuditSinkView, 0, len(rows))
	for _, r := range rows {
		v, err := s.sinkView(ctx, s.db, r)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// CreateAuditSink adds a destination. A webhook gets a new signing secret,
// returned here once and stored sealed. Delivery starts with the oldest row
// still kept. Owner only.
func (s *Service) CreateAuditSink(ctx context.Context, a Actor, in AuditSinkInput) (AuditSinkView, string, error) {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return AuditSinkView{}, "", err
	}
	name, err := validName("name", in.Name)
	if err != nil {
		return AuditSinkView{}, "", err
	}
	cfg, err := s.auditSinkConfig(in)
	if err != nil {
		return AuditSinkView{}, "", err
	}
	if err := s.underCap(ctx, a, &store.AuditSink{}, maxAuditSinks, "audit export destinations"); err != nil {
		return AuditSinkView{}, "", err
	}
	raw, _ := json.Marshal(cfg)
	row := store.AuditSink{AccountID: a.AccountID, Name: name, Kind: in.Kind, Enabled: true, ConfigEnc: "pending", CreatedAt: s.now()}
	var view AuditSinkView
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw()
		if err := s.capLocked(tx, a.AccountID, &store.AuditSink{}, maxAuditSinks, "audit export destinations"); err != nil {
			return err
		}
		if err := tx.Omit(clause.Associations).Create(&row).Error; err != nil {
			return mapStore(err)
		}
		sealed, err := s.box.Seal(raw, auditSinkContext(row.ID))
		if err != nil {
			return err
		}
		row.ConfigEnc = sealed
		if err := tx.Model(&row).Update("config_enc", sealed).Error; err != nil {
			return err
		}
		s.audit(ctx, q, a, "audit_sink.create", name, map[string]any{"kind": in.Kind, "id": row.ID})
		view, err = s.sinkView(ctx, tx, row)
		return err
	})
	if err != nil {
		return AuditSinkView{}, "", err
	}
	return view, cfg.Secret, nil
}

// UpdateAuditSink renames a destination, turns it on or off, or replaces a
// webhook's signing secret. Turning it on clears the wait after failures.
// Owner only.
func (s *Service) UpdateAuditSink(ctx context.Context, a Actor, id int64, up AuditSinkUpdate) (AuditSinkView, string, error) {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return AuditSinkView{}, "", err
	}
	var name string
	if up.Name != nil {
		n, err := validName("name", *up.Name)
		if err != nil {
			return AuditSinkView{}, "", err
		}
		name = n
	}
	var view AuditSinkView
	var secret string
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw().WithContext(ctx)
		var row store.AuditSink
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND account_id = ?", id, a.AccountID).Take(&row).Error; err != nil {
			return mapStore(err)
		}
		changes := map[string]any{}
		detail := map[string]any{"id": row.ID}
		if up.Name != nil && name != row.Name {
			changes["name"] = name
			detail["name"] = name
		}
		if up.Enabled != nil && *up.Enabled != row.Enabled {
			changes["enabled"] = *up.Enabled
			detail["enabled"] = *up.Enabled
			if *up.Enabled {
				changes["next_attempt_at"] = nil
				changes["failures"] = 0
			}
		}
		if up.RotateSecret {
			if row.Kind != "webhook" {
				return invalid("rotateSecret", "only a webhook has a signing secret")
			}
			cfg, err := s.openSink(row)
			if err != nil {
				return err
			}
			cfg.Secret = newSinkSecret()
			raw, _ := json.Marshal(cfg)
			sealed, err := s.box.Seal(raw, auditSinkContext(row.ID))
			if err != nil {
				return err
			}
			changes["config_enc"] = sealed
			detail["rotated_secret"] = true
			secret = cfg.Secret
		}
		if len(changes) > 0 {
			if err := tx.Model(&store.AuditSink{}).Where("id = ?", row.ID).Updates(changes).Error; err != nil {
				return err
			}
			s.audit(ctx, q, a, "audit_sink.update", row.Name, detail)
		}
		if err := tx.Where("id = ?", row.ID).Take(&row).Error; err != nil {
			return err
		}
		var err error
		view, err = s.sinkView(ctx, tx, row)
		return err
	})
	if err != nil {
		return AuditSinkView{}, "", err
	}
	return view, secret, nil
}

// DeleteAuditSink removes a destination. Owner only.
func (s *Service) DeleteAuditSink(ctx context.Context, a Actor, id int64) error {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return err
	}
	return s.store.InTx(ctx, func(q *store.Queries) error {
		var row store.AuditSink
		res := q.Raw().WithContext(ctx).Clauses(clause.Returning{}).Where("id = ? AND account_id = ?", id, a.AccountID).Delete(&row)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		s.audit(ctx, q, a, "audit_sink.delete", row.Name, map[string]any{"id": id, "kind": row.Kind})
		return nil
	})
}

// ---- Delivery ---------------------------------------------------------------

// auditExportEntry is one row as exported. The fields are the ones the hash
// covers, so a receiver can recompute it (see docs/security.md).
type auditExportEntry struct {
	ID          int64           `json:"id"`
	AccountID   int64           `json:"accountId"`
	UserID      *int64          `json:"userId"`
	Action      string          `json:"action"`
	Target      string          `json:"target"`
	Source      string          `json:"source"`
	CreatedAt   string          `json:"createdAt"`
	Detail      json.RawMessage `json:"detail"`
	PrevHash    *string         `json:"prevHash"`
	Hash        *string         `json:"hash"`
	HashVersion int16           `json:"hashVersion"`
}

func exportEntry(r auditRow) auditExportEntry {
	detail, err := store.CanonicalJSON([]byte(r.Detail))
	if err != nil {
		detail = []byte("{}")
	}
	e := auditExportEntry{
		ID: r.ID, UserID: r.UserID, Action: r.Action, Target: r.Target, Source: r.Source,
		CreatedAt: store.AuditTime(r.CreatedAt), Detail: detail, HashVersion: r.HashVersion,
	}
	if r.AccountID != nil {
		e.AccountID = *r.AccountID
	}
	if r.Hash != nil {
		h := hex.EncodeToString(r.Hash)
		e.Hash = &h
	}
	if r.PrevHash != nil {
		p := hex.EncodeToString(r.PrevHash)
		e.PrevHash = &p
	}
	return e
}

// syslogFrame is one RFC 5424 message with octet-counting framing (RFC 6587):
// facility 13 (log audit), severity 6 (informational), the action as MSGID,
// and the exported entry as JSON after a UTF-8 BOM.
func (s *Service) syslogFrame(e auditExportEntry) ([]byte, error) {
	body, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	host := "-"
	if s.publicURL != nil && s.publicURL.Hostname() != "" {
		host = syslogToken(s.publicURL.Hostname(), 255)
	}
	msg := "<110>1 " + e.CreatedAt + " " + host + " esa - " + syslogToken(e.Action, 32) + " - \xEF\xBB\xBF" + string(body)
	return []byte(strconv.Itoa(len(msg)) + " " + msg), nil
}

// syslogToken keeps printable ASCII without spaces, as RFC 5424 header
// fields require, or returns "-".
func syslogToken(v string, max int) string {
	var b strings.Builder
	for _, r := range v {
		if r > 32 && r < 127 && b.Len() < max {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// DeliverAuditExports sends new audit rows to every enabled destination that
// has some. Each destination is leased to one process at a time. Delivery
// is at least once: the cursor moves only after a batch was accepted, so a
// crash or a lost lease can send a batch again. Audit writes never wait for it.
func (s *Service) DeliverAuditExports(ctx context.Context) {
	exp, ok := s.notifier.(AuditExporter)
	if !ok || s.db == nil {
		return
	}
	now := s.now()
	var sinks []store.AuditSink
	err := s.db.WithContext(ctx).Raw(`
		UPDATE audit_sinks SET lease_holder = ?, lease_until = ?
		WHERE id IN (
			SELECT k.id FROM audit_sinks k
			WHERE k.enabled
			  AND (k.lease_until IS NULL OR k.lease_until < ?)
			  AND (k.next_attempt_at IS NULL OR k.next_attempt_at <= ?)
			  AND EXISTS (SELECT 1 FROM audit_log l WHERE l.account_id = k.account_id AND l.id > k.delivered_id)
			ORDER BY k.id LIMIT 50
			FOR UPDATE SKIP LOCKED)
		RETURNING *`, s.holder(), now.Add(auditExportLease), now, now).Scan(&sinks).Error
	if err != nil {
		s.log.Error("claim audit export destinations", "err", err)
		return
	}
	for _, k := range sinks {
		if ctx.Err() != nil {
			return
		}
		s.deliverAuditSink(ctx, exp, k)
	}
}

func (s *Service) deliverAuditSink(ctx context.Context, exp AuditExporter, k store.AuditSink) {
	db := s.db.WithContext(context.WithoutCancel(ctx))
	// Earlier destinations in this run may have taken longer than the
	// lease. Skip this one unless the lease is still ours.
	now := s.now()
	res := db.Exec(`UPDATE audit_sinks SET lease_until = ? WHERE id = ? AND lease_holder = ? AND lease_until > ?`,
		now.Add(auditExportLease), k.ID, s.holder(), now)
	if res.Error != nil || res.RowsAffected == 0 {
		return
	}
	defer db.Exec(`UPDATE audit_sinks SET lease_until = NULL WHERE id = ? AND lease_holder = ?`, k.ID, s.holder())
	cfg, err := s.openSink(k)
	if err != nil {
		s.auditSinkFailed(db, k, "the settings cannot be opened with the configured master keys", err)
		return
	}
	for range auditExportBatches {
		var rows []auditRow
		err := db.Table("audit_log").
			Select("id, account_id, user_id, action, target, detail::text AS detail, source, created_at, prev_hash, hash, hash_version").
			Where("account_id = ? AND id > ?", k.AccountID, k.DeliveredID).
			Order("id").Limit(auditExportBatch).Scan(&rows).Error
		if err != nil || len(rows) == 0 {
			return
		}
		if err := s.sendAuditBatch(ctx, exp, k, cfg, rows); err != nil {
			s.auditSinkFailed(db, k, netErrorText(err), err)
			return
		}
		last := rows[len(rows)-1].ID
		now := s.now()
		res := db.Exec(`
			UPDATE audit_sinks SET delivered_id = ?, last_delivered_at = ?, last_error = '', failures = 0,
			  next_attempt_at = NULL, lease_until = ?
			WHERE id = ? AND lease_holder = ? AND delivered_id < ?`,
			last, now, now.Add(auditExportLease), k.ID, s.holder(), last)
		if res.Error != nil || res.RowsAffected == 0 {
			// Deleted, or another process took over after the lease ran out.
			return
		}
		k.DeliveredID = last
		if len(rows) < auditExportBatch || ctx.Err() != nil {
			return
		}
	}
}

func (s *Service) sendAuditBatch(ctx context.Context, exp AuditExporter, k store.AuditSink, cfg AuditSinkConfig, rows []auditRow) error {
	entries := make([]auditExportEntry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, exportEntry(r))
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch k.Kind {
	case "webhook":
		body, err := json.Marshal(map[string]any{"source": "easy-sys-admin", "accountId": k.AccountID, "entries": entries})
		if err != nil {
			return err
		}
		return exp.PostSigned(cctx, cfg.URL, []byte(cfg.Secret), body)
	case "syslog":
		frames := make([][]byte, 0, len(entries))
		for _, e := range entries {
			f, err := s.syslogFrame(e)
			if err != nil {
				return err
			}
			frames = append(frames, f)
		}
		return exp.SendSyslog(cctx, cfg.Host, cfg.Port, frames)
	}
	return errors.New("unknown destination kind")
}

// auditSinkFailed records a failed attempt and waits 30 seconds, doubling
// with each failure in a row up to an hour, before the next.
func (s *Service) auditSinkFailed(db *gorm.DB, k store.AuditSink, text string, err error) {
	failures := k.Failures + 1
	wait := auditExportMaxWait
	if failures < 8 {
		wait = min(auditExportBackoff<<(failures-1), auditExportMaxWait)
	}
	// Every owner can read last_error: store the category only, log the detail.
	s.log.Warn("audit export failed", "account_id", k.AccountID, "destination", k.ID, "failures", failures, "err", err)
	db.Exec(`UPDATE audit_sinks SET failures = ?, last_error = ?, next_attempt_at = ? WHERE id = ? AND lease_holder = ?`,
		failures, text, s.now().Add(wait), k.ID, s.holder())
}
