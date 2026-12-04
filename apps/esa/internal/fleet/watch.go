package fleet

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

const (
	// watchEvery is how often the watch check runs on each server. It also
	// runs at once when the server's boot time changes.
	watchEvery = 5 * time.Minute
	// watchPerCycle caps how many scheduled watch checks one poll cycle
	// starts. A check after a reboot does not count against it.
	watchPerCycle = 256
	// watchStaleAfter is six missed checks. Older findings are shown as
	// stale and resolve nothing.
	watchStaleAfter = 6 * watchEvery
	// recentKeyWindow is how long a key counts as new after the watch
	// first saw it in a key file.
	recentKeyWindow = 72 * time.Hour
	// forceExposureEvery spaces out the full exposure report a watch check
	// asks for, so a server whose reports keep differing is not read in
	// full every five minutes.
	forceExposureEvery = 30 * time.Minute
	// bootSlack is how far a boot time must move to count as a reboot.
	// The status report derives it from uptime, which wobbles by a second.
	bootSlack = 30 * time.Second
)

// WatchSummary is the last watch check, as the API shows it.
type WatchSummary struct {
	// CheckedAt is the last report that was read. AttemptedAt is the last try.
	CheckedAt   time.Time `json:"checkedAt"`
	AttemptedAt time.Time `json:"attemptedAt"`
	// IsStale is filled in when the summary is read for the API.
	IsStale bool `json:"stale"`
	// Ready is false when the helper is too old to answer. Nothing is
	// known then, and nothing is shown as clean.
	Ready bool     `json:"ready"`
	Gaps  []string `json:"gaps,omitempty"`
	// BootTime is the kernel's boot time from the last report.
	BootTime time.Time `json:"bootTime"`
	// Findings are the risky services. ServicesRead is false when the last
	// report could not read containers or sockets: Findings is then the
	// list from the last report that could.
	Findings     []WatchFinding `json:"findings"`
	ServicesRead bool           `json:"servicesRead"`
	// Containers are the containers that can reach the host, whether or
	// not a notice was sent for them.
	Containers   []WatchContainer `json:"containers"`
	StartupItems int              `json:"startupItems"`
	Keys         int              `json:"keys"`
	// Compose are the issues in compose files. ComposeRead is false when
	// the last report could not read them all: Compose is then the list
	// from the last report that could.
	Compose      []ComposeFinding `json:"compose"`
	ComposeRead  bool             `json:"composeRead"`
	ComposeFiles int              `json:"composeFiles"`
	// StaleSockets names the running containers whose Docker socket is
	// not the one the host has now.
	StaleSockets []string `json:"staleSockets,omitempty"`
	// Defences is the hourly defences check. It is filled in when the
	// summary is read for the API and is not stored here.
	Defences *DefenceSummary `json:"defences,omitempty"`
}

// Stale reports whether the summary is too old to describe the server now.
func (w WatchSummary) Stale(now time.Time) bool {
	return w.CheckedAt.IsZero() || now.Sub(w.CheckedAt) > watchStaleAfter
}

// servicesObserved reports whether the findings are a current, complete
// answer. Only then may a finding that is gone resolve its notice. The
// compose findings share the alert kind, so they must be current too.
func (w WatchSummary) servicesObserved(now time.Time) bool {
	return w.Ready && w.ServicesRead && w.ComposeRead && !w.Stale(now)
}

// watchKnown is what earlier checks already reported. The first complete
// read of each part seeds it without a notice.
type watchKnown struct {
	ContainersSeeded bool     `json:"containersSeeded,omitempty"`
	Containers       []string `json:"containers,omitempty"`
	StartupSeeded    bool     `json:"startupSeeded,omitempty"`
	// Startup maps a path to its sum.
	Startup    map[string]string `json:"startup,omitempty"`
	KeysSeeded bool              `json:"keysSeeded,omitempty"`
	// KeySeen maps "user fingerprint" to when the watch first saw it. The
	// keys present at the first read have the zero time: not new.
	KeySeen map[string]time.Time `json:"keySeen,omitempty"`
	// LoginsThrough is the time of the newest login already judged.
	LoginsThrough time.Time `json:"loginsThrough"`
	BootTime      time.Time `json:"bootTime"`
	ForcedAt      time.Time `json:"forcedAt"`
	// EventsThrough is the helper's clock at the last read of Docker's
	// events. GoneImages are the images of short-lived containers already
	// reported, or seen at the first read.
	EventsThrough time.Time `json:"eventsThrough"`
	GoneSeeded    bool      `json:"goneSeeded,omitempty"`
	GoneImages    []string  `json:"goneImages,omitempty"`
}

func (s *Service) takeWatchSlot() bool {
	for {
		n := s.watchBudget.Load()
		if n <= 0 {
			return false
		}
		if s.watchBudget.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

func (s *Service) loadWatch(ctx context.Context, serverID int64) (store.ServerWatch, WatchSummary, watchKnown) {
	var row store.ServerWatch
	var sum WatchSummary
	var known watchKnown
	if err := s.db.WithContext(ctx).Where("server_id = ?", serverID).Take(&row).Error; err != nil {
		return store.ServerWatch{ServerID: serverID}, sum, known
	}
	_ = row.Summary.Decode(&sum)
	_ = row.Known.Decode(&known)
	return row, sum, known
}

func (s *Service) saveWatch(ctx context.Context, srv store.Server, sum WatchSummary, known watchKnown, at time.Time) {
	row := store.ServerWatch{
		ServerID: srv.ID, AccountID: srv.AccountID, Summary: store.MustJSON(sum), Known: store.MustJSON(known), AttemptedAt: &at,
	}
	err := s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "server_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"account_id", "summary", "known", "attempted_at"}),
	}).Omit(clause.Associations).Create(&row).Error
	if err != nil {
		s.log.Error("save watch check", "server_id", srv.ID, "err", err)
	}
}

// watchSummary returns the stored summary. ok is false when no check has
// been recorded.
func (s *Service) watchSummary(ctx context.Context, serverID int64) (WatchSummary, bool) {
	var row store.ServerWatch
	if err := s.db.WithContext(ctx).Select("summary").Where("server_id = ?", serverID).Take(&row).Error; err != nil {
		return WatchSummary{}, false
	}
	var sum WatchSummary
	if err := row.Summary.Decode(&sum); err != nil {
		return WatchSummary{}, false
	}
	return sum, !sum.AttemptedAt.IsZero()
}

// GetWatch returns the last watch check of a server. It does not call the
// server. A server that was never checked gets an empty summary that is
// not ready, never a clean one.
func (s *Service) GetWatch(ctx context.Context, a Actor, serverID int64) (WatchSummary, error) {
	if err := a.can(RoleViewer, ScopeRead); err != nil {
		return WatchSummary{}, err
	}
	if _, _, err := s.loadVisibleServer(ctx, a, serverID); err != nil {
		return WatchSummary{}, err
	}
	sum, _ := s.watchSummary(ctx, serverID)
	sum.IsStale = sum.Stale(s.now())
	if sum.Gaps == nil {
		sum.Gaps = []string{}
	}
	if sum.Findings == nil {
		sum.Findings = []WatchFinding{}
	}
	if sum.Containers == nil {
		sum.Containers = []WatchContainer{}
	}
	if sum.Compose == nil {
		sum.Compose = []ComposeFinding{}
	}
	def := s.defenceView(ctx, serverID, sum)
	sum.Defences = &def
	return sum, nil
}

// loginWindow is how many minutes of the SSH journal to read: back to the
// last login already judged, plus a margin, within the helper's limits.
func loginWindow(through, now time.Time) int {
	if through.IsZero() {
		return hostops.WatchDefaultWindow
	}
	minutes := int(now.Sub(through)/time.Minute) + 3
	return min(max(minutes, hostops.WatchDefaultWindow), hostops.WatchMaxWindow)
}

// watchArgs is the helper call. The login cursor is sent only to a helper
// that says it takes it: an older one refuses a flag it does not know.
//
// events is when Docker's events were last read. The read starts one
// check earlier than that, so a container that was listed last time and
// is gone now is still found.
func watchArgs(capabilities []string, through, events, now time.Time) []string {
	args := []string{"watch", "--since-minutes", strconv.Itoa(loginWindow(through, now))}
	if proto.Supports(capabilities, proto.FeatureWatchLoginsAfter) {
		args = append(args, "--logins-after", strconv.FormatInt(max(through.Unix(), 0), 10))
	}
	if proto.Supports(capabilities, proto.FeatureWatchEvents) {
		since := now.Add(-2 * watchEvery)
		if !events.IsZero() && events.Before(now) {
			since = events.Add(-watchEvery - time.Minute)
		}
		args = append(args, "--events-since", strconv.FormatInt(max(since.Unix(), 1), 10))
	}
	return args
}

// maybeWatch runs the watch check when it is due, or at once when booted
// is true. It reports whether the full exposure report should run now
// instead of waiting for its hour.
func (s *Service) maybeWatch(ctx context.Context, srv store.Server, state *store.ServerState, booted, budgeted bool) bool {
	// One check per server at a time. Two polls of one server can overlap,
	// and the older report must not be saved over the newer one.
	lock, _ := s.watchLocks.LoadOrStore(srv.ID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	if !mu.TryLock() {
		return false
	}
	defer mu.Unlock()
	row, prev, known := s.loadWatch(ctx, srv.ID)
	now := s.now()
	if !booted && row.AttemptedAt != nil && now.Sub(*row.AttemptedAt) < watchEvery {
		return false
	}
	if !booted && budgeted && !s.takeWatchSlot() {
		return false
	}
	ep, err := s.endpoint(ctx, srv)
	if err != nil {
		s.log.Warn("watch check", "server_id", srv.ID, "err", err)
		return false
	}
	if !proto.Supports(ep.Capabilities, "watch") {
		s.saveWatch(ctx, srv, watchNotReady(prev, now), known, now)
		return false
	}
	var rep proto.WatchReport
	cctx, cancel := context.WithTimeout(s.netCtx(ctx), time.Minute)
	args := watchArgs(ep.Capabilities, known.LoginsThrough, known.EventsThrough, now)
	err = s.pool.Call(cctx, ep, &rep, args[0], args[1:]...)
	cancel()
	if err != nil {
		s.noteExposureErr(ctx, srv, err)
		if ctx.Err() == nil {
			// Keep what is known and try again in five minutes. The summary
			// goes stale on its own, so old findings are not shown as current.
			s.saveWatch(ctx, srv, watchFailed(prev, now), known, now)
		}
		return false
	}
	return s.applyWatch(ctx, srv, state, rep, booted)
}

// gapWatchFailed is the gap of a summary whose last try got no report.
const gapWatchFailed = "last check"

// watchFailed keeps the findings of the last report and marks them as not
// current: a check that got no answer has read nothing.
func watchFailed(prev WatchSummary, now time.Time) WatchSummary {
	prev.AttemptedAt, prev.ServicesRead, prev.ComposeRead = now, false, false
	if !hasGap(prev.Gaps, gapWatchFailed) {
		prev.Gaps = append(append([]string{}, prev.Gaps...), gapWatchFailed)
	}
	return prev
}

func watchNotReady(prev WatchSummary, now time.Time) WatchSummary {
	prev.AttemptedAt, prev.Ready = now, false
	if !hasGap(prev.Gaps, "helper") {
		prev.Gaps = append(append([]string{}, prev.Gaps...), "helper")
	}
	if prev.Findings == nil {
		prev.Findings = []WatchFinding{}
	}
	if prev.Containers == nil {
		prev.Containers = []WatchContainer{}
	}
	return prev
}

// applyWatch stores one report and sends a notice for each thing that is
// new since the last one. It reports whether the full exposure report
// should run now.
func (s *Service) applyWatch(ctx context.Context, srv store.Server, state *store.ServerState, rep proto.WatchReport, booted bool) bool {
	now := s.now()
	_, prev, known := s.loadWatch(ctx, srv.ID)
	if rep.Revision < proto.WatchRevision {
		s.saveWatch(ctx, srv, watchNotReady(prev, now), known, now)
		return false
	}
	rules, err := s.rules(ctx, srv.AccountID)
	rulesRead := err == nil
	if err != nil {
		s.log.Error("load alert rules", "err", err)
	}
	sum := WatchSummary{
		CheckedAt: now, AttemptedAt: now, Ready: true, Gaps: append([]string{}, rep.Gaps...), BootTime: rep.BootTime,
		Containers: riskyContainers(rep.Containers), StartupItems: len(rep.Startup), Keys: len(rep.Keys),
		Findings: prev.Findings, Compose: prev.Compose, ComposeFiles: prev.ComposeFiles, StaleSockets: prev.StaleSockets,
	}
	// A helper that does not compare sockets says nothing about them.
	if rep.SocketsCompared && !hasGap(rep.Gaps, proto.GapWatchContainers) {
		sum.StaleSockets = nil
		for _, c := range rep.Containers {
			name := trimRunes(c.Name, 100)
			// A comparison that could not be made keeps the last answer.
			stale := c.StaleSocket || (c.SocketUnknown && slices.Contains(prev.StaleSockets, name))
			if stale && len(sum.StaleSockets) < 50 && !slices.Contains(sum.StaleSockets, name) {
				sum.StaleSockets = append(sum.StaleSockets, name)
			}
		}
		sort.Strings(sum.StaleSockets)
	}
	if !hasGap(rep.Gaps, proto.GapWatchCompose) {
		sum.Compose, sum.ComposeFiles, sum.ComposeRead = composeFindings(rep.Compose), rep.ComposeFiles, true
	}
	if sum.Compose == nil {
		sum.Compose = []ComposeFinding{}
	}
	if !hasGap(rep.Gaps, proto.GapWatchContainers) && !hasGap(rep.Gaps, proto.GapWatchSockets) {
		sum.Findings, sum.ServicesRead = serviceFindings(rep), true
	}
	if sum.Findings == nil {
		sum.Findings = []WatchFinding{}
	}
	// The kernel's boot time moves by a second or two when the clock is
	// stepped, so a small difference is not a reboot.
	if !known.BootTime.IsZero() && !rep.BootTime.IsZero() && rep.BootTime.Sub(known.BootTime).Abs() > bootSlack {
		booted = true
		s.audit(ctx, nil, System(srv.AccountID), "server.boot", srv.Name, map[string]any{"bootTime": rep.BootTime})
	}
	if !rep.BootTime.IsZero() {
		known.BootTime = rep.BootTime
	}

	var notes []watchNote
	var ex Exposure
	if state != nil {
		_ = state.Exposure.Decode(&ex)
	}
	loginsThrough := known.LoginsThrough
	// Without the rules nothing can be judged, and nothing may become
	// the baseline: what is new now must still be new next time.
	if rulesRead {
		notes = append(notes, s.noteContainers(ctx, srv, rules[AlertRiskyContainer], &known, sum.Containers, !hasGap(rep.Gaps, proto.GapWatchContainers))...)
		notes = append(notes, s.noteGone(ctx, srv, rules[AlertRiskyContainer], &known, rep)...)
		notes = append(notes, s.noteStartup(ctx, srv, rules[AlertStartupItem], &known, rep)...)
		notes = append(notes, s.noteLogins(ctx, srv, rules[AlertUnknownLogin], &known, rep, ex)...)
	}
	if rulesRead && rep.LoginsCut && !known.LoginsThrough.After(loginsThrough) && !hasGap(sum.Gaps, proto.GapWatchLogins) {
		// More logins than one report holds, and no way forward through
		// them. Say so instead of showing a complete read.
		sum.Gaps = append(sum.Gaps, proto.GapWatchLogins)
		sort.Strings(sum.Gaps)
	}

	force := booted || watchDiffersFromExposure(ex, rep)
	if force && !booted && now.Sub(known.ForcedAt) < forceExposureEvery {
		force = false
	}
	if force {
		known.ForcedAt = now
	}
	s.saveWatch(ctx, srv, sum, known, now)
	s.sendWatchNotes(ctx, srv, notes)
	return force
}

// watchDiffersFromExposure reports whether the watch saw a key or a public
// socket the last exposure report did not have. The exposure report owns
// those notices, so it is run again at once instead of within the hour.
func watchDiffersFromExposure(ex Exposure, rep proto.WatchReport) bool {
	if !ex.Ready || !ex.BaselineSeeded {
		return false
	}
	if !hasGap(rep.Gaps, proto.GapWatchKeys) {
		have, legacy := map[string]bool{}, map[string]bool{}
		for _, k := range ex.BaselineKeys {
			if strings.Contains(k, " ") {
				have[k] = true
			} else {
				legacy[k] = true
			}
		}
		for _, k := range rep.Keys {
			if !have[k.Fingerprint+" "+k.User] && !legacy[k.Fingerprint] {
				return true
			}
		}
	}
	if hasGap(rep.Gaps, proto.GapWatchSockets) {
		return false
	}
	cur := summarizeExposure(proto.AccessReport{Revision: proto.ReportRevision},
		proto.SecurityReport{Revision: proto.ReportRevision, Listening: rep.Listening}, time.Time{})
	if len(added(ex.BaselinePorts, cur.PublicPorts)) > 0 {
		return true
	}
	return ex.BaselineBindsSeeded && len(added(ex.BaselineBinds, cur.SpecificBinds)) > 0
}

// watchConditions are the alert conditions of the stored findings.
func watchConditions(serverName string, sum WatchSummary, rule store.AlertRule) []condition {
	if !sum.Ready || !rule.Enabled {
		return nil
	}
	out := make([]condition, 0, len(sum.Findings))
	for _, f := range sum.Findings {
		out = append(out, condition{kind: AlertRiskyService, subject: f.Subject, severity: f.Severity, message: serverName + ": " + f.Message})
	}
	// A compose file gets an alert for what hands over the host. The
	// warnings are shown on the server's security tab only: nearly every
	// compose file has one, and an alert for each would be ignored.
	for _, f := range sum.Compose {
		if f.Severity == "critical" {
			out = append(out, condition{kind: AlertRiskyService, subject: f.Subject, severity: f.Severity, message: serverName + ": " + f.Message})
		}
	}
	return out
}

// blockingKinds are the alert kinds whose critical findings stop a reboot:
// a service that hands over the server after a restart, and saved firewall
// rules that will not load at the next boot.
var blockingKinds = []string{string(AlertRiskyService), string(AlertDefence)}

// rebootBlockers lists the risky services that make a reboot dangerous: a
// service that hands the server to its first caller after a restart. A
// notice a person accepted as a risk does not block. When the list cannot
// be read the reboot is refused: not knowing is not a go-ahead.
func (s *Service) rebootBlockers(ctx context.Context, srv store.Server) []string {
	const unknown = "esa could not read this server's open risky services"
	// An alert still inside its firing delay counts. The delay is about
	// when to notify, not about whether the finding is real.
	var alerts []store.Alert
	err := s.db.WithContext(ctx).
		Where("account_id = ? AND server_id = ? AND kind IN ? AND severity = ? AND resolved_at IS NULL",
			srv.AccountID, srv.ID, blockingKinds, "critical").
		Order("kind, subject").Find(&alerts).Error
	if err != nil {
		s.log.Error("list risky services", "server_id", srv.ID, "err", err)
		return []string{unknown}
	}
	if len(alerts) == 0 {
		return nil
	}
	var rows []store.SecurityIncident
	if err := s.db.WithContext(ctx).Select("kind", "subject").
		Where("account_id = ? AND server_id = ? AND kind IN ? AND state = ? AND (snooze_until IS NULL OR snooze_until > ?)",
			srv.AccountID, srv.ID, blockingKinds, "accepted", s.now()).
		Find(&rows).Error; err != nil {
		s.log.Error("list accepted risks", "server_id", srv.ID, "err", err)
		return []string{unknown}
	}
	accepted := map[string]bool{}
	for _, r := range rows {
		accepted[r.Kind+" "+r.Subject] = true
	}
	var out []string
	for _, al := range alerts {
		// What a compose file says is not what is listening. The running
		// service has its own finding, and that one blocks.
		if strings.HasPrefix(al.Subject, composeSubjectPrefix) {
			continue
		}
		if !accepted[al.Kind+" "+al.Subject] {
			out = append(out, al.Message)
		}
	}
	return out
}
