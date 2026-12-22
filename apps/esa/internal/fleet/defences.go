package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

const (
	// defencesEvery is how often the defences check runs on each server.
	defencesEvery = time.Hour
	// defencesStaleAfter is three missed checks.
	defencesStaleAfter = 3 * defencesEvery
	// maxNamedPackages is how many package names one finding lists.
	maxNamedPackages = 8
	// defencesTimeout is above the helper's own limit for the action.
	defencesTimeout = 4 * time.Minute
)

// Codes the control plane adds to the helper's own.
const (
	// defenceSelfBan: the server's blocker has banned one of your own
	// addresses.
	defenceSelfBan = "self-ban"
	// defenceStaleSocket comes from the watch check, not the hourly one.
	defenceStaleSocket = "stale-socket"
	// maxReportedPackages is where the helper stops listing packages.
	maxReportedPackages = 50
	// unclaimedSubjectPrefix starts the risky service subject of a setup
	// page nobody has claimed.
	unclaimedSubjectPrefix = "unclaimed "
)

// DefenceFinding is one defence that looks fine and is not working.
type DefenceFinding struct {
	Subject  string `json:"subject"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// DefenceSummary is the last defences check, as the API shows it.
type DefenceSummary struct {
	CheckedAt   time.Time `json:"checkedAt"`
	AttemptedAt time.Time `json:"attemptedAt"`
	IsStale     bool      `json:"stale"`
	// Ready is false when the helper is too old to answer.
	Ready bool `json:"ready"`
	// Gaps names the parts the last check could not read. The findings of
	// such a part are the ones from the last check that could.
	Gaps []string `json:"gaps"`
	// Checked names what was found installed and looked at.
	Checked  []string         `json:"checked"`
	Findings []DefenceFinding `json:"findings"`
	// Unclaimed are setup pages nobody has claimed. They are raised as
	// risky services.
	Unclaimed []WatchFinding `json:"unclaimed"`
	// SSHKex is nil when nothing is known about key exchange.
	SSHKex *SSHKexSummary `json:"sshKex,omitempty"`
}

// Stale reports whether the summary is too old to describe the server now.
func (d DefenceSummary) Stale(now time.Time) bool {
	return d.CheckedAt.IsZero() || now.Sub(d.CheckedAt) > defencesStaleAfter
}

// defenceGapOf returns the report gap that hides findings of a code.
func defenceGapOf(code string) string {
	switch code {
	case defenceSelfBan:
		return proto.GapDefenceBans
	case defenceKexNoPQ, defenceKexClassical:
		return proto.GapDefenceKex
	}
	return proto.DefenceGapOf[code]
}

// loadDefences returns the stored summary. ok is false when it could not
// be read: the caller then knows nothing, which is not the same as a
// summary with no findings. A server that was never checked is ok and empty.
func (s *Service) loadDefences(ctx context.Context, serverID int64) (sum DefenceSummary, at *time.Time, ok bool) {
	var row store.ServerWatch
	err := s.db.WithContext(ctx).Select("defences", "defences_at").Where("server_id = ?", serverID).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return sum, nil, true
	}
	if err != nil {
		s.log.Error("load defences check", "server_id", serverID, "err", err)
		return sum, nil, false
	}
	if err := row.Defences.Decode(&sum); err != nil {
		s.log.Error("decode defences check", "server_id", serverID, "err", err)
		return DefenceSummary{}, row.DefencesAt, false
	}
	return sum, row.DefencesAt, true
}

func (s *Service) saveDefences(ctx context.Context, srv store.Server, sum DefenceSummary, at time.Time) {
	row := store.ServerWatch{
		ServerID: srv.ID, AccountID: srv.AccountID, Summary: store.MustJSON(WatchSummary{}), Known: store.MustJSON(watchKnown{}),
		Defences: store.MustJSON(sum), DefencesAt: &at,
	}
	err := s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "server_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"defences", "defences_at"}),
	}).Omit(clause.Associations).Create(&row).Error
	if err != nil {
		s.log.Error("save defences check", "server_id", srv.ID, "err", err)
	}
}

// maybeDefences runs the defences check when it is due. budgeted is true
// during a fleet poll, which only starts a few slow reads per cycle.
func (s *Service) maybeDefences(ctx context.Context, srv store.Server, budgeted bool) {
	// One check per server at a time, as for the watch check.
	lock, _ := s.defenceLocks.LoadOrStore(srv.ID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	if !mu.TryLock() {
		return
	}
	// The background call takes the lock over once it is started.
	held := false
	defer func() {
		if !held {
			mu.Unlock()
		}
	}()
	prev, at, ok := s.loadDefences(ctx, srv.ID)
	now := s.now()
	if !ok || (at != nil && now.Sub(*at) < defencesEvery) {
		return
	}
	ep, err := s.endpoint(ctx, srv)
	if err != nil {
		return
	}
	if !proto.Supports(ep.Capabilities, "defences") {
		prev.AttemptedAt, prev.Ready = now, false
		s.saveDefences(ctx, srv, prev, now)
		return
	}
	if budgeted && !s.takeExposureSlot() {
		return
	}
	// The check is slower than one poll cycle allows, so it runs outside
	// the poll worker and the cycle does not wait for it. The try is
	// recorded first: a check that is cut off waits its hour like any
	// other and is not started again every minute.
	failed := prev
	failed.AttemptedAt = now
	if !hasGap(failed.Gaps, gapWatchFailed) {
		failed.Gaps = append(append([]string{}, failed.Gaps...), gapWatchFailed)
	}
	// Keep what is known. A check that got no answer read nothing.
	s.saveDefences(ctx, srv, failed, now)
	held = true
	s.background(func(bctx context.Context) {
		defer mu.Unlock()
		if s.runDefences(bctx, srv, ep, prev) {
			// The poll that started this is over, so the findings are
			// turned into alerts here.
			s.evaluateAlerts(bctx, srv, nil)
		}
	})
}

// runDefences calls the helper and stores the report. It reports whether
// a report was stored.
func (s *Service) runDefences(ctx context.Context, srv store.Server, ep remote.Endpoint, prev DefenceSummary) bool {
	var rep proto.DefenceReport
	cctx, cancel := context.WithTimeout(ctx, defencesTimeout)
	err := s.pool.Call(cctx, ep, &rep, "defences")
	cancel()
	if err != nil {
		s.noteExposureErr(ctx, srv, err)
		return false
	}
	now := s.now()
	if rep.Revision < proto.DefenceRevision {
		prev.AttemptedAt, prev.Ready = now, false
		s.saveDefences(ctx, srv, prev, now)
		return false
	}
	own, ownRead := s.ownAddresses(ctx, srv, rep.Caller)
	if !ownRead {
		rep.Gaps = append(rep.Gaps, proto.GapDefenceBans)
	}
	// The outbound agent has no SSH session from esa, so it has no method.
	overSSH := ep.Transport == nil
	rep = withKexGap(rep, ep.Capabilities, overSSH)
	session := ""
	if overSSH {
		session = s.pool.KeyExchange(srv.ID)
	}
	s.saveDefences(ctx, srv, withKexSession(summarizeDefences(prev, rep, own, now), session), now)
	return true
}

// ownAddresses are the addresses a ban on this server would cut off: the
// one esa connects from, and the account's other servers that are
// enrolled by address. A server enrolled by name is not looked up.
func (s *Service) ownAddresses(ctx context.Context, srv store.Server, caller string) (map[netip.Addr]string, bool) {
	own := map[netip.Addr]string{}
	var rows []store.Server
	if err := s.db.WithContext(ctx).Select("id", "name", "host").Where("account_id = ? AND id <> ?", srv.AccountID, srv.ID).Find(&rows).Error; err != nil {
		s.log.Error("list server addresses", "err", err)
		return own, false
	}
	for _, r := range rows {
		if ip, err := netip.ParseAddr(strings.Trim(r.Host, "[]")); err == nil {
			own[ip.Unmap()] = "your server " + r.Name
		}
	}
	if ip, err := netip.ParseAddr(caller); err == nil {
		own[ip.Unmap()] = "the address esa connects from"
	}
	return own, true
}

// summarizeDefences turns a report into findings. A part the report could
// not read keeps the findings it had: a gap never clears one.
func summarizeDefences(prev DefenceSummary, rep proto.DefenceReport, own map[netip.Addr]string, now time.Time) DefenceSummary {
	sum := DefenceSummary{
		CheckedAt: now, AttemptedAt: now, Ready: true, Gaps: append([]string{}, rep.Gaps...), Checked: append([]string{}, rep.Checked...),
		Findings: []DefenceFinding{}, Unclaimed: []WatchFinding{},
	}
	sort.Strings(sum.Gaps)
	for _, f := range prev.Findings {
		if hasGap(rep.Gaps, defenceGapOf(f.Code)) {
			sum.Findings = append(sum.Findings, f)
		}
	}
	if hasGap(rep.Gaps, proto.GapDefenceSetup) {
		sum.Unclaimed = append(sum.Unclaimed, prev.Unclaimed...)
	}
	if hasGap(rep.Gaps, proto.GapDefenceKex) && prev.SSHKex != nil && len(prev.SSHKex.Offered) > 0 {
		// The list is the one last read. The session is this check's own.
		kept := *prev.SSHKex
		kept.Session, kept.SessionPostQuantum = "", false
		sum.SSHKex = &kept
	}
	seen := map[string]bool{}
	for _, f := range sum.Findings {
		seen[f.Subject] = true
	}
	add := func(code, subject, severity, message string) {
		subject = boundedSubject(strings.TrimSpace(code + " " + subject))
		if seen[subject] {
			return
		}
		seen[subject] = true
		sum.Findings = append(sum.Findings, DefenceFinding{Subject: subject, Code: code, Severity: severity, Message: trimRunes(message, 600)})
	}
	var packages []string
	// A gap keeps what was known. What the report did see is still added:
	// a part that was read only in part can hold a real finding.
	for _, f := range rep.Findings {
		switch f.Code {
		case proto.DefenceLooseKey:
			who := f.Subject
			if f.Detail != "" {
				who += " (" + f.Detail + ")"
			}
			add(f.Code, f.Subject, "warning", "the SSH key "+who+" has options that look like a limit and no forced command. It can still run any command")
		case proto.DefenceFirewallWontLoad:
			msg := "the saved firewall rules in " + f.Subject + " fail their own test"
			if f.Detail != "" {
				msg += " (" + f.Detail + ")"
			}
			add(f.Code, f.Subject, "critical", msg+". The next boot comes up without them")
		case proto.DefenceFirewallDrift:
			add(f.Code, f.Subject, "warning", "the saved firewall rules in "+f.Subject+" differ from the live ones: "+f.Detail+". A reboot loads the saved ones")
		case proto.DefenceDetectorBlind:
			msg := "CrowdSec is running and has read no log line since it started"
			if source := strings.TrimPrefix(f.Subject, "crowdsec "); source != f.Subject {
				msg = "CrowdSec is running and has read no line from " + source + " since it started"
			}
			add(f.Code, f.Subject, "warning", msg)
		case proto.DefenceBouncerMissing:
			add(f.Code, f.Subject, "warning", "CrowdSec is running and no bouncer is registered: "+f.Detail)
		case proto.DefenceBouncerStale:
			add(f.Code, f.Subject, "warning", "no CrowdSec bouncer has asked for decisions in the last 15 minutes, so its bans are not applied")
		case proto.DefenceBouncerUnhooked:
			add(f.Code, f.Subject, "warning", "CrowdSec has no rule in the DOCKER-USER chain: "+f.Detail)
		case proto.DefenceNoJails:
			add(f.Code, f.Subject, "warning", "fail2ban is running with no jail, so it bans nobody")
		case proto.DefencePackageNoSource:
			packages = append(packages, strings.TrimPrefix(f.Subject, "package "))
		case proto.DefenceOldSource:
			add(f.Code, f.Subject, "warning", "the package "+f.Subject+" names another release ("+f.Detail+"). Updates from it have stopped or are for the wrong release")
		case proto.DefenceLogrotate:
			add(f.Code, f.Subject, "warning", "logrotate's own dry run reports an error ("+f.Detail+"). Logs may not be rotated")
		case proto.DefenceUnclaimed:
			subject := boundedSubject(unclaimedSubjectPrefix + f.Subject)
			// One kept from before a gap and seen again now is one finding.
			if slices.ContainsFunc(sum.Unclaimed, func(u WatchFinding) bool { return u.Subject == subject }) {
				continue
			}
			sum.Unclaimed = append(sum.Unclaimed, WatchFinding{
				Subject: subject, Severity: "critical",
				Message: trimRunes(f.Detail+". Whoever opens its setup page first, now or after its next restart, becomes its administrator", 600),
			})
		}
	}
	if len(packages) > 0 {
		sort.Strings(packages)
		shown := packages
		if len(shown) > maxNamedPackages {
			shown = append(append([]string{}, shown[:maxNamedPackages]...), fmt.Sprintf("and %d more", len(packages)-maxNamedPackages))
		}
		// One finding for all of them. The subject does not name them, so
		// a package more or less is the same finding.
		count := strconv.Itoa(len(packages))
		if len(packages) >= maxReportedPackages {
			// The helper stops listing there.
			count += " or more"
		}
		add(proto.DefencePackageNoSource, "", "warning", count+" installed packages come from no package source and get no updates: "+strings.Join(shown, ", "))
	}
	if !hasGap(rep.Gaps, proto.GapDefenceKex) {
		sum.SSHKex = kexFromReport(rep.SSHKex, add)
	}
	if !hasGap(rep.Gaps, proto.GapDefenceBans) {
		for _, b := range rep.Bans {
			ip, err := netip.ParseAddr(b)
			if err != nil {
				continue
			}
			if who, ok := own[ip.Unmap()]; ok {
				add(defenceSelfBan, ip.Unmap().String(), "warning", "this server's own blocker has banned "+ip.Unmap().String()+", "+who+". Add the address to the blocker's allow list")
			}
		}
	}
	sort.Slice(sum.Findings, func(i, j int) bool {
		if sum.Findings[i].Severity != sum.Findings[j].Severity {
			return sum.Findings[i].Severity == "critical"
		}
		return sum.Findings[i].Subject < sum.Findings[j].Subject
	})
	return sum
}

// staleSocketFindings are the containers the watch check saw holding a
// Docker socket that Docker has replaced.
func staleSocketFindings(names []string) []DefenceFinding {
	out := make([]DefenceFinding, 0, len(names))
	for _, n := range names {
		out = append(out, DefenceFinding{
			Subject: boundedSubject(defenceStaleSocket + " " + n), Code: defenceStaleSocket, Severity: "warning",
			Message: "the container " + n + " has a Docker socket mounted that Docker has since replaced. It runs and cannot reach Docker. Recreate the container",
		})
	}
	return out
}

// defenceConditions are the alert conditions of the stored findings. They
// are the last known ones: a check that could not read a part kept them.
//
// A summary that could not be read is passed as empty, and ownsDefence
// then keeps its alerts as they are.
func defenceConditions(serverName string, watch WatchSummary, def DefenceSummary, rules map[AlertKind]store.AlertRule) []condition {
	var out []condition
	if rules[AlertDefence].Enabled {
		for _, f := range append(staleSocketFindings(watch.StaleSockets), def.Findings...) {
			out = append(out, condition{kind: AlertDefence, subject: f.Subject, severity: f.Severity, message: serverName + ": " + f.Message})
		}
	}
	if rules[AlertRiskyService].Enabled {
		for _, f := range def.Unclaimed {
			out = append(out, condition{kind: AlertRiskyService, subject: f.Subject, severity: f.Severity, message: serverName + ": " + f.Message})
		}
	}
	return out
}

// ownsDefence reports whether a finding that is no longer in the stored
// summaries may resolve. A stale socket comes from the watch summary and
// everything else from the defences summary: the one it comes from must
// have been read.
func ownsDefence(subject string, watchRead, defencesRead bool) bool {
	if strings.HasPrefix(subject, defenceStaleSocket+" ") {
		return watchRead
	}
	return defencesRead
}

// defenceView is the summary the API shows, with the stale sockets the
// watch check found.
func (s *Service) defenceView(ctx context.Context, serverID int64, watch WatchSummary) DefenceSummary {
	def, _, _ := s.loadDefences(ctx, serverID)
	def.IsStale = def.Stale(s.now())
	def.Findings = append(staleSocketFindings(watch.StaleSockets), def.Findings...)
	if def.Gaps == nil {
		def.Gaps = []string{}
	}
	if def.Checked == nil {
		def.Checked = []string{}
	}
	if def.Unclaimed == nil {
		def.Unclaimed = []WatchFinding{}
	}
	return def
}
