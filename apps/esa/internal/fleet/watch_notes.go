package fleet

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// maxStartupNotices caps the notices one check opens for startup files. A
// large package install can touch many; the rest are counted in one notice.
const maxStartupNotices = 30

// watchNote is one notice a watch check opened.
type watchNote struct {
	kind     AlertKind
	severity string
	message  string
	// quiet opens the notice without a notification.
	quiet bool
}

// signal opens a notice and records it in the alert history. It returns
// false when the notice was already open, so nothing is sent twice.
func (s *Service) signal(ctx context.Context, srv store.Server, rule store.AlertRule, kind AlertKind, subject, severity, message string, event bool) bool {
	subject = trimRunes(subject, 200)
	if !s.openIncident(ctx, srv.AccountID, srv.ID, string(kind), subject, message, event) {
		return false
	}
	now := s.now()
	al := store.Alert{
		AccountID: srv.AccountID, RuleID: rule.ID, ServerID: &srv.ID, Kind: string(kind),
		Subject: subject, Severity: severity, Message: message, PendingSince: now,
		FiredAt: &now, ResolvedAt: &now, Notified: true,
	}
	if err := s.db.WithContext(ctx).Omit(clause.Associations).Create(&al).Error; err != nil {
		s.log.Error("record alert", "err", err)
	}
	return true
}

// resolveGone resolves the open notices of kind whose subject keep no
// longer accepts. Call it only after a complete read.
func (s *Service) resolveGone(ctx context.Context, srv store.Server, kind AlertKind, keep func(subject string) bool) {
	var rows []store.SecurityIncident
	if err := s.db.WithContext(ctx).Where("account_id = ? AND server_id = ? AND kind = ? AND state <> ?", srv.AccountID, srv.ID, string(kind), "resolved").Find(&rows).Error; err != nil {
		s.log.Error("list notices", "kind", kind, "err", err)
		return
	}
	for _, row := range rows {
		if keep(row.Subject) {
			continue
		}
		if s.resolveIncident(ctx, srv.AccountID, srv.ID, string(kind), row.Subject) {
			s.notifyResolved(ctx, srv.AccountID, srv.ID, string(kind), row.Message, "a fresh check no longer saw it")
		}
	}
}

// noteContainers opens a notice for each container that can reach the host
// and was not there before. The first complete list seeds without a notice.
func (s *Service) noteContainers(ctx context.Context, srv store.Server, rule store.AlertRule, known *watchKnown, current []WatchContainer, complete bool) []watchNote {
	var notes []watchNote
	ids := make([]string, 0, len(current))
	for _, c := range current {
		ids = append(ids, c.Identity)
		if !known.ContainersSeeded || !rule.Enabled || slices.Contains(known.Containers, c.Identity) {
			continue
		}
		msg := containerMessage(srv.Name, c)
		if s.signal(ctx, srv, rule, AlertRiskyContainer, c.Identity, c.Severity, msg, true) {
			notes = append(notes, watchNote{kind: AlertRiskyContainer, severity: c.Severity, message: msg})
		}
	}
	if !complete {
		// A partial list adds what it saw and removes nothing, so a
		// container Docker did not describe this time is not new next time.
		for _, id := range ids {
			if !slices.Contains(known.Containers, id) {
				known.Containers = append(known.Containers, id)
			}
		}
		return notes
	}
	s.resolveGone(ctx, srv, AlertRiskyContainer, func(subject string) bool {
		// A container that came and went has nothing to see go away.
		return strings.HasPrefix(subject, goneSubjectPrefix) || slices.Contains(ids, subject)
	})
	known.Containers, known.ContainersSeeded = ids, true
	return notes
}

// goneSubjectPrefix starts the subject of a notice for a container that
// ran and was removed between two checks.
const goneSubjectPrefix = "gone "

// maxGoneImages bounds the images remembered for short-lived containers.
const maxGoneImages = 300

// noteGone opens a notice the first time a container from an image ran
// and was removed between two checks. Docker's event log names the image
// and not what the container could reach, and it forgets on a restart, so
// this is partial evidence and an empty result proves nothing. The first
// read seeds without a notice.
func (s *Service) noteGone(ctx context.Context, srv store.Server, rule store.AlertRule, known *watchKnown, rep proto.WatchReport) []watchNote {
	if !rep.Events || hasGap(rep.Gaps, proto.GapWatchEvents) || hasGap(rep.Gaps, proto.GapWatchContainers) {
		return nil
	}
	running := map[string]bool{}
	for _, c := range rep.Containers {
		running[goneImage(c.Image)] = true
	}
	var notes []watchNote
	for _, g := range rep.Gone {
		image := goneImage(g.Image)
		if image == "" || running[image] || slices.Contains(known.GoneImages, image) {
			continue
		}
		known.GoneImages = append(known.GoneImages, image)
		if !known.GoneSeeded || !rule.Enabled {
			continue
		}
		msg := trimRunes(fmt.Sprintf("%s: a container from the image %s (%s) ran and was removed between two checks. Docker's event log does not say what it could reach", srv.Name, image, g.Name), 600)
		if s.signal(ctx, srv, rule, AlertRiskyContainer, goneSubjectPrefix+image, "warning", msg, true) {
			notes = append(notes, watchNote{kind: AlertRiskyContainer, severity: "warning", message: msg})
		}
	}
	if n := len(known.GoneImages); n > maxGoneImages {
		known.GoneImages = slices.Clone(known.GoneImages[n-maxGoneImages:])
	}
	known.GoneSeeded = true
	if !rep.ReadAt.IsZero() {
		known.EventsThrough = rep.ReadAt
	}
	return notes
}

// goneImage names an image for a short-lived container. One started by a
// bare image ID is left out: the older image builder makes one for every
// build step, each with a new ID.
func goneImage(image string) string {
	if strings.HasPrefix(image, "sha256:") {
		return ""
	}
	return imageRepo(image)
}

// noteStartup opens a notice for each startup file that is new or changed
// since the last complete read.
func (s *Service) noteStartup(ctx context.Context, srv store.Server, rule store.AlertRule, known *watchKnown, rep proto.WatchReport) []watchNote {
	if hasGap(rep.Gaps, proto.GapWatchStartup) {
		return nil
	}
	cur := make(map[string]string, len(rep.Startup))
	for _, it := range rep.Startup {
		cur[it.Path] = it.Sum
	}
	var notes []watchNote
	if known.StartupSeeded && rule.Enabled {
		type change struct{ path, what string }
		var changes []change
		for p, sum := range cur {
			old, ok := known.Startup[p]
			switch {
			case !ok:
				changes = append(changes, change{p, "new startup file"})
			case old != sum:
				changes = append(changes, change{p, "startup file changed"})
			}
		}
		sort.Slice(changes, func(i, j int) bool { return changes[i].path < changes[j].path })
		// An update run changes these files on purpose. The notices are
		// still opened, without a notification.
		quiet := len(changes) > 0 && s.updateRunTouched(ctx, srv.ID)
		for i, c := range changes {
			if i == maxStartupNotices {
				msg := fmt.Sprintf("%s: %d more startup files are new or changed in this check", srv.Name, len(changes)-i)
				if s.signal(ctx, srv, rule, AlertStartupItem, "more in this check", "warning", msg, true) {
					notes = append(notes, watchNote{kind: AlertStartupItem, severity: "warning", message: msg, quiet: quiet})
				}
				break
			}
			msg := fmt.Sprintf("%s: %s: %s (%s)", srv.Name, c.what, c.path, shortSum(cur[c.path]))
			if quiet {
				msg += ", during an esa update run"
			}
			if s.signal(ctx, srv, rule, AlertStartupItem, c.path, "warning", msg, true) {
				notes = append(notes, watchNote{kind: AlertStartupItem, severity: "warning", message: msg, quiet: quiet})
			}
		}
	}
	s.resolveGone(ctx, srv, AlertStartupItem, func(subject string) bool {
		_, ok := cur[subject]
		return ok || !strings.HasPrefix(subject, "/")
	})
	known.Startup, known.StartupSeeded = cur, true
	return notes
}

func shortSum(sum string) string {
	if rest, ok := strings.CutPrefix(sum, "sha256:"); ok && len(rest) > 12 {
		return "sha256 " + rest[:12]
	}
	return trimRunes(sum, 80)
}

// updateRunTouched reports whether an esa update run is working on the
// server or finished in the last 15 minutes.
func (s *Service) updateRunTouched(ctx context.Context, serverID int64) bool {
	var n int64
	err := s.db.WithContext(ctx).Model(&store.RunServer{}).
		Joins("JOIN runs ON runs.id = run_servers.run_id").
		Where("run_servers.server_id = ? AND runs.kind = ? AND (run_servers.status = ? OR run_servers.finished_at > ?)",
			serverID, string(RunUpdate), "running", s.now().Add(-15*time.Minute)).
		Count(&n).Error
	return err == nil && n > 0
}

// noteLogins judges the SSH logins accepted since the last check:
//
//   - a login with a key that is in none of that login's key files;
//   - a login with a key the watch first saw less than 72 hours ago;
//   - root logging in with anything but a key.
//
// A login with an SSH certificate is not judged: its key is in no file.
func (s *Service) noteLogins(ctx context.Context, srv store.Server, rule store.AlertRule, known *watchKnown, rep proto.WatchReport, ex Exposure) []watchNote {
	now := s.now()
	keysRead := !hasGap(rep.Gaps, proto.GapWatchKeys)
	cur := map[string]bool{}
	for _, k := range rep.Keys {
		cur[k.User+" "+k.Fingerprint] = true
	}
	// blind reports whether a login's key files were not read in full. One
	// broken key file must not hide every other login: only its owner is
	// blind, unless the helper could not say whose file it was.
	blind := func(user string) bool {
		return !keysRead && (len(rep.KeyGapUsers) == 0 || slices.Contains(rep.KeyGapUsers, user))
	}
	if keysRead || len(rep.KeyGapUsers) > 0 {
		seen := make(map[string]time.Time, len(cur))
		for id, at := range known.KeySeen {
			// Keep what is known about a login whose files were not read,
			// and about a new key that is gone again: a key added, used,
			// and removed between two checks is still a recent key when
			// its login is judged.
			user, _, _ := strings.Cut(id, " ")
			if blind(user) || (!at.IsZero() && now.Sub(at) < recentKeyWindow) {
				seen[id] = at
			}
		}
		for id := range cur {
			at, ok := known.KeySeen[id]
			if !ok && known.KeysSeeded {
				at = now
			}
			seen[id] = at
		}
		known.KeySeen = seen
		if keysRead {
			known.KeysSeeded = true
		}
	}
	if hasGap(rep.Gaps, proto.GapWatchLogins) {
		return nil
	}
	if !rep.ReadAt.IsZero() && rep.ReadAt.Before(known.LoginsThrough) {
		// The server's clock went back past the cursor. A login made
		// since then has an earlier time than the cursor, so start over
		// and judge everything the helper returns. A login that already
		// has a notice does not open another.
		known.LoginsThrough = time.Time{}
	}
	var fresh []proto.SSHLogin
	for _, l := range rep.Logins {
		if l.At.After(known.LoginsThrough) {
			fresh = append(fresh, l)
		}
	}
	sort.SliceStable(fresh, func(i, j int) bool { return fresh[i].At.Before(fresh[j].At) })
	// The journal is read again from the first login that could not be
	// judged. With none, it is read from just before this report, so a
	// quiet server is not asked for a day of journal every time.
	through, held := known.LoginsThrough, false
	switch {
	case rep.LoginsCut:
		// The helper returned the oldest logins only. Move to the last
		// one it returned, so the next check asks for the rest.
		if n := len(fresh); n > 0 {
			through = fresh[n-1].At.Add(-time.Second)
			if !through.After(known.LoginsThrough) {
				through = fresh[n-1].At
			}
		}
	case !rep.ReadAt.IsZero() && rep.ReadAt.Add(-2*time.Second).After(through):
		through = rep.ReadAt.Add(-2 * time.Second)
	}
	for _, l := range fresh {
		// A key login waits when its key files were not read, and when
		// its key is in no file and the access report that would say
		// whether the files are the whole answer has not come yet.
		waits := blind(l.User) || (!ex.Ready && !cur[l.User+" "+l.Fingerprint])
		if l.Method == "publickey" && !l.Certificate && waits {
			if before := l.At.Add(-time.Second); !held || before.Before(through) {
				through, held = before, true
			}
		}
	}
	if through.After(known.LoginsThrough) {
		known.LoginsThrough = through
	}
	if !rule.Enabled || len(fresh) == 0 {
		return nil
	}
	// The key files esa read are the whole answer only when sshd uses the
	// standard files and the last access report read them all.
	filesAreAll := ex.Ready && len(keyEvidenceGaps(ex.Gaps)) == 0
	recorded := map[string]bool{}
	var rows []store.KeyOccurrence
	if err := s.db.WithContext(ctx).Where("server_id = ?", srv.ID).Find(&rows).Error; err == nil {
		for _, r := range rows {
			recorded[r.User+" "+r.Fingerprint] = true
		}
	}
	own := s.controlFingerprints(ctx, srv)
	var notes []watchNote
	for _, l := range fresh {
		subject, msg := "", ""
		id := l.User + " " + l.Fingerprint
		switch {
		case l.Certificate:
		case l.Method == "publickey" && l.Fingerprint != "":
			if blind(l.User) || (!ex.Ready && !cur[id]) || (l.User == srv.Username && slices.Contains(own, l.Fingerprint)) {
				continue
			}
			at, isNew := known.KeySeen[id]
			switch {
			case !cur[id] && !recorded[id]:
				if filesAreAll {
					subject = "login " + id
					msg = fmt.Sprintf("%s: login as %s from %s with a key that is in none of that login's key files (%s)", srv.Name, l.User, l.From, l.Fingerprint)
				}
			case isNew && !at.IsZero() && now.Sub(at) < recentKeyWindow:
				subject = "login " + id
				msg = fmt.Sprintf("%s: login as %s from %s with a key added in the last 72 hours (%s)", srv.Name, l.User, l.From, l.Fingerprint)
			}
		case l.Method != "publickey" && l.User == "root":
			subject = "login root " + l.Method
			msg = fmt.Sprintf("%s: root logged in from %s with %s, not a key", srv.Name, l.From, l.Method)
		}
		if subject == "" {
			continue
		}
		// The message names the address, so the same key from a new
		// address opens a reviewed notice again. A repeat from the same
		// address does not.
		if s.signal(ctx, srv, rule, AlertUnknownLogin, subject, "critical", msg, false) {
			notes = append(notes, watchNote{kind: AlertUnknownLogin, severity: "critical", message: msg})
		}
	}
	return notes
}

// controlFingerprints are the fingerprints of the keys esa itself logs in
// with: the account key, and the next one during a rotation.
func (s *Service) controlFingerprints(ctx context.Context, srv store.Server) []string {
	keys, err := s.loginKeys(ctx, srv.AccountID)
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range []*accountSigner{keys.current, keys.pending} {
		if k != nil && k.fingerprint != "" {
			out = append(out, k.fingerprint)
		}
	}
	return out
}

// sendWatchNotes sends one notification per kind for the notices a check
// opened, naming up to eight of them.
func (s *Service) sendWatchNotes(ctx context.Context, srv store.Server, notes []watchNote) {
	nouns := map[AlertKind]string{
		AlertRiskyContainer: "containers that can reach the host",
		AlertStartupItem:    "new or changed startup files",
		AlertUnknownLogin:   "SSH logins to check",
	}
	url := ""
	if s.publicURL != nil {
		url = s.publicURL.JoinPath("/app/alerts").String()
	}
	for _, kind := range []AlertKind{AlertUnknownLogin, AlertRiskyContainer, AlertStartupItem} {
		var msgs []string
		severity := "warning"
		for _, n := range notes {
			if n.kind != kind || n.quiet {
				continue
			}
			msgs = append(msgs, n.message)
			if n.severity == "critical" {
				severity = "critical"
			}
		}
		if len(msgs) == 0 {
			continue
		}
		title := msgs[0]
		if len(msgs) > 1 {
			title = fmt.Sprintf("%s: %d %s", srv.Name, len(msgs), nouns[kind])
		}
		shown := msgs
		if len(shown) > 8 {
			shown = append(slices.Clone(shown[:8]), fmt.Sprintf("and %d more", len(msgs)-8))
		}
		s.notify(ctx, srv.AccountID, Message{
			Title: title, Body: strings.Join(shown, "\n"), Severity: severity, Kind: string(kind), ServerID: srv.ID, URL: url,
		})
	}
}
