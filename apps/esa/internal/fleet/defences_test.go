package fleet

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func defenceReport() proto.DefenceReport {
	return proto.DefenceReport{
		Revision: proto.DefenceRevision,
		Findings: []proto.DefenceFinding{
			{Code: proto.DefenceLooseKey, Subject: "root SHA256:abc", Detail: "backup@nas"},
			{Code: proto.DefenceFirewallWontLoad, Subject: "/etc/iptables/rules.v4", Detail: "line 12"},
			{Code: proto.DefenceDetectorBlind, Subject: "crowdsec", Detail: "it has read no log line since it started"},
			{Code: proto.DefencePackageNoSource, Subject: "package docker-ce"},
			{Code: proto.DefencePackageNoSource, Subject: "package zoom"},
			{Code: proto.DefenceUnclaimed, Subject: "portainer portainer", Detail: "Portainer on port 9443 has no administrator yet"},
		},
		Bans:    []string{"203.0.113.7", "192.0.2.10", "198.51.100.20"},
		Caller:  "192.0.2.10",
		Checked: []string{"crowdsec", "apt"},
		Gaps:    []string{},
	}
}

func defenceSubjects(sum DefenceSummary) []string {
	out := make([]string, 0, len(sum.Findings))
	for _, f := range sum.Findings {
		out = append(out, f.Subject)
	}
	return out
}

func TestSummarizeDefences(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	own := map[netip.Addr]string{netip.MustParseAddr("192.0.2.10"): "the address esa connects from", netip.MustParseAddr("198.51.100.20"): "your server db"}
	sum := summarizeDefences(DefenceSummary{}, defenceReport(), own, now)
	want := []string{
		"firewall-wont-load /etc/iptables/rules.v4", "detector-blind crowdsec", "loose-key root SHA256:abc", "package-no-source",
		"self-ban 192.0.2.10", "self-ban 198.51.100.20",
	}
	if got := defenceSubjects(sum); !slices.Equal(got, want) {
		t.Fatalf("subjects %v", got)
	}
	if sum.Findings[0].Severity != "critical" || !strings.Contains(sum.Findings[0].Message, "next boot") || !strings.Contains(sum.Findings[0].Message, "line 12") {
		t.Errorf("firewall finding %+v", sum.Findings[0])
	}
	for _, f := range sum.Findings[1:] {
		if f.Severity != "warning" {
			t.Errorf("%s is %s", f.Subject, f.Severity)
		}
	}
	if msg := sum.Findings[3].Message; !strings.Contains(msg, "2 installed packages") || !strings.Contains(msg, "docker-ce, zoom") {
		t.Errorf("packages %q", msg)
	}
	if msg := sum.Findings[5].Message; !strings.Contains(msg, "your server db") {
		t.Errorf("self-ban %q", msg)
	}
	if len(sum.Unclaimed) != 1 || sum.Unclaimed[0].Severity != "critical" || sum.Unclaimed[0].Subject != "unclaimed portainer portainer" {
		t.Errorf("unclaimed %+v", sum.Unclaimed)
	}
	if !sum.Ready || sum.Stale(now) || !sum.Stale(now.Add(4*time.Hour)) {
		t.Error("ready or stale is wrong")
	}

	// The next report could not read the detectors or the setup page, and
	// the firewall is fixed. The unread parts keep their findings.
	next := defenceReport()
	next.Findings = []proto.DefenceFinding{{Code: proto.DefenceDetectorBlind, Subject: "crowdsec other"}}
	next.Bans = nil
	next.Gaps = []string{proto.GapDefenceCrowdsec, proto.GapDefenceSetup}
	after := summarizeDefences(sum, next, own, now.Add(time.Hour))
	// What a part with a gap did see is added to what it kept.
	if got := defenceSubjects(after); !slices.Equal(got, []string{"detector-blind crowdsec", "detector-blind crowdsec other"}) {
		t.Errorf("after a partial report: %v", got)
	}
	if len(after.Unclaimed) != 1 {
		t.Errorf("a setup page that was not asked was cleared: %+v", after.Unclaimed)
	}
	// One Portainer answered and another did not: the one kept from
	// before and seen again is listed once.
	next.Findings = []proto.DefenceFinding{{Code: proto.DefenceUnclaimed, Subject: "portainer portainer", Detail: "Portainer on port 9443 has no administrator yet"}}
	if again := summarizeDefences(after, next, own, now.Add(2*time.Hour)); len(again.Unclaimed) != 1 {
		t.Errorf("unclaimed listed %d times", len(again.Unclaimed))
	}
	// And one that is new is reported even though the other did not answer.
	next.Findings = append(next.Findings, proto.DefenceFinding{Code: proto.DefenceUnclaimed, Subject: "portainer second", Detail: "Portainer on port 9444 has no administrator yet"})
	if again := summarizeDefences(after, next, own, now.Add(2*time.Hour)); len(again.Unclaimed) != 2 {
		t.Errorf("a new unclaimed page under a gap was dropped: %+v", again.Unclaimed)
	}
}

func openAlerts(t *testing.T, s *Service, serverID int64, kind AlertKind) map[string]store.Alert {
	t.Helper()
	var rows []store.Alert
	if err := s.db.Where("server_id = ? AND kind = ? AND resolved_at IS NULL", serverID, string(kind)).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]store.Alert{}
	for _, r := range rows {
		out[r.Subject] = r
	}
	return out
}

func TestDefenceFindingsAlertBlockARebootAndResolve(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "defence")
	srv, state := watchServer(t, s, a, "one")
	now := s.now()
	s.saveDefences(ctx, srv, summarizeDefences(DefenceSummary{}, defenceReport(), nil, now), now)
	s.evaluateAlerts(ctx, srv, state)

	open := openAlerts(t, s, srv.ID, AlertDefence)
	if len(open) != 4 || open["firewall-wont-load /etc/iptables/rules.v4"].Severity != "critical" {
		t.Fatalf("defence alerts %v", open)
	}
	if n := openNotices(t, s, srv.ID, AlertDefence); len(n) != 4 {
		t.Fatalf("defence notices %v", n)
	}
	services := openAlerts(t, s, srv.ID, AlertRiskyService)
	if al, ok := services["unclaimed portainer portainer"]; !ok || al.Severity != "critical" || !strings.Contains(al.Message, "becomes its administrator") {
		t.Fatalf("no risky service for the unclaimed setup page: %v", services)
	}
	why := s.rebootBlockers(ctx, srv)
	if len(why) != 2 || !strings.Contains(strings.Join(why, "\n"), "next boot") || !strings.Contains(strings.Join(why, "\n"), "administrator") {
		t.Fatalf("blockers %v, want the firewall file and the setup page", why)
	}

	// Accepting the firewall finding lets it through. The setup page still blocks.
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ? AND subject LIKE ?", srv.ID, string(AlertDefence), "firewall-wont-load%").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptIncident(ctx, a, row.ID, now.Add(24*time.Hour), "the file is not used"); err != nil {
		t.Fatal(err)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 || !strings.Contains(why[0], "administrator") {
		t.Fatalf("blockers after accepting: %v", why)
	}

	// A report that could read nothing clears nothing.
	blind := proto.DefenceReport{Revision: proto.DefenceRevision, Gaps: []string{
		proto.GapDefenceKeys, proto.GapDefenceFirewall, proto.GapDefenceCrowdsec, proto.GapDefenceFail2ban, proto.GapDefenceBans, proto.GapDefencePackages, proto.GapDefenceSetup,
	}}
	prev, _, _ := s.loadDefences(ctx, srv.ID)
	s.saveDefences(ctx, srv, summarizeDefences(prev, blind, nil, now), now)
	s.evaluateAlerts(ctx, srv, state)
	if open := openAlerts(t, s, srv.ID, AlertDefence); len(open) != 4 {
		t.Fatalf("a blind report resolved findings: %v", open)
	}
	if len(openAlerts(t, s, srv.ID, AlertRiskyService)) != len(services) {
		t.Fatal("a blind report resolved the setup page")
	}

	// A complete, clean report resolves them.
	prev, _, _ = s.loadDefences(ctx, srv.ID)
	s.saveDefences(ctx, srv, summarizeDefences(prev, proto.DefenceReport{Revision: proto.DefenceRevision}, nil, now), now)
	s.evaluateAlerts(ctx, srv, state)
	if open := openAlerts(t, s, srv.ID, AlertDefence); len(open) != 0 {
		t.Fatalf("a clean report left %v", open)
	}
	if _, ok := openAlerts(t, s, srv.ID, AlertRiskyService)["unclaimed portainer portainer"]; ok {
		t.Fatal("a claimed setup page is still open")
	}
	if n := openNotices(t, s, srv.ID, AlertDefence); len(n) != 0 {
		t.Fatalf("notices left open: %v", n)
	}
}

func TestAnUnreachableServerKeepsItsDefenceFindings(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "defence-blind")
	srv, state := watchServer(t, s, a, "one")
	now := s.now()
	s.saveDefences(ctx, srv, summarizeDefences(DefenceSummary{}, defenceReport(), nil, now), now)
	s.evaluateAlerts(ctx, srv, state)
	state.Status = string(StatusUnreachable)
	s.saveDefences(ctx, srv, DefenceSummary{}, now)
	s.evaluateAlerts(ctx, srv, state)
	if open := openAlerts(t, s, srv.ID, AlertDefence); len(open) != 4 {
		t.Fatalf("an unreachable server resolved its findings: %v", open)
	}
}

func TestOwnAddressesAreTheCallerAndServersEnrolledByAddress(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "own")
	srv := addTestServer(t, s, a, nil, "one")
	other := addTestServer(t, s, a, nil, "two")
	named := addTestServer(t, s, a, nil, "three")
	s.db.Model(&store.Server{}).Where("id = ?", srv.ID).Update("host", "198.51.100.1")
	s.db.Model(&store.Server{}).Where("id = ?", other.ID).Update("host", "198.51.100.2")
	s.db.Model(&store.Server{}).Where("id = ?", named.ID).Update("host", "db.example.com")
	own, ok := s.ownAddresses(ctx, srv, "192.0.2.10")
	if !ok || len(own) != 2 || own[netip.MustParseAddr("198.51.100.2")] != "your server two" || own[netip.MustParseAddr("192.0.2.10")] == "" {
		t.Fatalf("own %v", own)
	}
}

func TestAStaleSocketIsADefenceFinding(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "stale")
	srv, state := watchServer(t, s, a, "one")
	rep := cleanReport()
	rep.Containers[0].StaleSocket = true
	s.applyWatch(ctx, srv, state, rep, false)
	s.evaluateAlerts(ctx, srv, state)
	open := openAlerts(t, s, srv.ID, AlertDefence)
	if al, ok := open["stale-socket portainer_agent"]; !ok || !strings.Contains(al.Message, "cannot reach Docker") {
		t.Fatalf("defence alerts %v", open)
	}
	view, err := s.GetWatch(ctx, a, srv.ID)
	if err != nil || view.Defences == nil || len(view.Defences.Findings) != 1 || view.Defences.Findings[0].Code != defenceStaleSocket {
		t.Fatalf("view %+v err %v", view.Defences, err)
	}
	if view.Defences.Ready {
		t.Error("a server whose defences were never checked is shown as checked")
	}

	// A helper too old to compare sockets says nothing about them.
	older := cleanReport()
	older.SocketsCompared = false
	s.applyWatch(ctx, srv, state, older, false)
	s.evaluateAlerts(ctx, srv, state)
	if len(openAlerts(t, s, srv.ID, AlertDefence)) != 1 {
		t.Fatal("an older helper resolved the stale socket")
	}

	// The comparison could not be made this time: the last answer stays.
	unknown := cleanReport()
	unknown.Containers[0].SocketUnknown = true
	s.applyWatch(ctx, srv, state, unknown, false)
	s.evaluateAlerts(ctx, srv, state)
	if len(openAlerts(t, s, srv.ID, AlertDefence)) != 1 {
		t.Fatal("a socket that could not be compared resolved the finding")
	}

	// Docker did not answer: nothing is known, so nothing resolves.
	gap := cleanReport()
	gap.Containers, gap.Gaps = nil, []string{proto.GapWatchContainers}
	s.applyWatch(ctx, srv, state, gap, false)
	s.evaluateAlerts(ctx, srv, state)
	if len(openAlerts(t, s, srv.ID, AlertDefence)) != 1 {
		t.Fatal("a check that could not read containers resolved the stale socket")
	}
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	if open := openAlerts(t, s, srv.ID, AlertDefence); len(open) != 0 {
		t.Fatalf("a recreated container left %v", open)
	}
}

func TestAContainerThatCameAndWentIsReportedOncePerImage(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "gone")
	srv, state := watchServer(t, s, a, "one")
	at := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	report := func(gone ...proto.GoneContainer) proto.WatchReport {
		rep := cleanReport()
		rep.Events, rep.Gone, rep.ReadAt = true, gone, at
		return rep
	}
	// The first read seeds: a nightly backup job is not news.
	s.applyWatch(ctx, srv, state, report(proto.GoneContainer{Name: "backup_run", Image: "restic/restic:0.17"}), false)
	if n := openNotices(t, s, srv.ID, AlertRiskyContainer); len(n) != 0 {
		t.Fatalf("the first read opened %v", n)
	}
	_, _, known := s.loadWatch(ctx, srv.ID)
	if !known.GoneSeeded || !known.EventsThrough.Equal(at) {
		t.Fatalf("known %+v", known)
	}
	if args := watchArgs(proto.Capabilities(), time.Time{}, known.EventsThrough, at.Add(5*time.Minute)); !slices.Contains(args, "1796374440") {
		t.Errorf("events are not read from one check before the last read: %v", args)
	}

	s.applyWatch(ctx, srv, state, report(
		proto.GoneContainer{Name: "backup_run", Image: "restic/restic:0.18"},
		proto.GoneContainer{Name: "x", Image: "alpine:3"},
		// An image that also runs now is somebody's compose job.
		proto.GoneContainer{Name: "agent_run", Image: "portainer/agent:2.21"},
	), false)
	notices := openNotices(t, s, srv.ID, AlertRiskyContainer)
	if msg, ok := notices["gone alpine"]; len(notices) != 1 || !ok || !strings.Contains(msg, "does not say what it could reach") {
		t.Fatalf("notices %v", notices)
	}
	// A complete list without it does not resolve the notice, and a
	// second run of the same image is not a second notice.
	s.applyWatch(ctx, srv, state, report(proto.GoneContainer{Name: "y", Image: "alpine:3"}), false)
	if n := openNotices(t, s, srv.ID, AlertRiskyContainer); len(n) != 1 {
		t.Fatalf("after a second run: %v", n)
	}

	// A report without events judges nothing and seeds nothing.
	other, otherState := watchServer(t, s, a, "two")
	old := cleanReport()
	old.Gone = []proto.GoneContainer{{Name: "z", Image: "busybox"}}
	s.applyWatch(ctx, other, otherState, old, false)
	if _, _, k := s.loadWatch(ctx, other.ID); k.GoneSeeded {
		t.Error("a report that did not read events seeded the baseline")
	}
}

func TestTheCPUAlertNamesTheBusiestProcess(t *testing.T) {
	snap := proto.Status{CPUPercent: 97, TopProcess: &proto.TopProcess{PID: 60, Name: "xmrig", Parent: "node", CPUPercent: 91, AgeSeconds: 7200}}
	if got := cpuMessage(snap); got != "CPU is 97% busy. The busiest process is xmrig (PID 60, 91%, started by node, running for 2h0m0s)" {
		t.Errorf("message %q", got)
	}
	if got := cpuMessage(proto.Status{CPUPercent: 95}); got != "CPU is 95% busy" {
		t.Errorf("message %q", got)
	}
	rules := map[AlertKind]store.AlertRule{AlertCPU: {Enabled: true, Threshold: 90, ForMinutes: 10}}
	state := &store.ServerState{Status: "ok", Snapshot: store.MustJSON(snap), Reasons: store.JSON("[]")}
	conds := serverConditions(store.Server{Name: "one"}, state, rules)
	if len(conds) != 1 || conds[0].kind != AlertCPU || conds[0].severity != "warning" || !strings.Contains(conds[0].message, "xmrig") {
		t.Fatalf("conditions %+v", conds)
	}
	state.Snapshot = store.MustJSON(proto.Status{CPUPercent: 40})
	if conds := serverConditions(store.Server{Name: "one"}, state, rules); len(conds) != 0 {
		t.Fatalf("an idle server: %+v", conds)
	}
}

func TestASummaryThatCannotBeReadResolvesNothing(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "unreadable")
	srv, state := watchServer(t, s, a, "one")
	now := s.now()
	rep := cleanReport()
	rep.Containers[0].StaleSocket = true
	s.applyWatch(ctx, srv, state, rep, false)
	s.saveDefences(ctx, srv, summarizeDefences(DefenceSummary{}, defenceReport(), nil, now), now)
	s.evaluateAlerts(ctx, srv, state)
	before := len(openAlerts(t, s, srv.ID, AlertDefence))
	services := len(openAlerts(t, s, srv.ID, AlertRiskyService))
	if before != 5 {
		t.Fatalf("defence alerts %d", before)
	}
	// Both stored summaries are damaged. Nothing is known, so every
	// alert and every reboot blocker stays.
	if err := s.db.Exec(`UPDATE server_watches SET defences = '"damaged"', summary = '"damaged"' WHERE server_id = ?`, srv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.loadDefences(ctx, srv.ID); ok {
		t.Fatal("a damaged summary was read as an empty one")
	}
	s.evaluateAlerts(ctx, srv, state)
	if got := len(openAlerts(t, s, srv.ID, AlertDefence)); got != before {
		t.Fatalf("defence alerts %d, want %d", got, before)
	}
	if got := len(openAlerts(t, s, srv.ID, AlertRiskyService)); got != services {
		t.Fatalf("risky services %d, want %d", got, services)
	}
	// And the hourly check does not build on a summary it could not read.
	s.maybeDefences(ctx, srv, false)
	if _, _, ok := s.loadDefences(ctx, srv.ID); ok {
		t.Fatal("the damaged summary was overwritten")
	}
}
