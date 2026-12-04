package fleet

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// The fixtures below are the December 2026 intrusion: a Portainer agent
// published without a secret, a privileged container with the host disk
// mounted, a key added to root, root logins with that key, and a new
// systemd unit.

const (
	intruderKey = "SHA256:RkPsAKxRIPerzjpkwJKjfKciVXIvlPTlA1mvpSglCiU"
	ownerKey    = "SHA256:ownerownerownerownerownerownerownerownerowne"
)

func agentContainer(secret bool) proto.WatchContainer {
	c := proto.WatchContainer{
		ID: "bbbbbbbbbbbb", Name: "portainer_agent", Image: "portainer/agent:2.21", State: "running", Inspected: true,
		ComposeProject: "portainer", ComposeService: "agent", Ports: []string{"0.0.0.0:9001/tcp"},
		HostMounts: []string{"/var/run/docker.sock:/var/run/docker.sock"},
	}
	if secret {
		c.SecretEnv = []string{"AGENT_SECRET"}
	}
	return c
}

func rogueContainer(name string) proto.WatchContainer {
	return proto.WatchContainer{
		ID: "aaaaaaaaaaaa", Name: name, Image: "redis", State: "exited", Inspected: true,
		Privileged: true, HostNetwork: true, HostMounts: []string{"/:/host"},
	}
}

func cleanReport() proto.WatchReport {
	return proto.WatchReport{
		Revision: proto.WatchRevision, BootTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), DockerInstalled: true,
		SocketsCompared: true,
		Containers:      []proto.WatchContainer{agentContainer(false)},
		Listening: []proto.Listener{
			{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd", Exposure: "all"},
			{Proto: "tcp", Address: "0.0.0.0", Port: 9001, Process: "docker-proxy", Exposure: "all", Container: "portainer_agent"},
		},
		Logins:  []proto.SSHLogin{},
		Keys:    []proto.WatchKey{{User: "root", Fingerprint: ownerKey}},
		Startup: []proto.StartupItem{{Path: "/etc/crontab", Sum: "sha256:aa"}, {Path: "/etc/systemd/system/app.service", Sum: "sha256:bb"}},
		Gaps:    []string{},
	}
}

func TestServiceFindings(t *testing.T) {
	rep := cleanReport()
	rep.Containers = append(rep.Containers,
		proto.WatchContainer{Name: "cache", Image: "docker.io/library/redis:7", State: "running", Inspected: true},
		proto.WatchContainer{Name: "db", Image: "postgres:17", State: "running", Inspected: true})
	rep.Listening = append(rep.Listening,
		proto.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "docker-proxy", Exposure: "all", Container: "cache"},
		proto.Listener{Proto: "tcp", Address: "10.0.0.5", Port: 5432, Process: "docker-proxy", Exposure: "other", Container: "db"},
		proto.Listener{Proto: "tcp6", Address: "::", Port: 2375, Process: "dockerd", Exposure: "all"},
		proto.Listener{Proto: "tcp", Address: "203.0.113.9", Port: 27017, Process: "mongod", Exposure: "other"},
		proto.Listener{Proto: "tcp", Address: "100.90.1.2", Port: 11211, Process: "memcached", Exposure: "other"})
	got := map[string]string{}
	for _, f := range serviceFindings(rep) {
		got[f.Subject] = f.Severity
	}
	want := map[string]string{
		"portainer-agent portainer_agent no-secret": "critical",
		"docker-api 2375/tcp":                       "critical",
		"service cache 6379/tcp":                    "warning",
		"service mongod 27017/tcp":                  "warning",
	}
	if len(got) != len(want) {
		t.Fatalf("findings %v, want %v (a private or tailnet address is not a finding)", got, want)
	}
	for subject, sev := range want {
		if got[subject] != sev {
			t.Errorf("%s: severity %q, want %q", subject, got[subject], sev)
		}
	}

	withSecret := cleanReport()
	withSecret.Containers = []proto.WatchContainer{agentContainer(true)}
	if fs := serviceFindings(withSecret); len(fs) != 1 || fs[0].Severity != "warning" {
		t.Errorf("agent with a secret: %+v, want one warning", fs)
	}
	local := cleanReport()
	c := agentContainer(false)
	c.Ports = []string{"127.0.0.1:9001/tcp"}
	local.Containers = []proto.WatchContainer{c}
	if fs := serviceFindings(local); len(fs) != 0 {
		t.Errorf("agent on loopback: %+v, want none", fs)
	}
}

func TestImageRepo(t *testing.T) {
	for in, want := range map[string]string{
		"redis": "redis", "redis:7": "redis", "docker.io/library/redis:7": "redis", "portainer/agent:2.21": "portainer/agent",
		"ghcr.io/portainer/agent@sha256:abc": "portainer/agent", "localhost:5000/team/app:1": "team/app", "Postgres:17": "postgres",
	} {
		if got := imageRepo(in); got != want {
			t.Errorf("imageRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRiskyContainers(t *testing.T) {
	got := riskyContainers([]proto.WatchContainer{
		rogueContainer("distracted_morse"), agentContainer(false),
		{Name: "web", Image: "nginx", State: "running", Inspected: true},
		{Name: "metrics", Image: "node-exporter", State: "running", Inspected: true, HostNetwork: true, HostMounts: []string{"/proc:/host/proc:ro"}},
		{Name: "unknown", Image: "x", State: "running", Privileged: true},
	})
	sev := map[string]string{}
	for _, c := range got {
		sev[c.Name] = c.Severity
	}
	if len(sev) != 3 || sev["distracted_morse"] != "critical" || sev["portainer_agent"] != "critical" || sev["metrics"] != "warning" {
		t.Fatalf("risky containers %v", sev)
	}
	changed := rogueContainer("distracted_morse")
	changed.HostMounts = nil
	if a, b := riskyContainers([]proto.WatchContainer{rogueContainer("distracted_morse")})[0], riskyContainers([]proto.WatchContainer{changed})[0]; a.Identity == b.Identity {
		t.Error("a container whose settings changed kept its identity, so the change would send no notice")
	}
}

func TestWatchDiffersFromExposure(t *testing.T) {
	ex := Exposure{Ready: true, BaselineSeeded: true, BaselinePorts: []string{"22/tcp", "9001/tcp"}, BaselineKeys: []string{ownerKey + " root"}, BaselineBindsSeeded: true}
	rep := cleanReport()
	if watchDiffersFromExposure(ex, rep) {
		t.Fatal("an unchanged server asks for a full report")
	}
	withKey := cleanReport()
	withKey.Keys = append(withKey.Keys, proto.WatchKey{User: "root", Fingerprint: intruderKey})
	if !watchDiffersFromExposure(ex, withKey) {
		t.Error("a new key on root does not ask for a full report")
	}
	withPort := cleanReport()
	withPort.Listening = append(withPort.Listening, proto.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 8443, Exposure: "all"})
	if !watchDiffersFromExposure(ex, withPort) {
		t.Error("a new public socket does not ask for a full report")
	}
	withKey.Gaps = []string{proto.GapWatchKeys}
	if watchDiffersFromExposure(ex, withKey) {
		t.Error("a partial key read asks for a full report")
	}
	if watchDiffersFromExposure(Exposure{}, withPort) {
		t.Error("a server with no exposure baseline asks for a full report")
	}
}

func TestLoginWindow(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for through, want := range map[time.Time]int{
		{}:                                      15,
		now.Add(-2 * time.Minute):               15,
		now.Add(-40 * time.Minute):              43,
		now.Add(-72 * time.Hour):                24 * 60,
		now.Add(10 * time.Minute):               15,
		now.Add(-23*time.Hour - 59*time.Minute): 24 * 60,
	} {
		if got := loginWindow(through, now); got != want {
			t.Errorf("loginWindow(%v) = %d, want %d", through, got, want)
		}
	}
}

// watchServer adds a server whose exposure report is ready and complete,
// so its key files count as the whole list.
func watchServer(t *testing.T, s *Service, a Actor, name string) (store.Server, *store.ServerState) {
	t.Helper()
	srv := addTestServer(t, s, a, nil, name)
	now := s.now()
	state := &store.ServerState{
		ServerID: srv.ID, Status: "ok", Reasons: store.JSON("[]"), Snapshot: store.MustJSON(proto.Status{}), LastSeenAt: &now,
		Exposure: store.MustJSON(Exposure{Ready: true, CheckedAt: now, BaselineSeeded: true, BaselinePorts: []string{"22/tcp", "9001/tcp"}, BaselineKeys: []string{ownerKey + " root"}}),
	}
	if err := s.db.Omit("Server").Create(state).Error; err != nil {
		t.Fatal(err)
	}
	return srv, state
}

func openNotices(t *testing.T, s *Service, serverID int64, kind AlertKind) map[string]string {
	t.Helper()
	var rows []store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ? AND state <> ?", serverID, string(kind), "resolved").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Subject] = r.Message
	}
	return out
}

func TestWatchReplaysTheIntrusion(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "watch")
	srv, state := watchServer(t, s, a, "tserver")

	// Before the attack: the agent is already published with no secret.
	// The first check seeds containers, keys, and startup files quietly,
	// but the standing risk is reported at once.
	if force := s.applyWatch(ctx, srv, state, cleanReport(), false); force {
		t.Error("the first check of an unchanged server asked for a full report")
	}
	for _, kind := range []AlertKind{AlertRiskyContainer, AlertStartupItem, AlertUnknownLogin} {
		if n := openNotices(t, s, srv.ID, kind); len(n) != 0 {
			t.Fatalf("the first check opened %s notices: %v", kind, n)
		}
	}
	s.evaluateAlerts(ctx, srv, state)
	services := openNotices(t, s, srv.ID, AlertRiskyService)
	if msg := services["portainer-agent portainer_agent no-secret"]; !strings.Contains(msg, "no AGENT_SECRET") {
		t.Fatalf("the exposed agent was not reported before the attack: %v", services)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 {
		t.Fatalf("reboot blockers %v, want the exposed agent", why)
	}

	// 19:33: the rogue container wrote a key to root. Five minutes later
	// the watch sees both.
	now = now.Add(5 * time.Minute)
	rep := cleanReport()
	rep.Containers = append(rep.Containers, rogueContainer("distracted_morse"))
	rep.Keys = append(rep.Keys, proto.WatchKey{User: "root", Fingerprint: intruderKey})
	if force := s.applyWatch(ctx, srv, state, rep, false); !force {
		t.Error("a new key on root did not ask for the full report at once")
	}
	containers := openNotices(t, s, srv.ID, AlertRiskyContainer)
	if len(containers) != 1 {
		t.Fatalf("container notices %v, want one for the rogue container", containers)
	}
	for _, msg := range containers {
		for _, want := range []string{"distracted_morse", "privileged", "mounts /:/host", "not part of a compose project"} {
			if !strings.Contains(msg, want) {
				t.Errorf("container notice %q does not say %q", msg, want)
			}
		}
	}

	// 19:52: root logs in with that key, then the intruder installs a
	// remote-control agent as a systemd unit.
	now = now.Add(5 * time.Minute)
	rep.Logins = []proto.SSHLogin{
		{At: now.Add(-2 * time.Minute), User: "root", From: "14.161.27.56", Method: "publickey", Fingerprint: intruderKey},
		{At: now.Add(-1 * time.Minute), User: "root", From: "14.161.27.56", Method: "publickey", Fingerprint: intruderKey},
	}
	rep.Startup = append(rep.Startup,
		proto.StartupItem{Path: "/etc/systemd/system/nezha-agent.service", Sum: "sha256:cc"},
		proto.StartupItem{Path: "/usr/local/bin/nezha-agent", Sum: "size:9000000:1796300000"})
	s.applyWatch(ctx, srv, state, rep, false)
	logins := openNotices(t, s, srv.ID, AlertUnknownLogin)
	if msg := logins["login root "+intruderKey]; !strings.Contains(msg, "14.161.27.56") || !strings.Contains(msg, "added in the last 72 hours") {
		t.Fatalf("login notices %v, want one naming the address and the new key", logins)
	}
	startup := openNotices(t, s, srv.ID, AlertStartupItem)
	if len(startup) != 2 || !strings.Contains(startup["/etc/systemd/system/nezha-agent.service"], "new startup file") {
		t.Fatalf("startup notices %v, want the unit and the program", startup)
	}
	var alerts int64
	if err := s.db.Model(&store.Alert{}).Where("server_id = ? AND kind IN ?", srv.ID, []string{string(AlertRiskyContainer), string(AlertUnknownLogin), string(AlertStartupItem)}).Count(&alerts).Error; err != nil || alerts != 4 {
		t.Fatalf("alert history rows %d %v, want 4", alerts, err)
	}

	// The same report again sends nothing new: 57 logins are one notice.
	now = now.Add(5 * time.Minute)
	rep.Logins = append(rep.Logins, proto.SSHLogin{At: now.Add(-time.Minute), User: "root", From: "14.161.27.56", Method: "publickey", Fingerprint: intruderKey})
	s.applyWatch(ctx, srv, state, rep, false)
	if err := s.db.Model(&store.Alert{}).Where("server_id = ? AND kind IN ?", srv.ID, []string{string(AlertRiskyContainer), string(AlertUnknownLogin), string(AlertStartupItem)}).Count(&alerts).Error; err != nil || alerts != 4 {
		t.Fatalf("a repeat check added alert rows: %d %v", alerts, err)
	}

	// Cleanup: the key, container, and unit are removed and the agent gets
	// a secret and a private bind. A complete check resolves what is gone.
	now = now.Add(5 * time.Minute)
	fixed := cleanReport()
	agent := agentContainer(true)
	agent.Ports = []string{"10.0.0.4:9001/tcp"}
	fixed.Containers = []proto.WatchContainer{agent}
	fixed.Listening = []proto.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd", Exposure: "all"}}
	s.applyWatch(ctx, srv, state, fixed, false)
	s.evaluateAlerts(ctx, srv, state)
	for _, kind := range []AlertKind{AlertRiskyContainer, AlertStartupItem, AlertRiskyService} {
		if n := openNotices(t, s, srv.ID, kind); len(n) != 0 {
			t.Errorf("%s notices stayed open after the cleanup: %v", kind, n)
		}
	}
	if n := openNotices(t, s, srv.ID, AlertUnknownLogin); len(n) != 1 {
		t.Errorf("the login notice closed on its own: %v. Only a person closes it", n)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 0 {
		t.Errorf("reboot still blocked after the fix: %v", why)
	}
}

func TestWatchJudgesLogins(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "logins")
	srv, state := watchServer(t, s, a, "code")
	s.applyWatch(ctx, srv, state, cleanReport(), false)

	now = now.Add(5 * time.Minute)
	rep := cleanReport()
	rep.Logins = []proto.SSHLogin{
		{At: now.Add(-4 * time.Minute), User: "root", From: "198.51.100.1", Method: "publickey", Fingerprint: ownerKey},
		{At: now.Add(-3 * time.Minute), User: "root", From: "113.177.121.34", Method: "publickey", Fingerprint: intruderKey},
		{At: now.Add(-2 * time.Minute), User: "root", From: "203.0.113.7", Method: "password"},
		{At: now.Add(-2 * time.Minute), User: "deploy", From: "203.0.113.7", Method: "password"},
		{At: now.Add(-1 * time.Minute), User: "ops", From: "203.0.113.8", Method: "publickey", Fingerprint: "SHA256:cert", Certificate: true},
	}
	s.applyWatch(ctx, srv, state, rep, false)
	got := openNotices(t, s, srv.ID, AlertUnknownLogin)
	if len(got) != 2 {
		t.Fatalf("login notices %v, want the unknown key and the root password login", got)
	}
	if !strings.Contains(got["login root "+intruderKey], "in none of that login's key files") {
		t.Errorf("a key added, used, and removed between checks was not called out: %v", got)
	}
	if !strings.Contains(got["login root password"], "not a key") {
		t.Errorf("root password login: %v", got)
	}

	// A person reviews it. The same key from the same address stays
	// reviewed; from a new address it opens again.
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND subject = ?", srv.ID, "login root "+intruderKey).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcknowledgeIncident(ctx, a, row.ID, "checked"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute)
	rep.Logins = []proto.SSHLogin{{At: now.Add(-time.Minute), User: "root", From: "113.177.121.34", Method: "publickey", Fingerprint: intruderKey}}
	s.applyWatch(ctx, srv, state, rep, false)
	if incidentState(t, s, a, row.ID).State != "acknowledged" {
		t.Error("a repeat login from the same address reopened a reviewed notice")
	}
	now = now.Add(5 * time.Minute)
	rep.Logins = []proto.SSHLogin{{At: now.Add(-time.Minute), User: "root", From: "161.97.185.99", Method: "publickey", Fingerprint: intruderKey}}
	s.applyWatch(ctx, srv, state, rep, false)
	if incidentState(t, s, a, row.ID).State != "open" {
		t.Error("the same key from a new address did not reopen the notice")
	}
	if _, err := s.SnoozeIncident(ctx, a, row.ID, now.Add(time.Hour), "later"); err == nil {
		t.Error("a login notice was snoozed")
	}
}

func TestWatchDoesNotGuessFromPartialReads(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "partial")
	srv, state := watchServer(t, s, a, "media")

	// A first read with gaps seeds nothing, so the next complete read is
	// the seed and still sends nothing.
	gappy := cleanReport()
	gappy.Gaps = []string{proto.GapWatchContainers, proto.GapWatchSockets, proto.GapWatchStartup, proto.GapWatchKeys}
	gappy.Containers, gappy.Startup, gappy.Keys = nil, nil, nil
	s.applyWatch(ctx, srv, state, gappy, false)
	now = now.Add(5 * time.Minute)
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	for _, kind := range []AlertKind{AlertRiskyContainer, AlertStartupItem, AlertUnknownLogin} {
		if n := openNotices(t, s, srv.ID, kind); len(n) != 0 {
			t.Fatalf("the first complete read after a partial one opened %s notices: %v", kind, n)
		}
	}
	s.evaluateAlerts(ctx, srv, state)
	if n := openNotices(t, s, srv.ID, AlertRiskyService); len(n) != 1 {
		t.Fatalf("service notices %v, want the agent", n)
	}

	// Docker stops answering. The finding stays open, and the login made
	// meanwhile is judged once the key files can be read again.
	now = now.Add(5 * time.Minute)
	blind := cleanReport()
	blind.Gaps = []string{proto.GapWatchContainers, proto.GapWatchSockets, proto.GapWatchKeys}
	blind.Containers, blind.Listening, blind.Keys = nil, nil, nil
	login := proto.SSHLogin{At: now.Add(-time.Minute), User: "root", From: "14.161.27.56", Method: "publickey", Fingerprint: intruderKey}
	blind.Logins = []proto.SSHLogin{login}
	s.applyWatch(ctx, srv, state, blind, false)
	s.evaluateAlerts(ctx, srv, state)
	if n := openNotices(t, s, srv.ID, AlertRiskyService); len(n) != 1 {
		t.Fatalf("a read that could not see containers resolved the finding: %v", n)
	}
	if n := openNotices(t, s, srv.ID, AlertUnknownLogin); len(n) != 0 {
		t.Fatalf("a login was judged without the key files: %v", n)
	}
	now = now.Add(5 * time.Minute)
	back := cleanReport()
	back.Logins = []proto.SSHLogin{login}
	s.applyWatch(ctx, srv, state, back, false)
	if n := openNotices(t, s, srv.ID, AlertUnknownLogin); len(n) != 1 {
		t.Fatalf("the login made during the partial read was never judged: %v", n)
	}

	// An old helper is not ready. Nothing is resolved and nothing is clean.
	now = now.Add(5 * time.Minute)
	s.applyWatch(ctx, srv, state, proto.WatchReport{}, false)
	sum, ok := s.watchSummary(ctx, srv.ID)
	if !ok || sum.Ready || !slices.Contains(sum.Gaps, "helper") || len(sum.Findings) != 1 {
		t.Fatalf("summary after an old helper answered: %+v", sum)
	}
	s.evaluateAlerts(ctx, srv, state)
	if n := openNotices(t, s, srv.ID, AlertRiskyService); len(n) != 1 {
		t.Fatalf("an unready check resolved the finding: %v", n)
	}

	// A stale summary resolves nothing either.
	now = now.Add(2 * time.Hour)
	s.evaluateAlerts(ctx, srv, state)
	if n := openNotices(t, s, srv.ID, AlertRiskyService); len(n) != 1 {
		t.Fatalf("a stale check resolved the finding: %v", n)
	}
}

func TestAcceptedRiskLetsARebootThrough(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "gate")
	srv, state := watchServer(t, s, a, "one")
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 || !strings.Contains(rebootRefusal(why), "AGENT_SECRET") {
		t.Fatalf("blockers %v", why)
	}
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ?", srv.ID, string(AlertRiskyService)).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptIncident(ctx, a, row.ID, s.now().Add(24*time.Hour), "port 9001 is closed in the cloud security list"); err != nil {
		t.Fatal(err)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 0 {
		t.Fatalf("an accepted risk still blocks the reboot: %v", why)
	}
	other, otherState := watchServer(t, s, a, "two")
	rep := cleanReport()
	rep.Containers = []proto.WatchContainer{agentContainer(true)}
	s.applyWatch(ctx, other, otherState, rep, false)
	s.evaluateAlerts(ctx, other, otherState)
	if why := s.rebootBlockers(ctx, other); len(why) != 0 {
		t.Fatalf("a warning blocks a reboot: %v", why)
	}
}

func TestStartupChangesDuringAnUpdateRunAreQuiet(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "quiet")
	srv, _ := watchServer(t, s, a, "upd")
	rules, err := s.rules(ctx, a.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	known := watchKnown{}
	if notes := s.noteStartup(ctx, srv, rules[AlertStartupItem], &known, cleanReport()); len(notes) != 0 || !known.StartupSeeded {
		t.Fatalf("the first read sent notes %v or did not seed", notes)
	}
	started := s.now()
	run := store.Run{AccountID: a.AccountID, Kind: string(RunUpdate), Status: "running", Trigger: "manual", Options: store.JSON("{}"), StartedAt: started}
	if err := s.db.Omit("Account", "Group", "Servers").Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Omit("Run", "Server").Create(&store.RunServer{RunID: run.ID, ServerID: srv.ID, Status: "running", Detail: store.JSON("{}"), StartedAt: &started}).Error; err != nil {
		t.Fatal(err)
	}
	rep := cleanReport()
	rep.Startup = append(rep.Startup, proto.StartupItem{Path: "/etc/cron.d/new-package", Sum: "sha256:dd"})
	rep.Startup[0].Sum = "sha256:changed"
	notes := s.noteStartup(ctx, srv, rules[AlertStartupItem], &known, rep)
	if len(notes) != 2 || !notes[0].quiet || !notes[1].quiet {
		t.Fatalf("notes %+v, want two quiet ones", notes)
	}
	got := openNotices(t, s, srv.ID, AlertStartupItem)
	if !strings.Contains(got["/etc/cron.d/new-package"], "during an esa update run") || !strings.Contains(got["/etc/crontab"], "startup file changed") {
		t.Fatalf("notices %v", got)
	}

	// With the rule off nothing is opened, and the files still become known.
	rule := rules[AlertStartupItem]
	rule.Enabled = false
	rep.Startup = append(rep.Startup, proto.StartupItem{Path: "/etc/rc.local", Sum: "sha256:ee"})
	if notes := s.noteStartup(ctx, srv, rule, &known, rep); len(notes) != 0 || known.Startup["/etc/rc.local"] == "" {
		t.Fatalf("a disabled rule sent %v or did not record the file", notes)
	}
}

func TestSwarmPortsAreNotTheDockerAPI(t *testing.T) {
	rep := cleanReport()
	rep.Containers = nil
	rep.Listening = []proto.Listener{
		{Proto: "tcp6", Address: "::", Port: 2377, Process: "dockerd", Exposure: "all"},
		{Proto: "tcp6", Address: "::", Port: 7946, Process: "dockerd", Exposure: "all"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 2376, Process: "dockerd", Exposure: "all"},
	}
	fs := serviceFindings(rep)
	if len(fs) != 1 || fs[0].Subject != "docker-api 2376/tcp" || fs[0].Severity != "warning" {
		t.Fatalf("findings %+v, want one warning for 2376: a swarm node must stay rebootable", fs)
	}
}

func TestContainerIdentityIgnoresAMadeUpName(t *testing.T) {
	a := riskyContainers([]proto.WatchContainer{rogueContainer("distracted_morse")})[0]
	b := riskyContainers([]proto.WatchContainer{rogueContainer("happy_turing")})[0]
	if a.Identity != b.Identity {
		t.Errorf("the same container under a new made-up name is a new finding: %q, %q", a.Identity, b.Identity)
	}
	task1, task2 := rogueContainer("build.1.abc"), rogueContainer("build.1.def")
	task1.SwarmService, task2.SwarmService = "build", "build"
	if x, y := riskyContainers([]proto.WatchContainer{task1})[0], riskyContainers([]proto.WatchContainer{task2})[0]; x.Identity != y.Identity || x.Identity == a.Identity {
		t.Errorf("swarm task identities %q, %q", x.Identity, y.Identity)
	}
	disk := proto.WatchContainer{Name: "d", Image: "alpine", State: "running", Inspected: true, Devices: []string{"/dev/sda"}}
	if got := riskyContainers([]proto.WatchContainer{disk}); len(got) != 1 || got[0].Severity != "critical" {
		t.Errorf("a container with the host disk as a device: %+v", got)
	}
}

func TestABrokenKeyFileDoesNotHideOtherLogins(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "blind")
	srv, state := watchServer(t, s, a, "code")
	first := cleanReport()
	first.ReadAt = now
	s.applyWatch(ctx, srv, state, first, false)

	// deploy's key file has a line that does not parse. Root's files were
	// read, so root's logins are still judged.
	now = now.Add(5 * time.Minute)
	rep := cleanReport()
	rep.ReadAt = now
	rep.Gaps = []string{proto.GapWatchKeys}
	rep.KeyGapUsers = []string{"deploy"}
	deployLogin := proto.SSHLogin{At: now.Add(-3 * time.Minute), User: "deploy", From: "203.0.113.9", Method: "publickey", Fingerprint: intruderKey}
	rep.Logins = []proto.SSHLogin{
		deployLogin,
		{At: now.Add(-2 * time.Minute), User: "root", From: "113.177.121.34", Method: "publickey", Fingerprint: intruderKey},
		{At: now.Add(-1 * time.Minute), User: "root", From: "203.0.113.7", Method: "password"},
	}
	s.applyWatch(ctx, srv, state, rep, false)
	got := openNotices(t, s, srv.ID, AlertUnknownLogin)
	if len(got) != 2 || got["login root "+intruderKey] == "" || got["login root password"] == "" {
		t.Fatalf("login notices %v, want root's two and nothing guessed for deploy", got)
	}
	_, _, known := s.loadWatch(ctx, srv.ID)
	if !known.LoginsThrough.Before(deployLogin.At) {
		t.Fatalf("the journal will not be read again from deploy's login: through %v", known.LoginsThrough)
	}

	// The file is fixed. deploy's login is judged now.
	now = now.Add(5 * time.Minute)
	rep.ReadAt, rep.Gaps, rep.KeyGapUsers = now, []string{}, nil
	s.applyWatch(ctx, srv, state, rep, false)
	if got := openNotices(t, s, srv.ID, AlertUnknownLogin); got["login deploy "+intruderKey] == "" {
		t.Fatalf("deploy's login was never judged: %v", got)
	}
	_, _, known = s.loadWatch(ctx, srv.ID)
	if want := now.Add(-2 * time.Second); !known.LoginsThrough.Equal(want) {
		t.Errorf("through %v, want %v: a quiet server must not be asked for a day of journal", known.LoginsThrough, want)
	}
	if w := loginWindow(known.LoginsThrough, now.Add(5*time.Minute)); w != 15 {
		t.Errorf("next window %d minutes", w)
	}
}

func TestAClockStepIsNotAReboot(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "clock")
	srv, state := watchServer(t, s, a, "code")
	rep := cleanReport()
	s.applyWatch(ctx, srv, state, rep, false)
	rep.BootTime = rep.BootTime.Add(2 * time.Second)
	if s.applyWatch(ctx, srv, state, rep, false) {
		t.Error("a boot time two seconds off forced the exposure report")
	}
	rep.BootTime = rep.BootTime.Add(time.Hour)
	if !s.applyWatch(ctx, srv, state, rep, false) {
		t.Error("a reboot did not force the exposure report")
	}
}

func TestComposeFindingsAlertOnlyOnWhatHandsOverTheHost(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "compose")
	srv, state := watchServer(t, s, a, "code")
	const file = "/opt/stack/compose.yaml"
	rep := cleanReport()
	rep.Containers, rep.Listening = nil, nil
	rep.ComposeFiles = 1
	rep.Compose = []proto.ComposeIssue{
		{File: file, Service: "build", Image: "docker:dind", Code: proto.ComposePrivileged, Deployed: true},
		{File: file, Service: "proxy", Image: "traefik:v3", Code: proto.ComposeSocket, Detail: "/var/run/docker.sock:/var/run/docker.sock:ro", Deployed: true},
		{File: file, Service: "cache", Image: "redis:7", Code: proto.ComposeOpenPort, Detail: "6379/tcp"},
		{File: file, Service: "web", Image: "nginx", Code: proto.ComposeOpenPort, Detail: "443/tcp", Deployed: true},
		{File: file, Service: "db", Image: "postgres", Code: proto.ComposeInlineSecret, Detail: "POSTGRES_PASSWORD", Deployed: true},
	}
	s.applyWatch(ctx, srv, state, rep, false)
	sum, _ := s.watchSummary(ctx, srv.ID)
	if len(sum.Compose) != 4 || sum.Compose[0].Severity != "critical" || !sum.ComposeRead {
		t.Fatalf("compose findings %+v, want four with the privileged one first (a web port is not a finding)", sum.Compose)
	}
	conds := watchConditions(srv.Name, sum, store.AlertRule{Enabled: true})
	if len(conds) != 1 || !strings.Contains(conds[0].message, "service build runs privileged") {
		t.Fatalf("alert conditions %+v, want only the privileged service", conds)
	}
	if !strings.Contains(sum.Compose[1].Message+sum.Compose[2].Message+sum.Compose[3].Message, "No container runs from this file now") {
		t.Error("an idle file was not marked")
	}

	// A file that could not be read keeps the last findings, and nothing
	// may resolve.
	now = now.Add(5 * time.Minute)
	gap := cleanReport()
	gap.Containers, gap.Listening = nil, nil
	gap.Gaps = []string{proto.GapWatchCompose}
	s.applyWatch(ctx, srv, state, gap, false)
	sum, _ = s.watchSummary(ctx, srv.ID)
	if len(sum.Compose) != 4 || sum.ComposeRead || sum.servicesObserved(now) {
		t.Fatalf("after a gap: %d findings, read %v", len(sum.Compose), sum.ComposeRead)
	}
}

func TestAComposeFindingDoesNotBlockAReboot(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "composeboot")
	srv, state := watchServer(t, s, a, "code")
	rep := cleanReport()
	rep.Containers, rep.Listening = nil, nil
	rep.Compose = []proto.ComposeIssue{{File: "/opt/x.yml", Service: "build", Code: proto.ComposePrivileged, Deployed: true}}
	s.applyWatch(ctx, srv, state, rep, false)
	s.evaluateAlerts(ctx, srv, state)
	if got := openNotices(t, s, srv.ID, AlertRiskyService); len(got) != 1 {
		t.Fatalf("notices %v, want one for the privileged service", got)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 0 {
		t.Errorf("a compose file finding blocked a reboot: %v", why)
	}
}

func TestAnAcceptedWarningDoesNotCoverALostSecret(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "lostsecret")
	srv, state := watchServer(t, s, a, "one")
	rep := cleanReport()
	rep.Containers = []proto.WatchContainer{agentContainer(true)}
	s.applyWatch(ctx, srv, state, rep, false)
	s.evaluateAlerts(ctx, srv, state)
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ?", srv.ID, string(AlertRiskyService)).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptIncident(ctx, a, row.ID, s.now().Add(24*time.Hour), "limited to the Portainer host upstream"); err != nil {
		t.Fatal(err)
	}
	// The secret is removed. The accepted warning must not let a reboot through.
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 || !strings.Contains(why[0], "no AGENT_SECRET") {
		t.Fatalf("blockers %v, want the agent without a secret", why)
	}
}

func TestACutLoginListIsReadOnFromWhereItStopped(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "cut")
	srv, state := watchServer(t, s, a, "busy")
	first := cleanReport()
	first.ReadAt = now
	s.applyWatch(ctx, srv, state, first, false)

	now = now.Add(5 * time.Minute)
	rep := cleanReport()
	rep.ReadAt, rep.LoginsCut = now, true
	last := now.Add(-3 * time.Minute)
	rep.Logins = []proto.SSHLogin{
		{At: now.Add(-4 * time.Minute), User: "root", From: "198.51.100.1", Method: "publickey", Fingerprint: ownerKey},
		{At: last, User: "root", From: "198.51.100.1", Method: "publickey", Fingerprint: ownerKey},
	}
	s.applyWatch(ctx, srv, state, rep, false)
	_, sum, known := s.loadWatch(ctx, srv.ID)
	if !known.LoginsThrough.Before(last) || known.LoginsThrough.Before(last.Add(-2*time.Second)) {
		t.Fatalf("through %v, want just before the last login returned (%v), not the time of the report", known.LoginsThrough, last)
	}
	if hasGap(sum.Gaps, proto.GapWatchLogins) {
		t.Error("a cut list that moved the cursor forward was reported as a gap")
	}
	// The rest arrives next time, with the login that was cut off.
	now = now.Add(5 * time.Minute)
	rest := cleanReport()
	rest.ReadAt = now
	rest.Logins = []proto.SSHLogin{
		{At: last, User: "root", From: "198.51.100.1", Method: "publickey", Fingerprint: ownerKey},
		{At: last.Add(time.Minute), User: "root", From: "203.0.113.7", Method: "password"},
	}
	s.applyWatch(ctx, srv, state, rest, false)
	if got := openNotices(t, s, srv.ID, AlertUnknownLogin); got["login root password"] == "" {
		t.Fatalf("the login after the cut was never judged: %v", got)
	}
}

func TestAPendingCriticalFindingBlocksAReboot(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	a := signIn(t, s, "pending")
	srv, state := watchServer(t, s, a, "one")
	// The owner asked for a 30 minute delay before this rule notifies.
	if _, err := s.rules(ctx, srv.AccountID); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Model(&store.AlertRule{}).Where("account_id = ? AND kind = ?", srv.AccountID, string(AlertRiskyService)).Update("for_minutes", 30).Error; err != nil {
		t.Fatal(err)
	}
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	var al store.Alert
	if err := s.db.Where("server_id = ? AND kind = ?", srv.ID, string(AlertRiskyService)).Take(&al).Error; err != nil {
		t.Fatal(err)
	}
	if al.FiredAt != nil {
		t.Fatal("the alert fired at once, so this test does not cover the delay")
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 {
		t.Fatalf("blockers %v: a finding inside its notification delay let a reboot through", why)
	} // The notice is there to accept before the alert fires, and firing
	// later does not reopen it.
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ?", srv.ID, string(AlertRiskyService)).Take(&row).Error; err != nil {
		t.Fatalf("no notice to accept while the alert is pending: %v", err)
	}
	if _, err := s.AcceptIncident(ctx, a, row.ID, s.now().Add(24*time.Hour), "closed in the cloud firewall"); err != nil {
		t.Fatal(err)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 0 {
		t.Fatalf("an accepted risk still blocks: %v", why)
	}
	base := s.now()
	s.now = func() time.Time { return base.Add(31 * time.Minute) }
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	if incidentState(t, s, a, row.ID).State != "accepted" {
		t.Error("the alert firing after its delay undid the accepted risk")
	}
}

func TestWatchArgsSendTheCursorOnlyToAHelperThatTakesIt(t *testing.T) {
	through := time.Unix(1796300000, 0)
	old := watchArgs([]string{"watch"}, through, time.Time{}, through.Add(time.Minute))
	if slices.Contains(old, "--logins-after") {
		t.Errorf("an older helper was sent a flag it refuses: %v", old)
	}
	cur := watchArgs(proto.Capabilities(), through, time.Time{}, through.Add(time.Minute))
	if !slices.Contains(cur, "--logins-after") || !slices.Contains(cur, "1796300000") || !slices.Contains(cur, "--events-since") {
		t.Errorf("args %v", cur)
	}
}

func TestAKeyAddedUsedAndRemovedIsStillARecentKey(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "addremove")
	srv, state := watchServer(t, s, a, "code")
	first := cleanReport()
	first.ReadAt = now
	s.applyWatch(ctx, srv, state, first, false)

	// The watch sees the new key, and the exposure report records it.
	now = now.Add(5 * time.Minute)
	added := cleanReport()
	added.ReadAt = now
	added.Keys = append(added.Keys, proto.WatchKey{User: "root", Fingerprint: intruderKey})
	s.applyWatch(ctx, srv, state, added, false)
	row := store.KeyOccurrence{AccountID: srv.AccountID, ServerID: srv.ID, User: "root", Fingerprint: intruderKey, KeyType: "ssh-ed25519", ObservedAt: now}
	if err := s.db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}

	// Before the next check the key is used and removed again.
	now = now.Add(5 * time.Minute)
	gone := cleanReport()
	gone.ReadAt = now
	gone.Logins = []proto.SSHLogin{{At: now.Add(-2 * time.Minute), User: "root", From: "113.177.121.34", Method: "publickey", Fingerprint: intruderKey}}
	s.applyWatch(ctx, srv, state, gone, false)
	if got := openNotices(t, s, srv.ID, AlertUnknownLogin); !strings.Contains(got["login root "+intruderKey], "added in the last 72 hours") {
		t.Fatalf("the login with a key that was added and removed again sent no notice: %v", got)
	}
}

func TestAFailedCheckIsNotShownAsCurrent(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 5, 0, 0, time.UTC)
	prev := WatchSummary{CheckedAt: now.Add(-5 * time.Minute), Ready: true, ServicesRead: true, ComposeRead: true, Gaps: []string{},
		Findings: []WatchFinding{{Subject: "docker-api 2375/tcp", Severity: "critical", Message: "m"}}}
	got := watchFailed(prev, now)
	if got.ServicesRead || got.ComposeRead || got.servicesObserved(now) || !hasGap(got.Gaps, gapWatchFailed) {
		t.Fatalf("after a failed check: %+v", got)
	}
	if len(got.Findings) != 1 || !got.CheckedAt.Equal(prev.CheckedAt) {
		t.Error("a failed check dropped the last findings")
	}
	if again := watchFailed(got, now); len(again.Gaps) != 1 {
		t.Errorf("gaps %v", again.Gaps)
	}
}

func TestAnExpiredAcceptanceBlocksARebootAgain(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "expired")
	srv, state := watchServer(t, s, a, "one")
	s.applyWatch(ctx, srv, state, cleanReport(), false)
	s.evaluateAlerts(ctx, srv, state)
	var row store.SecurityIncident
	if err := s.db.Where("server_id = ? AND kind = ?", srv.ID, string(AlertRiskyService)).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptIncident(ctx, a, row.ID, now.Add(time.Hour), "closed upstream for now"); err != nil {
		t.Fatal(err)
	}
	if why := s.rebootBlockers(ctx, srv); len(why) != 0 {
		t.Fatalf("blockers %v", why)
	}
	// The acceptance runs out. Nothing has read the notices since.
	now = now.Add(2 * time.Hour)
	if why := s.rebootBlockers(ctx, srv); len(why) != 1 {
		t.Fatalf("blockers %v: an acceptance that ran out still let a reboot through", why)
	}
}

func TestAClockStepBackDoesNotHideALogin(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "back")
	srv, state := watchServer(t, s, a, "code")
	first := cleanReport()
	first.ReadAt = now
	s.applyWatch(ctx, srv, state, first, false)
	// The server's clock goes back five minutes, then root logs in.
	rep := cleanReport()
	rep.ReadAt = now.Add(-3 * time.Minute)
	rep.Logins = []proto.SSHLogin{{At: now.Add(-4 * time.Minute), User: "root", From: "203.0.113.7", Method: "password"}}
	now = now.Add(5 * time.Minute)
	s.applyWatch(ctx, srv, state, rep, false)
	if got := openNotices(t, s, srv.ID, AlertUnknownLogin); got["login root password"] == "" {
		t.Fatalf("a login stamped before the cursor was dropped: %v", got)
	}
}

func TestALoginWaitsForTheFirstAccessReport(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.notifier = quietNotifier{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	a := signIn(t, s, "wait")
	srv, state := watchServer(t, s, a, "code")
	ready := state.Exposure
	state.Exposure = store.MustJSON(Exposure{})
	rep := cleanReport()
	rep.ReadAt = now
	login := proto.SSHLogin{At: now.Add(-2 * time.Minute), User: "root", From: "113.177.121.34", Method: "publickey", Fingerprint: intruderKey}
	rep.Logins = []proto.SSHLogin{login, {At: now.Add(-time.Minute), User: "root", From: "203.0.113.7", Method: "password"}}
	s.applyWatch(ctx, srv, state, rep, false)
	got := openNotices(t, s, srv.ID, AlertUnknownLogin)
	if len(got) != 1 || got["login root password"] == "" {
		t.Fatalf("notices %v, want only the root password login before the access report", got)
	}
	_, _, known := s.loadWatch(ctx, srv.ID)
	if !known.LoginsThrough.Before(login.At) {
		t.Fatalf("the cursor moved past a login that could not be judged yet: %v", known.LoginsThrough)
	}
	// The access report arrives. The same login is returned again and judged.
	now = now.Add(5 * time.Minute)
	state.Exposure = ready
	rep.ReadAt = now
	s.applyWatch(ctx, srv, state, rep, false)
	if got := openNotices(t, s, srv.ID, AlertUnknownLogin); got["login root "+intruderKey] == "" {
		t.Fatalf("the unknown key login was never judged: %v", got)
	}
}

func TestADaemonWarningDoesNotHideASocketProxy(t *testing.T) {
	rep := cleanReport()
	rep.Containers = []proto.WatchContainer{{Name: "proxy", Image: "tecnativa/docker-socket-proxy", State: "running", Inspected: true}}
	rep.Listening = []proto.Listener{
		{Proto: "tcp", Address: "203.0.113.1", Port: 2376, Process: "dockerd", Exposure: "other"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 2376, Process: "docker-proxy", Exposure: "all", Container: "proxy"},
	}
	sev := map[string]string{}
	for _, f := range serviceFindings(rep) {
		sev[f.Subject] = f.Severity
	}
	if sev["docker-api 2376/tcp"] != "warning" || sev["docker-socket-proxy 2376/tcp"] != "critical" {
		t.Fatalf("findings %v", sev)
	}
}

func TestALongContainerIdentityStillChangesWithItsRisks(t *testing.T) {
	c := proto.WatchContainer{Name: "x", Image: "app", State: "running", Inspected: true}
	for i := 0; i < 12; i++ {
		c.HostMounts = append(c.HostMounts, fmt.Sprintf("/etc/systemd/system/a-long-unit-name-%02d.service:/units/%02d:ro", i, i))
	}
	a := riskyContainers([]proto.WatchContainer{c})[0]
	c.Devices = []string{"/dev/sda"}
	b := riskyContainers([]proto.WatchContainer{c})[0]
	if a.Identity == b.Identity {
		t.Error("a risk added past the first 200 characters did not change the identity")
	}
	if n := len([]rune(b.Identity)); n > 200 {
		t.Errorf("identity is %d runes", n)
	}
}
