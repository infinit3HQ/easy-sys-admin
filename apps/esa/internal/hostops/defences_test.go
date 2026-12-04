package hostops

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// scriptRunner answers a command by its prefix, with an exit code.
type scriptRunner struct {
	out  map[string]Result
	cmds []string
}

func (r *scriptRunner) Run(_ context.Context, _ time.Duration, name string, args ...string) (Result, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.cmds = append(r.cmds, cmd)
	best := ""
	for prefix := range r.out {
		if strings.HasPrefix(cmd, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	return r.out[best], nil
}

func stdout(s string) Result { return Result{Stdout: []byte(s)} }

func findingCodes(rep proto.DefenceReport) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.Code+" "+f.Subject)
	}
	return out
}

func hasFinding(rep proto.DefenceReport, code, subjectPart string) bool {
	for _, f := range rep.Findings {
		if f.Code == code && strings.Contains(f.Subject, subjectPart) {
			return true
		}
	}
	return false
}

func defenceFixture(t *testing.T) (*Host, *scriptRunner) {
	t.Helper()
	root := t.TempDir()
	key := testKeyLine(t)
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n")
	// The first looks limited and can run anything. The second is limited.
	writeFile(t, filepath.Join(root, "root/.ssh/authorized_keys"), "restrict,permitopen=\"127.0.0.1:5432\" "+key+"\n")
	writeFile(t, filepath.Join(root, "home/deploy/.ssh/authorized_keys"), "restrict,command=\"/usr/local/bin/esa-helper\" "+testKeyLine(t)+"\n"+testKeyLine(t)+"\n")
	writeFile(t, filepath.Join(root, "etc/iptables/rules.v4"), "*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
	writeFile(t, filepath.Join(root, "etc/nftables.conf"), "table inet filter {\n")
	writeFile(t, filepath.Join(root, "usr/bin/apt"), "")
	writeFile(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_CODENAME=noble\n")
	writeFile(t, filepath.Join(root, "etc/apt/sources.list"), "deb [arch=amd64 signed-by=/k.gpg] http://archive.ubuntu.com/ubuntu noble main\n")
	writeFile(t, filepath.Join(root, "etc/apt/sources.list.d/docker.list"), "deb [arch=amd64] https://download.docker.com/linux/ubuntu jammy stable\n")
	writeFile(t, filepath.Join(root, "etc/logrotate.conf"), "weekly\n")
	// Started 100 seconds after boot, on a server that has been up 3 hours.
	writeFile(t, filepath.Join(root, "proc/77/stat"), "77 (crowdsec) S 1 77 77 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 10000 1000 100 18446744073709551615\n")
	writeFile(t, filepath.Join(root, "proc/uptime"), "10800.00 40000.00\n")
	run := &scriptRunner{out: map[string]Result{
		"iptables-restore --test": {},
		"nft -c -f":               {Exit: 1, Stderr: []byte("/etc/nftables.conf:2:1-1: Error: syntax error, unexpected end of file\nsecret rule text")},
		"iptables-save": stdout("*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 9001 -j ACCEPT\n" +
			"-A INPUT -m set --match-set crowdsec-blacklists src -j DROP\nCOMMIT\n"),
		"systemctl is-active crowdsec":   stdout("active\n"),
		"systemctl is-active fail2ban":   stdout("active\n"),
		"systemctl show crowdsec":        stdout("77\n"),
		"cscli metrics":                  stdout(`{"acquisition":{"file:/var/log/auth.log":{"reads":0},"file:/var/log/nginx/access.log":{"reads":10}}}`),
		"cscli bouncers":                 stdout(`[{"name":"cs-firewall-bouncer","last_pull":"2020-01-01T00:00:00Z","revoked":false}]`),
		"cscli decisions list --limit 0": stdout(`[{"decisions":[{"value":"203.0.113.7","type":"ban","scope":"Ip"},{"value":"10.0.0.0/8","type":"ban","scope":"Range"}]}]`),
		"fail2ban-client status":         stdout("Status\n|- Number of jail:\t0\n`- Jail list:\t\n"),
		"fail2ban-client banned":         stdout("[{'sshd': ['198.51.100.2', '203.0.113.7']}]"),
		"apt list --installed": stdout("Listing...\nbash/noble 5.2 amd64 [installed]\ndocker-ce/now 5:27.0 amd64 [installed,local]\n" +
			"linux-image-6.8.0-45-generic/now 6.8.0-45.45 amd64 [installed,local]\nlinux-modules-extra-6.8.0-45-generic/now 6.8.0-45.45 amd64 [installed,local]\n"),
		"logrotate -d": {Stderr: []byte("reading config file nginx\nerror: nginx:1 duplicate log entry for /home/app/secret-name.log\n")},
	}}
	docker := watchDocker(t, []map[string]any{
		{"Id": "p1", "Names": []string{"/portainer"}, "Image": "portainer/portainer-ce:2.21", "State": "running", "Labels": map[string]string{},
			"Ports": []map[string]any{{"IP": "0.0.0.0", "PrivatePort": 9443, "PublicPort": 9443, "Type": "tcp"}}},
	}, nil)
	return &Host{Root: root, Docker: docker, Run: run}, run
}

func TestDefencesFindWhatLooksFineAndIsNot(t *testing.T) {
	h, run := defenceFixture(t)
	var asked []string
	prev := setupProbe
	setupProbe = func(_ context.Context, scheme string, port int, path string) (int, error) {
		asked = append(asked, scheme+" "+path)
		if path == "/api/system/status" {
			return http.StatusOK, nil
		}
		return http.StatusNotFound, nil
	}
	t.Cleanup(func() { setupProbe = prev })

	rep, err := h.Defences(context.Background(), "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ code, subject string }{
		{proto.DefenceLooseKey, "root SHA256:"},
		{proto.DefenceFirewallWontLoad, "/etc/nftables.conf"},
		{proto.DefenceFirewallDrift, "/etc/iptables/rules.v4"},
		{proto.DefenceDetectorBlind, "crowdsec file:/var/log/auth.log"},
		{proto.DefenceBouncerStale, "crowdsec"},
		{proto.DefenceBouncerUnhooked, "DOCKER-USER"},
		{proto.DefenceNoJails, "fail2ban"},
		{proto.DefencePackageNoSource, "package docker-ce"},
		{proto.DefenceOldSource, "docker.list jammy"},
		{proto.DefenceLogrotate, "logrotate"},
		{proto.DefenceUnclaimed, "portainer portainer"},
	}
	for _, w := range want {
		if !hasFinding(rep, w.code, w.subject) {
			t.Errorf("missing %s %q in %v", w.code, w.subject, findingCodes(rep))
		}
	}
	if len(rep.Findings) != len(want) {
		t.Errorf("findings %v, want %d", findingCodes(rep), len(want))
	}
	if hasFinding(rep, proto.DefenceLooseKey, "deploy ") {
		t.Error("a key with a forced command, or one with no options, was called loose")
	}
	if hasFinding(rep, proto.DefenceOldSource, "noble") || hasFinding(rep, proto.DefencePackageNoSource, "bash") {
		t.Errorf("a current source or package was flagged: %v", findingCodes(rep))
	}
	if !slices.Equal(rep.Bans, []string{"198.51.100.2", "203.0.113.7"}) || rep.Caller != "192.0.2.10" {
		t.Errorf("bans %v caller %q", rep.Bans, rep.Caller)
	}
	if len(rep.Gaps) != 0 {
		t.Errorf("gaps %v", rep.Gaps)
	}
	if !slices.Equal(asked, []string{"https /api/users/admin/check", "https /api/system/status"}) {
		t.Errorf("setup probe asked %v", asked)
	}
	raw, _ := json.Marshal(rep)
	for _, secret := range []string{"secret", "--dport", "AAAAC3", "user@host"} {
		if secret != "user@host" && strings.Contains(string(raw), secret) {
			t.Errorf("the report holds %q: %s", secret, raw)
		}
	}
	// Every program it ran is a listing or a dry run.
	allowed := []string{"iptables-restore --test ", "ip6tables-restore --test ", "nft -c -f ", "iptables-save", "systemctl is-active ", "systemctl show ",
		"cscli metrics -o json", "cscli bouncers list -o json", "cscli decisions list --limit 0 -o json", "fail2ban-client status", "fail2ban-client banned",
		"apt list --installed", "logrotate -d /etc/logrotate.conf"}
	for _, cmd := range run.cmds {
		if !slices.ContainsFunc(allowed, func(p string) bool { return strings.HasPrefix(cmd, p) }) {
			t.Errorf("defences ran %q", cmd)
		}
	}
}

func TestDefencesOnABareServerFindNothing(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
	h := &Host{Root: root, Run: &scriptRunner{out: map[string]Result{
		"systemctl is-active": stdout("inactive\n"),
	}}}
	rep, err := h.Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 || len(rep.Gaps) != 0 || len(rep.Bans) != 0 {
		t.Errorf("a server with none of the tools: findings %v gaps %v", findingCodes(rep), rep.Gaps)
	}
}

func TestDefencesNameWhatTheyCouldNotParse(t *testing.T) {
	h, run := defenceFixture(t)
	run.out["cscli metrics"] = stdout("not json")
	run.out["cscli decisions list --limit 0"] = stdout("not json")
	run.out["fail2ban-client status"] = stdout("something else")
	prev := setupProbe
	setupProbe = func(context.Context, string, int, string) (int, error) { return 0, net.ErrClosed }
	t.Cleanup(func() { setupProbe = prev })
	rep, err := h.Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{proto.GapDefenceCrowdsec, proto.GapDefenceFail2ban, proto.GapDefenceBans, proto.GapDefenceSetup} {
		if !slices.Contains(rep.Gaps, g) {
			t.Errorf("gaps %v, want %q", rep.Gaps, g)
		}
	}
	if hasFinding(rep, proto.DefenceDetectorBlind, "") || hasFinding(rep, proto.DefenceUnclaimed, "") {
		t.Errorf("a finding from output that did not parse: %v", findingCodes(rep))
	}
}

func TestAnAnsweredSetupPageIsNotAFinding(t *testing.T) {
	h, _ := defenceFixture(t)
	prev := setupProbe
	setupProbe = func(context.Context, string, int, string) (int, error) { return http.StatusNoContent, nil }
	t.Cleanup(func() { setupProbe = prev })
	rep, _ := h.Defences(context.Background(), "")
	if hasFinding(rep, proto.DefenceUnclaimed, "") || slices.Contains(rep.Gaps, proto.GapDefenceSetup) {
		t.Errorf("a claimed Portainer: %v gaps %v", findingCodes(rep), rep.Gaps)
	}
}

func TestLimitingOptions(t *testing.T) {
	for _, tc := range []struct {
		options []string
		want    bool
	}{
		{nil, false},
		{[]string{`from="10.0.0.1"`}, false},
		{[]string{"restrict"}, true},
		{[]string{`permitopen="127.0.0.1:5432"`}, true},
		{[]string{"no-pty", "no-port-forwarding"}, true},
		{[]string{`environment="A=1"`}, false},
	} {
		if got := limitingOptions(tc.options); got != tc.want {
			t.Errorf("limitingOptions(%v) = %v", tc.options, got)
		}
	}
}

func TestTopProcessNamesTheBusiestOne(t *testing.T) {
	h := &Host{Root: t.TempDir()}
	a := map[int]procSample{1: {name: "systemd", ticks: 10, start: 1}, 50: {name: "node", parent: 1, ticks: 100, start: 500}, 60: {name: "xmrig", parent: 50, ticks: 5, start: 900}}
	b := map[int]procSample{1: {name: "systemd", ticks: 11, start: 1}, 50: {name: "node", parent: 1, ticks: 110, start: 500}, 60: {name: "xmrig", parent: 50, ticks: 305, start: 900},
		// A pid that was reused between the samples is not compared.
		70: {name: "new", ticks: 9999, start: 2000}}
	top := h.topProcess(a, b, 400)
	if top == nil || top.Name != "xmrig" || top.Parent != "node" || top.PID != 60 || top.CPUPercent != 75 {
		t.Fatalf("top %+v", top)
	}
	if h.topProcess(a, a, 400) != nil || h.topProcess(a, b, 0) != nil {
		t.Error("an idle sample named a process")
	}
}

func TestProcTimesReadsNamesWithSpacesAndBrackets(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "proc/42/stat"), "42 (tmux: server (1)) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 12345 1000 100 18446744073709551615\n")
	writeFile(t, filepath.Join(root, "proc/self/stat"), "ignored")
	writeFile(t, filepath.Join(root, "proc/9/stat"), "broken")
	got := (&Host{Root: root}).procTimes()
	p, ok := got[42]
	if !ok || len(got) != 1 || p.name != "tmux: server (1)" || p.parent != 1 || p.ticks != 300 || p.start != 12345 {
		t.Fatalf("procTimes %+v", got)
	}
}

func TestWatchFlagsAStaleSocketAndContainersThatCameAndWent(t *testing.T) {
	h := watchFixture(t)
	// The host has a new socket. The agent container still holds the old one.
	writeFile(t, filepath.Join(h.Root, "var/run/docker.sock"), "new")
	writeFile(t, filepath.Join(h.Root, "proc/4321/root/var/run/docker.sock"), "old")
	if stale, known := h.staleSocket(0, "/var/run/docker.sock", "/var/run/docker.sock"); stale || known {
		t.Error("a container with no process was judged")
	}
	if stale, known := h.staleSocket(4321, "/var/run/docker.sock", "/var/run/docker.sock"); !stale || !known {
		t.Error("a different socket inside the container was not seen")
	}
	if stale, known := h.staleSocket(4321, "/var/run/docker.sock", "/run/missing.sock"); stale || known {
		t.Error("a socket that could not be looked at was judged")
	}
	if err := os.Remove(filepath.Join(h.Root, "proc/4321/root/var/run/docker.sock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(h.Root, "var/run/docker.sock"), filepath.Join(h.Root, "proc/4321/root/var/run/docker.sock")); err != nil {
		t.Fatal(err)
	}
	if stale, known := h.staleSocket(4321, "/var/run/docker.sock", "/var/run/docker.sock"); stale || !known {
		t.Error("the same socket was called stale")
	}
}

// Debian images ship /var/run as a link to /run. Walked from the host, the
// kernel would take that link to the host's own /run and compare the
// host's socket with itself.
func TestAStaleSocketBehindAnAbsoluteLinkIsStillSeen(t *testing.T) {
	root := t.TempDir()
	h := &Host{Root: root}
	writeFile(t, filepath.Join(root, "run/docker.sock"), "new")
	croot := filepath.Join(root, "proc/9/root")
	writeFile(t, filepath.Join(croot, "run/docker.sock"), "old")
	if err := os.MkdirAll(filepath.Join(croot, "var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/run", filepath.Join(croot, "var/run")); err != nil {
		t.Fatal(err)
	}
	if stale, known := h.staleSocket(9, "/run/docker.sock", "/var/run/docker.sock"); !stale || !known {
		t.Fatalf("stale %v known %v", stale, known)
	}
	// A link that climbs out stays inside the container's root.
	if err := os.Symlink("../../../../../../run", filepath.Join(croot, "up")); err != nil {
		t.Fatal(err)
	}
	fi, err := lstatInRoot(croot, "/up/docker.sock")
	inside, _ := os.Lstat(filepath.Join(croot, "run/docker.sock"))
	if err != nil || !os.SameFile(fi, inside) {
		t.Fatalf("a climbing link left the root: %v", err)
	}
	if err := os.Symlink("/loop", filepath.Join(croot, "loop")); err != nil {
		t.Fatal(err)
	}
	if _, err := lstatInRoot(croot, "/loop/x"); err == nil {
		t.Fatal("a link loop did not end")
	}
}

func TestDefencesDoNotGuess(t *testing.T) {
	probe := func(status int) {
		prev := setupProbe
		setupProbe = func(_ context.Context, _ string, _ int, path string) (int, error) {
			if path == "/api/users/admin/check" {
				return http.StatusNotFound, nil
			}
			return status, nil
		}
		t.Cleanup(func() { setupProbe = prev })
	}
	t.Run("a held lock is not a broken rules file", func(t *testing.T) {
		h, run := defenceFixture(t)
		probe(http.StatusOK)
		run.out["nft -c -f"] = Result{Exit: 1, Stderr: []byte("Error: Could not process rule: No such file or directory")}
		run.out["iptables-restore --test"] = Result{Exit: 4, Stderr: []byte("Another app is currently holding the xtables lock.")}
		rep, _ := h.Defences(context.Background(), "")
		if hasFinding(rep, proto.DefenceFirewallWontLoad, "") || !slices.Contains(rep.Gaps, proto.GapDefenceFirewall) {
			t.Errorf("findings %v gaps %v", findingCodes(rep), rep.Gaps)
		}
	})
	t.Run("a 404 from something that is not Portainer", func(t *testing.T) {
		h, _ := defenceFixture(t)
		probe(http.StatusNotFound)
		rep, _ := h.Defences(context.Background(), "")
		if hasFinding(rep, proto.DefenceUnclaimed, "") || !slices.Contains(rep.Gaps, proto.GapDefenceSetup) {
			t.Errorf("findings %v gaps %v", findingCodes(rep), rep.Gaps)
		}
	})
	t.Run("a detector that just started", func(t *testing.T) {
		h, _ := defenceFixture(t)
		probe(http.StatusOK)
		writeFile(t, filepath.Join(h.Root, "proc/uptime"), "700.00 100.00\n")
		rep, _ := h.Defences(context.Background(), "")
		if hasFinding(rep, proto.DefenceDetectorBlind, "") || !slices.Contains(rep.Gaps, proto.GapDefenceCrowdsec) {
			t.Errorf("findings %v gaps %v", findingCodes(rep), rep.Gaps)
		}
		if slices.Contains(rep.Gaps, proto.GapDefenceFail2ban) || !hasFinding(rep, proto.DefenceNoJails, "") {
			t.Errorf("a CrowdSec gap hid fail2ban: %v gaps %v", findingCodes(rep), rep.Gaps)
		}
	})
	t.Run("a ForceCommand may limit the key", func(t *testing.T) {
		h, _ := defenceFixture(t)
		probe(http.StatusOK)
		writeFile(t, filepath.Join(h.Root, "etc/ssh/sshd_config"), "Match Group sftponly\n    ForceCommand internal-sftp\n")
		rep, _ := h.Defences(context.Background(), "")
		if hasFinding(rep, proto.DefenceLooseKey, "") {
			t.Errorf("findings %v", findingCodes(rep))
		}
	})
	t.Run("one fresh bouncer is enough", func(t *testing.T) {
		h, run := defenceFixture(t)
		probe(http.StatusOK)
		run.out["cscli bouncers"] = stdout(`[{"name":"cs-firewall-bouncer-old","last_pull":"2020-01-01T00:00:00Z"},{"name":"cs-firewall-bouncer","last_pull":"` + time.Now().UTC().Format(time.RFC3339) + `"},{"name":"gone","revoked":true}]`)
		rep, _ := h.Defences(context.Background(), "")
		if hasFinding(rep, proto.DefenceBouncerStale, "") || hasFinding(rep, proto.DefenceBouncerMissing, "") {
			t.Errorf("findings %v", findingCodes(rep))
		}
	})
}

func TestAnUnpublishedPortainerIsNotAskedAndIsNotAGap(t *testing.T) {
	h, _ := defenceFixture(t)
	h.Docker = watchDocker(t, []map[string]any{
		{"Id": "p1", "Names": []string{"/portainer"}, "Image": "portainer/portainer-ce:2.21", "State": "running", "Labels": map[string]string{},
			"Ports": []map[string]any{
				{"PrivatePort": 9443, "Type": "tcp"}, {"PrivatePort": 9000, "Type": "tcp"},
				// Bound to one address: loopback may be another service.
				{"IP": "10.0.0.5", "PrivatePort": 9443, "PublicPort": 9443, "Type": "tcp"},
			}},
	}, nil)
	prev := setupProbe
	setupProbe = func(context.Context, string, int, string) (int, error) {
		t.Error("a port that loopback does not reach was asked")
		return http.StatusNotFound, nil
	}
	t.Cleanup(func() { setupProbe = prev })
	// Published on an address loopback does not reach: it is not asked,
	// and its state is unknown.
	rep, _ := h.Defences(context.Background(), "")
	if hasFinding(rep, proto.DefenceUnclaimed, "") || !slices.Contains(rep.Gaps, proto.GapDefenceSetup) {
		t.Errorf("findings %v gaps %v", findingCodes(rep), rep.Gaps)
	}
	// Not published at all: nothing to claim, and nothing unknown.
	h.Docker = watchDocker(t, []map[string]any{
		{"Id": "p1", "Names": []string{"/portainer"}, "Image": "portainer/portainer-ce:2.21", "State": "running", "Labels": map[string]string{},
			"Ports": []map[string]any{{"PrivatePort": 9443, "Type": "tcp"}, {"PrivatePort": 9000, "Type": "tcp"}}},
	}, nil)
	rep, _ = h.Defences(context.Background(), "")
	if hasFinding(rep, proto.DefenceUnclaimed, "") || slices.Contains(rep.Gaps, proto.GapDefenceSetup) {
		t.Errorf("unpublished: findings %v gaps %v", findingCodes(rep), rep.Gaps)
	}
}

func TestTooManySSHDConfigFilesMayHoldAForceCommand(t *testing.T) {
	h, _ := defenceFixture(t)
	before := h.sshForceCommand()
	for i := range maxSSHDConfigs + 2 {
		writeFile(t, filepath.Join(h.Root, "etc/ssh/sshd_config.d", "n"+strconv.Itoa(i)+".conf"), "Port 22\n")
	}
	if before || !h.sshForceCommand() {
		t.Errorf("before %v; files that were not read were taken to hold no ForceCommand", before)
	}
}

func TestAHostSocketBehindALinkIsNotStale(t *testing.T) {
	root := t.TempDir()
	h := &Host{Root: root}
	writeFile(t, filepath.Join(root, "run/podman/podman.sock"), "sock")
	if err := os.Symlink(filepath.Join(root, "run/podman/podman.sock"), filepath.Join(root, "run/docker.sock")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proc/9/root/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "run/podman/podman.sock"), filepath.Join(root, "proc/9/root/run/docker.sock")); err != nil {
		t.Fatal(err)
	}
	if stale, known := h.staleSocket(9, "/run/docker.sock", "/run/docker.sock"); stale || !known {
		t.Errorf("stale %v known %v", stale, known)
	}
}

func TestACutEventReadIsAnError(t *testing.T) {
	dir, err := os.MkdirTemp("", "esa-events")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	n.Store(maxEvents + 1)
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := range n.Load() {
			_, _ = w.Write([]byte(`{"Action":"create","Actor":{"ID":"c` + strconv.FormatInt(i, 10) + `"},"time":1}` + "\n"))
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	d := NewDockerClient(filepath.Join(dir, "d.sock"))
	if _, err := d.containerEvents(context.Background(), 1, 2); err == nil {
		t.Error("a read cut at the event limit was reported as complete")
	}
	n.Store(3)
	if got, err := d.containerEvents(context.Background(), 1, 2); err != nil || len(got) != 3 {
		t.Errorf("a short read: %d events, err %v", len(got), err)
	}
}

func TestTopProcessNameIsMadePrintable(t *testing.T) {
	h := &Host{Root: t.TempDir()}
	a := map[int]procSample{60: {name: "x\ny", ticks: 5, start: 9}}
	b := map[int]procSample{60: {name: "x\ny", ticks: 105, start: 9}}
	if top := h.topProcess(a, b, 200); top == nil || top.Name != "x?y" {
		t.Fatalf("top %+v", top)
	}
}

func TestGoneContainersAreTheCreatedOnesNoLongerListed(t *testing.T) {
	dir, err := os.MkdirTemp("", "esa-events")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var query string
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			// Listed again after the events: this one started in between.
			_, _ = w.Write([]byte(`[{"Id":"still1"},{"Id":"late1"}]`))
			return
		}
		query = r.URL.RawQuery
		for _, e := range []string{
			`{"Type":"container","Action":"create","Actor":{"ID":"late1","Attributes":{"image":"busybox","name":"late"}},"time":1796300300}`,
			`{"Type":"container","Action":"create","Actor":{"ID":"gone1","Attributes":{"image":"alpine:3","name":"nostalgic_x"}},"time":1796300100}`,
			`{"Type":"container","Action":"create","Actor":{"ID":"still1","Attributes":{"image":"nginx","name":"web"}},"time":1796300200}`,
			`{"Type":"container","Action":"create","Actor":{"ID":"gone1","Attributes":{"image":"alpine:3","name":"nostalgic_x"}},"time":1796300100}`,
		} {
			_, _ = w.Write([]byte(e + "\n"))
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	h := &Host{Root: t.TempDir(), Docker: NewDockerClient(filepath.Join(dir, "d.sock"))}
	gone, err := h.goneContainers(context.Background(), []dockerContainer{{ID: "still1"}}, 1796300000)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0].Name != "nostalgic_x" || gone[0].Image != "alpine:3" || gone[0].CreatedAt.Unix() != 1796300100 {
		t.Fatalf("gone %+v", gone)
	}
	if !strings.Contains(query, "since=1796300000") || !strings.Contains(query, "until=") || !strings.Contains(query, "create") {
		t.Errorf("events query %q", query)
	}
}

func TestAnUnreadableUnitStateIsAGapNotAStoppedDetector(t *testing.T) {
	h, run := defenceFixture(t)
	prev := setupProbe
	setupProbe = func(context.Context, string, int, string) (int, error) { return http.StatusNoContent, nil }
	t.Cleanup(func() { setupProbe = prev })
	run.out["systemctl is-active crowdsec"] = stdout("")
	run.out["systemctl is-active fail2ban"] = stdout("Failed to connect to bus\n")
	rep, _ := h.Defences(context.Background(), "")
	for _, g := range []string{proto.GapDefenceCrowdsec, proto.GapDefenceFail2ban, proto.GapDefenceBans} {
		if !slices.Contains(rep.Gaps, g) {
			t.Errorf("gaps %v, want %q", rep.Gaps, g)
		}
	}
	if hasFinding(rep, proto.DefenceNoJails, "") || hasFinding(rep, proto.DefenceDetectorBlind, "") {
		t.Errorf("findings %v", findingCodes(rep))
	}
}

func TestWithCallerUsesTheAddressSSHDSaw(t *testing.T) {
	base := []string{"-n", proto.HelperPath, "defences"}
	got := WithCaller(append(slices.Clone(base), "--caller", "203.0.113.9"), "192.0.2.10 51234 10.0.0.5 22")
	if !slices.Equal(got, append(slices.Clone(base), "--caller", "192.0.2.10")) {
		t.Errorf("args %v", got)
	}
	if got := WithCaller(append(slices.Clone(base), "--caller", "203.0.113.9"), "garbage"); !slices.Equal(got, base) {
		t.Errorf("a client-chosen caller got through: %v", got)
	}
	if got := WithCaller(slices.Clone(base), "::ffff:192.0.2.10 1 ::1 22"); got[len(got)-1] != "192.0.2.10" {
		t.Errorf("args %v", got)
	}
	watch := []string{"-n", proto.HelperPath, "watch", "--since-minutes", "15"}
	if got := WithCaller(watch, "192.0.2.10 51234 10.0.0.5 22"); !slices.Equal(got, watch) {
		t.Errorf("another action was changed: %v", got)
	}
}

func TestAFullReportNamesThePartsItCouldNotFit(t *testing.T) {
	h, _ := defenceFixture(t)
	prev := setupProbe
	setupProbe = func(_ context.Context, _ string, _ int, path string) (int, error) {
		if path == "/api/users/admin/check" {
			return http.StatusNotFound, nil
		}
		return http.StatusOK, nil
	}
	t.Cleanup(func() { setupProbe = prev })
	var keys strings.Builder
	for range defenceMaxFindings {
		keys.WriteString("restrict " + testKeyLine(t) + "\n")
	}
	writeFile(t, filepath.Join(h.Root, "root/.ssh/authorized_keys"), keys.String())
	rep, _ := h.Defences(context.Background(), "")
	if len(rep.Findings) != defenceMaxFindings {
		t.Fatalf("findings %d", len(rep.Findings))
	}
	// The broken rules file and the unclaimed setup page did not fit.
	// Their parts are gaps, so nothing known about them is cleared.
	for _, g := range []string{proto.GapDefenceFirewall, proto.GapDefenceSetup, proto.GapDefenceCrowdsec, proto.GapDefencePackages} {
		if !slices.Contains(rep.Gaps, g) {
			t.Errorf("gaps %v, want %q", rep.Gaps, g)
		}
	}
}

func TestADisabledSourceStanzaIsNotAnOldSource(t *testing.T) {
	h, _ := defenceFixture(t)
	writeFile(t, filepath.Join(h.Root, "etc/apt/sources.list.d/old.sources"),
		"Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: jammy jammy-updates\nComponents: main\nEnabled: no\n\n"+
			"Types: deb\nURIs: http://ppa.example/ubuntu\nSuites: focal\nComponents: main\n")
	var got []string
	h.oldSources(func(_, subject, _ string) { got = append(got, subject) })
	want := []string{"source /etc/apt/sources.list.d/docker.list jammy", "source /etc/apt/sources.list.d/old.sources focal"}
	if !slices.Equal(got, want) {
		t.Errorf("old sources %v", got)
	}
}
