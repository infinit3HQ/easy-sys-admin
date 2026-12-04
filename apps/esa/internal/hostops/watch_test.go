package hostops

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// watchDocker serves a container list and one inspect answer per id.
func watchDocker(t *testing.T, list []map[string]any, inspect map[string]map[string]any) *DockerClient {
	t.Helper()
	dir, err := os.MkdirTemp("", "esa-watch")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			_ = json.NewEncoder(w).Encode(list)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
		body, ok := inspect[id]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return NewDockerClient(sock)
}

const (
	rogueID = "aaaaaaaaaaaa1111"
	agentID = "bbbbbbbbbbbb2222"
	plainID = "cccccccccccc3333"
)

func watchFixture(t *testing.T) *Host {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "proc/stat"), "cpu 1 2 3\nbtime 1796300000\n")
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\nwww:x:33:33::/var/www:/usr/sbin/nologin\n")
	writeFile(t, filepath.Join(root, "root/.ssh/authorized_keys"), testKeyLine(t)+"\n")
	writeFile(t, filepath.Join(root, "etc/systemd/system/app.service"), "[Service]\nExecStart=/usr/bin/app\n")
	writeFile(t, filepath.Join(root, "etc/systemd/system/snap-core22-1234.mount"), "[Mount]\n")
	writeFile(t, filepath.Join(root, "etc/crontab"), "0 * * * * root /bin/true\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system/multi-user.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/systemd/system/app.service", filepath.Join(root, "etc/systemd/system/multi-user.target.wants/app.service")); err != nil {
		t.Fatal(err)
	}
	docker := watchDocker(t, []map[string]any{
		{"Id": rogueID, "Names": []string{"/distracted_morse"}, "Image": "redis", "State": "running", "Created": 1796300100, "Labels": map[string]string{}},
		{"Id": agentID, "Names": []string{"/portainer_agent"}, "Image": "portainer/agent:2.21", "State": "running", "Created": 1790000000,
			"Labels": map[string]string{"com.docker.compose.project": "portainer", "com.docker.compose.service": "agent"},
			"Ports":  []map[string]any{{"IP": "0.0.0.0", "PrivatePort": 9001, "PublicPort": 9001, "Type": "tcp"}}},
		{"Id": plainID, "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Created": 1790000000, "Labels": map[string]string{}},
	}, map[string]map[string]any{
		rogueID: {
			"Config":     map[string]any{"Image": "redis", "Env": []string{"PATH=/bin"}},
			"HostConfig": map[string]any{"Privileged": true, "NetworkMode": "host", "PidMode": "host", "CapAdd": []string{"CAP_SYS_ADMIN", "NET_BIND_SERVICE"}},
			"Mounts":     []map[string]any{{"Type": "bind", "Source": "/", "Destination": "/host", "RW": true}},
		},
		agentID: {
			"Config":     map[string]any{"Image": "portainer/agent:2.21", "Env": []string{"AGENT_SECRET=do-not-return-this", "OTHER=1"}},
			"HostConfig": map[string]any{"NetworkMode": "bridge"},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": true},
				{"Type": "bind", "Source": "/etc/localtime", "Destination": "/etc/localtime", "RW": false},
			},
		},
		plainID: {
			"Config":     map[string]any{"Image": "nginx", "Env": []string{"AGENT_SECRET="}},
			"HostConfig": map[string]any{"NetworkMode": "bridge"},
			"Mounts":     []map[string]any{{"Type": "volume", "Source": "/var/lib/docker/volumes/x/_data", "Destination": "/data", "RW": true}},
		},
	})
	return &Host{Root: root, Docker: docker, Run: &recordingRunner{out: map[string]string{
		"ss -H -tulpn": `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=2,fd=4))
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=3,fd=4))
tcp LISTEN 0 128 0.0.0.0:9001 0.0.0.0:* users:(("docker-proxy",pid=4,fd=4))`,
		"journalctl -u ssh -u sshd --since -20min": `2026-12-03T19:52:24+0530 tserver sshd[812]: Accepted publickey for root from 14.161.27.56 port 51234 ssh2: ED25519 SHA256:RkPsAKxRIPerzjpkwJKjfKciVXIvlPTlA1mvpSglCiU
2026-12-03T19:52:30+0530 tserver sshd[813]: Failed password for invalid user Accepted publickey for root from 1.2.3.4 port 1 ssh2
2026-12-03T19:53:00+05:30 tserver sshd-session[900]: Accepted password for deploy from 10.0.0.9 port 2200 ssh2
2026-12-03T19:54:00+0530 tserver sshd[901]: Accepted publickey for ops from 10.0.0.8 port 2201 ssh2: ED25519-CERT SHA256:abc ID ops (serial 1) CA ED25519 SHA256:def`,
	}}}
}

func TestWatchReportsWhatLetsAContainerTakeTheHost(t *testing.T) {
	h := watchFixture(t)
	rep, err := h.Watch(context.Background(), 20, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Gaps) != 0 {
		t.Fatalf("gaps %v, want none", rep.Gaps)
	}
	if !rep.BootTime.Equal(time.Unix(1796300000, 0)) {
		t.Errorf("boot time %v", rep.BootTime)
	}
	by := map[string]proto.WatchContainer{}
	for _, c := range rep.Containers {
		by[c.Name] = c
	}
	rogue := by["distracted_morse"]
	if !rogue.Privileged || !rogue.HostNetwork || !rogue.HostPID || !slices.Equal(rogue.Caps, []string{"SYS_ADMIN"}) || !slices.Equal(rogue.HostMounts, []string{"/:/host"}) {
		t.Errorf("rogue container: %+v", rogue)
	}
	agent := by["portainer_agent"]
	if !slices.Equal(agent.HostMounts, []string{"/var/run/docker.sock:/var/run/docker.sock"}) || !slices.Equal(agent.Ports, []string{"0.0.0.0:9001/tcp"}) || !slices.Equal(agent.SecretEnv, []string{"AGENT_SECRET"}) {
		t.Errorf("agent container: %+v", agent)
	}
	web := by["web"]
	if web.Privileged || len(web.HostMounts) != 0 || len(web.SecretEnv) != 0 || !web.Inspected {
		t.Errorf("plain container: %+v", web)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "do-not-return-this") {
		t.Fatal("the report holds an environment value")
	}
}

func TestWatchListsSocketsLoginsKeysAndStartupItems(t *testing.T) {
	h := watchFixture(t)
	rep, err := h.Watch(context.Background(), 20, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ports []int
	for _, l := range rep.Listening {
		ports = append(ports, l.Port)
		if l.Port == 9001 && l.Container != "portainer_agent" {
			t.Errorf("port 9001 container %q", l.Container)
		}
	}
	if !slices.Equal(ports, []int{22, 9001}) {
		t.Errorf("listening ports %v, want the two that are not on loopback", ports)
	}
	if len(rep.Logins) != 3 {
		t.Fatalf("logins %+v, want 3 (a failed line that quotes an accepted one is not a login)", rep.Logins)
	}
	first := rep.Logins[0]
	if first.User != "root" || first.From != "14.161.27.56" || first.Method != "publickey" || first.Fingerprint != "SHA256:RkPsAKxRIPerzjpkwJKjfKciVXIvlPTlA1mvpSglCiU" || first.At.Format(time.RFC3339) != "2026-12-03T14:22:24Z" {
		t.Errorf("first login %+v", first)
	}
	if rep.Logins[1].Method != "password" || rep.Logins[1].User != "deploy" || rep.Logins[1].Fingerprint != "" {
		t.Errorf("password login %+v", rep.Logins[1])
	}
	if !rep.Logins[2].Certificate {
		t.Errorf("certificate login %+v", rep.Logins[2])
	}
	if len(rep.Keys) != 1 || rep.Keys[0].User != "root" || !strings.HasPrefix(rep.Keys[0].Fingerprint, "SHA256:") {
		t.Errorf("keys %+v", rep.Keys)
	}
	sums := map[string]string{}
	for _, it := range rep.Startup {
		sums[it.Path] = it.Sum
	}
	if !strings.HasPrefix(sums["/etc/systemd/system/app.service"], "sha256:") || !strings.HasPrefix(sums["/etc/crontab"], "sha256:") {
		t.Errorf("startup sums %v", sums)
	}
	if sums["/etc/systemd/system/multi-user.target.wants/app.service"] != "link:/etc/systemd/system/app.service" {
		t.Errorf("enable link %q", sums["/etc/systemd/system/multi-user.target.wants/app.service"])
	}
	if _, ok := sums["/etc/systemd/system/snap-core22-1234.mount"]; ok {
		t.Error("a snap mount unit is listed; it changes on every snap refresh")
	}
}

func TestWatchSeesANewAndAChangedStartupFile(t *testing.T) {
	h := watchFixture(t)
	before, _ := h.startupItems()
	writeFile(t, filepath.Join(h.Root, "etc/systemd/system/nezha-agent.service"), "[Service]\nExecStart=/usr/local/bin/nezha-agent\n")
	writeFile(t, filepath.Join(h.Root, "usr/local/bin/nezha-agent"), "binary")
	writeFile(t, filepath.Join(h.Root, "etc/crontab"), "* * * * * root /tmp/x\n")
	after, ok := h.startupItems()
	if !ok {
		t.Fatal("startup items were not read in full")
	}
	old := map[string]string{}
	for _, it := range before {
		old[it.Path] = it.Sum
	}
	var changed []string
	for _, it := range after {
		if old[it.Path] != it.Sum {
			changed = append(changed, it.Path)
		}
	}
	want := []string{"/etc/crontab", "/etc/systemd/system/nezha-agent.service", "/usr/local/bin/nezha-agent"}
	if !slices.Equal(changed, want) {
		t.Errorf("changed %v, want %v", changed, want)
	}
}

func TestWatchNamesWhatItCouldNotRead(t *testing.T) {
	h := &Host{Root: t.TempDir(), Run: failRunner{}, Docker: NewDockerClient(filepath.Join(t.TempDir(), "none.sock"))}
	rep, err := h.Watch(context.Background(), 15, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, gap := range []string{proto.GapWatchContainers, proto.GapWatchSockets, proto.GapWatchLogins, proto.GapWatchKeys} {
		if !slices.Contains(rep.Gaps, gap) {
			t.Errorf("gaps %v, want %q", rep.Gaps, gap)
		}
	}
	if !rep.DockerInstalled {
		t.Error("a Docker that does not answer is reported as not installed")
	}
}

func TestWatchMarksAContainerDockerDidNotDescribe(t *testing.T) {
	h := watchFixture(t)
	h.Docker = watchDocker(t, []map[string]any{{"Id": rogueID, "Names": []string{"/x"}, "State": "running", "Labels": map[string]string{}}}, nil)
	rep, err := h.Watch(context.Background(), 20, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.Gaps, proto.GapWatchContainers) || len(rep.Containers) != 1 || rep.Containers[0].Inspected {
		t.Errorf("gaps %v containers %+v", rep.Gaps, rep.Containers)
	}
}

func TestWatchRefusesAWindowOutOfRange(t *testing.T) {
	h := watchFixture(t)
	for _, n := range []int{0, -5, WatchMaxWindow + 1} {
		if _, err := h.Watch(context.Background(), n, 0, 0); err == nil {
			t.Errorf("window %d was accepted", n)
		}
	}
}

func TestSensitiveMount(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/etc": true, "/etc/": true, "/root/.ssh/authorized_keys": true, "/home/niraj/.ssh": true,
		"/var/run/docker.sock": true, "/etc/systemd/system": true, "/usr/local/bin/tool": true,
		"/etc/localtime": false, "/home/niraj/app": false, "/srv/data": false, "/var/lib/docker/volumes/x/_data": false, "": false,
	} {
		if got := sensitiveMount(p); got != want {
			t.Errorf("sensitiveMount(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestSensitiveMountsAndHostDevices(t *testing.T) {
	for _, p := range []string{"/", "/home/deploy", "/home/deploy/.ssh/authorized_keys", "/usr/bin", "/run/containerd/containerd.sock", "/etc/systemd/system", "/var/run/docker.sock"} {
		if !sensitiveMount(p) {
			t.Errorf("%s is not counted as a mount that reaches the host", p)
		}
	}
	for _, p := range []string{"", "/etc/localtime", "/home/deploy/app/data", "/srv/data", "/var/lib/app", "/usr/share/zoneinfo"} {
		if sensitiveMount(p) {
			t.Errorf("%s is counted as a mount that reaches the host", p)
		}
	}
	for p, want := range map[string]bool{"/dev/sda": true, "/dev/nvme0n1p1": true, "/dev/mem": true, "/dev/dri/card0": false, "/dev/net/tun": false, "/dev/ttyUSB0": false, "/dev/fuse": false} {
		if hostDevice(p) != want {
			t.Errorf("hostDevice(%s) = %v", p, !want)
		}
	}
}

const riskyCompose = `
x-common: &common
  restart: always
services:
  agent:
    <<: *common
    image: portainer/agent:2.21
    ports: ["9001:9001"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/docker/volumes:/var/lib/docker/volumes
  cache:
    image: redis:7
    ports:
      - "127.0.0.1:6379:6379"
      - 6380
      - { target: 6381, published: "6381", host_ip: 10.0.0.5 }
    environment:
      - REDIS_PASSWORD=hunter2-do-not-return
      - FROM_SHELL
      - TOKEN_FILE=/run/secrets/token
  build:
    image: docker:dind
    privileged: true
    pid: host
    network_mode: host
    cap_add: [SYS_ADMIN, NET_BIND_SERVICE]
    devices: ["/dev/sda:/dev/xvda", "/dev/dri:/dev/dri"]
    volumes:
      - ./data:/data
      - type: bind
        source: /etc
        target: /host/etc
        read_only: true
      - named:/var/lib/x
    environment:
      API_KEY: ${API_KEY}
      DB_PASSWORD: "plain-do-not-return"
  web:
    image: nginx
    ports: ["80:80", "443:443"]
`

func TestParseComposeNamesIssuesAndNoValues(t *testing.T) {
	issues, ok := parseCompose("/opt/stack/compose.yaml", []byte(riskyCompose))
	if !ok {
		t.Fatal("the file was not parsed")
	}
	var got []string
	for _, is := range issues {
		got = append(got, is.Service+" "+is.Code+" "+is.Detail)
		if strings.Contains(is.Detail, "do-not-return") {
			t.Fatalf("a secret value was returned: %+v", is)
		}
	}
	want := []string{
		"agent socket /var/run/docker.sock:/var/run/docker.sock",
		"agent open-port 9001/tcp",
		"agent agent-no-secret ",
		"build privileged ",
		"build host-network ",
		"build host-pid ",
		"build capability SYS_ADMIN",
		"build device /dev/sda",
		"build mount /etc:/host/etc:ro",
		"build inline-secret DB_PASSWORD",
		"cache open-port 6380/tcp",
		"cache inline-secret REDIS_PASSWORD",
		"web open-port 443/tcp",
		"web open-port 80/tcp",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("issues:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, raw := range []string{"not: [yaml", "version: '3'\n", "services:\n  a: 5\n"} {
		if _, ok := parseCompose("/x.yml", []byte(raw)); ok {
			t.Errorf("%q was treated as a compose file", raw)
		}
	}
}

func TestComposeIssuesFindsRunningAndIdleFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "srv/stack/docker-compose.yml"), "services:\n  db:\n    image: postgres:17\n    privileged: true\n")
	writeFile(t, filepath.Join(root, "home/deploy/app/compose.yaml"), "services:\n  x:\n    image: alpine\n    pid: host\n")
	writeFile(t, filepath.Join(root, "opt/notes/compose.yaml"), "just notes\n")
	writeFile(t, filepath.Join(root, "etc/shadow"), "root:secret\n")
	trusted := true
	h := &Host{Root: root, TrustedComposeOwner: func(uint32) bool { return trusted }, TrustedComposeGroup: func(uint32) bool { return trusted }}
	list := []dockerContainer{
		{Labels: map[string]string{"com.docker.compose.project.config_files": "/srv/stack/docker-compose.yml,/etc/shadow"}},
		{Labels: map[string]string{"com.docker.compose.project.config_files": "/gone/compose.yml"}},
	}
	issues, files, ok := h.composeIssues(list)
	if !ok || files != 2 || len(issues) != 2 {
		t.Fatalf("issues %+v files %d ok %v, want two files read in full", issues, files, ok)
	}
	if issues[0].File != "/home/deploy/app/compose.yaml" || issues[0].Deployed || !issues[1].Deployed {
		t.Errorf("issues %+v", issues)
	}
	writeFile(t, filepath.Join(root, "srv/stack/docker-compose.yml"), "services: [broken\n")
	if _, _, ok := h.composeIssues(list); ok {
		t.Error("a running project's file that does not parse was not a gap")
	}

	// A file someone who cannot act as root could swap is not read. For a
	// running project that is a gap, not a clean result.
	writeFile(t, filepath.Join(root, "srv/stack/docker-compose.yml"), "services:\n  db:\n    image: postgres:17\n    privileged: true\n")
	trusted = false
	if issues, files, ok := h.composeIssues(list); ok || files != 0 || len(issues) != 0 {
		t.Errorf("files owned by an untrusted user were read: %+v files %d ok %v", issues, files, ok)
	}
	trusted = true
	// A directory above the file is replaced with a link to somewhere else.
	writeFile(t, filepath.Join(root, "elsewhere/compose.yaml"), "services:\n  x:\n    image: alpine\n    privileged: true\n")
	if err := os.RemoveAll(filepath.Join(root, "home/deploy/app")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "elsewhere"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "home/deploy/app")); err != nil {
		t.Fatal(err)
	}
	issues, _, _ = h.composeIssues(nil)
	for _, is := range issues {
		if strings.HasPrefix(is.File, "/home/deploy/app") {
			t.Errorf("a compose file was read through a link to a directory anyone can write: %+v", is)
		}
	}
}

func TestSSHLoginsPageFromACursor(t *testing.T) {
	var b strings.Builder
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for i := 0; i < watchMaxLogins+50; i++ {
		fmt.Fprintf(&b, "%s host sshd[1]: Accepted publickey for ci from 10.0.0.9 port 22 ssh2: ED25519 SHA256:abc\n", base.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05-0700"))
	}
	h := &Host{Root: t.TempDir(), Run: &recordingRunner{out: map[string]string{"journalctl": b.String()}}}
	first, cut, ok := h.sshLogins(context.Background(), 60, 0)
	if !ok || !cut || len(first) != watchMaxLogins || !first[0].At.Equal(base) {
		t.Fatalf("first page: %d logins, cut %v, from %v", len(first), cut, first[0].At)
	}
	// The same window again, from where the first page stopped.
	rest, cut, ok := h.sshLogins(context.Background(), 60, first[len(first)-1].At.Unix())
	if !ok || cut || len(rest) != 50 || !rest[0].At.After(first[len(first)-1].At) {
		t.Fatalf("second page: %d logins, cut %v", len(rest), cut)
	}
}

func TestAnEmptyAgentSecretIsNoSecret(t *testing.T) {
	for raw, want := range map[string]bool{
		"services:\n  a:\n    image: portainer/agent\n    ports: ['9001:9001']\n    environment:\n      AGENT_SECRET: ''\n":        true,
		"services:\n  a:\n    image: portainer/agent\n    ports: ['9001:9001']\n    environment:\n      - AGENT_SECRET=\n":         true,
		"services:\n  a:\n    image: portainer/agent\n    ports: ['9001:9001']\n    environment:\n      - AGENT_SECRET\n":          false,
		"services:\n  a:\n    image: portainer/agent\n    ports: ['9001:9001']\n    environment:\n      AGENT_SECRET: ${SECRET}\n": false,
		"services:\n  a:\n    image: portainer/agent\n    ports: ['9001:9001']\n    env_file: .env\n":                              false,
	} {
		issues, _ := parseCompose("/opt/p/compose.yaml", []byte(raw))
		got := false
		for _, is := range issues {
			got = got || is.Code == proto.ComposeAgentNoSecret
		}
		if got != want {
			t.Errorf("missing secret reported %v, want %v, for:\n%s", got, want, raw)
		}
	}
}

func TestACappedComposeScanIsAGap(t *testing.T) {
	root := t.TempDir()
	for i := 0; i <= composeMaxDirs; i++ {
		if err := os.MkdirAll(filepath.Join(root, "opt", fmt.Sprintf("d%04d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "srv/stack/compose.yaml"), "services:\n  db:\n    image: postgres\n    privileged: true\n")
	h := &Host{Root: root, TrustedComposeOwner: func(uint32) bool { return true }, TrustedComposeGroup: func(uint32) bool { return true }}
	if _, _, ok := h.composeIssues(nil); ok {
		t.Error("a scan that stopped at its directory limit was reported as complete, so a file it did not reach would lose its finding")
	}
}

func TestAnUndescribedContainerIsNotASocketGap(t *testing.T) {
	h := watchFixture(t)
	h.Docker = watchDocker(t, []map[string]any{
		{"Id": plainID, "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Created": 1790000000, "Labels": map[string]string{}},
	}, map[string]map[string]any{})
	rep, err := h.Watch(context.Background(), 20, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.Gaps, proto.GapWatchContainers) || slices.Contains(rep.Gaps, proto.GapWatchSockets) {
		t.Fatalf("gaps %v, want a container gap and a complete socket read", rep.Gaps)
	}
}
