package hostops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

const (
	// WatchDefaultWindow and WatchMaxWindow bound --since-minutes: how far
	// back the SSH journal is read for accepted logins.
	WatchDefaultWindow = 15
	WatchMaxWindow     = 24 * 60

	watchMaxContainers = 300
	watchMaxLogins     = 500
	// Docker keeps a few hundred events, so this is above what one read holds.
	watchMaxGone = 500
	// watchInspectBudget is how long one report spends describing
	// containers.
	watchInspectBudget = 25 * time.Second
	watchMaxStartup    = 3000
	// watchHashLimit is the largest file hashed on every check. A larger
	// one is identified by size and modification time.
	watchHashLimit = 1 << 20
)

// Watch reads the signs of a break-in: containers that can take over the
// host, sockets, accepted SSH logins, key fingerprints, and startup files.
// It changes nothing. A part it cannot read is named in Gaps.
//
// loginsAfter is a Unix time. Logins at or before it are left out, so a
// caller that was given a cut list can ask for the rest. Zero leaves none out.
//
// eventsSince is a Unix time. Docker's events from then on are read for
// containers that came and went. Zero skips that.
func (h *Host) Watch(ctx context.Context, sinceMinutes int, loginsAfter, eventsSince int64) (proto.WatchReport, error) {
	if sinceMinutes < 1 || sinceMinutes > WatchMaxWindow {
		return proto.WatchReport{}, &BadRequestError{Reason: "--since-minutes must be between 1 and " + strconv.Itoa(WatchMaxWindow)}
	}
	if loginsAfter < 0 || eventsSince < 0 {
		return proto.WatchReport{}, &BadRequestError{Reason: "--logins-after and --events-since must not be negative"}
	}
	rep := proto.WatchReport{
		Revision: proto.WatchRevision, BootTime: h.bootTime(), LoginWindow: sinceMinutes,
		Containers: []proto.WatchContainer{}, Listening: []proto.Listener{}, Logins: []proto.SSHLogin{},
		Keys: []proto.WatchKey{}, Startup: []proto.StartupItem{}, Compose: []proto.ComposeIssue{}, Gaps: []string{},
	}
	var pubs []publication
	var composeFrom []dockerContainer
	composeListed := true
	if h.Docker != nil {
		rep.DockerInstalled = true
		list, err := h.Docker.containers(ctx)
		if err != nil {
			rep.Gaps = addGap(rep.Gaps, proto.GapWatchContainers)
			composeListed = false
		} else {
			composeFrom = list
			if eventsSince > 0 {
				gone, err := h.goneContainers(ctx, list, eventsSince)
				rep.Gone, rep.Events = gone, err == nil
				if err != nil {
					rep.Gaps = addGap(rep.Gaps, proto.GapWatchEvents)
				}
			}
			pubs = publicationsFrom(list)
			var complete bool
			rep.Containers, complete = h.watchContainers(ctx, list)
			if !complete {
				rep.Gaps = addGap(rep.Gaps, proto.GapWatchContainers)
			}
		}
	}
	if out, err := h.output(ctx, 15*time.Second, "ss", "-H", "-tulpn"); err != nil {
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchSockets)
	} else {
		ls := parseSS(out)
		attachContainers(ls, pubs)
		ls = addMissingPublications(ls, pubs, false)
		for _, l := range ls {
			if l.Exposure != "local" {
				rep.Listening = append(rep.Listening, l)
			}
		}
	}
	if !composeListed {
		// Without the container list a published port may be missing. A
		// container Docker listed but did not describe is a container
		// gap only: its ports came with the list.
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchSockets)
	}
	rep.ReadAt = time.Now().UTC().Truncate(time.Second)
	rep.SocketsCompared = true
	logins, cut, ok := h.sshLogins(ctx, sinceMinutes, loginsAfter)
	rep.Logins, rep.LoginsCut = logins, cut
	if !ok {
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchLogins)
	}
	keys, gapUsers, ok := h.watchKeys()
	rep.Keys, rep.KeyGapUsers = keys, gapUsers
	if !ok {
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchKeys)
	}
	items, ok := h.startupItems()
	rep.Startup = items
	if !ok {
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchStartup)
	}
	var composeOK bool
	rep.Compose, rep.ComposeFiles, composeOK = h.composeIssues(composeFrom)
	if !composeOK || !composeListed {
		// Without the container list the files of running projects are
		// not known.
		rep.Gaps = addGap(rep.Gaps, proto.GapWatchCompose)
	}
	sort.Strings(rep.Gaps)
	return rep, nil
}

// bootTime reads the kernel's boot time. Unlike now minus uptime, it is the
// same on every read, so a changed value means a reboot.
func (h *Host) bootTime() time.Time {
	raw, err := h.readFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil && n > 0 {
				return time.Unix(n, 0).UTC()
			}
		}
	}
	return time.Time{}
}

// ---- Containers ------------------------------------------------------------

// dockerWatchInspect is the part of a container's configuration that
// decides whether it can reach the host. Env is read only to test the
// names in proto.WatchedEnv and is never returned.
type dockerWatchInspect struct {
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
	Config struct {
		Image string   `json:"Image"`
		Env   []string `json:"Env"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
		Binds       []string `json:"Binds"`
		Devices     []struct {
			PathOnHost string `json:"PathOnHost"`
		} `json:"Devices"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

func (d *DockerClient) inspectWatch(ctx context.Context, id string) (dockerWatchInspect, error) {
	var c dockerWatchInspect
	err := d.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, &c)
	return c, err
}

// rootCaps are capabilities that let a container take over the host.
var rootCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_PTRACE": true, "SYS_RAWIO": true,
	"DAC_READ_SEARCH": true, "BPF": true,
}

// sensitiveExact are host paths whose bind mount hands over the host or
// Docker itself. A mount of a file below /etc (localtime, say) is not one.
var sensitiveExact = map[string]bool{
	"/": true, "/etc": true, "/root": true, "/home": true, "/boot": true, "/usr": true, "/var": true, "/var/lib": true,
	"/bin": true, "/sbin": true, "/lib": true, "/lib64": true, "/usr/bin": true, "/usr/sbin": true, "/usr/lib": true,
	"/var/run/docker.sock": true, "/run/docker.sock": true, "/var/lib/docker": true, "/run": true, "/var/run": true,
	"/run/containerd/containerd.sock": true, "/var/run/containerd/containerd.sock": true, "/run/containerd": true,
	"/run/podman/podman.sock": true, "/var/run/podman/podman.sock": true, "/run/crio/crio.sock": true,
	"/proc": true, "/sys": true, "/dev": true,
	"/etc/shadow": true, "/etc/passwd": true, "/etc/sudoers": true, "/etc/ld.so.preload": true, "/etc/crontab": true,
}

// sensitivePrefixes are host directories where any bind mount can plant a
// login or something that starts at boot.
var sensitivePrefixes = []string{
	"/root/.ssh", "/etc/ssh", "/etc/sudoers.d", "/etc/systemd", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
	"/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/systemd",
	"/lib/systemd", "/etc/pam.d", "/etc/init.d",
}

func sensitiveMount(source string) bool {
	if source == "" {
		return false
	}
	source = path.Clean(source)
	if sensitiveExact[source] {
		return true
	}
	for _, p := range sensitivePrefixes {
		if source == p || strings.HasPrefix(source, p+"/") {
			return true
		}
	}
	// A user's whole home directory, its .ssh directory, or a file in it.
	if rest, ok := strings.CutPrefix(source, "/home/"); ok {
		parts := strings.Split(rest, "/")
		return len(parts) == 1 || parts[1] == ".ssh"
	}
	return false
}

// hostDevicePrefixes are devices that hold the host's disks or memory. A
// GPU, a serial port, or /dev/net/tun is not one.
var hostDevicePrefixes = []string{
	"/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/dm-", "/dev/mapper/", "/dev/md", "/dev/mmcblk",
	"/dev/mem", "/dev/kmem", "/dev/port",
}

func hostDevice(p string) bool {
	p = path.Clean(p)
	for _, prefix := range hostDevicePrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// watchContainers describes each container. complete is false when the
// list was cut short or Docker did not answer for one of them.
func (h *Host) watchContainers(ctx context.Context, list []dockerContainer) (out []proto.WatchContainer, complete bool) {
	complete = true
	if len(list) > watchMaxContainers {
		list, complete = list[:watchMaxContainers], false
	}
	out = make([]proto.WatchContainer, 0, len(list))
	// The caller waits a minute for the whole report. Stop describing
	// containers well before that, and report the rest as not inspected,
	// so a slow Docker does not cost the sockets, logins, and files too.
	deadline := time.Now().Add(watchInspectBudget)
	for _, c := range list {
		id := c.ID
		if len(id) > 12 {
			id = id[:12]
		}
		name := id
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		wc := proto.WatchContainer{
			ID: id, Name: name, Image: c.Image, State: c.State, CreatedAt: time.Unix(c.Created, 0).UTC(),
			ComposeProject: c.Labels["com.docker.compose.project"],
			ComposeService: c.Labels["com.docker.compose.service"],
			SwarmService:   trimTo(c.Labels["com.docker.swarm.service.name"], 200),
		}
		for _, p := range c.Ports {
			if p.PublicPort <= 0 {
				continue
			}
			addr := p.IP
			if addr == "" {
				addr = "0.0.0.0"
			}
			wc.Ports = append(wc.Ports, addr+":"+strconv.Itoa(p.PublicPort)+"/"+p.Type)
		}
		sort.Strings(wc.Ports)
		if time.Now().After(deadline) {
			complete = false
			out = append(out, wc)
			continue
		}
		ins, err := h.Docker.inspectWatch(ctx, c.ID)
		if err != nil {
			complete = false
			out = append(out, wc)
			continue
		}
		wc.Inspected = true
		if ins.Config.Image != "" {
			wc.Image = ins.Config.Image
		}
		wc.Privileged = ins.HostConfig.Privileged
		wc.HostNetwork = ins.HostConfig.NetworkMode == "host"
		wc.HostPID = ins.HostConfig.PidMode == "host"
		for _, capName := range ins.HostConfig.CapAdd {
			capName = strings.TrimPrefix(strings.ToUpper(capName), "CAP_")
			if rootCaps[capName] && !slices.Contains(wc.Caps, capName) {
				wc.Caps = append(wc.Caps, capName)
			}
		}
		sort.Strings(wc.Caps)
		for _, m := range ins.Mounts {
			if m.Type != "bind" || !sensitiveMount(m.Source) {
				continue
			}
			if c.State == "running" && strings.HasSuffix(path.Clean(m.Source), "docker.sock") {
				stale, known := h.staleSocket(ins.State.Pid, m.Source, m.Destination)
				wc.StaleSocket = wc.StaleSocket || stale
				wc.SocketUnknown = wc.SocketUnknown || !known
			}
			entry := trimTo(path.Clean(m.Source), 200) + ":" + trimTo(m.Destination, 200)
			if !m.RW {
				entry += ":ro"
			}
			if len(wc.HostMounts) < 32 {
				wc.HostMounts = append(wc.HostMounts, entry)
			}
		}
		sort.Strings(wc.HostMounts)
		for _, d := range ins.HostConfig.Devices {
			if hostDevice(d.PathOnHost) && len(wc.Devices) < 16 {
				wc.Devices = append(wc.Devices, trimTo(path.Clean(d.PathOnHost), 200))
			}
		}
		sort.Strings(wc.Devices)
		wc.SecretEnv = setEnvNames(ins.Config.Env)
		out = append(out, wc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, complete
}

// staleSocket reports whether the socket a container sees at dest is a
// different file than the host has at source now. Both are looked at from
// the host, through the container's root under /proc, and only compared.
// known is false when either could not be looked at.
func (h *Host) staleSocket(pid int, source, dest string) (stale, known bool) {
	if pid <= 0 {
		return false, false
	}
	// A bind mount follows a link at the source, so the host side does too.
	host, err := os.Stat(h.path(path.Clean(source)))
	if err != nil {
		return false, false
	}
	inside, err := lstatInRoot(h.path("/proc/"+strconv.Itoa(pid)+"/root"), dest)
	if err != nil {
		return false, false
	}
	return !os.SameFile(host, inside), true
}

// lstatInRoot looks at p the way a process whose root is root would see
// it. A link is followed inside root: an absolute one starts again at
// root, not at the host's own root, which is where the kernel would take
// it when the path is walked from outside.
func lstatInRoot(root, p string) (os.FileInfo, error) {
	todo := strings.Split(path.Clean("/"+p), "/")
	var cur []string
	for hops := 0; len(todo) > 0; {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(cur) > 0 {
				cur = cur[:len(cur)-1]
			}
			continue
		}
		full := filepath.Join(root, filepath.Join(cur...), c)
		fi, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if len(todo) == 0 {
				return fi, nil
			}
			cur = append(cur, c)
			continue
		}
		if hops++; hops > 20 {
			return nil, errors.New("too many links")
		}
		target, err := os.Readlink(full)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(target, "/") {
			cur = nil
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return os.Lstat(filepath.Join(root, filepath.Join(cur...)))
}

// goneContainers reads Docker's events since a time and returns the
// containers that were created and are no longer listed.
func (h *Host) goneContainers(ctx context.Context, list []dockerContainer, since int64) ([]proto.GoneContainer, error) {
	events, err := h.Docker.containerEvents(ctx, since, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	// List again: a container created after the first list is in the
	// events and not in that list, and it is not gone.
	now, err := h.Docker.containers(ctx)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, c := range append(list, now...) {
		have[c.ID] = true
	}
	var out []proto.GoneContainer
	seen := map[string]bool{}
	for _, e := range events {
		if e.Action != "create" || have[e.Actor.ID] || seen[e.Actor.ID] {
			continue
		}
		if len(out) >= watchMaxGone {
			// A list that was cut is not a complete read.
			return out, errors.New("too many short-lived containers for one report")
		}
		seen[e.Actor.ID] = true
		out = append(out, proto.GoneContainer{
			Name: trimTo(e.Actor.Attributes["name"], 100), Image: trimTo(e.Actor.Attributes["image"], 200), CreatedAt: time.Unix(e.Time, 0).UTC(),
		})
	}
	return out, nil
}

// setEnvNames returns which watched names have a non-empty value. The
// values are dropped here.
func setEnvNames(env []string) []string {
	var out []string
	for _, e := range env {
		name, value, _ := strings.Cut(e, "=")
		if value != "" && slices.Contains(proto.WatchedEnv, name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- SSH logins ------------------------------------------------------------

// "2026-12-03T19:52:24+0530 host sshd[812]: Accepted publickey for root from 14.161.27.56 port 51234 ssh2: ED25519 SHA256:Rk..."
var acceptedRe = regexp.MustCompile(`^(\S+) \S+ sshd(?:-session)?(?:\[\d+\])?: Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: (\S+) (SHA256:[A-Za-z0-9+/=]+))?`)

// sshLogins lists the logins sshd accepted in the last minutes. ok is false
// when the journal could not be read, so an empty list is not "no logins".
// cut is true when the list was too long: the oldest are returned, so the
// caller can move its cursor forward and ask for the rest.
func (h *Host) sshLogins(ctx context.Context, minutes int, after int64) (logins []proto.SSHLogin, cut, ok bool) {
	out, err := h.output(ctx, 30*time.Second, "journalctl", "-u", "ssh", "-u", "sshd", "--since", "-"+strconv.Itoa(minutes)+"min", "-o", "short-iso", "--no-pager")
	if err != nil {
		return []proto.SSHLogin{}, false, false
	}
	logins = parseAccepted(out)
	if after > 0 {
		// Drop what the caller already has before cutting, so a cut list
		// always starts where the last one stopped.
		cursor := time.Unix(after, 0)
		kept := logins[:0]
		for _, l := range logins {
			if l.At.After(cursor) {
				kept = append(kept, l)
			}
		}
		logins = kept
	}
	if len(logins) > watchMaxLogins {
		logins, cut = logins[:watchMaxLogins], true
	}
	return logins, cut, true
}

func parseAccepted(out string) []proto.SSHLogin {
	logins := []proto.SSHLogin{}
	for _, line := range strings.Split(out, "\n") {
		m := acceptedRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		at, ok := parseJournalTime(m[1])
		if !ok {
			continue
		}
		logins = append(logins, proto.SSHLogin{
			At: at, Method: trimTo(m[2], 40), User: trimTo(m[3], 64), From: trimTo(m[4], 64),
			Fingerprint: trimTo(m[6], 100), Certificate: strings.Contains(m[5], "-CERT"),
		})
	}
	return logins
}

func parseJournalTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339, "2006-01-02T15:04:05.000000-0700", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ---- Keys ------------------------------------------------------------------

// watchKeys lists the fingerprint of every authorized key of every login
// account. ok is false when some key file could not be read in full, and
// gapUsers names the logins that happened to. It is empty when the list of
// logins itself could not be read.
func (h *Host) watchKeys() (out []proto.WatchKey, gapUsers []string, ok bool) {
	out = []proto.WatchKey{}
	raw, err := h.readFile("/etc/passwd")
	if err != nil {
		return out, nil, false
	}
	ok = true
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || noLoginShells[f[6]] || f[6] == "" {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			keys, gaps := h.authorizedKeys(f[5], filepath.Join(".ssh", name))
			if len(gaps) > 0 {
				ok = false
				if !slices.Contains(gapUsers, f[0]) && len(gapUsers) < 200 {
					gapUsers = append(gapUsers, trimTo(f[0], 64))
				}
			}
			for _, k := range keys {
				id := f[0] + " " + k.Fingerprint
				if k.Fingerprint == "" || seen[id] {
					continue
				}
				seen[id] = true
				out = append(out, proto.WatchKey{User: f[0], Fingerprint: k.Fingerprint})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].User != out[j].User {
			return out[i].User < out[j].User
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	sort.Strings(gapUsers)
	return out, gapUsers, ok
}

// ---- Startup items ---------------------------------------------------------

// startupDirs are read one level deep. In the systemd directories the
// entries of *.wants, *.requires and *.d are read too, because a link
// there is what enables a unit.
var startupDirs = []struct {
	dir     string
	systemd bool
}{
	{"/etc/systemd/system", true},
	{"/usr/local/lib/systemd/system", true},
	{"/etc/cron.d", false},
	{"/etc/cron.hourly", false},
	{"/etc/cron.daily", false},
	{"/etc/cron.weekly", false},
	{"/etc/cron.monthly", false},
	{"/var/spool/cron", false},
	{"/var/spool/cron/crontabs", false},
	{"/etc/init.d", false},
	{"/etc/profile.d", false},
	{"/etc/update-motd.d", false},
	{"/usr/local/bin", false},
	{"/usr/local/sbin", false},
}

// startupFiles are single files that run something at boot or for every
// process.
var startupFiles = []string{"/etc/crontab", "/etc/rc.local", "/etc/ld.so.preload", "/etc/anacrontab"}

// snapMountRe matches the mount units snapd rewrites on every snap
// refresh. They carry a new revision number each time, so listing them
// would report every refresh. A mount unit runs no program of its own.
var snapMountRe = regexp.MustCompile(`^snap-[A-Za-z0-9_.\-]+\.mount$`)

// startupItems lists the files that start something. ok is false when a
// directory could not be read or the list was cut short.
func (h *Host) startupItems() ([]proto.StartupItem, bool) {
	items := []proto.StartupItem{}
	ok := true
	add := func(p string) {
		if len(items) >= watchMaxStartup {
			ok = false
			return
		}
		sum, good := h.startupSum(p)
		if !good {
			ok = false
			return
		}
		if sum != "" {
			items = append(items, proto.StartupItem{Path: p, Sum: sum})
		}
	}
	for _, f := range startupFiles {
		add(f)
	}
	for _, d := range startupDirs {
		entries, err := os.ReadDir(h.path(d.dir))
		if err != nil {
			if !os.IsNotExist(err) {
				ok = false
			}
			continue
		}
		for _, e := range entries {
			name := e.Name()
			full := d.dir + "/" + name
			if !e.IsDir() {
				if d.systemd && snapMountRe.MatchString(name) {
					continue
				}
				add(full)
				continue
			}
			if !d.systemd || !(strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".d")) {
				continue
			}
			sub, err := os.ReadDir(h.path(full))
			if err != nil {
				ok = false
				continue
			}
			for _, se := range sub {
				if se.IsDir() || snapMountRe.MatchString(se.Name()) {
					continue
				}
				add(full + "/" + se.Name())
			}
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items, ok
}

// startupSum identifies one file without returning its contents. A missing
// file gives "", true. A link is never followed.
func (h *Host) startupSum(p string) (string, bool) {
	full := h.path(p)
	fi, err := os.Lstat(full)
	if err != nil {
		return "", os.IsNotExist(err)
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(full)
		if err != nil {
			return "", false
		}
		return "link:" + trimTo(target, 300), true
	case !fi.Mode().IsRegular():
		return "special:" + fi.Mode().Type().String(), true
	case fi.Size() > watchHashLimit:
		return "size:" + strconv.FormatInt(fi.Size(), 10) + ":" + strconv.FormatInt(fi.ModTime().Unix(), 10), true
	}
	raw, truncated, err := h.readRegular(p, watchHashLimit)
	if err != nil {
		return "", os.IsNotExist(err)
	}
	if truncated {
		return "size:" + strconv.FormatInt(fi.Size(), 10) + ":" + strconv.FormatInt(fi.ModTime().Unix(), 10), true
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), true
}
