package hostops

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

const (
	defenceMaxFindings = 200
	defenceMaxBans     = 2000
	defenceMaxPackages = 50
	defenceBudget      = 150 * time.Second
	// detectorSettle is how long a detector must have run before "it has
	// read nothing" means anything.
	detectorSettle = time.Hour
	// bouncerStaleAfter is how long a bouncer may go without asking the
	// detector for decisions.
	bouncerStaleAfter = 15 * time.Minute
)

// Defences reports the defences that look fine and are not working: saved
// firewall rules that will not load, a detector that reads nothing, a key
// that only looks restricted, a package no source can upgrade, and an app
// still waiting for its first user. It changes nothing: every program it
// runs is a listing or a dry run.
//
// caller is the address the SSH session came from. ssh-dispatch passes it
// on, because sudo starts the helper with an empty environment.
func (h *Host) Defences(ctx context.Context, caller string) (proto.DefenceReport, error) {
	rep := proto.DefenceReport{Revision: proto.DefenceRevision, Findings: []proto.DefenceFinding{}, Bans: []string{}, Checked: []string{}, Gaps: []string{}}
	gap := func(name string) { rep.Gaps = addGap(rep.Gaps, name) }
	add := func(code, subject, detail string) {
		if len(rep.Findings) >= defenceMaxFindings {
			// A finding that does not fit is not a clean result for its
			// part. The gap keeps what the control plane already knows.
			gap(proto.DefenceGapOf[code])
			return
		}
		rep.Findings = append(rep.Findings, proto.DefenceFinding{Code: code, Subject: trimTo(subject, 200), Detail: trimTo(detail, 300)})
	}
	// The whole report has one deadline, under the control plane's own.
	// A part that runs out of time is a gap.
	ctx, cancel := context.WithTimeout(ctx, defenceBudget)
	defer cancel()
	checked := func(name string) { rep.Checked = append(rep.Checked, name) }

	if !h.looseKeys(add) {
		gap(proto.GapDefenceKeys)
	}
	saved, ok := h.firewallFiles(ctx, add, checked)
	if !ok {
		gap(proto.GapDefenceFirewall)
	}
	live, liveOK := h.output(ctx, 20*time.Second, "iptables-save")
	if len(saved) > 0 {
		if liveOK != nil {
			gap(proto.GapDefenceFirewall)
		} else {
			h.firewallDrift(saved, live, add)
		}
	}
	var containers []dockerContainer
	containersKnown := true
	if h.Docker != nil {
		list, err := h.Docker.containers(ctx)
		if err != nil {
			gap(proto.GapDefenceSetup)
			containersKnown = false
		}
		containers = list
	}
	crowdsecOK, fail2banOK := h.detectors(ctx, detectorInputs{rules: live, haveRules: liveOK == nil, containers: len(containers) > 0, containersKnown: containersKnown}, add, checked)
	if !crowdsecOK {
		gap(proto.GapDefenceCrowdsec)
	}
	if !fail2banOK {
		gap(proto.GapDefenceFail2ban)
	}
	bans, ok := h.bans(ctx)
	rep.Bans = bans
	if !ok {
		gap(proto.GapDefenceBans)
	}
	if !h.packageSources(ctx, add, checked) {
		gap(proto.GapDefencePackages)
	}
	if !h.unclaimedSetup(ctx, containers, add, checked) {
		gap(proto.GapDefenceSetup)
	}
	kex, ok := h.sshKex(ctx, checked)
	rep.SSHKex = kex
	if !ok {
		gap(proto.GapDefenceKex)
	}
	if ip, err := netip.ParseAddr(caller); err == nil {
		rep.Caller = ip.Unmap().String()
	}
	sort.Strings(rep.Gaps)
	sort.Strings(rep.Checked)
	return rep, nil
}

type addFinding func(code, subject, detail string)

// ---- Keys ------------------------------------------------------------------

// looseKeys finds key lines with limiting options and no forced command.
// "restrict" and "permitopen" limit forwarding. Neither stops a command.
func (h *Host) looseKeys(add addFinding) bool {
	raw, err := h.readFile("/etc/passwd")
	if err != nil {
		return false
	}
	// With a ForceCommand in sshd_config a key may be limited there, for
	// example to SFTP. Which logins it covers is not worked out, so no
	// key is called loose.
	if h.sshForceCommand() {
		return true
	}
	ok := true
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || noLoginShells[f[6]] || f[6] == "" || limitedShells[filepath.Base(f[6])] {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			keys, gaps := h.authorizedKeys(f[5], filepath.Join(".ssh", name))
			if len(gaps) > 0 {
				ok = false
			}
			for _, k := range keys {
				if k.Limiting && !k.HasCommand {
					add(proto.DefenceLooseKey, f[0]+" "+k.Fingerprint, trimTo(printable(k.Comment), 100))
				}
			}
		}
	}
	return ok
}

// limitedShells are login shells that run only a fixed set of commands.
var limitedShells = map[string]bool{"git-shell": true, "rssh": true, "scponly": true}

var forceCommandRe = regexp.MustCompile(`(?im)^\s*ForceCommand\s`)

// sshForceCommand reports whether sshd_config or a file in sshd_config.d
// has a ForceCommand line. A file that cannot be read counts as true.
func (h *Host) sshForceCommand() bool {
	files := []string{sshdConfig}
	entries, err := os.ReadDir(h.path(sshdConfigDir))
	if err != nil && !os.IsNotExist(err) {
		return true
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		if len(files) > maxSSHDConfigs {
			// More files than are read: one of the rest may hold it.
			return true
		}
		files = append(files, sshdConfigDir+"/"+e.Name())
	}
	for _, p := range files {
		raw, trunc, err := h.readRegular(p, maxSSHDConfig)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || trunc || forceCommandRe.Match(raw) {
			return true
		}
	}
	return false
}

// printable replaces what is not a printable character, so a name or a
// comment someone chose cannot break a notification.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// ---- Firewall --------------------------------------------------------------

// firewallRestores are the files a boot loads firewall rules from, and the
// program whose own dry run says whether each will load.
var firewallRestores = []struct {
	path string
	tool string
	args []string
}{
	{"/etc/iptables/rules.v4", "iptables-restore", []string{"--test"}},
	{"/etc/iptables/rules.v6", "ip6tables-restore", []string{"--test"}},
	{"/etc/sysconfig/iptables", "iptables-restore", []string{"--test"}},
	{"/etc/sysconfig/ip6tables", "ip6tables-restore", []string{"--test"}},
	{"/etc/nftables.conf", "nft", []string{"-c", "-f"}},
}

// firewallFiles tests each saved rules file. It returns the IPv4 iptables
// files that passed, for the comparison with the live rules.
func (h *Host) firewallFiles(ctx context.Context, add addFinding, checked func(string)) (passed []string, ok bool) {
	ok = true
	for _, f := range firewallRestores {
		fi, err := os.Lstat(h.path(f.path))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		checked(f.path)
		res, err := h.Run.Run(ctx, 20*time.Second, f.tool, append(append([]string{}, f.args...), f.path)...)
		if err != nil {
			// The program is missing or timed out. Nothing is known.
			ok = false
			continue
		}
		if res.Exit != 0 {
			// Only a parse error is a finding. A held lock, a missing
			// kernel module, or IPv6 turned off also fail the test and
			// say nothing about the file.
			line := strings.ToLower(restoreLineRe.FindString(string(res.Stderr)))
			if line == "" && !(f.tool == "nft" && strings.Contains(string(res.Stderr), "syntax error")) {
				ok = false
				continue
			}
			// Only the line number leaves the server, never the rule on it.
			add(proto.DefenceFirewallWontLoad, f.path, line)
			continue
		}
		if f.tool == "iptables-restore" {
			passed = append(passed, f.path)
		}
	}
	return passed, ok
}

var restoreLineRe = regexp.MustCompile(`(?i)\bline:? ?\d+`)

// dynamicRuleRe matches INPUT rules that other programs add at run time. A
// saved file is not expected to hold them.
var dynamicRuleRe = regexp.MustCompile(`(?i)f2b-|crowdsec|ts-input|DOCKER|KUBE-|cali-|LIBVIRT|ufw-`)

func inputRules(rules string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(rules, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if strings.HasPrefix(line, "-A INPUT ") && !dynamicRuleRe.MatchString(line) {
			out[line] = true
		}
	}
	return out
}

// firewallDrift compares the INPUT chain of each saved file with the live
// one. Only counts are reported, never a rule.
func (h *Host) firewallDrift(saved []string, live string, add addFinding) {
	cur := inputRules(live)
	for _, p := range saved {
		raw, truncated, err := h.readRegular(p, 2<<20)
		if err != nil || truncated {
			continue
		}
		file := inputRules(string(raw))
		unsaved, missing := 0, 0
		for r := range cur {
			if !file[r] {
				unsaved++
			}
		}
		for r := range file {
			if !cur[r] {
				missing++
			}
		}
		if unsaved+missing > 0 {
			add(proto.DefenceFirewallDrift, p, strconv.Itoa(unsaved)+" live INPUT rules are not saved, "+strconv.Itoa(missing)+" saved rules are not live")
		}
	}
}

// ---- Detectors -------------------------------------------------------------

// unitActive reports whether a unit is running. known is false when
// systemd did not give one of its own answers: the unit is then neither
// running nor stopped as far as this report can tell.
func (h *Host) unitActive(ctx context.Context, unit string) (active, known bool) {
	res, err := h.Run.Run(ctx, 10*time.Second, "systemctl", "is-active", unit)
	if err != nil {
		return false, false
	}
	switch strings.TrimSpace(string(res.Stdout)) {
	case "active":
		return true, true
	case "inactive", "failed", "unknown", "activating", "deactivating", "reloading":
		return false, true
	}
	return false, false
}

// unitAge is how long a unit's main process has run. ok is false when
// that cannot be worked out.
func (h *Host) unitAge(ctx context.Context, unit string) (age time.Duration, ok bool) {
	out, err := h.output(ctx, 10*time.Second, "systemctl", "show", unit, "--property=MainPID", "--value")
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		return 0, false
	}
	// Field 22 of stat is the start time in clock ticks since boot, 100 a
	// second on Linux. The name in brackets may hold spaces.
	raw, err := os.ReadFile(h.path("/proc/" + strconv.Itoa(pid) + "/stat"))
	if err != nil {
		return 0, false
	}
	line := string(raw)
	f := strings.Fields(line[strings.LastIndexByte(line, ')')+1:])
	if len(f) < 20 {
		return 0, false
	}
	start, err := strconv.ParseFloat(f[19], 64)
	if err != nil {
		return 0, false
	}
	raw, err = os.ReadFile(h.path("/proc/uptime"))
	if err != nil {
		return 0, false
	}
	up, err := strconv.ParseFloat(strings.Fields(string(raw) + " x")[0], 64)
	if err != nil || up < start/100 {
		return 0, false
	}
	return time.Duration((up - start/100) * float64(time.Second)), true
}

// detectorInputs is what the detector checks need from the rest of the report.
type detectorInputs struct {
	rules           string
	haveRules       bool
	containers      bool
	containersKnown bool
}

// detectors checks CrowdSec and fail2ban when they run. ok is false when a
// running one did not answer in a form this code reads.
func (h *Host) detectors(ctx context.Context, in detectorInputs, add addFinding, checked func(string)) (crowdsecOK, ok bool) {
	crowdsecOK, ok = true, true
	if active, known := h.unitActive(ctx, "crowdsec"); !known {
		crowdsecOK = false
	} else if active {
		checked("crowdsec")
		crowdsecOK = h.crowdsec(ctx, in, add)
	}
	if active, known := h.unitActive(ctx, "fail2ban"); !known {
		ok = false
	} else if active {
		checked("fail2ban")
		out, err := h.output(ctx, 15*time.Second, "fail2ban-client", "status")
		switch {
		case err != nil:
			ok = false
		case jailCountRe.MatchString(out):
			if jailCountRe.FindStringSubmatch(out)[1] == "0" {
				add(proto.DefenceNoJails, "fail2ban", "")
			}
		default:
			ok = false
		}
	}
	return crowdsecOK, ok
}

var jailCountRe = regexp.MustCompile(`Number of jail:\s*(\d+)`)

func (h *Host) crowdsec(ctx context.Context, in detectorInputs, add addFinding) bool {
	ok := true
	// {"acquisition": {"file:/var/log/auth.log": {"reads": 12, ...}}, ...}
	var metrics struct {
		Acquisition map[string]map[string]float64 `json:"acquisition"`
	}
	out, err := h.output(ctx, 30*time.Second, "cscli", "metrics", "-o", "json")
	if err != nil || json.Unmarshal([]byte(out), &metrics) != nil {
		ok = false
	} else if age, known := h.unitAge(ctx, "crowdsec"); !known || age < detectorSettle {
		// Too early to say it reads nothing, or its age is unknown. That
		// is not a clean answer, so what was known before stays.
		ok = false
	} else {
		total := 0.0
		for _, m := range metrics.Acquisition {
			total += m["reads"]
		}
		if total == 0 {
			add(proto.DefenceDetectorBlind, "crowdsec", "it has read no log line since it started")
		} else {
			sources := make([]string, 0, len(metrics.Acquisition))
			for name := range metrics.Acquisition {
				sources = append(sources, name)
			}
			sort.Strings(sources)
			for _, name := range sources {
				if metrics.Acquisition[name]["reads"] == 0 {
					add(proto.DefenceDetectorBlind, "crowdsec "+name, "no line read from this source since it started")
				}
			}
		}
	}
	var bouncers []struct {
		Name     string     `json:"name"`
		LastPull *time.Time `json:"last_pull"`
		Revoked  bool       `json:"revoked"`
	}
	out, err = h.output(ctx, 20*time.Second, "cscli", "bouncers", "list", "-o", "json")
	if err != nil || (out != "null" && json.Unmarshal([]byte(out), &bouncers) != nil) {
		return false
	}
	firewall := false
	live, fresh := 0, 0
	for _, b := range bouncers {
		if b.Revoked {
			continue
		}
		live++
		firewall = firewall || strings.Contains(strings.ToLower(b.Name), "firewall")
		if b.LastPull != nil && time.Since(*b.LastPull) <= bouncerStaleAfter {
			fresh++
		}
	}
	// A reinstalled bouncer leaves its old registration behind, so one
	// idle entry is normal. All of them idle is not.
	switch {
	case live == 0:
		add(proto.DefenceBouncerMissing, "crowdsec", "it decides who to ban and nothing enforces it")
	case fresh == 0:
		add(proto.DefenceBouncerStale, "crowdsec", "no bouncer has asked for decisions in the last 15 minutes")
	}
	// A firewall bouncer hooked into INPUT only does not see traffic to
	// published container ports, which goes through FORWARD.
	if firewall && (!in.haveRules || !in.containersKnown) {
		// Whether the bouncer covers container traffic cannot be told.
		ok = false
	}
	if firewall && in.haveRules && in.containersKnown && in.containers {
		input, docker := false, false
		for _, line := range strings.Split(in.rules, "\n") {
			if !strings.Contains(strings.ToLower(line), "crowdsec") {
				continue
			}
			input = input || strings.HasPrefix(line, "-A INPUT")
			docker = docker || strings.HasPrefix(line, "-A DOCKER-USER") || strings.HasPrefix(line, "-A FORWARD")
		}
		if input && !docker {
			add(proto.DefenceBouncerUnhooked, "crowdsec DOCKER-USER", "bans apply to the host and not to published container ports")
		}
	}
	return ok
}

// ---- Bans ------------------------------------------------------------------

var ipRe = regexp.MustCompile(`[0-9a-fA-F:.]{3,45}`)

// bans lists the addresses the server's own blockers have banned. Only
// addresses are returned, never the reason or the log line behind one.
func (h *Host) bans(ctx context.Context) ([]string, bool) {
	out := []string{}
	seen := map[string]bool{}
	ok := true
	add := func(s string) {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || seen[ip.String()] {
			return
		}
		if len(out) >= defenceMaxBans {
			ok = false
			return
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	crowdsec, known := h.unitActive(ctx, "crowdsec")
	if !known {
		ok = false
	}
	if crowdsec {
		var alerts []struct {
			Decisions []struct {
				Value string `json:"value"`
				Type  string `json:"type"`
				Scope string `json:"scope"`
			} `json:"decisions"`
		}
		raw, err := h.output(ctx, 30*time.Second, "cscli", "decisions", "list", "--limit", "0", "-o", "json")
		if err != nil || (raw != "null" && raw != "" && json.Unmarshal([]byte(raw), &alerts) != nil) {
			ok = false
		}
		for _, a := range alerts {
			for _, d := range a.Decisions {
				if strings.EqualFold(d.Type, "ban") && strings.EqualFold(d.Scope, "ip") {
					add(d.Value)
				}
			}
		}
	}
	fail2ban, known := h.unitActive(ctx, "fail2ban")
	if !known {
		ok = false
	}
	if fail2ban {
		// [{'sshd': ['203.0.113.7', '198.51.100.2']}]
		raw, err := h.output(ctx, 15*time.Second, "fail2ban-client", "banned")
		if err != nil {
			ok = false
		}
		for _, m := range ipRe.FindAllString(raw, -1) {
			add(m)
		}
	}
	sort.Strings(out)
	return out, ok
}

// ---- Package sources -------------------------------------------------------

// releaseNames are the release code names of each family. A source that
// names another one of the same family is left over from an older release.
var releaseNames = map[string][]string{
	"ubuntu": {"trusty", "xenial", "bionic", "focal", "jammy", "noble", "oracular", "plucky", "questing"},
	"debian": {"stretch", "buster", "bullseye", "bookworm", "trixie", "forky"},
}

var kernelPackageRe = regexp.MustCompile(`^linux-[a-z-]+-\d`)

func (h *Host) packageSources(ctx context.Context, add addFinding, checked func(string)) bool {
	ok := true
	switch {
	case fileExists(h.path("/usr/bin/apt")) || fileExists(h.path("/usr/bin/apt-get")):
		checked("apt")
		// "docker-ce/now 5:27.0 amd64 [installed,local]": no source has it.
		out, err := h.output(ctx, 60*time.Second, "apt", "list", "--installed")
		if err != nil {
			ok = false
		}
		n := 0
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasSuffix(strings.TrimSpace(line), ",local]") {
				continue
			}
			name, _, _ := strings.Cut(line, "/")
			// An older kernel is its own package name, and every server
			// keeps one or two that the archive has dropped.
			if kernelPackageRe.MatchString(name) {
				continue
			}
			if n++; n <= defenceMaxPackages {
				add(proto.DefencePackageNoSource, "package "+name, "")
			}
		}
		h.oldSources(add)
	case fileExists(h.path("/usr/bin/dnf")):
		checked("dnf")
		// "name.arch  version  @System" for packages no repository has.
		// A repository with no cached metadata must fail the command:
		// skipped, every package from it would look like it has no source.
		out, err := h.output(ctx, 90*time.Second, "dnf", "-q", "-C", "--setopt=*.skip_if_unavailable=False", "list", "extras")
		if err != nil {
			ok = false
		}
		n := 0
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) != 3 || !strings.Contains(f[0], ".") {
				continue
			}
			if n++; n <= defenceMaxPackages {
				add(proto.DefencePackageNoSource, "package "+f[0], "")
			}
		}
	}
	if fileExists(h.path("/etc/logrotate.conf")) {
		checked("logrotate")
		// -d is a dry run: it reads the configuration and rotates nothing.
		res, err := h.Run.Run(ctx, 60*time.Second, "logrotate", "-d", "/etc/logrotate.conf")
		if err != nil {
			ok = false
		} else {
			for _, line := range strings.Split(string(res.Stderr), "\n") {
				if strings.HasPrefix(line, "error:") {
					add(proto.DefenceLogrotate, "logrotate", logrotateErrorKind(line))
					break
				}
			}
		}
	}
	return ok
}

// logrotateErrorKind names the kind of error. The line itself can quote a
// path under a home directory, so only the kind is returned.
func logrotateErrorKind(line string) string {
	switch {
	case strings.Contains(line, "duplicate log entry"):
		return "two configuration files rotate the same log"
	case strings.Contains(line, "bad file mode"), strings.Contains(line, "insecure permissions"), strings.Contains(line, "world writable"):
		return "a configuration file or log directory has unsafe permissions"
	case strings.Contains(line, "unknown option"), strings.Contains(line, "unexpected"):
		return "a configuration file does not parse"
	}
	return "its dry run reports an error"
}

var disabledStanzaRe = regexp.MustCompile(`(?im)^Enabled:[ \t]*(no|false|0)[ \t]*$`)

// oldSources flags apt sources whose suite is another release of the same
// family as the one installed.
func (h *Host) oldSources(add addFinding) {
	raw, err := h.readFile("/etc/os-release")
	if err != nil {
		return
	}
	var id, codename string
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "ID":
			id = strings.Trim(v, `"`)
		case "VERSION_CODENAME":
			codename = strings.Trim(v, `"`)
		}
	}
	names := releaseNames[id]
	if codename == "" || len(names) == 0 {
		return
	}
	old := func(suite string) bool {
		base, _, _ := strings.Cut(suite, "-")
		base, _, _ = strings.Cut(base, "/")
		if base == codename {
			return false
		}
		for _, n := range names {
			if n == base {
				return true
			}
		}
		return false
	}
	files := []string{"/etc/apt/sources.list"}
	if entries, err := os.ReadDir(h.path("/etc/apt/sources.list.d")); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".list") || strings.HasSuffix(e.Name(), ".sources") {
				files = append(files, "/etc/apt/sources.list.d/"+e.Name())
			}
		}
	}
	for _, p := range files {
		raw, _, err := h.readRegular(p, 1<<20)
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		// A deb822 file is stanzas with blank lines between them, and
		// "Enabled: no" turns one off. The one-line format has no stanzas,
		// and a commented-out line starts with "#".
		var lines []string
		for _, stanza := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n\n") {
			if !disabledStanzaRe.MatchString(stanza) {
				lines = append(lines, strings.Split(stanza, "\n")...)
			}
		}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			var suites []string
			switch {
			case strings.HasPrefix(line, "deb ") || strings.HasPrefix(line, "deb-src "):
				f := strings.Fields(line)[1:]
				// Skip "[options]", which may hold spaces.
				for len(f) > 0 && strings.HasPrefix(f[0], "[") {
					for len(f) > 0 && !strings.HasSuffix(f[0], "]") {
						f = f[1:]
					}
					if len(f) > 0 {
						f = f[1:]
					}
				}
				if len(f) >= 2 {
					suites = f[1:2]
				}
			case strings.HasPrefix(line, "Suites:"):
				suites = strings.Fields(strings.TrimPrefix(line, "Suites:"))
			}
			for _, s := range suites {
				if old(s) && !seen[s] {
					seen[s] = true
					add(proto.DefenceOldSource, "source "+p+" "+s, "this server runs "+codename)
				}
			}
		}
	}
}

// ---- Setup pages -----------------------------------------------------------

// setupProbe asks a local port one fixed question and returns the HTTP
// status. Tests replace it.
var setupProbe = func(ctx context.Context, scheme string, port int, path string) (int, error) {
	client := &http.Client{
		Timeout: 4 * time.Second,
		// The certificate of a container on loopback is self-signed.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}, //nolint:gosec
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://127.0.0.1:"+strconv.Itoa(port)+path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// setupApps are apps whose first-run page takes whoever arrives first, and
// the one request that says whether that has happened yet.
var setupApps = []struct {
	name      string
	image     string
	path      string
	unclaimed int
	claimed   int
	https     map[int]bool
	// identify are paths the app, and little else, answers with 200.
	identify []string
}{
	// Portainer answers 204 once an administrator exists and 404 before.
	{name: "Portainer", image: "portainer/portainer", path: "/api/users/admin/check", unclaimed: http.StatusNotFound, claimed: http.StatusNoContent, https: map[int]bool{9443: true},
		identify: []string{"/api/system/status", "/api/status"}},
}

// onLoopback are the bind addresses of a published port that 127.0.0.1 reaches.
var onLoopback = map[string]bool{"": true, "0.0.0.0": true, "::": true, "127.0.0.1": true}

func (h *Host) isApp(ctx context.Context, scheme string, port int, paths []string) bool {
	for _, p := range paths {
		if status, err := setupProbe(ctx, scheme, port, p); err == nil && status == http.StatusOK {
			return true
		}
	}
	return false
}

// unclaimedSetup asks each known app, on the port its container publishes,
// whether its first user exists. Requests go to 127.0.0.1 only.
func (h *Host) unclaimedSetup(ctx context.Context, list []dockerContainer, add addFinding, checked func(string)) bool {
	ok := true
	for _, c := range list {
		if c.State != "running" {
			continue
		}
		for _, app := range setupApps {
			if !strings.Contains(strings.ToLower(c.Image), app.image) {
				continue
			}
			name := c.ID
			if len(c.Names) > 0 {
				name = strings.TrimPrefix(c.Names[0], "/")
			}
			answered, probeable, elsewhere := false, false, false
			for _, p := range c.Ports {
				// An unpublished port is not reachable at all.
				if p.PublicPort <= 0 || p.Type != "tcp" || !(p.PrivatePort == 9000 || p.PrivatePort == 9443) {
					continue
				}
				// A port bound to one address may have another service on
				// loopback, so it is not asked. It is still published.
				if !onLoopback[p.IP] {
					elsewhere = true
					continue
				}
				probeable = true
				scheme := "http"
				if app.https[p.PrivatePort] {
					scheme = "https"
				}
				status, err := setupProbe(ctx, scheme, p.PublicPort, app.path)
				if err != nil {
					continue
				}
				switch status {
				case app.claimed:
					answered = true
				case app.unclaimed:
					// Any web server answers 404 to a path it does not
					// know. It counts only when the app says who it is.
					if h.isApp(ctx, scheme, p.PublicPort, app.identify) {
						add(proto.DefenceUnclaimed, strings.ToLower(app.name)+" "+name, app.name+" on port "+strconv.Itoa(p.PublicPort)+" has no administrator yet")
						answered = true
					}
				}
				if answered {
					break
				}
			}
			if !probeable {
				// Published only where it cannot be asked from here: its
				// state is unknown. Not published at all: nothing to claim.
				if elsewhere {
					ok = false
				}
				continue
			}
			checked(strings.ToLower(app.name) + " setup")
			if !answered {
				ok = false
			}
		}
	}
	return ok
}
