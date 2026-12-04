package hostops

import (
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

const (
	composeMaxFiles  = 100
	composeMaxIssues = 300
	composeMaxDirs   = 2000
	composeFileLimit = 1 << 20
)

// composeNames are the file names compose looks for in a directory.
var composeNames = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

// composeScanRoots are searched for compose files that are not running:
// the directory itself and the directories one level below it. Each home
// directory is searched the same way.
var composeScanRoots = []string{"/opt", "/srv", "/root", "/docker", "/data"}

// composeIssues reads the compose files on the server and lists what in
// them lets a service reach the host or stand open. It returns no values:
// an environment variable is named, never quoted. ok is false when a file
// a running project uses could not be read, or the list was cut short. A
// file that a user who cannot act as root is able to change is not read.
func (h *Host) composeIssues(list []dockerContainer) (issues []proto.ComposeIssue, files int, ok bool) {
	issues = []proto.ComposeIssue{}
	ok = true
	deployed := map[string]bool{}
	var paths []string
	add := func(p string, running bool) {
		p = path.Clean(p)
		if !path.IsAbs(p) || !(strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			return
		}
		if _, seen := deployed[p]; !seen {
			paths = append(paths, p)
		}
		deployed[p] = deployed[p] || running
	}
	for _, c := range list {
		for _, p := range strings.Split(c.Labels["com.docker.compose.project.config_files"], ",") {
			if p = strings.TrimSpace(p); p != "" {
				add(p, true)
			}
		}
	}
	scanned, scannedAll := h.scanComposeFiles()
	if !scannedAll {
		// The files that were not reached may hold a finding from last
		// time. A partial list must not resolve it.
		ok = false
	}
	for _, p := range scanned {
		add(p, false)
	}
	sort.Strings(paths)
	if len(paths) > composeMaxFiles {
		paths, ok = paths[:composeMaxFiles], false
	}
	for _, p := range paths {
		if _, err := os.Lstat(h.path(p)); os.IsNotExist(err) {
			// A project whose directory was removed still has its label.
			continue
		}
		// The helper runs as root, and both a label and a home directory
		// can be chosen by someone who is not. Read only a file that such
		// a user cannot swap, under directories they cannot swap either.
		if err := h.checkComposeTree(path.Dir(p), []string{p}); err != nil {
			if deployed[p] {
				ok = false
			}
			continue
		}
		raw, truncated, err := h.readRegular(p, composeFileLimit)
		if err != nil {
			// A project whose directory was removed still has its label.
			if deployed[p] && !os.IsNotExist(err) {
				ok = false
			}
			continue
		}
		found, parsed := parseCompose(p, raw)
		if truncated || !parsed {
			// A file in a scanned directory that is not a compose file is
			// not a gap. One a running project uses is.
			if deployed[p] {
				ok = false
			}
			continue
		}
		files++
		for _, is := range found {
			if len(issues) >= composeMaxIssues {
				return issues, files, false
			}
			is.Deployed = deployed[p]
			issues = append(issues, is)
		}
	}
	return issues, files, ok
}

// scanComposeFiles lists the compose files in the scanned directories.
// complete is false when there were more directories than it reads.
func (h *Host) scanComposeFiles() (out []string, complete bool) {
	roots := append([]string{}, composeScanRoots...)
	if homes, err := os.ReadDir(h.path("/home")); err == nil {
		for _, e := range homes {
			if e.IsDir() {
				roots = append(roots, "/home/"+e.Name())
			}
		}
	}
	dirs := 0
	complete = true
	look := func(dir string) []os.DirEntry {
		if dirs >= composeMaxDirs {
			complete = false
			return nil
		}
		dirs++
		entries, err := os.ReadDir(h.path(dir))
		if err != nil {
			return nil
		}
		for _, name := range composeNames {
			for _, e := range entries {
				if e.Name() == name && e.Type().IsRegular() {
					out = append(out, dir+"/"+name)
				}
			}
		}
		return entries
	}
	for _, root := range roots {
		for _, e := range look(root) {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				look(root + "/" + e.Name())
			}
		}
	}
	return out, complete
}

// secretNameRe matches environment variable names that hold a secret.
var secretNameRe = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)`)

// parseCompose lists the issues of one compose file. parsed is false when
// the file is not YAML with a services section.
func parseCompose(file string, raw []byte) (issues []proto.ComposeIssue, parsed bool) {
	var doc struct {
		Services map[string]map[string]yaml.Node `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Services) == 0 {
		return nil, false
	}
	names := make([]string, 0, len(doc.Services))
	for name := range doc.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := doc.Services[name]
		image := trimTo(nodeString(svc["image"]), 200)
		add := func(code, detail string) {
			issues = append(issues, proto.ComposeIssue{
				File: trimTo(file, 300), Service: trimTo(name, 100), Image: image, Code: code, Detail: trimTo(detail, 300),
			})
		}
		if nodeBool(svc["privileged"]) {
			add(proto.ComposePrivileged, "")
		}
		hostNet := nodeString(svc["network_mode"]) == "host"
		if hostNet {
			add(proto.ComposeHostNetwork, "")
		}
		if nodeString(svc["pid"]) == "host" {
			add(proto.ComposeHostPID, "")
		}
		for _, c := range nodeStrings(svc["cap_add"]) {
			if c = strings.TrimPrefix(strings.ToUpper(c), "CAP_"); rootCaps[c] {
				add(proto.ComposeCap, c)
			}
		}
		for _, d := range nodeStrings(svc["devices"]) {
			if src, _, _ := strings.Cut(d, ":"); hostDevice(src) {
				add(proto.ComposeDevice, path.Clean(src))
			}
		}
		for _, m := range composeBinds(svc["volumes"], path.Dir(file)) {
			if !sensitiveMount(m.source) {
				continue
			}
			code := proto.ComposeMount
			if strings.HasSuffix(path.Clean(m.source), ".sock") {
				code = proto.ComposeSocket
			}
			detail := path.Clean(m.source) + ":" + m.target
			if m.readOnly {
				detail += ":ro"
			}
			add(code, detail)
		}
		open := composeOpenPorts(svc["ports"])
		for _, p := range open {
			add(proto.ComposeOpenPort, p)
		}
		env := composeEnv(svc["environment"])
		if strings.Contains(strings.ToLower(image), "portainer/agent") && (len(open) > 0 || hostNet) {
			_, hasFile := svc["env_file"]
			// An empty value is no secret. A value that comes from the
			// shell or an env file is unknown, and is not reported.
			if v, set := env["AGENT_SECRET"]; (!set && !hasFile) || (set && strings.TrimSpace(v) == "") {
				add(proto.ComposeAgentNoSecret, "")
			}
		}
		var secrets []string
		for k, v := range env {
			if v != "" && !strings.Contains(v, "$") && !strings.HasSuffix(strings.ToUpper(k), "_FILE") && secretNameRe.MatchString(k) {
				secrets = append(secrets, k)
			}
		}
		sort.Strings(secrets)
		for i, k := range secrets {
			if i == 5 {
				break
			}
			// The name only. The value stays on the server.
			add(proto.ComposeInlineSecret, k)
		}
	}
	return issues, true
}

func nodeString(n yaml.Node) string {
	var s string
	if n.Kind != yaml.ScalarNode || n.Decode(&s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func nodeBool(n yaml.Node) bool {
	var b bool
	return n.Kind == yaml.ScalarNode && n.Decode(&b) == nil && b
}

// nodeStrings reads a list of scalars, skipping anything else.
func nodeStrings(n yaml.Node) []string {
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, item := range n.Content {
		if item != nil && item.Kind == yaml.ScalarNode {
			out = append(out, strings.TrimSpace(item.Value))
		}
	}
	return out
}

type composeBind struct {
	source, target string
	readOnly       bool
}

// composeBinds reads the bind mounts of a service in the short
// ("/src:/dst:ro") and long (type: bind) forms. A relative source is
// resolved against the directory of the compose file.
func composeBinds(n yaml.Node, dir string) []composeBind {
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []composeBind
	for _, item := range n.Content {
		if item == nil {
			continue
		}
		var b composeBind
		switch item.Kind {
		case yaml.ScalarNode:
			parts := strings.Split(item.Value, ":")
			if len(parts) < 2 {
				continue
			}
			b.source, b.target = parts[0], parts[1]
			if len(parts) > 2 {
				for _, opt := range strings.Split(parts[2], ",") {
					b.readOnly = b.readOnly || opt == "ro"
				}
			}
		case yaml.MappingNode:
			var long struct {
				Type     string `yaml:"type"`
				Source   string `yaml:"source"`
				Target   string `yaml:"target"`
				ReadOnly bool   `yaml:"read_only"`
			}
			if item.Decode(&long) != nil || long.Type != "bind" {
				continue
			}
			b = composeBind{source: long.Source, target: long.Target, readOnly: long.ReadOnly}
		default:
			continue
		}
		switch {
		case strings.Contains(b.source, "$"), strings.HasPrefix(b.source, "~"):
			// The value depends on the environment compose runs in.
			continue
		case strings.HasPrefix(b.source, "./"), strings.HasPrefix(b.source, "../"), b.source == ".", b.source == "..":
			b.source = path.Join(dir, b.source)
		case !strings.HasPrefix(b.source, "/"):
			// A named volume.
			continue
		}
		out = append(out, b)
	}
	return out
}

// composeOpenPorts lists the published ports that are not limited to a
// loopback or private address, as "port/proto".
func composeOpenPorts(n yaml.Node) []string {
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	add := func(ip, port, protocol string) {
		if ip != "" {
			if a, err := netip.ParseAddr(strings.Trim(ip, "[]")); err == nil {
				a = a.Unmap()
				if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
					return
				}
			}
		}
		if protocol == "" {
			protocol = "tcp"
		}
		if _, err := strconv.Atoi(strings.SplitN(port, "-", 2)[0]); err != nil {
			return
		}
		out = append(out, port+"/"+protocol)
	}
	for _, item := range n.Content {
		if item == nil {
			continue
		}
		switch item.Kind {
		case yaml.ScalarNode:
			v := strings.TrimSpace(item.Value)
			if strings.Contains(v, "$") {
				continue
			}
			v, protocol, _ := strings.Cut(v, "/")
			// "[ip]:host:container", "ip:host:container", "host:container", "container".
			i := strings.LastIndexByte(v, ':')
			if i < 0 {
				add("", v, protocol)
				continue
			}
			rest := v[:i]
			if j := strings.LastIndexByte(rest, ':'); j >= 0 {
				add(rest[:j], rest[j+1:], protocol)
			} else {
				add("", rest, protocol)
			}
		case yaml.MappingNode:
			var long struct {
				Published string `yaml:"published"`
				Target    string `yaml:"target"`
				HostIP    string `yaml:"host_ip"`
				Protocol  string `yaml:"protocol"`
			}
			if item.Decode(&long) != nil || strings.Contains(long.Published+long.HostIP, "$") {
				continue
			}
			port := long.Published
			if port == "" {
				port = long.Target
			}
			add(long.HostIP, port, long.Protocol)
		}
	}
	sort.Strings(out)
	return out
}

// composeEnv reads the environment of a service in the map and list
// forms. A name with no value is passed through from the shell and maps
// to "$".
func composeEnv(n yaml.Node) map[string]string {
	out := map[string]string{}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k == nil || v == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			val := "$"
			if v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
				val = v.Value
			}
			out[k.Value] = val
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item == nil || item.Kind != yaml.ScalarNode {
				continue
			}
			k, v, has := strings.Cut(item.Value, "=")
			if !has {
				v = "$"
			}
			out[strings.TrimSpace(k)] = v
		}
	}
	return out
}
