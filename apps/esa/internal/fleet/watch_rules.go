package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// WatchFinding is one risky service the last watch check saw. It stays
// until a complete check no longer sees it.
type WatchFinding struct {
	Subject  string `json:"subject"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// WatchContainer is a container that can reach the host.
type WatchContainer struct {
	// Identity is the notice subject. It names the compose service, the
	// swarm service, or the image, and the settings, so a changed setting
	// is a new finding.
	Identity string   `json:"identity"`
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	State    string   `json:"state"`
	Compose  string   `json:"compose,omitempty"`
	Risks    []string `json:"risks"`
	Severity string   `json:"severity"`
}

// imageRepo strips the registry, tag, and digest from an image reference:
// "ghcr.io/portainer/agent:2.21@sha256:..." gives "portainer/agent".
func imageRepo(image string) string {
	image = strings.ToLower(strings.TrimSpace(image))
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndexByte(image, ':'); i >= 0 && !strings.Contains(image[i:], "/") {
		image = image[:i]
	}
	parts := strings.Split(image, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[0] == "library" {
		parts = parts[1:]
	}
	return strings.Join(parts, "/")
}

func imageName(image string) string {
	repo := imageRepo(image)
	if i := strings.LastIndexByte(repo, '/'); i >= 0 {
		return repo[i+1:]
	}
	return repo
}

// dataImages are images of stores that are meant to be reached from the
// server itself or a private network, and often run without a password.
var dataImages = map[string]string{
	"redis": "Redis", "valkey": "Valkey", "keydb": "KeyDB", "memcached": "Memcached", "mongo": "MongoDB", "mongodb": "MongoDB",
	"postgres": "PostgreSQL", "postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB",
	"elasticsearch": "Elasticsearch", "opensearch": "OpenSearch", "etcd": "etcd", "couchdb": "CouchDB",
	"cassandra": "Cassandra", "clickhouse-server": "ClickHouse", "influxdb": "InfluxDB", "zookeeper": "ZooKeeper",
}

// dataProcesses is the same for programs running on the host.
var dataProcesses = map[string]string{
	"redis-server": "Redis", "valkey-server": "Valkey", "memcached": "Memcached", "mongod": "MongoDB",
	"postgres": "PostgreSQL", "mysqld": "MySQL", "mariadbd": "MariaDB", "etcd": "etcd",
	"Xvnc": "VNC", "x11vnc": "VNC", "xrdp": "Remote desktop", "rpcbind": "RPC portmapper", "kubelet": "Kubelet",
}

// publicBind reports whether a listener can be reached from outside the
// server and its private networks, going by its address alone. esa cannot
// see a cloud firewall in front of it.
func publicBind(l proto.Listener) bool {
	switch l.Exposure {
	case "all":
		return true
	case "other":
		ip, err := netip.ParseAddr(strings.Trim(l.Address, "[]"))
		if err != nil {
			return true
		}
		return !privateAddr(ip)
	}
	return false
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func privateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

func publicPort(port string) bool {
	// "address:port/proto"; the address may be an IPv6 literal.
	i := strings.LastIndexByte(port, ':')
	if i < 0 {
		return true
	}
	addr := strings.Trim(port[:i], "[]")
	if addr == "" || addr == "0.0.0.0" || addr == "::" {
		return true
	}
	ip, err := netip.ParseAddr(addr)
	return err != nil || !privateAddr(ip)
}

// serviceFindings lists services that should not be open to every address.
// The caller must not use it on a report with a container or socket gap.
func serviceFindings(rep proto.WatchReport) []WatchFinding {
	out := []WatchFinding{}
	seen := map[string]bool{}
	add := func(subject, severity, message string) {
		subject = trimRunes(subject, 200)
		if seen[subject] {
			return
		}
		seen[subject] = true
		out = append(out, WatchFinding{Subject: subject, Severity: severity, Message: message})
	}
	images := map[string]string{}
	for _, c := range rep.Containers {
		images[c.Name] = c.Image
		if c.State != "running" || !c.Inspected || !strings.HasSuffix("/"+imageRepo(c.Image), "/portainer/agent") {
			continue
		}
		var public []string
		for _, p := range c.Ports {
			if publicPort(p) {
				public = append(public, p)
			}
		}
		where := strings.Join(public, ", ")
		if c.HostNetwork {
			where = "the host network"
		}
		if where == "" {
			continue
		}
		if !slices.Contains(c.SecretEnv, "AGENT_SECRET") {
			// Its own subject: a person who accepted the warning for an
			// agent with a secret has not accepted one without.
			add("portainer-agent "+c.Name+" no-secret", "critical", fmt.Sprintf("Portainer agent %s is published on %s with no AGENT_SECRET. After a restart the first caller controls Docker, and through it the server", c.Name, where))
			continue
		}
		add("portainer-agent "+c.Name, "warning", fmt.Sprintf("Portainer agent %s is published on %s for every address. Limit it to the Portainer host", c.Name, where))
	}
	for _, l := range rep.Listening {
		if !publicBind(l) {
			continue
		}
		at := l.Address + ":" + strconv.Itoa(l.Port)
		sock := strconv.Itoa(l.Port) + "/" + baseProto(l.Proto)
		if l.Process == "dockerd" && baseProto(l.Proto) == "tcp" {
			switch {
			case l.Port == 2375:
				add("docker-api "+sock, "critical", "the Docker API listens on TCP "+at+" without TLS. Anyone who reaches it is root on this server")
			case swarmPorts[l.Port]:
				// Swarm's own cluster ports. They are mutually authenticated.
			default:
				add("docker-api "+sock, "warning", "dockerd listens on TCP "+at+". If this is the Docker API, check that it requires a client certificate")
			}
			continue
		}
		if label, ok := dataProcesses[l.Process]; ok {
			add("service "+l.Process+" "+sock, "warning", label+" ("+l.Process+") listens on "+at+", which is not a private address")
			continue
		}
		for _, name := range strings.Split(l.Container, ", ") {
			img := imageName(images[name])
			if img == "docker-socket-proxy" {
				add("docker-socket-proxy "+sock, "critical", "container "+name+" publishes a Docker socket proxy on "+at+". Anyone who reaches it can control Docker")
				continue
			}
			if label, ok := dataImages[img]; ok {
				add("service "+name+" "+sock, "warning", label+" container "+name+" is published on "+at+", which is not a private address")
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// swarmPorts are the ports dockerd opens for swarm management and gossip.
var swarmPorts = map[int]bool{2377: true, 7946: true}

func baseProto(p string) string {
	switch {
	case strings.HasPrefix(p, "tcp"):
		return "tcp"
	case strings.HasPrefix(p, "udp"):
		return "udp"
	}
	return p
}

// riskyContainers picks the containers that can reach the host and says
// how. A container Docker did not describe is left out: its settings are
// unknown, not safe, and the report carries a gap for it.
func riskyContainers(list []proto.WatchContainer) []WatchContainer {
	out := []WatchContainer{}
	for _, c := range list {
		if !c.Inspected {
			continue
		}
		var risks []string
		critical := false
		if c.Privileged {
			risks, critical = append(risks, "privileged"), true
		}
		if c.HostPID {
			risks, critical = append(risks, "host PID namespace"), true
		}
		if c.HostNetwork {
			risks = append(risks, "host network")
		}
		for _, capName := range c.Caps {
			risks, critical = append(risks, "capability "+capName), true
		}
		for _, m := range c.HostMounts {
			risks = append(risks, "mounts "+m)
			if !strings.HasSuffix(m, ":ro") || strings.Contains(m, "docker.sock") {
				critical = true
			}
		}
		for _, d := range c.Devices {
			risks, critical = append(risks, "host device "+d), true
		}
		if len(risks) == 0 {
			continue
		}
		v := WatchContainer{Name: c.Name, Image: c.Image, State: c.State, Risks: risks, Severity: "warning"}
		if critical {
			v.Severity = "critical"
		}
		// A container with no compose or swarm label is known by its image
		// and settings, not its name: Docker makes up a new name for every
		// run, and a CI job that starts the same container each time would
		// otherwise be a new finding each time.
		who := "image " + imageRepo(c.Image)
		switch {
		case c.ComposeProject != "":
			v.Compose = c.ComposeProject + "/" + c.ComposeService
			who = "compose " + v.Compose
		case c.SwarmService != "":
			who = "swarm service " + c.SwarmService
		}
		v.Identity = boundedSubject(who + ": " + strings.Join(risks, ", "))
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

func containerMessage(server string, c WatchContainer) string {
	msg := fmt.Sprintf("%s: new container %s (%s, %s): %s", server, c.Name, imageRepo(c.Image), c.State, strings.Join(c.Risks, ", "))
	if c.Compose == "" {
		msg += ". It is not part of a compose project"
	}
	return trimRunes(msg, 600)
}

// ComposeFinding is one issue in a compose file on the server.
type ComposeFinding struct {
	Subject  string `json:"subject"`
	File     string `json:"file"`
	Service  string `json:"service"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	// Deployed is false when no container was started from the file.
	Deployed bool `json:"deployed"`
}

// composeSubjectPrefix starts the subject of every compose finding.
const composeSubjectPrefix = "compose-file "

// composeFindings turns what the helper read into findings. An issue that
// hands over the host is critical. One that is common in ordinary compose
// files, or that only matters if the port is reachable, is a warning.
func composeFindings(issues []proto.ComposeIssue) []ComposeFinding {
	out := []ComposeFinding{}
	seen := map[string]bool{}
	for _, is := range issues {
		severity, what := "warning", ""
		switch is.Code {
		case proto.ComposePrivileged:
			severity, what = "critical", "runs privileged, which is root on the server"
		case proto.ComposeHostPID:
			severity, what = "critical", "shares the host's process namespace"
		case proto.ComposeCap:
			severity, what = "critical", "adds the capability "+is.Detail
		case proto.ComposeDevice:
			severity, what = "critical", "is given the host device "+is.Detail
		case proto.ComposeAgentNoSecret:
			severity, what = "critical", "publishes a Portainer agent with no AGENT_SECRET. The first caller after a restart controls Docker"
		case proto.ComposeMount:
			what = "mounts " + is.Detail
			if !strings.HasSuffix(is.Detail, ":ro") {
				severity = "critical"
			}
		case proto.ComposeSocket:
			what = "mounts the container runtime socket (" + is.Detail + "), which gives control of Docker. A socket proxy limits what it can do"
		case proto.ComposeHostNetwork:
			what = "uses the host network"
		case proto.ComposeOpenPort:
			label, ok := dataImages[imageName(is.Image)]
			if !ok {
				// A web server on every address is what it is for.
				continue
			}
			what = "publishes " + label + " on port " + is.Detail + " for every address. Put 127.0.0.1: in front of the port"
		case proto.ComposeInlineSecret:
			what = "has the value of " + is.Detail + " written in the file. Move it to an env file that only root can read"
		default:
			continue
		}
		subject := trimRunes(composeSubjectPrefix+is.File+" "+is.Service+": "+is.Code+" "+is.Detail, 200)
		if seen[subject] {
			continue
		}
		seen[subject] = true
		msg := "compose file " + is.File + ": service " + is.Service + " " + what
		if !is.Deployed {
			msg += ". No container runs from this file now"
		}
		out = append(out, ComposeFinding{
			Subject: subject, File: is.File, Service: is.Service, Severity: severity, Message: trimRunes(msg, 600), Deployed: is.Deployed,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == "critical"
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

// boundedSubject keeps a subject within 200 runes. A longer one ends in a
// digest of the whole text, so a change past the cut is still a change.
func boundedSubject(full string) string {
	if len([]rune(full)) <= 200 {
		return full
	}
	sum := sha256.Sum256([]byte(full))
	return trimRunes(full, 180) + " #" + hex.EncodeToString(sum[:8])
}
