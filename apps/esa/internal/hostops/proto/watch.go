package proto

import "time"

// WatchRevision is the revision of the watch report. The control plane
// treats a lower one as "reinstall the helper", never as a clean result.
const WatchRevision = 1

// Gap names used by the watch report. A named gap means that part was not
// read, so nothing may be concluded from its empty list.
const (
	GapWatchContainers = "containers"
	GapWatchSockets    = "listening sockets"
	GapWatchLogins     = "ssh logins"
	GapWatchKeys       = "authorized keys"
	GapWatchStartup    = "startup items"
	GapWatchCompose    = "compose files"
	GapWatchEvents     = "container events"
)

// GoneContainer is a container Docker created since the last check that
// is already gone. Docker's event log names its image and nothing about
// its settings, so this is partial evidence.
type GoneContainer struct {
	Name      string    `json:"name"`
	Image     string    `json:"image"`
	CreatedAt time.Time `json:"createdAt"`
}

// Codes of a ComposeIssue.
const (
	ComposePrivileged    = "privileged"
	ComposeHostNetwork   = "host-network"
	ComposeHostPID       = "host-pid"
	ComposeCap           = "capability"
	ComposeDevice        = "device"
	ComposeMount         = "mount"
	ComposeSocket        = "socket"
	ComposeOpenPort      = "open-port"
	ComposeAgentNoSecret = "agent-no-secret"
	ComposeInlineSecret  = "inline-secret"
)

// ComposeIssue is one thing in a compose file that lets a service reach
// the host or stand open. Detail holds a path, a port, a capability, or
// the name of an environment variable. It never holds a value.
type ComposeIssue struct {
	File    string `json:"file"`
	Service string `json:"service"`
	Image   string `json:"image,omitempty"`
	Code    string `json:"code"`
	Detail  string `json:"detail,omitempty"`
	// Deployed is true when a container on the server was started from
	// this file. Otherwise the file was found in a scanned directory.
	Deployed bool `json:"deployed"`
}

// WatchReport answers `esa-helper watch`. It is the cheap, frequent check
// for the signs of a break-in: containers that can take over the host,
// sockets, SSH logins, key files, and things that start at boot. It holds
// no key material, no environment values, and no file contents.
type WatchReport struct {
	Revision int       `json:"revision"`
	BootTime time.Time `json:"bootTime"`
	// ReadAt is the server's clock just before the SSH journal was read.
	// Every login accepted before it is in Logins or older than the window.
	ReadAt time.Time `json:"readAt"`
	// DockerInstalled is false when there is no Docker socket. Containers
	// is then empty and that is a complete answer.
	DockerInstalled bool             `json:"dockerInstalled"`
	Containers      []WatchContainer `json:"containers"`
	// Listening holds the sockets that are not on loopback, with the
	// container that publishes each one where Docker does.
	Listening []Listener `json:"listening"`
	// Logins are the SSH logins sshd accepted in the window asked for.
	// LoginsCut is true when there were more than fit. Logins then holds
	// the oldest ones, and the rest must be asked for again.
	Logins      []SSHLogin `json:"logins"`
	LoginsCut   bool       `json:"loginsCut,omitempty"`
	LoginWindow int        `json:"loginWindowMinutes"`
	// Keys are the fingerprints in each login's authorized_keys files.
	Keys []WatchKey `json:"keys"`
	// KeyGapUsers are the logins whose key files could not be read in
	// full. It is empty with a key gap when no login could be listed.
	KeyGapUsers []string `json:"keyGapUsers,omitempty"`
	// Startup are the files that make something run at boot or on a timer.
	Startup []StartupItem `json:"startup"`
	// Compose are the issues found in compose files, and ComposeFiles is
	// how many files were read.
	Compose      []ComposeIssue `json:"compose"`
	ComposeFiles int            `json:"composeFiles"`
	// Gone are containers that were created and removed since the time
	// the caller asked from. Docker keeps only its most recent events and
	// forgets them when it restarts, so an empty list is not proof.
	Gone []GoneContainer `json:"gone,omitempty"`
	// SocketsCompared is true from a helper that compares Docker sockets.
	// An older one sets no StaleSocket, which says nothing about them.
	SocketsCompared bool `json:"socketsCompared,omitempty"`
	// Events is true when Docker's events were asked for and read.
	Events bool `json:"events,omitempty"`
	// Gaps names the parts that were not read.
	Gaps []string `json:"gaps"`
}

// WatchContainer is one container with the settings that let it reach the
// host. Env values are never read into it.
type WatchContainer struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Image          string    `json:"image"`
	State          string    `json:"state"`
	CreatedAt      time.Time `json:"createdAt"`
	ComposeProject string    `json:"composeProject,omitempty"`
	ComposeService string    `json:"composeService,omitempty"`
	SwarmService   string    `json:"swarmService,omitempty"`
	Privileged     bool      `json:"privileged,omitempty"`
	HostNetwork    bool      `json:"hostNetwork,omitempty"`
	HostPID        bool      `json:"hostPid,omitempty"`
	// Caps are the added capabilities that amount to root on the host.
	Caps []string `json:"caps,omitempty"`
	// HostMounts are bind mounts of sensitive host paths, as "source:dest"
	// with ":ro" appended when read-only.
	HostMounts []string `json:"hostMounts,omitempty"`
	// Devices are host disks and memory devices handed to the container.
	Devices []string `json:"devices,omitempty"`
	// StaleSocket is true when the container has the Docker socket
	// mounted and sees an older one than the host has now. Docker made a
	// new socket, usually in an upgrade, and the container kept the dead
	// one: it runs and cannot reach Docker.
	StaleSocket bool `json:"staleSocket,omitempty"`
	// SocketUnknown is true when that comparison could not be made this
	// time. It says nothing either way.
	SocketUnknown bool `json:"socketUnknown,omitempty"`
	// Ports are the published ports, as "address:port/proto".
	Ports []string `json:"ports,omitempty"`
	// SecretEnv lists which of WatchedEnv are set to a non-empty value.
	// Only the names are returned.
	SecretEnv []string `json:"secretEnv,omitempty"`
	// Inspected is false when Docker did not answer for this container.
	// Its flags are then unknown, not off.
	Inspected bool `json:"inspected"`
}

// WatchedEnv are the only environment variable names the watch report
// looks for. It reports whether each is set, never its value.
var WatchedEnv = []string{"AGENT_SECRET"}

// SSHLogin is one login sshd accepted.
type SSHLogin struct {
	At   time.Time `json:"at"`
	User string    `json:"user"`
	From string    `json:"from"`
	// Method is publickey, password, keyboard-interactive, or another
	// method name sshd logged.
	Method string `json:"method"`
	// Fingerprint is the SHA256 fingerprint for a publickey login.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Certificate is true when the login used an SSH certificate. The
	// fingerprint is then the certificate key, which is in no key file.
	Certificate bool `json:"certificate,omitempty"`
}

// WatchKey is one authorized key grant: a fingerprint on a login.
type WatchKey struct {
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
}

// StartupItem is one file that runs something at boot, on a timer, or for
// every process. Sum is the SHA-256 of a regular file, "link:<target>" for
// a symlink, or "size:<n>:<mtime>" for a program too large to hash each time.
type StartupItem struct {
	Path string `json:"path"`
	Sum  string `json:"sum"`
}
