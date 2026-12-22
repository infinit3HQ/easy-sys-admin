package proto

// DefenceRevision is the revision of the defences report.
const DefenceRevision = 1

// Codes of a DefenceFinding.
const (
	// DefenceLooseKey: a key whose options look like a restriction but
	// that has no forced command, so it can still run any command.
	DefenceLooseKey = "loose-key"
	// DefenceFirewallWontLoad: the saved firewall rules fail their own
	// test, so the next boot comes up without them.
	DefenceFirewallWontLoad = "firewall-wont-load"
	// DefenceFirewallDrift: the saved INPUT rules differ from the live ones.
	DefenceFirewallDrift = "firewall-drift"
	// DefenceDetectorBlind: a log-reading detector runs and reads nothing.
	DefenceDetectorBlind = "detector-blind"
	// DefenceBouncerMissing, Stale, Unhooked: a detector decides and
	// nothing enforces it, or not for container traffic.
	DefenceBouncerMissing  = "bouncer-missing"
	DefenceBouncerStale    = "bouncer-stale"
	DefenceBouncerUnhooked = "bouncer-unhooked"
	// DefenceNoJails: fail2ban runs with no jail.
	DefenceNoJails = "detector-no-jails"
	// DefencePackageNoSource: an installed package no source can upgrade.
	DefencePackageNoSource = "package-no-source"
	// DefenceOldSource: a package source that names another release.
	DefenceOldSource = "source-old-release"
	// DefenceLogrotate: logrotate's own dry run reports an error.
	DefenceLogrotate = "logrotate-error"
	// DefenceUnclaimed: an app whose first-run page still waits for
	// whoever arrives first.
	DefenceUnclaimed = "unclaimed-setup"
)

// Gap names of the defences report.
const (
	GapDefenceKeys     = "key options"
	GapDefenceFirewall = "saved firewall rules"
	GapDefenceCrowdsec = "crowdsec"
	GapDefenceFail2ban = "fail2ban"
	GapDefenceBans     = "ban lists"
	GapDefencePackages = "package sources"
	GapDefenceSetup    = "setup pages"
	// GapDefenceKex: sshd is installed and its key exchange list was not
	// read, or the helper is too old to report it.
	GapDefenceKex = "ssh key exchange"
)

// DefenceGapOf maps a finding code to the gap that hides it: when that
// part of the report was not read, or not in full, a finding with the
// code may be missing.
var DefenceGapOf = map[string]string{
	DefenceLooseKey:         GapDefenceKeys,
	DefenceFirewallWontLoad: GapDefenceFirewall,
	DefenceFirewallDrift:    GapDefenceFirewall,
	DefenceDetectorBlind:    GapDefenceCrowdsec,
	DefenceBouncerMissing:   GapDefenceCrowdsec,
	DefenceBouncerStale:     GapDefenceCrowdsec,
	DefenceBouncerUnhooked:  GapDefenceCrowdsec,
	DefenceNoJails:          GapDefenceFail2ban,
	DefencePackageNoSource:  GapDefencePackages,
	DefenceOldSource:        GapDefencePackages,
	DefenceLogrotate:        GapDefencePackages,
	DefenceUnclaimed:        GapDefenceSetup,
}

// DefenceFinding is one defence that looks fine and is not working. Detail
// names a path, a source, or a count. It holds no key material, no rule
// text, and no log lines.
type DefenceFinding struct {
	Code    string `json:"code"`
	Subject string `json:"subject"`
	Detail  string `json:"detail,omitempty"`
}

// DefenceReport answers `esa-helper defences`. It only reads, and the
// programs it runs are dry runs and listings.
type DefenceReport struct {
	Revision int              `json:"revision"`
	Findings []DefenceFinding `json:"findings"`
	// Bans are the addresses the server's own blockers have banned, so
	// the control plane can say when one of them is its own.
	Bans []string `json:"bans"`
	// Caller is the address this SSH session came from, when known.
	Caller string `json:"caller,omitempty"`
	// SSHKex are the key exchange methods sshd accepts, in its own order.
	// Empty when sshd is not installed, or with GapDefenceKex when the
	// list could not be read. The control plane judges them.
	SSHKex []string `json:"sshKex,omitempty"`
	// Checked names what was found installed and looked at.
	Checked []string `json:"checked"`
	// Gaps names the parts that could not be read.
	Gaps []string `json:"gaps"`
}
