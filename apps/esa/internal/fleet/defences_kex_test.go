package fleet

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

func kexReport(methods ...string) proto.DefenceReport {
	return proto.DefenceReport{Revision: proto.DefenceRevision, SSHKex: methods, Checked: []string{"sshd"}, Gaps: []string{}}
}

func TestSummarizeSSHKex(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name        string
		offered     []string
		postQuantum bool
		subjects    []string
		inMessage   string
	}{
		{
			name:    "an old sshd offers nothing post-quantum",
			offered: []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}, subjects: []string{defenceKexNoPQ},
			inMessage: "no post-quantum",
		},
		{
			name:        "a default sshd also takes the older methods",
			offered:     []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"},
			postQuantum: true, subjects: []string{defenceKexClassical}, inMessage: "ecdh-sha2-nistp256, diffie-hellman-group16-sha512",
		},
		{
			name:        "post-quantum with curve25519 as the fallback is fine",
			offered:     []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org"},
			postQuantum: true, subjects: []string{},
		},
		{
			name:    "post-quantum only is fine",
			offered: []string{"sntrup761x25519-sha512@openssh.com"}, postQuantum: true, subjects: []string{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sum := summarizeDefences(DefenceSummary{}, kexReport(c.offered...), nil, now)
			if sum.SSHKex == nil || !slices.Equal(sum.SSHKex.Offered, c.offered) || sum.SSHKex.PostQuantum != c.postQuantum {
				t.Fatalf("key exchange %+v", sum.SSHKex)
			}
			if got := defenceSubjects(sum); !slices.Equal(got, c.subjects) {
				t.Fatalf("subjects %v, want %v", got, c.subjects)
			}
			for _, f := range sum.Findings {
				if f.Severity != "warning" || !strings.Contains(f.Message, c.inMessage) {
					t.Errorf("finding %+v", f)
				}
			}
		})
	}
}

func TestALongClassicalListIsCut(t *testing.T) {
	offered := []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512"}
	sum := summarizeDefences(DefenceSummary{}, kexReport(offered...), nil, time.Now())
	if len(sum.Findings) != 1 || !strings.Contains(sum.Findings[0].Message, "and 2 more") || strings.Contains(sum.Findings[0].Message, "group18") {
		t.Errorf("findings %+v", sum.Findings)
	}
}

// A report that could not read sshd keeps what the last one saw. It does
// not clear the finding, and it does not call the server clean.
func TestAKexGapKeepsWhatWasKnown(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	first := summarizeDefences(DefenceSummary{}, kexReport("curve25519-sha256"), nil, now)
	blind := proto.DefenceReport{Revision: proto.DefenceRevision, Gaps: []string{proto.GapDefenceKex}}
	kept := summarizeDefences(first, blind, nil, now.Add(time.Hour))
	if got := defenceSubjects(kept); !slices.Equal(got, []string{defenceKexNoPQ}) {
		t.Errorf("subjects after a gap %v", got)
	}
	if kept.SSHKex == nil || !slices.Equal(kept.SSHKex.Offered, []string{"curve25519-sha256"}) {
		t.Errorf("key exchange after a gap %+v", kept.SSHKex)
	}
	// A report that read sshd and found it fixed resolves the finding.
	fixed := summarizeDefences(kept, kexReport("mlkem768x25519-sha256", "curve25519-sha256"), nil, now.Add(2*time.Hour))
	if len(fixed.Findings) != 0 || !fixed.SSHKex.PostQuantum {
		t.Errorf("after the fix: findings %v, key exchange %+v", defenceSubjects(fixed), fixed.SSHKex)
	}
}

// A helper that reports no list and no gap, or a server without sshd, says
// nothing about key exchange.
func TestNoKexListIsNotACleanResult(t *testing.T) {
	sum := summarizeDefences(DefenceSummary{}, proto.DefenceReport{Revision: proto.DefenceRevision}, nil, time.Now())
	if sum.SSHKex != nil || len(sum.Findings) != 0 {
		t.Errorf("key exchange %+v findings %v", sum.SSHKex, defenceSubjects(sum))
	}
}

func TestWithKexSession(t *testing.T) {
	read := summarizeDefences(DefenceSummary{}, kexReport("mlkem768x25519-sha256", "curve25519-sha256"), nil, time.Now())
	got := withKexSession(read, "mlkem768x25519-sha256")
	if got.SSHKex.Session != "mlkem768x25519-sha256" || !got.SSHKex.SessionPostQuantum {
		t.Errorf("session %+v", got.SSHKex)
	}
	if read.SSHKex.Session != "" {
		t.Error("the summary passed in was changed")
	}
	classical := withKexSession(read, "curve25519-sha256")
	if classical.SSHKex.SessionPostQuantum || classical.SSHKex.Session != "curve25519-sha256" {
		t.Errorf("classical session %+v", classical.SSHKex)
	}
	// An outbound agent has no SSH session from esa. Nothing is made up.
	if unknown := withKexSession(read, ""); unknown.SSHKex.Session != "" || unknown.SSHKex.SessionPostQuantum {
		t.Errorf("no session %+v", unknown.SSHKex)
	}
	// The session is known even when sshd's list was not read.
	bare := withKexSession(DefenceSummary{}, "curve25519-sha256")
	if bare.SSHKex == nil || bare.SSHKex.Session != "curve25519-sha256" || len(bare.SSHKex.Offered) != 0 {
		t.Errorf("session without a list %+v", bare.SSHKex)
	}
	if none := withKexSession(DefenceSummary{}, ""); none.SSHKex != nil {
		t.Errorf("nothing known %+v", none.SSHKex)
	}
}

func TestPostQuantumKex(t *testing.T) {
	for name, want := range map[string]bool{
		"mlkem768x25519-sha256": true, "sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
		"mlkem1024nistp384-sha384": true, "curve25519-sha256": false, "ecdh-sha2-nistp256": false, "": false,
	} {
		if got := postQuantumKex(name); got != want {
			t.Errorf("%q post-quantum %v", name, got)
		}
	}
}

func TestWithKexGap(t *testing.T) {
	current := []string{"defences", proto.FeatureDefenceKex}
	old := []string{"defences"}
	list := kexReport("mlkem768x25519-sha256")
	empty := proto.DefenceReport{Revision: proto.DefenceRevision, Gaps: []string{}}
	cases := []struct {
		name    string
		rep     proto.DefenceReport
		caps    []string
		overSSH bool
		gap     bool
	}{
		{"a current helper that read the list", list, current, true, false},
		{"an older helper cannot read it", empty, old, true, true},
		{"an older helper behind the outbound agent", empty, old, false, true},
		// esa has just logged in over SSH, so "no sshd" is not believable.
		{"no list over SSH", empty, current, true, true},
		{"no sshd behind the outbound agent", empty, current, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := withKexGap(c.rep, c.caps, c.overSSH)
			if hasGap(got.Gaps, proto.GapDefenceKex) != c.gap {
				t.Errorf("gaps %v, want gap %v", got.Gaps, c.gap)
			}
			if len(c.rep.Gaps) != 0 {
				t.Error("the report passed in was changed")
			}
		})
	}
	// A gap the helper reported is not added twice.
	twice := withKexGap(proto.DefenceReport{Gaps: []string{proto.GapDefenceKex}}, old, true)
	if len(twice.Gaps) != 1 {
		t.Errorf("gaps %v", twice.Gaps)
	}
}

// A session method alone, from a server whose list was never read, is not
// carried into a check that knows nothing.
func TestAGapDoesNotKeepAnEmptyList(t *testing.T) {
	prev := withKexSession(DefenceSummary{}, "curve25519-sha256")
	blind := proto.DefenceReport{Revision: proto.DefenceRevision, Gaps: []string{proto.GapDefenceKex}}
	if sum := summarizeDefences(prev, blind, nil, time.Now()); sum.SSHKex != nil {
		t.Errorf("key exchange %+v", sum.SSHKex)
	}
}
