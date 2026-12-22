package fleet

import (
	"fmt"
	"strings"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// Codes of the key exchange findings. The helper reports the list sshd
// accepts and the control plane judges it.
const (
	// defenceKexNoPQ: sshd accepts no post-quantum key exchange method.
	defenceKexNoPQ = "kex-no-post-quantum"
	// defenceKexClassical: sshd has a post-quantum method and still
	// accepts older ones, so a client that prefers one of those gets it.
	defenceKexClassical = "kex-classical"
	// maxNamedKex is how many method names one finding lists.
	maxNamedKex = 4
)

// SSHKexSummary is what is known about SSH key exchange on a server.
type SSHKexSummary struct {
	// Offered are the methods sshd accepts. Empty when the list was not read.
	Offered []string `json:"offered"`
	// PostQuantum is true when one of Offered is post-quantum.
	PostQuantum bool `json:"postQuantum"`
	// Session is the method esa's own SSH session negotiated. Empty when
	// esa has no SSH session to the server.
	Session            string `json:"session"`
	SessionPostQuantum bool   `json:"sessionPostQuantum"`
}

// postQuantumKex reports whether a method mixes in a post-quantum
// algorithm: ML-KEM or sntrup761, each paired with a classical one.
func postQuantumKex(method string) bool {
	return strings.HasPrefix(method, "mlkem") || strings.HasPrefix(method, "sntrup")
}

// fallbackKex reports whether a method is the classical one a server keeps
// for clients that have nothing post-quantum. esa is such a client on a
// server whose only post-quantum method is sntrup761.
func fallbackKex(method string) bool {
	return strings.HasPrefix(method, "curve25519-sha256")
}

// kexFromReport judges the list sshd accepts. It returns nil when the
// report holds no list.
func kexFromReport(offered []string, add func(code, subject, severity, message string)) *SSHKexSummary {
	if len(offered) == 0 {
		return nil
	}
	kex := &SSHKexSummary{Offered: append([]string{}, offered...)}
	var older []string
	for _, m := range offered {
		switch {
		case postQuantumKex(m):
			kex.PostQuantum = true
		case !fallbackKex(m):
			older = append(older, m)
		}
	}
	switch {
	case !kex.PostQuantum:
		add(defenceKexNoPQ, "", "warning", "sshd accepts no post-quantum key exchange method. An SSH session to this server can be recorded now and decrypted later. "+
			"OpenSSH 9.9 and later have mlkem768x25519-sha256")
	case len(older) > 0:
		shown := older
		if len(shown) > maxNamedKex {
			shown = append(append([]string{}, shown[:maxNamedKex]...), fmt.Sprintf("and %d more", len(older)-maxNamedKex))
		}
		add(defenceKexClassical, "", "warning", "sshd has a post-quantum key exchange method and still accepts older ones: "+strings.Join(shown, ", ")+
			". A client that prefers one of them gets it, and that session can be recorded now and decrypted later. "+
			"Set KexAlgorithms to the post-quantum methods and keep curve25519-sha256 as the fallback")
	}
	return kex
}

// withKexSession returns sum with the method esa's own SSH session
// negotiated. An empty session leaves what is known as it is.
func withKexSession(sum DefenceSummary, session string) DefenceSummary {
	if session == "" {
		return sum
	}
	kex := SSHKexSummary{Offered: []string{}}
	if sum.SSHKex != nil {
		kex = *sum.SSHKex
	}
	kex.Session, kex.SessionPostQuantum = session, postQuantumKex(session)
	sum.SSHKex = &kex
	return sum
}

// withKexGap returns rep with the key exchange gap when the report says
// nothing about key exchange and that is not a clean result: the helper is
// too old to read the list, or esa has just logged in over SSH and the
// helper found no sshd to ask. Without the gap an open finding would be
// taken as fixed.
func withKexGap(rep proto.DefenceReport, capabilities []string, overSSH bool) proto.DefenceReport {
	if hasGap(rep.Gaps, proto.GapDefenceKex) {
		return rep
	}
	if proto.Supports(capabilities, proto.FeatureDefenceKex) && (len(rep.SSHKex) > 0 || !overSSH) {
		return rep
	}
	rep.Gaps = append(append([]string{}, rep.Gaps...), proto.GapDefenceKex)
	return rep
}
