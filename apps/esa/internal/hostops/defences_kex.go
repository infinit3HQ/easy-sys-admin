package hostops

import (
	"context"
	"regexp"
	"strings"
	"time"
)

// maxKexMethods is more than any sshd offers. A longer list is not read.
const maxKexMethods = 32

// kexNameRe is the shape of a key exchange method name, such as
// curve25519-sha256@libssh.org.
var kexNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9@.+_-]{0,63}$`)

// sshdPaths are where the distributions esa supports install sshd.
var sshdPaths = []string{"/usr/sbin/sshd", "/usr/bin/sshd"}

// sshKex returns the key exchange methods in sshd's settings, in sshd's own
// order, read from `sshd -T`. They are the settings on disk: a change that
// sshd has not loaded yet is already in the list. KexAlgorithms cannot be
// set for some clients only in a Match block, so the list holds for all.
//
// ok is false when sshd is installed and its list could not be read. A
// server without sshd returns no list and ok.
func (h *Host) sshKex(ctx context.Context, checked func(string)) (methods []string, ok bool) {
	installed := false
	for _, p := range sshdPaths {
		if fileExists(h.path(p)) {
			installed = true
			break
		}
	}
	if !installed {
		return nil, true
	}
	checked("sshd")
	out, err := h.output(ctx, 10*time.Second, "sshd", "-T")
	if err != nil {
		return nil, false
	}
	for _, line := range strings.Split(out, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		// OpenSSH before 10.6 prints the keyword in lower case, 10.6 as
		// KexAlgorithms.
		if !strings.EqualFold(key, "kexalgorithms") {
			continue
		}
		return parseKexList(value)
	}
	return nil, false
}

// parseKexList splits a comma-separated list of method names. A name that
// does not look like one, an empty list, and a list that is too long are
// all not read: part of a list would hide a method the server accepts.
func parseKexList(value string) ([]string, bool) {
	names := strings.Split(strings.TrimSpace(value), ",")
	if len(names) > maxKexMethods {
		return nil, false
	}
	for _, n := range names {
		if !kexNameRe.MatchString(n) {
			return nil, false
		}
	}
	return names, true
}
