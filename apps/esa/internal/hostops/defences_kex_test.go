package hostops

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// kexHost is a server with sshd installed and none of the other tools.
func kexHost(t *testing.T, sshdT Result) (*Host, *scriptRunner) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
	writeFile(t, filepath.Join(root, "usr/sbin/sshd"), "")
	run := &scriptRunner{out: map[string]Result{
		"systemctl is-active": stdout("inactive\n"),
		"sshd -T":             sshdT,
	}}
	return &Host{Root: root, Run: run}, run
}

func TestDefencesReportTheKeyExchangeSSHDAccepts(t *testing.T) {
	h, run := kexHost(t, stdout("port 22\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\nciphers aes256-gcm@openssh.com\n"))
	rep, err := h.Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"}
	if !slices.Equal(rep.SSHKex, want) {
		t.Errorf("key exchange %v, want %v", rep.SSHKex, want)
	}
	if !slices.Contains(rep.Checked, "sshd") || len(rep.Gaps) != 0 || len(rep.Findings) != 0 {
		t.Errorf("checked %v gaps %v findings %v", rep.Checked, rep.Gaps, findingCodes(rep))
	}
	// The only sshd call is the one that prints its settings.
	for _, cmd := range run.cmds {
		if strings.HasPrefix(cmd, "sshd") && cmd != "sshd -T" {
			t.Errorf("defences ran %q", cmd)
		}
	}
}

// OpenSSH 10.6 prints its keywords in mixed case.
func TestTheKeyExchangeKeywordIsReadInAnyCase(t *testing.T) {
	h, _ := kexHost(t, stdout("Port 22\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-gcm@openssh.com\n"))
	rep, err := h.Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.SSHKex, []string{"mlkem768x25519-sha256", "curve25519-sha256"}) || len(rep.Gaps) != 0 {
		t.Errorf("key exchange %v gaps %v", rep.SSHKex, rep.Gaps)
	}
}

func TestAKeyExchangeListThatCannotBeReadIsAGap(t *testing.T) {
	cases := map[string]Result{
		"sshd -T fails":       {Exit: 255, Stderr: []byte("sshd: no hostkeys available")},
		"no kex line":         stdout("port 22\nciphers aes256-gcm@openssh.com\n"),
		"an empty list":       stdout("kexalgorithms \n"),
		"a name with a space": stdout("kexalgorithms curve25519-sha256,bad name\n"),
		"a name with a quote": stdout("kexalgorithms curve25519-sha256,\"x\"\n"),
	}
	for name, res := range cases {
		t.Run(name, func(t *testing.T) {
			h, _ := kexHost(t, res)
			rep, err := h.Defences(context.Background(), "")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(rep.Gaps, proto.GapDefenceKex) || len(rep.SSHKex) != 0 {
				t.Errorf("gaps %v key exchange %v", rep.Gaps, rep.SSHKex)
			}
		})
	}
}

func TestALongKeyExchangeListIsAGap(t *testing.T) {
	names := make([]string, 0, maxKexMethods+1)
	for i := 0; i <= maxKexMethods; i++ {
		names = append(names, "curve25519-sha256")
	}
	h, _ := kexHost(t, stdout("kexalgorithms "+strings.Join(names, ",")+"\n"))
	rep, err := h.Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.Gaps, proto.GapDefenceKex) || len(rep.SSHKex) != 0 {
		t.Errorf("gaps %v, %d methods", rep.Gaps, len(rep.SSHKex))
	}
}

func TestAServerWithoutSSHDHasNoKeyExchangeAndNoGap(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
	run := &scriptRunner{out: map[string]Result{"systemctl is-active": stdout("inactive\n")}}
	rep, err := (&Host{Root: root, Run: run}).Defences(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.SSHKex) != 0 || len(rep.Gaps) != 0 || slices.Contains(rep.Checked, "sshd") {
		t.Errorf("key exchange %v gaps %v checked %v", rep.SSHKex, rep.Gaps, rep.Checked)
	}
	if slices.Contains(run.cmds, "sshd -T") {
		t.Error("sshd was run on a server that does not have it")
	}
}
