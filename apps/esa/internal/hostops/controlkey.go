package hostops

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// controlKeyDataLen is the length of the base64 data of an ssh-ed25519
// public key: 4+11+4+32 = 51 bytes, which is 68 characters without padding.
const controlKeyDataLen = 68

// controlKeyTemp is the temporary file set-control-key writes before it
// renames it over the key file. It sits in the same directory, so the
// rename is atomic.
const controlKeyTemp = "authorized_keys.esa-new"

// ed25519KeyPrefix is the wire form of an ssh-ed25519 key before the 32
// key bytes: the length-prefixed type name and the key length.
var ed25519KeyPrefix = []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")

// ParseControlKey checks one key for set-control-key: the base64 data of an
// ssh-ed25519 public key in its canonical form, and nothing else. It
// returns the decoded key blob.
func ParseControlKey(data string) ([]byte, error) {
	if len(data) != controlKeyDataLen {
		return nil, &BadRequestError{Reason: "a control key must be the 68-character base64 data of an ssh-ed25519 public key"}
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return nil, &BadRequestError{Reason: "a control key may contain only base64 characters"}
		}
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil || len(blob) != len(ed25519KeyPrefix)+32 || !bytes.HasPrefix(blob, ed25519KeyPrefix) {
		return nil, &BadRequestError{Reason: "a control key must be an ssh-ed25519 public key"}
	}
	return blob, nil
}

func controlKeyFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// SetControlKeys replaces the esa user's authorized_keys file
// (proto.ControlKeyFile) with one line per key. Each line has the fixed
// restrict and forced-command options and comment of the install script;
// only the key data comes from the caller, and it must be an ssh-ed25519
// key. So the esa key can only be replaced by keys that are limited the same
// way.
//
// The home, its .ssh directory, and the file must not be symbolic links,
// must be owned by root, and must not be writable by group or others, as
// the install script leaves them. The new file is written next to the old
// one, synced, and renamed over it, with the old file's owner and mode 0644.
func (h *Host) SetControlKeys(keys []string) (proto.ControlKeys, error) {
	if len(keys) == 0 || len(keys) > proto.MaxControlKeys {
		return proto.ControlKeys{}, &BadRequestError{Reason: "give one or two control keys"}
	}
	var lines bytes.Buffer
	fps := make([]string, 0, len(keys))
	for i, k := range keys {
		blob, err := ParseControlKey(k)
		if err != nil {
			return proto.ControlKeys{}, err
		}
		if i > 0 && k == keys[0] {
			return proto.ControlKeys{}, &BadRequestError{Reason: "the two control keys are the same"}
		}
		lines.WriteString(proto.ControlKeyLine(k))
		lines.WriteByte('\n')
		fps = append(fps, controlKeyFingerprint(blob))
	}

	home := h.path(proto.UserHome)
	homeInfo, err := os.Lstat(home)
	if err != nil {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.UserHome + " is missing; reinstall the helper"}
	}
	if err := h.checkControlKeyDir(proto.UserHome, homeInfo); err != nil {
		return proto.ControlKeys{}, err
	}
	homeRoot, err := os.OpenRoot(home)
	if err != nil {
		return proto.ControlKeys{}, err
	}
	defer homeRoot.Close()
	// The directory opened must be the one checked.
	if opened, err := homeRoot.Stat("."); err != nil || !os.SameFile(opened, homeInfo) {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.UserHome + " changed while it was checked"}
	}
	sshDir := path.Dir(strings.TrimPrefix(proto.ControlKeyFile, proto.UserHome+"/"))
	sshInfo, err := homeRoot.Lstat(sshDir)
	if err != nil {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.UserHome + "/" + sshDir + " is missing; reinstall the helper"}
	}
	if err := h.checkControlKeyDir(proto.UserHome+"/"+sshDir, sshInfo); err != nil {
		return proto.ControlKeys{}, err
	}
	dir, err := homeRoot.OpenRoot(sshDir)
	if err != nil {
		return proto.ControlKeys{}, err
	}
	defer dir.Close()
	if opened, err := dir.Stat("."); err != nil || !os.SameFile(opened, sshInfo) {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.UserHome + "/" + sshDir + " changed while it was checked"}
	}

	name := path.Base(proto.ControlKeyFile)
	old, err := dir.Lstat(name)
	if err != nil {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.ControlKeyFile + " is missing; reinstall the helper"}
	}
	if !old.Mode().IsRegular() {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.ControlKeyFile + " is not a regular file"}
	}
	st, ok := old.Sys().(*syscall.Stat_t)
	if !ok || !h.trustedControlKeyOwner(st.Uid) {
		return proto.ControlKeys{}, &RefusedError{Reason: proto.ControlKeyFile + " is not owned by root"}
	}

	// A leftover temporary file, or a link someone placed there, is removed,
	// never followed: O_EXCL fails on anything that is still there.
	if err := dir.Remove(controlKeyTemp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return proto.ControlKeys{}, err
	}
	f, err := dir.OpenFile(controlKeyTemp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return proto.ControlKeys{}, err
	}
	fail := func(err error) (proto.ControlKeys, error) {
		_ = f.Close()
		_ = dir.Remove(controlKeyTemp)
		return proto.ControlKeys{}, err
	}
	if _, err := f.Write(lines.Bytes()); err != nil {
		return fail(err)
	}
	if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return fail(err)
	}
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = dir.Remove(controlKeyTemp)
		return proto.ControlKeys{}, err
	}
	if err := dir.Rename(controlKeyTemp, name); err != nil {
		_ = dir.Remove(controlKeyTemp)
		return proto.ControlKeys{}, err
	}
	// Sync the directory, so the rename survives a crash.
	if d, err := dir.Open("."); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return proto.ControlKeys{Fingerprints: fps}, nil
}

// checkControlKeyDir refuses a directory on the way to the key file that is
// a link, not a directory, not owned by root, or writable by others.
func (h *Host) checkControlKeyDir(name string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return &RefusedError{Reason: name + " is a symbolic link"}
	}
	if !fi.IsDir() {
		return &RefusedError{Reason: name + " is not a directory"}
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !h.trustedControlKeyOwner(st.Uid) {
		return &RefusedError{Reason: name + " is not owned by root"}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return &RefusedError{Reason: name + " is writable by group or others"}
	}
	return nil
}

func (h *Host) trustedControlKeyOwner(uid uint32) bool {
	if h.TrustedControlKeyOwner != nil {
		return h.TrustedControlKeyOwner(uid)
	}
	return uid == 0
}

// ControlKeyArgs reads the --keys flag of set-control-key. Empty parts are
// kept, so "a,,b" is three keys and is refused.
func ControlKeyArgs(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}
