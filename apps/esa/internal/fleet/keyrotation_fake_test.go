package fleet

import (
	"bytes"
	"encoding/base64"
	"net"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
)

// keyHost is a fake managed server for key rotation tests. It lets in the
// keys its "authorized_keys" holds, answers version, and replaces that set
// on set-control-key, as the real helper does.
type keyHost struct {
	Host    string
	Port    int
	HostKey ssh.PublicKey

	mu         sync.Mutex
	authorized [][]byte
	caps       []string
	// refuse is a key the server never lets in, even when it is listed.
	refuse []byte
	sets   int
}

func newKeyHost(t *testing.T, caps []string, keys ...ssh.PublicKey) *keyHost {
	t.Helper()
	h := &keyHost{caps: caps}
	h.set(keys...)
	signer := newHostKey(t)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if h.allows(k.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errUnknownKey
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, p, _ := net.SplitHostPort(ln.Addr().String())
	h.Host, h.HostKey = host, signer.PublicKey()
	h.Port, _ = strconv.Atoi(p)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(c, cfg)
		}
	}()
	return h
}

func (h *keyHost) set(keys ...ssh.PublicKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.authorized = nil
	for _, k := range keys {
		h.authorized = append(h.authorized, k.Marshal())
	}
}

func (h *keyHost) allows(blob []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refuse != nil && bytes.Equal(blob, h.refuse) {
		return false
	}
	for _, k := range h.authorized {
		if bytes.Equal(k, blob) {
			return true
		}
	}
	return false
}

// has reports whether the authorized set is exactly keys, in order.
func (h *keyHost) has(keys ...ssh.PublicKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.authorized) != len(keys) {
		return false
	}
	for i, k := range keys {
		if !bytes.Equal(h.authorized[i], k.Marshal()) {
			return false
		}
	}
	return true
}

func (h *keyHost) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go h.session(ch, creqs)
	}
}

func (h *keyHost) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &p)
		_ = req.Reply(true, nil)
		exit := uint32(0)
		args, err := hostops.DispatchArgs(p.Command)
		switch {
		case err != nil:
			_, _ = ch.Write(envelopeError(proto.CodeRefused, err.Error()))
			exit = 1
		case args[2] == "version":
			h.mu.Lock()
			caps := h.caps
			h.mu.Unlock()
			_, _ = ch.Write(envelope(proto.VersionInfo{Version: "test", Protocol: proto.Version, Capabilities: caps}))
		case args[2] == actionSetControlKey && len(args) == 5 && args[3] == "--keys":
			var blobs [][]byte
			for _, k := range hostops.ControlKeyArgs(args[4]) {
				blob, err := hostops.ParseControlKey(k)
				if err != nil {
					blobs = nil
					break
				}
				blobs = append(blobs, blob)
			}
			if len(blobs) == 0 || len(blobs) > proto.MaxControlKeys {
				_, _ = ch.Write(envelopeError(proto.CodeBadRequest, "bad keys"))
				exit = 1
				break
			}
			h.mu.Lock()
			h.authorized, h.sets = blobs, h.sets+1
			h.mu.Unlock()
			_, _ = ch.Write(envelope(proto.ControlKeys{}))
		default:
			_, _ = ch.Write(envelopeError(proto.CodeBadRequest, "unknown action"))
			exit = 1
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
		return
	}
}

func (h *keyHost) setCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sets
}

// keyDataOf is the base64 data of a public key.
func keyDataOf(k ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k.Marshal())
}
