package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"testing"

	"golang.org/x/crypto/ssh"
)

// acceptingServer is an in-process SSH server that lets every client in
// and offers only the given key exchange methods.
func acceptingServer(t *testing.T, kex ...string) (host string, port int, hostKey ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.KeyExchanges = kex
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "no channels")
				}
				conn.Close()
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port, signer.PublicKey()
}

func TestPoolReportsTheNegotiatedKeyExchange(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		server []string
		want   string
	}{
		// esa asks for the post-quantum method first and takes it when offered.
		{"a current sshd", []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeMLKEM768X25519}, ssh.KeyExchangeMLKEM768X25519},
		// A server without it falls back, and the pool says so.
		{"an older sshd", []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}, ssh.KeyExchangeCurve25519},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host, port, hostKey := acceptingServer(t, c.server...)
			pool := NewPool()
			t.Cleanup(pool.Close)
			id := int64(i + 1)
			if got := pool.KeyExchange(id); got != "" {
				t.Errorf("before connecting: %q", got)
			}
			ep := Endpoint{ServerID: id, Host: host, Port: port, User: "esa", HostKey: hostKey, Signer: signer}
			if _, err := pool.get(context.Background(), ep); err != nil {
				t.Fatal(err)
			}
			if got := pool.KeyExchange(id); got != c.want {
				t.Errorf("negotiated %q, want %q", got, c.want)
			}
			pool.Forget(id)
			if got := pool.KeyExchange(id); got != "" {
				t.Errorf("after closing: %q", got)
			}
		})
	}
}
