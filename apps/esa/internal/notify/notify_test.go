package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/netguard"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func cfg(t *testing.T, c fleet.ChannelConfig) []byte {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var msg = fleet.Message{Title: "disk full", Body: "disk / is 95% full", Severity: "critical"}

func TestWebhookAddressPolicy(t *testing.T) {
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusTeapot)
	}))
	defer ts.Close()
	ch := store.NotifyChannel{Kind: "webhook"}
	raw := cfg(t, fleet.ChannelConfig{URL: ts.URL})
	ctx := context.Background()

	if err := New(false).Send(ctx, ch, raw, msg); !netguard.IsBlocked(err) {
		t.Fatalf("loopback webhook with private networks off: %v", err)
	}
	if hits != 0 {
		t.Fatal("the blocked request reached the server")
	}
	err := New(true).Send(ctx, ch, raw, msg)
	var se *fleet.HTTPStatusError
	if !errors.As(err, &se) || se.Code != http.StatusTeapot {
		t.Fatalf("want HTTP 418, got %v", err)
	}
	meta := cfg(t, fleet.ChannelConfig{URL: "http://169.254.169.254/latest/meta-data/"})
	if err := New(true).Send(ctx, ch, meta, msg); !netguard.IsBlocked(err) {
		t.Fatalf("metadata webhook: %v", err)
	}
}

// fakeSMTP accepts one message, or stalls after the greeting when hang is set.
func fakeSMTP(t *testing.T, hang bool) (string, int, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		if hang {
			time.Sleep(5 * time.Second)
			return
		}
		say("220 test ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					got <- data.String()
					say("250 ok")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				say("250-test")
				say("250 8BITMIME")
			case cmd == "DATA":
				inData = true
				say("354 go ahead")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return h, port, got
}

func TestEmail(t *testing.T) {
	host, port, got := fakeSMTP(t, false)
	ch := store.NotifyChannel{Kind: "email"}
	raw := cfg(t, fleet.ChannelConfig{SMTPHost: host, SMTPPort: port, From: "esa@example.com", To: []string{"ops@example.com"}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := New(false).Send(ctx, ch, raw, msg); !netguard.IsBlocked(err) {
		t.Fatalf("loopback SMTP with private networks off: %v", err)
	}
	if err := New(true).Send(ctx, ch, raw, msg); err != nil {
		t.Fatal(err)
	}
	body := <-got
	if !strings.Contains(body, "Subject: [esa] disk full") || !strings.Contains(body, "disk / is 95% full") {
		t.Fatalf("message = %q", body)
	}
}

// A server that never answers cannot hold a send past its context.
func TestEmailHonoursContext(t *testing.T) {
	host, port, _ := fakeSMTP(t, true)
	raw := cfg(t, fleet.ChannelConfig{SMTPHost: host, SMTPPort: port, From: "esa@example.com", To: []string{"ops@example.com"}})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := New(true).Send(ctx, store.NotifyChannel{Kind: "email"}, raw, msg); err == nil {
		t.Fatal("want a timeout")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("send took %s; the context deadline was 300ms", d)
	}
}

// trustTLS makes s accept the test server's certificate, for HTTPS and syslog.
func trustTLS(s *Sender, cert *x509.Certificate) {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	s.roots = pool
	s.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
}

func TestPostSignedSignsTimestampAndBody(t *testing.T) {
	secret := []byte("esa_whsec_test")
	body := []byte(`{"entries":[]}`)
	got := make(chan *http.Request, 1)
	var gotBody []byte
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		got <- r
	}))
	defer ts.Close()
	ctx := context.Background()

	if err := New(false).PostSigned(ctx, ts.URL, secret, body); !netguard.IsBlocked(err) {
		t.Fatalf("loopback with private networks off: %v", err)
	}
	if err := New(true).PostSigned(ctx, strings.Replace(ts.URL, "https:", "http:", 1), secret, body); err == nil {
		t.Fatal("plain http accepted")
	}
	s := New(true)
	trustTLS(s, ts.Certificate())
	if err := s.PostSigned(ctx, ts.URL+"/in", secret, body); err != nil {
		t.Fatal(err)
	}
	r := <-got
	stamp := r.Header.Get("X-Esa-Timestamp")
	sec, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || time.Since(time.Unix(sec, 0)).Abs() > time.Minute {
		t.Fatalf("timestamp %q", stamp)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); r.Header.Get("X-Esa-Signature") != want {
		t.Fatalf("signature %q, want %q", r.Header.Get("X-Esa-Signature"), want)
	}
	if string(gotBody) != string(body) || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("body %q", gotBody)
	}
}

func TestSendSyslogOverTLS(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: ts.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	frames := [][]byte{[]byte("5 hello"), []byte("3 abc")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := New(false).SendSyslog(ctx, "127.0.0.1", port, frames); !netguard.IsBlocked(err) {
		t.Fatalf("loopback with private networks off: %v", err)
	}
	if err := New(true).SendSyslog(ctx, "127.0.0.1", port, frames); err == nil {
		t.Fatal("an untrusted certificate was accepted")
	}
	<-got
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
	}()
	s := New(true)
	trustTLS(s, ts.Certificate())
	if err := s.SendSyslog(ctx, "127.0.0.1", port, frames); err != nil {
		t.Fatal(err)
	}
	if b := <-got; string(b) != "5 hello3 abc" {
		t.Fatalf("received %q", b)
	}
}
