package auth

import (
	"context"
	"encoding/base32"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/config"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/totp"
)

// twoFactorRig is a control plane with password and dev sign-in and the
// session middleware, as the server wires it.
type twoFactorRig struct {
	st       *store.Store
	fl       *fleet.Service
	sessions *Sessions
	h        http.Handler
}

func newTwoFactorRig(t *testing.T) *twoFactorRig {
	t.Helper()
	st := newTestStore(t)
	fl := newTestFleet(st)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewSessions(st, fl, false, log)
	u, _ := url.Parse("http://localhost:3000")
	mux := http.NewServeMux()
	Routes(mux, config.Config{PublicURL: u, Auth: config.AuthConfig{Password: true, Dev: true}}, nil, m, fl, log)
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := fleet.ActorFrom(r.Context()); !ok {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	return &twoFactorRig{st: st, fl: fl, sessions: m, h: m.Middleware(mux)}
}

func (rig *twoFactorRig) post(path string, form url.Values, cookies ...*http.Cookie) *http.Response {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = "localhost:8080"
	r.RemoteAddr = "198.51.100.7:5000"
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	rig.h.ServeHTTP(w, r)
	return w.Result()
}

func (rig *twoFactorRig) signedIn(c *http.Cookie) bool {
	if c == nil {
		return false
	}
	r := httptest.NewRequest(http.MethodGet, "/whoami", nil)
	r.AddCookie(c)
	w := httptest.NewRecorder()
	rig.h.ServeHTTP(w, r)
	return w.Code == http.StatusOK
}

func cookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

// enable turns on two-factor sign-in for the user and returns recovery codes.
func (rig *twoFactorRig) enable(t *testing.T, res fleet.SignInResult) []string {
	t.Helper()
	ctx := context.Background()
	at := time.Now()
	a := fleet.Actor{UserID: res.User.ID, AccountID: res.AccountID, Role: fleet.RoleOwner, Source: fleet.SourceWeb, SignedInAt: &at}
	setup, err := rig.fl.StartTwoFactor(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := rig.fl.ConfirmTwoFactor(ctx, a, codeFor(t, setup.Secret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func TestPasswordSignInWithTwoFactor(t *testing.T) {
	rig := newTwoFactorRig(t)
	ctx := context.Background()
	res, err := rig.fl.SignUpPassword(ctx, "Ana", "ana@example.com", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}

	// Without two-factor sign-in the password gives a session at once.
	login := url.Values{"email": {"ana@example.com"}, "password": {"correct horse battery"}, "return_to": {"/app/runs"}}
	out := rig.post("/auth/password/login", login)
	if loc := out.Header.Get("Location"); loc != "/app/runs" || !rig.signedIn(cookie(out, rig.sessions.CookieName())) {
		t.Fatalf("plain sign-in: %s", loc)
	}

	codes := rig.enable(t, res)

	// With it on, the password step gives only a pending sign-in. The
	// session cookie the browser carried ends.
	old := cookie(out, rig.sessions.CookieName())
	out = rig.post("/auth/password/login", login, old)
	if loc := out.Header.Get("Location"); loc != "/login?mode=two_factor" {
		t.Fatalf("redirect %q", loc)
	}
	if cookie(out, rig.sessions.CookieName()) != nil || rig.signedIn(old) {
		t.Fatal("password step left a usable session")
	}
	pending := cookie(out, rig.sessions.pendingCookieName())
	if pending == nil {
		t.Fatal("no pending cookie")
	}
	// The pending token is not a session, under either cookie name.
	asSession := &http.Cookie{Name: rig.sessions.CookieName(), Value: pending.Value}
	if rig.signedIn(asSession) {
		t.Fatal("pending token works as a session")
	}

	// A wrong code keeps the browser on the code page.
	out = rig.post("/auth/two-factor", url.Values{"code": {"000000"}}, pending)
	if loc := out.Header.Get("Location"); loc != "/login?mode=two_factor&error=bad_code" || cookie(out, rig.sessions.CookieName()) != nil {
		t.Fatalf("wrong code: %s", loc)
	}

	// A recovery code finishes the sign-in and goes where the user was headed.
	out = rig.post("/auth/two-factor", url.Values{"code": {codes[0]}}, pending)
	if loc := out.Header.Get("Location"); loc != "/app/runs" {
		t.Fatalf("finish: %s", loc)
	}
	sess := cookie(out, rig.sessions.CookieName())
	if !rig.signedIn(sess) {
		t.Fatal("no session after a correct code")
	}
	// The pending sign-in is used up.
	out = rig.post("/auth/two-factor", url.Values{"code": {codes[1]}}, pending)
	if loc := out.Header.Get("Location"); !strings.Contains(loc, "error=two_factor_expired") {
		t.Fatalf("reused pending sign-in: %s", loc)
	}
	var n int64
	rig.st.DB().Model(&store.PendingSignIn{}).Count(&n)
	if n != 0 {
		t.Fatalf("%d pending rows left", n)
	}
}

func TestTwoFactorSignInLockout(t *testing.T) {
	rig := newTwoFactorRig(t)
	ctx := context.Background()
	res, err := rig.fl.SignUpPassword(ctx, "Ana", "ana@example.com", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	codes := rig.enable(t, res)
	out := rig.post("/auth/password/login", url.Values{"email": {"ana@example.com"}, "password": {"correct horse battery"}})
	pending := cookie(out, rig.sessions.pendingCookieName())
	for i := range 5 {
		out = rig.post("/auth/two-factor", url.Values{"code": {"123456"}}, pending)
		if loc := out.Header.Get("Location"); !strings.HasSuffix(loc, "error=bad_code") {
			t.Fatalf("attempt %d: %s", i, loc)
		}
	}
	// Locked now, even with a correct code.
	out = rig.post("/auth/two-factor", url.Values{"code": {codes[0]}}, pending)
	if loc := out.Header.Get("Location"); !strings.HasSuffix(loc, "error=locked") || cookie(out, rig.sessions.CookieName()) != nil {
		t.Fatalf("after 5 failures: %s", loc)
	}
	var failed int64
	rig.st.DB().Model(&store.AuditEntry{}).Where("action = 'auth.totp_failed' AND user_id = ?", res.User.ID).Count(&failed)
	if failed != 5 {
		t.Fatalf("%d failures audited", failed)
	}
}

func TestDevSignInSkipsTwoFactor(t *testing.T) {
	rig := newTwoFactorRig(t)
	res, err := rig.fl.SignIn(context.Background(), devIdentity, fleet.SourceWeb)
	if err != nil {
		t.Fatal(err)
	}
	rig.enable(t, res)
	out := rig.post("/auth/dev-login", url.Values{})
	if !rig.signedIn(cookie(out, rig.sessions.CookieName())) {
		t.Fatalf("dev login: %d %s", out.StatusCode, out.Header.Get("Location"))
	}
}

func TestPendingSignInExpires(t *testing.T) {
	rig := newTwoFactorRig(t)
	ctx := context.Background()
	res, err := rig.fl.SignUpPassword(ctx, "Ana", "ana@example.com", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	codes := rig.enable(t, res)
	out := rig.post("/auth/password/login", url.Values{"email": {"ana@example.com"}, "password": {"correct horse battery"}})
	pending := cookie(out, rig.sessions.pendingCookieName())
	later := time.Now().Add(pendingTTL + time.Minute)
	rig.sessions.now = func() time.Time { return later }
	out = rig.post("/auth/two-factor", url.Values{"code": {codes[0]}}, pending)
	if loc := out.Header.Get("Location"); !strings.Contains(loc, "error=two_factor_expired") {
		t.Fatalf("expired pending sign-in: %s", loc)
	}
	rig.sessions.CleanupExpired(ctx)
	var n int64
	rig.st.DB().Model(&store.PendingSignIn{}).Count(&n)
	if n != 0 {
		t.Fatal("cleanup kept an expired pending sign-in")
	}
}

func codeFor(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return totp.Code(raw, totp.Step(at))
}

func TestSessionMarksMissingTwoFactor(t *testing.T) {
	rig := newTwoFactorRig(t)
	ctx := context.Background()
	res, err := rig.fl.SignIn(ctx, fleet.Identity{Issuer: "test", Subject: "bob", Email: "bob@example.com"}, fleet.SourceWeb)
	if err != nil {
		t.Fatal(err)
	}
	org, err := rig.fl.CreateOrganization(ctx, fleet.Actor{UserID: res.User.ID, AccountID: res.AccountID, Role: fleet.RoleOwner, Source: fleet.SourceWeb}, "Ops")
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.st.DB().Model(&store.Account{}).Where("id = ?", org.AccountID).Update("require_two_factor", true).Error; err != nil {
		t.Fatal(err)
	}
	actorIn := func(accountID int64) fleet.Actor {
		c := start(t, rig.sessions, fleet.SignInResult{User: res.User, AccountID: accountID}, nil)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		r.AddCookie(c)
		a, ok, err := rig.sessions.resolveActor(r)
		if err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		return a
	}
	if a := actorIn(org.AccountID); !a.TwoFactorMissing {
		t.Fatal("session in the organization is not marked")
	}
	if a := actorIn(res.AccountID); a.TwoFactorMissing {
		t.Fatal("personal space session is marked")
	}
	rig.enable(t, res)
	if a := actorIn(org.AccountID); a.TwoFactorMissing {
		t.Fatal("still marked after turning it on")
	}
}
