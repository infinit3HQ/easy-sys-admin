package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/auth"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/config"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/crypto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// newTestAPI serves /api/v1 behind the bearer middleware, on its own
// schema of ESA_TEST_DATABASE_URL.
func newTestAPI(t *testing.T) (*fleet.Service, http.Handler) {
	t.Helper()
	dsn := os.Getenv("ESA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set ESA_TEST_DATABASE_URL to a disposable PostgreSQL database to run this test")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	setup, err := store.Open(ctx, dsn, log)
	if err != nil {
		t.Fatal(err)
	}
	err = setup.DB().Exec(`DROP SCHEMA IF EXISTS esa_api_test CASCADE; CREATE SCHEMA esa_api_test`).Error
	setup.Close()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dsn)
	q := u.Query()
	q.Set("search_path", "esa_api_test")
	u.RawQuery = q.Encode()
	st, err := store.Open(ctx, u.String(), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx, log); err != nil {
		t.Fatal(err)
	}
	box, _ := crypto.NewBox(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	pub, _ := url.Parse("http://localhost:3000")
	fl := fleet.New(ctx, fleet.Deps{Store: st, Box: box, Pool: remote.NewPool(), PublicURL: pub, Logger: log,
		Helpers: func(string) ([]byte, error) { return nil, errors.New("no helpers in tests") }})
	t.Cleanup(func() { cancel(); fl.Wait() })
	sessions := auth.NewSessions(st, fl, false, log)
	mux := http.NewServeMux()
	Mount(mux, fl, sessions, config.AuthConfig{}, log)
	return fl, auth.BearerMiddleware(fl, log)(mux)
}

func doJSON(t *testing.T, h http.Handler, method, path, token string, mcp bool, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if mcp {
		req.Header.Set("X-Esa-Client", "mcp")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var e Error
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return rec.Code, e.Error.Code
}

// The MCP setting is enforced by the control plane for every change, and a
// token used through MCP cannot skip it by calling /api without the header.
func TestMCPReadOnlyOverHTTP(t *testing.T) {
	fl, h := newTestAPI(t)
	ctx := context.Background()
	res, err := fl.SignIn(ctx, fleet.Identity{Issuer: "test", Subject: "owner", Email: "owner@example.com", Name: "owner"}, fleet.SourceWeb)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	owner := fleet.Actor{UserID: res.User.ID, AccountID: res.AccountID, Role: fleet.RoleOwner, Source: fleet.SourceWeb, SignedInAt: &now}
	all := []fleet.Scope{fleet.ScopeRead, fleet.ScopeActions, fleet.ScopeAdmin}
	_, agent, err := fl.CreateToken(ctx, owner, "agent", all, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	_, cli, err := fl.CreateToken(ctx, owner, "cli", all, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	run := `{"kind":"measure","serverIds":[424242]}`

	if code, _ := doJSON(t, h, http.MethodGet, "/api/v1/fleet/overview", agent, true, ""); code != http.StatusOK {
		t.Errorf("MCP read: %d", code)
	}
	for _, c := range []struct {
		name, method, path, body string
		header                   bool
	}{
		{"start a run", http.MethodPost, "/api/v1/runs", run, true},
		{"start a run without the header", http.MethodPost, "/api/v1/runs", run, false},
		{"add a channel", http.MethodPost, "/api/v1/channels", `{"name":"x","kind":"ntfy","url":"https://ntfy.sh/x"}`, false},
		{"delete a group", http.MethodDelete, "/api/v1/groups/1", "", false},
		{"rename the account", http.MethodPatch, "/api/v1/org", `{"adminTeamName":"Ops"}`, true},
	} {
		code, errCode := doJSON(t, h, c.method, c.path, agent, c.header, c.body)
		if code != http.StatusForbidden || errCode != "mcp_read_only" {
			t.Errorf("%s through an MCP token: %d %q, want 403 mcp_read_only", c.name, code, errCode)
		}
	}

	// A token never used through MCP is not limited by the setting.
	if code, errCode := doJSON(t, h, http.MethodPost, "/api/v1/runs", cli, false, run); code != http.StatusNotFound {
		t.Errorf("cli run on a missing server: %d %q, want 404", code, errCode)
	}
	// Tokens cannot change the setting.
	if code, errCode := doJSON(t, h, http.MethodPut, "/api/v1/org/mcp-writes", cli, false, `{"allow":true}`); code != http.StatusForbidden || errCode != "forbidden" {
		t.Errorf("token setting mcp writes: %d %q", code, errCode)
	}

	if _, err := fl.SetMCPWrites(ctx, owner, true); err != nil {
		t.Fatal(err)
	}
	if code, errCode := doJSON(t, h, http.MethodPost, "/api/v1/runs", agent, true, run); code != http.StatusNotFound {
		t.Errorf("MCP run after the owner allows it: %d %q, want 404 for the missing server", code, errCode)
	}
}

func TestMCPReadOnlyErrorStatus(t *testing.T) {
	status, code, msg, _ := errorStatus(&fleet.MCPReadOnlyError{})
	if status != http.StatusForbidden || code != "mcp_read_only" || !strings.Contains(msg, "Allow MCP to make changes") {
		t.Errorf("errorStatus = %d %q %q", status, code, msg)
	}
	_, _, msg, _ = errorStatus(&fleet.MCPReadOnlyError{Owner: true})
	if !strings.Contains(msg, "owns this server") {
		t.Errorf("owner message = %q", msg)
	}
}

// The write endpoints added with kept login expiry, two-factor sign-in, key
// rotation, audit export, and link tokens in the request body are refused
// through MCP while changes are off. Audit verification is a read. With
// changes on, accepting links and two-factor setup stay refused for tokens.
func TestMCPReadOnlyCoversSecurityEndpoints(t *testing.T) {
	fl, h := newTestAPI(t)
	ctx := context.Background()
	res, err := fl.SignIn(ctx, fleet.Identity{Issuer: "test", Subject: "owner", Email: "owner@example.com", Name: "owner"}, fleet.SourceWeb)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	owner := fleet.Actor{UserID: res.User.ID, AccountID: res.AccountID, Role: fleet.RoleOwner, Source: fleet.SourceWeb, SignedInAt: &now}
	_, agent, err := fl.CreateToken(ctx, owner, "agent", []fleet.Scope{fleet.ScopeRead, fleet.ScopeActions, fleet.ScopeAdmin}, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	link := `{"token":"not-a-real-link-token"}`
	writes := []struct {
		name, method, path, body string
		allowed                  int
		allowedCode              string
	}{
		{"delete a kept login", http.MethodDelete, "/api/v1/servers/424242/kept-login", "", http.StatusNotFound, "not_found"},
		{"start a key rotation", http.MethodPost, "/api/v1/settings/ssh-key/rotation", "", http.StatusConflict, "reauth_required"},
		{"finish a key rotation", http.MethodPost, "/api/v1/settings/ssh-key/rotation/finish", `{"force":false}`, http.StatusConflict, "reauth_required"},
		{"add an audit export destination", http.MethodPost, "/api/v1/audit-sinks", `{"name":"x","kind":"webhook","url":"https://example.com/hook"}`, 0, ""},
		{"delete an audit export destination", http.MethodDelete, "/api/v1/audit-sinks/424242", "", http.StatusNotFound, "not_found"},
		{"accept an invite", http.MethodPost, "/api/v1/invites/accept", link, http.StatusForbidden, "forbidden"},
		{"accept a share link", http.MethodPost, "/api/v1/shares/accept", `{"token":"not-a-real-link-token","teamId":1}`, http.StatusForbidden, "forbidden"},
		{"start two-factor setup", http.MethodPost, "/api/v1/me/two-factor/setup", "", http.StatusForbidden, "forbidden"},
		{"require two-factor sign-in", http.MethodPut, "/api/v1/org/two-factor", `{"required":true}`, http.StatusForbidden, "forbidden"},
		{"allow MCP changes", http.MethodPut, "/api/v1/org/mcp-writes", `{"allow":true}`, http.StatusForbidden, "forbidden"},
	}
	for _, c := range writes {
		code, errCode := doJSON(t, h, c.method, c.path, agent, false, c.body)
		if code != http.StatusForbidden || errCode != "mcp_read_only" {
			t.Errorf("%s with changes off: %d %q, want 403 mcp_read_only", c.name, code, errCode)
		}
	}
	if code, errCode := doJSON(t, h, http.MethodGet, "/api/v1/activity/verify", agent, true, ""); code != http.StatusOK {
		t.Errorf("verify the audit chain through MCP: %d %q, want 200", code, errCode)
	}

	if _, err := fl.SetMCPWrites(ctx, owner, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range writes {
		if c.allowed == 0 {
			continue
		}
		code, errCode := doJSON(t, h, c.method, c.path, agent, true, c.body)
		if code != c.allowed || errCode != c.allowedCode {
			t.Errorf("%s with changes on: %d %q, want %d %q", c.name, code, errCode, c.allowed, c.allowedCode)
		}
	}
}

// A member who still has to turn on two-factor sign-in is told so before
// the MCP setting is checked.
func TestTwoFactorGateRunsBeforeMCPReadOnly(t *testing.T) {
	ran := false
	handler := StrictHandlerFunc(func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		ran = true
		return nil, nil
	})
	// The same wrapping as the generated strict handler.
	for _, m := range strictMiddlewares {
		handler = m(handler, "StartRun")
	}
	a := fleet.Actor{UserID: 1, AccountID: 1, Role: fleet.RoleOwner, Source: fleet.SourceMCP, TokenID: 1, TwoFactorMissing: true}
	ctx := fleet.WithActor(context.Background(), a)
	_, err := handler(ctx, httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/runs", nil), nil)
	if !errors.Is(err, fleet.ErrTwoFactorRequired) || ran {
		t.Fatalf("got %v (ran=%v), want two_factor_required first", err, ran)
	}
	a.TwoFactorMissing = false
	_, err = handler(fleet.WithActor(context.Background(), a), httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/runs", nil), nil)
	var ro *fleet.MCPReadOnlyError
	if !errors.As(err, &ro) || ran {
		t.Fatalf("got %v (ran=%v), want mcp_read_only", err, ran)
	}
}
