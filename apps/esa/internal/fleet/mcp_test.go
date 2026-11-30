package fleet

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// fresh returns a browser actor that signed in just now.
func fresh(a Actor) Actor {
	now := time.Now()
	a.SignedInAt = &now
	return a
}

// mcpActor is a for-MCP token of a with the given scopes, the way
// AuthenticateToken builds it.
func mcpActor(s *Service, a Actor, scopes ...Scope) Actor {
	var acc store.Account
	s.db.Select("mcp_writes").Where("id = ?", a.AccountID).Take(&acc)
	a.Source, a.TokenID, a.Scopes, a.SignedInAt = SourceMCP, 77, append([]Scope{ScopeRead}, scopes...), nil
	a.MCPWrites = acc.MCPWrites
	return a
}

func wantMCPReadOnly(t *testing.T, what string, err error, owner bool) {
	t.Helper()
	var ro *MCPReadOnlyError
	if !errors.As(err, &ro) {
		t.Errorf("%s: want mcp_read_only, got %v", what, err)
		return
	}
	if ro.Owner != owner {
		t.Errorf("%s: refused for the owning organization = %v, want %v", what, ro.Owner, owner)
	}
}

func TestMCPWritesStartOff(t *testing.T) {
	s := newTestService(t)
	owner := signIn(t, s, "mcp-default")
	o, err := s.GetOrganization(context.Background(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if o.MCPWrites {
		t.Error("a new account must not allow changes through MCP")
	}
	team := shareTeam(t, s, "org")
	var acc store.Account
	s.db.Where("id = ?", team).Take(&acc)
	if acc.MCPWrites {
		t.Error("the column must default to off")
	}
}

func TestSetMCPWritesIsOwnerOnlyInTheBrowser(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	alice, bob := signIn(t, s, "mcp-alice"), signIn(t, s, "mcp-bob")
	team := shareTeam(t, s, "ops")
	owner := shareMember(t, s, team, alice, RoleOwner)
	admin := shareMember(t, s, team, bob, RoleAdmin)

	if _, err := s.SetMCPWrites(ctx, fresh(admin), true); !errors.Is(err, ErrForbidden) {
		t.Errorf("admin: want forbidden, got %v", err)
	}
	tok := fresh(owner)
	tok.Source, tok.TokenID, tok.Scopes = SourceAPI, 5, AllScopes
	if _, err := s.SetMCPWrites(ctx, tok, true); !errors.Is(err, ErrForbidden) {
		t.Errorf("owner token: want forbidden, got %v", err)
	}
	var conflict *ConflictError
	if _, err := s.SetMCPWrites(ctx, owner, true); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Errorf("no sign-in time: want reauth_required, got %v", err)
	}
	old := time.Now().Add(-16 * time.Minute)
	stale := owner
	stale.SignedInAt = &old
	if _, err := s.SetMCPWrites(ctx, stale, true); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Errorf("old session: want reauth_required, got %v", err)
	}
	if n := auditCount(t, s, team, "account.mcp_writes", 0); n != 0 {
		t.Fatalf("refused changes wrote %d audit entries", n)
	}

	o, err := s.SetMCPWrites(ctx, fresh(owner), true)
	if err != nil || !o.MCPWrites {
		t.Fatalf("owner turning it on: %+v, %v", o, err)
	}
	if _, err := s.SetMCPWrites(ctx, fresh(owner), true); err != nil {
		t.Fatal(err)
	}
	if n := auditCount(t, s, team, "account.mcp_writes", 0); n != 1 {
		t.Errorf("account.mcp_writes audit entries = %d, want 1 (no entry when nothing changes)", n)
	}
	if o, err := s.SetMCPWrites(ctx, fresh(owner), false); err != nil || o.MCPWrites {
		t.Fatalf("owner turning it off: %+v, %v", o, err)
	}
	if n := auditCount(t, s, team, "account.mcp_writes", 0); n != 2 {
		t.Errorf("account.mcp_writes audit entries = %d, want 2", n)
	}
}

// A token made for MCP, or used once through MCP, counts as MCP on every
// request, so calling /api without the header does not skip the setting.
func TestMCPTokenCannotDropTheLabel(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "mcp-token")

	_, cli, err := s.CreateToken(ctx, owner, "cli", []Scope{ScopeActions}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.AuthenticateToken(ctx, cli, SourceAPI)
	if err != nil || !ok || a.Source != SourceAPI || a.MCPWrites {
		t.Fatalf("cli token over /api = %+v, %v, %v", a, ok, err)
	}
	if err := CheckMCPWrite(a); err != nil {
		t.Errorf("a cli token is not limited by the MCP setting: %v", err)
	}
	if a, _, _ = s.AuthenticateToken(ctx, cli, SourceMCP); a.Source != SourceMCP {
		t.Fatalf("cli token through MCP has source %q", a.Source)
	}
	if a, _, _ = s.AuthenticateToken(ctx, cli, SourceAPI); a.Source != SourceMCP {
		t.Errorf("a token used through MCP must stay MCP over /api, got %q", a.Source)
	}
	wantMCPReadOnly(t, "marked token over /api", CheckMCPWrite(a), false)
	if _, _, _ = s.AuthenticateToken(ctx, cli, SourceMCP); auditCount(t, s, owner.AccountID, "token.mark_mcp", 0) != 1 {
		t.Error("marking a token for MCP is audited once")
	}
	list, _ := s.ListTokens(ctx, owner)
	if len(list) != 1 || !list[0].MCP {
		t.Errorf("token list = %+v, want it marked mcp", list)
	}

	view, agent, err := s.CreateToken(ctx, owner, "agent", nil, 0, true)
	if err != nil || !view.MCP || len(view.Scopes) != 1 || view.Scopes[0] != ScopeRead {
		t.Fatalf("mcp token = %+v, %v; want read only and mcp", view, err)
	}
	if a, _, _ = s.AuthenticateToken(ctx, agent, SourceAPI); a.Source != SourceMCP {
		t.Errorf("a token made for MCP over /api has source %q", a.Source)
	}

	if _, err := s.SetMCPWrites(ctx, fresh(owner), true); err != nil {
		t.Fatal(err)
	}
	if a, _, _ = s.AuthenticateToken(ctx, agent, SourceAPI); !a.MCPWrites || CheckMCPWrite(a) != nil {
		t.Errorf("after the owner allows it: %+v", a)
	}
}

func TestMCPReadOnlyRefusesChangesAndKeepsReads(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "mcp-runs")
	g, err := s.CreateGroup(ctx, owner, testGroup("prod", "UTC"))
	if err != nil {
		t.Fatal(err)
	}
	srv := addTestServer(t, s, owner, &g.ID, "web-1")
	agent := mcpActor(s, owner, ScopeActions)

	_, err = s.StartRun(ctx, agent, RunRequest{Kind: RunMeasure, GroupID: &g.ID})
	wantMCPReadOnly(t, "StartRun on a group", err, false)
	_, err = s.StartRun(ctx, agent, RunRequest{Kind: RunMeasure, ServerIDs: []int64{srv.ID}})
	wantMCPReadOnly(t, "StartRun on a server", err, false)
	wantMCPReadOnly(t, "ServiceAction", s.ServiceAction(ctx, agent, srv.ID, "nginx.service", "restart"), false)
	wantMCPReadOnly(t, "ContainerAction", s.ContainerAction(ctx, agent, srv.ID, "app", "restart", ""), false)
	_, err = s.CheckUpdates(ctx, agent, srv.ID)
	wantMCPReadOnly(t, "CheckUpdates", err, false)
	_, err = s.ProposePlan(ctx, agent, PlanBody{Kind: RunMeasure, ServerIDs: []int64{srv.ID}})
	wantMCPReadOnly(t, "ProposePlan", err, false)
	if n := auditCount(t, s, owner.AccountID, "run.start", 0); n != 0 {
		t.Errorf("refused runs wrote %d run.start entries", n)
	}

	if _, err := s.Overview(ctx, agent); err != nil {
		t.Errorf("Overview: %v", err)
	}
	if _, err := s.GetServer(ctx, agent, srv.ID); err != nil {
		t.Errorf("GetServer: %v", err)
	}
	if _, err := s.ListRuns(ctx, agent, RunFilter{}); err != nil {
		t.Errorf("ListRuns: %v", err)
	}

	// The same token from the CLI label is not limited.
	api := agent
	api.Source = SourceAPI
	if _, err := s.StartRun(ctx, api, RunRequest{Kind: RunMeasure, GroupID: &g.ID}); err != nil {
		t.Errorf("api StartRun: %v", err)
	}

	if _, err := s.SetMCPWrites(ctx, fresh(owner), true); err != nil {
		t.Fatal(err)
	}
	agent = mcpActor(s, owner, ScopeActions)
	run, err := s.StartRun(ctx, agent, RunRequest{Kind: RunMeasure, GroupID: &g.ID})
	if err != nil {
		t.Fatalf("StartRun after the owner allows MCP changes: %v", err)
	}
	s.Wait()
	var row store.Run
	s.db.Where("id = ?", run.ID).Take(&row)
	if row.Trigger != string(SourceMCP) {
		t.Errorf("run trigger = %q, want mcp", row.Trigger)
	}
}
