package fleet

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// The audit entries added with two-factor sign-in, MCP read-only tokens,
// kept login expiry, and key rotation all join the account's hash chain,
// whether they are written inside a transaction, outside one, or by the
// system.
func TestAuditChainCoversSecurityEntries(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.keptLoginTTL = time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	owner := signIn(t, s, "chain-owner")

	// account.mcp_writes, inside a transaction.
	if _, err := s.SetMCPWrites(ctx, recent(s, owner), true); err != nil {
		t.Fatal(err)
	}
	// token.mark_mcp, outside a transaction, while the token authenticates.
	_, secret, err := s.CreateToken(ctx, owner, "agent", []Scope{ScopeRead}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.AuthenticateToken(ctx, secret, SourceMCP); !ok || err != nil {
		t.Fatalf("authenticate: ok=%v err=%v", ok, err)
	}
	// server.kept_login_delete, inside a transaction.
	srv := addTestServer(t, s, owner, nil, "web-1")
	keepTestLogin(t, s, srv.ID)
	if err := s.DeleteKeptLogin(ctx, owner, srv.ID); err != nil {
		t.Fatal(err)
	}
	// key.rotate_start and key.rotate_finish, inside transactions.
	if _, err := s.StartKeyRotation(ctx, recent(s, owner)); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if _, err := s.FinishKeyRotation(ctx, recent(s, owner), true); err != nil {
		t.Fatal(err)
	}
	// auth.totp_setup and auth.totp_enable inside transactions, and
	// auth.totp_failed outside one.
	enableTOTP(t, s, owner)
	if err := s.VerifySignInCode(ctx, owner.UserID, owner.AccountID, "000000"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("wrong code: %v", err)
	}
	// server.kept_login_expire, from the system job.
	keepTestLogin(t, s, srv.ID)
	now = now.Add(2 * time.Hour)
	s.ExpireKeptLogins(ctx)

	for _, action := range []string{"account.mcp_writes", "token.mark_mcp", "server.kept_login_delete", "key.rotate_start",
		"key.rotate_finish", "auth.totp_setup", "auth.totp_enable", "auth.totp_failed", "server.kept_login_expire"} {
		var n int64
		if err := s.db.Model(&store.AuditEntry{}).
			Where("account_id = ? AND action = ? AND hash_version > 0 AND hash IS NOT NULL", owner.AccountID, action).
			Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Errorf("no chained %s entry", action)
		}
	}
	v, err := s.VerifyAudit(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !v.OK || v.Unchained != 0 || v.Mismatch != nil {
		t.Fatalf("verify after the security entries: %+v", v)
	}
}

// MCP never reboots a server, even when the account allows changes through
// MCP and a person approved a reboot plan. Other tokens still can run it.
func TestMCPCannotReboot(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "mcp-reboot")
	if _, err := s.SetMCPWrites(ctx, recent(s, owner), true); err != nil {
		t.Fatal(err)
	}
	g, err := s.CreateGroup(ctx, owner, GroupInput{Name: "gated", Timezone: "UTC",
		Clean:   CleanPolicy{Days: []string{"sun"}, Time: "03:00", JournalSize: "200M"},
		Updates: UpdatePolicy{Days: []string{"sun"}, Time: "04:00", PlanRequired: true}})
	if err != nil {
		t.Fatal(err)
	}
	open, err := s.CreateGroup(ctx, owner, GroupInput{Name: "open", Timezone: "UTC",
		Clean:   CleanPolicy{Days: []string{"sun"}, Time: "03:00", JournalSize: "200M"},
		Updates: UpdatePolicy{Days: []string{"sun"}, Time: "04:00"}})
	if err != nil {
		t.Fatal(err)
	}
	gated := rebootTestServer(t, s, owner.AccountID, &g.ID, "gated-1", "10.0.0.31", false)
	rebootTestServer(t, s, owner.AccountID, &open.ID, "open-1", "10.0.0.32", false)

	mcp := owner
	mcp.Source, mcp.TokenID, mcp.Scopes, mcp.MCPWrites = SourceMCP, 7, []Scope{ScopeRead, ScopeActions}, true
	var verr *ValidationError
	if _, err := s.StartRun(ctx, mcp, RunRequest{Kind: RunReboot, GroupID: &open.ID}); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("an MCP reboot of a group without a plan rule must be refused, got %v", err)
	}
	if _, err := s.StartRun(ctx, mcp, RunRequest{Kind: RunMeasure, GroupID: &open.ID}); err != nil {
		t.Fatalf("an MCP measure run with changes allowed: %v", err)
	}

	plan, err := s.ProposePlan(ctx, mcp, PlanBody{Kind: RunReboot, ServerIDs: []int64{gated.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApprovePlan(ctx, owner, plan.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecutePlan(ctx, mcp, plan.ID); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("MCP must not execute an approved reboot plan, got %v", err)
	}
	var n int64
	s.db.Model(&store.Run{}).Where("account_id = ? AND kind = ?", owner.AccountID, "reboot").Count(&n)
	if n != 0 {
		t.Fatalf("a refused MCP reboot recorded %d runs", n)
	}
	cli := owner
	cli.Source, cli.TokenID, cli.Scopes = SourceAPI, 8, []Scope{ScopeRead, ScopeActions}
	if run, err := s.ExecutePlan(ctx, cli, plan.ID); err != nil || run.Kind != RunReboot {
		t.Fatalf("a CLI token executes the approved reboot plan: %+v %v", run, err)
	}
	s.Wait()
}
