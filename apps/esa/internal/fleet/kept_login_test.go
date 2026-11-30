package fleet

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func keepTestLogin(t *testing.T, s *Service, serverID int64) {
	t.Helper()
	ctx := context.Background()
	if err := s.store.InTx(ctx, func(q *store.Queries) error {
		return s.storeLogin(ctx, q, serverID, remote.LoginAuth{User: "root", Password: "kept-secret"})
	}); err != nil {
		t.Fatal(err)
	}
}

func keptExpiry(t *testing.T, s *Service, serverID int64) *time.Time {
	t.Helper()
	var cred store.ServerCredential
	if err := s.db.Where("server_id = ?", serverID).Take(&cred).Error; err != nil {
		t.Fatal(err)
	}
	return cred.ExpiresAt
}

func keptCount(t *testing.T, s *Service, serverID int64) int64 {
	t.Helper()
	var n int64
	if err := s.db.Model(&store.ServerCredential{}).Where("server_id = ?", serverID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// A kept login gets an expiry of one TTL. Keeping it again starts a new one.
// Past the expiry it is not used or shown, and the job deletes it with a
// system audit entry in the server's account.
func TestKeptLoginExpires(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.keptLoginTTL = time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	owner := signIn(t, s, "olga")
	srv := addTestServer(t, s, owner, nil, "web-1")
	other := addTestServer(t, s, owner, nil, "web-2")

	if me, err := s.Me(ctx, owner); err != nil || me.KeptLoginTTL != time.Hour {
		t.Errorf("Me.KeptLoginTTL = %s, %v", me.KeptLoginTTL, err)
	}
	keepTestLogin(t, s, srv.ID)
	if exp := keptExpiry(t, s, srv.ID); exp == nil || !exp.Equal(now.Add(time.Hour)) {
		t.Fatalf("expires_at = %v, want %v", exp, now.Add(time.Hour))
	}
	v, err := s.GetServer(ctx, owner, srv.ID)
	if err != nil || !v.HasStoredLogin || v.KeptLoginExpiresAt == nil || !v.KeptLoginExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("view before expiry: has=%v expires=%v err=%v", v.HasStoredLogin, v.KeptLoginExpiresAt, err)
	}

	// Kept again 30 minutes later: a fresh hour from then.
	now = now.Add(30 * time.Minute)
	keepTestLogin(t, s, srv.ID)
	if exp := keptExpiry(t, s, srv.ID); exp == nil || !exp.Equal(now.Add(time.Hour)) {
		t.Fatalf("expires_at after keeping again = %v, want %v", exp, now.Add(time.Hour))
	}
	keepTestLogin(t, s, other.ID)

	// The other server's login is kept 10 minutes later, so it outlives the first.
	now = now.Add(10 * time.Minute)
	keepTestLogin(t, s, other.ID)

	// Past the first expiry, before the job runs.
	now = now.Add(55 * time.Minute)
	if _, ok, err := s.storedLogin(ctx, srv.ID); ok || err != nil {
		t.Errorf("an expired login was returned for use: ok=%v err=%v", ok, err)
	}
	if v, err := s.GetServer(ctx, owner, srv.ID); err != nil || v.HasStoredLogin || v.KeptLoginExpiresAt != nil {
		t.Errorf("view after expiry: has=%v expires=%v err=%v", v.HasStoredLogin, v.KeptLoginExpiresAt, err)
	}
	if _, ok, err := s.storedLogin(ctx, other.ID); !ok || err != nil {
		t.Errorf("an unexpired login was not usable: ok=%v err=%v", ok, err)
	}

	s.ExpireKeptLogins(ctx)
	if n := keptCount(t, s, srv.ID); n != 0 {
		t.Errorf("expired login still stored")
	}
	if n := keptCount(t, s, other.ID); n != 1 {
		t.Errorf("unexpired login deleted")
	}
	var entries []store.AuditEntry
	if err := s.db.Where("action = ?", "server.kept_login_expire").Find(&entries).Error; err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Target != "web-1" || entries[0].Source != string(SourceSystem) ||
		entries[0].AccountID == nil || *entries[0].AccountID != owner.AccountID || entries[0].UserID != nil {
		t.Errorf("expire audit = %+v", entries)
	}

	// Running again finds nothing more to delete.
	s.ExpireKeptLogins(ctx)
	if n := auditCount(t, s, owner.AccountID, "server.kept_login_expire", 0); n != 1 {
		t.Errorf("expire audits after a second run = %d, want 1", n)
	}
}

// A row without an expiry, as an older control plane writes it, is never
// used, and the job deletes it one TTL after it was created.
func TestKeptLoginWithoutExpiry(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	s.keptLoginTTL = time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	owner := signIn(t, s, "olga")
	old := addTestServer(t, s, owner, nil, "old")
	recent := addTestServer(t, s, owner, nil, "recent")
	keepTestLogin(t, s, old.ID)
	keepTestLogin(t, s, recent.ID)
	if err := s.db.Exec(`UPDATE server_credentials SET expires_at = NULL, created_at = ? WHERE server_id = ?`, now.Add(-2*time.Hour), old.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(`UPDATE server_credentials SET expires_at = NULL WHERE server_id = ?`, recent.ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.storedLogin(ctx, recent.ID); ok {
		t.Error("a login without an expiry was returned for use")
	}
	s.ExpireKeptLogins(ctx)
	if keptCount(t, s, old.ID) != 0 || keptCount(t, s, recent.ID) != 1 {
		t.Error("want the old row deleted and the recent one kept")
	}
	if n := auditCount(t, s, owner.AccountID, "server.kept_login_expire", 0); n != 1 {
		t.Errorf("expire audits = %d, want 1", n)
	}
}

// On upgrade, rows without an expiry get one TTL from the migration. A
// second migration leaves the expiry alone.
func TestMigrateBackfillsKeptLoginExpiry(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	owner := signIn(t, s, "olga")
	srv := addTestServer(t, s, owner, nil, "web-1")
	keepTestLogin(t, s, srv.ID)
	if err := s.db.Exec(`UPDATE server_credentials SET expires_at = NULL`).Error; err != nil {
		t.Fatal(err)
	}

	s.store.SetKeptLoginTTL(3 * time.Hour)
	before := time.Now().UTC()
	if err := s.store.Migrate(ctx, log); err != nil {
		t.Fatal(err)
	}
	exp := keptExpiry(t, s, srv.ID)
	if exp == nil || exp.Before(before.Add(3*time.Hour-time.Second)) || exp.After(time.Now().UTC().Add(3*time.Hour+time.Second)) {
		t.Fatalf("backfilled expires_at = %v, want about %v", exp, before.Add(3*time.Hour))
	}

	s.store.SetKeptLoginTTL(10 * time.Hour)
	if err := s.store.Migrate(ctx, log); err != nil {
		t.Fatal(err)
	}
	if again := keptExpiry(t, s, srv.ID); again == nil || !again.Equal(*exp) {
		t.Errorf("second migration changed expires_at from %v to %v", exp, again)
	}
}

// Admins of the owning organization can delete a kept login. Viewers,
// read-only tokens, other accounts, and shares cannot. Each delete is audited.
func TestDeleteKeptLogin(t *testing.T) {
	f := newShareFixture(t)
	s, ctx := f.s, context.Background()
	f.accept(t, "operate")
	adam := shareMember(t, s, f.teamA, signIn(t, s, "adam"), RoleAdmin)
	vera := shareMember(t, s, f.teamA, signIn(t, s, "vera"), RoleViewer)
	keepTestLogin(t, s, f.shared.ID)

	wantErr(t, "viewer", s.DeleteKeptLogin(ctx, vera, f.shared.ID), ErrForbidden)
	wantErr(t, "read-only token", s.DeleteKeptLogin(ctx, tokenActor(f.alice, ScopeRead), f.shared.ID), ErrForbidden)
	wantErr(t, "admin of the account the group is shared with", s.DeleteKeptLogin(ctx, f.bob, f.shared.ID), ErrNotFound)
	wantErr(t, "another account's own server", s.DeleteKeptLogin(ctx, f.alice, f.bobServer.ID), ErrNotFound)
	if keptCount(t, s, f.shared.ID) != 1 {
		t.Fatal("a refused delete removed the login")
	}

	if err := s.DeleteKeptLogin(ctx, adam, f.shared.ID); err != nil {
		t.Fatalf("admin delete: %v", err)
	}
	if keptCount(t, s, f.shared.ID) != 0 {
		t.Error("login still stored after delete")
	}
	if n := auditCount(t, s, f.teamA, "server.kept_login_delete", 0); n != 1 {
		t.Errorf("delete audits = %d, want 1", n)
	}
	wantErr(t, "second delete", s.DeleteKeptLogin(ctx, adam, f.shared.ID), ErrNotFound)

	// An expired login can still be deleted before the job gets to it.
	keepTestLogin(t, s, f.unshared.ID)
	if err := s.db.Model(&store.ServerCredential{}).Where("server_id = ?", f.unshared.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteKeptLogin(ctx, tokenActor(f.alice, ScopeAdmin), f.unshared.ID); err != nil {
		t.Errorf("delete an expired login with an admin token: %v", err)
	}
}

// Whether a login is kept, and until when, is shown only to admins of the
// owning organization.
func TestKeptLoginHiddenFromViewersAndShares(t *testing.T) {
	f := newShareFixture(t)
	s, ctx := f.s, context.Background()
	f.accept(t, "operate")
	vera := shareMember(t, s, f.teamA, signIn(t, s, "vera"), RoleViewer)
	keepTestLogin(t, s, f.shared.ID)

	see := func(who string, a Actor, want bool) {
		t.Helper()
		v, err := s.GetServer(ctx, a, f.shared.ID)
		if err != nil {
			t.Fatalf("%s GetServer: %v", who, err)
		}
		if v.HasStoredLogin != want || (v.KeptLoginExpiresAt != nil) != want {
			t.Errorf("%s: has=%v expires=%v, want shown=%v", who, v.HasStoredLogin, v.KeptLoginExpiresAt, want)
		}
		ov, err := s.Overview(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		for _, sv := range ov.Servers {
			if sv.ID == f.shared.ID && sv.HasStoredLogin != want {
				t.Errorf("%s overview: has=%v, want %v", who, sv.HasStoredLogin, want)
			}
		}
	}
	see("owner", f.alice, true)
	see("viewer of the owning account", vera, false)
	see("admin of the account it is shared with", f.bob, false)
	see("viewer of the account it is shared with", f.carol, false)
}

// Keeping a login on reinstall needs the login typed in and an owner.
func TestReinstallKeepLoginRules(t *testing.T) {
	f := newRoleFixture(t)
	s, ctx := f.s, context.Background()
	admin := shareMember(t, s, f.org, signIn(t, s, "adam"), RoleAdmin)
	if err := s.db.Model(&f.gSrv).Update("host_key", "ssh-ed25519 AAAA").Error; err != nil {
		t.Fatal(err)
	}
	keepTestLogin(t, s, f.gSrv.ID)
	before := keptExpiry(t, s, f.gSrv.ID)

	_, err := s.ReinstallHelper(ctx, f.owner, f.gSrv.ID, nil, true)
	wantInvalid(t, "keep without a login", err)
	_, err = s.ReinstallHelper(ctx, admin, f.gSrv.ID, &remote.LoginAuth{User: "root", Password: "x"}, true)
	wantInvalid(t, "keep as an admin who is not an owner", err)
	if after := keptExpiry(t, s, f.gSrv.ID); !after.Equal(*before) {
		t.Errorf("a refused reinstall changed the expiry from %v to %v", before, after)
	}
}
