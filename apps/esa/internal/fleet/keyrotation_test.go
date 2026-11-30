package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

var oldHelperCaps = proto.LegacyActions

// addKeyHost registers a ready SSH server for a fake host.
func addKeyHost(t *testing.T, s *Service, accountID int64, name string, h *keyHost) store.Server {
	t.Helper()
	now := time.Now().UTC()
	srv := store.Server{AccountID: accountID, Name: name, Host: h.Host, Port: h.Port, Username: "esa", Enrollment: "ready",
		HostKey: remote.MarshalKey(h.HostKey), HostKeyFingerprint: remote.Fingerprint(h.HostKey),
		ProtectedContainers: store.JSON("[]"), CreatedAt: now, UpdatedAt: now}
	if err := s.db.Omit("Account", "Group").Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(&store.ServerState{ServerID: srv.ID, Status: string(StatusOK), UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	return srv
}

func freshOwner(t *testing.T, s *Service, subject string) Actor {
	t.Helper()
	a := signIn(t, s, subject)
	now := s.now()
	a.SignedInAt = &now
	return a
}

func callVersion(s *Service, id int64) error {
	var srv store.Server
	if err := s.db.Where("id = ?", id).Take(&srv).Error; err != nil {
		return err
	}
	ep, err := s.endpoint(context.Background(), srv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return s.pool.Call(ctx, ep, nil, "version")
}

func serverStates(v KeyRotationView) map[string]string {
	out := map[string]string{}
	for _, srv := range v.Servers {
		out[srv.Name] = srv.State
	}
	return out
}

func countAudit(t *testing.T, s *Service, accountID int64, action string) int64 {
	t.Helper()
	var n int64
	s.db.Model(&store.AuditEntry{}).Where("account_id = ? AND action = ?", accountID, action).Count(&n)
	return n
}

// The whole flow: only a freshly signed-in owner may rotate. Servers that
// can take the new key end with it alone; others keep the old key and are
// listed. A finish needs every server, or force, after which the old key
// is no longer offered.
func TestKeyRotationMovesServersAndRetiresTheOldKey(t *testing.T) {
	s := newTestService(t)
	s.allowPrivate = true // the fake servers listen on loopback
	ctx := context.Background()
	owner := freshOwner(t, s, "rotate-owner")
	oldKey, err := s.accountKey(ctx, owner.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	oldPub := oldKey.signer.PublicKey()

	good := newKeyHost(t, proto.Capabilities(), oldPub)
	oldHelper := newKeyHost(t, oldHelperCaps, oldPub)
	addKeyHost(t, s, owner.AccountID, "a-good", good)
	addKeyHost(t, s, owner.AccountID, "b-old-helper", oldHelper)
	down := newKeyHost(t, proto.Capabilities(), oldPub)
	downSrv := addKeyHost(t, s, owner.AccountID, "c-down", down)
	s.db.Model(&store.Server{}).Where("id = ?", downSrv.ID).Update("port", 1) // nothing listens there
	outbound := store.Server{AccountID: owner.AccountID, Name: "d-outbound", Host: "outbound.invalid", Port: 22, Connection: "outbound",
		Enrollment: "ready", ProtectedContainers: store.JSON("[]"), CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := s.db.Omit("Account", "Group").Create(&outbound).Error; err != nil {
		t.Fatal(err)
	}

	// Who may start.
	token := owner
	token.TokenID = 7
	stale := owner
	old := s.now().Add(-20 * time.Minute)
	stale.SignedInAt = &old
	admin := owner
	admin.Role = RoleAdmin
	var conflict *ConflictError
	if _, err := s.StartKeyRotation(ctx, token); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("a token started a rotation: %v", err)
	}
	if _, err := s.StartKeyRotation(ctx, stale); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("an old sign-in started a rotation: %v", err)
	}
	if _, err := s.StartKeyRotation(ctx, admin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an admin started a rotation: %v", err)
	}
	if _, err := s.GetKeyRotation(ctx, admin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an admin read the rotation: %v", err)
	}

	v, err := s.StartKeyRotation(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Active || v.Next == nil || v.Next.Fingerprint == oldKey.fingerprint || v.Current.Fingerprint != oldKey.fingerprint {
		t.Fatalf("started: %+v", v)
	}
	s.Wait()
	keys, err := s.loginKeys(ctx, owner.AccountID)
	if err != nil || keys.pending == nil {
		t.Fatalf("pending key: %v", err)
	}
	newPub := keys.pending.signer.PublicKey()

	if !good.has(newPub) {
		dv, _ := s.GetKeyRotation(ctx, owner)
		t.Fatalf("the good server does not have only the new key: sets=%d %+v", good.setCount(), dv.Servers)
	}
	if !oldHelper.has(oldPub) || oldHelper.setCount() != 0 {
		t.Fatal("a helper without set-control-key was sent it")
	}
	v, _ = s.GetKeyRotation(ctx, owner)
	if got := serverStates(v); got["a-good"] != KeyRotated || got["b-old-helper"] != KeyAttention || got["c-down"] != KeyAttention || got["d-outbound"] != "" {
		t.Fatalf("states: %v", got)
	}
	for _, srv := range v.Servers {
		if srv.Name == "b-old-helper" && !strings.Contains(srv.Note, "Reinstall the helper") {
			t.Fatalf("note: %q", srv.Note)
		}
	}
	// Each server is reached with the key it has.
	for _, name := range []string{"a-good", "b-old-helper"} {
		var srv store.Server
		s.db.Where("account_id = ? AND name = ?", owner.AccountID, name).Take(&srv)
		if err := callVersion(s, srv.ID); err != nil {
			t.Fatalf("%s during the rotation: %v", name, err)
		}
	}
	if pub, fp, _ := s.AccountPublicKey(ctx, owner); fp != keys.pending.fingerprint || !strings.Contains(pub, keyDataOf(newPub)) {
		t.Fatal("manual installs during a rotation must get the new key")
	}

	// Another account sees nothing of it.
	other := freshOwner(t, s, "rotate-other")
	if ov, err := s.GetKeyRotation(ctx, other); err != nil || ov.Active || len(ov.Servers) != 0 {
		t.Fatalf("another account: %+v %v", ov, err)
	}
	if _, err := s.FinishKeyRotation(ctx, other, true); !errors.As(err, &conflict) {
		t.Fatalf("another account finished it: %v", err)
	}

	if _, err := s.FinishKeyRotation(ctx, owner, false); !errors.As(err, &conflict) || conflict.Code != "rotation_incomplete" {
		t.Fatalf("finished with servers left: %v", err)
	}
	if _, err := s.FinishKeyRotation(ctx, token, true); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("a token finished: %v", err)
	}
	v, err = s.FinishKeyRotation(ctx, owner, true)
	if err != nil {
		t.Fatal(err)
	}
	if v.Active || v.Current.Fingerprint != keys.pending.fingerprint {
		t.Fatalf("after finish: %+v", v)
	}
	if got := serverStates(v); len(got) != 2 || got["b-old-helper"] != KeyAttention || got["c-down"] != KeyAttention {
		t.Fatalf("left on the old key: %v", got)
	}
	var good2, old2 store.Server
	s.db.Where("name = ?", "a-good").Take(&good2)
	s.db.Where("name = ?", "b-old-helper").Take(&old2)
	if err := callVersion(s, good2.ID); err != nil {
		t.Fatalf("rotated server after finish: %v", err)
	}
	if err := callVersion(s, old2.ID); !errors.Is(err, remote.ErrAuthFailed) {
		t.Fatalf("the old key is still offered: %v", err)
	}
	if !strings.Contains(old2.KeyRotationNote, "Reinstall the helper") {
		t.Fatalf("note after finish: %q", old2.KeyRotationNote)
	}

	// Outbound agents keep their pin: the account key still signs.
	if k, _ := s.accountKey(ctx, owner.AccountID); k.fingerprint != oldKey.fingerprint {
		t.Fatal("the agent signing key changed")
	}
	for action, want := range map[string]int64{"key.rotate_start": 1, "key.rotate_server": 3, "key.rotate_finish": 1} {
		if n := countAudit(t, s, owner.AccountID, action); n != want {
			t.Errorf("%s: %d audit entries, want %d", action, n, want)
		}
	}

	// A second rotation replaces the first rotated key, which is deleted.
	if _, err := s.StartKeyRotation(ctx, owner); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if _, err := s.FinishKeyRotation(ctx, owner, true); err != nil {
		t.Fatal(err)
	}
	var rows []store.AccountLoginKey
	s.db.Where("account_id = ?", owner.AccountID).Find(&rows)
	if len(rows) != 1 || rows[0].State != "current" || rows[0].Fingerprint == keys.pending.fingerprint {
		t.Fatalf("login keys after a second rotation: %+v", rows)
	}
	if err := callVersion(s, good2.ID); err != nil {
		t.Fatalf("second rotation: %v", err)
	}
}

// startPending stores a pending login key for the account, as a start does,
// without starting any work.
func startPending(t *testing.T, s *Service, accountID int64) *accountSigner {
	t.Helper()
	row, err := s.newLoginKey(accountID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Omit("Account").Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	k, err := s.loginSigner(row)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A control plane that stopped after a server took the new key alone, but
// before it recorded that, still reaches the server and finishes it on the
// next run. While another process holds the account's rotation lock, this
// one leaves the servers alone.
func TestKeyRotationResumesAfterRestartAndHonoursTheLock(t *testing.T) {
	s := newTestService(t)
	s.allowPrivate = true
	ctx := context.Background()
	owner := freshOwner(t, s, "rotate-resume")
	oldKey, err := s.accountKey(ctx, owner.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	next := startPending(t, s, owner.AccountID)
	h := newKeyHost(t, proto.Capabilities(), next.signer.PublicKey()) // step three done, not recorded
	h2 := newKeyHost(t, proto.Capabilities(), oldKey.signer.PublicKey(), next.signer.PublicKey())
	srv := addKeyHost(t, s, owner.AccountID, "crashed", h)
	srv2 := addKeyHost(t, s, owner.AccountID, "half-way", h2)

	if err := callVersion(s, srv.ID); err != nil {
		t.Fatalf("a server that has only the new key is reached during the rotation: %v", err)
	}

	unlock, ok := s.tryAdvisoryLock(ctx, keyRotationLockNamespace+owner.AccountID)
	if !ok {
		t.Fatal("lock")
	}
	s.ResumeKeyRotations(ctx)
	s.Wait()
	if h.setCount() != 0 || h2.setCount() != 0 {
		t.Fatal("worked on servers while another process held the lock")
	}
	var conflict *ConflictError
	if _, err := s.FinishKeyRotation(ctx, owner, true); !errors.As(err, &conflict) || conflict.Code != "rotation_running" {
		t.Fatalf("finished while another process was rotating: %v", err)
	}
	unlock()

	s.ResumeKeyRotations(ctx)
	s.Wait()
	for _, x := range []struct {
		h  *keyHost
		id int64
	}{{h, srv.ID}, {h2, srv2.ID}} {
		if !x.h.has(next.signer.PublicKey()) {
			t.Fatal("not on the new key after the resume")
		}
		var got store.Server
		s.db.Where("id = ?", x.id).Take(&got)
		if got.LoginKeyFingerprint != next.fingerprint || got.KeyRotationNote != "" {
			t.Fatalf("recorded: %q %q", got.LoginKeyFingerprint, got.KeyRotationNote)
		}
	}
	if _, err := s.FinishKeyRotation(ctx, owner, false); err != nil {
		t.Fatalf("finish with every server rotated: %v", err)
	}
	if n := countAudit(t, s, owner.AccountID, "key.rotate_finish"); n != 1 {
		t.Fatalf("finish audit entries: %d", n)
	}
}

// A server that takes the keys but does not let the new one in keeps both,
// so the old key still works and the server is listed.
func TestKeyRotationKeepsTheOldKeyWhenTheNewOneFails(t *testing.T) {
	s := newTestService(t)
	s.allowPrivate = true
	ctx := context.Background()
	owner := freshOwner(t, s, "rotate-verify")
	oldKey, err := s.accountKey(ctx, owner.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	next := startPending(t, s, owner.AccountID)
	h := newKeyHost(t, proto.Capabilities(), oldKey.signer.PublicKey())
	h.refuse = next.signer.PublicKey().Marshal()
	srv := addKeyHost(t, s, owner.AccountID, "stubborn", h)

	s.runKeyRotation(ctx, owner.AccountID)
	if !h.has(oldKey.signer.PublicKey(), next.signer.PublicKey()) {
		t.Fatal("the server must keep the old and the new key")
	}
	var got store.Server
	s.db.Where("id = ?", srv.ID).Take(&got)
	if got.LoginKeyFingerprint == next.fingerprint || !strings.Contains(got.KeyRotationNote, "did not accept the new key") {
		t.Fatalf("recorded: %q %q", got.LoginKeyFingerprint, got.KeyRotationNote)
	}
	if err := callVersion(s, srv.ID); err != nil {
		t.Fatalf("the old key must still work: %v", err)
	}
	// A note keeps the resume job away; starting again clears it and retries.
	s.ResumeKeyRotations(ctx)
	s.Wait()
	if h.setCount() != 1 {
		t.Fatalf("the resume job retried a server that needs attention: %d", h.setCount())
	}
	h.mu.Lock()
	h.refuse = nil
	h.mu.Unlock()
	if _, err := s.StartKeyRotation(ctx, owner); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if !h.has(next.signer.PublicKey()) {
		t.Fatal("a retry did not finish the server")
	}
}

// Enrollment commands and the settings page give the newest key.
func TestNewInstallsGetTheNewestKey(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := freshOwner(t, s, "rotate-enroll")
	e, err := s.CreateEnrollment(ctx, owner, EnrollInput{Name: "new-1", Host: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	tok := e.ScriptURL[strings.LastIndex(e.ScriptURL, "/")+1:]
	cur, _ := s.accountKey(ctx, owner.AccountID)
	script, err := s.EnrollScript(ctx, tok)
	if err != nil || !strings.Contains(script, proto.ControlKeyLine(keyData(cur))) {
		t.Fatalf("enroll script without a rotation: %v", err)
	}
	next := startPending(t, s, owner.AccountID)
	script, err = s.EnrollScript(ctx, tok)
	if err != nil || !strings.Contains(script, keyData(next)) || strings.Contains(script, keyData(cur)) {
		t.Fatalf("enroll script during a rotation must install only the new key: %v", err)
	}
}
