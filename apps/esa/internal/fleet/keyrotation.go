package fleet

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/remote"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// A key rotation replaces the SSH key the control plane logs in to an
// account's servers with. It runs in three steps per server, each through
// the helper's set-control-key action: install the old and the new key,
// log in with only the new key to prove it works, then install the new key
// alone. A server that cannot be reached, or whose helper is too old, keeps
// the old key and gets a note. The owner finishes the rotation when every
// server has the new key, or forces it, which retires the old key.
//
// The pending key is stored, and each server records the key it is known
// to have, so a restart resumes where it stopped. One control plane works
// on an account's rotation at a time, under an advisory lock.

const (
	// actionSetControlKey is the helper action that rewrites the esa key file.
	actionSetControlKey = "set-control-key"
	// keyRotationLockNamespace keeps a rotation lock apart from server
	// locks (the server id) and run locks (runLockNamespace plus the run id).
	keyRotationLockNamespace int64 = 1 << 61
	// keyRotationConcurrency is how many servers one rotation works on at once.
	keyRotationConcurrency = 8
	keyRotationCallTimeout = 30 * time.Second
	keyRotationTarget      = "SSH key"
)

// Key rotation states of one server.
const (
	KeyRotated   = "rotated"   // the server has the new key only
	KeyWaiting   = "waiting"   // not done yet
	KeyAttention = "attention" // left on the old key; see the note
)

func loginKeyContext(accountID int64, fingerprint string) string {
	return "account_login_key:" + strconv.FormatInt(accountID, 10) + ":" + fingerprint
}

// loginKeySet is an account's login key and, during a rotation, the next one.
type loginKeySet struct {
	current   *accountSigner
	pending   *accountSigner
	pendingAt time.Time
}

func (k loginKeySet) newest() *accountSigner {
	if k.pending != nil {
		return k.pending
	}
	return k.current
}

// forServer returns the key to offer a server first, and the key to offer
// after it during a rotation. The first is the one the server is known to
// have, so a normal login never offers a key the server turns down.
func (k loginKeySet) forServer(srv store.Server) (first, next *accountSigner) {
	if k.pending == nil {
		return k.current, nil
	}
	if srv.LoginKeyFingerprint == k.pending.fingerprint {
		return k.pending, k.current
	}
	return k.current, k.pending
}

// loginKeys reads the account's login keys. The rows are read on every
// call, so every control plane process sees a rotation step at once; the
// opened keys are cached.
func (s *Service) loginKeys(ctx context.Context, accountID int64) (loginKeySet, error) {
	var rows []store.AccountLoginKey
	if err := s.db.WithContext(ctx).Where("account_id = ?", accountID).Find(&rows).Error; err != nil {
		return loginKeySet{}, err
	}
	var set loginKeySet
	for _, row := range rows {
		k, err := s.loginSigner(row)
		if err != nil {
			return loginKeySet{}, err
		}
		switch row.State {
		case "current":
			set.current = k
		case "pending":
			set.pending, set.pendingAt = k, row.CreatedAt
		}
	}
	if set.current == nil {
		k, err := s.accountKey(ctx, accountID)
		if err != nil {
			return loginKeySet{}, err
		}
		set.current = k
	}
	return set, nil
}

// newestLoginKey is the key installs and enrollments put on a server.
func (s *Service) newestLoginKey(ctx context.Context, accountID int64) (*accountSigner, error) {
	keys, err := s.loginKeys(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return keys.newest(), nil
}

func (s *Service) loginSigner(row store.AccountLoginKey) (*accountSigner, error) {
	s.signerMu.Lock()
	defer s.signerMu.Unlock()
	if k, ok := s.loginSigners[row.ID]; ok && k.fingerprint == row.Fingerprint {
		return k, nil
	}
	pemBytes, err := s.box.Open(row.PrivateKeyEnc, loginKeyContext(row.AccountID, row.Fingerprint))
	if err != nil {
		return nil, fmt.Errorf("open login key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse login key: %w", err)
	}
	if remote.Fingerprint(signer.PublicKey()) != row.Fingerprint {
		return nil, errors.New("login key does not match its fingerprint")
	}
	k := &accountSigner{accountID: row.AccountID, signer: signer, publicKey: row.PublicKey, fingerprint: row.Fingerprint}
	s.loginSigners[row.ID] = k
	return k, nil
}

func (s *Service) newLoginKey(accountID int64) (store.AccountLoginKey, error) {
	pub, pemBytes, err := newKeyPair("esa account " + strconv.FormatInt(accountID, 10))
	if err != nil {
		return store.AccountLoginKey{}, err
	}
	fp := remote.Fingerprint(pub)
	sealed, err := s.box.Seal(pemBytes, loginKeyContext(accountID, fp))
	if err != nil {
		return store.AccountLoginKey{}, err
	}
	return store.AccountLoginKey{AccountID: accountID, State: "pending", PublicKey: remote.MarshalKey(pub), Fingerprint: fp, PrivateKeyEnc: sealed, CreatedAt: s.now()}, nil
}

// keyData is the base64 part of an ed25519 key in authorized_keys form,
// which is what set-control-key takes.
func keyData(k *accountSigner) string {
	f := strings.Fields(k.publicKey)
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

// ---- Owner operations --------------------------------------------------------

// SSHKeyView is a public key and its fingerprint.
type SSHKeyView struct {
	PublicKey   string
	Fingerprint string
}

// KeyRotationServer is one SSH server in a rotation.
type KeyRotationServer struct {
	ID    int64
	Name  string
	State string
	Note  string
}

// KeyRotationView is the state of an account's key rotation. Outside a
// rotation, Servers lists only servers that need attention, such as those a
// forced finish left on the old key.
type KeyRotationView struct {
	Active    bool
	StartedAt *time.Time
	Current   SSHKeyView
	Next      *SSHKeyView
	Servers   []KeyRotationServer
}

// keyOwner checks the actor may rotate the account's SSH key: an owner
// signed in to the web app within the last 15 minutes.
func (s *Service) keyOwner(ctx context.Context, a Actor) error {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return err
	}
	if err := s.recentSignIn(a, "Sign in again before you rotate the SSH key."); err != nil {
		return err
	}
	return s.member(ctx, a)
}

// lockKeyOwner locks the account's members inside a transaction and checks
// the actor is still an owner, so a demoted owner cannot race the check.
func (s *Service) lockKeyOwner(ctx context.Context, q *store.Queries, a Actor) error {
	_, ms, err := s.lockMembers(ctx, q, a)
	if err != nil {
		return err
	}
	if m, ok := findMember(ms, a.UserID); !ok || !Role(m.Role).AtLeast(RoleOwner) {
		return ErrForbidden
	}
	return nil
}

// GetKeyRotation returns the account's key rotation and its servers.
func (s *Service) GetKeyRotation(ctx context.Context, a Actor) (KeyRotationView, error) {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return KeyRotationView{}, err
	}
	keys, err := s.loginKeys(ctx, a.AccountID)
	if err != nil {
		return KeyRotationView{}, err
	}
	v := KeyRotationView{Active: keys.pending != nil, Current: SSHKeyView{keys.current.publicKey, keys.current.fingerprint}, Servers: []KeyRotationServer{}}
	if keys.pending != nil {
		at := keys.pendingAt
		v.StartedAt = &at
		v.Next = &SSHKeyView{keys.pending.publicKey, keys.pending.fingerprint}
	}
	var servers []store.Server
	err = s.scoped(ctx, a).Where("connection = 'ssh' AND enrollment = 'ready'").Order("name").Find(&servers).Error
	if err != nil {
		return KeyRotationView{}, err
	}
	for _, srv := range servers {
		st := KeyWaiting
		switch {
		case keys.pending != nil && srv.LoginKeyFingerprint == keys.pending.fingerprint:
			st = KeyRotated
		case srv.KeyRotationNote != "":
			st = KeyAttention
		case keys.pending == nil:
			continue
		}
		v.Servers = append(v.Servers, KeyRotationServer{ID: srv.ID, Name: srv.Name, State: st, Note: srv.KeyRotationNote})
	}
	return v, nil
}

// StartKeyRotation makes a new login key, kept beside the current one, and
// starts moving the account's SSH servers to it. When a rotation is already
// running it tries the servers that need attention again.
func (s *Service) StartKeyRotation(ctx context.Context, a Actor) (KeyRotationView, error) {
	if err := s.keyOwner(ctx, a); err != nil {
		return KeyRotationView{}, err
	}
	if _, err := s.accountKey(ctx, a.AccountID); err != nil {
		return KeyRotationView{}, err
	}
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		if err := s.lockKeyOwner(ctx, q, a); err != nil {
			return err
		}
		tx := q.Raw()
		var pending store.AccountLoginKey
		err := tx.Where("account_id = ? AND state = 'pending'", a.AccountID).Take(&pending).Error
		retry := err == nil
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			pending, err = s.newLoginKey(a.AccountID)
			if err != nil {
				return err
			}
			if err := tx.Omit(clause.Associations).Create(&pending).Error; err != nil {
				return mapStore(err)
			}
		case err != nil:
			return err
		}
		if err := tx.Model(&store.Server{}).Where("account_id = ? AND key_rotation_note <> ''", a.AccountID).
			Update("key_rotation_note", "").Error; err != nil {
			return err
		}
		s.audit(ctx, q, a, "key.rotate_start", keyRotationTarget, map[string]any{"fingerprint": pending.Fingerprint, "retry": retry})
		return nil
	})
	if err != nil {
		return KeyRotationView{}, err
	}
	accountID := a.AccountID
	s.background(func(ctx context.Context) { s.runKeyRotation(ctx, accountID) })
	return s.GetKeyRotation(ctx, a)
}

// FinishKeyRotation makes the new key the only login key. Unless force is
// set, every SSH server must have the new key. With force, servers still on
// the old key cannot be reached until their helper is reinstalled.
func (s *Service) FinishKeyRotation(ctx context.Context, a Actor, force bool) (KeyRotationView, error) {
	if err := s.keyOwner(ctx, a); err != nil {
		return KeyRotationView{}, err
	}
	unlock, ok := s.tryAdvisoryLock(ctx, keyRotationLockNamespace+a.AccountID)
	if !ok {
		return KeyRotationView{}, &ConflictError{Code: "rotation_running", Message: "esa is still changing the key on servers. Try again in a minute."}
	}
	defer unlock()
	keys, err := s.loginKeys(ctx, a.AccountID)
	if err != nil {
		return KeyRotationView{}, err
	}
	var left []int64
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		if err := s.lockKeyOwner(ctx, q, a); err != nil {
			return err
		}
		tx := q.Raw()
		var pending store.AccountLoginKey
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("account_id = ? AND state = 'pending'", a.AccountID).Take(&pending).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return &ConflictError{Message: "No key rotation is running."}
			}
			return err
		}
		if err := tx.Model(&store.Server{}).Where("account_id = ? AND connection = 'ssh' AND enrollment = 'ready' AND login_key_fingerprint <> ?", a.AccountID, pending.Fingerprint).
			Pluck("id", &left).Error; err != nil {
			return err
		}
		if len(left) > 0 && !force {
			return &ConflictError{Code: "rotation_incomplete", Message: plural(len(left), "server does", "servers do") + " not have the new key yet. Fix them and try again, or force the finish."}
		}
		if err := tx.Where("account_id = ? AND state = 'current'", a.AccountID).Delete(&store.AccountLoginKey{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&store.AccountLoginKey{}).Where("id = ?", pending.ID).Update("state", "current").Error; err != nil {
			return err
		}
		if len(left) > 0 {
			// The old key's fingerprint is recorded, so these servers no
			// longer count as having the current key.
			if err := tx.Model(&store.Server{}).Where("id IN ?", left).Updates(map[string]any{
				"login_key_fingerprint": keys.current.fingerprint,
				"key_rotation_note":     "This server still has the previous SSH key, which esa no longer uses. Reinstall the helper to install the current key.",
			}).Error; err != nil {
				return err
			}
		}
		s.audit(ctx, q, a, "key.rotate_finish", keyRotationTarget, map[string]any{"fingerprint": pending.Fingerprint, "forced": force, "left_on_old_key": len(left)})
		return nil
	})
	if err != nil {
		return KeyRotationView{}, err
	}
	for _, id := range left {
		s.pool.Forget(id)
	}
	return s.GetKeyRotation(ctx, a)
}

// ---- Background work ------------------------------------------------------------

// ResumeKeyRotations continues rotations that have servers left, for
// example after a restart. Servers that need attention wait for the owner.
func (s *Service) ResumeKeyRotations(ctx context.Context) {
	var accounts []int64
	err := s.db.WithContext(ctx).Raw(`SELECT DISTINCT k.account_id FROM account_login_keys k
		JOIN servers v ON v.account_id = k.account_id
		WHERE k.state = 'pending' AND v.connection = 'ssh' AND v.enrollment = 'ready'
		AND v.login_key_fingerprint <> k.fingerprint AND v.key_rotation_note = ''`).Scan(&accounts).Error
	if err != nil {
		s.log.Error("load key rotations", "err", err)
		return
	}
	for _, id := range accounts {
		s.background(func(ctx context.Context) { s.runKeyRotation(ctx, id) })
	}
}

// runKeyRotation moves the account's servers that have neither the new key
// nor a note to the new key. Another process holding the lock means it is
// already doing so.
func (s *Service) runKeyRotation(ctx context.Context, accountID int64) {
	unlock, ok := s.tryAdvisoryLock(ctx, keyRotationLockNamespace+accountID)
	if !ok {
		return
	}
	defer unlock()
	keys, err := s.loginKeys(ctx, accountID)
	if err != nil {
		s.log.Error("load login keys", "account_id", accountID, "err", err)
		return
	}
	if keys.pending == nil {
		return
	}
	var servers []store.Server
	err = s.db.WithContext(ctx).Where("account_id = ? AND connection = 'ssh' AND enrollment = 'ready' AND login_key_fingerprint <> ? AND key_rotation_note = ''", accountID, keys.pending.fingerprint).
		Order("id").Find(&servers).Error
	if err != nil {
		s.log.Error("load servers to rotate", "account_id", accountID, "err", err)
		return
	}
	sem := make(chan struct{}, keyRotationConcurrency)
	var wg sync.WaitGroup
	for _, srv := range servers {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			s.rotateServer(ctx, keys, srv)
		}()
	}
	wg.Wait()
}

func (s *Service) rotateServer(ctx context.Context, keys loginKeySet, srv store.Server) {
	note := s.rotateServerKey(ctx, keys, srv)
	if ctx.Err() != nil {
		// Stopped, not failed: the next run tries this server again.
		return
	}
	updates := map[string]any{"key_rotation_note": note}
	result := KeyRotated
	if note == "" {
		updates["login_key_fingerprint"] = keys.pending.fingerprint
	} else {
		result = KeyAttention
	}
	if err := s.db.WithContext(ctx).Model(&store.Server{}).Where("id = ? AND account_id = ?", srv.ID, srv.AccountID).Updates(updates).Error; err != nil {
		s.log.Error("record key rotation", "server_id", srv.ID, "err", err)
		return
	}
	s.audit(ctx, nil, System(srv.AccountID), "key.rotate_server", srv.Name, map[string]any{"result": result})
}

// rotateServerKey moves one server to the new key. It returns "" when the
// server has only the new key, or a note saying why it still has the old
// one. Every step is safe to repeat, so a rotation stopped half way through
// a server starts that server again.
func (s *Service) rotateServerKey(ctx context.Context, keys loginKeySet, srv store.Server) string {
	if err := s.blockedByHostKey(ctx, srv); err != nil {
		return err.Error()
	}
	ep, err := s.endpoint(ctx, srv)
	if err != nil {
		return err.Error()
	}
	v, err := s.askHelperVersion(ctx, ep)
	if err != nil {
		return "Could not reach the server: " + s.rotationErrText(ctx, srv, err)
	}
	s.recordHelper(ctx, srv.ID, v)
	s.helperTried.Delete(srv.ID)
	ep.Capabilities = v.Capabilities
	if !proto.Supports(ep.Capabilities, actionSetControlKey) {
		return "The helper on this server cannot change its key. Reinstall the helper, which installs the new key."
	}
	oldKey, newKey := keyData(keys.current), keyData(keys.pending)

	call := func(ep remote.Endpoint, keys string) error {
		cctx, cancel := context.WithTimeout(s.netCtx(ctx), keyRotationCallTimeout)
		defer cancel()
		var out proto.ControlKeys
		return s.pool.Call(cctx, ep, &out, actionSetControlKey, "--keys", keys)
	}
	if err := call(ep, oldKey+","+newKey); err != nil {
		return "Could not add the new key: " + s.rotationErrText(ctx, srv, err)
	}

	// A new connection that offers only the new key, so the check cannot
	// pass over a connection the old key opened.
	only := ep
	only.Signer, only.NextSigner = keys.pending.signer, nil
	vctx, cancel := context.WithTimeout(s.netCtx(ctx), keyRotationCallTimeout)
	var check proto.VersionInfo
	err = remote.CallOnce(vctx, only, &check, "version")
	cancel()
	if err != nil {
		return "The server did not accept the new key, so it keeps both keys: " + s.rotationErrText(ctx, srv, err)
	}

	if err := call(only, newKey); err != nil {
		return "Could not remove the old key, so the server keeps both keys: " + s.rotationErrText(ctx, srv, err)
	}
	s.pool.Forget(srv.ID)
	return ""
}

func (s *Service) rotationErrText(ctx context.Context, srv store.Server, err error) string {
	var mismatch *remote.HostKeyMismatchError
	if errors.As(err, &mismatch) {
		s.recordMismatch(ctx, srv.ID, mismatch)
		return "the host key changed; accept the new key on the server page first"
	}
	if errors.Is(err, remote.ErrAuthFailed) {
		return "the server did not let the key in"
	}
	return installErrorText(err)
}
