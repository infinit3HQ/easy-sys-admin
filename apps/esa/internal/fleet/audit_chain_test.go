package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func chainRows(t *testing.T, s *Service, accountID int64) []store.AuditEntry {
	t.Helper()
	var rows []store.AuditEntry
	if err := s.db.Where("account_id = ? AND hash_version > 0", accountID).Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func mustVerify(t *testing.T, s *Service, a Actor) AuditVerification {
	t.Helper()
	v, err := s.VerifyAudit(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAuditChainLinksEachAccountSeparately(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	alice := signIn(t, s, "alice")
	bob := signIn(t, s, "bob")
	s.audit(ctx, nil, alice, "test.one", "a", map[string]any{"n": 1})
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		s.audit(ctx, q, alice, "test.two", "a", map[string]any{"big": 12345678901234567, "f": 1.5, "s": "<&>"})
		s.audit(ctx, q, bob, "test.two", "b", nil)
		s.audit(ctx, q, alice, "test.three", "a", nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []Actor{alice, bob} {
		rows := chainRows(t, s, a.AccountID)
		if len(rows) < 2 {
			t.Fatalf("account %d has %d chained rows", a.AccountID, len(rows))
		}
		if rows[0].PrevHash != nil {
			t.Fatalf("the first row of a new chain has a prev_hash")
		}
		for i := 1; i < len(rows); i++ {
			if !bytes.Equal(rows[i].PrevHash, rows[i-1].Hash) {
				t.Fatalf("row %d does not link to row %d", rows[i].ID, rows[i-1].ID)
			}
			if rows[i].CreatedAt.Before(rows[i-1].CreatedAt) {
				t.Fatalf("time went backwards in the chain")
			}
		}
		v := mustVerify(t, s, a)
		if !v.OK || v.Checked != len(rows) || v.Mismatch != nil {
			t.Fatalf("verify %d: %+v", a.AccountID, v)
		}
	}
	// A rolled-back transaction leaves the chain as it was.
	before := len(chainRows(t, s, alice.AccountID))
	_ = s.store.InTx(ctx, func(q *store.Queries) error {
		s.audit(ctx, q, alice, "test.rolled_back", "", nil)
		return errors.New("roll back")
	})
	if got := len(chainRows(t, s, alice.AccountID)); got != before {
		t.Fatalf("rolled back entry was written: %d rows, want %d", got, before)
	}
	if v := mustVerify(t, s, alice); !v.OK {
		t.Fatalf("after rollback: %+v", v)
	}
}

func TestAuditVerifyFindsEditsAndDeletions(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "alice")
	for i := range 5 {
		s.audit(ctx, nil, a, "test.entry", fmt.Sprint(i), map[string]any{"i": i})
	}
	rows := chainRows(t, s, a.AccountID)
	mid, last := rows[2], rows[len(rows)-1]

	if err := s.db.Exec(`UPDATE audit_log SET target = 'edited' WHERE id = ?`, mid.ID).Error; err != nil {
		t.Fatal(err)
	}
	v := mustVerify(t, s, a)
	if v.OK || v.Mismatch == nil || v.Mismatch.ID != mid.ID || v.Mismatch.Reason != AuditBadHash {
		t.Fatalf("edited target: %+v %+v", v, v.Mismatch)
	}
	if v.Checked != 2 {
		t.Fatalf("checked %d rows before the edit, want 2", v.Checked)
	}
	if err := s.db.Exec(`UPDATE audit_log SET target = ? WHERE id = ?`, mid.Target, mid.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(`UPDATE audit_log SET detail = '{"i": 99}' WHERE id = ?`, mid.ID).Error; err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, s, a); v.OK || v.Mismatch.Reason != AuditBadHash {
		t.Fatalf("edited detail: %+v", v)
	}
	if err := s.db.Exec(`UPDATE audit_log SET detail = ? WHERE id = ?`, mid.Detail, mid.ID).Error; err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, s, a); !v.OK {
		t.Fatalf("restored row: %+v %+v", v, v.Mismatch)
	}

	if err := s.db.Exec(`DELETE FROM audit_log WHERE id = ?`, mid.ID).Error; err != nil {
		t.Fatal(err)
	}
	v = mustVerify(t, s, a)
	if v.OK || v.Mismatch.ID != rows[3].ID || v.Mismatch.Reason != AuditBadLink {
		t.Fatalf("deleted middle row: %+v %+v", v, v.Mismatch)
	}
	if err := s.db.Create(&mid).Error; err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, s, a); !v.OK {
		t.Fatalf("put back: %+v %+v", v, v.Mismatch)
	}

	if err := s.db.Exec(`DELETE FROM audit_log WHERE id = ?`, last.ID).Error; err != nil {
		t.Fatal(err)
	}
	v = mustVerify(t, s, a)
	if v.OK || v.Mismatch.Reason != AuditBadHead || v.Mismatch.ID != last.ID {
		t.Fatalf("deleted newest row: %+v %+v", v, v.Mismatch)
	}
}

func TestAuditVerifyAfterRetentionAndLegacyRows(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "alice")
	// Rows written before the chain existed have no hash.
	if err := s.db.Exec(`DELETE FROM audit_log WHERE account_id = ?`, a.AccountID).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(`DELETE FROM audit_chains WHERE account_id = ?`, a.AccountID).Error; err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	if err := s.db.Exec(`INSERT INTO audit_log (account_id, action, target, detail, source, created_at) VALUES (?, 'legacy', '', '{}', 'web', ?)`, a.AccountID, old.Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	acc := a.AccountID
	for i := range 3 {
		if err := s.store.InsertAudit(ctx, store.AuditEntry{AccountID: &acc, Action: "old", Target: fmt.Sprint(i), Source: "web", CreatedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	s.audit(ctx, nil, a, "recent", "", nil)
	v := mustVerify(t, s, a)
	if !v.OK || v.Legacy != 1 || v.Checked != 4 || v.ChainStart == nil {
		t.Fatalf("before prune: %+v", v)
	}
	s.auditRetention = 48 * time.Hour
	s.PruneAudit(ctx)
	v = mustVerify(t, s, a)
	if !v.OK || v.Legacy != 0 || v.Checked != 1 {
		t.Fatalf("after prune: %+v %+v", v, v.Mismatch)
	}

	// A row added straight to the table after the chain started is counted.
	if err := s.db.Exec(`INSERT INTO audit_log (account_id, action, target, detail, source, created_at) VALUES (?, 'planted', '', '{}', 'web', now())`, a.AccountID).Error; err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, s, a); v.Unchained != 1 {
		t.Fatalf("unchained %+v", v)
	}
}

func TestAuditVerifyWhenRetentionRemovedTheWholeChain(t *testing.T) {
	s := newTestService(t)
	a := signIn(t, s, "alice")
	if err := s.db.Exec(`DELETE FROM audit_log WHERE account_id = ?`, a.AccountID).Error; err != nil {
		t.Fatal(err)
	}
	// The head still names the deleted rows, and they were recent.
	if v := mustVerify(t, s, a); v.OK || v.Mismatch.Reason != AuditBadHead {
		t.Fatalf("recent rows gone: %+v", v)
	}
	if err := s.db.Exec(`UPDATE audit_chains SET last_at = ? WHERE account_id = ?`, time.Now().Add(-100*24*time.Hour), a.AccountID).Error; err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, s, a); v.OK {
		t.Fatalf("no retention set, so the rows should still be here: %+v", v)
	}
	s.auditRetention = 48 * time.Hour
	if v := mustVerify(t, s, a); !v.OK {
		t.Fatalf("pruned by retention: %+v", v)
	}
}

func TestAuditVerifyIsOwnerOnly(t *testing.T) {
	s := newTestService(t)
	a := signIn(t, s, "alice")
	for _, role := range []Role{RoleAdmin, RoleViewer} {
		b := a
		b.Role = role
		if _, err := s.VerifyAudit(context.Background(), b); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s: %v", role, err)
		}
	}
	token := a
	token.Scopes = []Scope{ScopeActions}
	if _, err := s.VerifyAudit(context.Background(), token); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token without read scope: %v", err)
	}
}

func TestSharedActionAuditGoesInBothChains(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "owner")
	guest := signIn(t, s, "guest")
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		s.auditOn(ctx, q, guest, owner.AccountID, "run.start", "srv", nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []Actor{owner, guest} {
		rows := chainRows(t, s, a.AccountID)
		if rows[len(rows)-1].Action != "run.start" {
			t.Fatalf("account %d did not chain the shared action", a.AccountID)
		}
		if v := mustVerify(t, s, a); !v.OK {
			t.Fatalf("account %d: %+v", a.AccountID, v)
		}
	}
}

// Writers in many transactions, some touching two accounts in opposite
// orders and some holding the account row, must neither deadlock nor fork
// the chain.
func TestAuditChainUnderConcurrentWriters(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	one := signIn(t, s, "one")
	two := signIn(t, s, "two")
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			first, second := one, two
			if i%2 == 1 {
				first, second = two, one
			}
			err := s.store.InTx(ctx, func(q *store.Queries) error {
				s.audit(ctx, q, first, "test.concurrent", fmt.Sprint(i), nil)
				if i%4 == 0 {
					if _, err := lockAccount(ctx, q, second.AccountID, "NO KEY UPDATE"); err != nil {
						return err
					}
				}
				s.auditOn(ctx, q, first, second.AccountID, "test.shared", fmt.Sprint(i), nil)
				time.Sleep(time.Millisecond)
				return nil
			})
			if err != nil {
				errs <- err
			}
			s.audit(ctx, nil, second, "test.alone", fmt.Sprint(i), nil)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for _, a := range []Actor{one, two} {
		s.auditRetention = 0
		v, err := s.verifyAuditNoLimit(a)
		if err != nil {
			t.Fatal(err)
		}
		if !v.OK || v.Checked < 80 {
			t.Fatalf("account %d: %+v %+v", a.AccountID, v, v.Mismatch)
		}
	}
}

func (s *Service) verifyAuditNoLimit(a Actor) (AuditVerification, error) {
	return s.verifyAudit(s.db, a.AccountID)
}
