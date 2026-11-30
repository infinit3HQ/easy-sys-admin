package fleet

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
	"gorm.io/gorm"
)

// Reasons a row fails the audit chain check.
const (
	// AuditBadHash: the row's fields no longer give its stored hash. Someone
	// edited it.
	AuditBadHash = "hash"
	// AuditBadLink: the row does not follow the row before it. A row between
	// them was deleted, or rows were rewritten.
	AuditBadLink = "link"
	// AuditBadHead: the newest rows of the chain are missing.
	AuditBadHead = "head"
)

// AuditMismatch is the first row that does not match the chain.
type AuditMismatch struct {
	ID        int64
	Action    string
	CreatedAt *time.Time
	Reason    string
}

// AuditVerification is the result of walking one account's audit chain.
type AuditVerification struct {
	OK bool
	// Checked is how many chained rows matched before the walk stopped.
	Checked int
	// Legacy counts rows written before the chain started. They have no hash.
	Legacy int64
	// Unchained counts rows without a hash after the chain started. An older
	// control plane process writes these during an upgrade. Otherwise someone
	// added them to the database directly.
	Unchained  int64
	ChainStart *time.Time
	Mismatch   *AuditMismatch
}

const auditVerifyBatch = 1000

type auditRow struct {
	ID          int64
	AccountID   *int64
	UserID      *int64
	Action      string
	Target      string
	Detail      string
	Source      string
	CreatedAt   time.Time
	PrevHash    []byte
	Hash        []byte
	HashVersion int16
}

// VerifyAudit walks the account's audit chain from the oldest row still kept
// to the chain head. The oldest row's prev_hash is the anchor, because the
// retention prune deletes from that end. Owner only.
func (s *Service) VerifyAudit(ctx context.Context, a Actor) (AuditVerification, error) {
	if err := a.can(RoleOwner, ScopeRead); err != nil {
		return AuditVerification{}, err
	}
	if err := s.limitRate(a, "audit.verify"); err != nil {
		return AuditVerification{}, err
	}
	var out AuditVerification
	// One snapshot for the rows and the head, so writes during the walk do
	// not look like a broken chain.
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		out, err = s.verifyAudit(tx, a.AccountID)
		return err
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	return out, err
}

func (s *Service) verifyAudit(tx *gorm.DB, accountID int64) (AuditVerification, error) {
	out := AuditVerification{OK: true}
	var head store.AuditChain
	hasHead := true
	if err := tx.Where("account_id = ?", accountID).Take(&head).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		hasHead = false
	} else if err != nil {
		return out, err
	}
	var start struct{ ID *int64 }
	if err := tx.Table("audit_log").Select("MIN(id) AS id").
		Where("account_id = ? AND hash_version > 0", accountID).Scan(&start).Error; err != nil {
		return out, err
	}
	legacy := tx.Table("audit_log").Where("account_id = ? AND hash_version = 0", accountID)
	if start.ID != nil {
		legacy = legacy.Where("id < ?", *start.ID)
		if err := tx.Table("audit_log").Where("account_id = ? AND hash_version = 0 AND id > ?", accountID, *start.ID).
			Count(&out.Unchained).Error; err != nil {
			return out, err
		}
	}
	if err := legacy.Count(&out.Legacy).Error; err != nil {
		return out, err
	}
	if start.ID == nil {
		// No chained rows. Fine when there never were any, or when the
		// retention prune has removed every one of them.
		if hasHead && head.LastID > 0 && !s.auditPrunedBefore(head.LastAt) {
			out.OK = false
			out.Mismatch = &AuditMismatch{ID: head.LastID, Reason: AuditBadHead}
		}
		return out, nil
	}

	var prev []byte
	var last auditRow
	after := int64(0)
	for first := true; ; {
		var rows []auditRow
		err := tx.Table("audit_log").
			Select("id, account_id, user_id, action, target, detail::text AS detail, source, created_at, prev_hash, hash, hash_version").
			Where("account_id = ? AND hash_version > 0 AND id > ?", accountID, after).
			Order("id").Limit(auditVerifyBatch).Scan(&rows).Error
		if err != nil {
			return out, err
		}
		for _, r := range rows {
			if first {
				at := r.CreatedAt
				out.ChainStart = &at
				prev = r.PrevHash
				first = false
			}
			if reason := checkAuditRow(prev, r); reason != "" {
				at := r.CreatedAt
				out.OK = false
				out.Mismatch = &AuditMismatch{ID: r.ID, Action: r.Action, CreatedAt: &at, Reason: reason}
				return out, nil
			}
			out.Checked++
			prev = r.Hash
			last = r
		}
		if len(rows) < auditVerifyBatch {
			break
		}
		after = rows[len(rows)-1].ID
	}
	if !hasHead || head.LastID != last.ID || !bytes.Equal(head.LastHash, last.Hash) {
		out.OK = false
		out.Mismatch = &AuditMismatch{ID: head.LastID, Reason: AuditBadHead}
	}
	return out, nil
}

// checkAuditRow returns why r does not follow prev, or "".
func checkAuditRow(prev []byte, r auditRow) string {
	if !bytes.Equal(r.PrevHash, prev) {
		return AuditBadLink
	}
	if r.HashVersion != store.AuditHashVersion {
		return AuditBadHash
	}
	want, err := store.AuditHash(prev, store.AuditEntry{
		ID: r.ID, AccountID: r.AccountID, UserID: r.UserID, Action: r.Action, Target: r.Target,
		Detail: r.Detail, Source: r.Source, CreatedAt: r.CreatedAt,
	})
	if err != nil || !bytes.Equal(want, r.Hash) {
		return AuditBadHash
	}
	return ""
}

// auditPrunedBefore reports whether a row written at t is old enough for the
// retention prune to have deleted it.
func (s *Service) auditPrunedBefore(t time.Time) bool {
	return s.auditRetention > 0 && t.Before(s.now().Add(-s.auditRetention))
}
