package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AuditHashVersion is the encoding AuditCanonical writes. Stored on each
// row, so a later encoding can be added without breaking older rows.
const AuditHashVersion = 1

// auditTimeLayout always writes six fractional digits. PostgreSQL keeps
// microseconds, so a time read back formats to the same text.
const auditTimeLayout = "2006-01-02T15:04:05.000000Z"

// InsertAudit appends one entry to the audit log. Inside InTx the entry is
// queued and chained just before the commit. Outside a transaction it is
// chained in a short transaction of its own.
func (q *Queries) InsertAudit(ctx context.Context, e AuditEntry) error {
	if e.Detail == "" {
		e.Detail = "{}"
	}
	if q.audit != nil {
		*q.audit = append(*q.audit, e)
		return nil
	}
	return q.with(ctx).Transaction(func(tx *gorm.DB) error {
		return appendAudit(ctx, tx, []AuditEntry{e})
	})
}

// appendAudit writes entries inside tx. Entries with an account join that
// account's chain.
//
// Locks are taken in a fixed order, after everything else the transaction
// did: the account and user rows the entries point at (FOR KEY SHARE, the
// lock their foreign keys take anyway), then the chain heads by account id.
// A transaction holding a chain head waits for nothing else before it
// commits, so two writers cannot wait on each other.
func appendAudit(ctx context.Context, tx *gorm.DB, entries []AuditEntry) error {
	if len(entries) == 0 {
		return nil
	}
	db := tx.WithContext(ctx)
	chains := map[int64][]AuditEntry{}
	var accounts, users []int64
	for _, e := range entries {
		if e.AccountID == nil {
			// Install-wide rows (audit.prune) belong to no account and no chain.
			if err := db.Omit(clause.Associations).Create(&e).Error; err != nil {
				return err
			}
			continue
		}
		id := *e.AccountID
		if _, ok := chains[id]; !ok {
			accounts = append(accounts, id)
		}
		chains[id] = append(chains[id], e)
		if e.UserID != nil {
			users = append(users, *e.UserID)
		}
	}
	if len(accounts) == 0 {
		return nil
	}
	slices.Sort(accounts)
	slices.Sort(users)
	users = slices.Compact(users)
	if err := db.Exec(`SELECT 1 FROM accounts WHERE id IN ? ORDER BY id FOR KEY SHARE`, accounts).Error; err != nil {
		return err
	}
	if len(users) > 0 {
		if err := db.Exec(`SELECT 1 FROM users WHERE id IN ? ORDER BY id FOR KEY SHARE`, users).Error; err != nil {
			return err
		}
	}
	heads := make([]AuditChain, len(accounts))
	for i, id := range accounts {
		err := db.Raw(`
			INSERT INTO audit_chains (account_id, last_id, last_at) VALUES (?, 0, ?)
			ON CONFLICT (account_id) DO UPDATE SET account_id = EXCLUDED.account_id
			RETURNING account_id, last_id, last_hash, last_at`, id, time.Unix(0, 0).UTC()).Scan(&heads[i]).Error
		if err != nil {
			return err
		}
	}
	for i := range heads {
		h := &heads[i]
		for _, e := range chains[h.AccountID] {
			if err := chainOne(db, h, e); err != nil {
				return err
			}
		}
		if err := db.Exec(`UPDATE audit_chains SET last_id = ?, last_hash = ?, last_at = ? WHERE account_id = ?`,
			h.LastID, h.LastHash, h.LastAt, h.AccountID).Error; err != nil {
			return err
		}
	}
	return nil
}

// chainOne inserts e after the chain head h and moves the head to it.
func chainOne(db *gorm.DB, h *AuditChain, e AuditEntry) error {
	// The id comes first because it is hashed. The detail goes through
	// jsonb first, so the hash covers the value PostgreSQL stores (jsonb
	// rewrites numbers and drops duplicate keys).
	var pre struct {
		ID     int64
		Detail string
	}
	if err := db.Raw(`SELECT nextval(pg_get_serial_sequence('audit_log', 'id')) AS id, CAST(? AS jsonb)::text AS detail`, e.Detail).Scan(&pre).Error; err != nil {
		return err
	}
	canon, err := CanonicalJSON([]byte(pre.Detail))
	if err != nil {
		return err
	}
	at := e.CreatedAt
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC().Truncate(time.Microsecond)
	// Times never go backwards inside a chain, even across processes with
	// different clocks. The retention prune deletes by time, so it can
	// only remove the oldest end of a chain.
	if at.Before(h.LastAt) {
		at = h.LastAt
	}
	e.ID, e.Detail, e.CreatedAt = pre.ID, string(canon), at
	e.PrevHash = h.LastHash
	e.HashVersion = AuditHashVersion
	if e.Hash, err = AuditHash(h.LastHash, e); err != nil {
		return err
	}
	if err := db.Omit(clause.Associations).Create(&e).Error; err != nil {
		return err
	}
	h.LastID, h.LastHash, h.LastAt = e.ID, e.Hash, e.CreatedAt
	return nil
}

// AuditHash is SHA-256 over prev (empty at the start of a chain) followed
// by AuditCanonical(e).
func AuditHash(prev []byte, e AuditEntry) ([]byte, error) {
	c, err := AuditCanonical(e)
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	sum.Write(prev)
	sum.Write(c)
	return sum.Sum(nil), nil
}

// AuditCanonical is version 1 of the hashed encoding: a compact JSON array
//
//	["esa-audit-v1", id, account_id, user_id or null, action, target, source, created_at, detail]
//
// created_at is UTC with six fractional digits, and detail is CanonicalJSON.
func AuditCanonical(e AuditEntry) ([]byte, error) {
	detail, err := CanonicalJSON([]byte(e.Detail))
	if err != nil {
		return nil, err
	}
	var account, user any
	if e.AccountID != nil {
		account = *e.AccountID
	}
	if e.UserID != nil {
		user = *e.UserID
	}
	return encodeCanonical([]any{"esa-audit-v1", e.ID, account, user, e.Action, e.Target, e.Source,
		e.CreatedAt.UTC().Format(auditTimeLayout), json.RawMessage(detail)})
}

// AuditTime formats t the way AuditCanonical does.
func AuditTime(t time.Time) string { return t.UTC().Format(auditTimeLayout) }

// CanonicalJSON rewrites a JSON value with object keys sorted, no spaces,
// numbers exactly as written, and no HTML escaping.
func CanonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("store: trailing data after JSON value")
	}
	return encodeCanonical(v)
}

func encodeCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
