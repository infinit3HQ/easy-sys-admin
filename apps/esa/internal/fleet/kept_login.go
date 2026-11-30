package fleet

import (
	"context"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// DeleteKeptLogin deletes the sudo login kept for a server, expired or not.
// It is an owner-only server setting: a server shared from another account
// is not found.
func (s *Service) DeleteKeptLogin(ctx context.Context, a Actor, id int64) error {
	if err := a.can(RoleAdmin, ScopeAdmin); err != nil {
		return err
	}
	srv, err := s.loadServer(ctx, a, id)
	if err != nil {
		return err
	}
	return s.store.InTx(ctx, func(q *store.Queries) error {
		res := q.Raw().WithContext(ctx).Where("server_id = ?", srv.ID).Delete(&store.ServerCredential{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		s.audit(ctx, q, a, "server.kept_login_delete", srv.Name, nil)
		return nil
	})
}

// expiredLogin is one kept login ExpireKeptLogins deleted.
type expiredLogin struct {
	ServerID  int64
	AccountID int64
	Name      string
	ExpiresAt *time.Time
}

// ExpireKeptLogins deletes kept logins whose expiry has passed, with one
// system audit entry per login in the server's account. A row without an
// expiry, written by an older control plane sharing the database, is deleted
// one TTL after it was created.
func (s *Service) ExpireKeptLogins(ctx context.Context) {
	now := s.now()
	for {
		var gone []expiredLogin
		err := s.store.InTx(ctx, func(q *store.Queries) error {
			if err := q.Raw().WithContext(ctx).Raw(`
				DELETE FROM server_credentials c USING servers s
				WHERE c.server_id = s.id AND c.server_id IN (
					SELECT server_id FROM server_credentials
					WHERE expires_at <= ? OR (expires_at IS NULL AND created_at <= ?)
					ORDER BY server_id LIMIT 500 FOR UPDATE SKIP LOCKED)
				RETURNING c.server_id, s.account_id, s.name, c.expires_at`,
				now, now.Add(-s.keptLoginTTL)).Scan(&gone).Error; err != nil {
				return err
			}
			for _, g := range gone {
				detail := map[string]any{"server_id": g.ServerID}
				if g.ExpiresAt != nil {
					detail["expired_at"] = g.ExpiresAt.UTC()
				}
				s.audit(ctx, q, System(g.AccountID), "server.kept_login_expire", g.Name, detail)
			}
			return nil
		})
		if err != nil {
			s.log.Error("expire kept logins", "err", err)
			return
		}
		if len(gone) < 500 {
			return
		}
	}
}
