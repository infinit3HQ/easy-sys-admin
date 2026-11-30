package fleet

import (
	"context"
	"errors"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// MCPReadOnlyError refuses a change made through MCP in an account that does
// not allow it. Owner is true when the actor's own account allows changes but
// the organization that owns a shared server does not.
type MCPReadOnlyError struct{ Owner bool }

func (e *MCPReadOnlyError) Error() string {
	if e.Owner {
		return "The organization that owns this server does not allow changes through MCP. Ask one of its owners to turn on \"Allow MCP to make changes\"."
	}
	return "This organization does not allow changes through MCP. An owner can turn on \"Allow MCP to make changes\" on the Organization page of the web app."
}

// CheckMCPWrite refuses a change when the request came through MCP, or with
// a token made for MCP, and the actor's account does not allow changes
// through MCP. The API calls it for every request that is not a read, and
// fleet calls it for every use of the actions scope.
func CheckMCPWrite(a Actor) error {
	if a.Source == SourceMCP && !a.MCPWrites {
		return &MCPReadOnlyError{}
	}
	return nil
}

// ownerAllowsMCPWrite checks the setting of the organization that owns
// groupID, for an MCP change on a group or server another organization
// shares with the actor.
func (s *Service) ownerAllowsMCPWrite(ctx context.Context, a Actor, groupID *int64) error {
	if a.Source != SourceMCP {
		return nil
	}
	if groupID == nil {
		return &MCPReadOnlyError{Owner: true}
	}
	var allow []bool
	if err := s.db.WithContext(ctx).Raw(`SELECT acc.mcp_writes FROM "groups" g JOIN accounts acc ON acc.id = g.account_id WHERE g.id = ?`, *groupID).
		Scan(&allow).Error; err != nil {
		return err
	}
	if len(allow) != 1 || !allow[0] {
		return &MCPReadOnlyError{Owner: true}
	}
	return nil
}

// recentSignIn requires a person in the web app whose session started in
// the last 15 minutes.
func (s *Service) recentSignIn(a Actor, message string) error {
	if !a.isPerson() || a.SignedInAt == nil || s.now().Sub(*a.SignedInAt) > 15*time.Minute || a.SignedInAt.After(s.now().Add(time.Minute)) {
		return &ConflictError{Code: "reauth_required", Message: message}
	}
	return nil
}

// SetMCPWrites lets MCP make changes in the current account, or stops it.
// Only an owner, signed in to the web app in the last 15 minutes, can change
// it. API tokens are refused.
func (s *Service) SetMCPWrites(ctx context.Context, a Actor, allow bool) (OrgView, error) {
	if a.TokenID != 0 {
		return OrgView{}, ErrForbidden
	}
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return OrgView{}, err
	}
	if err := s.recentSignIn(a, "Sign in again before you change what MCP may do."); err != nil {
		return OrgView{}, err
	}
	var out OrgView
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		acc, err := lockAccount(ctx, q, a.AccountID, "NO KEY UPDATE")
		if errors.Is(err, ErrNotFound) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		m, err := s.teamMember(ctx, q, a)
		if err != nil {
			return err
		}
		if Role(m.Role) != RoleOwner {
			return ErrForbidden
		}
		if acc.MCPWrites != allow {
			if err := q.Raw().WithContext(ctx).Model(&store.Account{}).Where("id = ?", acc.ID).Update("mcp_writes", allow).Error; err != nil {
				return err
			}
			s.audit(ctx, q, a, "account.mcp_writes", acc.Name, map[string]any{"allow": allow})
			acc.MCPWrites = allow
		}
		m.Account = acc
		out, err = orgView(ctx, q.Raw(), m)
		return err
	})
	return out, err
}
