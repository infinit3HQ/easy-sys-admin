package fleet

import (
	"context"
	"slices"
	"time"
)

// Role is a user's permission level inside one account.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

func (r Role) rank() int {
	switch r {
	case RoleOwner:
		return 3
	case RoleAdmin:
		return 2
	case RoleViewer:
		return 1
	}
	return 0
}

// AtLeast reports whether r grants at least the permissions of min.
func (r Role) AtLeast(min Role) bool { return r.rank() >= min.rank() }

// Source says which front door a request came through. It is written to the audit log.
type Source string

const (
	SourceWeb    Source = "web"
	SourceAPI    Source = "api"
	SourceMCP    Source = "mcp"
	SourceSystem Source = "system"
)

// Scope limits what an API token can do, on top of the user's role.
type Scope string

const (
	ScopeRead    Scope = "read"      // everything a viewer sees, except logs
	ScopeLogs    Scope = "logs:read" // server and container logs
	ScopeActions Scope = "actions"   // runs, service and container actions, reboots
	ScopeAdmin   Scope = "admin"     // servers, groups, alert rules, channels, certificates
)

// AllScopes lists every scope.
var AllScopes = []Scope{ScopeRead, ScopeLogs, ScopeActions, ScopeAdmin}

// Actor is the authenticated caller of a fleet operation: who, in which
// account, with which role, through which front door.
type Actor struct {
	UserID    int64
	AccountID int64
	Role      Role
	Source    Source
	// Scopes is nil for browser sessions (no extra limit) and the token's
	// scopes for API tokens.
	Scopes []Scope
	// TokenID is set for API tokens, for the audit log.
	TokenID int64
	// SignedInAt is when this browser session was created. Nil for tokens,
	// tests, and scheduled work. Plan approval requires it to be recent.
	SignedInAt *time.Time
	// TwoFactorMissing is set when the account requires two-factor sign-in
	// and the user has not turned it on. Such an actor may not act in the
	// account; the API lets a browser reach only its own settings.
	TwoFactorMissing bool
	// MCPWrites is the setting of the actor's account, read when the
	// request was authenticated. With Source mcp and MCPWrites false, every
	// change is refused (see CheckMCPWrite).
	MCPWrites bool
}

// System is the actor for scheduled work.
func System(accountID int64) Actor {
	return Actor{AccountID: accountID, Role: RoleOwner, Source: SourceSystem}
}

func (a Actor) hasScope(s Scope) bool {
	return a.Scopes == nil || slices.Contains(a.Scopes, s)
}

// can checks a role and a scope together. The actions scope is always a
// change, so it also checks that MCP may make changes.
func (a Actor) can(min Role, s Scope) error {
	if a.TwoFactorMissing {
		return ErrTwoFactorRequired
	}
	if !a.Role.AtLeast(min) || !a.hasScope(s) {
		return ErrForbidden
	}
	if s == ScopeActions {
		return CheckMCPWrite(a)
	}
	return nil
}

type actorKey struct{}

// WithActor returns a context that carries the actor.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

// ActorFrom returns the actor stored in ctx, if any.
func ActorFrom(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorKey{}).(Actor)
	return a, ok
}

// isPerson is true for a person signed in to the web app. API and MCP
// tokens and scheduled work are not people, even with admin scope.
func (a Actor) isPerson() bool {
	return a.TokenID == 0 && a.UserID != 0 && a.Source == SourceWeb
}
