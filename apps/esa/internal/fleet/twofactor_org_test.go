package fleet

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/crypto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func TestOrganizationRequiresTwoFactor(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	fakeClock(s)
	owner, member := signIn(t, s, "owner"), signIn(t, s, "member")
	personalOwner := owner
	m, err := s.CreateOrganization(ctx, owner, "Ops")
	if err != nil {
		t.Fatal(err)
	}
	owner = inTeam(owner, m)
	joined := joinTeam(t, s, owner, member, RoleAdmin)
	personalMember := member
	member = inTeam(member, joined)

	// The member's token, made before the rule is on.
	_, secret, err := s.CreateToken(ctx, member, "cli", []Scope{ScopeRead}, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}

	var conflict *ConflictError
	// An owner without two-factor sign-in cannot turn it on.
	if _, err := s.SetRequireTwoFactor(ctx, recent(s, owner), true); !errors.As(err, &conflict) || conflict.Code != "two_factor_not_enabled" {
		t.Fatalf("owner without totp: %v", err)
	}
	enableTOTP(t, s, owner)
	// Admins, tokens, and old sessions cannot change it.
	if _, err := s.SetRequireTwoFactor(ctx, recent(s, member), true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin: %v", err)
	}
	tok := owner
	tok.Source, tok.TokenID, tok.Scopes = SourceAPI, 9, []Scope{ScopeRead, ScopeAdmin}
	if _, err := s.SetRequireTwoFactor(ctx, tok, true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token: %v", err)
	}
	stale := recent(s, owner)
	old := s.now().Add(-time.Hour)
	stale.SignedInAt = &old
	if _, err := s.SetRequireTwoFactor(ctx, stale, true); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("stale: %v", err)
	}
	// A personal space has nobody else to require it of.
	if _, err := s.SetRequireTwoFactor(ctx, recent(s, personalOwner), true); err == nil {
		t.Fatal("personal space accepted the rule")
	}

	view, err := s.SetRequireTwoFactor(ctx, recent(s, owner), true)
	if err != nil || !view.RequireTwoFactor {
		t.Fatalf("turn on: %+v %v", view, err)
	}
	if userAuditCount(t, s, "org.require_two_factor", owner.UserID) != 1 {
		t.Fatal("rule change not audited")
	}
	org, _ := s.GetOrganization(ctx, owner)
	if !org.RequireTwoFactor {
		t.Fatal("organization does not show the rule")
	}
	members, _ := s.ListMembers(ctx, owner)
	for _, mv := range members {
		if mv.TwoFactor != (mv.UserID == owner.UserID) {
			t.Fatalf("member %d twoFactor=%v", mv.UserID, mv.TwoFactor)
		}
	}

	// The member's browser session is marked and cannot act.
	acc := joined.Account
	acc.RequireTwoFactor = true
	missing, err := s.TwoFactorMissing(ctx, member.UserID, acc)
	if err != nil || !missing {
		t.Fatalf("missing=%v err=%v", missing, err)
	}
	blocked := member
	blocked.TwoFactorMissing = true
	if _, err := s.ListMembers(ctx, blocked); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("blocked member list: %v", err)
	}
	if _, err := s.CreateGroup(ctx, blocked, GroupInput{Name: "x", Timezone: "UTC"}); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("blocked member create: %v", err)
	}
	me, err := s.Me(ctx, member)
	if err != nil || !me.TwoFactorRequired || me.TwoFactorEnabled {
		t.Fatalf("me: %+v %v", me, err)
	}
	// The member's token is marked for that organization.
	ta, ok, err := s.AuthenticateToken(ctx, secret, SourceAPI)
	if err != nil || !ok || !ta.TwoFactorMissing {
		t.Fatalf("token actor: %+v ok=%v err=%v", ta, ok, err)
	}
	// The personal space is not affected.
	me, _ = s.Me(ctx, personalMember)
	if me.TwoFactorRequired {
		t.Fatal("personal space requires two-factor sign-in")
	}
	pm, _ := s.Membership(ctx, member.UserID, personalMember.AccountID)
	if miss, _ := s.TwoFactorMissing(ctx, member.UserID, pm.Account); miss {
		t.Fatal("personal space marked")
	}

	// Once the member turns it on, nothing is blocked.
	enableTOTP(t, s, personalMember)
	if miss, _ := s.TwoFactorMissing(ctx, member.UserID, acc); miss {
		t.Fatal("still missing after enabling")
	}
	if ta, _, _ := s.AuthenticateToken(ctx, secret, SourceAPI); ta.TwoFactorMissing {
		t.Fatal("token still blocked after enabling")
	}

	// The owner turns it off again.
	view, err = s.SetRequireTwoFactor(ctx, recent(s, owner), false)
	if err != nil || view.RequireTwoFactor {
		t.Fatalf("turn off: %+v %v", view, err)
	}
}

func TestResealTwoFactorSecrets(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	fakeClock(s)
	ann := signIn(t, s, "ann")
	enableTOTP(t, s, ann)
	before := currentCode(t, s, ann.UserID, 0)

	newKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
	oldKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	both, err := crypto.NewBox(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	s.box = both
	rep, err := s.Reseal(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	var class ResealClass
	for _, c := range rep.Classes {
		if c.Name == "two-factor secrets" {
			class = c
		}
	}
	if class.Total != 1 || class.Resealed != 1 {
		t.Fatalf("two-factor class %+v", class)
	}
	only, _ := crypto.NewBox(newKey)
	s.box = only
	if got := currentCode(t, s, ann.UserID, 0); got != before {
		t.Fatal("secret changed in the re-seal")
	}
	var row store.UserTOTP
	s.db.Where("user_id = ?", ann.UserID).Take(&row)
	if id, _ := crypto.KeyID(row.SecretEnc); id != only.Current() {
		t.Fatal("not sealed with the new key")
	}
}
