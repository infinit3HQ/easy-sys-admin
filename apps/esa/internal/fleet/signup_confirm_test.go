package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/password"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// A stranger who signs up with someone else's address must not get a
// working password when the mailbox owner opens the confirmation link. The
// person who opens the link chooses the password.
func TestConfirmLinkOpenerChoosesPassword(t *testing.T) {
	s := newTestService(t)
	s.signup = true
	box := &mailBox{}
	s.authMail = box
	ctx := context.Background()

	planted, err := s.SignUpPassword(ctx, "Attacker", "victim@example.com", attackerSecret)
	if err != nil || !planted.NeedsConfirm || planted.AddPassword {
		t.Fatalf("sign up: %+v %v", planted, err)
	}
	var row store.User
	if err := s.db.Where("id = ?", planted.User.ID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.PasswordHash != "" || row.EmailConfirmed {
		t.Fatalf("a sign-up with mail stored a password or confirmed itself: hash set %v, confirmed %v", row.PasswordHash != "", row.EmailConfirmed)
	}
	if _, err := s.SignInPassword(ctx, "victim@example.com", attackerSecret); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the typed password signs in before the link: %v", err)
	}
	if !strings.Contains(box.last, "choose a password") {
		t.Fatalf("the confirmation mail does not say a password is chosen there: %q", box.last)
	}

	token := mailToken(t, box.last)
	var verr *ValidationError
	if err := s.ConfirmEmail(ctx, token, "short"); !errors.As(err, &verr) || verr.Field != "password" {
		t.Fatalf("short password at the link: %v", err)
	}
	if err := s.ConfirmEmail(ctx, token, "victim@example.com"); !errors.As(err, &verr) || verr.Field != "password" {
		t.Fatalf("email as password at the link: %v", err)
	}
	// A refused password leaves the link usable.
	if err := s.ConfirmEmail(ctx, token, "the victim chose this"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignInPassword(ctx, "victim@example.com", attackerSecret); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the sign-up form's password works after the link: %v", err)
	}
	got, err := s.SignInPassword(ctx, "victim@example.com", "the victim chose this")
	if err != nil || got.User.ID != planted.User.ID {
		t.Fatalf("the link opener's password: %+v %v", got, err)
	}
	var audits int64
	s.db.Model(&store.AuditEntry{}).Where("user_id = ? AND action = ?", planted.User.ID, "auth.confirm").Count(&audits)
	if audits != 1 {
		t.Fatalf("%d auth.confirm audit entries, want 1", audits)
	}
}

// Signing up again with an address whose sign-up is not confirmed sends a
// new confirmation link, and the response is the same as for a new address.
func TestSignUpAgainResendsConfirmation(t *testing.T) {
	s := newTestService(t)
	s.signup = true
	box := &countingMail{}
	s.authMail = box
	ctx := context.Background()

	first, err := s.SignUpPassword(ctx, "Attacker", "ana@example.com", attackerSecret)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.SignUpPassword(ctx, "Ana", "ana@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if again.NeedsConfirm != first.NeedsConfirm || again.AddPassword != first.AddPassword || again.User.ID != first.User.ID {
		t.Fatalf("second sign-up %+v differs from the first %+v", again, first)
	}
	if box.sent != 2 {
		t.Fatalf("%d mails, want 2", box.sent)
	}
	var tokens []store.AuthEmailToken
	s.db.Where("user_id = ?", first.User.ID).Find(&tokens)
	if len(tokens) != 1 || tokens[0].Purpose != "confirm" {
		t.Fatalf("pending links: %+v", tokens)
	}
	if err := s.ResendConfirmation(ctx, "ana@example.com"); err != nil || box.sent != 3 {
		t.Fatalf("resend for an account with no password yet: sent %d, %v", box.sent, err)
	}
}

// An account that still holds a password from the sign-up form, from before
// sign-up stopped storing it, loses that password and what it opened when
// its owner opens the confirmation link.
func TestConfirmReplacesPasswordStoredBeforeTheChange(t *testing.T) {
	s := newTestService(t)
	s.signup = true
	box := &mailBox{}
	s.authMail = box
	ctx := context.Background()

	hash, err := password.Hash(ctx, attackerSecret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	u := store.User{Issuer: LocalIssuer, Subject: "old@example.com", Email: "old@example.com", PasswordHash: hash, CreatedAt: now, LastLoginAt: now}
	if err := s.db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	s.db.Model(&store.User{}).Where("id = ?", u.ID).Update("email_confirmed", false)
	m, err := func() (store.Membership, error) {
		var m store.Membership
		err := s.store.InTx(ctx, func(q *store.Queries) error {
			var err error
			m, err = s.ensurePersonal(ctx, q, u, SourceWeb)
			return err
		})
		return m, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResendConfirmation(ctx, "old@example.com"); err != nil {
		t.Fatal(err)
	}
	token := mailToken(t, box.last)
	seedLiveCredentials(t, s, u.ID, m.Account.ID)

	if err := s.ConfirmEmail(ctx, token, "the owner picks this"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignInPassword(ctx, "old@example.com", attackerSecret); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the stored sign-up password survived the link: %v", err)
	}
	if _, err := s.SignInPassword(ctx, "old@example.com", "the owner picks this"); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, &store.APIToken{}, "user_id = ? AND revoked_at IS NULL", u.ID); n != 0 {
		t.Fatalf("%d live API tokens survived the link", n)
	}
	if n := countRows(t, s, &store.Session{}, "user_id = ?", u.ID); n != 0 {
		t.Fatalf("%d sessions survived the link", n)
	}
}

// Without system mail there is no confirmation link, so the password typed
// at sign-up is the account's password at once.
func TestSignUpWithoutMailUsesTypedPassword(t *testing.T) {
	s := newTestService(t)
	s.signup = true
	ctx := context.Background()
	res, err := s.SignUpPassword(ctx, "Ana", "ana@example.com", "correct horse battery")
	if err != nil || res.NeedsConfirm {
		t.Fatalf("sign up: %+v %v", res, err)
	}
	if _, err := s.SignInPassword(ctx, "ana@example.com", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignUpPassword(ctx, "Bea", "bea@example.com", "short"); err == nil {
		t.Fatal("a short password was accepted without mail")
	}
}
