package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/totp"
)

// recent marks the actor as a browser session that signed in just now.
func recent(s *Service, a Actor) Actor {
	at := s.now()
	a.SignedInAt = &at
	a.Source = SourceWeb
	a.TokenID = 0
	return a
}

// currentCode is the code an authenticator app shows for the user now.
func currentCode(t *testing.T, s *Service, userID int64, offset time.Duration) string {
	t.Helper()
	var row store.UserTOTP
	if err := s.db.Where("user_id = ?", userID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	secret, err := s.box.Open(row.SecretEnc, totpContext(userID))
	if err != nil {
		t.Fatal(err)
	}
	return totp.Code(secret, totp.Step(s.now().Add(offset)))
}

// enableTOTP sets up and confirms two-factor sign-in and returns the recovery codes.
func enableTOTP(t *testing.T, s *Service, a Actor) []string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.StartTwoFactor(ctx, recent(s, a)); err != nil {
		t.Fatal(err)
	}
	codes, err := s.ConfirmTwoFactor(ctx, recent(s, a), currentCode(t, s, a.UserID, 0))
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func userAuditCount(t *testing.T, s *Service, action string, userID int64) int64 {
	t.Helper()
	var n int64
	if err := s.db.Model(&store.AuditEntry{}).Where("action = ? AND user_id = ?", action, userID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// fakeClock pins s.now to a value the test can move.
func fakeClock(s *Service) *time.Time {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	s.now = func() time.Time { return now }
	return &now
}

func TestTwoFactorEnrollment(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	fakeClock(s)
	ann := signIn(t, s, "ann")

	// Tokens and old sessions cannot start the setup.
	tok := ann
	tok.Source, tok.TokenID = SourceAPI, 7
	if _, err := s.StartTwoFactor(ctx, tok); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token setup: %v", err)
	}
	old := recent(s, ann)
	stale := s.now().Add(-time.Hour)
	old.SignedInAt = &stale
	var conflict *ConflictError
	if _, err := s.StartTwoFactor(ctx, old); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("stale setup: %v", err)
	}

	setup, err := s.StartTwoFactor(ctx, recent(s, ann))
	if err != nil {
		t.Fatal(err)
	}
	if len(setup.Secret) != 32 || !strings.HasPrefix(setup.URI, "otpauth://totp/") || !strings.Contains(setup.URI, "secret="+setup.Secret) {
		t.Fatalf("setup %+v", setup)
	}
	// The secret is sealed and bound to the user.
	var row store.UserTOTP
	s.db.Where("user_id = ?", ann.UserID).Take(&row)
	if strings.Contains(row.SecretEnc, setup.Secret) || !strings.HasPrefix(row.SecretEnc, "v1:") {
		t.Fatalf("secret not sealed: %q", row.SecretEnc)
	}
	if _, err := s.box.Open(row.SecretEnc, totpContext(ann.UserID+1)); err == nil {
		t.Fatal("secret opens under another user's context")
	}
	st, _ := s.GetTwoFactor(ctx, ann)
	if st.Enabled || !st.Pending {
		t.Fatalf("status before confirm %+v", st)
	}
	if on, _ := s.TwoFactorEnabled(ctx, ann.UserID); on {
		t.Fatal("enabled before confirm")
	}

	// A wrong code does not enable it and is audited without the code.
	if _, err := s.ConfirmTwoFactor(ctx, recent(s, ann), "000000"); err == nil {
		t.Fatal("wrong code accepted")
	}
	if userAuditCount(t, s, "auth.totp_failed", ann.UserID) != 1 {
		t.Fatal("failed code not audited")
	}

	good := currentCode(t, s, ann.UserID, 0)
	codes, err := s.ConfirmTwoFactor(ctx, recent(s, ann), good)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 {
		t.Fatalf("got %d recovery codes", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 19 || seen[c] {
			t.Fatalf("recovery code %q", c)
		}
		seen[c] = true
	}
	var stored []store.RecoveryCode
	s.db.Where("user_id = ?", ann.UserID).Find(&stored)
	for _, r := range stored {
		if strings.Contains(string(r.CodeHash), codes[0]) {
			t.Fatal("recovery code stored in the clear")
		}
	}
	st, _ = s.GetTwoFactor(ctx, ann)
	if !st.Enabled || st.Pending || st.RecoveryCodesLeft != 10 {
		t.Fatalf("status after confirm %+v", st)
	}
	if userAuditCount(t, s, "auth.totp_enable", ann.UserID) != 1 {
		t.Fatal("enable not audited")
	}
	var details []string
	s.db.Model(&store.AuditEntry{}).Where("user_id = ?", ann.UserID).Pluck("detail", &details)
	for _, d := range details {
		if strings.Contains(d, good) || strings.Contains(d, setup.Secret) || strings.Contains(d, codes[0]) {
			t.Fatalf("audit detail holds a secret: %s", d)
		}
	}
	// A second setup while on is refused.
	if _, err := s.StartTwoFactor(ctx, recent(s, ann)); !errors.As(err, &conflict) {
		t.Fatalf("second setup: %v", err)
	}
}

func TestTwoFactorSignInCodes(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	now := fakeClock(s)
	ann := signIn(t, s, "ann")
	codes := enableTOTP(t, s, ann)

	// The step used to confirm cannot be used again, nor an older one.
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, currentCode(t, s, ann.UserID, 0)); !errors.Is(err, ErrBadCode) {
		t.Fatalf("replayed code: %v", err)
	}
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, currentCode(t, s, ann.UserID, -30*time.Second)); !errors.Is(err, ErrBadCode) {
		t.Fatalf("older code: %v", err)
	}
	// One step later the next code works once.
	*now = now.Add(30 * time.Second)
	next := currentCode(t, s, ann.UserID, 0)
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, next); err != nil {
		t.Fatalf("next code: %v", err)
	}
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, next); !errors.Is(err, ErrBadCode) {
		t.Fatalf("same code twice: %v", err)
	}
	// A code for the following step is accepted (clock drift).
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, currentCode(t, s, ann.UserID, 30*time.Second)); err != nil {
		t.Fatalf("drifted code: %v", err)
	}

	// A recovery code works once, typed in any case and with spaces.
	typed := " " + strings.ToUpper(codes[3]) + " "
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, typed); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, codes[3]); !errors.Is(err, ErrBadCode) {
		t.Fatalf("recovery code reused: %v", err)
	}
	st, _ := s.GetTwoFactor(ctx, ann)
	if st.RecoveryCodesLeft != 9 {
		t.Fatalf("codes left %d", st.RecoveryCodesLeft)
	}
	if userAuditCount(t, s, "auth.totp_verify", ann.UserID) != 3 {
		t.Fatal("verifications not audited")
	}
	// Another user's recovery code does not work.
	bob := signIn(t, s, "bob")
	bobCodes := enableTOTP(t, s, bob)
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, bobCodes[0]); !errors.Is(err, ErrBadCode) {
		t.Fatalf("other user's code: %v", err)
	}
	// A user without two-factor sign-in has nothing to check.
	cat := signIn(t, s, "cat")
	if err := s.VerifySignInCode(ctx, cat.UserID, cat.AccountID, "123456"); err == nil {
		t.Fatal("code accepted for a user without two-factor sign-in")
	}
}

func TestTwoFactorLimits(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	fakeClock(s)
	ann := signIn(t, s, "ann")
	enableTOTP(t, s, ann)

	// Five wrong codes from one address lock that pair.
	for i := range 5 {
		ticket, reason := s.TwoFactorReserve(ctx, ann.UserID, "198.51.100.1")
		if reason != "" {
			t.Fatalf("attempt %d stopped: %s", i, reason)
		}
		_ = ticket
	}
	if _, reason := s.TwoFactorReserve(ctx, ann.UserID, "198.51.100.1"); reason != "locked" {
		t.Fatalf("sixth attempt: %q", reason)
	}
	// Five more from another address reach the per-user lock.
	for i := range 5 {
		if _, reason := s.TwoFactorReserve(ctx, ann.UserID, "198.51.100.2"); reason != "" {
			t.Fatalf("attempt %d from second address: %s", i, reason)
		}
	}
	if _, reason := s.TwoFactorReserve(ctx, ann.UserID, "198.51.100.3"); reason != "locked" {
		t.Fatalf("user lock: %q", reason)
	}
	// Settings changes count against the same user budget.
	if err := s.DisableTwoFactor(ctx, recent(s, ann), currentCode(t, s, ann.UserID, 30*time.Second)); err == nil {
		t.Fatal("disable went through while locked")
	}
	// Another user is not affected.
	bob := signIn(t, s, "bob")
	if _, reason := s.TwoFactorReserve(ctx, bob.UserID, "198.51.100.9"); reason != "" {
		t.Fatalf("other user: %q", reason)
	}
	// The lock lifts after the window.
	later := s.now().Add(16 * time.Minute)
	s.now = func() time.Time { return later }
	ticket, reason := s.TwoFactorReserve(ctx, ann.UserID, "198.51.100.1")
	if reason != "" {
		t.Fatalf("after window: %q", reason)
	}
	s.TwoFactorSucceed(ticket)
	var n int64
	s.db.Model(&store.SignInHit{}).Where("key LIKE ?", "totp-user%").Count(&n)
	if n != 1 { // bob's attempt only
		t.Fatalf("user counters left after success: %d", n)
	}
}

func TestTwoFactorDisableAndRegenerate(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	now := fakeClock(s)
	ann := signIn(t, s, "ann")
	codes := enableTOTP(t, s, ann)
	*now = now.Add(30 * time.Second)

	tok := ann
	tok.Source, tok.TokenID = SourceAPI, 7
	if err := s.DisableTwoFactor(ctx, tok, currentCode(t, s, ann.UserID, 0)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token disable: %v", err)
	}
	if _, err := s.RegenerateRecoveryCodes(ctx, tok, currentCode(t, s, ann.UserID, 0)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token regenerate: %v", err)
	}
	stale := recent(s, ann)
	old := s.now().Add(-20 * time.Minute)
	stale.SignedInAt = &old
	var conflict *ConflictError
	if err := s.DisableTwoFactor(ctx, stale, currentCode(t, s, ann.UserID, 0)); !errors.As(err, &conflict) || conflict.Code != "reauth_required" {
		t.Fatalf("stale disable: %v", err)
	}
	if err := s.DisableTwoFactor(ctx, recent(s, ann), "111111"); err == nil {
		t.Fatal("wrong code disabled two-factor sign-in")
	}

	fresh, err := s.RegenerateRecoveryCodes(ctx, recent(s, ann), currentCode(t, s, ann.UserID, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 10 || fresh[0] == codes[0] {
		t.Fatal("codes not replaced")
	}
	if err := s.VerifySignInCode(ctx, ann.UserID, ann.AccountID, codes[0]); !errors.Is(err, ErrBadCode) {
		t.Fatal("old recovery code still works")
	}
	if userAuditCount(t, s, "auth.recovery_codes_regenerate", ann.UserID) != 1 {
		t.Fatal("regenerate not audited")
	}

	// A recovery code can turn it off, for a lost phone.
	if err := s.DisableTwoFactor(ctx, recent(s, ann), fresh[1]); err != nil {
		t.Fatal(err)
	}
	if on, _ := s.TwoFactorEnabled(ctx, ann.UserID); on {
		t.Fatal("still enabled")
	}
	var left int64
	s.db.Model(&store.RecoveryCode{}).Where("user_id = ?", ann.UserID).Count(&left)
	if left != 0 {
		t.Fatalf("%d recovery codes kept after disable", left)
	}
	if userAuditCount(t, s, "auth.totp_disable", ann.UserID) != 1 {
		t.Fatal("disable not audited")
	}
}
