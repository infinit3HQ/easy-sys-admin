package fleet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/totp"
)

// Two-factor sign-in with an authenticator app (RFC 6238). See
// docs/security.md, "Two-factor sign-in".

const (
	recoveryCodeCount = 10
	recoveryCodeBytes = 10 // 80 bits, shown as 16 base32 characters
	// reauthWindow is how recent a browser sign-in must be for changes to
	// two-factor settings, the same window plan approvals use.
	reauthWindow = 15 * time.Minute
)

// ErrBadCode means a two-factor or recovery code did not match.
var ErrBadCode = errors.New("fleet: wrong two-factor code")

var errCodeInvalid = invalid("code", "the code is not valid; use the current code from your authenticator app or an unused recovery code")

func totpContext(userID int64) string { return "totp:" + strconv.FormatInt(userID, 10) }

// TwoFactorStatus is what a user sees about their own two-factor sign-in.
type TwoFactorStatus struct {
	Enabled           bool
	EnabledAt         *time.Time
	Pending           bool // set up but not confirmed yet
	RecoveryCodesLeft int
}

// TwoFactorSetup is a new authenticator secret. It is shown once and never logged.
type TwoFactorSetup struct {
	Secret string // base32, for typing into an app
	URI    string // otpauth:// link for a QR code
}

// requireRecentPerson refuses tokens and browser sessions older than 15
// minutes, the same rule as plan approvals and outbound credentials.
func (s *Service) requireRecentPerson(a Actor, what string) error {
	if !a.isPerson() {
		return ErrForbidden
	}
	now := s.now()
	if a.SignedInAt == nil || now.Sub(*a.SignedInAt) > reauthWindow || a.SignedInAt.After(now.Add(time.Minute)) {
		return &ConflictError{Code: "reauth_required", Message: "Sign in again before you " + what + ". This session is more than 15 minutes old."}
	}
	return nil
}

// TwoFactorEnabled reports whether the user has confirmed an authenticator app.
func (s *Service) TwoFactorEnabled(ctx context.Context, userID int64) (bool, error) {
	var n int64
	err := s.db.WithContext(ctx).Model(&store.UserTOTP{}).Where("user_id = ? AND enabled_at IS NOT NULL", userID).Count(&n).Error
	return n > 0, err
}

// TwoFactorMissing reports whether acc requires two-factor sign-in and the
// user has not turned it on. Personal spaces never require it.
func (s *Service) TwoFactorMissing(ctx context.Context, userID int64, acc store.Account) (bool, error) {
	if !acc.RequireTwoFactor || acc.Personal() {
		return false, nil
	}
	on, err := s.TwoFactorEnabled(ctx, userID)
	return !on, err
}

// GetTwoFactor returns the caller's own two-factor status.
func (s *Service) GetTwoFactor(ctx context.Context, a Actor) (TwoFactorStatus, error) {
	if a.UserID == 0 {
		return TwoFactorStatus{}, ErrForbidden
	}
	var row store.UserTOTP
	err := s.db.WithContext(ctx).Where("user_id = ?", a.UserID).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return TwoFactorStatus{}, nil
	}
	if err != nil {
		return TwoFactorStatus{}, err
	}
	out := TwoFactorStatus{Enabled: row.EnabledAt != nil, EnabledAt: row.EnabledAt, Pending: row.EnabledAt == nil}
	if out.Enabled {
		var n int64
		if err := s.db.WithContext(ctx).Model(&store.RecoveryCode{}).Where("user_id = ? AND used_at IS NULL", a.UserID).Count(&n).Error; err != nil {
			return TwoFactorStatus{}, err
		}
		out.RecoveryCodesLeft = int(n)
	}
	return out, nil
}

// StartTwoFactor makes a new authenticator secret for the caller. It is not
// active until ConfirmTwoFactor sees a valid code. Starting again replaces a
// secret that was never confirmed. A token cannot do this.
func (s *Service) StartTwoFactor(ctx context.Context, a Actor) (TwoFactorSetup, error) {
	if err := s.requireRecentPerson(a, "set up two-factor sign-in"); err != nil {
		return TwoFactorSetup{}, err
	}
	if s.box == nil {
		return TwoFactorSetup{}, errors.New("fleet: no master key")
	}
	u, err := s.store.GetUser(ctx, a.UserID)
	if err != nil {
		return TwoFactorSetup{}, mapStore(err)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return TwoFactorSetup{}, err
	}
	sealed, err := s.box.Seal(secret, totpContext(a.UserID))
	if err != nil {
		return TwoFactorSetup{}, err
	}
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw().WithContext(ctx)
		var cur store.UserTOTP
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ?", a.UserID).Take(&cur).Error
		switch {
		case err == nil && cur.EnabledAt != nil:
			return &ConflictError{Message: "two-factor sign-in is already on; turn it off first to use another app"}
		case err == nil:
			if err := tx.Model(&store.UserTOTP{}).Where("user_id = ?", a.UserID).
				Updates(map[string]any{"secret_enc": sealed, "last_step": 0, "created_at": s.now()}).Error; err != nil {
				return err
			}
		case errors.Is(err, gorm.ErrRecordNotFound):
			if err := tx.Omit("User").Create(&store.UserTOTP{UserID: a.UserID, SecretEnc: sealed, CreatedAt: s.now()}).Error; err != nil {
				return err
			}
		default:
			return err
		}
		s.audit(ctx, q, a, "auth.totp_setup", u.Email, nil)
		return nil
	})
	if err != nil {
		return TwoFactorSetup{}, err
	}
	label := u.Email
	if label == "" {
		label = u.Name
	}
	if label == "" {
		label = "user " + strconv.FormatInt(u.ID, 10)
	}
	return TwoFactorSetup{Secret: totp.EncodeSecret(secret), URI: totp.URI(secret, s.totpIssuer(), label)}, nil
}

// totpIssuer names this install in authenticator apps.
func (s *Service) totpIssuer() string {
	if s.publicURL != nil && s.publicURL.Hostname() != "" {
		return "esa " + s.publicURL.Hostname()
	}
	return "esa"
}

// ConfirmTwoFactor turns two-factor sign-in on once the caller types a valid
// code from the new secret. It returns the recovery codes, shown once.
func (s *Service) ConfirmTwoFactor(ctx context.Context, a Actor, code string) ([]string, error) {
	if err := s.requireRecentPerson(a, "set up two-factor sign-in"); err != nil {
		return nil, err
	}
	ticket, reason := s.TwoFactorReserve(ctx, a.UserID, "")
	if reason != "" {
		return nil, limitError(reason)
	}
	var codes []string
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw().WithContext(ctx)
		row, err := lockTOTP(ctx, tx, a.UserID)
		if errors.Is(err, ErrNotFound) {
			return &ConflictError{Message: "start the setup first"}
		}
		if err != nil {
			return err
		}
		if row.EnabledAt != nil {
			return &ConflictError{Message: "two-factor sign-in is already on"}
		}
		step, ok, err := s.matchTOTP(row, code)
		if err != nil {
			return err
		}
		if !ok {
			return ErrBadCode
		}
		now := s.now()
		if err := tx.Model(&store.UserTOTP{}).Where("user_id = ?", a.UserID).
			Updates(map[string]any{"enabled_at": now, "last_step": step}).Error; err != nil {
			return err
		}
		if codes, err = s.replaceRecoveryCodes(ctx, tx, a.UserID); err != nil {
			return err
		}
		s.audit(ctx, q, a, "auth.totp_enable", "", map[string]any{"recovery_codes": len(codes)})
		return nil
	})
	return codes, s.finishCodeCheck(ctx, a, ticket, "enable", err)
}

// DisableTwoFactor turns two-factor sign-in off. It needs a recent browser
// sign-in and a current code or an unused recovery code.
func (s *Service) DisableTwoFactor(ctx context.Context, a Actor, code string) error {
	if err := s.requireRecentPerson(a, "turn off two-factor sign-in"); err != nil {
		return err
	}
	ticket, reason := s.TwoFactorReserve(ctx, a.UserID, "")
	if reason != "" {
		return limitError(reason)
	}
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw().WithContext(ctx)
		method, err := s.checkCode(ctx, tx, a.UserID, code)
		if err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", a.UserID).Delete(&store.RecoveryCode{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", a.UserID).Delete(&store.UserTOTP{}).Error; err != nil {
			return err
		}
		s.audit(ctx, q, a, "auth.totp_disable", "", map[string]any{"method": method})
		return nil
	})
	return s.finishCodeCheck(ctx, a, ticket, "disable", err)
}

// RegenerateRecoveryCodes replaces every recovery code. It needs a recent
// browser sign-in and a current code or an unused recovery code.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, a Actor, code string) ([]string, error) {
	if err := s.requireRecentPerson(a, "make new recovery codes"); err != nil {
		return nil, err
	}
	ticket, reason := s.TwoFactorReserve(ctx, a.UserID, "")
	if reason != "" {
		return nil, limitError(reason)
	}
	var codes []string
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		tx := q.Raw().WithContext(ctx)
		method, err := s.checkCode(ctx, tx, a.UserID, code)
		if err != nil {
			return err
		}
		if codes, err = s.replaceRecoveryCodes(ctx, tx, a.UserID); err != nil {
			return err
		}
		s.audit(ctx, q, a, "auth.recovery_codes_regenerate", "", map[string]any{"method": method, "recovery_codes": len(codes)})
		return nil
	})
	return codes, s.finishCodeCheck(ctx, a, ticket, "recovery_codes", err)
}

// VerifySignInCode checks the second step of a sign-in: a code from the
// authenticator app or an unused recovery code. accountID is the account the
// session will start in; the audit entry goes there. The caller counts the
// attempt with TwoFactorReserve first. It returns ErrBadCode for a wrong code.
func (s *Service) VerifySignInCode(ctx context.Context, userID, accountID int64, code string) error {
	a := Actor{UserID: userID, AccountID: accountID, Source: SourceWeb}
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		method, err := s.checkCode(ctx, q.Raw().WithContext(ctx), userID, code)
		if err != nil {
			return err
		}
		detail := map[string]any{"method": method}
		if method == "recovery_code" {
			var n int64
			if err := q.Raw().WithContext(ctx).Model(&store.RecoveryCode{}).Where("user_id = ? AND used_at IS NULL", userID).Count(&n).Error; err != nil {
				return err
			}
			detail["recovery_codes_left"] = n
		}
		s.audit(ctx, q, a, "auth.totp_verify", "", detail)
		return nil
	})
	if errors.Is(err, ErrBadCode) || errors.Is(err, ErrNotFound) {
		s.audit(ctx, nil, a, "auth.totp_failed", "", map[string]any{"step": "sign_in"})
		return ErrBadCode
	}
	return err
}

// finishCodeCheck settles the rate limit ticket of a settings change and
// turns a wrong code into a field error. A wrong code is audited.
func (s *Service) finishCodeCheck(ctx context.Context, a Actor, ticket SignInTicket, step string, err error) error {
	switch {
	case errors.Is(err, ErrBadCode):
		s.audit(ctx, nil, a, "auth.totp_failed", "", map[string]any{"step": step})
		return errCodeInvalid
	case err == nil:
		s.TwoFactorSucceed(ticket)
		return nil
	}
	// Not a guess: give the attempt back.
	s.SignInRelease(ticket)
	return err
}

func limitError(reason string) error {
	if reason == "locked" {
		return &ConflictError{Code: "locked", Message: "Too many wrong codes. Wait 15 minutes and try again."}
	}
	return &ConflictError{Code: "rate_limited", Message: "Too many attempts. Wait 15 minutes and try again."}
}

func lockTOTP(ctx context.Context, tx *gorm.DB, userID int64) (store.UserTOTP, error) {
	var row store.UserTOTP
	err := tx.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ?", userID).Take(&row).Error
	return row, mapStore(err)
}

// matchTOTP checks code against the row's secret and returns the time step it
// matched. A step at or before the last accepted one does not match.
func (s *Service) matchTOTP(row store.UserTOTP, code string) (int64, bool, error) {
	if s.box == nil {
		return 0, false, errors.New("fleet: no master key")
	}
	secret, err := s.box.Open(row.SecretEnc, totpContext(row.UserID))
	if err != nil {
		return 0, false, err
	}
	step, ok := totp.Verify(secret, code, s.now(), row.LastStep)
	return step, ok, nil
}

// checkCode accepts a current authenticator code or an unused recovery code
// for a user with two-factor sign-in on, and uses it up. It returns
// "totp" or "recovery_code", or ErrBadCode.
func (s *Service) checkCode(ctx context.Context, tx *gorm.DB, userID int64, code string) (string, error) {
	row, err := lockTOTP(ctx, tx, userID)
	if errors.Is(err, ErrNotFound) || (err == nil && row.EnabledAt == nil) {
		return "", &ConflictError{Message: "two-factor sign-in is not on"}
	}
	if err != nil {
		return "", err
	}
	code = strings.TrimSpace(code)
	if len(totp.Normalize(code)) == totp.Digits {
		step, ok, err := s.matchTOTP(row, code)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", ErrBadCode
		}
		// The row is locked, so two requests cannot both use this step.
		if err := tx.Model(&store.UserTOTP{}).Where("user_id = ?", userID).Update("last_step", step).Error; err != nil {
			return "", err
		}
		return "totp", nil
	}
	hash, ok := recoveryHash(code)
	if !ok {
		return "", ErrBadCode
	}
	res := tx.Model(&store.RecoveryCode{}).Where("user_id = ? AND code_hash = ? AND used_at IS NULL", userID, hash).Update("used_at", s.now())
	if res.Error != nil {
		return "", res.Error
	}
	if res.RowsAffected != 1 {
		return "", ErrBadCode
	}
	return "recovery_code", nil
}

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newRecoveryCode returns a code like "abcd-efgh-ijkl-mnop".
func newRecoveryCode() string {
	b := make([]byte, recoveryCodeBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	s := strings.ToLower(recoveryEncoding.EncodeToString(b))
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// recoveryHash normalises a typed recovery code and hashes it. It reports
// false when the text cannot be a recovery code.
func recoveryHash(code string) ([]byte, bool) {
	c := strings.ToLower(totp.Normalize(code))
	if len(c) != 16 {
		return nil, false
	}
	if _, err := recoveryEncoding.DecodeString(strings.ToUpper(c)); err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte("esa-recovery\n" + c))
	return sum[:], true
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, tx *gorm.DB, userID int64) ([]string, error) {
	if err := tx.WithContext(ctx).Where("user_id = ?", userID).Delete(&store.RecoveryCode{}).Error; err != nil {
		return nil, err
	}
	now := s.now()
	codes := make([]string, recoveryCodeCount)
	rows := make([]store.RecoveryCode, recoveryCodeCount)
	for i := range codes {
		codes[i] = newRecoveryCode()
		h, _ := recoveryHash(codes[i])
		rows[i] = store.RecoveryCode{UserID: userID, CodeHash: h, CreatedAt: now}
	}
	if err := tx.WithContext(ctx).Omit("User").Create(&rows).Error; err != nil {
		return nil, err
	}
	return codes, nil
}

// SetRequireTwoFactor turns the organization's two-factor requirement on or
// off. Owners only, in the web app, with a recent sign-in. An owner without
// two-factor sign-in cannot turn it on.
func (s *Service) SetRequireTwoFactor(ctx context.Context, a Actor, required bool) (OrgView, error) {
	if err := a.can(RoleOwner, ScopeAdmin); err != nil {
		return OrgView{}, err
	}
	if err := s.requireRecentPerson(a, "change the two-factor rule"); err != nil {
		return OrgView{}, err
	}
	if required {
		on, err := s.TwoFactorEnabled(ctx, a.UserID)
		if err != nil {
			return OrgView{}, err
		}
		if !on {
			return OrgView{}, &ConflictError{Code: "two_factor_not_enabled", Message: "Turn on two-factor sign-in for your own account first."}
		}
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
		if !Role(m.Role).AtLeast(RoleOwner) {
			return ErrForbidden
		}
		if acc.Personal() {
			return errPersonalPrivate
		}
		if acc.RequireTwoFactor != required {
			if err := q.Raw().WithContext(ctx).Model(&store.Account{}).Where("id = ?", acc.ID).Update("require_two_factor", required).Error; err != nil {
				return err
			}
			s.audit(ctx, q, a, "org.require_two_factor", acc.Name, map[string]any{"required": required, "from": acc.RequireTwoFactor})
			acc.RequireTwoFactor = required
		}
		m.Account = acc
		out, err = orgView(ctx, q.Raw(), m)
		return err
	})
	return out, err
}
