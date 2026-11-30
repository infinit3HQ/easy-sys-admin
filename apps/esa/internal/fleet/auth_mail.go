package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/authmail"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/password"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// AuthMailer sends one auth message as HTML plus a plain-text copy.
type AuthMailer interface {
	Send(ctx context.Context, to, subject, text, html string) error
}

const (
	confirmTTL = 24 * time.Hour
	resetTTL   = time.Hour

	// authMailPerHour caps the mails one address gets from the open forms.
	authMailPerHour = 3
)

// RequestPasswordReset emails a reset link when the address belongs to a
// password account. Any other address is a success and sends nothing, so
// the caller cannot tell whether the account exists.
func (s *Service) RequestPasswordReset(ctx context.Context, email string) error {
	if s.authMail == nil {
		return ErrMailFailed
	}
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	u, ok := s.localUser(ctx, email)
	if !ok {
		return nil
	}
	if err := s.sendAuthMail(ctx, u.ID, u.Email, "reset", false); err != nil {
		return fmt.Errorf("%w: %w", ErrMailFailed, err)
	}
	s.audit(ctx, nil, Actor{UserID: u.ID, AccountID: 0, Source: SourceWeb}, "auth.reset_request", email, nil)
	return nil
}

// ResendConfirmation emails a new confirmation link for an unconfirmed
// password account. Any other address is a success and sends nothing.
func (s *Service) ResendConfirmation(ctx context.Context, email string) error {
	if s.authMail == nil {
		return ErrMailFailed
	}
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	var u store.User
	if err := s.db.WithContext(ctx).Where("email = ? AND issuer = ? AND NOT email_confirmed", email, LocalIssuer).Order("id").Take(&u).Error; err != nil {
		return nil
	}
	if err := s.sendAuthMail(ctx, u.ID, u.Email, "confirm", false); err != nil {
		return fmt.Errorf("%w: %w", ErrMailFailed, err)
	}
	return nil
}

// ConfirmEmail confirms the password account behind a confirmation link and
// sets the password the person who opened it chose. Whoever signed up may
// not own the mailbox, so a password from the sign-up form never becomes
// valid this way. An account that still holds such a password (from before
// sign-up stopped storing it) loses it, with the sessions and tokens it
// could have opened.
func (s *Service) ConfirmEmail(ctx context.Context, token, pw string) error {
	// Check the password against the address before the link is used up,
	// so a refused password does not cost the person their link.
	owner, err := s.authTokenUser(ctx, token, "confirm")
	if err != nil {
		return err
	}
	if err := validPassword(pw, owner.Email); err != nil {
		return err
	}
	hash, err := password.Hash(ctx, pw)
	if err != nil {
		return err
	}
	u, err := s.consumeAuthToken(ctx, token, "confirm")
	if err != nil {
		return err
	}
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		if err := q.Raw().WithContext(ctx).Model(&store.User{}).Where("id = ?", u.ID).
			Updates(map[string]any{"password_hash": hash, "email_confirmed": true}).Error; err != nil {
			return err
		}
		if u.PasswordHash == "" {
			return nil
		}
		return dropLiveCredentials(q.Raw().WithContext(ctx), u.ID, s.now())
	})
	if err != nil {
		return err
	}
	s.audit(ctx, nil, Actor{UserID: u.ID, Source: SourceWeb}, "auth.confirm", u.Email, map[string]any{"password": "set at the link", "replaced": u.PasswordHash != ""})
	return nil
}

// authTokenUser reads the user behind a live link without using it up.
func (s *Service) authTokenUser(ctx context.Context, token, purpose string) (store.User, error) {
	if token == "" || len(token) > 128 {
		return store.User{}, ErrAuthToken
	}
	var row store.AuthEmailToken
	if err := s.db.WithContext(ctx).Preload("User").Where("token_hash = ? AND purpose = ? AND expires_at > ?", hashToken(token), purpose, s.now()).Take(&row).Error; err != nil {
		return store.User{}, ErrAuthToken
	}
	return row.User, nil
}

// ResetPassword sets a new password from a reset link, confirms the address,
// ends every session for that user, and revokes their API tokens, so a
// takeover does not outlive the owner recovering the account.
func (s *Service) ResetPassword(ctx context.Context, token, pw string) error {
	if err := validPassword(pw, ""); err != nil {
		return err
	}
	u, err := s.consumeAuthToken(ctx, token, "reset")
	if err != nil {
		return err
	}
	if err := validPassword(pw, u.Email); err != nil {
		return err
	}
	hash, err := password.Hash(ctx, pw)
	if err != nil {
		return err
	}
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		if err := q.Raw().WithContext(ctx).Model(&store.User{}).Where("id = ?", u.ID).
			Updates(map[string]any{"password_hash": hash, "email_confirmed": true}).Error; err != nil {
			return err
		}
		if u.PasswordHash == "" {
			// Adding a first password is not a recovery: no password was
			// ever at risk, so sessions and tokens stay.
			return nil
		}
		return dropLiveCredentials(q.Raw().WithContext(ctx), u.ID, s.now())
	})
	if err != nil {
		return err
	}
	s.audit(ctx, nil, Actor{UserID: u.ID, Source: SourceWeb}, "auth.password_reset", u.Email, nil)
	return nil
}

func (s *Service) localUser(ctx context.Context, email string) (store.User, bool) {
	var u store.User
	err := s.db.WithContext(ctx).Where("email = ? AND password_hash <> ''", email).Order("id").Take(&u).Error
	return u, err == nil
}

// sendAuthMail emails a confirm or reset link. addPassword words a reset
// link for an account that has no password yet. The link lets the mailbox
// owner choose one; a password typed by whoever asked is never carried.
func (s *Service) sendAuthMail(ctx context.Context, userID int64, email, purpose string, addPassword bool) error {
	ttl := confirmTTL
	letter := authmail.Letter{
		Heading:   "Confirm your email",
		Paragraph: "Confirm this address and choose a password to finish creating your account. You can sign in after that.",
		Button:    "Confirm and choose a password",
		Fine:      "The link works for 24 hours. If you did not ask for this, you can ignore this message.",
	}
	if purpose == "reset" {
		ttl = resetTTL
		letter = authmail.Letter{
			Heading:   "Reset your password",
			Paragraph: "Choose a new password for your account. This does not change a Google sign-in.",
			Button:    "Choose a new password",
			Fine:      "The link works for 1 hour and only once. If you did not ask for this, you can ignore this message.",
		}
		if addPassword {
			letter = authmail.Letter{
				Heading:   "Add a password",
				Paragraph: "Choose a password for the account for this address. Your current sign-in keeps working.",
				Button:    "Choose a password",
				Fine:      "The link works for 1 hour and only once. If you did not ask for this, you can ignore this message.",
			}
		}
	}
	var token string
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		var err error
		token, err = s.issueAuthToken(ctx, q, userID, purpose, ttl)
		return err
	})
	if err != nil {
		return err
	}
	mode := "confirm"
	if purpose == "reset" {
		mode = "reset"
	}
	letter.Link = s.publicURL.ResolveReference(&url.URL{
		Path:     "/login",
		RawQuery: url.Values{"mode": {mode}, "token": {token}}.Encode(),
	}).String()
	html, err := authmail.HTML(letter)
	if err != nil {
		return err
	}
	subject := letter.Heading
	if addPassword {
		subject = "Add a password to your account"
	}
	return s.authMail.Send(ctx, email, subject, authmail.PlainText(letter), html)
}

func (s *Service) issueAuthToken(ctx context.Context, q *store.Queries, userID int64, purpose string, ttl time.Duration) (string, error) {
	if err := q.Raw().WithContext(ctx).Where("user_id = ? AND purpose = ?", userID, purpose).Delete(&store.AuthEmailToken{}).Error; err != nil {
		return "", err
	}
	token, hash := randomToken("")
	row := store.AuthEmailToken{
		TokenHash: hash, UserID: userID, Purpose: purpose,
		ExpiresAt: s.now().Add(ttl), CreatedAt: s.now(),
	}
	if err := q.Raw().WithContext(ctx).Create(&row).Error; err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) consumeAuthToken(ctx context.Context, token, purpose string) (store.User, error) {
	if token == "" || len(token) > 128 {
		return store.User{}, ErrAuthToken
	}
	var row store.AuthEmailToken
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		err := q.Raw().WithContext(ctx).Where("token_hash = ? AND purpose = ?", hashToken(token), purpose).Take(&row).Error
		if err != nil {
			return ErrAuthToken
		}
		if !s.now().Before(row.ExpiresAt) {
			_ = q.Raw().WithContext(ctx).Delete(&row).Error
			return ErrAuthToken
		}
		// Only the request that deletes the row may use it, so two
		// requests racing with one link cannot both succeed.
		del := q.Raw().WithContext(ctx).Where("id = ?", row.ID).Delete(&store.AuthEmailToken{})
		if del.Error != nil {
			return del.Error
		}
		if del.RowsAffected != 1 {
			return ErrAuthToken
		}
		return q.Raw().WithContext(ctx).First(&row.User, row.UserID).Error
	})
	if err != nil {
		if errors.Is(err, ErrAuthToken) {
			return store.User{}, ErrAuthToken
		}
		return store.User{}, err
	}
	return row.User, nil
}
