package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"gorm.io/gorm"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// pendingTTL is how long a browser has to enter its two-factor code after
// the password or provider step.
const pendingTTL = 10 * time.Minute

// twoFactorPage is where a browser goes to enter its code.
const twoFactorPage = "/login?mode=two_factor"

func (m *Sessions) pendingCookieName() string {
	if m.secure {
		return "__Host-esa_pending"
	}
	return "esa_pending"
}

// Begin finishes the first sign-in step. A user without two-factor sign-in
// gets a session at once. A user with it gets a pending sign-in instead,
// which is not a session, and must enter a code at /auth/two-factor. Begin
// returns where to send the browser next.
func (m *Sessions) Begin(ctx context.Context, w http.ResponseWriter, r *http.Request, userID, accountID int64, returnTo string) (string, error) {
	on, err := m.fleet.TwoFactorEnabled(ctx, userID)
	if err != nil {
		return "", err
	}
	if !on {
		if err := m.Start(ctx, w, r, userID, accountID); err != nil {
			return "", err
		}
		return returnTo, nil
	}
	// A session or pending sign-in the request already carried ends here,
	// so a planted token is never upgraded.
	if old, ok := m.tokenHash(r); ok {
		if err := m.store.DeleteSession(ctx, old); err != nil {
			return "", err
		}
		m.clearCookie(w)
	}
	if err := m.dropPending(ctx, w, r); err != nil {
		return "", err
	}
	token := make([]byte, sessionTokenLen)
	if _, err := rand.Read(token); err != nil {
		return "", err
	}
	now := m.now()
	row := store.PendingSignIn{TokenHash: hashToken(token), UserID: userID, AccountID: accountID,
		ReturnTo: returnTo, CreatedAt: now, ExpiresAt: now.Add(pendingTTL)}
	if err := m.store.DB().WithContext(ctx).Omit("User", "Account").Create(&row).Error; err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.pendingCookieName(),
		Value:    base64.RawURLEncoding.EncodeToString(token),
		Path:     "/",
		MaxAge:   int(pendingTTL.Seconds()),
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
	})
	return twoFactorPage, nil
}

// Pending returns the request's pending sign-in, if it has one that has not expired.
func (m *Sessions) Pending(ctx context.Context, r *http.Request) (store.PendingSignIn, bool, error) {
	hash, ok := m.pendingHash(r)
	if !ok {
		return store.PendingSignIn{}, false, nil
	}
	var p store.PendingSignIn
	err := m.store.DB().WithContext(ctx).Where("token_hash = ?", hash).Take(&p).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return store.PendingSignIn{}, false, nil
		}
		return store.PendingSignIn{}, false, err
	}
	if !m.now().Before(p.ExpiresAt) {
		return store.PendingSignIn{}, false, nil
	}
	return p, true, nil
}

// Finish turns a pending sign-in into a session after a correct code. The
// pending row is deleted first, so two requests cannot both finish it.
func (m *Sessions) Finish(ctx context.Context, w http.ResponseWriter, r *http.Request, p store.PendingSignIn) (bool, error) {
	res := m.store.DB().WithContext(ctx).Where("token_hash = ?", p.TokenHash).Delete(&store.PendingSignIn{})
	if res.Error != nil {
		return false, res.Error
	}
	m.clearPendingCookie(w)
	if res.RowsAffected != 1 {
		return false, nil
	}
	return true, m.Start(ctx, w, r, p.UserID, p.AccountID)
}

func (m *Sessions) dropPending(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hash, ok := m.pendingHash(r)
	if !ok {
		return nil
	}
	m.clearPendingCookie(w)
	return m.store.DB().WithContext(ctx).Where("token_hash = ?", hash).Delete(&store.PendingSignIn{}).Error
}

func (m *Sessions) pendingHash(r *http.Request) ([]byte, bool) {
	c, err := r.Cookie(m.pendingCookieName())
	if err != nil {
		return nil, false
	}
	token, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(token) != sessionTokenLen {
		return nil, false
	}
	return hashToken(token), true
}

func (m *Sessions) clearPendingCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: m.pendingCookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: m.secure, SameSite: http.SameSiteLaxMode,
	})
}
