// Package totp implements time-based one-time passwords (RFC 6238) with
// HMAC-SHA-1, 6 digits, and a 30 second step, the settings every common
// authenticator app uses.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strings"
	"time"
)

const (
	// Period is the length of one time step.
	Period = 30 * time.Second
	// Digits is the length of a code.
	Digits = 6
	// SecretLen is the length of a new secret in bytes (160 bits, as RFC 4226 recommends).
	SecretLen = 20
	// Skew is how many steps before and after the current one are accepted,
	// for clocks that drift and codes typed near the end of a step.
	Skew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random secret.
func NewSecret() ([]byte, error) {
	b := make([]byte, SecretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EncodeSecret returns the secret as unpadded base32, the form people type
// into an authenticator app.
func EncodeSecret(secret []byte) string { return b32.EncodeToString(secret) }

// Step returns the time step t falls in.
func Step(t time.Time) int64 { return t.Unix() / int64(Period/time.Second) }

// Code returns the code for one time step.
func Code(secret []byte, step int64) string { return code(secret, step, Digits) }

// code is HOTP (RFC 4226) with the step as the counter.
func code(secret []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	s := make([]byte, digits)
	v := bin % mod
	for i := digits - 1; i >= 0; i-- {
		s[i] = byte('0' + v%10)
		v /= 10
	}
	return string(s)
}

// Normalize removes spaces and dashes people type or paste with a code.
func Normalize(c string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, c)
}

// Verify checks a code against the steps around now. It returns the step
// the code matched, so the caller can refuse a later use of the same step or
// an earlier one. A code only matches a step after lastStep.
func Verify(secret []byte, c string, now time.Time, lastStep int64) (int64, bool) {
	c = Normalize(c)
	if len(c) != Digits {
		return 0, false
	}
	for _, r := range c {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	cur := Step(now)
	var matched int64
	ok := 0
	// Check every candidate so the time taken does not say which one matched.
	for s := cur - Skew; s <= cur+Skew; s++ {
		eq := subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(c))
		if eq == 1 && s > lastStep && ok == 0 {
			matched, ok = s, 1
		}
	}
	return matched, ok == 1
}

// URI is the otpauth:// link an authenticator app reads from a QR code.
// issuer names the install and account the person, usually their email.
func URI(secret []byte, issuer, account string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", EncodeSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}
