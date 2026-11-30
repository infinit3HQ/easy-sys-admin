package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/config"
)

// Invite and share links take their token in the body of a POST, so it
// stays out of access logs. Links issued with the token in the path keep
// working until they expire. Both sets of routes must be served at once.
func TestLinkTokenRoutes(t *testing.T) {
	mux := http.NewServeMux()
	Mount(mux, nil, nil, config.AuthConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/api/v1/invites/preview", `{"token":"inv_x"}`, http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/invites/accept", `{"token":"inv_x"}`, http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/shares/preview", `{"token":"shr_x"}`, http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/shares/accept", `{"token":"shr_x","teamId":2}`, http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/invites/preview", `not json`, http.StatusBadRequest},
		{http.MethodGet, "/api/v1/invites/inv_x", "", http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/invites/inv_x/accept", "", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/shares/shr_x", "", http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/shares/shr_x/accept", `{"teamId":2}`, http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s %s: status %d, want %d (%s)", c.method, c.path, rec.Code, c.want, rec.Body.String())
		}
	}
}
