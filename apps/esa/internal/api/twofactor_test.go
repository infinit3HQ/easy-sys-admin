package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
)

func TestTwoFactorGate(t *testing.T) {
	ok := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) { return "ran", nil }
	browser := fleet.Actor{UserID: 1, AccountID: 2, Role: fleet.RoleAdmin, Source: fleet.SourceWeb, TwoFactorMissing: true}
	token := browser
	token.Source, token.TokenID, token.Scopes = fleet.SourceAPI, 3, []fleet.Scope{fleet.ScopeRead}
	cleared := browser
	cleared.TwoFactorMissing = false

	for _, tc := range []struct {
		name  string
		a     fleet.Actor
		op    string
		allow bool
	}{
		{"browser reads me", browser, "GetMe", true},
		{"browser switches space", browser, "SwitchAccount", true},
		{"browser sets up", browser, "StartTwoFactor", true},
		{"browser confirms", browser, "ConfirmTwoFactor", true},
		{"browser lists servers", browser, "GetFleetOverview", false},
		{"browser starts a run", browser, "StartRun", false},
		{"browser makes a token", browser, "CreateToken", false},
		{"token reads me", token, "GetMe", false},
		{"token sets up", token, "StartTwoFactor", false},
		{"token lists servers", token, "GetFleetOverview", false},
		{"member with two-factor", cleared, "GetFleetOverview", true},
	} {
		ctx := fleet.WithActor(context.Background(), tc.a)
		got, err := twoFactorGate(ok, tc.op)(ctx, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), nil)
		if tc.allow && (err != nil || got != "ran") {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		if !tc.allow && !errors.Is(err, fleet.ErrTwoFactorRequired) {
			t.Errorf("%s: got %v, %v", tc.name, got, err)
		}
	}
	// Requests without an actor pass to the handler, which decides.
	if got, err := twoFactorGate(ok, "GetFleetOverview")(context.Background(), nil, nil, nil); err != nil || got != "ran" {
		t.Errorf("no actor: %v", err)
	}
	status, code, _, _ := errorStatus(fleet.ErrTwoFactorRequired)
	if status != http.StatusForbidden || code != "two_factor_required" {
		t.Errorf("mapped to %d %s", status, code)
	}
}
