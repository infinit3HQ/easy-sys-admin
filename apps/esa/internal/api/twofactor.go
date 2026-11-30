package api

import (
	"context"
	"net/http"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
)

// twoFactorOpen lists the operations a browser may still use in an
// organization that requires two-factor sign-in before the user has turned
// it on: enough to see who they are, leave for another space, and set it up.
var twoFactorOpen = map[string]bool{
	"GetAuthConfig":    true,
	"GetMe":            true,
	"SwitchAccount":    true,
	"GetTwoFactor":     true,
	"StartTwoFactor":   true,
	"ConfirmTwoFactor": true,
}

// twoFactorGate refuses every other operation for such a user, and every
// operation for their API tokens in that organization.
func twoFactorGate(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		if a, ok := fleet.ActorFrom(ctx); ok && a.TwoFactorMissing && (a.TokenID != 0 || !twoFactorOpen[operationID]) {
			return nil, fleet.ErrTwoFactorRequired
		}
		return f(ctx, w, r, req)
	}
}

func (h *Handlers) GetTwoFactor(ctx context.Context, _ GetTwoFactorRequestObject) (GetTwoFactorResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	st, err := h.fleet.GetTwoFactor(ctx, a)
	if err != nil {
		return nil, err
	}
	return GetTwoFactor200JSONResponse{Enabled: st.Enabled, EnabledAt: st.EnabledAt, Pending: st.Pending, RecoveryCodesLeft: st.RecoveryCodesLeft}, nil
}

func (h *Handlers) StartTwoFactor(ctx context.Context, _ StartTwoFactorRequestObject) (StartTwoFactorResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	setup, err := h.fleet.StartTwoFactor(ctx, a)
	if err != nil {
		return nil, err
	}
	return StartTwoFactor201JSONResponse{Secret: setup.Secret, Uri: setup.URI}, nil
}

func (h *Handlers) ConfirmTwoFactor(ctx context.Context, req ConfirmTwoFactorRequestObject) (ConfirmTwoFactorResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "code", Message: "is required"}
	}
	codes, err := h.fleet.ConfirmTwoFactor(ctx, a, req.Body.Code)
	if err != nil {
		return nil, err
	}
	return ConfirmTwoFactor200JSONResponse{Codes: codes}, nil
}

func (h *Handlers) DisableTwoFactor(ctx context.Context, req DisableTwoFactorRequestObject) (DisableTwoFactorResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "code", Message: "is required"}
	}
	if err := h.fleet.DisableTwoFactor(ctx, a, req.Body.Code); err != nil {
		return nil, err
	}
	return DisableTwoFactor204Response{}, nil
}

func (h *Handlers) RegenerateRecoveryCodes(ctx context.Context, req RegenerateRecoveryCodesRequestObject) (RegenerateRecoveryCodesResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "code", Message: "is required"}
	}
	codes, err := h.fleet.RegenerateRecoveryCodes(ctx, a, req.Body.Code)
	if err != nil {
		return nil, err
	}
	return RegenerateRecoveryCodes200JSONResponse{Codes: codes}, nil
}

func (h *Handlers) SetOrganizationTwoFactor(ctx context.Context, req SetOrganizationTwoFactorRequestObject) (SetOrganizationTwoFactorResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "required", Message: "is required"}
	}
	o, err := h.fleet.SetRequireTwoFactor(ctx, a, req.Body.Required)
	if err != nil {
		return nil, err
	}
	return SetOrganizationTwoFactor200JSONResponse(toOrganization(o)), nil
}
