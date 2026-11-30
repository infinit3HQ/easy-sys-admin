package api

import (
	"context"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
)

// ---- Group sharing ----------------------------------------------------------------

// groupAccess maps fleet access to the wire enum. Views built outside the
// visibility helpers are always the caller's own.
func groupAccess(a fleet.Access) GroupAccess {
	switch a {
	case fleet.AccessView:
		return GroupAccessView
	case fleet.AccessOperate:
		return GroupAccessOperate
	}
	return GroupAccessOwn
}

func toGroupShare(v fleet.GroupShareView) GroupShare {
	return GroupShare{
		Id: v.ID, GroupId: v.GroupID, GroupName: v.GroupName, OwnerTeam: v.OwnerTeam, Team: v.Team,
		Access: ShareAccess(v.Access), CreatedAt: v.CreatedAt,
	}
}

func toShareLink(v fleet.ShareLinkView) ShareLink {
	return ShareLink{Id: v.ID, Access: ShareAccess(v.Access), CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt, CreatedBy: v.CreatedBy}
}

func toSharePreview(p fleet.SharePreview) SharePreview {
	return SharePreview{
		GroupName: p.GroupName, OwnerTeam: p.OwnerTeam, Access: ShareAccess(p.Access), ServerCount: p.ServerCount,
		ExpiresAt: p.ExpiresAt, Teams: mapSlice(p.Teams, toMembership),
	}
}

func (h *Handlers) ListGroupShares(ctx context.Context, req ListGroupSharesRequestObject) (ListGroupSharesResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	shares, err := h.fleet.ListGroupShares(ctx, a, req.GroupId)
	if err != nil {
		return nil, err
	}
	return ListGroupShares200JSONResponse{Items: mapSlice(shares, toGroupShare)}, nil
}

func (h *Handlers) ListShareLinks(ctx context.Context, req ListShareLinksRequestObject) (ListShareLinksResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	links, err := h.fleet.ListShareLinks(ctx, a, req.GroupId)
	if err != nil {
		return nil, err
	}
	return ListShareLinks200JSONResponse{Items: mapSlice(links, toShareLink)}, nil
}

func (h *Handlers) CreateShareLink(ctx context.Context, req CreateShareLinkRequestObject) (CreateShareLinkResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "access", Message: "is required"}
	}
	created, err := h.fleet.CreateShareLink(ctx, a, req.GroupId, string(req.Body.Access))
	if err != nil {
		return nil, err
	}
	return CreateShareLink201JSONResponse{Link: toShareLink(created.Link), Url: created.URL}, nil
}

func (h *Handlers) RevokeShareLink(ctx context.Context, req RevokeShareLinkRequestObject) (RevokeShareLinkResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.RevokeShareLink(ctx, a, req.LinkId); err != nil {
		return nil, err
	}
	return RevokeShareLink204Response{}, nil
}

func (h *Handlers) UpdateGroupShare(ctx context.Context, req UpdateGroupShareRequestObject) (UpdateGroupShareResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "access", Message: "is required"}
	}
	sh, err := h.fleet.UpdateGroupShare(ctx, a, req.ShareId, string(req.Body.Access))
	if err != nil {
		return nil, err
	}
	return UpdateGroupShare200JSONResponse(toGroupShare(sh)), nil
}

func (h *Handlers) RemoveGroupShare(ctx context.Context, req RemoveGroupShareRequestObject) (RemoveGroupShareResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.RemoveGroupShare(ctx, a, req.ShareId); err != nil {
		return nil, err
	}
	return RemoveGroupShare204Response{}, nil
}

// GetShareLink serves links issued with the token in the path, until they expire.
func (h *Handlers) GetShareLink(ctx context.Context, req GetShareLinkRequestObject) (GetShareLinkResponseObject, error) {
	p, err := h.previewShareLink(ctx, req.Token)
	if err != nil {
		return nil, err
	}
	return GetShareLink200JSONResponse(p), nil
}

// PreviewShareLink reads the token from the body, so it stays out of access logs.
func (h *Handlers) PreviewShareLink(ctx context.Context, req PreviewShareLinkRequestObject) (PreviewShareLinkResponseObject, error) {
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "token", Message: "is required"}
	}
	p, err := h.previewShareLink(ctx, req.Body.Token)
	if err != nil {
		return nil, err
	}
	return PreviewShareLink200JSONResponse(p), nil
}

func (h *Handlers) previewShareLink(ctx context.Context, token string) (SharePreview, error) {
	a, err := actor(ctx)
	if err != nil {
		return SharePreview{}, err
	}
	p, err := h.fleet.PreviewShareLink(ctx, a, token)
	if err != nil {
		return SharePreview{}, err
	}
	return toSharePreview(p), nil
}

// AcceptShareLink serves links issued with the token in the path, until they expire.
func (h *Handlers) AcceptShareLink(ctx context.Context, req AcceptShareLinkRequestObject) (AcceptShareLinkResponseObject, error) {
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "teamId", Message: "is required"}
	}
	sh, err := h.acceptShareLink(ctx, req.Token, req.Body.TeamId)
	if err != nil {
		return nil, err
	}
	return AcceptShareLink200JSONResponse(sh), nil
}

// AcceptShareLinkToken is AcceptShareLink with the token in the body.
func (h *Handlers) AcceptShareLinkToken(ctx context.Context, req AcceptShareLinkTokenRequestObject) (AcceptShareLinkTokenResponseObject, error) {
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "token", Message: "is required"}
	}
	sh, err := h.acceptShareLink(ctx, req.Body.Token, req.Body.TeamId)
	if err != nil {
		return nil, err
	}
	return AcceptShareLinkToken200JSONResponse(sh), nil
}

func (h *Handlers) acceptShareLink(ctx context.Context, token string, teamID int64) (GroupShare, error) {
	a, err := actor(ctx)
	if err != nil {
		return GroupShare{}, err
	}
	if teamID <= 0 {
		return GroupShare{}, &fleet.ValidationError{Field: "teamId", Message: "is required"}
	}
	sh, err := h.fleet.AcceptShareLink(ctx, a, token, teamID)
	if err != nil {
		return GroupShare{}, err
	}
	return toGroupShare(sh), nil
}
