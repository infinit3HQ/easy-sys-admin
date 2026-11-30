package api

import (
	"context"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/fleet"
)

// ---- Organizations --------------------------------------------------------------

func toOrganization(o fleet.OrgView) Organization {
	return Organization{Id: o.ID, Name: o.Name, Personal: o.Personal, Role: Role(o.Role), MemberCount: o.MemberCount,
		CreatedAt: o.CreatedAt, AdminTeamName: o.AdminTeamName, ViewerTeamName: o.ViewerTeamName, RequireTwoFactor: o.RequireTwoFactor,
		McpWrites: o.MCPWrites}
}

func toMember(m fleet.MemberView) Member {
	ids := m.TeamIDs
	if ids == nil {
		ids = []int64{}
	}
	return Member{UserId: m.UserID, Name: m.Name, Email: m.Email, Role: Role(m.Role), JoinedAt: m.JoinedAt, You: m.You, TeamIds: ids, TwoFactor: m.TwoFactor}
}

func toInvite(i fleet.InviteView) Invite {
	return Invite{Id: i.ID, Role: Role(i.Role), Email: i.Email, CreatedAt: i.CreatedAt, ExpiresAt: i.ExpiresAt, CreatedBy: i.CreatedBy}
}

func toTeam(t fleet.TeamView) Team {
	out := Team{Id: t.ID, Name: t.Name, CreatedAt: t.CreatedAt,
		Groups: make([]TeamGroup, 0, len(t.Groups)), Members: make([]TeamMember, 0, len(t.Members))}
	for _, g := range t.Groups {
		out.Groups = append(out.Groups, TeamGroup{Id: g.ID, Name: g.Name, OwnerTeam: optional(g.OwnerTeam)})
	}
	for _, m := range t.Members {
		out.Members = append(out.Members, TeamMember{UserId: m.UserID, Name: m.Name, Email: m.Email})
	}
	return out
}

func (h *Handlers) CreateOrganization(ctx context.Context, req CreateOrganizationRequestObject) (CreateOrganizationResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "name", Message: "is required"}
	}
	m, err := h.fleet.CreateOrganization(ctx, a, req.Body.Name)
	if err != nil {
		return nil, err
	}
	return CreateOrganization201JSONResponse(toMembership(m)), nil
}

func (h *Handlers) GetOrganization(ctx context.Context, _ GetOrganizationRequestObject) (GetOrganizationResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	o, err := h.fleet.GetOrganization(ctx, a)
	if err != nil {
		return nil, err
	}
	return GetOrganization200JSONResponse(toOrganization(o)), nil
}

func (h *Handlers) UpdateOrganization(ctx context.Context, req UpdateOrganizationRequestObject) (UpdateOrganizationResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "name", Message: "is required"}
	}
	o, err := h.fleet.UpdateOrganization(ctx, a, fleet.OrgUpdate{Name: req.Body.Name,
		AdminTeamName: req.Body.AdminTeamName, ViewerTeamName: req.Body.ViewerTeamName})
	if err != nil {
		return nil, err
	}
	return UpdateOrganization200JSONResponse(toOrganization(o)), nil
}

func (h *Handlers) SetMcpWrites(ctx context.Context, req SetMcpWritesRequestObject) (SetMcpWritesResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "allow", Message: "is required"}
	}
	o, err := h.fleet.SetMCPWrites(ctx, a, req.Body.Allow)
	if err != nil {
		return nil, err
	}
	return SetMcpWrites200JSONResponse(toOrganization(o)), nil
}

func (h *Handlers) DeleteOrganization(ctx context.Context, req DeleteOrganizationRequestObject) (DeleteOrganizationResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.DeleteOrganization(ctx, a, req.Params.Confirm); err != nil {
		return nil, err
	}
	return DeleteOrganization204Response{}, nil
}

// ---- Teams ----------------------------------------------------------------------

func (h *Handlers) ListTeams(ctx context.Context, _ ListTeamsRequestObject) (ListTeamsResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	ts, err := h.fleet.ListTeams(ctx, a)
	if err != nil {
		return nil, err
	}
	return ListTeams200JSONResponse{Items: mapSlice(ts, toTeam)}, nil
}

func (h *Handlers) CreateTeam(ctx context.Context, req CreateTeamRequestObject) (CreateTeamResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "name", Message: "is required"}
	}
	t, err := h.fleet.CreateTeam(ctx, a, fleet.TeamInput{Name: req.Body.Name, GroupIDs: req.Body.GroupIds})
	if err != nil {
		return nil, err
	}
	return CreateTeam201JSONResponse(toTeam(t)), nil
}

func (h *Handlers) UpdateTeam(ctx context.Context, req UpdateTeamRequestObject) (UpdateTeamResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "name", Message: "is required"}
	}
	t, err := h.fleet.UpdateTeam(ctx, a, req.TeamId, fleet.TeamInput{Name: req.Body.Name, GroupIDs: req.Body.GroupIds})
	if err != nil {
		return nil, err
	}
	return UpdateTeam200JSONResponse(toTeam(t)), nil
}

func (h *Handlers) DeleteTeam(ctx context.Context, req DeleteTeamRequestObject) (DeleteTeamResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.DeleteTeam(ctx, a, req.TeamId); err != nil {
		return nil, err
	}
	return DeleteTeam204Response{}, nil
}

func (h *Handlers) AddTeamMember(ctx context.Context, req AddTeamMemberRequestObject) (AddTeamMemberResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	t, err := h.fleet.AddTeamMember(ctx, a, req.TeamId, req.UserId)
	if err != nil {
		return nil, err
	}
	return AddTeamMember200JSONResponse(toTeam(t)), nil
}

func (h *Handlers) RemoveTeamMember(ctx context.Context, req RemoveTeamMemberRequestObject) (RemoveTeamMemberResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.RemoveTeamMember(ctx, a, req.TeamId, req.UserId); err != nil {
		return nil, err
	}
	return RemoveTeamMember204Response{}, nil
}

// ---- Members --------------------------------------------------------------------

func (h *Handlers) ListMembers(ctx context.Context, _ ListMembersRequestObject) (ListMembersResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	ms, err := h.fleet.ListMembers(ctx, a)
	if err != nil {
		return nil, err
	}
	return ListMembers200JSONResponse{Items: mapSlice(ms, toMember)}, nil
}

func (h *Handlers) UpdateMember(ctx context.Context, req UpdateMemberRequestObject) (UpdateMemberResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "role", Message: "is required"}
	}
	m, err := h.fleet.UpdateMemberRole(ctx, a, req.UserId, fleet.Role(req.Body.Role))
	if err != nil {
		return nil, err
	}
	return UpdateMember200JSONResponse(toMember(m)), nil
}

func (h *Handlers) RemoveMember(ctx context.Context, req RemoveMemberRequestObject) (RemoveMemberResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.RemoveMember(ctx, a, req.UserId); err != nil {
		return nil, err
	}
	return RemoveMember204Response{}, nil
}

// ---- Invites --------------------------------------------------------------------

func (h *Handlers) ListInvites(ctx context.Context, _ ListInvitesRequestObject) (ListInvitesResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	is, err := h.fleet.ListInvites(ctx, a)
	if err != nil {
		return nil, err
	}
	return ListInvites200JSONResponse{Items: mapSlice(is, toInvite)}, nil
}

func (h *Handlers) CreateInvite(ctx context.Context, req CreateInviteRequestObject) (CreateInviteResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "role", Message: "is required"}
	}
	email := ""
	if req.Body.Email != nil {
		email = *req.Body.Email
	}
	inv, url, err := h.fleet.CreateInvite(ctx, a, fleet.Role(req.Body.Role), email)
	if err != nil {
		return nil, err
	}
	return CreateInvite201JSONResponse{Invite: toInvite(inv), Url: url}, nil
}

func (h *Handlers) RevokeInvite(ctx context.Context, req RevokeInviteRequestObject) (RevokeInviteResponseObject, error) {
	a, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.fleet.RevokeInvite(ctx, a, req.InviteId); err != nil {
		return nil, err
	}
	return RevokeInvite204Response{}, nil
}

// GetInvite serves links issued with the token in the path, until they expire.
func (h *Handlers) GetInvite(ctx context.Context, req GetInviteRequestObject) (GetInviteResponseObject, error) {
	p, err := h.previewInvite(ctx, req.Token)
	if err != nil {
		return nil, err
	}
	return GetInvite200JSONResponse(p), nil
}

// PreviewInvite reads the token from the body, so it stays out of access logs.
func (h *Handlers) PreviewInvite(ctx context.Context, req PreviewInviteRequestObject) (PreviewInviteResponseObject, error) {
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "token", Message: "is required"}
	}
	p, err := h.previewInvite(ctx, req.Body.Token)
	if err != nil {
		return nil, err
	}
	return PreviewInvite200JSONResponse(p), nil
}

func (h *Handlers) previewInvite(ctx context.Context, token string) (InvitePreview, error) {
	a, err := actor(ctx)
	if err != nil {
		return InvitePreview{}, err
	}
	p, err := h.fleet.PreviewInvite(ctx, a, token)
	if err != nil {
		return InvitePreview{}, err
	}
	return InvitePreview{TeamName: p.TeamName, Role: Role(p.Role), InvitedBy: p.InvitedBy, ExpiresAt: p.ExpiresAt, AlreadyMember: p.AlreadyMember}, nil
}

// AcceptInvite joins the organization and switches this browser session to
// it. It serves links issued with the token in the path, until they expire.
func (h *Handlers) AcceptInvite(ctx context.Context, req AcceptInviteRequestObject) (AcceptInviteResponseObject, error) {
	m, err := h.acceptInvite(ctx, req.Token)
	if err != nil {
		return nil, err
	}
	return AcceptInvite200JSONResponse(m), nil
}

// AcceptInviteToken is AcceptInvite with the token in the body.
func (h *Handlers) AcceptInviteToken(ctx context.Context, req AcceptInviteTokenRequestObject) (AcceptInviteTokenResponseObject, error) {
	if req.Body == nil {
		return nil, &fleet.ValidationError{Field: "token", Message: "is required"}
	}
	m, err := h.acceptInvite(ctx, req.Body.Token)
	if err != nil {
		return nil, err
	}
	return AcceptInviteToken200JSONResponse(m), nil
}

func (h *Handlers) acceptInvite(ctx context.Context, token string) (AccountMembership, error) {
	a, err := actor(ctx)
	if err != nil {
		return AccountMembership{}, err
	}
	m, _, err := h.fleet.AcceptInvite(ctx, a, token)
	if err != nil {
		return AccountMembership{}, err
	}
	to, err := h.sessions.SwitchAccount(ctx, m.Account.ID)
	if err != nil {
		return AccountMembership{}, err
	}
	return toMembership(to), nil
}
