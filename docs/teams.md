# Organizations, teams, and shared groups

## Model

An account owns servers, groups, runs, alerts, channels, certificates, tokens, and an SSH key. There are two kinds.

**Personal space.** Every user gets exactly one, created at first sign-in (`accounts.personal_of` is the user id). It is private. It has no invites and no other members, it cannot be deleted, and it cannot receive a shared group. It can share its own groups out.

**Organization.** An account with `personal_of` NULL. Any user can create one and becomes its only owner. The create call itself leaves the session where it is. The web app then switches to the new organization. A user can belong to many organizations. The session works in one account at a time (`PUT /me/account`).

**Roles** are `owner`, `admin`, and `viewer`. A new member joins as a viewer and can read the whole organization. Logs, runs, and changes stay closed until their role changes or an extra team grants them a group.

- An owner can do everything in the organization. Only an owner can delete it, rename it, or make another member an owner. An organization always keeps at least one owner. The last owner cannot leave or be demoted.
- An admin manages members, extra teams, servers, groups, runs, actions, logs, alert rules, channels, and certificates. An admin invites admins and viewers, and shares groups. An admin cannot delete the organization, rename it, or change an owner's role.
- A viewer can read the organization.

**Built-in teams** are the admin and viewer roles. They start named Admins and Viewers. An owner or admin can rename both. They are not separate lists of people. Changing a member's role moves them from one name to the other. Owners are not in either team.

**Extra teams** give admin rights on chosen server groups. A member of an extra team can, on those groups and their servers, start runs, act on services and containers, read logs, check updates, and edit that group's own settings. They still cannot add, move, or delete servers, create or delete groups, share groups, or change alerts, channels, certificates, members, or teams. An extra team can also hold a group another organization shares in. On an `operate` share that raises the member to admin, and the share still caps the role at admin. On a `view` share it adds nothing. An owner or admin creates extra teams and chooses their members and groups.

**Invite.** A one-time link `{ESA_PUBLIC_URL}/invite#{token}`, valid 7 days. Only the SHA-256 of the token is stored. See [Link tokens](#link-tokens) for why the token sits after the `#`. An optional email restricts who can accept, compared lowercase with the signed-in user's email. A password account can accept one only after it has opened its confirmation link. Without system mail, password accounts stay unconfirmed and need an open invite. Accepting adds the membership, deletes the invite, and switches the session to the organization. If the person is already a member, the invite is not used and the response says so (`alreadyMember`). Accepting needs a browser session. Only an owner can invite an owner. API tokens cannot create or accept invites.

**Group share.** An organization, or a personal space, shares one group with another organization. The share covers the servers in the group at the time of each request. Access is `view` or `operate`.

- The owning account keeps the SSH key, the group's settings and schedules, server settings, enrollment, host keys, reinstall, delete, alerts, and notifications.
- The receiving organization sees the group and its servers on its board, its groups list, server pages, metrics, run history, and alerts for those servers.
- With `operate`, owners and admins of the receiving organization, and members of an extra team that holds the group, can start runs, act on services and containers, check updates, and read logs. Other viewers stay read only. Editing the group's settings stays with the owner.
- With `view`, everyone in the receiving organization is read only, including its owners.
- Owners and admins of the owning account manage links, access changes, and stopping a share. Owners and admins of the receiving organization can remove a shared group.
- A personal space cannot receive a share.

**Share link.** A one-time link `{ESA_PUBLIC_URL}/share#{token}`, valid 7 days, created by an owner or admin of the owning account with an access level. The person accepting must be an owner or admin of the receiving organization and picks that organization. The receiver cannot be the owner or a personal space, and the group must not already be shared with it. API tokens cannot create or accept share links.

### Link tokens

An invite or share link carries its token in the URL fragment, the part after `#`. Browsers do not send the fragment to a server, so the reverse proxy's access log never sees the token. The page (`apps/web/src/routes/invite.index.tsx`, `share.index.tsx`) reads the token, keeps it in the tab's session storage, removes it from the address bar, and sends it in the body of `POST /api/v1/invites/preview` and `/invites/accept`, or `/shares/preview` and `/shares/accept`. When the visitor must sign in first, the sign-in round trip returns to the bare `/invite` or `/share` page, which reads the stored token, so the token never travels in a `return_to` URL. The token is dropped from storage once the link is used or known to be invalid.

Links issued before this change have the token in the path, `/invite/{token}` and `/share/{token}`. They keep working until they expire: the page stores the token and moves to the bare address. The API still serves the path forms (`GET /invites/{token}`, `POST /invites/{token}/accept`, and the share equivalents) and marks them deprecated. `api.RedactPath` keeps redacting the token segment of all of these paths in esa's own logs.

## Rules that keep this safe

- One visibility helper decides what an actor can see: rows of their own account, plus groups shared with their account and servers whose `group_id` is one of those groups. Moving a server out of a shared group ends the access immediately. A viewer of an organization sees all of its servers. An extra team does not hide anything. It only adds rights on its groups.
- The effective role on a group is the organization role. It rises from viewer to admin when one of the actor's extra teams holds the group. On a shared group, `view` keeps the role at viewer and `operate` caps it at admin. Token scopes still apply. The check is `roleOn` in `apps/esa/internal/fleet/roles.go`.
- Writes that change ownership stay with owners and admins of the owning account. That covers server settings, delete, host key, helper reinstall, enrollment, assigning a server to a group, deleting a group, and sharing. `UpdateGroup` on an owned group also allows a viewer who is admin of that group through an extra team.
- A run's servers must all belong to one owning account. `Run.AccountID` is that owner. The audit entry goes to the owner with `via_account_id`, plus a copy in the caller's account.
- The receiving organization sees runs that touch servers visible to it. It does not see the owner's runs on other servers. The run's overall status can still reflect servers the receiver cannot see.
- Server and group names are unique per account only. Lists for the receiver carry `ownerTeam`, the owning organization's name. The MCP server resolves names to own servers first and reports ambiguous names. Server and group responses carry `yourRole`. The web app hides controls from it. The API makes the decision.
- Invites and share links never outlive their creator's authority. Removing or demoting a member deletes the invites and share links they created in that organization. Accepting checks that the creator is still an admin, or an owner when the invite is for an owner. Links whose creator was deleted do not work.
- "Allow MCP to make changes" is an owner-only setting of each account, off by default. Only an owner can change it, in the web app after a recent sign-in. An MCP change on a server shared with `operate` access needs it on in both the acting organization and the owning one. See [mcp.md](mcp.md#changes-through-mcp).
- Removing a member deletes their API tokens and extra-team memberships in that organization, and moves their sessions to another account.
- Caps: 20 organizations a user may own, 100 members per organization, 50 pending invites per organization, 100 extra teams per organization, 200 groups per extra team, 50 shares per group, 50 pending share links per group. `ESA_BETA_LIMITS=true` lowers the owned-organization cap to 1 (the personal space is not counted) and the server cap to 10 per account. Creating an organization, an extra team, an invite, or a share link goes through `limitRate`, 20 per minute per account for each of those actions.
- Deleting an organization deletes everything it owns, including its extra teams, its audit log, shares of its groups, and shares it received. Only an owner can delete it, and they must type its exact name. API tokens cannot delete it. Sessions in it move to each user's personal space, or to another membership. The `esa` user stays on its servers until someone removes the helper.

## Two-factor requirement

An owner can turn on "Require two-factor sign-in" on the organization page (`PUT /api/v1/org/two-factor`). The rules:

- Only an owner, in the web app, with a sign-in from the last 15 minutes. API tokens cannot change it.
- The owner must have two-factor sign-in on for their own account first. Turning the requirement off has no such condition.
- A personal space cannot require it.
- While it is on, a member without two-factor sign-in cannot act in the organization. The API answers 403 with the code `two_factor_required` to everything there except `getMe`, `switchAccount`, and their own two-factor setup. The web app sends them to Settings to set it up. Their API tokens are refused for that organization on every call. Their personal space and other organizations are not affected.
- A member who turns two-factor sign-in off is blocked again at once. That includes an owner, who then has to turn it on again before changing anything, including the requirement itself.
- Owners and admins see which members have it off in the member list (`Member.twoFactor`).
- Each change is recorded as `org.require_two_factor` with the value before and after.

## API

See `packages/api/openapi.yaml`, tags `teams` and `sharing`. `Organization` has `personal`, `adminTeamName`, `viewerTeamName`, and `requireTwoFactor`. `Group` and `Server` have `access`, `ownerTeam`, and `yourRole`. A group shared in also has `shareId`.

## Notice assignment and plan approvals

An admin can assign a notice to one current member of its owning space or leave it unassigned. Assignment grants no access and does not resolve the notice. Removing the member clears their assignments and records the change in notice history. A viewer of a shared server does not see the owner's assignee names. Assignment needs the admin token scope as well as the owning-space admin role.

A group can require two distinct current admins to approve its maintenance plans. Add the second admin before enabling this setting. Both approvals need a recent browser sign-in. The first approval expires after 30 minutes; the second does not extend it. Removing or demoting an approver prevents execution. A token cannot approve a plan or lower this requirement. Lowering it also needs the organization admin role: a viewer whose extra team holds the group cannot do it. There is no emergency bypass.

Critical exposure, changed host keys, new SSH keys, known-exploited advisories, and changes from an approved access baseline cannot be snoozed or accepted as a risk. They can still be reviewed with a note.

A token cannot move a server to a group with fewer required approvals. Database guards also refuse that move or a protected-group deletion by an older control plane. Current browser writes mark their transaction only after the permission checks. A person can still move the server or delete its group. Token group updates also check the current database policy when saving, so a concurrent policy increase cannot be overwritten by an older read.
