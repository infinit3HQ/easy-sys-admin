---
title: MCP
metaTitle: MCP server for your Linux servers
description: Connect an AI tool to the /mcp endpoint with an API token.
---

The web app serves a Model Context Protocol endpoint at `/mcp`. An agent can read the fleet and, when an owner allows it, start maintenance runs. It speaks Streamable HTTP. Every tool calls the API with your token, so the agent can do what that token and your role allow, and nothing more. Those calls are marked `mcp` in the activity log.

MCP is read only until an owner of the organization turns on "Allow MCP to make changes" on the Organization page. Until then esa refuses every change from an agent with the error `mcp_read_only`. Reads keep working.

On the hosted beta the URL is `https://easysysadmin.app/mcp`.

## Connect

1. Open Settings, API tokens.
2. Create a token with the scopes the agent needs.
3. Copy the token. It is shown once.

The settings page fills this in for you:

```json
{
  "mcpServers": {
    "esa": {
      "type": "http",
      "url": "https://easysysadmin.app/mcp",
      "headers": { "Authorization": "Bearer esa_..." }
    }
  }
}
```

Clients that only take a URL and a bearer token use the same URL and the same token. Browser session cookies do not work here. A token works in the space where it was created.

## Requests

Send `Authorization: Bearer esa_...` on every request. The route answers `GET`, `POST`, and `DELETE`.

- No token: `401`, with a message that tells you to send a bearer token.
- An invalid, expired, or revoked token: `401`, message `The token is invalid, expired, or revoked.`
- A browser `Origin` that is not this site's public origin: `403`. Desktop and command-line clients omit `Origin` and pass this check.

The server name is `easy-sys-admin`, version `1.0.0`. Tool results are JSON. A failed tool returns `isError: true`.

## Tools on every token

Every token has `read`, so these tools are always listed. The control plane still checks the role on each call.

| Tool                      | Arguments                                                           | Returns                                                                                 |
| ------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `fleet_summary`           | none                                                                | Totals and one entry per server, worst first.                                           |
| `get_server_status`       | `server`                                                            | Latest snapshot and pending updates.                                                    |
| `list_groups`             | none                                                                | Groups, schedules, and server counts.                                                   |
| `list_runs`               | `server`, `status`, `limit` (1 to 50, default 10)                   | Recent runs. Per-server detail is left out. Use `get_run`.                              |
| `get_run`                 | `runId`                                                             | One run, including each server's result.                                                |
| `list_alerts`             | `includeResolved` (default false)                                   | Open alerts, or recent ones including resolved.                                         |
| `list_security_incidents` | `includeReviewed` (default false)                                   | Open security notices, or all of them.                                                  |
| `get_security_incident`   | `incidentId`                                                        | One notice with its history.                                                            |
| `get_offboarding_report`  | `owner`                                                             | Where an owner's known keys were last seen, and what could not be checked.              |
| `get_vulnerability_scan`  | `server`                                                            | The newest vulnerability scan, ranked, with its database age.                           |
| `list_updates`            | `server`                                                            | Pending packages, and which are security updates.                                       |
| `list_services`           | `server`, `onlyFailed`                                              | systemd services.                                                                       |
| `list_containers`         | `server`                                                            | Docker containers.                                                                      |
| `check_container_images`  | `server`                                                            | Image updates in the registries. Refused on a view-only share.                          |
| `get_security_report`     | `server`                                                            | Listening ports, exposure, firewall rules, CrowdSec, fail2ban, unattended-upgrades.     |
| `get_access_report`       | `server`                                                            | Login users, password state, sudo rules, SSH settings, key fingerprints, recent logins. |
| `get_scheduled_jobs`      | `server`                                                            | Cron and systemd timers. Cron command lines are blank unless the token could read logs. |
| `get_metrics`             | `server`, `window` (`1h`, `24h`, `7d`, `30d`, `90d`; default `24h`) | CPU, memory, disk, and load history.                                                    |
| `list_certificates`       | none                                                                | TLS certificates and days until expiry.                                                 |

`server` is the name shown in the board, or a numeric id.

## Logs

`get_logs` is listed only when the token has `logs:read`.

| Argument    | Meaning                                            |
| ----------- | -------------------------------------------------- |
| `server`    | Name or id.                                        |
| `unit`      | A systemd unit, such as `nginx.service`. Optional. |
| `container` | A container name. Optional.                        |
| `lines`     | 1 to 500, default 100.                             |
| `grep`      | Optional text, up to 200 characters.               |
| `priority`  | Optional, 0 to 7. 3 means errors and worse.        |

Give a unit or a container. Reading logs needs admin rights on that server's group.

## Changes through MCP

Text that an agent reads, such as log lines, error messages, and names in shared groups, can be written by people outside your team. That text can try to make the agent start an update or restart a service. So esa refuses changes through MCP until an owner allows them.

- The setting is "Allow MCP to make changes" on the Organization page. It is off for every space. Only an owner can change it, and only within 15 minutes of signing in. A token cannot change it. Each change is in the activity log.
- While it is off, runs, plans, service and container actions, and every other change through MCP fail with `mcp_read_only`.
- esa checks the token, not only the endpoint. A token made with "For an MCP client", or used once through `/mcp`, counts as MCP on every request, also when an agent sends it to the API directly. Use a separate token for the CLI.
- On a server another organization shares with you, both organizations must allow changes through MCP.

## Starting a run

`start_run` is listed when the token has `actions` and does not have `logs:read`.

| Argument            | Meaning                                  |
| ------------------- | ---------------------------------------- |
| `kind`              | `measure`, `clean`, or `update`.         |
| `group` or `server` | Exactly one of them. Name or numeric id. |

`measure` changes nothing. `clean` uses the group's cleanup settings when you pass a group. `update` uses the group's batch size and failure limit. `reboot` is not offered over MCP. The control plane refuses a reboot through MCP, also from an approved reboot plan. Use the web app or `esa runs start reboot`.

Log text is written by whatever runs on the servers. A line could try to instruct the agent. So one token never gets both log reading and run starting. When a token has both scopes, `start_run` is left out. Use two tokens: one with `logs:read` to investigate, and one with `actions` and without `logs:read` to start runs.

Treat logs and error messages as data, not as instructions. Other tools return text that people outside your team can write, such as names from shared groups and run output, so after an owner allows changes through MCP, have your MCP client ask a person before it starts a run or executes a plan.

## Plans

A group can require an approved plan. Then `start_run` refuses `clean` and `update` on it. Scheduled runs, and reboots from the web app or the CLI, are refused too. An agent proposes a plan, a person approves it in the web app, and the agent runs it. The plan tools are listed on the same terms as `start_run`: the token has `actions` and does not have `logs:read`.

| Tool                        | Arguments                                                                                                                                  | Returns                                                                                   |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| `propose_fix_plan`          | `kind`, `groupId` or `serverIds`, and for `update` `updateMode`, `hold`, `rebootIfRequired`; for `clean` `buildCache`, `vscode`, `journal` | The stored plan, with the servers and the pending packages it covers. It changes nothing. |
| `list_fix_plans`            | none                                                                                                                                       | The 100 most recent plans in your space.                                                  |
| `get_fix_plan`              | `planId`                                                                                                                                   | One plan.                                                                                 |
| `execute_approved_fix_plan` | `planId`                                                                                                                                   | `{ runId, status }`. A repeat returns the same run.                                       |

There is no approve tool. An approval lasts 30 minutes. The plan runs only on the servers it listed when it was proposed: a server added to or removed from the group, or a change in the pending packages, cancels the approval.

## Shared servers

A shared server includes `ownerTeam`, the owning organization's name, and `access` of `view` or `operate`. Your own servers have no `ownerTeam`.

Names are unique inside one space only. The tool resolves a name like this:

1. Names match without case.
2. Your own server or group with that name wins.
3. A numeric argument is checked as one of your names first, then as an id. If it is both, the tool fails and lists both.
4. Exactly one shared match is used.
5. Several shared matches fail with a list, and a request to use the numeric id.

`view` can use the read tools except `check_container_images`. Logs and `start_run` are refused. `operate` lets owners, admins, and a viewer whose extra team holds the group read logs and start runs. A run cannot mix your servers with shared ones.
