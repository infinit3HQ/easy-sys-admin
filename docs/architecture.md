# Architecture

This document describes the parts of easy-sys-admin and how they fit together. It covers the request path from a browser, the CLI, or an MCP client to the Go control plane, the Go packages and binaries in `apps/esa`, the background jobs, the data model, code generation, how maintenance runs work, and how alerts reach notification channels. What runs on a managed server is in [server-helper.md](server-helper.md). Spaces, teams, and group sharing are in [teams.md](teams.md). The security model is in [security.md](security.md).

## Components

| Component     | Where                       | What it does                                                                                                       |
| ------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Web app       | `apps/web`                  | TanStack Start app. Renders the board, serves `/mcp`, and proxies `/api`, `/auth`, and `/enroll`.                  |
| Control plane | `apps/esa`, `esa serve`     | Go HTTP server. Owns the API, sign-in, background jobs, and all SSH connections to servers.                        |
| CLI           | `apps/esa`, `esa <command>` | Talks to `/api/v1` with an API token.                                                                              |
| Server helper | `apps/esa/cmd/esa-helper`   | Small binary on each managed server. The control plane runs it over SSH. See [server-helper.md](server-helper.md). |
| API contract  | `packages/api/openapi.yaml` | The single description of `/api/v1`. Go and TypeScript code is generated from it.                                  |
| Database      | PostgreSQL                  | All state. Only the control plane connects to it.                                                                  |
| Deploy        | `deploy/compose.yaml`       | PostgreSQL, the control plane, and the web app on one Docker host behind Traefik.                                  |

In the compose deploy only the `web` container is published, through Traefik. The control plane sits on an internal network with the web app. PostgreSQL sits on a separate network marked `internal: true` that only the control plane joins.

```
  browser ─┐                       ┌──────────── web (apps/web, port 3000) ─────────────┐
  CLI ─────┼── HTTPS ── Traefik ──>│ pages (SSR)    /mcp (mcp.ts)    /api /auth /enroll │
  MCP ─────┘                       └───────┬──────────────┬─────────────────┬───────────┘
                                           │ cookie       │ bearer token    │ proxy.ts
                                           v              v                 v
                                   ┌──────────── esa serve (apps/esa, port 8080) ───────┐
                                   │ api  auth  fleet  background jobs                  │──> PostgreSQL
                                   └───────────────────────┬────────────────────────────┘
                                                           │ SSH as "esa", pinned host key
                                                           v
                                   managed server: sshd -> esa-helper ssh-dispatch
                                                   -> sudo -n esa-helper <action>
```

## Request flow

### Browser and CLI requests

The browser, the CLI, and enroll scripts all use one origin. The web app routes `apps/web/src/routes/api/$.ts`, `auth/$.ts`, and `enroll/$.ts` hand every request to `proxyToControlPlane` in `apps/web/src/server/proxy.ts`. The proxy:

1. Refuses a body whose `Content-Length` is over 1 MiB with 413.
2. Drops hop-by-hop headers and the headers a client must not set: `x-real-ip`, `forwarded`, `x-esa-client`, `x-forwarded-host`, and `x-forwarded-proto`. It keeps `x-forwarded-for` as received, because Traefik appends the real client address and the control plane reads the rightmost entry.
3. Sets `x-forwarded-host` and `x-forwarded-proto` from the incoming request.
4. Forwards to `ESA_API_URL` (default `http://127.0.0.1:8080`) with `redirect: 'manual'`.
5. Uses a 60 second timeout for most calls. Calls under `/api/v1/servers`, `/api/v1/certs`, and `/enroll/` get 11 minutes, and they keep running if the browser tab closes, so a helper install is never cut off halfway.
6. Copies `Set-Cookie` headers one by one, so several cookies survive.

When a page renders on the server, `apps/web/src/lib/api.ts` calls the control plane directly at `ESA_API_URL` and forwards the visitor's cookie. In the browser it calls the same origin, which goes through the proxy.

In the control plane, `apps/esa/internal/server/server.go` wraps the mux in this middleware chain, outermost first: panic recovery, request logging, security headers, body limits, cross-origin protection, bearer token authentication, then session cookies. The mux serves `/healthz`, `/auth/...`, `/api/v1/...`, and `/enroll/...`.

### MCP requests

`/mcp` is handled in the web server by `apps/web/src/server/mcp.ts`. It does not go through the proxy. For each request it:

1. Rejects a request whose `Origin` header is set and differs from the origin of `ESA_PUBLIC_URL`.
2. Reads the `Authorization: Bearer esa_...` header and calls `GET /api/v1/me` on the control plane with that token. An unknown, expired, or revoked token gets 401.
3. Builds an MCP server whose tools call the control plane API directly at `ESA_API_URL`, with the caller's own token and `x-esa-client: mcp`.

So an agent can do exactly what its token's scopes and its user's role allow, and its calls appear in the audit log with source `mcp`. The proxy strips `x-esa-client` from browser and CLI requests, so only the MCP server can set that label. Which tools a token sees is described in [security.md](security.md#mcp).

## Binaries

| Binary       | Source                    | Notes                                                                                                                                                                              |
| ------------ | ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `esa`        | `apps/esa/cmd/esa`        | `esa serve` runs the control plane. `esa healthcheck` checks the local `/healthz`. Other commands are the CLI: `login`, `logout`, `status`, `servers`, `groups`, `runs`, `alerts`. |
| `esa-helper` | `apps/esa/cmd/esa-helper` | Built for `linux/amd64` and `linux/arm64` by `apps/esa/scripts/build-helpers.mjs` into `bin/esa-helper-linux-<arch>`. The control plane serves these files from `ESA_HELPER_DIR`.  |

The CLI stores the URL and token in `~/.config/esa/config.json` with mode 0600. It refuses plain `http` URLs except for `localhost` and `127.0.0.1`. In the Docker image the helpers live in `/usr/local/share/esa/helpers`.

## Go packages

All packages are under `apps/esa/internal`.

| Package         | Purpose                                                                                                                              |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `api`           | Serves `/api/v1` through handlers generated from the OpenAPI file, plus the public `/enroll/{token}` endpoints.                      |
| `apiclient`     | Typed API client for the CLI, generated from the OpenAPI file.                                                                       |
| `auth`          | Sign-in (password, OIDC, Google, dev mode), session cookies, and bearer tokens. Password sign-in failures are counted in PostgreSQL. |
| `cli`           | The `esa` command tree, including `serve`.                                                                                           |
| `config`        | Reads and validates `ESA_*` environment variables.                                                                                   |
| `crypto`        | `Box`, which seals secrets at rest with AES-256-GCM under `ESA_MASTER_KEY`.                                                          |
| `fleet`         | The service layer. Every front door goes through it, so permission checks and account isolation live in one place.                   |
| `hostops`       | The code that runs on managed servers inside `esa-helper`. Fixed programs with typed arguments, no shell.                            |
| `hostops/proto` | JSON messages between the control plane and the helper. It has no dependencies, so both sides import it.                             |
| `netguard`      | Decides which addresses esa may connect to for SSH, certificate checks, and notifications.                                           |
| `notify`        | Delivers alert messages to ntfy, webhooks, Discord, Slack, and email.                                                                |
| `password`      | Hashes and checks passwords with argon2id.                                                                                           |
| `remote`        | SSH to managed servers with a pinned host key, the connection pool, and the helper install script.                                   |
| `server`        | Wires store, fleet, auth, API, middleware, and background jobs into one HTTP server.                                                 |
| `store`         | PostgreSQL through GORM. The models define the schema, applied with AutoMigrate at startup.                                          |
| `version`       | Build version and commit, set with `-ldflags`.                                                                                       |

## Background jobs

`startJobs` in `apps/esa/internal/server/jobs.go` first calls `ResumeRuns`, then starts the loops below. Each loop waits for its first delay, then runs on its interval. Each run gets a deadline of the interval minus one twelfth, so a stuck run cannot hold up the next one. A panic in a run is logged and the loop goes on.

| Job          | Interval   | First run after | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------ | ---------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resume       | 1 minute   | 20 seconds      | `fleet.ResumeRuns`: also once at startup. Finishes a run whose worker no longer holds it. An upgrade that was sent is followed. A running server with no upgrade is started. Any other run is marked interrupted. A run that is still held is left alone.                                                                                                                                                                                           |
| Poll         | 1 minute   | 5 seconds       | `fleet.PollAll`: calls `esa-helper status` on every ready server, `ESA_POLL_CONCURRENCY` (default 64) at a time, 45 seconds each. Stores the snapshot and a metric sample. When the exposure summary is older than an hour, it also calls `access` and `security`, at most 8 servers per cycle, then evaluates alerts. One process holds the poll for 70 seconds and renews it each cycle. Another process skips the cycle until that hold expires. |
| Schedule     | 1 minute   | 15 seconds      | `fleet.Tick`: starts group clean and update runs whose schedule slot is due.                                                                                                                                                                                                                                                                                                                                                                        |
| Rollup       | 1 hour     | 2 minutes       | `fleet.Rollup`: one process holds it for 30 minutes. Averages raw samples into hourly rows, deletes samples older than `ESA_METRICS_RAW_RETENTION` (48 hours) and hourly rows older than `ESA_METRICS_HOURLY_RETENTION` (90 days).                                                                                                                                                                                                                  |
| Sessions     | 1 hour     | 1 minute        | `auth.Sessions.CleanupExpired`: deletes expired sessions and sessions idle for 24 hours.                                                                                                                                                                                                                                                                                                                                                            |
| Audit export | 30 seconds | 25 seconds      | `fleet.DeliverAuditExports`: sends new audit rows to each enabled audit export destination, 100 rows per webhook POST or syslog connection, up to 20 batches per destination per run. Each destination is leased to one process for 2 minutes. A failure waits 30 seconds, doubling up to an hour. See [security.md](security.md#audit-export).                                                                                                     |
| Deliver      | 1 minute   | 10 seconds      | `fleet.DrainDeliveries`: sends notifications stored in the database, retries a delivery left in sending, and returns expired snoozes to the review list. Five failures mark a delivery dead.                                                                                                                                                                                                                                                        |
| Digest       | 1 hour     | 3 minutes       | `fleet.SendDigests`: on Monday after 08:00 UTC, sends one summary per space to its channels. Unreachable servers, security updates waiting 7 days, and security notices that are still open. A repeated subject is listed once. An empty week sends nothing. A control plane that is down on Monday skips that week. A second run the same Monday does not send again.                                                                              |
| Certs        | 12 hours   | 3 minutes       | `fleet.CheckCerts`: one process holds it for an hour. Connects to each certificate target and updates expiry alerts.                                                                                                                                                                                                                                                                                                                                |
| Scan         | 1 hour     | 6 minutes       | `fleet.AutoScan`: only when `ESA_SCANNER` is set. One process holds it for 50 minutes, updates the local scanner database, and scans ready servers. Another process does not download or scan in that window.                                                                                                                                                                                                                                       |
| Audit        | 1 hour     | 4 minutes       | `fleet.PruneAudit`: deletes audit rows older than `ESA_AUDIT_RETENTION`, oldest first by time and id, so each account's hash chain loses only its oldest end. One process holds the lease for 30 minutes; another skips that prune. Unset does nothing. `ESA_AUDIT_HOLD_UNTIL` stops the delete while that time is in the future. The ledger and the prune entry are written after a delete.                                                        |

Polling details from `apps/esa/internal/fleet/poll.go`:

- Servers attempted longest ago go first, so a cycle cut short does not starve the same servers.
- A cycle may run for 55 seconds. One status call takes about 1.25 seconds on a real server, most of it a 1 second CPU sample, so the cycle reaches about 44 servers per worker. When the deadline arrives before every server has started, the cycle logs `poll cycle ran out of time` at warning level with the number skipped, the number of ready servers, and the concurrency. The skipped servers go first in the next cycle.
- A server is marked `unreachable` after 3 failed polls in a row. From then on it is polled once every 5 cycles (5 minutes) until it answers. A successful poll, accepting a new host key, reinstalling the helper, or deleting the server ends this back-off. The unreachable alert (3 minutes by default) still fires and resolves on the first poll after its duration. With the 5 minute spacing it fires about 5 minutes after the server is marked unreachable instead of 3, and resolves up to 5 minutes after the server answers again.
- Each SSH dial allows `ESA_SSH_CONNECT_TIMEOUT` (5 seconds) for the TCP connect and 15 seconds for the SSH handshake. The poll's context bounds both, so a cycle deadline also ends them.
- The pending update list is refreshed from apt's existing lists when it is older than 6 hours. It does not run `apt-get update`. A list with no successful check for 12 hours is marked stale, as is a server that has never been checked. Key and access facts use the exposure summary, which is stale after 2 hours.
- Servers that keep refusing esa's SSH login are polled less often: no delay for the first two failures, then 2, 4, 8, and 16 minutes, capped at 30. Such a server also counts as unreachable after 3 failures, and the longer of the two delays applies.
- A server whose host key changed is not contacted until a person accepts the new key.
- Back-off state is stored on the server row. A restarted control plane does not immediately retry a login that just failed. Rate limits stay in memory.
- The control plane serves `GET /metrics` with the last cycle's duration, server count, and skipped count, poll results and durations, pool size, running runs, and the notification queue. See [deployment.md](deployment.md#monitoring).

The schedule tick claims each slot with a conditional update, so two ticks or two control plane processes never start the same slot twice. A slot more than one hour late, for example after the control plane was down, is recorded as a `missed` run instead of running late.

## Data model

The schema is the set of structs in `apps/esa/internal/store/models*.go`. `store.Migrate` applies them with GORM AutoMigrate under a PostgreSQL advisory lock. AutoMigrate adds tables, columns, indexes, and constraints, and never drops or renames anything.

### Accounts and spaces

An account is a space that owns a fleet. Every server, group, run, alert, channel, certificate, token, and SSH key belongs to one account. There are two kinds:

- A personal space. Every user gets exactly one at first sign-in. `accounts.personal_of` holds the user id. It has no other members.
- An organization. `accounts.personal_of` is NULL. Any user can create one and invite others with the roles `owner`, `admin`, or `viewer`. New members join as viewers. Extra teams (`teams`, `team_members`, `team_groups`) grant admin rights on chosen groups and own nothing. The admin and viewer role names live on the account (`admin_team_name`, `viewer_team_name`).

A session works in one account at a time. An account can share a group, and the servers in it, with another organization at `view` or `operate` access. A personal space can share out and cannot receive. The full rules are in [teams.md](teams.md).

### Tables

Identity and access:

| Table          | Holds                                                                                                                                                |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `accounts`     | Personal spaces and organizations. `admin_team_name` and `viewer_team_name` are the role labels.                                                     |
| `users`        | People. The first sign-in stores its issuer and subject. `user_identities` records later providers. The same verified email joins the existing user. |
| `memberships`  | A user's role (`owner`, `admin`, `viewer`) in an account.                                                                                            |
| `sessions`     | Signed-in browsers. Stores the SHA-256 of the cookie token only.                                                                                     |
| `api_tokens`   | CLI and MCP tokens. Stores the SHA-256 of the token, its scopes, and its expiry.                                                                     |
| `audit_log`    | Who did what, in which account, from which source (`web`, `api`, `mcp`, `system`). New rows carry `prev_hash` and `hash` (see security.md).          |
| `audit_chains` | The head of each account's audit hash chain: newest row id, hash, and time. Writers lock it.                                                         |

Teams and sharing:

| Table          | Holds                                                                                 |
| -------------- | ------------------------------------------------------------------------------------- |
| `invites`      | One-time links that add a user to an organization. Token stored as SHA-256.           |
| `share_links`  | One-time links that share a group with another organization. Token stored as SHA-256. |
| `group_shares` | A group shared with a receiving account, with `view` or `operate` access.             |
| `teams`        | Extra teams of an organization. They own no servers.                                  |
| `team_members` | Which organization members are in an extra team.                                      |
| `team_groups`  | Server groups an extra team holds, including groups shared in.                        |

Fleet:

| Table                | Holds                                                                                                                      |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `account_keys`       | The account's ed25519 SSH key pair. The private key is sealed with `crypto.Box`.                                           |
| `groups`             | Sets of servers with cleanup and update settings and schedules, plus the last slot each schedule claimed.                  |
| `servers`            | Managed machines: address, pinned host key, enrollment state (`pending` or `ready`), helper version, protected containers. |
| `server_credentials` | A sudo login kept for helper reinstalls, only when the owner chose to keep it. Sealed.                                     |
| `enroll_tokens`      | One-time enroll commands for path A, valid 15 minutes. Token stored as SHA-256.                                            |
| `server_states`      | One row per server: status, reasons, latest snapshot, pending updates, exposure summary, missed polls, host key mismatch.  |
| `metric_samples`     | One row per poll, kept 48 hours.                                                                                           |
| `metric_hourly`      | Hourly averages (disk is the hourly maximum), kept 90 days.                                                                |

Operations:

| Table             | Holds                                                                                                                           |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `runs`            | One maintenance job: kind, trigger, status, options, summary, who requested it.                                                 |
| `run_servers`     | One server's part of a run: status, error, bytes freed, and a JSON detail.                                                      |
| `alert_rules`     | One rule per alert kind per account, with enabled, threshold, and duration.                                                     |
| `alerts`          | Pending, firing, and resolved alerts.                                                                                           |
| `notify_channels` | Where alerts go. The configuration (URLs, tokens, SMTP settings) is sealed.                                                     |
| `audit_sinks`     | Audit export destinations: sealed configuration, delivery cursor, last error, backoff, and the lease of the process delivering. |
| `cert_targets`    | TLS endpoints whose certificate expiry esa checks, with the last result.                                                        |

## Code generation

Run `pnpm generate` at the repository root. Turborepo also runs `generate` before `build`, `lint`, `typecheck`, `test`, and `dev`.

| Source                      | Tool                                                    | Output                                      |
| --------------------------- | ------------------------------------------------------- | ------------------------------------------- |
| `packages/api/openapi.yaml` | `oapi-codegen` (models, std-http-server, strict-server) | `apps/esa/internal/api/api.gen.go`          |
| `packages/api/openapi.yaml` | `oapi-codegen` (models, client)                         | `apps/esa/internal/apiclient/client.gen.go` |
| `packages/api/openapi.yaml` | `openapi-typescript`                                    | `packages/api/src/schema.gen.ts`            |
| `apps/web/src/routes/**`    | TanStack Router `tsr generate`                          | `apps/web/src/routeTree.gen.ts`             |

The Go generators run through `go generate ./...` from `//go:generate` lines in `internal/api/generate.go` and `internal/apiclient/generate.go`. The web app and the MCP server use `createApiClient` from `packages/api/src/index.ts`, an `openapi-fetch` client typed by `schema.gen.ts` that prefixes every path with `/api/v1`. `pnpm lint` in `packages/api` runs `redocly lint` on the contract.

## How runs work

A run is one maintenance job across one or more servers. Runs live in `apps/esa/internal/fleet/runs.go` and `runner.go`.

### Kinds

| Kind      | What each server does                                                     | Order                                                                  |
| --------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `measure` | `esa-helper clean --measure`: reports reclaimable space, changes nothing. | Parallel, 4 servers at a time, 10 minutes each                         |
| `clean`   | `esa-helper clean --apply` with the selected cleanups.                    | Parallel, 4 servers at a time, 10 minutes each                         |
| `update`  | Package upgrade, then an optional reboot.                                 | In batches of the batch size, stops after the failure limit is reached |
| `reboot`  | Reboot and wait for the server to come back.                              | In batches of the batch size, stops after the failure limit is reached |

`update` and `reboot` runs use two group settings, which a request can override for one run:

- Batch size (`batchSize`, 1 to 50, default 1): how many servers are worked on at the same time.
- Failure limit (`maxFailures`, 1 to 1000, default 1): how many failed servers stop the run. 1 stops at the first failure.

The runner takes the run's servers in name order and cuts them into batches of the batch size. The server that hosts the control plane always gets a batch of its own, so the batch before it can be short. The servers of a batch run at the same time, and the next batch starts only when every server in the batch is done. After each batch the runner counts the failed servers so far. When the count reaches the failure limit, it starts no more batches and marks the remaining servers `skipped` with "stopped after <name> failed" (one failure) or "stopped after <n> failed servers". The servers already running in a batch always finish, so a run can end with more failures than the limit. For a group of 200 servers at about 3 minutes each, a batch size of 10 cuts the run from about 10 hours to about 1 hour.

### Starting a run

`StartRun` needs the admin role and the `actions` scope. A run targets a group or a list of servers. All its servers must belong to one owning account, which owns the run; a run that mixes own and shared servers is refused. Options come from the group (cleanups, journal size, update mode, held packages, reboot if required, batch size, failure limit) or from the request. Options in a request replace the group's, except that a batch size or failure limit left out keeps the group's. Without a group the defaults are build cache and VS Code cleanup on, journal off, journal size `200M`, update mode `security`, batch size 1, and failure limit 1. The trigger is `schedule`, `manual`, `api`, or `mcp`.

The run executes in the background. Each server is locked while it is worked on, both in this process and with a PostgreSQL advisory lock held on one connection. A server another run or another control plane process already holds is marked `skipped`; in an update run that does not count as a failure.

### Updates

For each server, in parallel with the rest of its batch, the runner:

1. Calls `upgrade-precheck` (3 minute timeout). Problems fail the server.
2. Reads `status` and stores the failed units and unhealthy containers. A failed read fails the server before the upgrade starts. The group's checks run here too. A blocking failure stops that server before apt starts. A check dials the enrolled address, or asks the helper about one service or container. It does not follow an HTTP redirect.
3. Calls `upgrade-start --run-id <id> --mode security|all [--hold ...]`. The helper starts the upgrade as a transient systemd unit named `esa-upgrade-<run id>`, so it keeps running when the SSH session drops.
4. Polls `upgrade-status` every 10 seconds for up to 2 hours. Connection errors are retried, because the upgrade does not depend on SSH. A host key mismatch fails the server at once.
5. If the upgrade succeeded, the server needs a reboot, and the group has "reboot if required" on, it reboots and waits. A server marked as hosting the control plane is not rebooted here.
6. Reads `status` again. A failed unit that was not already failed, or a rise in unhealthy or restarting containers, fails that server. A status read that fails also fails that server. A problem that was already there does not. The same checks run again. A blocking failure fails that server. The failure limit can then stop the rest of the batch. Servers named as canaries run first, and one failed canary skips the rest even when the failure limit is higher. If the run asks for a watch, the canary checks repeat for that many seconds, up to 10 minutes, before the other servers start. A failure during the watch skips the rest. `GET /runs/{id}/report` lists each server's packages, checks, and skip reason.

### Reboots

`rebootAndWait` reads the boot time and the container list, calls `esa-helper reboot`, then checks `status` every 15 seconds until the boot time is more than 30 seconds later than before, for up to 10 minutes. After 20 more seconds it checks that every container that was running with a restart policy other than `no` is running again. A reboot run reboots one batch at a time, with the same batch size and failure limit as updates. A reboot run with the `schedule` trigger skips a server that hosts the control plane. On a group that requires a plan, a reboot run must come from an approved plan, like a clean or an update. Today the scheduler only starts `clean` and `update` runs.

### Finishing and resuming

When all servers are done, the run gets a summary such as "2 ok, 1 failed, 0 skipped" (plus bytes freed for `clean`) and a status: `succeeded`, `partial` (some servers failed and some succeeded), `failed` (some failed and none succeeded), or `skipped` (nothing failed and nothing succeeded). Any failure fires a `run_failed` alert.

At startup, and every minute after that, `ResumeRuns` looks for runs still marked `running`. A run whose worker still holds the lock is left alone. Upgrades keep running on the servers while the worker is gone, so for an `update` run it asks each server still marked `running` whether that run has an upgrade. If it does, it follows that upgrade until it finishes. If the server says there is no upgrade, the install was never sent, and it starts one. A connection error is not treated as "no upgrade". Failures from before the restart count toward the failure limit. Then it carries on with the queued servers in new batches, or skips them if the limit is reached. Any other kind is finished at once, with its unfinished servers marked failed with "interrupted: the worker that started this run is gone". At shutdown the control plane waits up to 20 seconds for background work.

## The watch check

The watch check looks for the signs of a break-in. It exists because of an intrusion in December 2026: a Portainer agent was published to every address with no shared secret, a scanner claimed it 15 seconds after a reboot, started a privileged container with the host disk mounted, added an SSH key to root, logged in, and installed a remote-control agent as a systemd unit. Each step left something a read-only check can see.

`maybeWatch` in `apps/esa/internal/fleet/watch.go` calls the helper's `watch` action every 5 minutes for each server, at most 256 servers per poll cycle. It also runs at once, outside that cap, when the boot time in a status report moves by more than 30 seconds. `applyWatch` stores the result in `server_watches` and applies four rules:

| What it sees                                                                                                                                                                                                                                       | Rule              | How it reports                                                                                                                                                                                                                                                                                                                    |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The Docker API on TCP port 2375, a Portainer agent published without `AGENT_SECRET`, a database or cache on an address that is not private                                                                                                         | `risky_service`   | A standing alert. It is reported even when it was there at the first check, and resolves when a complete check no longer sees it. `dockerd` on another TCP port is a warning, and the swarm ports 2377 and 7946 are not reported.                                                                                                 |
| A container that can reach the host: privileged, host PID namespace or network, a root-level capability, a host disk as a device, a bind mount of `/`, `/etc`, `/root`, a home directory, `/usr/bin`, the Docker or containerd socket, and similar | `risky_container` | One notice per new container. A container is known by its compose service, its swarm service, or else its image, together with its settings. The name is left out because Docker makes one up for every run. A changed setting is a new container. Stopped containers count, because one that ran once has already done its work. |
| An SSH login with a key in none of that login's key files, a login with a key first seen in the last 72 hours, root logging in without a key                                                                                                       | `unknown_login`   | One notice per login and key. The same key from a new address opens a reviewed notice again. It cannot be snoozed or accepted.                                                                                                                                                                                                    |
| A new or changed systemd unit, enable link, cron file, `/etc/rc.local`, `/etc/ld.so.preload`, a script in `/etc/profile.d` or `/etc/update-motd.d`, or program in `/usr/local/bin` and `/usr/local/sbin`                                           | `startup_item`    | One notice per path. Changes made while an esa update run works on the server open a notice without a notification.                                                                                                                                                                                                               |

Rules for the check itself:

- The first complete read of containers, keys, and startup files sets the baseline and sends nothing. A partial read never becomes a baseline.
- A part the helper could not read is a named gap. A gap opens nothing new for that part and resolves nothing. With a container or socket gap, the stored findings are the ones from the last complete read.
- A check that gets no answer keeps the last findings, adds a `last check` gap, and clears the flags that say the lists are complete. One check runs per server at a time, so an older report is not saved over a newer one.
- When the alert rules cannot be read, nothing is judged and nothing becomes the baseline.
- When the server's clock goes back past the login cursor, the cursor starts over and every login returned is judged again. A login that already has a notice does not open another.
- A key login whose key is in no file waits for the first access report, and the journal is read again from that login.
- The helper spends at most 25 seconds describing containers. The rest are reported as not inspected, which is a container gap.
- A summary with no report for 30 minutes is stale, and an old helper is not ready. Neither resolves a finding, and neither is shown as clean.
- A key login is judged only when that login's key files were read. One broken key file hides its owner only, and the journal is read again from that login next time, up to 24 hours back. Root logging in without a key needs no key file and is always judged.
- "In none of the key files" is claimed only when the last access report read every key source. With a custom `AuthorizedKeysFile`, an `AuthorizedKeysCommand`, or SSH certificates, that rule stays silent. A certificate login is never judged.
- When the watch sees a key or a public socket that the last exposure report did not have, the full exposure report runs at once instead of within the hour, at most every 30 minutes per server. The `new_key` and `new_port` notices still come from that report.
- One report holds at most 500 logins. With more, the helper returns the oldest and says the list was cut, and the next check passes `--logins-after` so the helper starts from the last one returned. The flag is sent only to a helper that lists `watch-logins-after`.
- A key that was new and is gone again keeps its first-seen time for 72 hours, so a key added, used, and removed between two checks is still reported as a recent key.
- An agent without `AGENT_SECRET` has its own notice subject, so accepting the warning for an agent with a secret does not cover one that later loses it.
- esa's own logins are skipped by the account key's fingerprint.

The same report covers compose files. The helper reads the files that running projects were started from, which Docker records in a container label, and the compose files it finds in `/opt`, `/srv`, `/root`, `/docker`, `/data` and each home directory, one level deep. It reads at most 100 files of up to 1 MiB each and returns only what is risky: the file, the service, a code, and a path, port, capability, or variable name. It never returns a value. The helper runs as root, so it reads a compose file only when the file and every directory above it belong to users who can already act as root, the same check `compose-update` uses. A file a plain user owns is skipped, and for a running project that is a gap. So is a scan that stops at its limit of 2,000 directories. `composeFindings` in `watch_rules.go` grades them:

| In the compose file                                                                                                                                                                                                         | Severity                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `privileged: true`, `pid: host`, a root-level capability, a host disk as a device, a writable bind mount of a sensitive host path, a Portainer agent published without `AGENT_SECRET`                                       | Critical. Opens a `risky_service` alert, including when it was there at the first check. |
| The Docker or containerd socket mounted, a read-only bind mount of a sensitive path, `network_mode: host`, a database or cache published without a private address in front of the port, a secret value written in the file | Warning. Shown on the server's security tab only.                                        |

A warning sends no alert because nearly every compose file has one. A compose finding never blocks a reboot: the running service has its own finding, and that one does. A file of a running project that cannot be read or parsed is a `compose files` gap, and the last complete list stays. The check does not follow `extends` or `include`, does not read env files, and skips a port or path that depends on a `${VARIABLE}`.

`rebootBlockers` reads the open critical `risky_service` and `defence` alerts of a server. A reboot run fails that server with the reason, and an update run leaves it without the reboot. An alert still inside its firing delay blocks as well: the delay is about when to notify. Its notice opens when the finding is first seen, so it can be accepted before the notification goes out. When the alerts cannot be read, the reboot is refused too. An acceptance that has run out no longer counts, even before anything has reopened the notice. A person can accept the notice as a risk, for example when a cloud firewall closes the port, and the reboot then goes ahead.

The helper also compares the Docker socket each running container has mounted with the one the host has now, by device and inode, through the container's root under `/proc`. Links on the way are followed inside that root, so an image where `/var/run` points to `/run` is read correctly and a link cannot point the helper at a host path. When the comparison cannot be made, the last answer stays. Docker makes a new socket when it is upgraded or restarted by its package, and a container that mounted the old one keeps running and can no longer reach Docker. That is a `stale-socket` finding of the `defence` kind (see [the defences check](#the-defences-check)).

With `--events-since`, the helper reads Docker's own event log for containers that were created after that time and are no longer listed. The control plane asks from one check before the last read, so a container that was listed last time and is gone now is still found. The first read sets the baseline. After that, the first short-lived container from an image that is not also running opens one `risky_container` notice with the subject `gone <image>`. A container started from a bare image ID is left out, because the older image builder makes one for every build step. This is partial evidence: the event log names the image and not what the container could reach, Docker keeps only its most recent events, and it forgets them when it restarts. An empty result proves nothing. A read that hits a limit (5000 events, 4 MiB, or 500 short-lived containers) is a `container events` gap, and the next check reads from the same point. A helper too old to compare sockets leaves the stored stale sockets as they are.

What the check does not do: it polls, so a container started with `--rm` that exits within the interval is seen only through Docker's event log, by image name. It reads bind addresses, not what a cloud firewall lets through. It does not see a named volume that is a bind mount in disguise, and it does not track `/usr/lib/systemd/system`, which package updates rewrite all the time. A package update that changes a tracked file outside an esa update run sends a notice. It does not watch outbound connections or which files a session reads. It changes nothing on the server. After someone has root on a server, they can change what the helper reports, so the first signals are the ones to act on.

## The defences check

The defences check looks for protection that looks fine and is not working. `maybeDefences` in `apps/esa/internal/fleet/defences.go` calls the helper's `defences` action once an hour for each server, within the same per-cycle budget as the exposure report. The helper only reads, and the programs it runs are listings and dry runs. The result is stored in `server_watches.defences` and shown with the watch check by `GET /api/v1/servers/{serverId}/watch`.

| Finding code                                           | What it means                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `loose-key`                                            | An authorized key has `restrict`, `permitopen`, `no-pty`, or another limiting option and no `command=`. It can still run any command. A key with only `from=`, or with no options, is not a finding. Neither is a key of a login whose shell is `git-shell`, `rssh`, or `scponly`. When `sshd_config` has a `ForceCommand` anywhere, no key is reported, because esa does not work out which logins it covers. |
| `firewall-wont-load`                                   | A saved rules file (`/etc/iptables/rules.v4`, `rules.v6`, `/etc/sysconfig/iptables`, `ip6tables`, `/etc/nftables.conf`) fails `iptables-restore --test` or `nft -c -f`. Only a parse error counts: a line number from `iptables-restore`, or a syntax error from `nft`. A held lock, a missing kernel module, or IPv6 turned off is a gap. The next boot comes up without those rules. Critical.               |
| `firewall-drift`                                       | The `INPUT` rules in a saved iptables file differ from the live ones. Rules that fail2ban, CrowdSec, Docker, ufw, and similar tools add at run time are left out. Only counts are reported.                                                                                                                                                                                                                    |
| `detector-blind`                                       | CrowdSec has run for an hour and has read no log line, or none from one of its sources. Its age comes from the start time in `/proc/<pid>/stat`. Before the hour is up, or when the age is unknown, it is a `crowdsec` gap.                                                                                                                                                                                    |
| `bouncer-missing`, `bouncer-stale`, `bouncer-unhooked` | CrowdSec has no bouncer, none that has asked for decisions in 15 minutes (one idle leftover registration next to a working bouncer is not a finding), or a firewall bouncer with a rule in `INPUT` and none in `DOCKER-USER` or `FORWARD` on a server that runs containers.                                                                                                                                    |
| `detector-no-jails`                                    | fail2ban runs with no jail.                                                                                                                                                                                                                                                                                                                                                                                    |
| `package-no-source`                                    | Installed packages that no package source can upgrade (`apt list --installed` marks them `local`, `dnf list extras`). Older kernel packages are left out: every server keeps one or two the archive has dropped. One finding names up to 8 of them.                                                                                                                                                            |
| `source-old-release`                                   | An apt source names another Ubuntu or Debian release than the one installed.                                                                                                                                                                                                                                                                                                                                   |
| `logrotate-error`                                      | `logrotate -d`, its dry run, reports an error. Only the kind of error is reported.                                                                                                                                                                                                                                                                                                                             |
| `self-ban`                                             | CrowdSec or fail2ban has banned the address esa connects from, or another server of the account that is enrolled by IP address. Added by the control plane from the helper's ban list. The list itself is not stored.                                                                                                                                                                                          |
| `kex-no-post-quantum`                                  | sshd accepts no post-quantum key exchange method (`mlkem…` or `sntrup…`). Judged by the control plane from the `kexalgorithms` line of `sshd -T`, which the helper reports.                                                                                                                                                                                                                                    |
| `kex-classical`                                        | sshd has a post-quantum method and still accepts older ones other than `curve25519-sha256`, so a client that prefers one of them gets a session that is not post-quantum. `curve25519-sha256` is not reported: it is the fallback for clients with nothing post-quantum.                                                                                                                                       |
| `stale-socket`                                         | From the watch check, see above.                                                                                                                                                                                                                                                                                                                                                                               |

Each finding opens a `defence` alert, and its notice opens at once so a person can accept it as a risk. The rule is the switch for all of it: an admin who turns the `defence` or `risky_service` rule off also turns off its reboot block, the same as for the watch check. `firewall-wont-load` is critical and blocks a reboot the same way a critical risky service does.

The helper also asks each running Portainer container, on the port it publishes and on `127.0.0.1` only, whether an administrator exists (`GET /api/users/admin/check`). A Portainer with none is an unclaimed setup page: whoever opens it first becomes its administrator. A 404 counts only when the same port also answers Portainer's status path, so another web server on that port is not mistaken for it. Only ports published on every address or on loopback are asked. A Portainer published only on another address cannot be asked from loopback, so it is a `setup pages` gap. A Portainer that is not published has nothing to claim and is skipped. Portainer closes its setup page a few minutes after it starts and opens it again at the next restart, so the finding means "now or after its next restart". It opens a critical `risky_service` alert with the subject `unclaimed portainer <container>`, and it blocks a reboot.

Rules that keep it honest:

- A tool that is not installed has no finding and is not listed in `checked`. When `systemctl is-active` gives no answer of its own for CrowdSec or fail2ban, that detector and the ban lists are a gap, not "not running".
- The address esa connects from comes from sshd: `ssh-dispatch` reads `SSH_CONNECTION` and passes it to `defences` as `--caller`, dropping anything the client sent after the action. sudo starts the helper with `PATH` only, so the variable itself does not reach it.
- Output the helper cannot parse is a gap, never a finding and never a clean result. The gaps are `key options`, `saved firewall rules`, `crowdsec`, `fail2ban`, `ban lists`, `package sources`, and `setup pages`.
- A part with a gap keeps the findings of the last report that could read it, and adds what this report did see. A failed check, an unreachable server, and a stored summary that cannot be loaded keep everything. Only a report that read a part and no longer saw the finding resolves it.
- The check has its own 4 minute limit and runs in the background, outside the poll worker, so a slow one does not hold up the poll cycle. When it stores a report it evaluates that server's alerts itself. The try is recorded before the call, so a slow server is asked once an hour and not once a minute. The helper gives the whole report 150 seconds, and a part that runs out of time is a gap. A report holds at most 200 findings, and a part whose finding did not fit is a gap too. Alert evaluation runs one at a time per server, so the poll and this check cannot both open the same alert. An apt source stanza with `Enabled: no` is not read. One check runs per server at a time.
- esa changes nothing on the server for any of these. It does not reload firewall rules, restart a detector, lift a ban, or recreate a container.

Limits: the formats of `cscli metrics`, `cscli bouncers list`, `cscli decisions list`, `fail2ban-client banned`, and `dnf list extras` are read as documented and have not been checked against a real installation. CrowdSec before 1.6 prints its metrics in another form, fail2ban 0.11.1 and older has no `banned` command, and dnf 5 has no `list extras`: each is a standing gap on such a server, not a wrong answer. The drift check compares rule text, so a hand-written rules file that spells a rule differently than `iptables-save` shows as drift. A firewall bouncer on a server without `iptables-save` is a standing `crowdsec` gap. A ban on a range is not matched against your addresses. A server enrolled by name is not looked up for the self-ban check. Only Portainer's setup page is known. The drift check covers the IPv4 `INPUT` chain of iptables files, not nftables.

## Alerts and notifications

Alert logic lives in `apps/esa/internal/fleet/alerts.go` and `alerts_manage.go`. Every account gets one rule per kind on first use:

| Kind              | Condition                                                                                                                                                                                                                                                                                                                             | Default threshold | Default duration | Severity                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- | ---------------- | ----------------------------------------------------------------------------------------------- |
| `disk`            | A filesystem is at or over the threshold                                                                                                                                                                                                                                                                                              | 85%               | 0                | critical at 95%, else warning                                                                   |
| `inode`           | Inode use on a filesystem                                                                                                                                                                                                                                                                                                             | 85%               | 0                | critical at 95%, else warning                                                                   |
| `memory`          | Memory use                                                                                                                                                                                                                                                                                                                            | 90%               | 10 minutes       | critical at 97%, else warning                                                                   |
| `cpu`             | CPU use of the whole server. The message names the process that used the most CPU in the one-second sample, its parent, and how long it has run.                                                                                                                                                                                      | 90%               | 10 minutes       | critical at 99%, else warning                                                                   |
| `unreachable`     | The server is `unreachable`                                                                                                                                                                                                                                                                                                           |                   | 3 minutes        | critical                                                                                        |
| `failed_unit`     | A systemd unit failed                                                                                                                                                                                                                                                                                                                 |                   | 0                | warning                                                                                         |
| `container`       | Containers are unhealthy or restarting                                                                                                                                                                                                                                                                                                |                   | 5 minutes        | warning                                                                                         |
| `reboot_required` | The server needs a reboot                                                                                                                                                                                                                                                                                                             |                   | 7 days           | info                                                                                            |
| `cert_expiry`     | A certificate expires within the threshold, or its check failed                                                                                                                                                                                                                                                                       | 14 days           | 0                | critical at 3 days, else warning                                                                |
| `run_failed`      | A run had a failed server                                                                                                                                                                                                                                                                                                             |                   | 0                | warning                                                                                         |
| `host_key`        | The server presented a different host key                                                                                                                                                                                                                                                                                             |                   | 0                | critical                                                                                        |
| `exposure`        | Password login, empty passwords, root password login, no firewall, an extra uid 0 account, or `NOPASSWD ALL`. Off until an admin enables it.                                                                                                                                                                                          |                   | 0                | warning, or critical for empty passwords and extra uid 0                                        |
| `new_port`        | A socket bound to every interface that was not in the previous exposure report. Reachability is not verified. The first report only sets the baseline.                                                                                                                                                                                |                   | 0                | warning, one notice                                                                             |
| `new_key`         | An SSH key fingerprint that was not in the previous access report. The first report only sets the baseline.                                                                                                                                                                                                                           |                   | 0                | warning, one notice                                                                             |
| `security_update` | A security package has been pending for at least the threshold                                                                                                                                                                                                                                                                        | 7 days            | 0                | warning, critical at 30 days                                                                    |
| `risky_service`   | From the watch check: the Docker API on TCP, a Portainer agent published without `AGENT_SECRET`, or a database or cache on an address that is not private. Goes by the bind address. Resolves when a complete check no longer sees it. Also a Portainer setup page nobody has claimed, from the defences check.                       |                   | 0                | critical for the Docker API, an agent with no secret, and an unclaimed setup page, else warning |
| `risky_container` | From the watch check: a container that is privileged, shares the host PID namespace or network, adds a root-level capability, or bind-mounts a sensitive host path, and was not in the previous complete list. Also the first short-lived container from an image, seen in Docker's event log. The first list only sets the baseline. |                   | 0                | critical or warning, one notice                                                                 |
| `unknown_login`   | From the watch check: an SSH login with a key that is in none of that login's key files, a login with a key first seen in the last 72 hours, or root logging in without a key.                                                                                                                                                        |                   | 0                | critical, one notice                                                                            |
| `startup_item`    | From the watch check: a new or changed systemd unit, enable link, cron file, or program in `/usr/local/bin` or `/usr/local/sbin`. The first list only sets the baseline.                                                                                                                                                              |                   | 0                | warning, one notice                                                                             |
| `defence`         | From the defences check and the watch check: protection that looks fine and is not working. See [the defences check](#the-defences-check). Resolves when a report that read that part no longer sees it.                                                                                                                              |                   | 0                | critical for saved firewall rules that will not load, else warning                              |

After each poll, `evaluateAlerts` compares the server's current conditions with its open alerts. A new condition opens a pending alert. A pending alert fires once its condition has lasted the rule's duration; a duration of 0 fires at once. An alert whose condition is gone resolves. A host key mismatch or an unreachable server suppresses the other server alerts. Certificate alerts are evaluated by the certificate job and belong to the account rather than a server. A `run_failed` alert is a one-off: it is stored already resolved and only sends a notification.

Firing and resolving (of an alert that had fired) both send a message to every enabled channel of the account. `enqueueNotify` writes a delivery row first, then asks a worker to send it. A full worker queue leaves the row queued. `DrainDeliveries` sends queued rows, retries one left in sending, and marks a delivery dead after five failures. The claim is the row's state: a second process that finds it already sending or sent does not send it again. A maintenance window skips ordinary notices for that server, its group, or the whole space. Host key changes, new SSH keys, known-exploited advisories, changes from an approved access baseline, SSH logins to check, and new containers that can reach the host are still sent. The "test" button sends right away instead.

`apps/esa/internal/notify` supports these channel kinds:

| Kind      | Delivery                                                                                                                                  |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `ntfy`    | POST to the topic URL with `Title`, `Priority` (urgent, high, default, or low when resolved), and `Click` headers. Optional access token. |
| `webhook` | POST of a JSON body. With a secret, the body is signed with HMAC-SHA256 in `X-Esa-Signature: sha256=<hex>`.                               |
| `discord` | POST to a Discord webhook URL.                                                                                                            |
| `slack`   | POST to a Slack webhook URL.                                                                                                              |
| `email`   | SMTP to one or more recipients.                                                                                                           |

All channel connections go through `netguard`, the same address policy as SSH. A failed delivery stores only an error category on the channel, because every member can see it; the detail goes to the log. Only owners can create channels, since the configuration holds credentials.

## Outbound transport

SSH remains the default. An outbound-only server instead gets a server-bound credential and polls `/api/v1/agent/poll` over HTTPS. PostgreSQL stores the encrypted, expiring command queue, so any control plane can receive a poll or result. `remote.Pool.Call` decodes the same helper envelope for either transport. The fleet service still checks user permissions before queueing work; a machine credential grants no user API access. Claimed tasks are never redelivered automatically. See [outbound-agent.md](outbound-agent.md).
