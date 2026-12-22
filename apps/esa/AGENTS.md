# AGENTS.md: apps/esa

This Go module builds the control plane (`esa serve`), the `esa` CLI, `esa-helper`, and `esa-agent`. HTTP handlers are thin. The `fleet` package holds every permission check, account boundary, and audit entry. The helper is the only code that changes a host. Read this file before you change anything here, and follow the rules exactly.

## Layout

- `cmd/esa`: entry point for `esa serve` and the CLI. Calls `cli.Execute`.
- `cmd/esa-helper`: entry point for the helper. Parses flags, maps actions to `hostops`, prints one envelope. `dispatch.go` is the SSH forced command.
- `internal/api`: serves `/api/v1`. `Handlers` implements the generated `StrictServerInterface` on top of `fleet`. `api.gen.go` is generated.
- `internal/apiclient`: typed API client for the CLI. `client.gen.go` is generated.
- `internal/auth`: password, OIDC, and dev sign-in, the two-factor code step, sessions, bearer tokens, rate limiter. Turns requests into `fleet.Actor`.
- `internal/cli`: the cobra command tree: `serve`, `healthcheck`, `login`, `logout`, `status`, `servers`, `groups`, `runs`, `alerts`.
- `internal/config`: reads and validates `ESA_*` environment variables.
- `internal/crypto`: AES-256-GCM for secrets at rest, keyed by `ESA_MASTER_KEY`, with key rotation.
- `internal/fleet`: the service layer. Accounts, teams, sharing, servers, groups, runs, schedules, alerts, certificates, tokens, audit.
- `internal/hostops`: code that runs inside `esa-helper` on managed servers. Fixed programs with typed arguments, no shell.
- `internal/hostops/proto`: JSON messages between control plane and helper. No dependencies, imported by both sides.
- `internal/netguard`: decides which addresses esa may connect to (SSH hosts, certificate checks, notification endpoints).
- `internal/notify`: sends alerts to ntfy, webhooks (generic, Discord, Slack), and email.
- `internal/password`: argon2id hashing.
- `internal/remote`: SSH to managed servers with a pinned host key, helper install, connection pool.
- `internal/server`: wires store, fleet, auth, API, and background jobs behind one HTTP server.
- `internal/totp`: RFC 6238 one-time codes for two-factor sign-in.
- `internal/store`: PostgreSQL through GORM. Models, migrations, queries. Only `fleet` and `auth` use it.
- `internal/version`: version and commit, set with `-ldflags`.

## Permissions

- Every exported fleet operation takes an `Actor` as its first argument after `ctx`.
- Check permission first: `if err := a.can(role, scope); err != nil { return ..., err }`. `can` checks the role and the token scope together. Browser sessions have `Scopes == nil`, which means no scope limit.
- `a.Role` is the organization role. For anything group- or server-scoped (runs, host actions, logs, update checks, group settings), use the effective role from `s.roleOn(ctx, a, groupID)` in `fleet/roles.go` and check it with `canAct(a, role, min, scope)`. A viewer is admin of the groups their teams hold. Check the scope first with `a.hasScope`, then load the row, then check the role on its group. In a loop, use one `s.roles(a)` so the team groups load once.
- Organization-level work stays on `a.can` with the organization role: adding, changing, moving, and deleting servers, host keys, helper reinstall, enrollment, creating and deleting groups, sharing, alert rules, channels, certificates, members, teams, and `admin` tokens.
- Pick the least role and scope that fit: `RoleViewer`/`ScopeRead` for reads, `RoleAdmin`/`ScopeLogs` for logs, `RoleAdmin`/`ScopeActions` for runs and host actions, `RoleAdmin`/`ScopeAdmin` for configuration. Owner-only work uses `RoleOwner`.
- Return `ErrForbidden`, `ErrNotFound`, `invalid(field, ...)`, `ConflictError`, or `UnavailableError`. `api/handlers.go` maps them to HTTP codes. Do not write HTTP responses from `fleet`.
- Never trust an id from the request on its own. Load the row through one of the helpers below.

## Account boundaries

- Start every read of an account-owned table from `s.scoped(ctx, a)` or from a visibility helper in `fleet/sharing.go`: `visibleServers`, `visibleGroups`, `visibleRuns`, `loadVisibleServer`, `loadVisibleGroup`.
- Do not write new visibility SQL. The fragments in `sharing.go` are the only place that decides what a share exposes.
- For an action on a server the actor may see through a share, use `operableServer` or `s.canOperateServer`. Both use the effective role on the server's group. A `view` share never acts. An `operate` share needs admin on the group (capped at admin) plus the scope.
- Keep owner-only writes on `s.scoped` or `loadServer`, so shared rows are not found. This covers server settings, delete, host key, helper reinstall, enrollment, group settings, and assigning a server to a group.
- A run's servers must all belong to one owning account. Never mix own and shared servers in one run.
- Add a test to `isolation_test.go` or `sharing_test.go` when you add a read or write path.

## Audit

- Write an audit entry for every change: `s.audit(ctx, q, a, "thing.verb", target, detail)`.
- When the change lands in another account through a share, use `s.auditOn(ctx, q, a, ownerID, ...)`. It writes to the owner and keeps a copy in the actor's account.
- Inside a transaction, pass its `*store.Queries` so the entry commits with the change. `store.InTx` adds the entries to the account's hash chain just before the commit.
- Write audit rows only through `s.audit` and `s.auditOn` (`store.InsertAudit`). A row inserted any other way is not in the hash chain and `VerifyAudit` reports it.
- Keep `detail` small and free of secrets.

## Secrets

- Never log secrets, tokens, passwords, private keys, or full request bodies.
- Log paths through `api.RedactPath`. Enroll tokens sit in URL paths, and so do invite and share tokens of links issued before they moved to the URL fragment. New invite and share links send the token in a request body.
- Store tokens and link secrets as hashes (`randomToken`, `hashToken`). Store credentials sealed with `crypto`.
- Never return a saved password or private key from the API.

## API contract

- `internal/api/api.gen.go` and `internal/apiclient/client.gen.go` come from `packages/api/openapi.yaml`. Do not edit them.
- Change the contract in `openapi.yaml`, then run `pnpm generate` at the repo root (or `go generate ./...` here).
- `var _ StrictServerInterface = (*Handlers)(nil)` in `api/handlers.go` must keep compiling. Add the new handler method when you add an operation.
- CI fails when the generated files differ from a fresh `go generate`. Commit them.

## Schema

- Models live in `internal/store/models.go`, `models_fleet.go`, `models_ops.go`, and `models_teams.go`.
- Add new models to `Models()` in `models.go`.
- `AutoMigrate` runs on start and only adds tables, columns, indexes, and constraints. It never drops or renames.
- Put drops, renames, and data fixes in `postMigrate` in `store/migrate.go` as SQL. Each step must be safe to run on every start. Do not add a conversion for data that never shipped.

## Host changes

- Change a managed host only through an `esa-helper` action backed by `hostops`. The control plane never runs ad hoc commands over SSH.
- A new action needs: a case in `run` and the `usage` text in `cmd/esa-helper/main.go`, a timeout in `timeoutFor` if it is slow, a `hostops` method, and types in `hostops/proto`.
- Run programs through `Host.Run` with fixed names and typed, validated arguments. No shell, no free text in arguments. The helper sets `PATH` to `hostops.SafePath`.
- Return `RefusedError` for safety refusals, `BadRequestError` for bad input, `BusyError` when work is in progress.
- `proto.Version` is the helper protocol version, reported by `esa-helper version`. The control plane refuses a mismatched protocol and actions the helper did not advertise. Compatible older releases remain supported by protocol, capabilities, and report revision, without a fixed release count. Bump it only for incompatible changes.
- `ssh-dispatch` accepts only `sudo -n /usr/local/lib/esa/esa-helper <action> ...`. Do not widen it.

### Safety rules

These are enforced in `hostops` and pinned by `hostops/safety_test.go`. Do not weaken them, and add a test when you add an action that touches the same area.

- Cleanups never prune images, volumes, containers, networks, or the whole system. No `docker system prune`, no `image prune`, no `--volumes`.
- Build cache prune never uses `all=true`, and is skipped while a build runs.
- Cleanups never restart, stop, or kill Docker or containers.
- VS Code cleanup keeps the newest copy and any copy a running process uses, keeps staging folders younger than an hour, never follows symlinks, and checks every directory is owned by the home's owner.
- Protected units can be started and restarted but never stopped: `esa-agent`, `ssh`, `sshd`, `docker`, `containerd`, `systemd-journald`, `systemd-logind`, `dbus`, `systemd-resolved`.
- Network and firewall units (`networking`, `systemd-networkd`, `NetworkManager`, `ufw`, `nftables`, `iptables`, `ip6tables`, `netfilter-persistent`, `firewalld`) are never started, stopped, or restarted.
- Power, reboot, suspend, rescue, and emergency units are never started or restarted.
- Unit names must match `unitNameRe` (`.service` only). Reject anything with shell syntax.
- The three rules above apply to every alias of a unit, not only the name given. `ServiceAction` resolves names with `systemctl show` and refuses when any of them is listed. Do not add a path that compares only the typed name.
- `upgrade-exec` runs only inside the unit that `upgrade-start` creates. `DispatchArgs` refuses it over SSH.
- Files that users choose the location of (`authorized_keys`, compose files) are read inside a confined root (`os.OpenRoot`) or checked for owner and mode first. Do not follow a path a user controls as root.
- Agent commands are signed by the control plane and checked by the agent against its pin (`proto.AgentCommandMessage`). Change the signed fields on both sides together.
- Template instances (`name@instance`) are started or restarted only when systemd already has them loaded.
- Protected containers (default prefixes `traefik`, `authentik`, `portainer`, `crowdsec`, or the server's own list) need `--confirm <exact name>` for actions and updates. Compose project and service names count as names.
- `container-update` refuses containers not managed by docker compose.
- `authorized_keys` reading skips FIFOs and symlinks.
- `set-control-key` writes only `proto.ControlKeyFile`. It takes one or two keys, each the base64 data of an ssh-ed25519 key checked for its wire format, and builds every line with `proto.ControlKeyLine`, so the forced command, `restrict`, and the comment never come from input. It refuses a home, `.ssh`, or key file that is a link, not owned by root, or writable by group or others, and writes through a temporary file in the same directory with `O_EXCL`, fsync, and rename. The outbound agent refuses it.
- `watch` only reads. It returns fingerprints, paths, and SHA-256 sums, never key material or file contents. It reads a container's environment only to say whether each name in `proto.WatchedEnv` is set, and drops the values. From a compose file it returns the risky settings of a service and the names of variables that hold secrets, never a value or a line of the file. It does not follow links, and it names every part it could not read in `gaps`. Do not add an action that removes a key, stops a container, or blocks an address in response to a finding.
- `defences` only reads. Every program it runs is a listing or a dry run (`iptables-restore --test`, `nft -c -f`, `logrotate -d`, `cscli ... list`, `fail2ban-client status`, `sshd -T`). It asks a known app on the port its container publishes, on `127.0.0.1` only: one GET to a fixed path for the setup state, and when that answers 404, up to two more GETs to fixed paths that only confirm the app is what it seems. No body is sent and none is read. It returns paths, fingerprints, package names, counts, key exchange method names, and banned addresses, never key material, rule text, or log lines: from a failed rules test only the line number leaves the server. Output it cannot parse is a gap, not a finding, and so is a unit state `systemctl` did not answer. `ssh-dispatch` sets its `--caller` from `SSH_CONNECTION` and drops any other argument the client sent for this action. Do not add an action that reloads rules, restarts a detector, lifts a ban, or claims a setup page in response to a finding.
- `/etc/shadow` is read only to classify a password as locked, empty, or set. The hash is not returned, logged, or stored.
- An authorized key's `command=` text is not returned. `from=` is. fail2ban jail names are checked before they are passed to `fail2ban-client`. CrowdSec decision addresses are counted and not returned by `security`. `defences` returns banned addresses so the control plane can match them with its own, and the control plane does not store them.
- Sudoers reads are regular files under `/etc/sudoers` and `/etc/sudoers.d` only. No symlink, no FIFO, size capped, and `#include` paths outside that directory are not followed.
- A server whose host key changed gets no work until someone accepts the new key.
- Reboot runs started by a schedule skip the server that hosts the control plane. The reboot after an update always skips it.
- A reboot run, and the reboot after an update, skips a server with an open critical `risky_service` finding (`rebootBlockers`). Only a fix, or a person accepting the notice as a risk, lets it through.
- A reboot run that comes through MCP is refused in `prepareRun`, also from an approved plan and when the account allows changes through MCP.

## Tests

- Database tests need `ESA_TEST_DATABASE_URL` pointing at a disposable PostgreSQL database. Without it they skip.
- The fleet tests drop and recreate the `public` schema. The auth tests use their own `esa_auth_test` schema. Never point the variable at a database you care about.
- Run with `-p 1` locally so packages do not wipe each other's schema.
- `pnpm --filter @esa/esa test` loads the repo's `.env` before `go test`.

## Commands

Run from `apps/esa`:

```sh
go build ./...
go vet ./...
gofmt -l .                      # must print nothing
go test -p 1 -count=1 ./...     # with ESA_TEST_DATABASE_URL set
go generate ./...               # after openapi.yaml changes
```

From the repo root:

```sh
pnpm --filter @esa/esa build    # bin/esa plus bin/esa-helper-linux-{amd64,arm64}
pnpm --filter @esa/esa dev      # helpers, then esa serve with ../../.env
pnpm generate                   # Go and TypeScript code from openapi.yaml
```

## Outbound and RPM safety

- `cmd/esa-agent` polls HTTPS and invokes only `/usr/bin/sudo -n /usr/local/lib/esa/esa-helper` with direct argv. Never accept a program path, shell, redirect, or arbitrary environment from the network.
- Agent credentials identify one server and generation. Claims and result writes lock that credential; rotation cancels pending tasks. Never redeliver claimed tasks. Keep payloads sealed and erase them after consumption. Revocation never falls back to SSH.
- Outbound upgrades require `upgrade-idempotent`. The agent cannot call internal `upgrade-exec` or uninstall itself. Bootstrap remains an explicit root operation.
- Rocky Linux 9 DNF transactions must inspect and commit the same resolved transaction. Refuse unapproved dependencies, erasures, kernel removal, missing advisory metadata, versionlocks, unavailable repositories, and untrusted signing keys. Never auto-import a key, prune a kernel, or treat a failed reboot check as no reboot needed.

- APT upgrades suppress the automatic needrestart hook. The separate scan uses fixed batch and list-only arguments and reports systemd service names in the run log. It must never restart services.
