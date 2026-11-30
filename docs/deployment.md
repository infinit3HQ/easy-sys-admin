# Deployment

easy-sys-admin runs on one Docker host behind Traefik, using `deploy/compose.yaml`. The stack has three containers: PostgreSQL, the Go control plane, and the web server. No ports are published. Traefik reaches the web container over its Docker network, and one hostname serves the board, the API (`/api/v1`), sign-in (`/auth`), MCP (`/mcp`), and the enroll scripts (`/enroll`). This page covers a deployment by hand, a deployment with GitHub Actions on a self-hosted runner, upgrades, backups, health checks, monitoring, and rollbacks. The examples use `esa.example.com`. Every setting is described in [configuration.md](configuration.md).

## How the stack is wired

| Container  | Networks                    | Role                                                                                                                                                             |
| ---------- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `postgres` | `database`                  | PostgreSQL 18. Data lives in the named volume `postgres`. The `database` network is internal, so the container has no outside access.                            |
| `esa`      | `internal`, `database`      | The control plane on port 8080. It is the only container that talks to PostgreSQL. It needs normal outbound access to reach managed servers over SSH.            |
| `web`      | `internal`, the Traefik one | The web server on port 3000. Traefik routes the hostname to it. It serves the board and `/mcp`, and proxies `/api`, `/auth`, and `/enroll` to `http://esa:8080`. |

Compose starts the containers in order. The control plane waits for PostgreSQL to pass `pg_isready`, and the web server waits for the control plane to pass its health check.

## Deploy with docker compose

You need a Linux host with Docker Engine and the Compose plugin, and a DNS record for your hostname that points at the host.

1. Run Traefik on the host with the Docker provider. It needs an entrypoint with TLS (the compose file assumes `websecure`) and a certificate resolver (it assumes `cloudflare`). Attach Traefik to an external Docker network, by default `proxy`:

   ```sh
   docker network create proxy
   ```

   If your names differ, set `TRAEFIK_NETWORK`, `TRAEFIK_ENTRYPOINT`, and `TRAEFIK_CERT_RESOLVER` in step 4.

2. Clone the repository on the host.

3. Create the env file and make it readable only by you:

   ```sh
   cp deploy/.env.example deploy/.env
   chmod 600 deploy/.env
   ```

4. Fill in `deploy/.env`:
   - `ESA_HOST=esa.example.com`
   - `ESA_PUBLIC_URL=https://esa.example.com`
   - `ESA_MASTER_KEY`, from `openssl rand -base64 32`. Store a copy outside the host. Without it, stored server logins and channel credentials cannot be read.
   - `POSTGRES_PASSWORD`, from `openssl rand -hex 24`. Compose puts it into a database URL, so avoid characters such as `@`, `/`, `:`, and `#`.
   - The sign-in settings you want. Password sign-in is on by default. To use OIDC or Google, register `https://esa.example.com/auth/callback/oidc` or `https://esa.example.com/auth/callback/google` as the redirect URI with the provider.

5. Build and start the stack:

   ```sh
   docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --build
   ```

6. Check that it is healthy:

   ```sh
   docker compose -f deploy/compose.yaml --env-file deploy/.env ps
   curl -fsS https://esa.example.com/healthz
   ```

7. Open `https://esa.example.com` and create the first account. The first account can always be created while the database has no users, even with `ESA_SIGNUP=false`.

The control plane connects out to the SSH port of every server you add. When an enrollment completes, it also connects to the new server to confirm its host key. Make sure the host's firewall allows that outbound traffic.

## Publish and deploy with GitHub Actions

The `CI` workflow tests one exact source commit, publishes both multi-platform images to GHCR, then calls the reusable `Deploy` workflow with exact image digests. Production and nightly use the existing `esa-deploy` runner on Server One. The jobs as written run checks only for pull requests and never publish images or receive deployment secrets. A workflow file in a pull request can ask for any runner label, so on a public repository also set Settings > Actions > General > Fork pull request workflows to require approval for all outside contributors, and see [Known limits](security.md#known-limits).

| Trigger                                | Source                           | Published tags                                        | Deployment environment     | Repository switch             |
| -------------------------------------- | -------------------------------- | ----------------------------------------------------- | -------------------------- | ----------------------------- |
| Push to `main`                         | That commit on `main`            | `stable`, `latest`, `sha-<full-commit>`               | `production`               | `DEPLOY_ENABLED=true`         |
| Push to `nightly`                      | That commit on `nightly`         | `nightly`, dated nightly, `nightly-sha-<full-commit>` | `nightly`                  | `NIGHTLY_DEPLOY_ENABLED=true` |
| Daily at 22:17 UTC, 03:47 Asia/Colombo | Current `nightly` commit         | Nightly tags                                          | `nightly`                  | `NIGHTLY_DEPLOY_ENABLED=true` |
| Run `CI` manually                      | Selected `main` or `nightly` ref | That channel's tags                                   | That channel's environment | Same switch as a push         |

Every change lands on `nightly` first. Merge the pull request into `nightly` and let that preview deploy, then open a pull request from `nightly` to `main`. Do not merge a feature straight into `main`. Release tags are cut from `main` after that promotion. If `main` is ahead of `nightly`, reset `nightly` to `main` so the preview branch contains every production commit:

```sh
git push --force origin main:nightly
```

The control-plane package is `ghcr.io/infinit3hq/easy-sys-admin-control-plane`. The web package is `ghcr.io/infinit3hq/easy-sys-admin-web`. Both publish Linux amd64 and arm64, source/revision/licence labels, provenance, and SBOM attestations. Released versions are also signed with cosign; see [Verify a release](#verify-a-release). Channel aliases move only after both builds succeed. Automated deployments always pull the exact digests from the successful build; they never rebuild source or deploy a moving tag.

GitHub schedules execute the workflow file on the default branch. The daily nightly schedule becomes active when this workflow reaches `main`; the source-selection job explicitly checks out `nightly`. A push to `nightly` works immediately while the workflow is still being reviewed. The workflow change does not merge nightly application code into production.

Deployment concurrency is separate for production and nightly, and a running deployment is never cancelled. Each channel has separate environment secrets, a Compose project, database volume, and private networks. The shared self-hosted runner and Docker daemon still have host-level access; only trusted branch maintainers should be able to change these deployment workflows.

### Configure the GitHub environments

Keep production's settings in the `production` environment and restrict that environment to `main`. Set the repository variable `DEPLOY_ENABLED=true` to permit production deployments. Production keeps project `esa`, its existing secrets, and hostname `easysysadmin.app`.

Create a separate environment called `nightly`. Permit `nightly` and `main` as deployment branches, because the scheduled workflow executes from `main`. Configure:

| Nightly variable     | Value                                                      |
| -------------------- | ---------------------------------------------------------- |
| `ESA_HOST`           | `nightly.easysysadmin.app`                                 |
| `ESA_STACK_NAME`     | `esa-nightly`                                              |
| `ESA_ROUTER`         | `esa-nightly`                                              |
| `ESA_BETA_LIMITS`    | `true`, matching the hosted Free Beta pricing              |
| `ESA_SEO`            | `false`                                                    |
| `ESA_SIGNUP`         | `false`                                                    |
| `ESA_AUTH_PASSWORD`  | `true`                                                     |
| `ESA_ALLOWED_EMAILS` | The owner's email, updated in GitHub environment variables |

Each nightly deployment removes its web container before starting the control plane and bootstrapping, so an existing public route cannot expose an empty database.

Generate independent `ESA_MASTER_KEY` and `POSTGRES_PASSWORD` secrets for nightly. Do not copy production keys or data. The reusable workflow uses the selected environment's existing SMTP/OIDC/Google settings only when configured. Set the repository variable `NIGHTLY_DEPLOY_ENABLED=true` to deploy nightly.

The first nightly account is created through the application's local API before starting the public web container. Its initial password is stored mode 0600 at `$HOME/.local/state/easy-sys-admin/nightly/bootstrap-password` under the runner user on Server One. Retrieve it through your existing SSH administrator access. It never appears in GitHub logs or artifacts. With an allow list configured, general password registration stays closed after bootstrap. Adding verified identity providers is the normal way to admit more users later.

Nightly adds `deploy/compose.nightly.yaml`, which caps each service at 512 MiB, 0.75 CPU, and 256 processes. It keeps data in `esa-nightly_postgres`; it never names production's database volume. Its health check runs internally before a deployment is reported successful. Temporary Compose secrets and registry login files are removed after each job. Image deployment never runs a prune or deletes volumes.

### Publish a GitHub release

After the target commit on `main` passes CI and both GHCR images are published, create and push an annotated tag in `vMAJOR.MINOR.PATCH` format. Run **Publish GitHub release** from `main` in GitHub Actions and enter that tag. The workflow (`.github/workflows/release.yml`, steps in `scripts/publish-release.sh`) has three jobs:

1. **Tag verified images** finds the image digests built for the exact tagged commit and publishes matching version tags for the control plane and web app.
2. **Sign release files and images** copies the release files out of the control plane image by digest, writes `SHA256SUMS`, and signs every file and both image digests with cosign keyless signing. Only this job has `id-token: write`. It cannot write releases.
3. **Publish release** checks every file against `SHA256SUMS` and its bundle, then creates a GitHub Release with generated notes, source archives, both image references, and the files below. Only this job has `contents: write`.

| File                                               | What it is                                                                                      |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `esa-linux-amd64`, `esa-linux-arm64`               | The control plane and CLI binary from the image for that platform                               |
| `esa-helper-linux-amd64`, `esa-helper-linux-arm64` | The helper the control plane installs on servers                                                |
| `esa-agent-linux-amd64`, `esa-agent-linux-arm64`   | The outbound agent                                                                              |
| `esa-agent-install.sh`                             | The outbound installer, the same file the control plane serves at `/enroll/outbound/install.sh` |
| `SHA256SUMS`                                       | SHA-256 of each file above                                                                      |
| `<file>.sigstore.json`                             | The Sigstore bundle for each file above: signature, certificate, and Rekor entry                |

The binaries are the same bytes the control plane image serves to servers, because they are copied from it and not rebuilt.

If publishing is interrupted, re-run the workflow with the same tag. It accepts matching image tags and refuses tags with different digests. Signing again is harmless. If the last job stopped while uploading files, a draft release is left behind; delete the draft and re-run. The release workflow does not rebuild images, change the stable or nightly channels, or deploy anything. Only images that have a release are signed; `stable`, `latest`, nightly and `sha-` tags of unreleased commits have provenance and SBOM attestations but no cosign signature.

### Verify a release

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.0 or newer on a workstation. The release workflow signs with cosign 3.1.5. Signatures are made by the release workflow running from `main`, so the certificate identity is the workflow file on `refs/heads/main`. The tag is an input of that run, not the ref it runs from. Use the exact identity:

```sh
repo=infinit3HQ/easy-sys-admin
tag=v1.2.3   # the release you want
identity="https://github.com/$repo/.github/workflows/release.yml@refs/heads/main"
issuer=https://token.actions.githubusercontent.com
```

Verify a file and its bundle, for example the helper:

```sh
gh release download "$tag" --repo "$repo" --pattern 'esa-helper-linux-amd64*'
cosign verify-blob esa-helper-linux-amd64 \
  --bundle esa-helper-linux-amd64.sigstore.json \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer"
```

Without `gh`, download from `https://github.com/infinit3HQ/easy-sys-admin/releases/download/<tag>/<file>`. To check several files at once, verify `SHA256SUMS` and then the files against it:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
sha256sum --ignore-missing -c SHA256SUMS
```

Verify an image by the digest in the release notes:

```sh
cosign verify ghcr.io/infinit3hq/easy-sys-admin-control-plane@sha256:<digest> \
  --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
cosign verify ghcr.io/infinit3hq/easy-sys-admin-web@sha256:<digest> \
  --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
```

`--certificate-identity-regexp '^https://github.com/infinit3HQ/easy-sys-admin/.github/workflows/release.yml@refs/tags/'` does not match these signatures, because the workflow does not run from a tag. A signature from any other workflow, branch, or repository fails the exact identity check.

The build provenance that `docker buildx` attaches to each image (`docker buildx imagetools inspect <image>@<digest> --format '{{ json .Provenance }}'`) records the commit and build steps. It is stored next to the image, unsigned; the cosign signature on the image digest is what ties a release to this repository.

To check the helpers that a running control plane serves, verify its image digest. The helpers inside it are the files in that release.

### DNS and package visibility

On Server One, add **CNAME `nightly` pointing to `easysysadmin.app`**. An equivalent direct A record is `nightly.easysysadmin.app` to `129.146.103.99`. Use one or the other, not both. No API or registry subdomain is needed: the same web hostname handles every application endpoint, and images are served by `ghcr.io`.

GHCR packages start private on first publication, even for a public source repository. After the first successful publication, set both package pages to public in GitHub package settings, then verify an anonymous image-manifest request. Deployments can pull with their scoped `GITHUB_TOKEN` during that initial setup. Public self-hosting pulls need no token. Docker, cosign, artifact actions and checkout are pinned to commit hashes; publication grants `packages:write` only to the publish job, and in the release workflow `id-token: write` only to the signing job.

### Use prebuilt images manually

The public self-hosting guide describes both options. For a published image install, set both image references in `deploy/.env`, then use:

```sh
docker compose -f deploy/compose.yaml -f deploy/compose.images.yaml --env-file deploy/.env pull
docker compose -f deploy/compose.yaml -f deploy/compose.images.yaml --env-file deploy/.env up -d --no-build --wait
```

For a source build, leave the image references unset and use the original single-file command with `--build`. Image installs require Compose 2.24.4 or newer for the override's `!reset` build removal. Pin matching digests for reproducible upgrades and rollbacks.

### Set up the self-hosted runner

Run the runner under its own user so a job cannot touch other users' files. The user needs the `docker` group to run compose. Membership in that group gives root access to the host through Docker, so use this runner only for this repository's deploy workflow.

1. Create the user and add it to the `docker` group:

   ```sh
   sudo useradd --create-home --shell /bin/bash github-runner
   sudo usermod -aG docker github-runner
   ```

2. Open the repository's Settings > Actions > Runners > New self-hosted runner, and choose Linux and your architecture. GitHub shows the download commands and a registration token.

3. As the new user, download and extract the runner with those commands, then register it with the `esa-deploy` label:

   ```sh
   sudo -iu github-runner
   mkdir actions-runner && cd actions-runner
   # download and extract the runner here, using the commands GitHub shows
   ./config.sh --url https://github.com/OWNER/REPO --token REGISTRATION_TOKEN --labels esa-deploy
   exit
   ```

   The runner gets the `self-hosted` label on its own. The workflow asks for both `self-hosted` and `esa-deploy`.

4. Install and start the runner as a service that runs as that user:

   ```sh
   cd /home/github-runner/actions-runner
   sudo ./svc.sh install github-runner
   sudo ./svc.sh start
   ```

5. Push to `main`, or run CI manually on `main` with `DEPLOY_ENABLED=true`, and watch the job.

The env file only exists while a job runs. To run compose commands on the host later, either write a temporary env file or use plain `docker` commands with the container names, which are `<ESA_STACK_NAME>-<service>-1`, for example `esa-postgres-1`.

## Upgrade

- With GitHub Actions, push to `main`. The deploy runs after CI passes. You can also run CI manually on `main` with `DEPLOY_ENABLED=true`, or re-run the relevant CI run.
- By hand, pull the new commit and run the same `docker compose ... up -d --build` command as for the first deploy.

The control plane migrates the database every time it starts. It takes a PostgreSQL advisory lock first, so two control planes that start at once do not migrate at the same time. Migrations use GORM AutoMigrate on the models in `apps/esa/internal/store/models.go`. AutoMigrate adds tables, columns, indexes, and constraints. It never drops or renames anything. Drops, renames, and data fixes are hand-written steps in `postMigrate` in `apps/esa/internal/store/migrate.go`, and each one must be safe to run on every start.

Servers keep their installed helper after an upgrade. When a release adds helper actions, reinstall the helper from each server's settings tab; an old helper answers a new action with `unknown action`.

## Back up

Back up two things, and keep them in separate places:

- The PostgreSQL data, in the volume `<ESA_STACK_NAME>_postgres` (`esa_postgres` by default).
- `ESA_MASTER_KEY`. A database backup without the key loses every stored server login and channel credential.

Take a logical dump while the stack runs:

```sh
docker compose -f deploy/compose.yaml --env-file deploy/.env exec -T postgres \
  pg_dump -U esa -d esa --format=custom > esa-$(date +%F).dump
```

On a host deployed by GitHub Actions there is no env file, so call the container directly:

```sh
docker exec esa-postgres-1 pg_dump -U esa -d esa --format=custom > esa-$(date +%F).dump
```

To restore a dump, stop the control plane and the web server first, restore, then start them again:

```sh
docker compose -f deploy/compose.yaml --env-file deploy/.env stop web esa
docker compose -f deploy/compose.yaml --env-file deploy/.env exec -T postgres \
  pg_restore -U esa -d esa --clean --if-exists < esa-2026-01-31.dump
docker compose -f deploy/compose.yaml --env-file deploy/.env start esa web
```

The restored data needs the `ESA_MASTER_KEY` that was in use when the dump was taken. A dump taken before `esa reseal` still needs the old key.

## Rotate the master key

Change the key in Compose, not in the app. On the deploy host:

1. Generate a new key with `openssl rand -base64 32`.
2. Set `ESA_MASTER_KEY` in `deploy/.env` to `<new>,<old>`. On a GitHub Actions host, update the `production` secret of the same name and redeploy so the container receives it.
3. Stop the `esa` service: `docker compose -f deploy/compose.yaml --env-file deploy/.env stop esa`.
4. Run `docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm esa reseal`. Add `--dry-run` first if you want the counts only.
5. When it says live rows are sealed with the current key, set `ESA_MASTER_KEY` to `<new>` only and start `esa` again.

One re-seal covers every account on this install. A person signed in to the board cannot do this.

## Health check

The web server answers `GET /healthz`:

```sh
curl -fsS https://esa.example.com/healthz
```

| Status | Body                                                 | Meaning                                              |
| ------ | ---------------------------------------------------- | ---------------------------------------------------- |
| 200    | `{"web":"ok","controlPlane":"ok"}`                   | Both servers are up and the database answers.        |
| 503    | `{"web":"ok","controlPlane":"database unavailable"}` | The control plane is up but cannot reach PostgreSQL. |
| 503    | `{"web":"ok","controlPlane":"unreachable"}`          | The web server cannot reach the control plane.       |

Each container also has a Docker health check. PostgreSQL runs `pg_isready`, the control plane runs `esa healthcheck` against its own `/healthz`, and the web server fetches `/`. `docker compose ps` shows the results.

## Monitoring

The control plane serves `GET /metrics` in the Prometheus text format on port 8080. It needs no login. The port is only on the stack's `internal` Docker network (and on loopback when you run `esa serve` yourself), and the web server does not proxy `/metrics`, so it cannot be reached through the public hostname. The output holds counts only, never server names, hosts, emails, or tokens. Set `ESA_METRICS=false` to turn it off.

| Metric                           | Type      | Meaning                                                                                  |
| -------------------------------- | --------- | ---------------------------------------------------------------------------------------- |
| `esa_build_info{version,commit}` | gauge     | Always 1. The labels say what is running.                                                |
| `esa_db_up`                      | gauge     | 1 when PostgreSQL answered the scrape.                                                   |
| `esa_servers{status}`            | gauge     | Servers in all accounts by status: `ok`, `warning`, `failing`, `unreachable`, `pending`. |
| `esa_runs_running`               | gauge     | Maintenance runs in progress.                                                            |
| `esa_poll_cycle_seconds`         | gauge     | Duration of the last poll cycle.                                                         |
| `esa_poll_cycle_servers`         | gauge     | Ready servers at the start of the last cycle.                                            |
| `esa_poll_cycle_skipped`         | gauge     | Servers the last cycle had no time to start.                                             |
| `esa_polls_total{result}`        | counter   | Scheduled polls: `ok`, `failed`, and `deferred` (skipped by back-off).                   |
| `esa_poll_duration_seconds`      | histogram | Time per scheduled poll, buckets 0.5, 1, 2, 5, 10, 30, and 45 seconds.                   |
| `esa_ssh_connections`            | gauge     | Open pooled SSH connections.                                                             |
| `esa_notify_queue_length`        | gauge     | Alert notifications waiting for delivery.                                                |
| `esa_notify_dropped_total`       | counter   | Notifications dropped because the queue was full.                                        |

Check it from the host:

```sh
docker compose -f deploy/compose.yaml --env-file deploy/.env exec -T web wget -qO- http://esa:8080/metrics
```

To scrape it, run Prometheus on the same Docker network. Add the stack's `internal` network (`<ESA_STACK_NAME>_internal`, `esa_internal` by default) to the Prometheus container as an external network, then point a job at the `esa` service:

```yaml
scrape_configs:
  - job_name: esa
    scrape_interval: 30s
    static_configs:
      - targets: ['esa:8080']
```

Two signs that polling needs attention:

- `esa_poll_cycle_skipped` above 0, or the log line `poll cycle ran out of time; the rest wait for the next cycle` at warning level. It names how many servers were skipped and how many there are. Raise `ESA_POLL_CONCURRENCY` when it repeats.
- `esa_poll_cycle_seconds` close to 55. The next cycle starts a minute after the last one, so a cycle near its limit has no room left.

## Documentation

The public docs are pages of the web app at `/docs`. They ship in the same image as the landing page and the board. There is no separate docs host.

## Roll back

The schema only grows, so older code usually runs on a newer database. Before you roll back, check the commits you are rolling back over for changes to `apps/esa/internal/store/models.go`. A new `NOT NULL` column without a default, or a `postMigrate` step that changed data, can break the older code. In that case, restore the backup taken before the upgrade.

With GitHub Actions you have two ways:

- Re-run an older CI run. Open Actions > CI, pick the run of the commit you want, and choose "Re-run all jobs". A re-run uses the original event, so it checks out that run's commit. GitHub allows re-runs for 30 days after the original run.
- Revert the bad commit on `main` with `git revert` and push. CI runs and the revert deploys like any other push.

A manual CI run deploys the selected branch after all checks pass and requires its deployment switch. Use a re-run or a revert to deploy an older revision.

By hand, check out the older commit on the host and run the compose command again:

```sh
git checkout <commit>
docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --build
```

## Control plane compatibility during upgrades

New columns are additive. Two-admin approval requirements are also enforced by a PostgreSQL trigger so an older control plane cannot approve or execute a protected plan with one approval. A group constraint prevents older code from turning off required plans while the two-admin policy remains on. An older application can report a database error for those refused writes; use the current web and control plane versions for the full approval flow.

Each current maintenance worker checks the original connections that hold its advisory locks, before helper calls and every 5 seconds while waiting. A lost connection cancels the worker even if the database becomes reachable again. The next worker resumes unfinished upgrades. An install already sent to a host remains detached and is followed rather than sent again. Older executables without these connection checks do not gain them from a schema migration. Drain their maintenance runs before replacing those executables.

## Hosted retention settings

The published hosted policy is 365 days for audit rows and 90 days for resolved notice history and superseded vulnerability scan reports. Configure `ESA_AUDIT_RETENTION=8760h` and `ESA_REPORT_RETENTION=2160h` to enable that pruning. Compose and the deploy workflow pass these variables through; an unset variable keeps all history. Deployment does not enable deletion implicitly.

Kept sudo logins expire after `ESA_KEPT_LOGIN_TTL`, default `24h`. Compose and the deploy workflow pass it through; leave it unset to keep the default, or set the GitHub environment variable to shorten or lengthen it (`5m` to `720h`).

`ESA_AUDIT_HOLD_UNTIL` pauses both kinds of pruning. Unresolved notices and the latest scanner snapshot stay even when old. Keeping a stale latest snapshot prevents an expired scan from turning into a clean-looking empty list. Run reports, backup evidence receipts, and their idempotency keys remain until account deletion. Report pruning deletes at most 1000 resolved notices and 1000 superseded scans per hour, records a retention ledger row, and writes an audit entry. A second control plane cannot claim the same prune interval.

## Outbound servers

The control-plane image includes esa-agent and esa-helper for amd64 and arm64. Reviewed bootstrap artifacts are served under `/enroll/outbound/`, through the existing web proxy. No incoming agent port or new control-plane environment variable is needed. Allow outgoing HTTPS from the managed host to the public esa origin. See [outbound-agent.md](outbound-agent.md) for installation, rotation, and removal. Agent result bodies have a dedicated 8 MiB limit at both proxies; other API body limits stay unchanged.

Before production restarts, `deploy/backup-production.sh` saves a PostgreSQL dump on Server One. A failed or empty backup, or an unavailable existing database, stops deployment. Set `ESA_DEPLOY_BACKUP_DIR` in the production GitHub environment to change the default `$HOME/.local/state/easy-sys-admin/production/backups`. Backups are private host files and are never uploaded as Actions artifacts. After each backup the newest `ESA_BACKUP_KEEP` dumps (default 14) are kept and older ones are deleted. Set `ESA_BACKUP_AGE_RECIPIENT` to an [age](https://age-encryption.org) public key to encrypt each dump (`.dump.age`); the backup stops if `age` is not installed, and the private key must stay off the host. Copy dumps to encrypted storage off the host, and keep the master keys somewhere else again. A dump restores only with its master key. Set `ESA_MEM_LIMIT`, `ESA_WEB_MEM_LIMIT` and `ESA_PIDS_LIMIT` to change the container limits (defaults 2g, 1g and 1024). Traefik access logs record invite and share link paths; turn them off or redact those paths.

The web Dockerfile compiles its JavaScript bundle on the builder CPU and uses the selected platform only for the final Node runtime. The build checks the server output for regular `.node` and `.so` files and fails if it finds one. Review runtime dependencies before adding a native module. This avoids running the Vite compiler under QEMU during multi-platform publication. Image publication has a 30-minute timeout.

Hosted deployments default `ESA_BETA_LIMITS` to `true` when the selected GitHub environment leaves it unset. Keep it enabled in both production and nightly: each space holds 10 servers and each person can own one organization besides their personal space. Self-hosted Compose installations keep their separate default of `false`. Lowering the hosted limits never removes existing servers or organizations; it only blocks additions above the cap.
