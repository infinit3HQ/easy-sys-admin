# Status

What exists, how it was checked, and what is left. Update this page when a feature lands or a known gap is closed.

## Built and verified

Checked against a real Ubuntu 24.04 arm64 server unless noted. Rocky Linux 9 package verification uses an isolated ARM64 container on the playground.

### Enrollment and the esa user

- Enrollment by pasted one-time command and by one-time sudo login. A reused command is refused. A changed host key pauses all work until someone accepts a matching fingerprint.
- The hardened `esa` user: root-owned home, forced command on the key, sudo limited to the helper. Hostile commands through the forced command are refused.

The add-server page opens on the one-time command and offers outbound HTTPS for private servers. Setup polls for enrollment and the first status report. Outbound setup distinguishes the first authenticated agent contact from the first report.

### Status and polling

- Select a board count to filter servers by status. The reinstall filter can narrow the same list.
- Live status every minute: CPU, memory, disks and inodes, load, network, time sync, reboot required, failed units, Docker. Hourly rollups; 48 hours raw, 90 days hourly by default (`ESA_METRICS_RAW_RETENTION`, `ESA_METRICS_HOURLY_RETENTION`).
- Polling at scale: 64 servers at once by default (`ESA_POLL_CONCURRENCY`), servers that stop answering polled every 5 minutes, a 5 second TCP connect timeout, and a warning when a cycle runs out of time. Measured with a load test against in-process SSH servers (`internal/fleet/poll_load_test.go`), not a real fleet.
- `GET /metrics` on the control plane in the Prometheus text format (tests).
- A short note on each server, kept in the control plane. A group lists where its servers differ on password login, root login, firewall, and sockets listening on all interfaces. The status tab estimates how soon the fullest disk fills. A Monday summary goes to the space's channels when there is something to report. It lists each open security notice once, with the repeated subject counted as the same notice. The board counts servers whose helper is too old for the exposure summary.

### Updates, reboots, and cleanups

- Updates: pending list with security detection, security-only or full upgrades with held packages. Update and reboot runs work in batches of a group-set size and stop after a set number of failed servers. An upgrade survives `kill -9` of the control plane, and a restarted control plane follows every upgrade of the batch in flight. A test covers the worker dying after the install has started: the next process reads the result and does not start a second install. A test also covers the worker dying before the install was sent: the next process starts it, instead of waiting for an upgrade that does not exist.
- Reboots: wait for a new boot time, then check that containers with a restart policy came back.
- Cleanups: Docker build cache (skipped during builds), old VS Code server copies, journal cap.
- Services, containers (including pulling and recreating one compose service), logs, access and security reports, scheduled jobs, image update checks.
- Database outage before run ownership, tested with two independent database pools and a TCP proxy. The disconnected control plane leaves queued and running update rows unchanged and starts no upgrade. After reconnecting it still respects a live run holder. Once that holder releases the run, queued work starts once and an upgrade already on the host is followed without another install. Active-worker partitions are covered below.
- An update is not sent when its pre-upgrade checks cannot be saved. A TCP proxy test drops the worker's database connections during the helper precheck, after it acquired its locks. No install starts. A second control plane recovers the unfinished row and starts one install. Active ownership is also tested after install dispatch and before the next batch.
- Groups with schedules. A slot runs once; a slot missed by over an hour is recorded as missed (tests).

### Upgrade checks

- After a package upgrade, a new failed unit or a rise in unhealthy containers fails that server so the batch can stop. A problem that was already there does not.
- A group can add TCP, HTTP, service, and container checks that run before and after the upgrade. A check esa could not run because the address is blocked is recorded as unknown, and a missing unit or container as unconfigured. Neither is recorded as the application failing. A blocking one still stops the server.
- Canaries run first, and one canary that failed, or did not run because another run held the server, skips the rest. A control plane restart during the canary phase keeps the canary rules. A watch repeats those checks for up to 10 minutes before the other servers start.
- A run can wait after its canaries until a person continues or stops it on the run page. Only a person in the web app can decide, an unanswered gate stops the run after 24 hours, and a control plane restart keeps the gate.
- A run stopped at the gate, by a canary, or by the watch is reported partial or failed, never succeeded, and alerts.
- A person in the web app can let named blocking checks that already fail pass before the upgrade, with a reason, for one run. A failure after the upgrade still stops the server, and the override is in the run report and the audit log.
- The run report lists each upgraded package with its version before and after (read from dpkg after the install, shown as unknown when it cannot be read), held and not-approved packages, checks, and skip reasons.
- Update runs by server id keep their group's blocking checks (`TestServerRunKeepsGroupBlockingChecks`). A token cannot move servers into a plan group with weaker checks, or accept a changed host key. Server, channel and certificate caps are enforced again inside the insert transaction (`TestServerCapHoldsUnderParallelEnrollments`).

### Plans and approvals

- Admins can draft a single-server patch plan from an overdue security update notice or a known-exploited advisory with a verified pending fix. The notice shows the latest linked plan and run result. A run never resolves a notice. Disabling the overdue update rule keeps its existing alert and notice open until the rule is enabled and fresh evidence clears them. RPM drafts use the scan architecture and the exact package name reported by DNF. Older scans without package type information need a fresh import to offer a draft.

- A person, `esa plans`, or a token with `actions` and without `logs:read` can propose a typed update, cleanup, reboot, or measure plan. Only a person in the web app can approve it, for 30 minutes, and the Plans page shows every step, server, and package first.
- A second execute returns the same run. Two executions at the same time also share that one run.
- Approved plans record the run and its link to the plan in one transaction before starting maintenance. A run validation failure leaves the plan available for retry. Tests also cover simultaneous requests returning the same run.
- A group can require a plan for every update, cleanup, and reboot, scheduled ones included, and a token cannot turn that off or move a server out (`TestRebootWaitsForAPlan` covers reboots started by a person, a token, server ids, and the scheduler). A reboot through MCP is refused, also from an approved plan (`TestMCPCannotReboot`).
- A plan freezes its servers and the recorded package list, and a change to either invalidates the approval. A plan can approve a chosen subset of the pending packages, wait for a person after its canaries, and be cancelled before it runs.
- A group can require two distinct admins to approve each maintenance plan. It needs two admins before that policy can be enabled. The first approval starts the 30-minute expiry; a second does not extend it. Execution checks that the approvers are still admins. An admin token cannot approve or lower the requirement. Requirements are frozen on a plan and checked again against the group's current policy.
- Approval rules are checked by tests in `approval_rules_test.go`. Turning off a plan or two-approver rule needs the organization admin role. A token cannot remove a blocking check, raise the batch size or failure limit of a plan group, or change a share's access. A run's options cannot drop a blocking check.

### Exposure summary

- Collected about once an hour and at most 8 servers per poll cycle. It stores sockets listening on all interfaces, sockets on one non-loopback address, SSH flags, the firewall name, and two counts. That list is not a reachability check.
- A check that cannot read sockets, or cannot read Docker's published ports, keeps the last good list and does not store that partial read as the baseline. A summary with no successful collection for 2 hours is marked stale on the board and in the API, so old evidence does not read as the current state.
- A port Docker publishes is not treated as covered by ufw, and that mark is used only when ufw is the firewall. ufw coverage is on the security report. fail2ban bans and CrowdSec decision counts are included only when that server has the tool. Banned addresses are not stored. A missing tool is not a finding.
- The exposure alert is off until an admin enables it. An older helper is reported as not ready rather than clean.
- Exposure alerts keep SSH and firewall findings open when the corresponding evidence is missing. The security report keeps distinct Docker bindings on the same port. Newly observed SSH grants and changes to approved restrictions each send one warning. Offboarding includes matching grants beyond the general key view's display limit.

### Notices

- Alerts fire after their duration and resolve (tests). ntfy delivery. TLS certificate checks.
- A new socket on all interfaces or on one public address, or a new SSH key on any login, sends one notice. While the notice is open, seeing it again sends nothing.
- A notice is open, reviewed (with an optional note), snoozed for up to 7 days, accepted as a risk for up to 90 days with a reason, or resolved. It resolves only when a fresh check no longer sees it; an unreachable server or a report that is not ready leaves it as it was.
- Each notice keeps its history, and a resolved notice that comes back counts as a recurrence. A new occurrence ends a snooze. A reviewed notice opens again when the thing happens again (a socket that comes back, a second host key change) or its message changes (a known key added to root).
- Socket notices resolve after a complete socket and Docker-port read no longer sees any of their recorded sockets. Grouped notices store every socket, including those omitted from the shortened message, and keep earlier sockets when another batch joins the notice. One resolution sends one channel notification and records one history event. A recurrence starts a new socket list. Older grouped notices without a stored list stay open. Integration tests cover partial reads, specific binds, grouped evidence, recurrence, and duplicate resolution checks.
- A space can send warnings in one daily summary at a chosen hour and time zone. Critical notices, host key changes, and new SSH keys still go at once, and held warnings survive a restart. Admins see the last 100 sends and can retry one that gave up.
- A maintenance window quiets ordinary notices for at most 7 days. Host key changes and new SSH keys are still sent.
- A security update that is still pending after 7 days alerts, and that condition is also a review item.
- Notices can be assigned to one current member of the owning space. Assignment grants no access and does not change the notice state. Only an owning-space admin with the admin scope can assign or clear it. Removing a member clears their assignments in the same transaction and records notice history. Shared viewers do not see assignee names. Critical exposure, host-key, SSH-key, known-exploited, and approved-access notices cannot be snoozed or accepted as a risk.

### Watch check

- The helper's `watch` action reads containers, sockets, accepted SSH logins, key fingerprints, and startup files. Tested against a fixture directory, a fake Docker socket, and canned `ss` and `journalctl` output (`hostops/watch_test.go`): it reports what lets a container reach the host, returns no environment value, does not list a failed login that quotes an accepted one, and names what it could not read. Not yet run on a real server.
- The control plane runs it every 5 minutes and at once after a reboot, and applies the `risky_service`, `risky_container`, `unknown_login`, and `startup_item` rules. `TestWatchReplaysTheIntrusion` replays the December 2026 intrusion step by step: the exposed agent is reported before the attack, then the rogue container, the root login with the new key, and the new unit each open one notice, repeats send nothing, and a complete check after the cleanup resolves what is gone.
- A partial read, an old helper, and a stale summary open nothing by guesswork and resolve nothing (`TestWatchDoesNotGuessFromPartialReads`). A login made while the key files could not be read is judged on the next complete read.
- A reviewed login notice stays reviewed for the same address and opens again for a new one. It cannot be snoozed (`TestWatchJudgesLogins`).
- esa does not reboot a server with a critical risky service open. Accepting the notice as a risk lets the reboot through, and a warning does not block (`TestAcceptedRiskLetsARebootThrough`). The check inside a real reboot run is not covered by a test.
- One login's broken key file hides only that login, and its logins are judged once the file can be read (`TestABrokenKeyFileDoesNotHideOtherLogins`). Swarm's own ports are not reported as the Docker API (`TestSwarmPortsAreNotTheDockerAPI`). A container run again under a new made-up name is not a new finding (`TestContainerIdentityIgnoresAMadeUpName`). A boot time that moves by two seconds is not a reboot (`TestAClockStepIsNotAReboot`).
- The helper reads compose files and names what is risky in them without returning a value (`TestParseComposeNamesIssuesAndNoValues`). It finds the files of running projects from container labels and idle files in the scanned directories, ignores a file that is not a compose file, and reports a gap when a running project's file does not parse (`TestComposeIssuesFindsRunningAndIdleFiles`). Only a critical issue opens an alert, a gap keeps the last findings, and a compose finding does not block a reboot (`TestComposeFindingsAlertOnlyOnWhatHandsOverTheHost`, `TestAComposeFindingDoesNotBlockAReboot`). Not yet run against real compose files on a server.
- A compose file that a user who cannot act as root could swap, or one reached through a link to a directory anyone can write, is not read. A login list that was cut is read on from where it stopped (`TestACutLoginListIsReadOnFromWhereItStopped`). An accepted warning for an agent with a secret does not let a reboot through after the secret is removed (`TestAnAcceptedWarningDoesNotCoverALostSecret`).
- A cut login list is paged from a cursor (`TestSSHLoginsPageFromACursor`). A compose scan that stops at its directory limit is a gap (`TestACappedComposeScanIsAGap`). An empty `AGENT_SECRET` in a compose file counts as missing (`TestAnEmptyAgentSecretIsNoSecret`). A critical finding inside its notification delay blocks a reboot (`TestAPendingCriticalFindingBlocksAReboot`). A key added, used, and removed between checks is reported (`TestAKeyAddedUsedAndRemovedIsStillARecentKey`).
- A failed check is not shown as current (`TestAFailedCheckIsNotShownAsCurrent`). An acceptance that ran out blocks a reboot again (`TestAnExpiredAcceptanceBlocksARebootAgain`). A clock that steps back does not hide a login (`TestAClockStepBackDoesNotHideALogin`). A login waits for the first access report (`TestALoginWaitsForTheFirstAccessReport`). The one-check-per-server lock, the rules read failure, and the 25 second container budget are not covered by a test.
- Startup files changed while an esa update run works on the server open a notice without a notification (`TestStartupChangesDuringAnUpdateRunAreQuiet`).
- The server's security tab shows the last check. The scheduled call through SSH, the outbound agent path, and the 256-per-cycle cap are not covered by a test.

### Key and access baselines

- An admin can approve the keys currently recorded on a server, with a reason. Each approval is kept as a version, and approval is refused when the recorded keys are stale or some key files could not be read. Later checks report additions, removals, and restriction changes, and do not claim access was removed. A later complete check that matches the approval resolves that notice. A partial key read does not.
- A key label is an owner with a kind (person, service, shared key) and a status (active, leaving, left). The offboarding report lists where an owner's keys were last seen with each login's own restrictions, which servers could not be checked, and keys that open more than one login. It is complete only when every server has a current key list, downloads as Markdown, and never says access was removed.
- An admin can approve the last recorded accounts, sudo rules, and SSH settings. A later check reports additions, removals, and changes, and does not say access was removed. That notice is sent at once and is not skipped by a maintenance window. A later complete check that matches the approval resolves it, and the channel is told that a fresh check no longer saw it. A partial check does not. Approval is refused when that check is stale, SSH settings were not read, or sudoers was only partly read.

### Vulnerabilities

- `ESA_ADVISORY_FEED` points at a local file of advisories. A package matches when its version, or its source-package version, is listed as affected or is older than the feed's fixed version in Debian version order. That fixed version is the distro package, including a backport, and an upstream version in the file is not compared. The control plane does not download it. A package that is missing from the file is not certified safe, and an incomplete package inventory stays on the result.
- Each server's packages can be downloaded as a CycloneDX SBOM, with source packages, for a scanner you run. A Grype JSON report can be imported, and with `ESA_SCANNER` set esa updates Grype's database and scans every server daily on its own host. An automatic scan uses the same path as an import.
- Matches are ranked known exploited first, then high or critical with a fix. Aliases of one advisory are one match. A result whose database or scan is more than 2 days old is marked stale. A report whose database status is an error is refused, so a broken database is not stored as zero matches.
- A known-exploited advisory opens one notice. An alias of that advisory does not open another, and a stale database opens none. A later fresh report that does not list it resolves the notice. A stale report does not. The notice is sent at once, including during a maintenance window.
- A match for a kernel package that is installed but not the running kernel stays in the list, after the others. On 14 November 2026 the Ubuntu test server was running 7.0.0-1013-oracle, with 7.0.0-1016 and two 6.17 builds still installed. Its helper reported the same action list as the current build, password login was off, and root login was without-password.
- A person can set one match aside until a date. The match stays in the list. An exception is not a fix.
- The SBOM also lists local Docker images by id and digest, without asking a registry. An image match stays when the report gave no digest, or that digest is still on the server. A tag change does not clear it.

### Backups

- A server page can show restic or Borg result files an operator wrote under `/var/lib/esa/recovery`. Esa does not run those tools. A success in that file is not proof the data can be restored.

### Accounts, sign-in, and teams

- API tokens with scopes, account isolation, and an audit log that marks web, API and MCP calls.
- The audit log is a hash chain per account. Owners can check it on the Activity page or with `GET /api/v1/activity/verify`, which finds edited rows, rows deleted from the middle, and missing newest rows (`audit_chain_test.go`). Someone with database write access can still rewrite the whole tail.
- Owners can export the audit log, with hashes, to up to 5 signed HTTPS webhooks or syslog-over-TLS receivers. Delivery is at least once from a per-destination cursor, leased to one process at a time, with backoff (`audit_export_test.go`, `TestPostSignedSignsTimestampAndBody`, `TestSendSyslogOverTLS`).
- Account linking is checked by tests in `takeover_test.go`. A password planted for an address before its owner signs in with a provider is cleared, with its sessions and tokens, when the provider signs in. The "Add a password" email lets the mailbox owner choose the password. With system mail on, sign-up stores no password and the person who opens the "Confirm your email" link chooses it (`TestConfirmLinkOpenerChoosesPassword`, `TestConfirmReplacesPasswordStoredBeforeTheChange`). A reset also revokes API tokens.
- Sign-in attempts are counted before the password is checked, under a lock on the address, with at most 4 waiting per process (`TestSignInLimitHoldsUnderParallelGuesses`). A cleared planted password is recorded in the audit log and the owner can add one later (`TestOwnerCanAddPasswordAfterPlantedOneIsCleared`). Mailed links work once under a race (`TestAuthLinkIsUsedOnceUnderRace`).
- Approving a baseline or an exception needs a person. A receiving team does not see the owner's people, notes or unshared server ids (`receiver_privacy_test.go`).
- Optional system SMTP (`ESA_SMTP_*`) for password confirmation and reset. Messages are HTML, with a plain-text copy. A password account cannot sign in until it opens the link and chooses its password there. Google sign-in does not, and the same verified email joins the existing account. Off unless the host is set. Sends are limited to 3 an hour per address and 10 an hour per client.
- Invite and share links carry their token in the URL fragment, and the page sends it in a request body, so proxy access logs do not hold it. Links issued with the token in the path keep working until they expire (`TestLinkTokenRoutes`, and the invite and share tests in `teams_test.go` and `sharing_test.go`).
- Personal spaces, organizations with owner, admin, and viewer roles, extra teams that grant admin on chosen groups, invites, and groups shared between organizations with view or operate access (tests in `teams_test.go`, `roles_test.go`, `sharing_test.go`, and `isolation_test.go`). `ESA_BETA_LIMITS` (off by default) caps a user at one organization besides their personal space and each account at 10 servers.
- Two-factor sign-in with an authenticator app (TOTP), recovery codes, a code step after password and provider sign-in, and an organization setting that requires it of every member (`twofactor_test.go`, `twofactor_org_test.go` in `fleet`, `twofactor_test.go` in `auth` and `api`, `totp_test.go` with the RFC test vectors).

### Server helper hardening

- `container-update` refuses compose files others can write, and the `authorized_keys` audit does not follow a `~/.ssh` link that leads outside the home (`TestContainerUpdateRefusesFilesOthersCanWrite`, `TestAuthorizedKeysRefusesLinkedSSHDirectory`). The SSH installer checks the helper and its own script by hash on root-owned copies.
- The access report reads the keywords of `sshd -T` in any case. OpenSSH 10.6 prints `PasswordAuthentication` where older versions print `passwordauthentication`, and read as the older form only, password login that was on showed as off (`TestAccessReadsSSHSettingsInAnyCase`). The mixed-case output was seen on OpenSSH 10.6p1 on macOS, not on a Linux package.
- The helper refuses a protected, network or power unit under any of its alias names (`TestServiceActionRefusesAliasesOfProtectedUnits`), and refuses `upgrade-exec` over SSH.
- An owner can rotate the account's SSH key from the settings page. Each SSH server gets the old and the new key, esa logs in with only the new key, and then the old key is removed. Servers it cannot reach or whose helper lacks `set-control-key` keep the old key and are listed. Finishing needs every server, or a forced finish. The flow resumes after a restart and runs in one control plane at a time (`TestKeyRotationMovesServersAndRetiresTheOldKey`, `TestKeyRotationResumesAfterRestartAndHonoursTheLock`, `TestKeyRotationKeepsTheOldKeyWhenTheNewOneFails`). The `set-control-key` file rules are in `TestSetControlKeys*`. Tested against in-process SSH servers and a fixture directory, not yet on a real server. The original account key still signs outbound agent commands.

- A sudo login kept with `keepLogin` expires after `ESA_KEPT_LOGIN_TTL` (default `24h`). An expired login is never used, a job deletes it every minute with a `server.kept_login_expire` audit entry, and an admin can delete it sooner from the server's settings tab. Logins kept before this change expire one TTL after upgrade. Only admins of the owning organization see whether a login is kept (`TestKeptLoginExpires`, `TestDeleteKeptLogin`, `TestKeptLoginHiddenFromViewersAndShares`, `TestMigrateBackfillsKeptLoginExpiry`).

### Outbound agent and Rocky Linux 9

- Outbound agent commands are signed with the account key and checked by the agent against a pin entered at install (`TestOutboundAgentCommandsAreSigned`, `TestAgentWithPinRunsOnlySignedCommands`). The pin is shown once with the credential.
- Outbound HTTPS polling, server-bound expiring credentials, recent-person registration and rotation, revocation, encrypted command/result queues, claim-once delivery, result receipts, and expired-task cleanup are implemented. The agent invokes only the installed typed helper. It refuses shell programs, internal upgrade execution, redirects, and self-uninstall. A reviewed explicit root installer and systemd service are included for amd64 and arm64. Outbound upgrades require durable helper idempotency. See [outbound-agent.md](outbound-agent.md).
- Rocky Linux 9 has RPM inventory, RPM CycloneDX identities, fail-closed security metadata, architecture-specific approved updates, and reboot checks. A DNF transaction is resolved, checked, and committed in one process. Unapproved dependencies, erasures, kernel removal, system versionlocks, and untrusted signatures are refused. Other RHEL-family releases remain unsupported. An isolated container verifies package operations; a Rocky VM reboot and external production deployment are not claimed.

### Web app, CLI, MCP, and deploy

- The web app in a real browser at desktop and phone widths. `ESA_SEO` (off by default) publishes `robots.txt`, `/sitemap.xml`, and `/llms.txt` for the landing page, pricing, privacy policy, terms, and `/docs`, and adds JSON-LD (`SoftwareApplication`, `WebSite`, `TechArticle`, `FAQPage`, `BreadcrumbList`) to those pages. A self-hosted install leaves it off.
- A plans dialog and a `/pricing` page. Nothing is charged. Self-Hosted is available from the source. Managed Cloud is marked coming soon. The numbers live in `packages/plans`.
- Public docs at `/docs` in the web app, rendered from `apps/web/src/content/docs`. They include a FAQ, guides for agentless monitoring and automatic security updates, and comparisons with Cockpit and Ansible.
- The source tree is under AGPL-3.0-only. The web footer links to the source and shows the running version and commit (`ESA_SOURCE_URL`, `ESA_VERSION`, `ESA_COMMIT`).
- Terms of Service and Privacy Policy for the hosted beta, in `TERMS.md` and `PRIVACY.md`, rendered at `/terms` and `/privacy`.
- CLI: login, status, servers, groups, runs (with `--wait`), alerts.
- MCP: tools follow scopes; `fleet_summary`, `list_groups`, `list_updates`, `start_run`.
- MCP is read only until an owner turns on "Allow MCP to make changes". The control plane refuses changes with `mcp_read_only`, also when an MCP token calls `/api` directly, and on a shared server it checks the owning organization's setting too. Tested in `fleet/mcp_test.go`, `fleet/sharing_test.go`, and `api/mcp_test.go`. The Organization page and token form were not checked in a browser in this change.
- Deploy through GitHub Actions to a self-hosted runner, with secrets in the `production` environment.

### Defences check

- The helper's `defences` action is tested against a fixture directory and canned program output (`hostops/defences_test.go`): it finds a key with limiting options and no forced command, a rules file that fails its test, drift between saved and live `INPUT` rules, a CrowdSec source with no reads, a stale bouncer, a missing `DOCKER-USER` rule, fail2ban with no jail, a package with no source, a source for another release, a logrotate error, and an unclaimed Portainer. It returns no rule text and no log path from an error, runs only listings and dry runs, and names what it could not parse as a gap.
- The control plane runs it once an hour, opens `defence` alerts, and opens a critical `risky_service` alert for an unclaimed setup page (`fleet/defences_test.go`). A report that could not read a part keeps the findings of that part, and a part it did read can still resolve its own. An unreachable server resolves nothing. A complete clean report resolves everything.
- Saved firewall rules that will not load, and an unclaimed setup page, block esa's own reboot until fixed or accepted as a risk (`TestDefenceFindingsAlertBlockARebootAndResolve`).
- A ban on the address esa connects from, or on another server enrolled by address, is a finding (`TestSummarizeDefences`, `TestOwnAddressesAreTheCallerAndServersEnrolledByAddress`).
- A container holding a Docker socket that Docker has replaced is a finding from the watch check (`TestAStaleSocketIsADefenceFinding`).
- The first short-lived container from an image opens one notice, after a silent first read (`TestAContainerThatCameAndWentIsReportedOncePerImage`).
- The CPU alert names the busiest process, its parent, and its age (`TestTheCPUAlertNamesTheBusiestProcess`).
- The helper reports the key exchange methods sshd accepts, and a list it cannot read in full is a gap (`hostops/defences_kex_test.go`). The control plane opens `kex-no-post-quantum` when none is post-quantum and `kex-classical` when sshd has one and still accepts methods other than `curve25519-sha256`. A gap keeps the last list and its finding, and a server without sshd has neither (`fleet/defences_kex_test.go`). The security tab shows the method esa's own SSH session negotiated, read from the open connection (`TestPoolReportsTheNegotiatedKeyExchange`). An older helper shows the list as not read until it is reinstalled. A report with no list from an older helper, or from a server esa has just logged in to over SSH, is a gap and resolves nothing (`TestWithKexGap`). The call that reads the session from the pool inside the hourly check is not covered by a test. A helper downgraded by hand behind the outbound agent can look like a server without sshd for up to a day.
- Missing data clears nothing: a damaged stored summary, a socket that could not be compared, a held firewall lock, a 404 from something that is not Portainer, and a detector that just started are each tested (`TestASummaryThatCannotBeReadResolvesNothing`, `TestDefencesDoNotGuess`).
- The hourly call runs in the background. That path, and two overlapping calls for one server, are not covered by a test. `ssh-dispatch` passing the caller address is tested as a function (`TestWithCallerUsesTheAddressSSHDSaw`), not through a real sshd.
- None of this has run on a real server. The CrowdSec, fail2ban, and dnf output formats are written from their documentation.

## Known gaps

- The defences check knows one setup page (Portainer), compares only the IPv4 `INPUT` chain of iptables files, does not match a banned range against your addresses, and does not look up servers enrolled by name.
- The key exchange check reads sshd's settings on disk with `sshd -T`. A change sshd has not loaded yet already counts, and options on the daemon's command line and other SSH servers on the host are not seen. esa's SSH client has no `sntrup761` method, so on a server whose only post-quantum method is `sntrup761` (OpenSSH before 9.9) its own session uses `curve25519-sha256`, and a server that accepts only `sntrup761` cannot be reached over SSH. The outbound agent has no SSH session, so no session method is shown for it.
- An unreachable server is not reported as "possibly banned by its own blocker". The self-ban finding appears only while esa can still log in.

- Following logs live.
- The watch check polls. A container that starts and is removed within 5 minutes is seen only through Docker's event log, by image name, and not at all after Docker restarts. Outbound connections and which files a session reads are not seen.
- The compose check reads one file at a time. It does not follow `extends` or `include`, does not read env files, reads only files owned by users who can act as root, and finds idle files only in `/opt`, `/srv`, `/root`, `/docker`, `/data` and home directories, one level deep.
- The watch check goes by bind addresses. It cannot see a cloud firewall, so a port closed upstream is still reported until its notice is accepted as a risk.
- A configurable poll interval (fixed at 1 minute).
- CLI commands for organizations, teams, and sharing. They are in the web app and the API only.
- Passkeys (WebAuthn). Two-factor sign-in uses authenticator app codes only. An administrator cannot reset another user's two-factor sign-in; the operator deletes the row in the database.
- On a run shared with another organization, the overall status can reflect servers that organization cannot see.
- RHEL-family releases other than Rocky Linux 9. A Rocky VM reboot and an external production deployment on Rocky have not been verified.
- A new helper action needs a helper reinstall on older servers. The server page lists what a reinstall would add.
- One SSH key per server. Every server of an account accepts the same key; rotation replaces it on all of them at once.
- Rotating the key that signs outbound agent commands. Agents pin it, so SSH key rotation leaves it in place.

## Helper compatibility, key rotation, and multiple processes

- A helper that speaks a protocol other than 1 is refused. The control plane sends an action only when the helper listed it, and the server page lists what a reinstall would add. A run whose servers lack an action it needs is refused with `helper_incompatible` before it starts. A stored capability list that is not valid JSON allows no action. Report revision 2 is required for a complete access or security report. An older helper is shown as not ready, and its last complete exposure summary is kept. SSH key fingerprints from a current helper are listed on the Keys page. The list is not every way to log in.
- A self-hosted install can re-seal stored secrets with `esa reseal` after setting `ESA_MASTER_KEY` to `<new>,<old>`. Remove the old key only when the command says the live rows use the current key. Backups taken before that still need the old key.
- Two control plane processes will not both start maintenance on the same server. The lock is a PostgreSQL advisory lock held for the run, and a second lock per run keeps a starting process from taking over a run another process still holds. Schedule slots, the Monday summary, and notification sends are claimed in the database. Which process polls is a lease: one process holds it for 70 seconds and renews it each cycle. Poll back-off is stored on the server row.

## Capacity

Measured with `TestPollLoad` (`apps/esa/internal/fleet/poll_load_test.go`): in-process SSH servers that answer `status` after 1.2 seconds, like a real server, and 55 second cycles.

| Healthy servers |        Dead servers | Concurrency | Polled in one cycle | Cycle time |
| --------------: | ------------------: | ----------: | ------------------- | ---------: |
|             300 |                   0 |           8 | all 300             |     46.0 s |
|           1,000 |                   0 |           8 | 360                 |     55.0 s |
|           1,000 |                   0 |          64 | all 1,000           |     19.6 s |
|           1,000 | 50, before back-off |          64 | all 1,000           |     37.0 s |
|           1,000 |  50, after back-off |          64 | all 1,000           |     19.6 s |

Concurrency 64 is the default. Going by the 1,000-server result, one control plane should poll about 2,500 servers a minute at that setting (not measured beyond 1,000); raise `ESA_POLL_CONCURRENCY` for more. Poll back-off is stored on the server row, so a restart does not immediately retry a failing login. One process holds the poll for 70 seconds and renews it; another process skips that cycle. Action rate limits are one shared count in PostgreSQL. Password sign-in limits, sign-up attempts, and mail send counts are shared rows in PostgreSQL, so a second process does not get its own quota. A queued notification is a database row. The process that stored it tries to send at once; every process sends what is still queued, and the claim stops a second send. The board loads every server of a space every 15 seconds, which is fine at the default cap of 500 servers per space.

## Active worker ownership

Maintenance checks the original advisory-lock connections before every helper call in a run and every 5 seconds while waiting. Losing one cancels that worker. It leaves unfinished server rows for recovery and does not finish a run or advance its next batch. Reconnecting to PostgreSQL is not proof of ownership. Tests disconnect the worker after an install was sent and verify that the next batch stays queued, then that another worker follows the first install and starts only the remaining one.

Two-admin plans have a database guard as well as API checks. A proposal written by an older binary inherits the group's requirement. A single approval cannot move it to approved or executing. An older group update cannot turn off required plans while the two-admin requirement remains enabled. Tests exercise those older write shapes against the current schema. The executable matrix also starts baseline `b74e5f2` and the current binary against one database, testing proposals and refused single approvals through both versions. It is a supported baseline matrix, not every historical release.

## Operator-run reachability evidence

`esa servers probe` attempts a TCP connection from the operator's machine to the enrolled server host and submits typed evidence. The API checks owning-group admin access and the actions scope. Reads use server visibility. A view or operate share cannot submit evidence for its owner. The security tab and MCP expose the latest attempt and last complete observation. Missing, failed, stale, and reached are separate states. Reports older than the latest attempt cannot replace it. An enrolled address change invalidates previous evidence. The control plane does not probe external addresses or change a server. Each server has at most 128 source and port pairs; the CLI connection timeout is 5 seconds and evidence freshness is 15 minutes.

## Scanner and retention decisions

[scanner-comparison.md](scanner-comparison.md) records actual offline Grype 0.122.0 and Trivy 0.76.2 results on one synthetic SBOM. Grype remains the supported optional scanner. The tools and databases are not bundled or redistributed. Their software licences are Apache-2.0; operators supply their own scanner and feeds, whose terms still apply. Fewer matches are not evidence of better accuracy.

`ESA_REPORT_RETENTION` optionally prunes old resolved notices and superseded scans. The latest scan, unresolved notices, run reports, and backup receipts are kept. It defaults off. The audit hold also pauses report deletion. The published hosted policy uses these same settings; production deletion is enabled only by explicit deployment variables. See [configuration.md](configuration.md).

## Build channels

`main` is production; `nightly` is an isolated preview channel. Changes merge to `nightly` first and move to `main` only after that. If `main` is ahead, reset `nightly` to `main`. CI validates the exact commit, publishes amd64/arm64 control-plane and web images to GHCR, then deploys their exact digests through the existing Server One runner. Nightly has independent secrets, restricted sign-in, its own database/networks/project, and bounded resource use. Pull requests never publish or deploy. The self-hosting guide covers source builds and published images. See [deployment.md](deployment.md).

## Recent fixes

The first hosted nightly CI run exposed two cases that local checks had missed. Approval timestamps now use PostgreSQL microsecond precision so the first and second approval return the same expiry on nanosecond clocks. Maintenance lock sessions use separate run/server pools, preserving query capacity on small hosts. A regression runs more maintenance work than the available two-connection pools and requires every run to finish.

Multi-platform web publication builds the portable JavaScript bundle on the builder CPU. This avoids an ARM64 Vite/Rolldown compile that stalled under QEMU; the image build rejects regular `.node` and `.so` files in the server output. Image publication has a 30-minute timeout.

Notification retries return an unavailable response when no notification transport is configured. They leave the failed delivery unchanged. The database test fixture cancels its background context before closing the store, preventing notification workers from outliving their test.

Both hosted deployment environments use Free Beta limits: 10 servers per space and one organization besides the personal space. An unset GitHub environment variable now keeps those beta limits enabled instead of falling back to the self-hosted limits.

APT upgrade logs now report systemd services that need a restart when needrestart is installed. The check runs in list-only mode and its result is separate from the package outcome and reboot marker.

Stable GitHub releases use a version tag on a verified `main` revision. The release workflow publishes matching versioned GHCR tags and records both digests in the release notes.

Releases attach the `esa`, `esa-helper` and `esa-agent` binaries for amd64 and arm64, the outbound installer, and `SHA256SUMS`, copied from the control plane image by digest. Each file has a Sigstore bundle, and both image digests are signed, with cosign keyless signing in a job that is the only one with `id-token: write`. The publish job checks every bundle before it creates the release. The enroll script takes `ESA_HELPER_SHA256` to pin a helper hash from a verified release. The workflow has not run yet, so no published release has been verified with these commands; the script was run locally with stand-ins for docker, cosign and gh. See [deployment.md](deployment.md#verify-a-release).

Scan imports preserve each installed version and image when merging advisory aliases. Automatic scans record attempts separately from coverage and scan the least recently attempted eligible servers first. An inventory error records an unknown check and only stops maintenance if that check is blocking. Queued notifications preserve whether an alert resolved.

Outbound enrollment and credential changes link to sign-in when a session is too old. A successful sign-in returns to the appropriate form for the admin to retry.
