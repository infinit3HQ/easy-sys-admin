---
title: Features
metaTitle: Features: monitoring, updates, and cleanups
description: Status, updates, cleanups, schedules, services, containers, logs, reports, alerts, spaces, tokens, and the audit log.
---

Everything below is in the hosted beta. The CLI does not yet cover organizations, teams, or sharing. Those are in the web app and the API.

## Status

Each ready server is polled about once a minute. The snapshot includes CPU, memory, load, disks and inodes, network, time sync, whether a reboot is required, failed systemd units, and a Docker summary.

Samples are kept 48 hours by default. Hourly averages are kept 90 days. Charts for a short window use the raw samples. Longer windows use the hourly averages. A server that stops answering is polled every 5 minutes instead of every minute. The TCP connect gives up after 5 seconds.

The board loads the servers in the current space every 15 seconds. Select a status count to see those servers and their reasons. Select Servers to see all statuses. A server whose helper is too old to collect the exposure summary is counted at the top of the board.

Each server can carry a short note. It stays in the control plane and is shown on the board. It is not sent to the machine.

On a server's status tab, the fullest disk can show about how many days it has until it fills. The estimate uses up to 14 days of samples. A flat or shrinking disk shows no estimate.

## Updates

The pending list splits security updates from the rest. Held packages are shown.

On an overdue security update notice, choose **Draft patch plan** to propose the packages that reached the alert threshold on that server. A known-exploited advisory offers the same action when a fresh host scan identifies an installed Debian or RPM package and its pending version contains a listed fix. Debian candidates may be newer than the fixed version. RPM candidates must match the listed version. Held packages are excluded. The notice shows the plan, its approvals and its run result. A fresh package check or scan resolves the notice when the finding clears.

An update run installs security updates only, or all pending updates, in batches. The group's batch size is how many servers are upgraded at the same time. The failure limit stops the run after that many servers fail. The rest are skipped. The default is one server at a time, and stop at the first failure. The server that hosts the control plane is always in a batch of its own.

The upgrade runs in a transient systemd unit, so closing the SSH session does not kill `apt`. Existing config files are kept. `needrestart` is told to list services instead of restarting them. After the upgrade, the run can reboot if the group asks for that and the server says a reboot is required. A scheduled reboot skips the control plane's own server. A reboot you start yourself does not use that skip.

The control plane waits for a new boot time, then checks that containers with a restart policy came back.

Checking the list (`updates --refresh`) runs `apt-get update` and does not install anything.

## Cleanups

A cleanup run can do three things:

| Cleanup     | What it removes                                                                                                                    |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Build cache | Idle Docker build cache. Skipped while a build is running. Not a full cache prune.                                                 |
| VS Code     | Old copies under `.vscode-server` in `/root` and in `/home/*`. The newest copy, and any copy a running process is using, are kept. |
| Journal     | `journalctl --vacuum-size`. The size looks like `200M` or `1G` and must be at least 50M. The default is `200M`.                    |

A measure run reports how much space those cleanups would free and changes nothing. A cleanup started on named servers, rather than on a group, cleans build cache and VS Code copies and leaves the journal alone.

## Schedules

Each group has a cleanup schedule and an update schedule, in a timezone you set. A slot runs once. A slot missed by more than an hour is recorded as missed. A schedule that is off does not run.

## Services

The services tab lists loaded systemd services, failed ones first. You can start, stop, or restart one `.service` unit. Protected units such as `ssh`, `sshd`, and Docker cannot be stopped. Network and firewall units cannot be acted on. Power, reboot, and rescue units cannot be started from this list.

## Containers

The containers tab shows state, health, restart count, and compose labels. You can start, stop, or restart one container. An image check compares the local image with the registry.

Pulling and recreating is one compose service at a time. Containers whose names start with `traefik`, `authentik`, `portainer`, or `crowdsec`, or a prefix you set on that server, need you to confirm the exact name.

## Logs

Journal lines for one unit, or the log of one container. The API allows 1 to 1000 lines. The default is 200. A text filter is cut at 200 characters. Reading logs needs the `logs:read` scope on a token, and admin rights on that server's group.

## Access and security reports

The Keys page lists each fingerprint across the servers you can see, and lets an admin give it a name. The list is only the standard `authorized_keys` files of accounts with a login shell. A key in another file, or one installed by a certificate, is not included. Naming a key does not change the server. Looking up a name shows where that name still appears in the files a current helper has read. A missing row is not proof that access was removed. An admin can approve the keys currently recorded on one server. Later checks report a key that appears, disappears, or changes its restriction. The approval does not change the server. A helper older than the current report is marked, and its last complete summary is kept instead of being replaced with an empty one.

The access report lists users with a login shell, whether each password is locked, empty, or set, and the fingerprints of their SSH keys. It does not return the password hash or the key. It lists sudo rules from `/etc/sudoers` and `/etc/sudoers.d`, including `NOPASSWD` and `ALL`. Aliases are not expanded, and includes that point outside that directory are skipped. It also shows who is in the sudo and docker groups, recent logins, failed SSH attempts, and the SSH server's password, root, empty-password, public-key, and forwarding settings.

The security report lists listening ports, the user that owns each socket, and whether the socket is on every interface, on loopback, or on one address. A `docker-proxy` socket is joined to the container that publishes it. A port Docker publishes is listed even when `ss` does not show it, and its firewall result is unknown, because Docker can bypass ufw. The report shows ufw rules when ufw is active, up to 40 lines. nftables is named only. It also shows unattended-upgrades. CrowdSec and fail2ban are shown only when that server has them installed. The same page shows restic or Borg result files from `/var/lib/esa/recovery` when an operator put them there. Esa does not run those tools. A success in the file is not proof the data can be restored.

The board keeps a short summary of that picture, refreshed about once an hour: sockets listening on all interfaces, sockets on one address, those SSH flags, the firewall name, extra uid 0 accounts, and `NOPASSWD ALL` rules. A socket on every interface is not proof that a network can reach it. A socket on one address is not proof either way. If a check does not run, the summary names that gap instead of treating the missing list as a clean result. The summary shows when it was last collected and when the control plane last tried. The user list and login addresses are not stored. A helper older than this summary says so, and its empty fields are not treated as a clean result. Reinstall the helper to collect it.

An exposure alert is off until you turn it on under alert settings. It fires for password login, empty passwords, root password login, no firewall, an extra uid 0 account, or a `NOPASSWD ALL` rule. Host key changes, weak exposure, and old security updates also appear in the review list. A host key change cannot be snoozed.

A maintenance window, set under alert settings, quiets ordinary notices for at most 7 days. Checks still run. A host key change and a new SSH key are still sent.

After a package upgrade, the control plane reads status again. A failed unit that was not already failed, or more unhealthy or restarting containers than before, fails that server. A problem that was already there does not. A batch can then stop.

A group can store up to eight checks: a TCP connect, an HTTP GET or HEAD, a systemd service, or a container. Each one uses the server's enrolled address. You cannot type a different host. HTTP does not follow a redirect. A blocking failure stops that server, before apt and again after. An advisory failure is written on the run and the upgrade continues. When you start an update you can mark canaries. Those servers go first. If one of them fails, the others are skipped. You can watch the canaries for up to 10 minutes. The checks repeat every 15 seconds, and a failure skips the rest. The run page and `GET /runs/{id}/report` list the packages, the checks, and why a server was skipped.

An agent can propose a typed plan. The Plans page is where a person approves or rejects it. A token cannot approve. Approval lasts 30 minutes. Running it twice returns the same run. A token that can read logs cannot run a plan.

Two more alerts are on by default. A new socket on all interfaces, and a new SSH key, each send one notice. The socket notice does not claim the internet can connect. The first report seeds the baseline and does not alert. A security update that is still pending after 7 days also alerts. The wait is the number of days in alert settings. The board already turns yellow as soon as a security update is pending.

When ufw is active, each listening socket says whether ufw allows it, denies it, or does not mention it. Sockets on every interface that ufw does not mention are counted on the board. If fail2ban is installed, each jail shows how many addresses it currently bans. If CrowdSec is installed, the report shows how many decisions are active. The addresses are not collected. A server without either tool is not marked for that. An SSH key shows its `from=` restriction, and whether it forces a command. The command text is not shown. A uid 0 key with neither restriction is marked.

Scheduled jobs lists cron entries and systemd timers. Cron command lines are hidden from a token that cannot read logs, because those lines often contain secrets.

A group with two or more servers that have a current exposure summary lists where they differ: password login, root login, firewall, and sockets listening on all interfaces. A socket that is not on every server in the group is named. Reachability is not verified.

## Alerts

An alert fires after its condition has held for the duration you set, and it resolves when the condition clears. Kinds include disk, inodes, memory, CPU, unreachable, failed unit, unhealthy container, certificate expiry, failed run, host key change, exposure, a new socket on all interfaces, a new SSH key, and security updates that have been waiting. Exposure is off until you enable it. The new-port and new-key notices fire once. An admin can mark them reviewed or snooze them for at most 7 days. A snooze comes back on its own. A later event for the same thing opens it again. Reviewing or snoozing does not change the server. Notifications are stored before they are sent, and a restart retries them. Five failures leave the delivery marked dead. A maintenance window quiets ordinary notices and does not hide a host key change or a new SSH key. A security update alerts after the number of days you set, 7 by default.

Every 5 minutes, and right after a server reboots, a watch check looks for four more things. It is on by default.

- A risky service: the Docker API on TCP port 2375, a Portainer agent published without `AGENT_SECRET`, or a database or cache on an address that is not private. This one is reported even when it was already there at the first check, and esa will not reboot the server while a critical one is open. Accept the notice as a risk, with a reason, when a cloud firewall closes the port.
- A new container that can reach the host: privileged, on the host network or PID namespace, or with the host disk, the Docker socket, or an `.ssh` directory mounted.
- An SSH login with a key that is in none of that login's key files, or with a key added in the last 72 hours, or root logging in without a key. This notice cannot be snoozed.
- A new or changed startup file: a systemd unit, a cron file, or a program in `/usr/local/bin`.

The same check reads the compose files on the server: the ones running projects were started from, and the ones in `/opt`, `/srv`, `/root`, `/docker`, `/data` and home directories. A service that runs privileged, shares the host's processes, mounts a sensitive host path for writing, or publishes a Portainer agent without `AGENT_SECRET` opens an alert. A mounted Docker socket, a database published to every address, and a password written in the file are listed on the server's security tab as warnings. esa reports the name of the variable, never its value.

The watch check also reports a container that holds a Docker socket Docker has since replaced, which happens after a Docker upgrade: the container runs and cannot reach Docker. And it reads Docker's event log for containers that started and were removed between two checks. The first one from an image opens a notice. Docker's log names only the image and is lost when Docker restarts, so this is partial evidence.

Once an hour a defences check looks for protection that looks fine and is not working. It is on by default. Each finding is a "defence" alert, except the unclaimed Portainer, which is a risky service.

- An SSH key with `restrict`, `permitopen`, or `no-pty` and no forced command. It can still run any command.
- Saved firewall rules that fail their own test, so the next boot comes up without them. esa will not reboot the server while this is open. Also saved rules that differ from the live ones.
- CrowdSec that reads no log lines, has no bouncer, has one that stopped asking, or does not cover published container ports. fail2ban with no jail.
- A ban by the server's own blocker on the address esa connects from, or on another of your servers.
- An sshd that accepts no post-quantum key exchange method, or that has one and still accepts older methods a client may prefer. A session made with an older method can be recorded now and decrypted later. The security tab also shows the method esa's own session negotiated.
- Installed packages that no source can update, an apt source that names another release, and a logrotate error.
- A Portainer whose setup page nobody has claimed. This one is a critical risky service, and it blocks a reboot.

A tool that is not installed has no finding. What esa could not read is listed as not read, never as clean. esa changes nothing for any of these.

The CPU alert fires at 90% for 10 minutes by default and names the busiest process, its parent, and how long it has run.

The first check of containers, keys, and startup files sets the baseline and sends nothing. The check reads bind addresses and cannot see a cloud firewall. It polls, so a container that starts and is removed within 5 minutes is seen only in Docker's event log. It never changes the server. The server's security tab shows the last check and what it could not read. The helper on older servers needs a reinstall first.

A socket notice resolves when a complete check no longer sees any of its recorded sockets. A grouped notice keeps the full list even when its message shows only eight sockets. A failed socket or Docker-port read leaves the notice open. Older grouped notices without a stored list stay open because esa cannot tell whether every socket has gone. Resolution does not prove that the port is unreachable.

Channels are ntfy, a generic webhook, Discord, Slack, and email. You can send a test message. Certificate checks are a list of TLS endpoints the control plane connects to.

On Monday after 08:00 UTC, each space with a channel gets one summary if there is something to say: unreachable servers, security updates that have been waiting at least 7 days, and new sockets on all interfaces or SSH keys from the past week. A quiet week sends nothing. If the control plane is down that Monday, that week is skipped.

## Organizations and spaces

|                            | Personal space    | Organization                               |
| -------------------------- | ----------------- | ------------------------------------------ |
| Who is in it               | Only you          | Members you invite                         |
| Roles                      | You are the owner | Owner, admin, viewer                       |
| Can be deleted             | No                | Yes, by an owner, after they type the name |
| Can receive a shared group | No                | Yes                                        |

On the hosted beta you can own one organization besides the personal space. A self-hosted install with the beta caps turned off allows 20 organizations you own, unless that setting is changed.

A viewer can read the organization. An admin manages members, teams, servers, groups, runs, logs, and alerts. An owner can also rename or delete the organization and appoint another owner. There is always at least one owner.

Extra teams grant admin on the groups you pick. A member of an extra team can run those groups and read their logs. They still cannot add or delete servers, share groups, or change alerts for the whole organization.

An invite is a one-time link, valid 7 days. A share link is the same idea for handing a group to another organization, as view or operate. The owning space keeps the SSH key, the schedules, and the alerts.

## API tokens and scopes

Create a token under Settings, API tokens. Copy it then. It is stored as a hash and cannot be shown again. Choose an expiry of 30, 90, or 365 days. The API default, when a client does not send one, is 90 days. Every token expires. The allowed range is 1 to 365 days.

| Scope       | Allows                                                      | Who can grant it                                        |
| ----------- | ----------------------------------------------------------- | ------------------------------------------------------- |
| `read`      | Board, servers, groups, runs, alerts. Always included.      | A viewer                                                |
| `logs:read` | Server and container logs                                   | An admin, or a viewer who is in at least one extra team |
| `actions`   | Runs, service and container actions, reboots, update checks | An admin, or a viewer who is in at least one extra team |
| `admin`     | Servers, groups, alert rules, channels, certificates        | An admin                                                |

A new token has only `read`. Add the other scopes only when you need them. A token made "For an MCP client" counts as MCP on every request, and MCP can change nothing until an owner turns on "Allow MCP to make changes". Turn it off for a CLI token.

A token works in the space where it was created. Demoting or removing a member limits or disables their tokens at once. A token cannot create or revoke tokens, and cannot create or accept invites or share links.

## Audit log

The activity page is the audit log. Each change is recorded with the actor and a short detail. Calls are marked web, API, MCP, or system. The log is kept until the account is deleted, unless the install sets `ESA_AUDIT_RETENTION`. It does not contain passwords, private keys, or token secrets.

Each space's log is a hash chain. An owner can press "Check the chain" on the activity page to find a row that was changed or deleted after it was written. Someone with write access to the database could still rewrite the whole log, so keep an outside copy if you need proof. An owner can add up to 5 audit export destinations under Settings: a signed HTTPS webhook or a syslog server over TLS. esa sends every row with its hash, at least once.

## Responsibility and two-admin approvals

The notice page lets an admin assign one current member of the owning space. Assignment does not grant access, resolve the notice, or change the server. The notice history records assignment changes. A member leaving the space clears their assignments. People viewing a shared server do not see the owning space's assignee names.

A group's settings can require two different admins to approve maintenance plans. Add a second admin before enabling it. Both admins must have signed in within the last 15 minutes. The first approval expires after 30 minutes; the second cannot extend it. An approver leaving or losing the admin role prevents execution. Tokens cannot approve or lower this requirement.

Critical exposure, host-key changes, new SSH keys, known-exploited advisories, and approved-access changes cannot be snoozed or accepted as a risk. You can still mark them reviewed and add a note.

## Reachability from a probe you run

The security tab shows TCP observations submitted by machines you choose. Run `esa servers probe web-01 --source office --port 443` from the network you want to check. Use your scheduler to repeat it every 5 minutes. Evidence becomes stale after 15 minutes. A successful connection means reached from that probe, not from the whole internet. A refused or timed-out connection means not reached from that probe. A DNS or local network error is unknown. The last complete observation stays visible after an unknown attempt. Changing the server's enrolled address invalidates its old observations.

Only an admin of the owning group can submit evidence, using an API token with the actions scope. A viewer can read evidence for servers they can see. Esa does not start an external probe service or alter a firewall. No probe evidence means unknown reachability.

## Retention

The hosted retention policy is 365 days for audit entries and 90 days for resolved notice history and superseded vulnerability scan reports after the operator enables pruning. While pruning is off, those records stay longer. Open, reviewed, snoozed, and accepted notices stay. The latest scan stays even if it is stale, so an expired result does not look clean. Run reports and backup evidence receipts stay until the account is deleted. An audit hold pauses pruning.

Self-hosted installs keep all of this history by default. The operator can configure `ESA_AUDIT_RETENTION` and `ESA_REPORT_RETENTION` in the environment. A person in the app cannot shorten them.

## Outbound connections and Rocky Linux 9

Servers without incoming SSH can use the [outbound agent](/outbound-agent). Registration and credential rotation require a recently signed-in space admin. The agent runs the same typed helper actions, with expiring commands and no automatic replay after a disconnect.

Rocky Linux 9 supports RPM inventory, security metadata, and approved DNF updates. Install `dnf-utils` for reboot checks. The helper refuses unapproved dependencies, package erasures, kernel removal, versionlocks, and untrusted signatures. Other RHEL-family releases remain unsupported.
