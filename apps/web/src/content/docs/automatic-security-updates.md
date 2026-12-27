---
title: Automatic security updates
metaTitle: Automatic Ubuntu and Debian security updates
description: Install security updates on a schedule across Ubuntu, Debian, and Rocky Linux 9 servers, a few at a time, with a failure limit, health checks, and a reboot only when one is required.
---

`unattended-upgrades` keeps one Debian or Ubuntu server patched. It runs on that machine, and its log stays there, so there is no view across the fleet and no way to upgrade a few servers first. Easy Sys Admin runs updates from one place instead. Each group of servers has an update schedule, upgrades go in batches, and a run stops when too many servers fail.

## Set up a schedule

1. Put the servers in a group, for example `production`.
2. Open the group's settings and set the timezone. Schedule times are in that zone.
3. Turn on the update schedule and pick the days and the time.
4. Under What, choose Security updates only, or all pending updates.
5. Set Servers at a time and Stop after failures. The default is one server at a time, and stop at the first failure.
6. List any packages under Never upgrade.
7. Turn on "Reboot after updates when a server asks for it" if a run may reboot.

A slot runs once. A slot missed by more than an hour is recorded as missed.

## What "security only" means

On Debian and Ubuntu, security-only mode installs packages whose candidate version comes from a `-security` pocket. On Rocky Linux 9 it uses DNF security advisories. If that metadata is missing, the update check fails and asks you to refresh package lists. It does not report that there are no security updates. Held packages are skipped on both.

## What a run does on each server

- The upgrade runs in a transient systemd unit, so closing the SSH session does not kill `apt` or DNF halfway.
- Existing config files are kept.
- `needrestart` is told to list services instead of restarting them.
- If the group allows it and the server needs one, the run reboots it. The control plane waits for a new boot time, then checks that containers with a restart policy came back.
- After the upgrade the control plane reads status again. A failed unit that was not failed before, or more unhealthy containers than before, fails that server.

The server that hosts the control plane is always in a batch of its own, and a scheduled reboot skips it.

## Canaries and health checks

When you start a run you can mark canary servers. They go first. If one fails, the rest are skipped. You can watch the canaries for up to 10 minutes after their upgrade.

A group can store up to eight checks: a TCP connect, an HTTP GET or HEAD, a systemd service, or a container. A blocking check that fails stops that server before the upgrade and again after it. An advisory check is written on the run, and the upgrade continues.

## Alerts for waiting updates

The board turns yellow as soon as a security update is pending. A security update still pending after 7 days opens an alert. You can change the number of days in alert settings. Each Monday, a space with an alert channel gets one summary that lists security updates waiting 7 days or more.

## Keeping unattended-upgrades

The security report on each server shows the state of `unattended-upgrades`. Easy Sys Admin does not turn it on or off. Decide per group which one should install updates, so you know which tool changed a package.

## Records

Each run has a page that lists the packages, the checks, and why a server was skipped. The same report is at `GET /api/v1/runs/{id}/report`. The activity log records who started the run, marked web, API, MCP, or system.

Start with the [Quickstart](/quickstart), then see [Features](/features) for the full update and alert options.
