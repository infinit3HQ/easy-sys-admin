---
title: FAQ
metaTitle: Frequently asked questions
description: Short answers about what Easy Sys Admin installs, what it supports, what it costs, and what it will not do.
---

## What is Easy Sys Admin?

Easy Sys Admin is a web app for people who administer their own Linux servers. It shows every server on one board, installs package updates, and cleans disks on a schedule. The same data is available to the `esa` CLI, to an HTTP API, and to AI tools over MCP.

## Does it install an agent on my servers?

It installs no daemon. Enrollment creates a system user named `esa`, puts one helper program at `/usr/local/lib/esa/esa-helper`, and adds one sudo rule that lets `esa` run only that helper. The helper does not listen on the network. The control plane connects to the server over SSH when it needs something. Servers that cannot accept incoming SSH can use the [outbound agent](/outbound-agent) instead. That one is a systemd service, and it makes outgoing HTTPS requests only.

## Which Linux distributions does it support?

Debian and Ubuntu, with package updates through APT, and Rocky Linux 9, with package updates through DNF and `dnf-utils`. Other RHEL-family releases are not supported. Servers can be amd64 or arm64. The outbound agent supports Ubuntu 24.04 and Rocky Linux 9.

## What does it cost?

The hosted public beta at easysysadmin.app is free. Each space can hold 10 servers, 20 in total across your personal space and one organization. Self-Hosted is the same software under AGPL-3.0-only, free for any use, including commercial use. Managed Cloud is not available yet and has no price. Nothing is charged. See [Plans](/pricing).

## Can I run it myself?

Yes. The control plane is one Go program with PostgreSQL, and the web app is one Node program. The source tree ships a Docker Compose file for a single host behind Traefik. The default cap is 500 servers per account, and that number is a setting. See [Self-hosting](/self-hosting).

## How does it install security updates?

Each group has an update schedule in a timezone you choose. A run installs security updates only, or all pending updates, in batches. You set how many servers upgrade at once and how many failures stop the run. The upgrade runs in a transient systemd unit, so a dropped SSH session does not kill `apt` halfway. See [Automatic security updates](/automatic-security-updates).

## What will it never do on a server?

It never deletes Docker volumes, never removes an image a container is using, and never runs `docker system prune`. It never stops `ssh`, `sshd`, or Docker, and never touches network or firewall units. A scheduled reboot skips the server that hosts the control plane. There is no shell, and the `esa` key cannot open a terminal. These rules are enforced in the helper. See [How it works](/how-it-works).

## What happens when a server's SSH host key changes?

Every connection pins the host key accepted at enrollment. If the server presents a different key, the handshake stops before any credential is sent. The server is marked failing, polls and runs skip it, and a critical alert opens. An admin then accepts the new key on the server page by confirming the fingerprint that was presented.

## Can an AI assistant use it?

Yes. The web app serves an MCP endpoint at `/mcp`. An agent connects with an API token you create, and it can do only what that token's scopes and your role allow. MCP is read only until an organization owner turns on "Allow MCP to make changes". Typical questions are "Which servers are low on disk?" and "What failed last night?". See [MCP](/mcp).

## Who can see my servers?

A personal space is private to you. An organization has owners, admins, and viewers, and extra teams can grant admin on chosen groups. A group can be shared with another organization as view or operate. The API checks every request. The activity page records every change with the actor.

## How is it different from Cockpit or Ansible?

Cockpit is a web console that runs on each server. Ansible runs playbooks you write. Easy Sys Admin watches many servers from one board and runs a fixed set of maintenance actions on a schedule. See [Cockpit](/vs-cockpit) and [Ansible](/vs-ansible).
