---
title: Agentless Linux server monitoring
metaTitle: Agentless Linux server monitoring over SSH
description: Watch CPU, memory, disks, failed units, and Docker on your Linux servers without a monitoring daemon. What Easy Sys Admin installs, what it collects, and how often.
---

Most monitoring tools put a daemon on every server that sends metrics out or opens a port for a collector. Easy Sys Admin works the other way round. The control plane connects to each server over SSH about once a minute, asks a small helper for a status snapshot, and closes the session. No process stays running, and nothing listens on the network.

## What goes on the server

Enrollment adds three things:

- A system user named `esa`, with a home owned by root.
- One program at `/usr/local/lib/esa/esa-helper`.
- One sudo rule: `esa ALL=(root) NOPASSWD: /usr/local/lib/esa/esa-helper *`

The SSH key for `esa` is forced to run the helper's dispatcher, with `restrict`, so it cannot forward ports or open a terminal. The helper accepts only actions it knows. Removing all three is in [Remove a server](/remove-a-server).

"Agentless" here means no daemon and no open port. The helper is a program on disk, and it runs only while the control plane is connected.

## What it collects

Each snapshot has:

- CPU, memory, and load
- Every real disk, with space and inodes
- Network and time sync
- Failed systemd units, and whether a reboot is required
- A Docker summary

About once an hour the control plane also reads a short exposure summary: sockets listening on all interfaces, SSH login settings, the firewall, extra uid 0 accounts, and `NOPASSWD ALL` sudo rules. Pending package updates are checked on a slower cycle.

## How often, and for how long

|                                         | Value               |
| --------------------------------------- | ------------------- |
| Status poll                             | About once a minute |
| Poll of a server that stopped answering | Every 5 minutes     |
| TCP connect timeout                     | 5 seconds           |
| Raw samples kept                        | 48 hours by default |
| Hourly averages kept                    | 90 days             |
| Board refresh in the browser            | Every 15 seconds    |

The status tab estimates how many days the fullest disk has left, from up to 14 days of samples.

## Alerts

An alert fires when its condition has held for the time you set, and resolves when it clears. Kinds include disk, inodes, memory, CPU, unreachable, failed unit, unhealthy container, certificate expiry, failed run, and host key change. Delivery is ntfy, a webhook, Discord, Slack, or email. The full list is in [Features](/features).

## Trade-offs

- A poll every minute is not a replacement for second-level metrics. The interval is fixed.
- Logs are read on request. They are not followed live.
- The control plane must reach each server on SSH. A server behind NAT, or without incoming SSH, can use the [outbound agent](/outbound-agent). That is a service on the server, and it makes outgoing HTTPS requests only.
- The host key is pinned at enrollment. A changed key stops all work on that server until an admin accepts the new one.

## Start

The [Quickstart](/quickstart) enrolls a first server on the hosted beta. To run the control plane yourself, see [Self-hosting](/self-hosting).
