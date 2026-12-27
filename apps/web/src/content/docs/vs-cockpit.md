---
title: Easy Sys Admin and Cockpit
metaTitle: Cockpit vs Easy Sys Admin
description: Cockpit is a web console that runs on one server. Easy Sys Admin is one board for many servers, reached over SSH. When to use each, and how they run together.
---

[Cockpit](https://cockpit-project.org) and Easy Sys Admin both put Linux administration in a browser. They solve different problems. Cockpit is a console for one machine at a time. Easy Sys Admin is a board for a fleet, with schedules and alerts, and it has no shell by design.

## Short answer

Use Cockpit when you want to manage one server by hand in a browser: storage, networking, accounts, a terminal. Use Easy Sys Admin when you want to see many servers on one page and let updates and cleanups run on a schedule, with limits on what can go wrong.

## How they differ

|                    | Cockpit                                                                                                                                       | Easy Sys Admin                                                                            |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Where it runs      | On each server. `cockpit-ws` listens on port 9090, started on demand by systemd.                                                              | A control plane on another host. Nothing from Easy Sys Admin listens on managed servers.  |
| How you log in     | A system account on that server                                                                                                               | Your Easy Sys Admin account, with Google, OIDC, or a password                             |
| Many servers       | The host switcher connects to other machines over SSH. Cockpit 322 deprecated it. It is off by default on Fedora 41 and later and on RHEL 10. | Every server in the space is on one board, refreshed each minute                          |
| Shell              | A terminal in the browser                                                                                                                     | None. The `esa` key cannot open a terminal.                                               |
| Updates            | Install updates on the server you are viewing                                                                                                 | Group schedules, security only or all, in batches, with a failure limit and health checks |
| Cleanups           | Not a built-in task                                                                                                                           | Docker build cache, old VS Code server copies, and the journal, on a schedule             |
| History and alerts | Metrics for the machine you are viewing                                                                                                       | 90 days of history. Alerts by ntfy, webhook, Discord, Slack, or email.                    |
| Teams              | Linux users and groups on each machine                                                                                                        | Organizations with owner, admin, and viewer roles, shared groups, and an audit log        |
| Automation         | The web UI                                                                                                                                    | An HTTP API, the `esa` CLI, and an MCP endpoint                                           |

The Cockpit details come from its [manual](https://docs.cockpit-project.org/cockpit-guide/latest/guide/cockpit-manual.html), the [Cockpit 322 release notes](https://cockpit-project.org/blog/cockpit-322.html), and Red Hat's [RHEL 10 notes on the web console](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/considerations_in_adopting_rhel_10/the-web-console).

## When Cockpit is the better tool

- You manage one or two machines and want to click through their settings.
- You need to change disks, network interfaces, or user accounts from a browser. Easy Sys Admin does not change network or firewall units at all.
- You want a terminal in the browser. Easy Sys Admin will not open one. Work that needs a shell uses your own SSH client.

## When Easy Sys Admin is the better tool

- You have more servers than you want to log in to one by one.
- You want security updates installed on a schedule, a few servers at a time, with the run stopping after a set number of failures.
- You want an alert when a disk fills, a server stops answering, a new SSH key appears, or a security update has waited 7 days.
- You do not want a web service listening on every server.
- You want an AI tool or a script to read the fleet through a scoped API token.

## Running both

They do not conflict. Easy Sys Admin's security report will list Cockpit's port 9090 as a listening socket, and say whether it listens on every interface. If you keep Cockpit only for occasional hands-on work, you can [change its listen address](https://docs.cockpit-project.org/cockpit-guide/latest/guide/listen.html) to loopback and reach it through an SSH tunnel.

To try Easy Sys Admin on a server that already runs Cockpit, follow the [Quickstart](/quickstart).
