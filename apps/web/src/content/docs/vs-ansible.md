---
title: Easy Sys Admin and Ansible
metaTitle: Ansible vs Easy Sys Admin for patching
description: Ansible runs playbooks you write. Easy Sys Admin watches a fleet and runs a fixed set of maintenance actions on a schedule. When to use each, and how they fit together.
---

[Ansible](https://docs.ansible.com/ansible/latest/getting_started/index.html) and Easy Sys Admin both reach Linux servers over SSH without a daemon on each machine. Ansible is a general automation tool. You describe the state you want in playbooks, and Ansible makes the server match. Easy Sys Admin does a small number of jobs that every fleet needs, and keeps a board of what each server looks like right now.

## Short answer

Use Ansible to build and configure servers: packages, files, users, services, anything you can describe. Use Easy Sys Admin to watch those servers and keep them patched and clean without writing or scheduling playbooks. Many people will want both.

## How they differ

|                         | Ansible                                                                      | Easy Sys Admin                                                                                                  |
| ----------------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| What runs on the server | Python modules copied over SSH for each task                                 | One helper program, run through one sudo rule. No shell.                                                        |
| What it can change      | Anything a playbook describes                                                | A fixed list: package updates, cleanups, service and container start, stop, and restart, compose pulls, reboots |
| Status and history      | Not its job. A run reports what it changed.                                  | Polled each minute, 90 days of history, a board for the fleet                                                   |
| Alerts                  | Not built in                                                                 | Disk, memory, unreachable servers, failed units, certificates, new SSH keys, waiting security updates, and more |
| Schedules and a web UI  | Not in `ansible-core`. AWX and Red Hat Ansible Automation Platform add them. | Built in. Each group has a cleanup schedule and an update schedule.                                             |
| Rolling updates         | `serial` and `max_fail_percentage` in a playbook                             | Batch size and failure limit on each group, canaries, and up to eight health checks                             |
| Guard rails             | Whatever the playbook author writes                                          | Enforced in the helper: no volume or image pruning, protected units, a pinned host key, no shell                |
| Access control          | Whoever can run the playbook and hold the keys                               | Organizations, roles, scoped API tokens, and an audit log of every change                                       |

Rolling updates in Ansible are described in its [strategies guide](https://docs.ansible.com/ansible/latest/playbook_guide/playbooks_strategies.html).

## When Ansible is the better tool

- You need to install software, write config files, or create users.
- You build new servers and want them to come out the same each time.
- You need an action that Easy Sys Admin does not have. Its action list is fixed, and that is deliberate.

## When Easy Sys Admin is the better tool

- You want a live board of CPU, memory, disks, failed units, and Docker across every server.
- You want security updates installed every week without writing a playbook or running a scheduler.
- You want people on your team, or an AI tool, to run maintenance without handing them root SSH keys.
- You want an alert when something goes wrong between runs.

## Using both

Build servers with Ansible. Enroll each one in Easy Sys Admin with the one-time command from the board. The command lasts 15 minutes and works once. Then let Easy Sys Admin's group schedules handle updates and cleanups, and keep Ansible for configuration changes. Changes Ansible makes outside Easy Sys Admin do not appear in its activity log.

See the [Quickstart](/quickstart) to enroll a first server, and [Automatic security updates](/automatic-security-updates) for how update runs work.
