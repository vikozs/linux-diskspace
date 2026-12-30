# linux-diskspace

**Fleet disk/inode space discovery and gated reclaim over plain SSH + sudo.
Read-only by default. Reclaim is a separate, explicit, per-host-confirmed
step.**

`linux_diskspace.py` reads a list of hosts, connects over SSH, escalates with
sudo, and either **discovers** what is consuming disk and inode space (never
mutates anything) or **applies** an approved reclaim plan against the live
host (re-validates everything first).

Sits alongside [linux-audit](https://github.com/vikozs/linux-audit)
(read-only inventory/hardening baseline) and
[linux-harden](https://github.com/vikozs/linux-harden) (approval-gated config
remediation): same transport, same safety posture, different concern —
this one is disk space, not configuration.

> Only run this against systems you are explicitly authorised to access.

---

## Contents

- [What it does](#what-it-does)
- [Safety model](#safety-model)
- [Discovery features](#discovery-features-read-only)
- [Reclaim policy](#reclaim-policy-gated-off-by-default)
- [Protected paths](#protected-paths)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [The approval flow](#the-approval-flow)
- [Outputs](#outputs)
- [Command-line options](#command-line-options)
- [Limitations](#limitations)
- [License](#license)

## What it does

1. **`discover`** (read-only): connects to every host, collects `df`/`df -i`
   per filesystem, runs `du -x` on filesystems over threshold, scans known
   disk-space culprits (logs, journald, dnf cache, core dumps, old kernels),
   and checks for deleted-but-open files with `lsof +L1`. Writes a plan JSON,
   an Excel report, and a plain-text summary. **Nothing is ever modified.**
2. **`apply`**: consumes that plan JSON, but does not trust it — every
   candidate is re-validated against the live host (path still exists,
   current size, still outside the protected-path deny list) before it is
   ever shown to you.
3. Shows you exactly what it found per host — path, action, freeable bytes —
   and asks for confirmation, per host.
4. Executes only what you approved, and records actual bytes freed.

## Safety model

- **Read-only by default.** `discover` never mutates anything, full stop.
- **A human approves every reclaim action**, per host. `apply` refuses to
  run without a TTY — there is deliberately no unattended mode.
- **The plan is a snapshot; disk state is not.** Unlike config state
  (linux-harden's territory), disk state changes constantly — a log
  logrotate already rotated, a core dump already cleaned up. `apply`
  re-measures everything live rather than trusting the plan's numbers.
- **Hardcoded protected-path deny list**, not configurable. Every candidate
  path is resolved with `realpath` first (so a symlink cannot point you at
  `/etc` or `/home`) and checked against the deny list twice — once during
  re-validation, once again immediately before the mutating command runs.
- **Truncate in place, never delete-and-recreate**, for logs a daemon holds
  open (emptied in place, not `rm` + touch).
- **Old kernels only via `dnf`**, never direct file deletion — and `apply`
  re-derives the removal list live (`dnf repoquery --installonly
  --latest-limit=-N`) rather than trusting the plan's snapshot.
- **No unattended mode, no config override** for the protected-path list or
  the report-only categories (`/tmp`,`/var/tmp` without an explicit
  `--tmp-max-age-days`; deleted-open files, ever).

## Discovery features (read-only)

- Host list from a text file: blank lines and `#` comments skipped, same
  format as linux-audit/linux-harden.
- `df -PT -B1` (bytes) and `df -PTi` (inodes) per real filesystem. Pseudo
  filesystems (`tmpfs`, `proc`, `overlay`, ...) and read-only images
  (`squashfs`, `iso9660`) are excluded. Byte exhaustion
  and inode exhaustion are flagged **independently** — a filesystem can be
  fine on bytes and full on inodes, or vice versa.
- `du -x` top-N, depth-capped, timeout-guarded — but **only on filesystems
  already flagged** by the `df` pass. Discovery runs in two phases per host
  so a healthy filesystem never pays for a `du` walk it doesn't need. A
  filesystem short of inodes is listed by number of files (`du --inodes`), and
  a `du` that ran out of time is marked as partial.
- Known-culprit scan: current logs under `/var/log` (truncate candidates),
  already-rotated/compressed logs (`.gz`, `.xz`, `.bz2`, `.old`, `.N`, and
  dated names such as `messages-20260710` that have been idle for an hour;
  delete candidates), journald disk usage, packages in `/var/cache/dnf`, core dumps,
  installed vs. running kernels.
- `lsof +L1` for deleted-but-open files — the "`df` full, `du` empty" case: a
  process holds a deleted file open, so the blocks are never freed by
  anything short of the process closing or reopening the file. Reported
  (process + PID), never acted on.
- Every remote probe is guarded (`have <tool> && ...`): a missing tool
  (no `lsof`, no `journalctl`, no `dnf`) is skipped, not fatal.

## Reclaim policy (gated, off by default)

| Class | Action | Why |
|---|---|---|
| Current logs (`/var/log/*.log`, `messages`, `secure`, `cron`, `maillog`) | `truncate` | A daemon holds these open; deleting frees nothing until it reopens the file, and can break logging. Truncating in place frees the space immediately. |
| Rotated/compressed logs (`.gz`, `.xz`, `.bz2`, `.old`, `.N`, `-YYYYMMDD`) | `delete` | Nothing holds these open; usually the biggest easy win. |
| journald | `vacuum` | Never touches journal files directly — runs `journalctl --vacuum-size=<SIZE>` (`--journal-keep-size`, default `100M`). |
| Package cache (`/var/cache/dnf`) | `clean` | `dnf clean packages`; fully regenerable. |
| Old kernels | `remove` | Via `dnf` only, re-derived live at apply time. Keeps the running kernel plus `--keep-kernels` others (default `2`). Not offered if `dnf` cannot list them. |
| Core dumps | `delete` | Regenerable, often large. |
| `/tmp`, `/var/tmp` | report-only by default; opt-in age-based `delete` | Active processes may use these. Pass `--tmp-max-age-days D` at discover time to propose deleting files older than `D` days; re-checked for age again at apply time. |
| App logs outside `/var/log` | none | Not looked for; they show up only in the `du` list of a full filesystem. |
| Deleted-open files | report only | Truncating a live process's open fd can corrupt its output. Process + PID are named; the operator decides. |

Rules that apply regardless of class:

- Truncate empties the file in place, never delete-and-recreate.
- Each class may only touch files under its own directories (`/var/log`,
  `/var/lib/systemd/coredump`, `/var/crash`, `/tmp`, `/var/tmp`).
- A file that was replaced after you confirmed is left alone and reported.
- Every path is resolved with `realpath` before anything touches it, and
  re-checked against the protected-path list after resolution — so a
  symlink cannot be used to escape into a protected tree.
- Freeable bytes are measured at discover time and **re-measured at apply
  time**; the plan's numbers are an estimate, not a promise.

## Protected paths

Hardcoded deny list, not overridable by any flag or config:

`/etc`, `/boot`, `/proc`, `/sys`, `/dev`, `/bin`, `/sbin`, `/lib`, `/lib64`,
`/usr`, `/root`, `/home`, and live data directories
(`/var/lib/mysql`, `/var/lib/pgsql`, `/var/lib/docker`,
`/var/lib/containers`, `/var/lib/libvirt`).

Every candidate is canonicalized with `realpath` first, then checked against
this list — a symlink cannot point out of an allowed tree and in to a
protected one.

## Requirements

**Controller** (the machine you run it from): Python 3.9+, `openpyxl`, the
system `ssh` client, and `sshpass` only if you use password SSH login.
**Targets**: SSH + sudo access, GNU coreutils/findutils, `bash`. `lsof`,
`journalctl`, and `dnf`/`rpm` are used if present and skipped if not — none
of them are hard requirements for `discover` to produce a report.

## Installation

```bash
git clone https://github.com/vikozs/linux-diskspace.git
cd linux-diskspace
python3 -m pip install -r requirements.txt
```

Optionally install it as a command:

```bash
python3 -m pip install .
linux-diskspace --help
```

## Quick start

```bash
# 1. discover: read-only, writes plan.json + plan.xlsx + plan.txt
python3 linux_diskspace.py discover --hosts hosts.txt -u admin --ask-sudo-pass

# 2. apply: re-validates live, asks per-host confirmation, then acts
python3 linux_diskspace.py apply --plan plan.json -u admin --ask-sudo-pass
```

Authentication flags match linux-audit/linux-harden: key/agent/`~/.ssh/config`
by default, `--ask-ssh-pass`/`--ssh-pass-env` for password login,
`--ask-sudo-pass`/`--sudo-pass-same-as-ssh` for sudo. Passwords travel via
stdin or environment, never argv.

## The approval flow

Per host, after live re-validation:

```
web01.example.com:
  [current_log] truncate /var/log/app/access.log  3.0G
  [rotated_log] delete   /var/log/messages-20260710.gz  40.0M
  [journal]    vacuum   to 100M, now 512.0M
  [dnf_cache]  clean    packages in /var/cache/dnf  1.0G
Apply 4 action(s) on web01.example.com? [y/N/q]
```

- `y` applies every listed action on that host; `N` (default) skips the
  host; `q` stops the whole run without touching any host, also those already
  approved.
- Anything that failed re-validation (path missing, now protected, or, for
  `/tmp`/`/var/tmp` candidates, no longer old enough) is dropped from the list
  rather than shown as a false promise. A check that could not be made, such as
  a failing `dnf`, is reported and recorded as a failure.
- A plan is refused when an action does not belong to its class, or when a host
  would connect to something other than the name shown.

## Outputs

- **`discover`**: plan JSON (the interface `apply` consumes — see
  [`docs/PLAN_SCHEMA.md`](docs/PLAN_SCHEMA.md)), an Excel report
  (`Summary`/`Filesystems`/`Candidates`/`Temporary`/`Unreachable` sheets), and a
  plain-text per-host summary.
- **`apply`**: a results JSON and an Excel report of what was applied, what
  failed, which hosts could not be reached, and actual bytes freed (not
  measured for kernels). The JSON is written before the first change and after
  every host, so an interrupted run leaves a record.

All of these files are readable by their owner only.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything asked for was done (also when nothing was approved). |
| `2` | Nothing was done: bad command line, unreadable file or refused plan. |
| `3` | Incomplete: a host was unreachable, or a check or an action failed. |
| `130` | Interrupted. |

## Command-line options

Run `linux_diskspace.py discover --help` or `linux_diskspace.py apply --help`
for the full list. The options that shape behaviour most:

| Option | Mode | Meaning |
|---|---|---|
| `--threshold`, `--inode-threshold` | discover | Flag a filesystem at or over this used% (default `80`) / inode used% (default `85`). |
| `--top`, `--du-depth`, `--du-timeout` | discover | `du` top-N, max depth, and per-filesystem timeout. |
| `--tmp-max-age-days` | discover | Opt-in: propose deleting `/tmp`/`/var/tmp` files older than `D` days. Omit for report-only. |
| `--keep-kernels` | both | Non-running kernels to keep besides the running one (default `2`; `apply` uses the plan's number unless given). |
| `--journal-keep-size` | both | `journalctl --vacuum-size` target (default `100M`; `apply` uses the plan's size unless given). |
| `--exec-timeout` | apply | Time one host may take to reclaim, in seconds (default `1800`). |
| `--force` | apply | Accept a plan older than 7 days, or one without a usable date. |
| `--workers` | both | Parallel hosts (default `8`). |

## Limitations

- ext4's 5% root reserve can show a filesystem at 100% to a non-root writer
  while root still has headroom; not specially handled. RHEL 9 root is xfs
  by default, so this only matters for ext4 mounts.
- Deleted-open files are reported, never acted on: truncating a live
  process's file descriptor is delicate and host/process-specific.
- No backup or rollback, unlike linux-harden. Reclaim actions here are
  one-way by nature (see `docs/PLAN_SCHEMA.md`); the safety model is
  upfront re-validation and confirmation rather than after-the-fact revert.

## License

MIT — see [LICENSE](LICENSE).

---

```
═══════════════════ ✠ ════════════════════
 ####     ####     ####     ####     #### 
#    #   #    #   #    #   #    #   #    #
#    #   #    #   #    #   #    #   #    #
 #####    #####    #####    #####    #####
     #        #        #        #        #
     #        #        #        #        #
 ####     ####     ####     ####     #### 
═══════════════════ ✠ ════════════════════
Five Nines be upon you, and also with you.
Kubernetes · OpenShift · High Availability
               HA-llelujah.
```

## ✠ The Church of the Eternal Cluster

*A Highly Available Faith. Keep no Pets. Declare thy state. Back up etcd.*

**The Scriptorium**

- **[ha-llelujah.dev](https://ha-llelujah.dev)** · the book, the music, and the reliquary
- **[The Music](https://ha-llelujah.dev/music)** · the sacred discography
- **[Be Reconciled](https://ha-llelujah.dev/join)** · take the vow and join the Reconciled

**The Parish**

- **[fivenines.church](https://fivenines.church)** · confession, prayer, and the living parish
- **[The Liturgical Calendar](https://fivenines.church/calendar)** · the holy days of uptime
- **[The Tithe](https://fivenines.church/tithe)** · support the Church

**The Canon (source)**

- **[church-of-the-eternal-cluster](https://github.com/vikozs/church-of-the-eternal-cluster)** · doctrine, liturgy, and scripture
- **[eternal-cluster-mcp](https://github.com/vikozs/eternal-cluster-mcp)** · the Oracle, an MCP server that diagnoses thy incidents through doctrine

## More from the Rootless One

- **[vK](https://kosir.info)**
- **[Linux Fleet Audit](https://lfa.kosir.info)**
- **[Linux Diskspace](https://lds.kosir.info)**
- **[Linux Fleet Harden](https://lfh.kosir.info)**
- **[Size OpenShift subscriptions from evidence](https://corepair.kosir.info/)**
- **[Diagnose stuck PersistentVolumes, safely](https://pvdoctor.kosir.info/)**

## Let's connect
- **[LinkedIn](https://www.linkedin.com/in/vidkosir/)**
---

<sub>An independent parody, built with love for everyone who has been paged at 03:00. Kubernetes is a trademark of the Linux Foundation. OpenShift is a trademark of Red Hat, Inc. Not affiliated with, nor endorsed by, either. They have real SLAs; we only have belief. HA-llelujah.</sub>

---
