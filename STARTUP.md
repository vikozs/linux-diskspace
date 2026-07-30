# linux-diskspace

Startup document. Status: draft for review.

## Purpose

Fleet disk-space tool. Reads Linux hosts from a txt file, SSHes in, escalates
via sudo, discovers what is consuming disk and inodes, and optionally reclaims
space (truncate logs, delete rotated logs, vacuum journald, clean package
cache, remove old kernels) behind per-host confirmation.

Sits between linux-audit (read-only discovery) and linux-harden (approval-gated
mutation). Discovery is always safe. Reclaim is off by default and gated.

Target environment: RHEL 9 fleets, password-based SSH with domain service
accounts, interactive sudo escalation. Same as the other two tools.

## Architecture

Two modes in one tool.

- `discover`: read-only. Collects df, df -i, du top-N, known-culprit scan,
  deleted-open-file scan. Emits a plan JSON of candidate reclaim actions plus
  a human report. Nothing is mutated.
- `apply`: consumes a plan JSON. For each action it re-validates against live
  state (file still exists, re-measure size), shows target path and freeable
  bytes, asks per-host confirmation, then executes and records actual bytes
  freed.

Why the plan is re-validated at apply time: disk state is volatile. A plan from
an hour ago can reference a rotated log that logrotate already removed, or miss
a file that has since grown. Config state in linux-harden is stable enough to
skip this; disk state is not. Apply never trusts stale numbers.

Plan JSON stays consistent with `PLAN_SCHEMA.md` so the tool family remains
coherent, but reclaim execution lives in linux-diskspace, not linux-harden.
Truncate / vacuum / clean are a different action class than hardening.

Python orchestrator generates and runs bash on the remote, same model as
linux-audit and linux-harden.

## Discovery features (read-only)

- Host list from txt: skip blank lines and `#` comments.
- `df` per filesystem in bytes; `df -i` for inodes. Inode exhaustion is a
  separate failure mode from byte exhaustion and is caught independently.
- Threshold flagging: only report hosts over X% bytes or Y% inodes.
- `du -x` top-N per flagged filesystem, depth-capped, with a timeout so it does
  not hang on huge trees. `-x` keeps du on one filesystem so numbers match the
  df line.
- Known-culprit scan: /var/log, journald size, /var/cache, core dumps, old
  kernels, large rotated/compressed logs (.gz, .xz, .1, .old).
- `lsof +L1` for deleted-but-open files. This is the "df full, du empty" case:
  a process holds a deleted file open, so the blocks are not freed. Report the
  process and PID; do not act (see reclaim).

Diagnostics surfaced, not acted on:
- Deleted-open files (needs process restart or truncate of /proc/PID/fd, both
  delicate).
- ext4 reserved blocks (5% root reserve can show 100% to a non-root writer
  while root has headroom). Note: RHEL 9 root is xfs by default, so this
  applies only to any ext4 mounts.

## Reclaim policy (gated, off by default)

Action depends on whether something holds the file open.

| Target | Default action | Reason |
|---|---|---|
| Current logs (/var/log/*.log, messages, secure) | truncate | daemon holds open; delete frees nothing until reopen and can break logging. Truncate frees immediately. |
| Rotated/compressed logs (.gz, .xz, .1 ...) | delete | nothing holds them open; usually the biggest easy win |
| journald | vacuum | never touch files directly; use `journalctl --vacuum-size` / `--vacuum-time` |
| Package cache (/var/cache/dnf) | clean | `dnf clean packages`; regenerable |
| Old kernels | remove, keep current + N | via dnf only, never file deletion; harder gate |
| Core dumps (coredump, core.*) | delete | regenerable, often large |
| /tmp, /var/tmp | report by default; opt-in age-based delete | active processes may use them, so deletion is gated behind an explicit `--tmp-max-age-days D` (files older than D days only, disabled unless set) |
| App logs outside /var/log | report only | too app-specific; operator can add explicit paths via config |
| Deleted-open files | report only | truncating a live process fd can corrupt output; name process/PID and let the operator decide |

Rules:
- Truncate uses `truncate -s 0` (or `: >`) in place, never delete-and-recreate.
- Never follow symlinks. Resolve target with realpath, operate on the real
  path, re-check it is still inside an allowed tree.
- Freeable bytes are measured, and re-measured at apply time.

## Protected paths

Hardcoded deny list. Each candidate is canonicalized with realpath first, then
checked against the list, so a symlink cannot escape a protected tree.

- /etc
- /boot (kernel files; removal only via dnf, never direct file ops; never the
  running kernel)
- /proc, /sys, /dev (virtual filesystems)
- /bin, /sbin, /lib, /lib64, /usr except cache subdirs (system binaries/libs)
- /root, /home (user data)
- Live data dirs: /var/lib/mysql, /var/lib/pgsql, /var/lib/docker and similar
  (deleting these frees space by destroying data)
- The tool's own working dirs and staged temp files

## Output

Combination:
- Plan JSON (interface between discover and apply; consistent with
  PLAN_SCHEMA.md).
- Human report. Excel via reused `xlsx_safe.py` for the fleet view, plus a
  plain-text per-host summary for quick reads.
- Action record per host on apply: what was truncated/deleted/vacuumed and
  bytes actually freed.

## Reused artifacts

- `ssh_exec.py`: staged temp-file two-round-trip, password via stdin or env
  never argv, sudo escalation. Reuse as-is.
- `xlsx_safe.py`: Excel output.
- `PLAN_SCHEMA.md`: plan JSON shape (extend for reclaim action types).
- Build stamp printed at startup and in output, per existing practice.

## CLI sketch

```
linux-diskspace discover --hosts hosts.txt --threshold 80 --inode-threshold 85 \
    --top 15 --du-depth 3 --du-timeout 60 --workers 8 \
    --out plan.json --xlsx report.xlsx
linux-diskspace apply --plan plan.json --workers 8 [--tmp-max-age-days D]
```

Report-only is the default of discover. Nothing mutates without apply plus
per-host confirmation. `--workers` defaults to 8 in both modes, matching
linux-audit's default. Plan JSON and Excel are both emitted by default from
`discover` (JSON is the interface `apply` consumes; Excel is generated
alongside it, not gated behind a separate flag).

## Safety summary

- Read-only discovery default; mutation is a separate explicit mode.
- Per-host confirmation showing target path and freeable size, linux-harden
  style.
- Realpath canonicalization + protected deny list on every reclaim target.
- Live re-validation at apply time.
- Protected paths and report-only categories cannot be overridden by config.

## Decisions (resolved 2026-07-30)

1. Old-kernel keep count: current + 2.
2. Parallelism default: 8 workers (`--workers 8`), matching linux-audit's
   `--workers` default (`ThreadPoolExecutor`, see `linux_audit.py`). Applies
   to both `discover` and `apply`.
3. /tmp and /var/tmp: opt-in age-based delete via `--tmp-max-age-days D`,
   disabled unless explicitly set; report-only remains the behavior when the
   flag is absent.
4. Output: plan JSON and Excel both emitted by default from `discover`, not
   gated behind separate flags.
