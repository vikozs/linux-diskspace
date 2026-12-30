# Reclaim plan schema

`linux_diskspace.py discover --out plan.json` writes a machine-readable
reclaim plan intended as the **input to `linux_diskspace.py apply`** (and to
any other consumer that wants a structured view of what is consuming disk
and inode space across a fleet).

The Excel workbook and text report are prose for humans. This file is
structured data for a machine: not *"/var/log is 91% full"* but
`{class, action, path, freeable_bytes}`.

```bash
python3 linux_diskspace.py discover --hosts hosts.txt --out plan.json
```

- **Schema:** `linux-diskspace.reclaim-plan`
- **Version:** `1.1` (1.1 added `du_top_inodes`, `du_note` and the `journal` detail)

## Contract

Consumers **must**:

1. Assert `schema == "linux-diskspace.reclaim-plan"` and refuse unknown
   **major** versions. Minor bumps are additive only; new keys may appear,
   existing keys keep their meaning.
2. Treat `action == "report_only"` as **never actionable**. These entries
   (currently just `deleted_open`) exist to surface a diagnostic, not to be
   applied.
3. Re-validate every candidate against the live host before acting on it.
   The plan is a snapshot; disk state is volatile and changes faster than
   the config state a tool like linux-harden works from. `linux_diskspace.py
   apply` re-resolves each path with `realpath`, re-checks it against the
   protected-path deny list, and re-measures its size before doing anything.
4. Ignore unknown `class`/`action` values rather than guessing.
5. Never bypass the protected-path deny list. It is not part of this schema
   because it is not configurable — see `linux_diskspace.py`'s
   `PROTECTED_PREFIXES`.

## Top level

| Field | Type | Notes |
|---|---|---|
| `schema` | string | Always `linux-diskspace.reclaim-plan`. |
| `schema_version` | string | `major.minor`. |
| `generated` | string | ISO 8601 with timezone offset. |
| `generator` | object | `{tool, version, build}`. |
| `params` | object | The discover options the plan was produced with: `threshold`, `inode_threshold`, `top`, `du_depth`, `du_timeout`, `keep_kernels`, `journal_keep_size`, `tmp_max_age_days`. |
| `summary` | object | `hosts_total`, `hosts_ok`, `hosts_unreachable`, `filesystems_flagged`, `candidates`, `freeable_bytes_estimate`. |
| `hosts` | object[] | One entry per reachable host. |
| `unreachable` | object[] | `{host, error}` for hosts that failed to collect; keeps the fleet view complete. |

## Host

| Field | Type | Notes |
|---|---|---|
| `host` | string | The connection target label (`user@host:port` form as applicable). |
| `connect` | object | `{target, user, port}` — what `apply` reconnects with. Not itself sensitive; no passwords are ever stored here. `host` must be the label of this target, and unique; `apply` refuses the plan otherwise. |
| `hostname` | string | FQDN as reported by the host itself. |
| `filesystems` | object[] | One entry per real (non-pseudo) filesystem — see below. |
| `kernel_current` | string | Running kernel (`uname -r`). |
| `kernels_installed` | string[] | All installed kernel versions, oldest first. |
| `tmp_usage` | object[] | `{path, size_bytes}` for `/tmp` and `/var/tmp`, always collected (informational; see `class: tmp` below for what becomes actionable). |
| `candidates` | object[] | Reclaim candidates — see below. |

### `filesystems[]`

| Field | Notes |
|---|---|
| `mountpoint`, `fstype`, `filesystem` | As reported by `df -PT`. Pseudo filesystems (`tmpfs`, `proc`, `overlay`, etc.) and read-only images are excluded entirely. |
| `size_bytes`, `used_bytes`, `avail_bytes`, `use_pct` | Byte-level usage. |
| `inode_use_pct` | From `df -PTi`. Inode exhaustion is a **separate** failure mode from byte exhaustion — `flagged_bytes` and `flagged_inodes` are independent booleans. |
| `flagged` | `flagged_bytes or flagged_inodes`. |
| `du_top` | `[{path, size_bytes}, ...]`, largest first. Only populated for flagged filesystems — `du -x` (single-filesystem, depth-capped, timeout-guarded) is not run against healthy ones. |
| `du_top_inodes` | The same shape, where `size_bytes` is the **number of files**. Only for filesystems flagged by inodes. |
| `du_note` | Why the lists are partial (`du` ran out of time or the connection failed), else `null`. |

## Reclaim candidate

```json
{
  "id": "rotated_log:/var/log/messages-20260710.gz",
  "class": "rotated_log",
  "action": "delete",
  "path": "/var/log/messages-20260710.gz",
  "freeable_bytes": 41943040,
  "detail": {}
}
```

| Field | Notes |
|---|---|
| `id` | Stable-ish identifier, unique per host. Not a cross-host join key. |
| `class` | What kind of thing this is. See table below. |
| `action` | What `apply` will do if approved. `report_only` is never applied. |
| `path` | Absolute path, or `null` for host-wide actions (`journal`, `old_kernel`). |
| `freeable_bytes` | Measured at discover time. **Re-measured at apply time** — this field is an estimate, not a promise. `null` where not knowable in advance (`old_kernel`). |
| `detail` | Class-specific extra data (see below). |

## Classes and actions

Each class has exactly one action. `apply` refuses a plan where they do not match.

| `class` | `action` | `detail` | Notes |
|---|---|---|---|
| `current_log` | `truncate` | — | `/var/log/*.log`, `messages`, `secure`, `cron`, `maillog`, `boot.log`. A daemon holds these open; `apply` uses `truncate -s 0` in place, never delete-and-recreate. |
| `rotated_log` | `delete` | — | Already-rotated/compressed logs (`.gz`, `.xz`, `.bz2`, `.old`, `.N`), and dated names (`messages-20260710`) not written to for an hour. Nothing holds these open. |
| `coredump` | `delete` | — | `/var/lib/systemd/coredump`, `/var/crash`. |
| `tmp` | `delete` | `{min_age_days}` | Only present when discover was run with `--tmp-max-age-days`. Re-checked for age again at apply time, not just existence. |
| `journal` | `vacuum` | `{usage_bytes, keep_size}` | Never touches journal files directly; `apply` runs `journalctl --vacuum-size=<SIZE>` (`--journal-keep-size`, default `100M`). |
| `dnf_cache` | `clean` | — | `/var/cache/dnf`; `apply` runs `dnf clean packages`. Only the packages are counted, as the metadata stays. |
| `old_kernel` | `remove` | `{current, installed, remove_candidates, keep_kernels}` | `apply` does **not** trust `remove_candidates` — it re-runs `dnf repoquery --installonly --latest-limit=-N` live and removes whatever that returns *now*, keeping the running kernel plus `keep_kernels` others. Never removed via direct file deletion. |
| `deleted_open` | `report_only` | `{command, pid}` | A process holds a deleted file open (`lsof +L1`); the "df full, du empty" case. Never acted on — restarting the process or truncating `/proc/PID/fd/N` are both delicate and host-specific. |

Not covered at all:

- ext4 reserved-block headroom (root's 5% reserve can show 100% to a
  non-root writer).
- App logs outside `/var/log`: too application-specific for a generic rule.
  They show up only as part of `du_top`.

## Worked example

```python
import json

plan = json.load(open("plan.json"))
assert plan["schema"] == "linux-diskspace.reclaim-plan"
assert plan["schema_version"].split(".")[0] == "1"

for host in plan["hosts"]:
    actionable = [c for c in host["candidates"] if c["action"] != "report_only"]
    for c in sorted(actionable, key=lambda c: c["freeable_bytes"] or 0, reverse=True):
        print(f"{host['host']}: {c['class']} {c['path'] or ''} "
              f"(~{c['freeable_bytes']} bytes)")
```

## Design notes

- **Only flagged filesystems get a `du` pass.** Deciding what is "flagged"
  requires `df` first, so discovery runs in two phases per host rather than
  running `du -x` speculatively everywhere.
- **`old_kernel` is a single candidate per host, not one per kernel.**
  Kernel removal is re-derived live at apply time (see above), so shipping a
  per-version snapshot in the plan would just be stale data an implementer
  might be tempted to trust.
- **No backup/rollback here**, unlike linux-harden's plans. Reclaim actions
  are inherently one-way (a truncated log or a vacuumed journal has no
  meaningful "previous state" to restore without re-consuming the space you
  just freed), so the safety model is upfront: re-validation, protected
  paths, and a human confirming freeable bytes before anything runs.

## Privacy

The plan describes what is filling up your fleet's disks, including file
paths that may be sensitive (application names, usernames under `/home` if
ever surfaced). Treat it like the Excel report. `.gitignore` excludes
`plan.json`, `*.plan.json`, and the apply results/reports; keep it that way.
