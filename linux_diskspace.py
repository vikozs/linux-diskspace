#!/usr/bin/env python3
"""
linux_diskspace.py - fleet disk/inode space discovery and gated reclaim.

Two modes:

  discover  Read-only. df/df -i per filesystem, du -x top-N on filesystems
            over threshold, a known-culprit scan (logs, journald, dnf cache,
            core dumps, old kernels), and an lsof +L1 deleted-open-file scan.
            Writes a plan JSON plus an Excel report and a text summary.
            Nothing on any host is ever modified.

  apply     Consumes a plan JSON. Re-validates every candidate against live
            state (a plan is a snapshot; disk state is volatile), shows the
            target path and freeable bytes, asks per-host confirmation, then
            executes and records actual bytes freed.

You must only run this against hosts you are authorised to access.

Typical use:
    python3 linux_diskspace.py discover --hosts hosts.txt -u admin \\
        --ask-sudo-pass --out plan.json
    python3 linux_diskspace.py apply --plan plan.json -u admin --ask-sudo-pass

hosts.txt format (one per line; blank lines and #comments ignored):
    web01.example.com
    admin@db01.example.com
    10.0.0.5:2222            # host:port
    bastion.example.com:22   # inline comments ok
"""

import argparse
import copy
import json
import os
import re
import stat
import sys
import concurrent.futures as cf
from datetime import datetime, timezone

from ssh_exec import SSHConfig, parse_hosts, run_fleet, run_one, host_label

__version__ = "1.2.0"
BUILD = "2026-12-30.1.2.0"

SCHEMA = "linux-diskspace.reclaim-plan"
SCHEMA_MAJOR = 1
SCHEMA_VERSION = "1.1"
MAX_PLAN_AGE_DAYS = 7

DEFAULT_KEEP_KERNELS = 2  # non-running kernels kept in addition to the running one

DEFAULT_JOURNAL_KEEP = "100M"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 130

ACTIONABLE = {"truncate", "delete", "vacuum", "clean", "remove"}

# The one action each class has. The action in a plan must agree, so that what is
# shown for confirmation is what will run.
CLASS_ACTIONS = {
    "current_log": "truncate", "rotated_log": "delete", "coredump": "delete",
    "tmp": "delete", "journal": "vacuum", "dnf_cache": "clean",
    "old_kernel": "remove",
}

# Filesystem types that are never real disk consumers; skipped for threshold
# flagging and du. Read-only images are always 100% full, and an overlay repeats
# the numbers of the filesystem it lies on. Keeping everything else (including
# nfs, btrfs...) means a new/unusual fstype is reported rather than silently
# ignored.
PSEUDO_FSTYPES = {
    "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "devpts",
    "mqueue", "tracefs", "debugfs", "securityfs", "pstore", "bpf", "autofs",
    "rpc_pipefs", "configfs", "fusectl", "hugetlbfs", "binfmt_misc",
    "selinuxfs", "nsfs", "ramfs", "squashfs", "iso9660", "erofs", "overlay",
}

# Hardcoded deny list. Checked against a realpath-resolved path (never the
# literal candidate path) so a symlink cannot escape a protected tree. Not
# overridable by any CLI flag or config.
PROTECTED_PREFIXES = (
    "/etc",
    "/boot",
    "/proc", "/sys", "/dev",
    "/bin", "/sbin", "/lib", "/lib64",
    "/usr",
    "/root", "/home",
    "/var/lib/mysql", "/var/lib/pgsql", "/var/lib/docker",
    "/var/lib/containers", "/var/lib/libvirt",
)


# Where each file class may live. apply refuses anything outside, so an edited
# plan or a forged listing cannot point an action at an unrelated file.
CLASS_ROOTS = {
    "current_log": ("/var/log",),
    "rotated_log": ("/var/log",),
    "coredump": ("/var/lib/systemd/coredump", "/var/crash"),
    "tmp": ("/tmp", "/var/tmp"),
}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def printable(msg):
    """Paths and errors come from remote machines, so anything that could drive
    the terminal is shown as an escape instead."""
    return "".join(c if c.isprintable() or c == "\n"
                   else c.encode("unicode_escape").decode() for c in str(msg))


def say(msg):
    enc = sys.stdout.encoding or "utf-8"
    print(printable(msg).encode(enc, "backslashreplace").decode(enc), flush=True)


def human_bytes(n):
    if n is None:
        return "?"
    n = float(n)
    for unit in ("B", "K", "M", "G", "T", "P"):
        if abs(n) < 1024.0:
            return ("%d%s" % (n, unit)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024.0
    return "%.1fE" % n


def sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def _to_int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _pct(s):
    if s is None:
        return None
    return _to_int(str(s).rstrip("%"))


def _norm(p):
    p = (p or "").rstrip("/")
    return p or "/"


def is_protected(path):
    """Prefix check against PROTECTED_PREFIXES. `path` must already be
    realpath-resolved by the caller -- this function does not touch the
    filesystem."""
    p = _norm(path)
    for prefix in PROTECTED_PREFIXES:
        prefix = _norm(prefix)
        if p == prefix or p.startswith(prefix + "/"):
            return True
    return False


# ----------------------------------------------------------------------------
# Remote collector - discover phase 1 (df, df -i, known culprits). Uniform
# across hosts except for the optional /tmp,/var/tmp age-based scan, so it is
# built once and run via ssh_exec.run_fleet like any other single script.
# Kept as a plain string (not an f-string) so $ and () are left intact.
# File names holding control characters are skipped: any local user can create
# them, and a newline in a name would otherwise forge records in this output.
# ----------------------------------------------------------------------------
# Only what `dnf clean packages` removes; the metadata stays.
_DNF_CACHE_BYTES = ("find /var/cache/dnf -type f -name '*.rpm' -printf '%s\\n' 2>/dev/null | "
                    "awk '{s+=$1} END{printf \"%.0f\\n\", s}'")

# A log rotated with a date (logrotate's dateext, the default on RHEL) ends in
# -20260710. Some programs write to such a name directly, so it must be idle.
_DATED = "-regex '.*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+' -mmin +60"
_DATED_RE = re.compile(r".*-[0-9]{8,}")

_DISCOVER_PHASE1_BASE = r'''
export LC_ALL=C
emit(){ printf '@@SECTION %s\n' "$1"; }
have(){ command -v "$1" >/dev/null 2>&1; }

emit hostname
hostname -f 2>/dev/null || hostname 2>/dev/null

emit df_bytes
df -PT -B1 2>/dev/null

emit df_inodes
df -PTi 2>/dev/null

emit kernel_current
uname -r 2>/dev/null

emit kernels_installed
for p in kernel-core kernel; do       # a minimal image has no "kernel" package
  have rpm || break
  if v=$(rpm -q "$p" --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null); then
    printf '%s\n' "$v" | sort -V; break
  fi
done

emit journal_usage
have journalctl && journalctl --disk-usage 2>/dev/null

emit dnf_cache
''' + _DNF_CACHE_BYTES + r'''

emit coredumps
find /var/lib/systemd/coredump /var/crash -xdev -type f ! -path '*[[:cntrl:]]*' -printf '%s\t%p\n' 2>/dev/null

emit rotated_logs
find /var/log -xdev -type f \( -name '*.gz' -o -name '*.xz' -o -name '*.bz2' -o -name '*.old' -o -regex '.*\.[0-9]+' -o ''' + _DATED + r''' \) ! -path '*[[:cntrl:]]*' -printf '%s\t%p\n' 2>/dev/null

emit current_logs
find /var/log -xdev -maxdepth 2 -type f \( -name '*.log' -o -name messages -o -name secure -o -name cron -o -name maillog -o -name boot.log \) ! -path '*[[:cntrl:]]*' -printf '%s\t%p\n' 2>/dev/null

emit tmp_usage
du -sb /tmp /var/tmp 2>/dev/null

emit deleted_open
have lsof && lsof +L1 2>/dev/null
'''


def build_phase1_script(tmp_max_age_days):
    extra = ""
    if tmp_max_age_days is not None:
        extra = (
            "\nemit tmp_old_files\n"
            "find /tmp /var/tmp -xdev -type f -mtime +%d" % tmp_max_age_days +
            r" ! -path '*[[:cntrl:]]*' -printf '%s\t%p\n' 2>/dev/null" + "\n"
        )
    # A missing optional tool in the last section must not fail the host.
    return _DISCOVER_PHASE1_BASE + extra + "\nexit 0\n"


def build_du_script(mounts, top, depth, timeout, inode_mounts=()):
    """Phase 2: du -x top-N on filesystems already known to be flagged, by bytes
    and, for those short of inodes, by number of files.
    Per-host (the mount list differs), so it is not run via run_fleet."""
    lines = ["export LC_ALL=C",
             "emit(){ printf '@@SECTION %s\\n' \"$1\"; }"]
    for m, name, opt in ([(m, m, "-B1") for m in mounts]
                         + [(m, "inodes:" + m, "--inodes") for m in inode_mounts]):
        lines.append("emit " + sh_quote(name))
        lines.append(
            "timeout %ds du -x --max-depth=%d %s -- %s 2>/dev/null | "
            "sort -k1,1rn | head -n %d; "
            "if [ \"${PIPESTATUS[0]}\" = 124 ]; then echo @@TIMEOUT; fi"
            % (timeout, depth, opt, sh_quote(m), top))
    return "\n".join(lines) + "\nexit 0\n"


_SECTION_RE = re.compile(r'^@@SECTION (.+)$')


def split_sections(raw):
    sections = {}
    cur = None
    for line in raw.split("\n"):        # splitlines() also breaks on \f, U+0085...
        m = _SECTION_RE.match(line)
        if m:
            cur = m.group(1)
            sections[cur] = []
        elif cur is not None:
            sections[cur].append(line)
    return sections


def _first_nonblank(lines):
    for ln in lines:
        if ln.strip():
            return ln.strip()
    return None


# The source may hold spaces (a CIFS share), so the row is read around its numbers.
_DF_RE = re.compile(r"(.+?)\s+(\S+)\s+(-?\d+|-)\s+(-?\d+|-)\s+(-?\d+|-)\s+(\d+%|-)\s+(/.*)")


def parse_df(lines, inode=False):
    """Parse `df -PT -B1` / `df -PTi` output (header + one line per fs)."""
    names = (("inodes", "inodes_used", "inodes_free", "inode_use_pct") if inode else
             ("size_bytes", "used_bytes", "avail_bytes", "use_pct"))
    out = []
    for ln in lines:
        m = _DF_RE.fullmatch(ln)
        if m:
            row = {"filesystem": m.group(1), "fstype": m.group(2)}
            row.update(zip(names, [_to_int(v) for v in m.group(3, 4, 5)]
                           + [_pct(m.group(6))]))
            row["mountpoint"] = m.group(7)
            out.append(row)
    return out


def parse_sized_list(lines):
    """`SIZE\\tPATH` per line, as produced by `find -printf` and `du`."""
    out = []
    for ln in lines:
        if not ln.strip():
            continue
        parts = ln.split("\t", 1)
        if len(parts) != 2:
            continue
        n = _to_int(parts[0])
        if n is None:
            continue
        out.append({"size_bytes": n, "path": parts[1]})
    return out


def parse_single_sized(lines):
    for ln in lines:
        parts = ln.split("\t", 1)
        if parts and parts[0].strip().isdigit():
            return int(parts[0].strip())
    return None


_JOURNAL_SIZE_RE = re.compile(r'(\d+(?:\.\d+)?)\s*([KMGT])?B?\b', re.IGNORECASE)
_SIZE_UNITS = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}


def parse_journal_usage(lines):
    text = " ".join(lines)
    m = _JOURNAL_SIZE_RE.search(text)
    if not m:
        return None
    val, unit = m.group(1), (m.group(2) or "").upper()
    return int(float(val) * _SIZE_UNITS.get(unit, 1))


def parse_kernels(lines):
    return [ln.strip() for ln in lines
            if re.fullmatch(r"\d[A-Za-z0-9._+~^-]*", ln.strip())]


def parse_size(text):
    """'100M' -> bytes, as journalctl reads it. None if it is not a size."""
    m = re.fullmatch(r"(\d+)([KMGT]?)", str(text))
    return int(m.group(1)) * _SIZE_UNITS[m.group(2)] if m else None


def parse_deleted_open(lines):
    """Best-effort parse of `lsof +L1` (COMMAND PID USER FD TYPE DEVICE
    SIZE/OFF NLINK NODE NAME). +L1 already restricts to zero-link (deleted)
    files, so every data row is a candidate; malformed rows are skipped."""
    out = []
    for ln in lines:
        if not ln.strip() or ln.startswith("COMMAND"):
            continue
        parts = ln.split(None, 9)
        if len(parts) < 10:
            continue
        command, pid = parts[0], parts[1]
        size_off, name = parts[6], parts[9]
        out.append({"command": command, "pid": pid,
                    "size_bytes": _to_int(size_off), "path": name})
    return out


def parse_du_sections(raw):
    sec = split_sections(raw)
    return {mount: parse_sized_list(lines) for mount, lines in sec.items()}


def flag_filesystems(df_rows, df_inode_rows, threshold, inode_threshold):
    inode_by_mount = {r["mountpoint"]: r for r in df_inode_rows}
    out = []
    for r in df_rows:
        if r["fstype"] in PSEUDO_FSTYPES:
            continue
        fs = dict(r)
        inode_r = inode_by_mount.get(r["mountpoint"])
        fs["inode_use_pct"] = inode_r["inode_use_pct"] if inode_r else None
        fs["flagged_bytes"] = fs["use_pct"] is not None and fs["use_pct"] >= threshold
        fs["flagged_inodes"] = (fs["inode_use_pct"] is not None and
                                fs["inode_use_pct"] >= inode_threshold)
        fs["flagged"] = fs["flagged_bytes"] or fs["flagged_inodes"]
        fs["du_top"] = []
        fs["du_top_inodes"] = []
        fs["du_note"] = None
        out.append(fs)
    return out


def add_du(filesystems, res):
    """Put the phase 2 output into the flagged filesystems. What arrived before a
    timeout is kept, and marked as partial."""
    sec = split_sections(res.stdout or "")
    for fs in filesystems:
        notes = []
        for flag, name, field in (("flagged_bytes", fs["mountpoint"], "du_top"),
                                  ("flagged_inodes", "inodes:" + fs["mountpoint"],
                                   "du_top_inodes")):
            if not fs[flag]:
                continue
            rows = sec.get(name)
            fs[field] = parse_sized_list(rows or [])
            if rows and "@@TIMEOUT" in rows:
                notes.append("partial, du ran out of time")
            elif not res.ok and (rows is None or name == list(sec)[-1]):
                notes.append("incomplete: %s" % res.error)
        fs["du_note"] = "; ".join(sorted(set(notes))) or None


def kernel_remove_candidates(current, installed, keep_extra):
    """installed is already version-sorted ascending (`sort -V` on the
    remote). Keep the running kernel plus the newest `keep_extra` others."""
    others = [k for k in installed if k != current]
    keep = set(others[-keep_extra:]) if keep_extra > 0 else set()
    return [k for k in others if k not in keep]


# ----------------------------------------------------------------------------
# discover
# ----------------------------------------------------------------------------

def parse_phase1(raw, args):
    sec = split_sections(raw)
    df_rows = parse_df(sec.get("df_bytes", []))
    df_inode_rows = parse_df(sec.get("df_inodes", []), inode=True)
    current = _first_nonblank(sec.get("kernel_current", [])) or ""
    installed = parse_kernels(sec.get("kernels_installed", []))

    tmp_old = []
    if args.tmp_max_age_days is not None:
        tmp_old = parse_sized_list(sec.get("tmp_old_files", []))

    return {
        "hostname": _first_nonblank(sec.get("hostname", [])) or "",
        "filesystems": flag_filesystems(df_rows, df_inode_rows,
                                        args.threshold, args.inode_threshold),
        "kernel_current": current,
        "kernels_installed": installed,
        "kernel_remove_candidates": kernel_remove_candidates(
            current, installed, args.keep_kernels),
        "journal_usage_bytes": parse_journal_usage(sec.get("journal_usage", [])),
        "dnf_cache_bytes": parse_single_sized(sec.get("dnf_cache", [])),
        "coredumps": parse_sized_list(sec.get("coredumps", [])),
        "rotated_logs": parse_sized_list(sec.get("rotated_logs", [])),
        "current_logs": parse_sized_list(sec.get("current_logs", [])),
        "tmp_usage": parse_sized_list(sec.get("tmp_usage", [])),
        "tmp_old_files": tmp_old,
        "deleted_open": parse_deleted_open(sec.get("deleted_open", [])),
    }


def build_candidates(host_data, args):
    cands = []

    def add(cid, cls, action, path, freeable, detail=None):
        if path and is_protected(path):
            return  # defensive; none of these scopes should ever hit this
        cands.append({"id": cid, "class": cls, "action": action, "path": path,
                      "freeable_bytes": freeable, "detail": detail or {}})

    for log in host_data["current_logs"]:
        if log["size_bytes"] and log["size_bytes"] > 0:
            add("current_log:%s" % log["path"], "current_log", "truncate",
                log["path"], log["size_bytes"])

    for log in host_data["rotated_logs"]:
        add("rotated_log:%s" % log["path"], "rotated_log", "delete",
            log["path"], log["size_bytes"])

    for cd in host_data["coredumps"]:
        add("coredump:%s" % cd["path"], "coredump", "delete",
            cd["path"], cd["size_bytes"])

    for f in host_data["tmp_old_files"]:
        add("tmp:%s" % f["path"], "tmp", "delete", f["path"], f["size_bytes"],
            {"min_age_days": args.tmp_max_age_days})

    keep = getattr(args, "journal_keep_size", None) or DEFAULT_JOURNAL_KEEP
    if (host_data["journal_usage_bytes"] or 0) > parse_size(keep):
        cands.append({"id": "journal:vacuum", "class": "journal",
                      "action": "vacuum", "path": None,
                      "freeable_bytes":
                          host_data["journal_usage_bytes"] - parse_size(keep),
                      "detail": {"usage_bytes": host_data["journal_usage_bytes"],
                                 "keep_size": keep}})

    if host_data["dnf_cache_bytes"]:
        cands.append({"id": "dnf_cache:clean", "class": "dnf_cache",
                      "action": "clean", "path": "/var/cache/dnf",
                      "freeable_bytes": host_data["dnf_cache_bytes"],
                      "detail": {}})

    if host_data["kernel_remove_candidates"]:
        cands.append({"id": "old_kernel:remove", "class": "old_kernel",
                      "action": "remove", "path": None, "freeable_bytes": None,
                      "detail": {"current": host_data["kernel_current"],
                                 "installed": host_data["kernels_installed"],
                                 "remove_candidates":
                                     host_data["kernel_remove_candidates"],
                                 "keep_kernels": args.keep_kernels}})

    for f in host_data["deleted_open"]:
        cands.append({"id": "deleted_open:%s:%s" % (f["pid"], f["path"]),
                      "class": "deleted_open", "action": "report_only",
                      "path": f["path"], "freeable_bytes": f["size_bytes"],
                      "detail": {"command": f["command"], "pid": f["pid"]}})

    return cands


def build_plan(parsed, unreachable, connect_by_label, args):
    hosts_out = []
    total_candidates = total_freeable = total_flagged_fs = 0

    for label, data in parsed.items():
        cands = build_candidates(data, args)
        total_candidates += len(cands)
        total_freeable += sum(c["freeable_bytes"] or 0 for c in cands
                              if c["action"] != "report_only")
        total_flagged_fs += sum(1 for fs in data["filesystems"] if fs["flagged"])
        hosts_out.append({
            "host": label,
            "connect": connect_by_label.get(label),
            "hostname": data["hostname"],
            "reachable": True,
            "filesystems": data["filesystems"],
            "kernel_current": data["kernel_current"],
            "kernels_installed": data["kernels_installed"],
            "tmp_usage": data["tmp_usage"],
            "candidates": cands,
        })

    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.now(timezone.utc).isoformat(),
        "generator": {"tool": "linux-diskspace", "version": __version__,
                      "build": BUILD},
        "params": {"threshold": args.threshold,
                   "inode_threshold": args.inode_threshold,
                   "top": args.top, "du_depth": args.du_depth,
                   "du_timeout": args.du_timeout,
                   "keep_kernels": args.keep_kernels,
                   "journal_keep_size": args.journal_keep_size,
                   "tmp_max_age_days": args.tmp_max_age_days},
        "summary": {"hosts_total": len(parsed) + len(unreachable),
                    "hosts_ok": len(parsed),
                    "hosts_unreachable": len(unreachable),
                    "filesystems_flagged": total_flagged_fs,
                    "candidates": total_candidates,
                    "freeable_bytes_estimate": total_freeable},
        "hosts": hosts_out,
        "unreachable": unreachable,
    }


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away.

    The files name hosts, users, paths and processes. Devices such as /dev/stdout
    are left alone.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode) and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_json(path, data):
    make_private(path)
    with open(path, "w") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def _du_lines(fs, top=5):
    return (["%s  %s" % (human_bytes(d["size_bytes"]), d["path"])
             for d in (fs.get("du_top") or [])[:top]]
            + ["%d files  %s" % (d["size_bytes"], d["path"])
               for d in (fs.get("du_top_inodes") or [])[:top]]
            + (["(%s)" % fs["du_note"]] if fs.get("du_note") else []))


def _default_sibling(path, ext):
    base, _ = os.path.splitext(path)
    return base + ext


def write_text_report(path, plan):
    lines = ["linux-diskspace discover report",
             "generated: %s" % plan["generated"]]
    s = plan["summary"]
    lines.append("hosts: %d ok, %d unreachable | filesystems flagged: %d | "
                 "candidates: %d (~%s freeable)"
                 % (s["hosts_ok"], s["hosts_unreachable"],
                    s["filesystems_flagged"], s["candidates"],
                    human_bytes(s["freeable_bytes_estimate"])))
    lines.append("")

    for h in plan["hosts"]:
        lines.append("== %s (%s) ==" % (h["host"], h["hostname"] or "?"))
        for fs in h["filesystems"]:
            if not fs["flagged"]:
                continue
            lines.append("  %s  %s  %s%% used, %s%% inodes  [FLAGGED]"
                         % (fs["mountpoint"], fs["fstype"], fs["use_pct"],
                            fs["inode_use_pct"]))
            for d in _du_lines(fs):
                lines.append("      " + d)
        for t in h.get("tmp_usage") or []:
            lines.append("  %s holds %s" % (t["path"], human_bytes(t["size_bytes"])))
        if h["candidates"]:
            lines.append("  reclaim candidates:")
            ranked = sorted(h["candidates"],
                            key=lambda c: c["freeable_bytes"] or 0, reverse=True)
            for c in ranked:
                lines.append("    [%-12s] %-10s %10s  %s"
                             % (c["class"], c["action"],
                                human_bytes(c["freeable_bytes"]), c["path"] or ""))
        lines.append("")

    for u in plan["unreachable"]:
        lines.append("!! %s unreachable: %s" % (u["host"], u["error"]))

    make_private(path)
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
        fh.write("\n".join(printable(ln) for ln in lines) + "\n")


def _row(ws, values):
    from xlsx_safe import clean, guard
    ws.append([clean(v) for v in values])
    for cell in ws[ws.max_row]:
        guard(cell)


def write_discover_xlsx(path, plan):
    from openpyxl import Workbook
    from xlsx_safe import clean, guard, safe_sheet_name, sweep

    wb = Workbook()
    ws = wb.active
    ws.title = safe_sheet_name("Summary")
    s = plan["summary"]
    rows = [
        ("Tool", "linux-diskspace %s [build %s]" % (__version__, BUILD)),
        ("Generated", plan["generated"]),
        ("Hosts OK", s["hosts_ok"]),
        ("Hosts unreachable", s["hosts_unreachable"]),
        ("Filesystems flagged", s["filesystems_flagged"]),
        ("Reclaim candidates", s["candidates"]),
        ("Estimated freeable", human_bytes(s["freeable_bytes_estimate"])),
        ("Threshold (bytes %)", plan["params"]["threshold"]),
        ("Threshold (inodes %)", plan["params"]["inode_threshold"]),
    ]
    for r, (k, v) in enumerate(rows, start=1):
        ws.cell(row=r, column=1, value=k)
        guard(ws.cell(row=r, column=2, value=clean(v)))

    used = {ws.title.lower()}
    ws2 = wb.create_sheet(safe_sheet_name("Filesystems", used))
    ws2.append(["Host", "Hostname", "Mount", "Type", "Size", "Used", "Avail",
               "Use%", "Inode Use%", "Flagged", "Top consumers"])
    for h in plan["hosts"]:
        for fs in h["filesystems"]:
            top = "; ".join(_du_lines(fs))
            _row(ws2, [h["host"], h["hostname"], fs["mountpoint"], fs["fstype"],
                       human_bytes(fs["size_bytes"]), human_bytes(fs["used_bytes"]),
                       human_bytes(fs["avail_bytes"]), fs["use_pct"],
                       fs["inode_use_pct"], "yes" if fs["flagged"] else "", top])

    ws3 = wb.create_sheet(safe_sheet_name("Candidates", used))
    ws3.append(["Host", "Class", "Action", "Path", "Freeable", "Detail"])
    for h in plan["hosts"]:
        for c in h["candidates"]:
            freeable = human_bytes(c["freeable_bytes"]) if c["freeable_bytes"] is not None else "?"
            _row(ws3, [h["host"], c["class"], c["action"], c["path"] or "",
                       freeable, json.dumps(c["detail"]) if c["detail"] else ""])

    ws5 = wb.create_sheet(safe_sheet_name("Temporary", used))
    ws5.append(["Host", "Path", "Size"])
    for h in plan["hosts"]:
        for t in h.get("tmp_usage") or []:
            _row(ws5, [h["host"], t["path"], human_bytes(t["size_bytes"])])

    ws4 = wb.create_sheet(safe_sheet_name("Unreachable", used))
    ws4.append(["Host", "Error"])
    for u in plan["unreachable"]:
        _row(ws4, [u["host"], u["error"]])

    sweep(wb)
    make_private(path)
    wb.save(path)


def discover_main(args):
    hosts = parse_hosts(args.hosts)
    if not hosts:
        raise ValueError("no hosts found in %s" % args.hosts)

    cfg = cfg_from_args(args)
    cfg.resolve_passwords()
    connect_by_label = {host_label(h): {"target": h["target"], "user": h["user"],
                                        "port": h["port"]} for h in hosts}
    hosts_by_label = {host_label(h): h for h in hosts}

    say("")
    say("Phase 1/2: collecting df, inodes and known culprits on %d host(s)..."
        % len(hosts))
    script1 = build_phase1_script(args.tmp_max_age_days)
    raw_by_host = {}
    unreachable = []
    for res in run_fleet(hosts, script1, cfg, workers=args.workers):
        if res.ok:
            raw_by_host[res.host] = res.stdout
            say("  ok   %s" % res.host)
        else:
            unreachable.append({"host": res.host, "error": res.error})
            say("  FAIL %s: %s" % (res.host, res.error))

    parsed = {}
    for label, raw in raw_by_host.items():
        parsed[label] = parse_phase1(raw, args)
        if not parsed[label]["filesystems"]:
            # "Nothing is full" and "df did not work" must not look the same.
            del parsed[label]
            unreachable.append({"host": label, "error": "df listed no filesystems"})
            say("  FAIL %s: df listed no filesystems" % label)

    du_failed = False
    phase2_targets = {}
    for label, data in parsed.items():
        flagged = [[fs["mountpoint"] for fs in data["filesystems"] if fs[flag]]
                   for flag in ("flagged_bytes", "flagged_inodes")]
        if any(flagged):
            phase2_targets[label] = flagged

    if phase2_targets:
        say("")
        say("Phase 2/2: du -x top-%d on flagged filesystem(s) (%d host(s))..."
            % (args.top, len(phase2_targets)))
        with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {}
            for label, (mounts, inode_mounts) in phase2_targets.items():
                script2 = build_du_script(mounts, args.top, args.du_depth,
                                          args.du_timeout, inode_mounts)
                # one du after another, each with its own limit
                du_cfg = copy.copy(cfg)
                du_cfg.cmd_timeout = max(cfg.cmd_timeout, 30 + args.du_timeout
                                         * (len(mounts) + len(inode_mounts)))
                futs[ex.submit(run_one, hosts_by_label[label], script2, du_cfg)] = label
            for fut in cf.as_completed(futs):
                label = futs[fut]
                res = fut.result()
                add_du(parsed[label]["filesystems"], res)
                if res.ok:
                    late = [fs["mountpoint"] for fs in parsed[label]["filesystems"]
                            if fs["du_note"]]
                    say("  ok   %s%s" % (label, "  (partial, out of time: %s)"
                                         % ", ".join(late) if late else ""))
                else:
                    du_failed = True
                    say("  FAIL %s (du): %s" % (label, res.error))

    plan = build_plan(parsed, unreachable, connect_by_label, args)
    write_json(args.out, plan)
    xlsx_path = args.xlsx or _default_sibling(args.out, ".xlsx")
    write_discover_xlsx(xlsx_path, plan)
    report_path = args.report or _default_sibling(args.out, ".txt")
    write_text_report(report_path, plan)

    s = plan["summary"]
    say("")
    say("Done: %d host(s) ok, %d unreachable, %d filesystem(s) flagged, "
        "%d reclaim candidate(s) (~%s freeable)."
        % (s["hosts_ok"], s["hosts_unreachable"], s["filesystems_flagged"],
           s["candidates"], human_bytes(s["freeable_bytes_estimate"])))
    say("Plan: %s   Report: %s   Excel: %s" % (args.out, report_path, xlsx_path))
    return EXIT_INCOMPLETE if unreachable or du_failed else EXIT_OK


# ----------------------------------------------------------------------------
# apply
# ----------------------------------------------------------------------------

class PlanError(Exception):
    pass


def load_plan(path, force=False, now=None):
    try:
        with open(path) as fh:
            plan = json.load(fh)
    except (OSError, ValueError) as e:
        raise PlanError("cannot read plan: %s" % e)
    if not isinstance(plan, dict):
        raise PlanError("not a %s" % SCHEMA)
    if plan.get("schema") != SCHEMA:
        raise PlanError("not a %s (got %r)" % (SCHEMA, plan.get("schema")))
    if str(plan.get("schema_version", "")).split(".")[0] != str(SCHEMA_MAJOR):
        raise PlanError("unsupported schema_version %r" % plan.get("schema_version"))
    age = plan_age_days(plan.get("generated"), now=now)
    if (age is None or age < -1) and not force:
        raise PlanError("the plan has no usable date (%r); rerun discover or pass "
                        "--force" % plan.get("generated"))
    if age is not None and age > MAX_PLAN_AGE_DAYS and not force:
        raise PlanError("plan is %.1f days old (> %d); rerun discover or pass "
                        "--force" % (age, MAX_PLAN_AGE_DAYS))
    try:
        seen = set()
        for h in plan["hosts"]:
            connect = {k: h["connect"].get(k) for k in ("target", "user", "port")}
            if not isinstance(connect["target"], str) or connect["target"].startswith("-"):
                raise PlanError("invalid host in plan: %r" % (connect["target"],))
            # The label is what the operator confirms, `connect` is where it runs.
            if host_label(connect) != h["host"]:
                raise PlanError("host %r would connect to %r"
                                % (h["host"], host_label(connect)))
            if h["host"] in seen:
                raise PlanError("host %r is in the plan twice" % h["host"])
            seen.add(h["host"])
            h["connect"] = connect
            for c in h["candidates"]:
                _check_candidate(c)
    except (KeyError, TypeError, AttributeError) as e:
        raise PlanError("the plan is not complete: %r" % e)
    return plan


def _check_candidate(c):
    """Reject plan values that would end up in a root shell script unchecked."""
    def count(name):
        v = (c.get("detail") or {}).get(name)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise PlanError("candidate %r: %s must be a whole number, got %r"
                            % (c.get("id"), name, v))

    cls = c.get("class")
    if c.get("action") not in ACTIONABLE or cls not in CLASS_ACTIONS:
        return
    if c["action"] != CLASS_ACTIONS[cls]:
        raise PlanError("candidate %r: class %s is never handled with %r"
                        % (c.get("id"), cls, c["action"]))
    if cls in CLASS_ROOTS:
        path = c.get("path")
        if (not isinstance(path, str) or not path.startswith("/")
                or _CONTROL_RE.search(path)):
            raise PlanError("candidate %r: invalid path" % c.get("id"))
    if cls == "tmp":
        count("min_age_days")
    if cls == "old_kernel":
        count("keep_kernels")


def plan_age_days(generated, now=None):
    if not generated:
        return None
    try:
        gen = datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", generated))
    except (TypeError, ValueError):
        return None
    if gen.tzinfo is None:
        gen = gen.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return (now - gen).total_seconds() / 86400.0


def actionable_candidates(host_entry):
    return [c for c in host_entry["candidates"] if c["action"] in ACTIONABLE
            and c.get("class") in CLASS_ACTIONS]


def _protected_prefix_bash():
    return [
        "prefixes=(" + " ".join(sh_quote(p) for p in PROTECTED_PREFIXES) + ")",
        "is_protected(){",
        "  local p=\"$1\"",
        "  for pre in \"${prefixes[@]}\"; do",
        "    case \"$p\" in",
        "      \"$pre\"|\"$pre\"/*) return 0 ;;",
        "    esac",
        "  done",
        "  return 1",
        "}",
        "have(){ command -v \"$1\" >/dev/null 2>&1; }",
        # in_roots PATH ROOT...: PATH must sit below one of the resolved roots
        "in_roots(){",
        "  local p=\"$1\" r; shift",
        "  for r in \"$@\"; do",
        "    r=$(realpath -e -- \"$r\" 2>/dev/null) || continue",
        "    case \"$p\" in \"$r\"/*) return 0 ;; esac",
        "  done",
        "  return 1",
        "}",
    ]


# What must still match between the operator's confirmation and the action. A
# live log keeps growing, so only its inode counts; anything deleted must be the
# very same, unmodified file.
_IDENTITY = {"current_log": "%d:%i", "rotated_log": "%d:%i:%Y",
             "coredump": "%d:%i:%Y", "tmp": "%d:%i:%Y"}


# Prints the packages of old kernels, one per line; fails if dnf cannot tell.
# dnf's list leaves out the newest N of each package, wherever the running kernel
# is among them. That one is taken out, and does not use up one of the N.
_OLD_KERNELS = r'''old_kernels(){   # KEEP
  local cur rows keep=$1
  cur=$(uname -r); cur=${cur%%+*}
  q(){ dnf repoquery --installonly ${1:+--latest-limit=-$1} -q 2>/dev/null; }
  running(){ awk -v v="$cur" 'substr($0, length($0) - length(v)) ~ /^[:-]/ && substr($0, length($0) - length(v) + 1) == v'; }
  rows=$(q $((keep + 1))) || return 1
  if [ -n "$(printf '%s\n' "$rows" | running)" ]; then
    if [ "$keep" -eq 0 ]; then rows=$(q "") || return 1; else rows=$(q "$keep") || return 1; fi
    rows=$(printf '%s\n' "$rows" | grep -vxF -- "$(printf '%s\n' "$rows" | running)")
  fi
  printf '%s\n' "$rows" | grep -v '^$'
  return 0
}'''
_PACKAGE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+:~^-]*")


def build_verify_script(indexed_candidates, keep_kernels=None):
    """indexed_candidates: [(idx, candidate dict), ...]. Re-validates every
    candidate against live state; never trusts the plan's snapshot numbers.
    keep_kernels overrides the number in the plan."""
    lines = ["export LC_ALL=C"] + _protected_prefix_bash()

    for idx, c in indexed_candidates:
        tag = str(idx)
        cls = c["class"]
        if cls in ("current_log", "rotated_log", "coredump", "tmp"):
            path = sh_quote(c["path"])
            lines.append("rp=$(realpath -e -- " + path + " 2>/dev/null)")
            lines.append("if [ -z \"$rp\" ]; then")
            lines.append("  printf 'RESULT\\t" + tag + "\\tmissing\\n'")
            lines.append("elif is_protected \"$rp\"; then")
            lines.append("  printf 'RESULT\\t" + tag + "\\tprotected\\t%s\\n' \"$rp\"")
            roots = " ".join(sh_quote(r) for r in CLASS_ROOTS[cls])
            lines.append("elif ! in_roots \"$rp\" " + roots + "; then")
            lines.append("  printf 'RESULT\\t" + tag + "\\toutside\\n'")
            lines.append("elif case \"$rp\" in *[[:cntrl:]]*) true ;; "
                         "*) false ;; esac; then")
            lines.append("  printf 'RESULT\\t" + tag + "\\tbad_name\\n'")
            lines.append("else")
            lines.append("  sz=$(stat -c %s -- \"$rp\" 2>/dev/null)")
            lines.append("  id=$(stat -c %s -- \"$rp\" 2>/dev/null)"
                         % _IDENTITY[cls])
            if cls == "tmp":
                min_age = int(c["detail"]["min_age_days"])
                lines.append("  if [ -z \"$(find \"$rp\" -maxdepth 0 -mtime +" +
                             str(min_age) + " 2>/dev/null)\" ]; then")
                lines.append("    printf 'RESULT\\t" + tag + "\\ttoo_new\\t%s\\n' \"$rp\"")
                lines.append("  else")
                lines.append("    printf 'RESULT\\t" + tag +
                             "\\tok\\t%s\\t%s\\t%s\\n' \"$rp\" \"$sz\" \"$id\"")
                lines.append("  fi")
            elif cls == "rotated_log" and _DATED_RE.fullmatch(c["path"]):
                lines.append("  if [ -z \"$(find \"$rp\" -maxdepth 0 -mmin +60 "
                             "2>/dev/null)\" ]; then")
                lines.append("    printf 'RESULT\\t" + tag + "\\ttoo_new\\t%s\\n' \"$rp\"")
                lines.append("  else")
                lines.append("    printf 'RESULT\\t" + tag +
                             "\\tok\\t%s\\t%s\\t%s\\n' \"$rp\" \"$sz\" \"$id\"")
                lines.append("  fi")
            else:
                lines.append("  printf 'RESULT\\t" + tag +
                             "\\tok\\t%s\\t%s\\t%s\\n' \"$rp\" \"$sz\" \"$id\"")
            lines.append("fi")
        elif cls == "journal":
            lines.append("if have journalctl; then")
            lines.append("  u=$(journalctl --disk-usage 2>/dev/null)")
            lines.append("  printf 'RESULT\\t" + tag + "\\tok\\t%s\\n' \"$u\"")
            lines.append("else")
            lines.append("  printf 'RESULT\\t" + tag + "\\tmissing\\n'")
            lines.append("fi")
        elif cls == "dnf_cache":
            lines.append("if [ -d /var/cache/dnf ]; then")
            lines.append("  sz=$(" + _DNF_CACHE_BYTES + ")")
            lines.append("  printf 'RESULT\\t" + tag + "\\tok\\t%s\\n' \"$sz\"")
            lines.append("else")
            lines.append("  printf 'RESULT\\t" + tag + "\\tmissing\\n'")
            lines.append("fi")
        elif cls == "old_kernel":
            keep = c["detail"]["keep_kernels"] if keep_kernels is None else keep_kernels
            lines.append(_OLD_KERNELS)
            lines.append("if ! have dnf; then printf 'RESULT\\t" + tag + "\\tmissing\\n'")
            lines.append("elif rem=$(old_kernels %d); then" % int(keep))
            lines.append("  if [ -z \"$rem\" ]; then printf 'RESULT\\t" + tag +
                         "\\tnothing\\n'")
            lines.append("  else printf 'RESULT\\t" + tag + "\\tok\\t%s\\t%s\\n' "
                         "\"$(uname -r)\" \"$(printf '%s' \"$rem\" | tr '\\n' ',')\"; fi")
            lines.append("else printf 'RESULT\\t" + tag +
                         "\\tfailed\\tdnf could not list the installed kernels\\n'; fi")
        else:
            lines.append("printf 'RESULT\\t" + tag + "\\tunsupported\\n'")

    return "\n".join(lines) + "\n"


def parse_verify_results(raw):
    out = {}
    for ln in raw.split("\n"):
        if not ln.startswith("RESULT\t"):
            continue
        parts = ln.split("\t")
        if len(parts) < 3:
            continue
        out[parts[1]] = {"status": parts[2], "extra": parts[3:]}
    return out


def failed_checks(indexed, results):
    """Candidates whose state could not be read, as failed outcomes. One that is
    gone, protected or too new was read well and is just not offered."""
    out = []
    for idx, c in indexed:
        r = results.get(str(idx)) or {"status": "failed", "extra": ["no answer"]}
        if r["status"] == "failed":
            out.append({"id": c["id"], "class": c["class"], "action": c["action"],
                        "path": c.get("path"), "ok": False, "freed_bytes": 0,
                        "error": "not checked: %s" % " ".join(r["extra"])})
    return out


def build_live_view(indexed, results):
    live = []
    for idx, c in indexed:
        r = results.get(str(idx))
        if not r or r["status"] != "ok":
            continue
        if c["class"] == "old_kernel" and not all(
                _PACKAGE_RE.fullmatch(p) for p in r["extra"][1].split(",")):
            r.update(status="failed", extra=["dnf gave an unusual package name"])
            continue
        entry = dict(c)
        entry["_idx"] = idx
        entry["_verify"] = r["extra"]
        live.append(entry)
    return live


def show_host_candidates(host, live, journal_keep_size=DEFAULT_JOURNAL_KEEP):
    say("")
    say("%s:" % host)
    for c in live:
        cls, v = c["class"], c["_verify"]
        if cls == "journal":
            used = parse_journal_usage(v)
            say("  [journal]    vacuum   to %s, now %s"
                % (journal_keep_size, human_bytes(used)))
        elif cls == "dnf_cache":
            say("  [dnf_cache]  clean    packages in /var/cache/dnf  %s"
                % human_bytes(_to_int(v[0]) if v else None))
        elif cls == "old_kernel":
            cur = v[0] if len(v) > 0 else "?"
            rem = [x for x in (v[1].split(",") if len(v) > 1 and v[1] else []) if x]
            say("  [old_kernel] remove   running=%s  remove=%s"
                % (cur, ", ".join(rem) or "(none)"))
        else:
            rp = v[0] if len(v) > 0 else c["path"]
            sz = _to_int(v[1]) if len(v) > 1 else None
            say("  [%-11s] %-8s %s  %s" % (cls, c["action"], rp, human_bytes(sz)))


def build_execute_script(live, journal_keep_size):
    lines = ["export LC_ALL=C"] + _protected_prefix_bash()

    # act TAG PATH FORMAT IDENTITY CMD...: enter the parent directory without
    # trusting the path twice. Once inside, the directory is pinned by the
    # process, so swapping a parent for a symlink no longer redirects the action.
    # CMD gets ./name as its last argument and must not follow a final symlink.
    lines += [
        "act(){ (",
        "  tag=$1 path=$2 fmt=$3 id=$4; shift 4",
        "  done_(){ printf 'DONE\\t%s\\t%s\\t%s\\t%s\\n' \"$tag\" \"$1\" \"$2\" \"$3\"; exit; }",
        "  is_protected \"$path\" && done_ 1 protected -",
        "  dir=${path%/*}; f=./${path##*/}; dir=${dir:-/}",
        "  cd -P -- \"$dir\" 2>/dev/null || done_ 1 changed -",
        "  [ \"$(env pwd -P)\" = \"$dir\" ] || done_ 1 changed -",
        "  [ -f \"$f\" ] && [ ! -L \"$f\" ] || done_ 1 changed -",
        "  [ \"$(stat -c \"$fmt\" -- \"$f\")\" = \"$id\" ] || done_ 1 changed -",
        "  before=$(stat -c %s -- \"$f\" 2>/dev/null)",
        "  \"$@\" \"$f\"; rc=$?",
        "  after=$(stat -c %s -- \"$f\" 2>/dev/null)",
        "  done_ \"$rc\" \"$before\" \"${after:-0}\"",
        "); }",
        # O_TRUNC on the same inode, O_NOFOLLOW, never creates
        "empty(){ dd if=/dev/null of=\"$1\" oflag=nofollow conv=nocreat 2>/dev/null; }",
    ]

    def path_action(tag, cls, verified, cmd):
        path, ident = verified[0], verified[2] if len(verified) > 2 else ""
        return ["act %s %s %s %s %s" % (tag, sh_quote(path), sh_quote(_IDENTITY[cls]),
                                        sh_quote(ident), cmd)]

    for c in live:
        tag = str(c["_idx"])
        cls = c["class"]
        v = c["_verify"]
        if cls == "current_log":
            lines += path_action(tag, cls, v, "empty")
        elif cls in ("rotated_log", "coredump", "tmp"):
            lines += path_action(tag, cls, v, "rm -f --")
        elif cls == "journal":
            lines.append("before=$(journalctl --disk-usage 2>/dev/null)")
            lines.append("journalctl --vacuum-size=" +
                         sh_quote(journal_keep_size) + " >/dev/null 2>&1")
            lines.append("rc=$?")
            lines.append("after=$(journalctl --disk-usage 2>/dev/null)")
            lines.append("printf 'DONE\\t" + tag +
                         "\\t%s\\t%s\\t%s\\n' \"$rc\" \"$before\" \"$after\"")
        elif cls == "dnf_cache":
            lines.append("before=$(" + _DNF_CACHE_BYTES + ")")
            lines.append("dnf clean packages -q >/dev/null 2>&1")
            lines.append("rc=$?")
            lines.append("after=$(" + _DNF_CACHE_BYTES + ")")
            lines.append("printf 'DONE\\t" + tag +
                         "\\t%s\\t%s\\t%s\\n' \"$rc\" \"$before\" \"$after\"")
        elif cls == "old_kernel":
            rem = v[1].rstrip(",") if len(v) > 1 else ""
            pkgs = [p for p in rem.split(",") if p]
            if not pkgs:
                lines.append("printf 'DONE\\t" + tag + "\\t0\\tnone\\t-\\n'")
                continue
            pkg_args = " ".join(sh_quote(p) for p in pkgs)
            lines.append("dnf remove -y " + pkg_args + " >/dev/null 2>&1")
            lines.append("rc=$?")
            lines.append("printf 'DONE\\t%s\\t%s\\t%s\\t-\\n' " + tag + " \"$rc\" "
                         + sh_quote(rem))
        else:
            lines.append("printf 'DONE\\t" + tag + "\\t1\\tunsupported\\t-\\n'")

    return "\n".join(lines) + "\n"


class FailedRun:
    """Stands in for the Result of a run that has not reported back."""
    ok, stdout = False, ""

    def __init__(self, error):
        self.error = error


def parse_execute_results(res, live):
    # Read the DONE lines even when the run failed: actions reported before a
    # timeout or a dropped connection really happened.
    outcomes = []
    done = {}
    for ln in (res.stdout or "").split("\n"):
        if not ln.startswith("DONE\t"):
            continue
        parts = ln.split("\t")
        if len(parts) < 5:
            continue
        done[parts[1]] = parts[2:5]

    for c in live:
        idx = str(c["_idx"])
        d = done.get(idx)
        base = {"id": c["id"], "class": c["class"], "action": c["action"],
                "path": c.get("path")}
        if not d:
            outcomes.append(dict(
                base, ok=False, freed_bytes=0,
                error="outcome unknown: %s" % (res.error or "no result")))
            continue
        rc, field1, field2 = d
        ok = rc == "0"
        if c["class"] == "old_kernel":
            removed = [] if field1 in ("none", "") else field1.split(",")
            # not measured: the space comes back in /boot and in /usr
            outcomes.append(dict(base, ok=ok, freed_bytes=None if ok else 0,
                                 error=None if ok else "dnf remove failed (rc=%s)" % rc,
                                 removed=removed if ok else []))
            continue
        if field1 == "protected":
            outcomes.append(dict(base, ok=False, freed_bytes=0,
                                 error="protected path"))
            continue
        if field1 == "changed":
            outcomes.append(dict(base, ok=False, freed_bytes=0,
                                 error="changed since confirmation, not touched"))
            continue
        if c["class"] == "journal":
            before, after = parse_journal_usage([field1]), parse_journal_usage([field2])
        else:
            before, after = _to_int(field1), _to_int(field2)
        freed = None if before is None or after is None else max(0, before - after)
        outcomes.append(dict(base, ok=ok, freed_bytes=freed,
                             error=None if ok else ("rc=%s" % rc)))
    return outcomes


def build_apply_results(outcomes, unreachable=()):
    records = []
    applied = failed = 0
    freed_total = 0
    for host, items in outcomes.items():
        for o in items:
            records.append(dict(o, host=host))
            if o["ok"]:
                applied += 1
                freed_total += o.get("freed_bytes") or 0
            else:
                failed += 1
    return {
        "schema": "linux-diskspace.apply-results",
        "schema_version": "1.1",
        "generated": datetime.now(timezone.utc).isoformat(),
        "generator": {"tool": "linux-diskspace", "version": __version__,
                      "build": BUILD},
        "summary": {"applied": applied, "failed": failed,
                    "hosts_unreachable": len(unreachable),
                    "freed_bytes": freed_total},
        "unreachable": list(unreachable),
        "records": records,
    }


def write_apply_xlsx(path, results):
    from openpyxl import Workbook
    from xlsx_safe import clean, guard, safe_sheet_name, sweep

    wb = Workbook()
    ws = wb.active
    ws.title = safe_sheet_name("Summary")
    s = results["summary"]
    rows = [
        ("Tool", "linux-diskspace %s [build %s]" % (__version__, BUILD)),
        ("Generated", results["generated"]),
        ("Applied", s["applied"]),
        ("Failed", s["failed"]),
        ("Hosts unreachable", s["hosts_unreachable"]),
        ("Freed", human_bytes(s["freed_bytes"])),
    ]
    for r, (k, v) in enumerate(rows, start=1):
        ws.cell(row=r, column=1, value=k)
        guard(ws.cell(row=r, column=2, value=clean(v)))

    ws2 = wb.create_sheet(safe_sheet_name("Results", {ws.title.lower()}))
    ws2.append(["Host", "Class", "Action", "Path", "OK", "Freed", "Error"])
    for rec in results["records"]:
        _row(ws2, [rec["host"], rec["class"], rec["action"], rec.get("path") or "",
                    "yes" if rec["ok"] else "no", human_bytes(rec.get("freed_bytes")),
                    rec.get("error") or ""])
    for u in results["unreachable"]:
        _row(ws2, [u["host"], "", "", "", "no", "", "unreachable: %s" % u["error"]])

    sweep(wb)
    make_private(path)
    wb.save(path)


def apply_main(args):
    plan = load_plan(args.plan, force=args.force)
    hosts_entries = [h for h in plan["hosts"] if actionable_candidates(h)]
    if not hosts_entries:
        say("Plan has no actionable reclaim candidates. Nothing to do.")
        return 0

    if not sys.stdin.isatty():
        raise RuntimeError("apply requires an interactive terminal for per-host "
                           "confirmation. There is deliberately no unattended mode.")

    cfg = cfg_from_args(args)
    cfg.resolve_passwords()

    say("")
    say("Re-validating %d host(s) against live state..." % len(hosts_entries))
    verify_by_host, outcomes, unreachable = {}, {}, []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {}
        for h in hosts_entries:
            indexed = list(enumerate(actionable_candidates(h)))
            script = build_verify_script(indexed, args.keep_kernels)
            futs[ex.submit(run_one, h["connect"], script, cfg)] = (h, indexed)
        for fut in cf.as_completed(futs):
            h, indexed = futs[fut]
            res = fut.result()
            if res.ok:
                results = parse_verify_results(res.stdout)
                live = build_live_view(indexed, results)
                verify_by_host[h["host"]] = live
                say("  ok   %s" % h["host"])
                bad = failed_checks(indexed, results)
                for o in bad:
                    say("       [%s] %s" % (o["class"], o["error"]))
                if bad:
                    outcomes[h["host"]] = bad
            else:
                unreachable.append({"host": h["host"], "error": res.error})
                say("  FAIL %s: %s" % (h["host"], res.error))

    def keep_size(h):
        """--journal-keep-size, else what the plan was estimated with."""
        planned = [(c.get("detail") or {}).get("keep_size") for c in h["candidates"]
                   if c.get("class") == "journal"]
        planned = [p for p in planned if parse_size(p) is not None]
        return args.journal_keep_size or (planned or [DEFAULT_JOURNAL_KEEP])[0]

    def save():
        results = build_apply_results(outcomes, unreachable)
        write_json(args.results, results)
        return results

    approved = {}
    for h in hosts_entries:
        live = verify_by_host.get(h["host"])
        if not live:
            continue
        show_host_candidates(h["host"], live, keep_size(h))
        ans = input(printable("Apply %d action(s) on %s? [y/N/q] "
                              % (len(live), h["host"]))).strip().lower()
        if ans == "q":
            approved = {}
            say("Stopping. No changes were made on any host.")
            break
        if ans == "y":
            approved[h["host"]] = live

    # Written before the first change, so that a path that cannot be written stops
    # the run here, and after every host, so that an interruption loses nothing.
    unknown = FailedRun("interrupted")
    for label, live in approved.items():
        outcomes.setdefault(label, [])
        outcomes[label] += parse_execute_results(unknown, live)
    save()

    if approved:
        say("")
        say("Applying to %d host(s)..." % len(approved))
        exec_cfg = copy.copy(cfg)
        exec_cfg.cmd_timeout = max(cfg.cmd_timeout, args.exec_timeout)
        with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {}
            for h in hosts_entries:
                live = approved.get(h["host"])
                if not live:
                    continue
                script = build_execute_script(live, keep_size(h))
                futs[ex.submit(run_one, h["connect"], script, exec_cfg)] = h["host"]
            for fut in cf.as_completed(futs):
                label = futs[fut]
                done = parse_execute_results(fut.result(), approved[label])
                outcomes[label][-len(done):] = done
                save()
                say("  %s: %d/%d applied"
                    % (label, sum(1 for o in done if o["ok"]), len(done)))
                for o in done:
                    if not o["ok"]:
                        say("    %s: %s" % (o["path"] or o["class"], o["error"]))
    else:
        say("")
        say("Nothing approved; no changes were made.")

    results = save()
    write_apply_xlsx(args.output, results)
    s = results["summary"]
    say("")
    say("Done: %d applied, %d failed, %d host(s) unreachable. Freed ~%s."
        % (s["applied"], s["failed"], s["hosts_unreachable"],
           human_bytes(s["freed_bytes"])))
    say("Results: %s   Excel: %s" % (args.results, args.output))
    return EXIT_INCOMPLETE if s["failed"] or s["hosts_unreachable"] else EXIT_OK


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def cfg_from_args(args):
    return SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)


def _whole(text):
    if not re.fullmatch(r"\d+", text):
        raise argparse.ArgumentTypeError("%r is not a whole number" % text)
    return int(text)


def _size(text):
    if parse_size(text) is None:
        raise argparse.ArgumentTypeError("%r is not a size such as 100M" % text)
    return text


def _add_ssh_args(p):
    p.add_argument("-u", "--user", help="default SSH user")
    p.add_argument("-p", "--port", help="default SSH port")
    p.add_argument("-i", "--identity", help="SSH private key")
    p.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    p.add_argument("--ask-sudo-pass", action="store_true")
    p.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    p.add_argument("--ask-ssh-pass", action="store_true")
    p.add_argument("--ssh-pass-env", metavar="VAR")
    p.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    p.add_argument("--host-key-checking", default="accept-new")
    p.add_argument("--connect-timeout", type=int, default=10)
    p.add_argument("--cmd-timeout", type=int, default=120)
    p.add_argument("--workers", type=int, default=8,
                   help="parallel hosts (default: %(default)s)")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="linux-diskspace",
        description="Fleet disk/inode space discovery and gated reclaim.")
    sub = ap.add_subparsers(dest="mode", required=True)

    d = sub.add_parser("discover", help="read-only discovery; writes a plan + report")
    d.add_argument("--hosts", required=True, metavar="PATH")
    d.add_argument("--threshold", type=int, default=80, metavar="PCT",
                   help="flag filesystems at or over this used%% (default: %(default)s)")
    d.add_argument("--inode-threshold", type=int, default=85, metavar="PCT",
                   help="flag filesystems at or over this inode used%% "
                        "(default: %(default)s)")
    d.add_argument("--top", type=int, default=15, metavar="N")
    d.add_argument("--du-depth", type=int, default=3, metavar="N")
    d.add_argument("--du-timeout", type=int, default=60, metavar="SECS")
    d.add_argument("--tmp-max-age-days", type=_whole, default=None, metavar="D",
                   help="also propose deleting files under /tmp,/var/tmp older "
                        "than D days (default: report-only, no delete candidates)")
    d.add_argument("--keep-kernels", type=_whole, default=DEFAULT_KEEP_KERNELS,
                   metavar="N", help="non-running kernels to keep besides the "
                                     "running one (default: %(default)s)")
    d.add_argument("--journal-keep-size", type=_size, default=DEFAULT_JOURNAL_KEEP,
                   metavar="SIZE", help="what the journal estimate leaves in place "
                                        "(default: %(default)s)")
    d.add_argument("--out", default="plan.json", metavar="PATH")
    d.add_argument("--xlsx", default=None, metavar="PATH",
                   help="Excel report path (default: <out stem>.xlsx)")
    d.add_argument("--report", default=None, metavar="PATH",
                   help="plain-text report path (default: <out stem>.txt)")
    _add_ssh_args(d)

    a = sub.add_parser("apply", help="re-validate and execute an approved plan")
    a.add_argument("--plan", required=True, metavar="PATH")
    a.add_argument("--force", action="store_true",
                   help="accept a plan older than %d days" % MAX_PLAN_AGE_DAYS)
    a.add_argument("--exec-timeout", type=int, default=1800, metavar="SECS",
                   help="time one host may take to reclaim (default: %(default)s)")
    a.add_argument("--keep-kernels", type=_whole, metavar="N",
                   help="non-running kernels to keep besides the running one "
                        "(default: as in the plan)")
    a.add_argument("--journal-keep-size", type=_size, metavar="SIZE",
                   help="journalctl --vacuum-size target (default: as in the plan)")
    a.add_argument("--results", default="diskspace_results.json", metavar="PATH")
    a.add_argument("-o", "--output", default="diskspace_apply_report.xlsx",
                   metavar="PATH")
    _add_ssh_args(a)

    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    say("linux-diskspace %s [build %s]" % (__version__, BUILD))
    try:
        return discover_main(args) if args.mode == "discover" else apply_main(args)
    except (PlanError, OSError, RuntimeError, ValueError) as e:
        say("ERROR: %s" % e)
        return EXIT_USAGE
    except (KeyboardInterrupt, EOFError):
        say("\ninterrupted")
        return EXIT_INTERRUPTED


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
