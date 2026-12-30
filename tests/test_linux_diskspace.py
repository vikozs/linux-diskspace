"""Tests for linux-diskspace.

No fleet, no SSH needed for the parsing/planning logic: it is pure functions
over canned remote output. The generated remote scripts themselves ARE
executed, but locally via `bash -c` against scratch files -- this exercises
the actual shell logic (realpath resolution, protected-path refusal,
truncate-in-place, delete) without needing a real host.
"""

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone

import pytest

import linux_diskspace as ds

# A bare "bash" resolves fine via PATH almost everywhere -- except Windows,
# where CreateProcess checks System32 (which ships a WSL relay stub) before
# consulting PATH. shutil.which() does a real PATH-only search, so it finds
# Git Bash correctly; subprocess.run(["bash", ...]) does not.
BASH = shutil.which("bash") or "bash"


def run_bash(script):
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    return r.returncode, r.stdout


@pytest.fixture(autouse=True)
def allow_tmp_path(tmp_path, monkeypatch):
    """Let every file class live in the test's scratch directory."""
    monkeypatch.setattr(ds, "CLASS_ROOTS",
                        {k: v + (posix(tmp_path),) for k, v in ds.CLASS_ROOTS.items()})


def posix(path):
    """Path fed to a bash script under test. On Windows/Git-Bash, MSYS tools
    accept the `C:/...` forward-slash form but not backslashes."""
    return str(path).replace("\\", "/")


class FakeResult:
    def __init__(self, ok=True, stdout="", error=None):
        self.ok, self.stdout, self.error = ok, stdout, error


# ---------------------------------------------------------------------------
# df / inode parsing and threshold flagging
# ---------------------------------------------------------------------------

DF_BYTES = """Filesystem     Type  1B-blocks       Used   Available Capacity Mounted on
/dev/sda2      xfs   53687091200 45636936396  8050154804      86% /
tmpfs          tmpfs  4294967296           0   4294967296       0% /dev/shm
/dev/sda1      xfs    1073741824  214748364   858993460       21% /boot
""".splitlines()

DF_INODES = """Filesystem     Type   Inodes IUsed   IFree IUse% Mounted on
/dev/sda2      xfs   25600000 23600000 2000000   93% /
tmpfs          tmpfs  1048576        1 1048575    1% /dev/shm
/dev/sda1      xfs     524288    1200  523088    1% /boot
""".splitlines()


def test_parse_df_bytes():
    rows = ds.parse_df(DF_BYTES)
    assert len(rows) == 3
    root = rows[0]
    assert root["mountpoint"] == "/"
    assert root["fstype"] == "xfs"
    assert root["use_pct"] == 86
    assert root["size_bytes"] == 53687091200


def test_parse_df_inodes():
    rows = ds.parse_df(DF_INODES, inode=True)
    root = rows[0]
    assert root["inode_use_pct"] == 93
    assert root["inodes_used"] == 23600000


def test_flag_filesystems_pseudo_excluded_and_both_flagged():
    bytes_rows = ds.parse_df(DF_BYTES)
    inode_rows = ds.parse_df(DF_INODES, inode=True)
    flagged = ds.flag_filesystems(bytes_rows, inode_rows,
                                  threshold=80, inode_threshold=90)
    mounts = {fs["mountpoint"] for fs in flagged}
    assert "/dev/shm" not in mounts  # pseudo fstype excluded entirely

    root = next(fs for fs in flagged if fs["mountpoint"] == "/")
    assert root["flagged_bytes"] is True
    assert root["flagged_inodes"] is True
    assert root["flagged"] is True

    boot = next(fs for fs in flagged if fs["mountpoint"] == "/boot")
    assert boot["flagged"] is False


def test_flag_filesystems_inode_exhaustion_is_independent_of_bytes():
    # Healthy on bytes but exhausted on inodes must still flag -- these are
    # separate failure modes.
    bytes_rows = [{"filesystem": "/dev/sda3", "fstype": "xfs", "size_bytes": 100,
                   "used_bytes": 10, "avail_bytes": 90, "use_pct": 10,
                   "mountpoint": "/data"}]
    inode_rows = [{"filesystem": "/dev/sda3", "fstype": "xfs", "inodes": 100,
                   "inodes_used": 99, "inodes_free": 1, "inode_use_pct": 99,
                   "mountpoint": "/data"}]
    fs = ds.flag_filesystems(bytes_rows, inode_rows,
                             threshold=80, inode_threshold=85)[0]
    assert fs["flagged_bytes"] is False
    assert fs["flagged_inodes"] is True
    assert fs["flagged"] is True


# ---------------------------------------------------------------------------
# section splitting / sized-list parsing
# ---------------------------------------------------------------------------

def test_parse_sized_list_skips_malformed_lines():
    lines = ["1234\t/var/log/foo.log", "", "bad-line", "999\t/var/log/bar.gz"]
    assert ds.parse_sized_list(lines) == [
        {"size_bytes": 1234, "path": "/var/log/foo.log"},
        {"size_bytes": 999, "path": "/var/log/bar.gz"},
    ]


def test_split_sections_and_du_roundtrip():
    raw = "@@SECTION /var\n100\t/var/log\n50\t/var/cache\n@@SECTION /\n999\t/opt\n"
    sec = ds.split_sections(raw)
    assert sec["/var"] == ["100\t/var/log", "50\t/var/cache"]
    du = ds.parse_du_sections(raw)
    assert du["/var"][0] == {"size_bytes": 100, "path": "/var/log"}
    assert du["/"][0] == {"size_bytes": 999, "path": "/opt"}


def test_parse_journal_usage_units():
    assert ds.parse_journal_usage(
        ["Archived and active journals take up 512.0M in the file system."]
    ) == int(512.0 * 1024 ** 2)
    assert ds.parse_journal_usage(
        ["Archived and active journals take up 1.2G."]
    ) == int(1.2 * 1024 ** 3)
    assert ds.parse_journal_usage([]) is None


def test_parse_deleted_open():
    lines = [
        "COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NLINK NODE NAME",
        "java     1234   app    99w  REG   8,2   10485760     0 999999 "
        "/var/log/app.log (deleted)",
    ]
    out = ds.parse_deleted_open(lines)
    assert len(out) == 1
    assert out[0] == {"command": "java", "pid": "1234",
                      "size_bytes": 10485760,
                      "path": "/var/log/app.log (deleted)"}


# ---------------------------------------------------------------------------
# kernel keep/remove logic
# ---------------------------------------------------------------------------

def test_kernel_remove_candidates_keeps_running_plus_extra():
    installed = ["5.14.0-1.el9", "5.14.0-2.el9", "5.14.0-3.el9", "5.14.0-4.el9"]
    remove = ds.kernel_remove_candidates("5.14.0-2.el9", installed, keep_extra=2)
    # keep running (5.14.0-2) + newest 2 others (-3, -4); remove -1 only.
    assert remove == ["5.14.0-1.el9"]


def test_kernel_remove_candidates_keep_extra_zero():
    assert ds.kernel_remove_candidates("b", ["a", "b", "c"], keep_extra=0) == \
        ["a", "c"]


def test_kernel_remove_candidates_nothing_to_remove():
    installed = ["5.14.0-1.el9", "5.14.0-2.el9"]
    assert ds.kernel_remove_candidates("5.14.0-2.el9", installed, keep_extra=2) == []


# ---------------------------------------------------------------------------
# protected paths
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/etc/passwd", "/boot/vmlinuz", "/home/alice/.bashrc",
    "/root/.ssh/id_rsa", "/var/lib/mysql/ibdata1", "/usr/bin/python3", "/etc",
])
def test_is_protected_true(path):
    assert ds.is_protected(path) is True


@pytest.mark.parametrize("path", [
    "/var/log/messages", "/var/log/foo.gz", "/var/cache/dnf/packages.db",
    "/tmp/foo", "/var/tmp/bar", "/var/lib/systemd/coredump/core.1",
])
def test_is_protected_false(path):
    assert ds.is_protected(path) is False


def test_is_protected_is_a_path_boundary_not_a_substring_match():
    assert ds.is_protected("/etcfoo/bar") is False


def test_build_candidates_never_emits_a_protected_path():
    host_data = {
        "current_logs": [{"path": "/etc/sneaky.log", "size_bytes": 5}],
        "rotated_logs": [], "coredumps": [], "tmp_old_files": [],
        "journal_usage_bytes": None, "dnf_cache_bytes": None,
        "kernel_remove_candidates": [], "kernel_current": "", "deleted_open": [],
        "kernels_installed": [],
    }

    class Args:
        tmp_max_age_days = None
        keep_kernels = 2

    assert ds.build_candidates(host_data, Args()) == []


def test_sh_quote_roundtrip():
    q = ds.sh_quote("it's /a b/weird'path")
    rc, out = run_bash("printf '%s' " + q)
    assert out == "it's /a b/weird'path"


# ---------------------------------------------------------------------------
# plan load / validation
# ---------------------------------------------------------------------------

def make_plan(generated=None, schema=None, version=None):
    return {
        "schema": schema or ds.SCHEMA,
        "schema_version": version or ds.SCHEMA_VERSION,
        "generated": generated or datetime.now(timezone.utc).isoformat(),
        "generator": {"tool": "linux-diskspace", "version": "1.0.0", "build": "x"},
        "params": {}, "summary": {}, "hosts": [], "unreachable": [],
    }


def test_load_plan_rejects_wrong_schema(tmp_path):
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(make_plan(schema="something-else")))
    with pytest.raises(ds.PlanError):
        ds.load_plan(str(p))


def test_load_plan_rejects_stale_without_force(tmp_path):
    old = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(make_plan(generated=old)))
    with pytest.raises(ds.PlanError):
        ds.load_plan(str(p))
    plan = ds.load_plan(str(p), force=True)
    assert plan["schema"] == ds.SCHEMA


def test_load_plan_ok(tmp_path):
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(make_plan()))
    assert ds.load_plan(str(p))["schema"] == ds.SCHEMA


def test_actionable_candidates_excludes_report_only():
    host = {"candidates": [
        {"action": "delete"}, {"action": "report_only"}, {"action": "vacuum"},
    ]}
    assert len(ds.actionable_candidates(host)) == 2


# ---------------------------------------------------------------------------
# generated remote scripts, executed locally via bash -- no SSH involved
# ---------------------------------------------------------------------------

# A real file guaranteed to exist under a protected prefix on both the CI
# runner (Linux) and a local Windows/Git-Bash dev machine.
PROTECTED_EXISTING_FILE = "/usr/bin/bash"


def test_verify_script_ok_and_missing(tmp_path):
    keep = tmp_path / "keep.log"
    keep.write_bytes(b"hello world\n")  # write_bytes: avoids CRLF translation
    candidates = [
        {"id": "a", "class": "current_log", "action": "truncate",
         "path": posix(keep), "freeable_bytes": 12, "detail": {}},
        {"id": "b", "class": "rotated_log", "action": "delete",
         "path": posix(tmp_path / "nope.gz"), "freeable_bytes": 5, "detail": {}},
    ]
    script = ds.build_verify_script(list(enumerate(candidates)))
    rc, out = run_bash(script)
    assert rc == 0
    results = ds.parse_verify_results(out)
    assert results["0"]["status"] == "ok"
    assert results["0"]["extra"][1] == "12"
    assert results["1"]["status"] == "missing"


def test_verify_script_protected_path():
    candidates = [
        {"id": "p", "class": "rotated_log", "action": "delete",
         "path": PROTECTED_EXISTING_FILE, "freeable_bytes": 1, "detail": {}},
    ]
    script = ds.build_verify_script(list(enumerate(candidates)))
    rc, out = run_bash(script)
    results = ds.parse_verify_results(out)
    assert results["0"]["status"] == "protected"


def test_verify_script_tmp_too_new(tmp_path):
    f = tmp_path / "recent.tmp"
    f.write_text("data")
    candidates = [
        {"id": "t", "class": "tmp", "action": "delete", "path": posix(f),
         "freeable_bytes": 4, "detail": {"min_age_days": 30}},
    ]
    script = ds.build_verify_script(list(enumerate(candidates)))
    _, out = run_bash(script)
    results = ds.parse_verify_results(out)
    assert results["0"]["status"] == "too_new"


def test_execute_script_truncates_in_place_not_delete_and_recreate(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("x" * 100)
    candidates = [
        {"id": "a", "class": "current_log", "action": "truncate",
         "path": posix(f), "freeable_bytes": 100, "detail": {}},
    ]
    indexed = list(enumerate(candidates))
    _, vout = run_bash(ds.build_verify_script(indexed))
    live = ds.build_live_view(indexed, ds.parse_verify_results(vout))
    assert len(live) == 1

    inode_before = os.stat(str(f)).st_ino
    _, eout = run_bash(ds.build_execute_script(live, "100M"))
    assert f.exists()
    assert f.stat().st_size == 0
    assert os.stat(str(f)).st_ino == inode_before  # same inode: truncated, not recreated

    outcomes = ds.parse_execute_results(FakeResult(stdout=eout), live)
    assert outcomes[0]["ok"] is True
    assert outcomes[0]["freed_bytes"] == 100


def test_execute_script_deletes_rotated_log(tmp_path):
    f = tmp_path / "b.gz"
    f.write_bytes(b"y" * 50)
    candidates = [
        {"id": "b", "class": "rotated_log", "action": "delete",
         "path": posix(f), "freeable_bytes": 50, "detail": {}},
    ]
    indexed = list(enumerate(candidates))
    _, vout = run_bash(ds.build_verify_script(indexed))
    live = ds.build_live_view(indexed, ds.parse_verify_results(vout))
    _, eout = run_bash(ds.build_execute_script(live, "100M"))
    assert not f.exists()
    outcomes = ds.parse_execute_results(FakeResult(stdout=eout), live)
    assert outcomes[0]["freed_bytes"] == 50


def test_execute_script_refuses_a_protected_target_even_if_it_reached_execute():
    # Defense in depth: the execute script re-checks is_protected() itself,
    # independent of the verify pass that should have filtered this out.
    candidates = [
        {"id": "p", "class": "rotated_log", "action": "delete",
         "path": PROTECTED_EXISTING_FILE, "freeable_bytes": 1, "detail": {}},
    ]
    live = [dict(candidates[0], _idx=0, _verify=[PROTECTED_EXISTING_FILE])]
    _, eout = run_bash(ds.build_execute_script(live, "100M"))
    outcomes = ds.parse_execute_results(FakeResult(stdout=eout), live)
    assert outcomes[0]["ok"] is False
    assert outcomes[0]["error"] == "protected path"
    # Check existence through bash rather than Python's (Windows-native) os.path,
    # since PROTECTED_EXISTING_FILE is an MSYS/POSIX path.
    rc, _ = run_bash("test -e " + ds.sh_quote(PROTECTED_EXISTING_FILE))
    assert rc == 0  # untouched


@pytest.mark.skipif(sys.platform == "win32",
                    reason="unprivileged symlink creation needs Developer Mode")
def test_verify_script_resolves_symlink_before_protected_check(tmp_path):
    target = tmp_path / "innocuous.gz"
    target.write_bytes(b"z" * 10)
    link = tmp_path / "link.gz"
    os.symlink(str(target), str(link))
    candidates = [
        {"id": "c", "class": "rotated_log", "action": "delete",
         "path": posix(link), "freeable_bytes": 10, "detail": {}},
    ]
    script = ds.build_verify_script(list(enumerate(candidates)))
    _, out = run_bash(script)
    results = ds.parse_verify_results(out)
    assert results["0"]["status"] == "ok"
    assert results["0"]["extra"][0] == posix(target)


def test_old_kernel_flow_degrades_gracefully_without_dnf():
    # This test environment has neither dnf nor rpm -- exactly the "missing
    # tool" case the remote collector must never treat as fatal.
    candidates = [
        {"id": "old_kernel:remove", "class": "old_kernel", "action": "remove",
         "path": None, "freeable_bytes": None,
         "detail": {"current": "5.14.0-2.el9",
                    "installed": ["5.14.0-1.el9", "5.14.0-2.el9"],
                    "remove_candidates": ["5.14.0-1.el9"], "keep_kernels": 2}},
    ]
    indexed = list(enumerate(candidates))
    rc, vout = run_bash(ds.build_verify_script(indexed))
    assert rc == 0
    results = ds.parse_verify_results(vout)
    assert results["0"]["status"] == "ok"

    live = ds.build_live_view(indexed, results)
    rc, eout = run_bash(ds.build_execute_script(live, "100M"))
    assert rc == 0
    outcomes = ds.parse_execute_results(FakeResult(stdout=eout), live)
    assert outcomes[0]["ok"] is True
    assert outcomes[0]["removed"] == []


def test_du_script_and_parse_du_sections_roundtrip(tmp_path):
    big = tmp_path / "big.bin"
    big.write_bytes(b"0" * 5000)
    small = tmp_path / "small.bin"
    small.write_bytes(b"0" * 10)
    script = ds.build_du_script([posix(tmp_path)], top=5, depth=1, timeout=30)
    rc, out = run_bash(script)
    assert rc == 0
    du = ds.parse_du_sections(out)
    assert posix(tmp_path) in du
    assert any(e["path"] == posix(tmp_path) for e in du[posix(tmp_path)])


# ---------------------------------------------------------------------------
# apply safety: hostile names, edited plans, swapped paths, lost connections
# ---------------------------------------------------------------------------

def cand(path, cls="rotated_log", **detail):
    return {"id": "x", "class": cls,
            "action": "truncate" if cls == "current_log" else "delete",
            "path": posix(path), "freeable_bytes": 1, "detail": detail}


def verified(*cands):
    indexed = list(enumerate(cands))
    _, out = run_bash(ds.build_verify_script(indexed))
    results = ds.parse_verify_results(out)
    return ds.build_live_view(indexed, results), results


def execute(live):
    _, out = run_bash(ds.build_execute_script(live, "100M"))
    return ds.parse_execute_results(FakeResult(stdout=out), live)


def test_phase1_succeeds_without_optional_tools():
    rc, out = run_bash("lsof(){ return 1; }\nhave(){ return 1; }\n"
                       + ds.build_phase1_script(None))
    assert rc == 0 and "@@SECTION deleted_open" in out


def test_phase1_skips_names_with_control_characters(tmp_path):
    evil = tmp_path / "a\n999\t"
    (evil / "srv").mkdir(parents=True)
    (evil / "srv" / "db.old").write_text("x")
    (tmp_path / "tab\tx.gz").write_text("x")
    (tmp_path / "caf\u00e9.gz").write_text("x")
    script = ds.build_phase1_script(None).replace("find /var/log", "find " + posix(tmp_path))
    _, out = run_bash(script)
    rows = ds.parse_sized_list(ds.split_sections(out)["rotated_logs"])
    assert [r["path"] for r in rows] == [posix(tmp_path / "caf\u00e9.gz")]


@pytest.mark.parametrize("bad", [
    cand("/tmp/a", "tmp", min_age_days="0; id; true"),
    cand("/tmp/a", "tmp", min_age_days=True),
    cand("/tmp/a", "tmp", min_age_days=-1),
    cand("/tmp/a", "tmp"),
    cand("/var/log/a\tb.gz"),
    cand("relative.gz"),
    {"id": "k", "class": "old_kernel", "action": "remove",
     "detail": {"keep_kernels": "1; id"}},
])
def test_load_plan_rejects_unsafe_candidates(tmp_path, bad):
    plan = make_plan()
    plan["hosts"] = [{"host": "h", "connect": {"target": "h"}, "candidates": [bad]}]
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan))
    with pytest.raises(ds.PlanError):
        ds.load_plan(str(p))


def test_verify_refuses_a_path_outside_the_class_roots(tmp_path, monkeypatch):
    f = tmp_path / "db.sqlite"
    f.write_text("x")
    monkeypatch.setattr(ds, "CLASS_ROOTS", {"rotated_log": ("/var/log",)})
    live, results = verified(cand(f))
    assert live == [] and results["0"]["status"] == "outside"


@pytest.mark.parametrize("cls", ["rotated_log", "current_log"])
def test_parent_swapped_for_a_symlink_after_confirmation(tmp_path, cls):
    work, victim = tmp_path / "work", tmp_path / "victim"
    work.mkdir()
    victim.mkdir()
    (work / "passwd").write_text("old")
    live, _ = verified(cand(work / "passwd", cls))
    (victim / "passwd").write_text("precious")
    work.rename(tmp_path / "moved")
    work.symlink_to(victim)
    out = execute(live)
    assert (victim / "passwd").read_text() == "precious"
    assert out[0]["ok"] is False and "changed" in out[0]["error"]


def test_log_swapped_for_a_symlink_after_confirmation(tmp_path):
    log, victim = tmp_path / "app.log", tmp_path / "shadow"
    log.write_text("log")
    victim.write_text("precious")
    live, _ = verified(cand(log, "current_log"))
    log.unlink()
    log.symlink_to(victim)
    assert execute(live)[0]["ok"] is False
    assert victim.read_text() == "precious"


def test_file_replaced_after_confirmation_is_not_deleted(tmp_path):
    f = tmp_path / "app.log.1"
    f.write_text("old")
    live, _ = verified(cand(f))
    new = tmp_path / "new"
    new.write_text("a newer rotation")
    new.rename(f)
    assert execute(live)[0]["ok"] is False
    assert f.read_text() == "a newer rotation"


def test_live_log_may_grow_between_confirmation_and_truncate(tmp_path):
    f = tmp_path / "app.log"
    f.write_text("x")
    live, _ = verified(cand(f, "current_log"))
    with open(str(f), "a") as fh:
        fh.write("y" * 10)
    assert execute(live)[0]["ok"] is True
    assert f.stat().st_size == 0


def test_awkward_but_legal_names(tmp_path):
    names = ["-rf.gz", "a b'c\".gz", "$(touch pwned).gz", "*.gz"]
    for n in names + ["keep.gz"]:
        (tmp_path / n).write_text("x")
    live, _ = verified(*[cand(tmp_path / n) for n in names])
    assert all(o["ok"] for o in execute(live))
    assert [p.name for p in tmp_path.iterdir()] == ["keep.gz"]


def test_partial_results_survive_a_timeout():
    live = [dict(cand("/var/log/%d.gz" % i), _idx=i, _verify=["x"]) for i in (0, 1)]
    out = ds.parse_execute_results(
        FakeResult(ok=False, stdout="DONE\t0\t0\t50\t0\n",
                   error="timed out after 120s"), live)
    assert out[0]["ok"] is True and out[0]["freed_bytes"] == 50
    assert out[1]["ok"] is False
    assert out[1]["error"] == "outcome unknown: timed out after 120s"


def test_q_makes_no_changes_even_on_approved_hosts(tmp_path, monkeypatch):
    files = [tmp_path / "a.gz", tmp_path / "b.gz"]
    plan = make_plan()
    for i, f in enumerate(files):
        f.write_text("x")
        plan["hosts"].append({"host": "h%d" % i, "connect": {"target": "h%d" % i},
                              "candidates": [cand(f)]})
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan))
    answers = iter(["y", "q"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(ds, "run_one", lambda host, script, cfg: FakeResult(
        stdout=run_bash(script)[1]))
    args = ds.build_parser().parse_args(["apply", "--plan", str(p)])
    assert ds.apply_main(args) == 0
    assert all(f.exists() for f in files)


@pytest.mark.parametrize("shm", [True, False])
def test_sudo_password_run_stages_outside_a_full_tmp(tmp_path, monkeypatch, shm):
    import ssh_exec
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "sudo").write_text('#!/bin/sh\nread pw\n[ "$pw" = secret ] || exit 1\n'
                                 'shift 3\nexec "$@"\n')
    (bindir / "sudo").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bindir, os.environ["PATH"]))
    seen = []

    def fake_base(host, cfg):
        return [BASH, "-c"]
    real = ssh_exec._exec

    def spy(cmd, data, timeout, env):
        if not shm:
            cmd = cmd[:-1] + [cmd[-1].replace("d=/dev/shm", "d=/nonexistent")]
        seen.append(cmd[-1])
        return real(cmd, data, timeout, env)
    monkeypatch.setattr(ssh_exec, "_base_cmd", fake_base)
    monkeypatch.setattr(ssh_exec, "_exec", spy)
    cfg = ssh_exec.SSHConfig()
    cfg.sudo_pass = "secret"
    res = ssh_exec.run_one({"target": "h"}, "echo hello", cfg)
    assert res.ok and res.stdout.strip() == "hello"
    assert ("/dev/shm/.rex_" if shm else "/tmp/.rex_") in seen[1]
    staged = seen[1].split("bash ")[1].split(";")[0]
    assert not os.path.exists(staged)
