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
        {"class": "tmp", "action": "delete"},
        {"class": "deleted_open", "action": "report_only"},
        {"class": "journal", "action": "vacuum"},
        {"class": "from_the_future", "action": "delete"},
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


def kernel_cand(keep=2):
    return {"id": "old_kernel:remove", "class": "old_kernel", "action": "remove",
            "path": None, "freeable_bytes": None, "detail": {"keep_kernels": keep}}


FAKE_DNF = r"""
have(){ return 0; }
uname(){ echo "$RUNNING"; }
# four kernels, newest first; --latest-limit=-N leaves out the newest N
dnf(){
  n=0
  for a in "$@"; do case "$a" in --latest-limit=-*) n=${a##*-};; esac; done
  for p in kernel-core kernel-modules; do
    printf '%s\\n' 4 3 2 1 | sed "s/.*/$p-0:5.14.0-&.el9.x86_64/" | tail -n +$((n + 1))
  done
}
""".replace("\\\\n", "\\n")


@pytest.mark.parametrize("running,keep,removed", [
    (4, 2, [1]), (3, 2, [1]), (2, 2, [1]), (1, 2, [2]),
    (4, 0, [3, 2, 1]), (1, 1, [3, 2]), (4, 3, []), (1, 9, []),
])
def test_running_kernel_never_removed_and_n_others_kept(running, keep, removed):
    script = ds.build_verify_script([(0, kernel_cand())], keep_kernels=keep)
    # the stubs go in after the script's own have()
    script = script.replace("old_kernels(){", FAKE_DNF + "old_kernels(){", 1)
    _, out = run_bash("RUNNING=5.14.0-%d.el9.x86_64+debug\n" % running + script)
    r = ds.parse_verify_results(out)["0"]
    if not removed:
        assert r["status"] == "nothing"
        return
    live = ds.build_live_view([(0, kernel_cand())], {"0": r})
    got = live[0]["_verify"][1].split(",")
    assert sorted(p for p in got if p) == sorted(
        "%s-0:5.14.0-%d.el9.x86_64" % (p, n)
        for p in ("kernel-core", "kernel-modules") for n in removed)


def test_kernels_without_dnf_or_with_a_failing_dnf_are_not_offered():
    script = ds.build_verify_script([(0, kernel_cand())])
    _, out = run_bash(script)
    assert ds.parse_verify_results(out)["0"]["status"] == "missing"
    _, out = run_bash(script.replace(
        "old_kernels(){", "have(){ return 0; }\ndnf(){ return 1; }\nold_kernels(){", 1))
    results = ds.parse_verify_results(out)
    assert results["0"]["status"] == "failed"
    bad = ds.failed_checks([(0, kernel_cand())], results)
    assert not bad[0]["ok"] and "dnf could not list" in bad[0]["error"]


def test_unusual_package_name_is_refused():
    results = {"0": {"status": "ok", "extra": ["5.14", "kernel-1,$(id)"]}}
    assert ds.build_live_view([(0, kernel_cand())], results) == []
    assert ds.failed_checks([(0, kernel_cand())], results)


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


# ---------------------------------------------------------------------------
# 1.2.0
# ---------------------------------------------------------------------------

def d_args(*extra):
    return ds.build_parser().parse_args(["discover", "--hosts", "h", *extra])


def test_df_rows_with_spaces_and_read_only_images():
    rows = ds.parse_df([
        "Filesystem Type 1B-blocks Used Available Capacity Mounted on",
        "//nas/my share cifs 100 90 10 90% /mnt/my share",
        "/dev/loop0 squashfs 100 100 0 100% /snap/x",
        "overlay overlay 100 95 5 95% /var/lib/containers/x"])
    assert rows[0]["filesystem"] == "//nas/my share"
    assert rows[0]["mountpoint"] == "/mnt/my share" and rows[0]["use_pct"] == 90
    flagged = ds.flag_filesystems(rows, [], 80, 85)
    assert [f["mountpoint"] for f in flagged] == ["/mnt/my share"]


def test_dated_logs_are_rotated_only_when_idle(tmp_path):
    for name in ("messages-20260710", "app-20260711", "app-123"):
        (tmp_path / name).write_text("x")
        if name != "app-20260711":
            os.utime(tmp_path / name, (1, 1))
    script = ds.build_phase1_script(None).replace("find /var/log", "find " + posix(tmp_path))
    rows = ds.parse_sized_list(ds.split_sections(run_bash(script)[1])["rotated_logs"])
    assert [r["path"] for r in rows] == [posix(tmp_path / "messages-20260710")]
    live, results = verified(cand(tmp_path / "messages-20260710"),
                             cand(tmp_path / "app-20260711"))
    assert len(live) == 1 and results["1"]["status"] == "too_new"


def test_kernel_list_falls_back_and_ignores_messages():
    stub = ("have(){ return 0; }\n"
            "rpm(){ [ \"$2\" = kernel ] && printf '5.14.0-2.el9.x86_64\\n' && return 0; "
            "echo 'package kernel-core is not installed'; return 1; }\n")
    out = run_bash(ds.build_phase1_script(None).replace(
        "emit kernels_installed", stub + "emit kernels_installed"))[1]
    assert ds.parse_kernels(ds.split_sections(out)["kernels_installed"]) == \
        ["5.14.0-2.el9.x86_64"]
    assert ds.parse_kernels(["package kernel is not installed"]) == []


def test_dnf_estimate_counts_only_packages(tmp_path):
    (tmp_path / "a.rpm").write_text("12345")
    (tmp_path / "repodata.solv").write_text("x" * 100)
    script = ds.build_phase1_script(None).replace("/var/cache/dnf", posix(tmp_path))
    sec = ds.split_sections(run_bash(script)[1])
    assert ds.parse_single_sized(sec["dnf_cache"]) == 5


def host_data(**kw):
    data = ds.parse_phase1("", d_args())
    data.update(kw)
    return data


def test_journal_estimate_leaves_out_what_stays():
    small, big = 50 * 1024 ** 2, 300 * 1024 ** 2
    assert ds.build_candidates(host_data(journal_usage_bytes=small), d_args()) == []
    c = ds.build_candidates(host_data(journal_usage_bytes=big), d_args())[0]
    assert c["freeable_bytes"] == 200 * 1024 ** 2
    c = ds.build_candidates(host_data(journal_usage_bytes=big),
                            d_args("--journal-keep-size", "1M"))[0]
    assert c["freeable_bytes"] == 299 * 1024 ** 2


def test_journal_freed_bytes():
    live = [{"id": "j", "class": "journal", "action": "vacuum", "path": None,
             "_idx": 0, "_verify": []}]
    line = "Archived and active journals take up %s in the file system."
    out = ds.parse_execute_results(FakeResult(
        stdout="DONE\t0\t0\t%s\t%s\n" % (line % "3.0G", line % "1.0G")), live)
    assert out[0]["freed_bytes"] == 2 * 1024 ** 3


def test_du_by_inodes_and_timeout(tmp_path):
    (tmp_path / "many").mkdir()
    for i in range(20):
        (tmp_path / "many" / str(i)).write_text("")
    mount = posix(tmp_path)
    fs = {"mountpoint": mount, "flagged_bytes": False, "flagged_inodes": True,
          "du_top": [], "du_top_inodes": [], "du_note": None}
    out = run_bash(ds.build_du_script([], 5, 2, 30, [mount]))[1]
    ds.add_du([fs], FakeResult(stdout=out))
    assert {"size_bytes": 21, "path": mount + "/many"} in fs["du_top_inodes"]
    assert fs["du_top"] == [] and fs["du_note"] is None

    slow = "timeout(){ printf '5\\t%s\\n' /x; return 124; }\n"
    out = run_bash(slow + ds.build_du_script([], 5, 2, 30, [mount]))[1]
    ds.add_du([fs], FakeResult(stdout=out))
    assert fs["du_top_inodes"] == [{"size_bytes": 5, "path": "/x"}]
    assert "partial" in fs["du_note"]
    ds.add_du([fs], FakeResult(ok=False, error="timed out"))
    assert "incomplete: timed out" in fs["du_note"]


DISCOVERED = """@@SECTION df_bytes
Filesystem Type 1B-blocks Used Available Capacity Mounted on
/dev/sda2 xfs 100 90 10 90% /
@@SECTION hostname
web
@@SECTION tmp_usage
2048\t/tmp
@@SECTION rotated_logs
7\t/var/log/\x9b31m=1+1.gz
@@SECTION deleted_open
"""


def run_discover(tmp_path, monkeypatch, answer, *extra):
    (tmp_path / "hosts").write_text("web\ndb\n")
    seen = []

    def one(host, script, cfg):
        seen.append(cfg.cmd_timeout)
        return answer(host, script)

    def fleet(hosts, script, cfg, workers):
        for h in hosts:
            res = one(h, script, cfg)
            res.host = h["target"]
            yield res
    monkeypatch.setattr(ds, "run_fleet", fleet)
    monkeypatch.setattr(ds, "run_one", one)
    monkeypatch.chdir(tmp_path)
    rc = ds.main(["discover", "--hosts", "hosts", "--out", "plan.json", *extra])
    return rc, seen


def test_discover_reports_failures_and_keeps_files_private(tmp_path, monkeypatch, capsys):
    def answer(host, script):
        if host["target"] == "db":
            return FakeResult(ok=False, error="no route")
        return FakeResult(stdout=DISCOVERED if "df_bytes" in script else "")
    (tmp_path / "plan.json").write_text("old")
    os.chmod(tmp_path / "plan.json", 0o644)
    rc, seen = run_discover(tmp_path, monkeypatch, answer, "--du-timeout", "500")
    assert rc == 3
    assert seen[-1] >= 500
    files = [p for p in tmp_path.iterdir() if p.name.startswith("plan")]
    assert len(files) == 3
    assert all(p.stat().st_mode & 0o77 == 0 for p in files)
    text = [p for p in files if p.suffix == ".txt"][0].read_text()
    assert "/tmp holds" in text and "\x9b" not in text
    assert "\x9b" not in capsys.readouterr().out
    import openpyxl
    book = [p for p in files if p.suffix == ".xlsx"][0]
    wb = openpyxl.load_workbook(str(book))
    assert wb["Temporary"]["B2"].value == "/tmp"


def test_discover_without_df_output_is_a_failure(tmp_path, monkeypatch):
    rc, _ = run_discover(tmp_path, monkeypatch, lambda h, s: FakeResult(stdout=""))
    plan = json.loads((tmp_path / "plan.json").read_text())
    assert rc == 3 and len(plan["unreachable"]) == 2


def write_plan(tmp_path, *hosts, **kw):
    plan = make_plan(**kw)
    plan["hosts"] = list(hosts)
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan))
    return str(p)


def plan_host(*cands, name="h", target=None):
    return {"host": name, "connect": {"target": target or name},
            "candidates": list(cands)}


@pytest.mark.parametrize("hosts", [
    [plan_host(name="web", target="db")],
    [plan_host(), plan_host()],
    [plan_host(dict(cand("/var/log/a.gz"), action="truncate"))],
    [plan_host(dict(cand("/var/log/a.log", "current_log"), action="delete"))],
    [{"host": "h"}],
    ["h"],
])
def test_plan_that_does_not_do_what_it_shows_is_refused(tmp_path, hosts, capsys):
    path = write_plan(tmp_path, *hosts)
    assert ds.main(["apply", "--plan", path]) == 2
    assert "ERROR: " in capsys.readouterr().out


def test_plan_age(tmp_path):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert ds.load_plan(write_plan(tmp_path, generated=now))
    for bad in ("yesterday", "2999-01-01T00:00:00+00:00"):
        path = write_plan(tmp_path, generated=bad)
        with pytest.raises(ds.PlanError):
            ds.load_plan(path)
        assert ds.load_plan(path, force=True)


def run_apply(tmp_path, monkeypatch, one, *hosts):
    path = write_plan(tmp_path, *hosts)
    monkeypatch.setattr("builtins.input", lambda *_: "y")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(ds, "run_one", one)
    monkeypatch.chdir(tmp_path)
    rc = ds.main(["apply", "--plan", path, "--results", "r.json", "--output", "r.xlsx"])
    return rc, json.loads((tmp_path / "r.json").read_text())


def test_apply_records_an_unreachable_host(tmp_path, monkeypatch):
    rc, res = run_apply(tmp_path, monkeypatch,
                        lambda *a: FakeResult(ok=False, error="no route"),
                        plan_host(cand("/var/log/a.gz")))
    assert rc == 3
    assert res["unreachable"] == [{"host": "h", "error": "no route"}]


def test_apply_interrupted_keeps_what_is_known(tmp_path, monkeypatch):
    f = tmp_path / "a.gz"
    f.write_text("x")
    calls = []

    def one(host, script, cfg):
        calls.append(1)
        if len(calls) > 1:
            raise KeyboardInterrupt
        return FakeResult(stdout=run_bash(script)[1])
    rc, res = run_apply(tmp_path, monkeypatch, one, plan_host(cand(f)))
    assert rc == 130
    assert res["summary"]["failed"] == 1
    assert "interrupted" in json.dumps(res)


def test_apply_success(tmp_path, monkeypatch):
    f = tmp_path / "a.gz"
    f.write_text("12345")
    rc, res = run_apply(tmp_path, monkeypatch, lambda h, s, c: FakeResult(
        stdout=run_bash(s)[1]), plan_host(cand(f)))
    assert rc == 0 and not f.exists()
    assert res["summary"]["freed_bytes"] == 5 and res["summary"]["applied"] == 1
    assert (tmp_path / "r.json").stat().st_mode & 0o77 == 0


def test_missing_file_is_an_error_message_not_a_traceback(tmp_path, capsys):
    assert ds.main(["discover", "--hosts", str(tmp_path / "none")]) == 2
    assert ds.main(["apply", "--plan", str(tmp_path / "none")]) == 2
    assert capsys.readouterr().out.count("ERROR: ") == 2


# --- shared helpers ---------------------------------------------------------

def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]


def test_verify_sees_formulas_with_attributes(tmp_path):
    import zipfile
    import xlsx_safe
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    assert xlsx_safe.verify(str(p)) == {"xl/worksheets/sheet1.xml": 1}
