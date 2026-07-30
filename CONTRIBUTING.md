# Contributing

Thanks for considering it. Ground rules, shortest first:

- **Safety beats features.** `discover` must never mutate anything.
  Anything in `apply` that changes remote systems must be re-validated
  against live state, approvable per host, and checked against the
  protected-path deny list. PRs that weaken the read-only default of
  `discover`, the TTY requirement for `apply`, or the protected-path list
  will not be merged.
- **Never trust the plan's numbers at apply time.** A path's existence and
  size must be re-checked live; `old_kernel` removal must be re-derived live
  (`dnf repoquery`), not read off the plan's snapshot.
- **New reclaim classes** need: a discover-side collector probe (guarded —
  a missing tool is skipped, not fatal), a candidate builder entry, a
  verify-script branch (live re-validation, protected-path check), an
  execute-script branch, and tests for both — including the failure paths
  (missing, protected, drifted). Update `docs/PLAN_SCHEMA.md`'s class table.
- **Realpath before anything else.** Every path-based action resolves
  `realpath` first and checks the result (not the literal candidate path)
  against the protected-path list, so a symlink cannot be used to escape a
  protected tree.
- **Tests run without infrastructure.** The generated remote bash is tested
  by actually running it locally via `bash -c` against scratch files/dirs —
  no SSH, no real host. Stub `ssh_exec.Result` for anything that needs to
  simulate a host response you can't produce locally.
- **Style:** flake8 `E9,F63,F7,F82` clean, plain stdlib + `openpyxl`, no new
  dependencies without a very good reason.

Run the suite:

```bash
python3 -m pip install -r requirements.txt pytest flake8
python3 -m pytest -q
flake8 . --select=E9,F63,F7,F82
```

For security-relevant reports, use [SECURITY.md](SECURITY.md), not a public
issue.

## Pull requests

Keep PRs focused, describe the change and how you tested it, and update
`CHANGELOG.md` under an "Unreleased" heading.
