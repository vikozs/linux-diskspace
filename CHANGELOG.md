# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-30

### Changed

- `--keep-kernels` on `apply` overrides the number in the plan; without it the
  plan's number is used. The running kernel is never in the removal list and
  does not count as one of the kernels to keep.
- Exit codes: `3` when a host was unreachable or a check or action failed, `2`
  for an unreadable file or a refused plan, `130` when interrupted.
- A plan is refused when an action does not belong to its class, when a host
  would connect elsewhere than its name says, or when a host is listed twice.
  A plan without a usable date needs `--force`.
- Estimates: the journal without the part that is kept, and only the packages in
  the dnf cache. A journal that is already small enough is not offered.
- The plan, reports and results are readable by their owner only.
- Host names that start with `-` are refused, and `--ssh-opt` values take
  precedence over the defaults.

### Added

- Dated logs such as `messages-20260710` count as rotated once idle for an hour.
- Filesystems short of inodes are listed by number of files.
- `/tmp` and `/var/tmp` sizes in the text and Excel reports.
- `discover --journal-keep-size`.
- IPv6 addresses with a port: `[fd00::1]:2222`.
- Unreachable hosts and failed checks are recorded in the `apply` results.

### Fixed

- Several slow filesystems on one host no longer exceed the session timeout, and
  a `du` that ran out of time is marked as partial.
- Freed bytes of the journal are measured. For kernels they are reported as not
  measured instead of zero.
- A failing `dnf` is reported instead of being read as "no old kernels".
- Minimal installations with only `kernel-core` get their kernels listed.
- Read-only images and overlays are no longer flagged as full, and sources with
  spaces in their names are read correctly.
- Characters that control a terminal or are not allowed in Excel are escaped.
- An interrupted `apply` keeps the results so far.

## [1.1.0] - 2026-12-30

### Security

- Each file class may only be reclaimed under its own directories (for example
  `/var/log` for logs), in addition to the protected-path list.
- The file is checked again at the moment of the action: same directory, same
  inode and, for deletions, same modification time. A file or directory swapped
  after confirmation is left alone and reported.
- File names with control characters are skipped, and plan values used in
  scripts are validated.

### Added

- `apply --exec-timeout` (default 1800 seconds).

### Fixed

- `q` stops the run without touching hosts that were already approved.
- After a timeout or a lost connection, actions that did finish are reported,
  and the rest are marked as unknown.
- A host without `lsof` is no longer reported as unreachable.
- A timed-out run keeps the output received so far. With password sudo, the
  staged script goes to `/dev/shm` when possible, so a full `/tmp` no longer
  prevents a connection.

## [1.0.0] - 2026-07-30

### Added

- Initial release: `discover` (read-only df/inode/du/known-culprit/deleted-open
  scan, plan JSON + Excel + text report) and `apply` (live re-validation,
  per-host confirmation, truncate/delete/vacuum/clean/remove executors).
