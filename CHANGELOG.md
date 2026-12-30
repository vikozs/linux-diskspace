# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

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
