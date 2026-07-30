# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). Do not open a
public issue for anything security-relevant.

You can expect an acknowledgement within a few days. Please include the
version/build stamp printed at startup and, if possible, a reproduction.

## Scope worth knowing about

This tool reads disk-space state from, and can delete/truncate/clean files
on, remote hosts over SSH with sudo. Bugs that matter most, in order:

1. Anything that lets `apply` act on a path outside the protected-path deny
   list, or that lets a symlink be used to escape into one.
2. Anything that lets `discover` mutate a host, or `apply` execute a change
   without the operator's per-host approval.
3. Anything that reports bytes freed, or a candidate's live status, that
   does not match what actually happened on the host.
4. Anything that lets plan data (paths, kernel versions, process names —
   all originating from the target hosts) reach a remote shell unescaped.

## Handling of secrets

SSH and sudo passwords are read from a prompt or an environment variable and
passed over stdin. They must never appear in argv, logs, plan files, results
files, or reports. Report any leak of this kind as a vulnerability.
