# Security policy

Tripwire parses files written by attackers, so the scanner itself is a target. Bugs that let a scanned repository make Tripwire execute code, escape the scan root, exhaust memory or time, or misreport its verdict are treated as security bugs.

## Reporting a vulnerability

Please do **not** open a public issue for a security bug.

Report privately through GitHub's "Report a vulnerability" button on the repository's Security tab (private vulnerability reporting). <!-- TODO(maintainer): enable private vulnerability reporting on the repo, or add a monitored security contact address here before the first release. -->

Include the Tripwire version, the operating system, and a minimal input that reproduces the problem. Do not send live malware: a neutralised reproduction that has the same shape is enough.

## What counts as a security bug

- Any path by which scanned content is executed, imported, built, installed or evaluated.
- Reading or following a path outside the scan root (symlinks, `..`, absolute paths in archives).
- A crash, hang or unbounded memory use caused by a crafted file (the limits are meant to prevent this).
- Terminal escape sequences from scanned text reaching the output unsanitised.
- A secret printed in full.
- A scan that hit a limit or failed but was reported as CLEAN.
- A detection bypass for a documented rule. These are lower severity, but we add each one as a fixture so it stays closed.

## What a verdict means

`CLEAN` means no known pattern matched. It is never a statement that a repository is safe. Tripwire cannot see payloads fetched later, logic bombs, encrypted stages it has no pattern for, or compromised dependencies that are not yet in any feed.

## Supported versions

Pre-release (0.x): only the latest commit on `main` is supported.
