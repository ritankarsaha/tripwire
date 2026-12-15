# Tripwire

A Rust CLI that scans a repository **before** you open or run it, and reports whether it looks malicious, vulnerable or risky. It never executes scanned code.

It exists because fake-recruiter "take-home" repos (the DPRK "Contagious Interview" campaign) run code the moment a developer opens a folder in VS Code or runs `npm install`.

> **Status: M0 (skeleton).** Only `tripwire scan <path>` exists, and it has no detection rules yet, so every readable folder reports CLEAN. Do not rely on it for anything until the first rules land in M1.

## What CLEAN means

`CLEAN` means **no known pattern matched**. It is never a statement that a repository is safe. Tripwire cannot see payloads fetched later, logic bombs, encrypted stages it has no pattern for, or compromised dependencies not yet in any feed. If a scan fails or hits a limit it exits with code 1 and is never reported as CLEAN.

## Usage

```bash
tripwire scan <path>
```

| Verdict | Exit code |
| --- | --- |
| CLEAN | 0 |
| scan failed or hit a limit | 1 |
| REVIEW | 10 |
| SUSPICIOUS | 20 |
| MALICIOUS-LIKELY | 30 |

## Design rules

1. Nothing from a scanned repo is ever executed, imported, built, installed or evaluated. Files are parsed as data.
2. Every scanned byte is hostile: size, count, depth and time are capped, symlinks that leave the root and path traversal are refused.
3. `#![forbid(unsafe_code)]` in every crate; no `unwrap` or `expect` on scanned data.
4. Fixtures are neutralised: the shape of a malicious file with harmless commands, defanged indicators, no live addresses or tokens.
5. Secrets are never printed; findings show a masked form (first 4 characters at most).
6. Detection logic is data (YAML under `rules/`), not Rust.

## Build

```bash
cargo build --release
```

The package is `tripwire-cli` and installs a `tripwire` binary (the crates.io name `tripwire` is taken by an unrelated crate).

## Documentation

- `CLAUDE.md`: build prompt and hard rules
- `docs/repo-scanner-plan.md`: threat model, rule catalog, architecture, milestones
- `SECURITY.md`: reporting a vulnerability in Tripwire itself

Licensed under Apache-2.0.
