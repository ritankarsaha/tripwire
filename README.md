# Tripwire

A Rust CLI that scans a repository **before** you open or run it, and reports whether it looks malicious, vulnerable or risky. It never executes scanned code.

It exists because fake-recruiter "take-home" repos (the DPRK "Contagious Interview" campaign) run code the moment a developer opens a folder in VS Code or runs `npm install`.

> **Status: M1 (safe ingest and first triggers).** Tripwire finds code that runs when a folder is opened or installed: VS Code tasks, npm lifecycle scripts, agent and MCP configs, devcontainer and CI hooks, git hooks and build configs. It does not yet analyse *what* that code does (fetch-and-execute, credential theft); that is M2. Expect false positives until the M3 benign corpus.

## What CLEAN means

`CLEAN` means **no known pattern matched**. It is never a statement that a repository is safe. Tripwire cannot see payloads fetched later, logic bombs, encrypted stages it has no pattern for, or compromised dependencies not yet in any feed. If a scan fails or hits a limit it exits with code 1 and is never reported as CLEAN.

## Usage

```bash
tripwire scan <path> [--json] [--fail-on review|suspicious|malicious] [--rules <dir>]
tripwire rules list | explain <ID> | test
```

```console
$ tripwire scan ./take-home-assignment
Verdict: SUSPICIOUS
2 finding(s); strongest: TRG-001 VS Code task runs when the folder opens (.vscode/tasks.json:9).
...
$ echo $?
20
```

| Verdict | Exit code |
| --- | --- |
| CLEAN | 0 |
| scan failed or hit a limit (`INCOMPLETE`) | 1 |
| REVIEW | 10 |
| SUSPICIOUS | 20 |
| MALICIOUS-LIKELY | 30 |

Scan a repository **before** you open it in an editor or run `npm install`. See [docs/usage.md](docs/usage.md) for options, JSON output, limits and CI use.

## What it looks for today

| ID | Trigger |
| --- | --- |
| TRG-001 / 002 | VS Code `folderOpen` tasks; settings that allow automatic tasks or disable Workspace Trust |
| TRG-003 | Agent and MCP configs that run a command (`.claude`, `.cursor`, `.mcp.json`) |
| TRG-004 | npm `preinstall` / `install` / `postinstall` / `prepare` scripts (not `tsc`, `husky`, `node-gyp rebuild`...) |
| TRG-005 | Build and dev configs using `eval`, process spawn or `curl \| sh` |
| TRG-006 / 011 | Committed git hooks; `core.hooksPath` |
| TRG-007 | GitHub workflow injection and `pull_request_target` misuse |
| TRG-008 / 012 | devcontainer host-side and container lifecycle commands |
| TRG-009 / 010 | Python `setup.py` and `.pth`; Rust `build.rs` (low weight) |

Full table with what each rule deliberately ignores: [docs/rules.md](docs/rules.md). Rules are YAML, so adding one needs no Rust: [docs/writing-rules.md](docs/writing-rules.md).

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

- [docs/usage.md](docs/usage.md): scanning, verdicts, exit codes, JSON, limits
- [docs/rules.md](docs/rules.md): rule catalog and known limits
- [docs/writing-rules.md](docs/writing-rules.md): rule format, expression language, fixtures, a worked example
- `SECURITY.md`: reporting a vulnerability in Tripwire itself

Licensed under Apache-2.0.
