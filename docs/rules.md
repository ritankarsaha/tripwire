# Rule catalog (M1)

Triggers are things that run code without you asking. Each rule has a malicious and a benign fixture under `fixtures/`, and `tripwire rules test` proves both.

| ID | Severity | Conf. | Looks for | Deliberately not flagged |
| --- | --- | --- | --- | --- |
| TRG-001 | high | 0.9 | VS Code task (`.vscode/tasks.json`, `*.code-workspace`) with `runOn: folderOpen` | a plain `tsc` or `eslint` command with no per-OS overrides |
| TRG-002 | high | 0.9 | `.vscode/settings.json` that turns on `task.allowAutomaticTasks` or disables Workspace Trust | settings with neither |
| TRG-003 | high | 0.6 | Agent and MCP configs that run a command: `.claude/settings.json` hooks, `.mcp.json`, `.cursor/mcp.json` | configs with no command |
| TRG-004 | medium | 0.6 | npm `preinstall`, `install`, `postinstall`, `prepare` scripts | `tsc`, `husky`, `node-gyp rebuild`, `patch-package`, `ngcc`, `prisma generate` |
| TRG-005 | medium | 0.4 | Build or dev config (`next.config.*`, `vite.config.*`, `Makefile`, ...) using `eval`, `new Function`, `child_process`, `os.system`, `subprocess`, or a download piped to a shell | configs with none of these |
| TRG-006 | low | 0.5 | Committed git hooks: `.husky/*`, `.githooks/*`, `.git/hooks/*` | `*.sample` files |
| TRG-007 | medium | 0.6 | GitHub workflow with `pull_request_target` plus a checkout of PR head, or `${{ github.event.* }}` text injected into `run` | workflows that use neither |
| TRG-008 | high | 0.8 | `.devcontainer` `initializeCommand` (runs on the **host**) | configs without it |
| TRG-009 | low | 0.5 | `setup.py` and `.pth` files (run at install or interpreter start) | `pyproject.toml`-only projects |
| TRG-010 | low | 0.5 | `build.rs` (runs at compile time, including from rust-analyzer) | crates without one |
| TRG-011 | medium | 0.7 | `core.hooksPath` in `.git/config` | a config without it |
| TRG-012 | medium | 0.6 | devcontainer `postCreate`/`postStart`/`postAttach`/`onCreate`/`updateContent` commands | plain package installs such as `npm install` |

TRG-009 to TRG-012 go beyond the first plan's catalog; Python, Rust and Go triggers are outside the v0.1 npm focus, so TRG-009 and TRG-010 are deliberately low weight.

## Known limits

- TRG-005 matches text, so a command split across strings (`"ev" + "al"`) evades it. The M2 JavaScript tokeniser closes this.
- A VS Code folder reached through an in-root symlink (`.vscode -> payload/`) is skipped and listed rather than followed. Planned fix in M2.
- False-positive rates are unmeasured until the M3 benign corpus.

Run `tripwire explain <ID>` for the full explanation, precautions and references of any rule.
