# Using Tripwire

Tripwire reads a folder **as data**. It never runs, imports, builds or installs anything in it, so it is safe to point at a repository you do not trust yet. Do that *before* you open the folder in an editor or run `npm install`.

## Scan a folder

```bash
tripwire scan ./take-home-assignment
```

Example, a repository with a hidden VS Code task:

```console
$ tripwire scan ./take-home-assignment
Verdict: SUSPICIOUS
2 finding(s); strongest: TRG-001 VS Code task runs when the folder opens (.vscode/tasks.json:9).

Findings (2):
  [HIGH] TRG-001  .vscode/tasks.json:9
      VS Code task runs when the folder opens
      Why: A task configured this way runs a command as soon as you open the folder and trust it, before you have read any code. Fake-recruiter repositories use it to start their first-stage loader.
      Evidence: echo 'TRIPWIRE-FIXTURE harmless marker: a real loader would fetch and run a second stage here'
  [HIGH] TRG-001  project.code-workspace:10
      ...

What to do:
  - Do not open this folder in VS Code or Cursor. Read it with a plain viewer or on the hosting site instead.
  - Read the task command before trusting the workspace, and keep Workspace Trust prompts on.
  - Open take-home repositories only in a throwaway VM or cloud environment that holds none of your credentials.
$ echo $?
20
```

(That output is from Tripwire's own neutralised fixture, `fixtures/malicious/vscode-folderopen-task`.)

## Verdicts and exit codes

| Verdict | Exit | Meaning |
| --- | --- | --- |
| `CLEAN` | 0 | No known pattern matched. **Not** a statement that the repository is safe. |
| `INCOMPLETE` | 1 | Nothing matched, but the scan hit a limit, refused a path or could not parse a file. Never read it as clean. |
| `REVIEW` | 10 | Something that can run code is present. Read it before opening or running. |
| `SUSPICIOUS` | 20 | A strong trigger, or enough weight to need real scrutiny. |
| `MALICIOUS-LIKELY` | 30 | Reserved for the most severe findings (and, from M2, trigger + capability combinations). |
| scan error | 1 | The path does not exist, is not a directory, or the rules did not load. |

When both a finding and a warning exist, the finding's code wins and the warnings are listed under it. Warnings alone exit 1.

A `CLEAN` scan can still list low-weight notes, for example a committed `build.rs`:

```console
Verdict: CLEAN, with 1 low-weight note(s) below
```

Verdict thresholds (single-finding rules, M1):

| Verdict | When |
| --- | --- |
| `MALICIOUS-LIKELY` | any critical finding |
| `SUSPICIOUS` | a high finding with confidence 0.7 or more, or total weight 10 or more |
| `REVIEW` | any medium or high finding, or total weight 3 or more |
| `CLEAN` | otherwise |

Weight is severity (`info` 0, `low` 1, `medium` 3, `high` 6, `critical` 10) times confidence. Adding a finding never lowers the verdict. Combination rules and a tunable config file arrive in M2.

## Options

```text
tripwire scan <PATH> [--format text|json] [--json] [--rules <DIR>] [--fail-on review|suspicious|malicious]
tripwire rules list
tripwire rules explain <ID>      (or: tripwire explain <ID>)
tripwire rules test [--rules <DIR>]
```

- `--json` is shorthand for `--format json`. The JSON has a `schema_version` field (currently 1).
- `--rules <DIR>` uses your rules instead of the built-in set. Fixtures are resolved relative to the directory that holds `rules/`.
- `--fail-on suspicious` makes the exit code 0 for verdicts below SUSPICIOUS, which is handy in CI. Scan errors and warnings still exit 1.

### In CI

```yaml
- run: tripwire scan . --fail-on suspicious
```

### JSON output

```console
$ tripwire scan fixtures/malicious/npm-postinstall-script --json
{
  "schema_version": 1,
  "tool": "tripwire",
  "verdict": "REVIEW",
  "complete": true,
  "exit_code": 10,
  "files_scanned": 2,
  "findings": [
    {
      "rule_id": "TRG-004",
      "severity": "medium",
      "confidence": 0.6,
      "file": "package.json",
      "line": 7,
      "title": "npm lifecycle script runs on install",
      "evidence": "echo 'TRIPWIRE-FIXTURE harmless marker: a real loader would run here'",
      "explain": "...",
      "precautions": ["..."],
      "references": ["..."]
    }
  ],
  "warnings": [],
  "skipped_symlinks": [],
  "footer": "CLEAN means no known pattern matched. It is not a statement that this repository is safe."
}
```

## Reading the rules

```console
$ tripwire rules list
TRG-001  trigger     high      VS Code task runs when the folder opens
TRG-002  trigger     high      VS Code setting allows automatic tasks or disables Workspace Trust
...
$ tripwire explain TRG-004
```

`explain` prints what a rule looks for, why it matters, what to do, and the exact cases it deliberately does **not** flag.

## How it stays safe

| Limit | Default | When hit |
| --- | --- | --- |
| File size | 2 MiB | file skipped, warning |
| File count | 100,000 | scan stops, warning |
| Directory depth | 64 | subtree skipped, warning |
| Scan time | 60 s | scan stops, warning |
| Parse depth / nodes | 64 / 200,000 | file skipped, warning |

- Symlinks are never followed. One that points outside the scanned folder is refused and reported; one inside is skipped and listed under `skipped_symlinks`.
- `.gitignore` is **not** honoured. A hostile repository must not be able to hide its loader by ignoring it.
- Inside `.git`, only `config` and `hooks/` are read.
- Anything printed from the repository has control and bidirectional-override characters stripped, so a filename or command cannot rewrite your terminal or disguise itself.
- Token-shaped strings in evidence are masked.

## What a scan cannot see

Payloads fetched later, logic that only fires under conditions, encrypted stages without a known pattern, and compromised dependencies. Capability analysis of the scripts a trigger launches (fetch-and-execute, credential access) is planned for M2; today a trigger is reported as a trigger.
