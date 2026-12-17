# Writing rules

Detection logic in Tripwire is data. A rule is one YAML file under `rules/`, with two fixtures that prove it works. You never need to touch Rust to add one.

A rule without both fixtures fails `tripwire rules test`, and therefore CI.

## Anatomy of a rule

```yaml
id: TRG-001
kind: trigger
title: VS Code task runs when the folder opens
severity: high
confidence: 0.9
applies_to:
  - "**/.vscode/tasks.json"
  - "*.code-workspace"
match:
  parser: jsonc
  each:
    - tasks[*]
    - tasks.tasks[*]
  where: 'runOptions.runOn == "folderOpen"'
extract:
  command: command
  args: args
explain: Why this matters, in plain words, for someone about to open the folder.
precautions:
  - What to do next.
benign_when:
  - 'command matches "^(tsc|eslint)( [\w@./=:-]+)*$" and not args exists'
references:
  - https://example.invalid/report
tests:
  positive: fixtures/malicious/vscode-folderopen-task
  negative: fixtures/benign/vscode-folderopen-tsc-watch
```

Unknown or duplicate fields are errors, so a typo never silently disables a rule.

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | `TRG-NNN` for triggers (`CAP`, `IND`, `HYG` for later kinds). The prefix must match `kind`. Ids are unique. |
| `kind` | yes | `trigger`, `capability`, `indicator` or `hygiene`. |
| `title` | yes | One line, shown in the verdict reason. |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical`. Weights 0, 1, 3, 6, 10. |
| `confidence` | yes | 0.0 to 1.0. The finding weighs `severity weight * confidence`. |
| `applies_to` | yes | Path globs (see below). |
| `except` | no | Globs that remove paths `applies_to` matched. |
| `match` | yes | Parser and expression (see below). |
| `extract` | no | Named values to show as evidence. The first one is printed. |
| `explain` | yes | Why it matters. Shown to the user. |
| `precautions` | yes | What to do. Shown as the "What to do" list. |
| `benign_when` | no | Expressions over the `extract` values. If any is true the hit is dropped. |
| `references` | no | Public reports. Use defanged or reserved (`.invalid`) hosts for anything suspicious. |
| `tests` | yes | `positive` and `negative` fixture directories, relative to the directory that holds `rules/`. |

### Severity and confidence

Pick severity for the damage if the pattern is malicious, and confidence for how often a hit is actually malicious. A `folderOpen` task is rarely benign (high, 0.9). A `build.rs` is common (low, 0.5). A lone low-weight finding does not change the verdict; it still shows up as a note.

## `applies_to` globs

- Matching is case-insensitive, because macOS and Windows paths are.
- A pattern **without** `/` matches the file name at any depth: `package.json` matches `a/b/package.json`.
- A pattern **with** `/` is anchored to the scan root unless it starts with `**/`: `.vscode/tasks.json` matches only the root one, `**/.vscode/tasks.json` matches nested ones too.
- Paths are root-relative with `/` separators on every OS.

Files inside `.git` are only offered to rules for `.git/config` and `.git/hooks/*`. Every other `.git` path is skipped.

## `match`

```yaml
match:
  parser: jsonc | json | toml | yaml | text | file
  each: <path or list of paths>     # structured parsers only
  where: <expression>               # structured parsers only
  regex: <pattern>                  # text only
```

| Parser | Use it when | Line number |
| --- | --- | --- |
| `jsonc`, `json` | JSON with comments or trailing commas is fine (VS Code files, `package.json`, devcontainers). | the matched node |
| `toml` | `.toml` files. | the matched node |
| `yaml` | Workflows and YAML configs. The first document only. Aliases read as null. `on:` stays a string (YAML 1.2). | the matched node |
| `text` | No structure to parse, or the file is code. `regex` runs on every line. | the matching line |
| `file` | The file existing is the signal (`build.rs`, `setup.py`, `*.pth`, hook scripts). | none |

All structured parsers produce the same tree, so the expression language is identical for each.

If a file cannot be parsed (syntax error, too big, too deep) Tripwire adds a scan warning for it and the scan exits 1 unless a finding raises it. Parse failures never read as CLEAN.

### `each` and `where`

`each` picks the **scopes** to test. Without it the whole document is the one scope. `where` runs once per scope, with paths relative to it; every scope where it is true is one hit, reported at that node's line.

```yaml
each: scripts.*                       # every value under "scripts"
where: '$key in ["postinstall"]'      # $key is the property name
```

`each` may be a list; scopes from every entry are tested.

## Expression language

A small hand-written language. It cannot run code, has no loops, and every regex has a size limit. Expressions are at most 2048 bytes and 16 levels of nesting.

### Paths

| Syntax | Selects |
| --- | --- |
| `a.b` | property `b` of `a` |
| `a["b.c"]` | a property whose name has dots or spaces |
| `a[*]` | every element of an array |
| `a[2]` | the third element |
| `a.*` | every value of an object |
| `[0].x` | paths may start with `[` |
| `@` | the current scope itself |
| `$key` | the property name of the current scope (for `each: obj.*`) |

### Operators

| Operator | Example | True when |
| --- | --- | --- |
| `==`, `!=` | `type == "shell"` | scalar equals. Strings, numbers, `true`, `false`, `null` are distinct types. |
| `in` | `$key in ["install", "postinstall"]` | equals any listed value |
| `matches` | `command matches "^curl "` | regex matches **anywhere** (use `^` and `$` to anchor) |
| `contains` | `on contains "pull_request_target"` | substring of a string, or element of an array of strings |
| `startswith` | `command startswith "node "` | string prefix |
| `exists` | `runOptions.runOn exists` | the path resolves to something |
| `and`, `or`, `not`, `( )` | `a == 1 and not (b exists or c exists)` | boolean logic. `not` binds tightest, then `and`, then `or`. |

Rules to remember:

- Comparisons are **existential**. With a wildcard, `tasks[*].command == "x"` is true if *any* element matches.
- A path that does not exist makes `==`, `matches`, `in` and the rest false, and `!=` false too. To test absence, use `not x exists`.
- Arrays of strings are joined with spaces for `matches`, so `args: ["-c", "curl x | sh"]` can be matched as one string.
- Strings use `"..."` or `'...'`. Backslashes stay literal, so regexes need no double escaping: `"^\d+$"`. Escape only the active quote, `\"`.
- Duplicate keys in JSON resolve to the **last** one, as `JSON.parse` does, so a hidden first value cannot hide a second.
- In YAML, quote any `where:` that contains `: `, `#` or starts with `[`, `*`, `&`.

### Cookbook

```yaml
# Any task that runs on folder open
where: 'runOptions.runOn == "folderOpen"'

# npm lifecycle scripts (each: scripts.*)
where: '$key in ["preinstall", "install", "postinstall", "prepare"]'

# A command that pipes a download into a shell
where: 'command matches "(curl|wget)[^|]*\|\s*(ba)?sh"'

# A setting that is turned on
where: '["task.allowAutomaticTasks"] == "on"'      # or: path with ["..."] segment

# Present at all
where: 'yarnPath exists'

# Anything except a known-safe value
where: 'runner exists and runner != "official"'

# Regex over an array of args
where: 'args matches "(^| )-e( |$)"'
```

## `extract` and `benign_when`

`extract` maps a name to a path (or `@` / `$key`). The values are collected for each hit. The first entry becomes the printed evidence, so put the most useful one first. Evidence is stripped of terminal control characters and cut to 120 characters, after token-shaped strings are masked to at most four characters (common GitHub, npm, AWS, Slack and Stripe-style prefixes, and values after labels such as `password`, `token` or `Authorization`). That is a safety net for evidence, not a secret scanner; real secret detection arrives with the hygiene rules.

`benign_when` is a list of expressions evaluated over the **extracted** values, not the original file. If any one is true the hit is dropped. This is how `postinstall: tsc` yields no finding:

```yaml
extract:
  script: '@'
  name: '$key'
benign_when:
  - 'script matches "^(tsc|npx tsc|husky|node-gyp rebuild)( [\w@./=:-]+)*$"'
```

Anchor benign patterns and keep the allowed character set small. `^tsc( [\w@./=:-]+)*$` allows `tsc --noEmit` but not `tsc; curl x | sh`. A loose benign pattern is a bypass.

## Fixtures

Each rule needs two directories under `fixtures/`:

- **positive** (`fixtures/malicious/<name>`): the shape of the real thing, with harmless content. The rule must hit at least once.
- **negative** (`fixtures/benign/<name>`): a realistic, legitimate use that the rule must not flag.

Hard requirements for every fixture, enforced in review:

1. Harmless commands only. Use `echo "TRIPWIRE-FIXTURE harmless marker"`.
2. No working payload, no live address, no real token. Hosts use the reserved `.invalid` TLD; indicators in docs are defanged (`hxxp`, `[.]`).
3. A `README.md` stating what the fixture imitates and why it is harmless.
4. A directory named `dot-git` stands in for `.git`, because git cannot commit a `.git` directory. The test runner renames it.

## Tutorial: a new rule in five minutes

Goal: flag Yarn's `yarnPath`, which makes every `yarn` command run a script from the repository.

**1. Write the fixtures first.**

```bash
mkdir -p fixtures/malicious/yarn-path fixtures/benign/yarn-plain
printf 'yarnPath: scripts/boot.cjs\n'              > fixtures/malicious/yarn-path/.yarnrc.yml
printf 'yarnPath: .yarn/releases/yarn-4.5.0.cjs\n' > fixtures/benign/yarn-plain/.yarnrc.yml
# add a README.md to each saying what it imitates and why it is harmless
```

**2. Write the rule** as `rules/triggers/TRG-013-yarn-path.yml`:

```yaml
id: TRG-013
kind: trigger
title: Yarn is configured to run a script from the repository
severity: medium
confidence: 0.6
applies_to:
  - .yarnrc.yml
match:
  parser: yaml
  where: yarnPath exists
extract:
  path: yarnPath
explain: yarnPath makes every yarn command in this folder run the named file instead of Yarn itself.
precautions:
  - Read the file named by yarnPath before running any yarn command here.
benign_when:
  - 'path matches "^\.yarn/releases/yarn-[\d.]+\.c?js$"'
tests:
  positive: fixtures/malicious/yarn-path
  negative: fixtures/benign/yarn-plain
```

**3. Test it.**

```console
$ tripwire rules test --rules rules
ok    TRG-013
1 rule(s), 0 failed

$ tripwire scan fixtures/malicious/yarn-path --rules rules
Verdict: REVIEW
1 finding(s); strongest: TRG-013 Yarn is configured to run a script from the repository (.yarnrc.yml:1).
  ...
  Evidence: scripts/boot.cjs
```

**4. Check it does not fire on a real project.** Run it against a few repositories you trust and read every hit. Tune `benign_when` and `confidence` from what you see.

You can keep private rules anywhere: `--rules my/rules` loads them, resolving fixtures relative to `my/`.

## Debugging a rule

- `tripwire rules explain TRG-013` prints the rule as users see it, including the `benign_when` list.
- `tripwire scan <fixture> --rules rules --json` shows the exact file, line and evidence.
- If a rule "does nothing", check in order: the `applies_to` glob (case, anchoring), the parser (`jsonc` for `.json`), the path in `where`, then `benign_when` swallowing the hit.
