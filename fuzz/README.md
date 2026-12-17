# Fuzzing

Six `cargo-fuzz` targets exercise everything that touches hostile bytes. Each must run 10 minutes with no crash, hang or out-of-memory before a milestone gate.

| Target | What it feeds | Invariant |
| --- | --- | --- |
| `jsonc` | arbitrary text to the JSONC parser, default and tight limits | returns `Ok` or `Err`, never panics, overflows the stack or hangs |
| `yaml` | same, YAML parser | same |
| `toml` | same, TOML parser | same |
| `rule_expr` | `expression NUL json` to the expression parser and evaluator, plus the rule loader | same |
| `walker` | a random tree of files, directories and symlinks (some pointing outside the root) | no listed file resolves outside the root, and nothing outside is ever read |
| `scan` | random content under known trigger file names, run through every embedded rule | the whole pipeline never panics |

## Run

Needs nightly Rust and `cargo-fuzz`:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz run jsonc corpus/jsonc seeds/jsonc -- -max_total_time=600
```

List `corpus/<target>` first: libFuzzer writes new inputs into the first directory, and `seeds/` must stay hand-written. Seeds come from Tripwire's neutralised fixtures. `corpus/` and `artifacts/` are git-ignored; if a run finds a crash, minimise it, fix the bug, and add the input as a unit test in the crate that failed.
