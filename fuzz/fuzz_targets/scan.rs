#![no_main]

use std::fs;
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tripwire_ingest::{Limits, scan_root};
use tripwire_rules::{Config, RuleSet, evaluate};

const NAMES: &[&str] = &[
    ".vscode/tasks.json",
    ".vscode/settings.json",
    "project.code-workspace",
    "package.json",
    ".github/workflows/ci.yml",
    ".claude/settings.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".devcontainer/devcontainer.json",
    ".git/config",
    ".git/hooks/pre-commit",
    ".husky/pre-commit",
    "next.config.js",
    "Makefile",
    "setup.py",
    "build.rs",
];

#[derive(Arbitrary, Debug)]
struct File {
    name: u8,
    content: Vec<u8>,
}

fuzz_target!(|files: Vec<File>| {
    let Ok(rules) = RuleSet::embedded() else {
        panic!("embedded rules must always load");
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    for file in files.iter().take(32) {
        let path = tmp.path().join(NAMES[usize::from(file.name) % NAMES.len()]);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, &file.content);
    }
    let config = Config {
        ingest: Limits {
            time_budget: Duration::from_secs(5),
            ..Limits::default()
        },
        ..Config::default()
    };
    let Ok(walk) = scan_root(tmp.path(), &config.ingest) else {
        return;
    };
    let _ = evaluate(&walk, &rules.rules, &config);
});
