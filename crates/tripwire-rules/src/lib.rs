#![forbid(unsafe_code)]

mod npm_hooks;
mod obfuscation;
mod vscode_hooks;

use std::path::Path;

use tripwire_core::Finding;

pub fn run_all(root: &Path, files: &[std::path::PathBuf]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for file in files {
        let rel = file
            .strip_prefix(root)
            .unwrap_or(file)
            .to_string_lossy()
            .to_string();

        if is_package_json(file) {
            findings.extend(npm_hooks::check(file, &rel));
        }

        if is_vscode_tasks(file) {
            findings.extend(vscode_hooks::check(file, &rel));
        }

        if is_scannable_script(file) {
            findings.extend(obfuscation::check(file, &rel));
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    findings
}

fn is_package_json(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "package.json")
}

fn is_vscode_tasks(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name != "tasks.json" {
        return false;
    }
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == ".vscode")
}

fn is_scannable_script(path: &Path) -> bool {
    const EXTS: &[&str] = &[
        "js", "mjs", "cjs", "ts", "mts", "jsx", "tsx", "py", "sh", "bash", "zsh", "ps1", "bat",
        "cmd", "rb", "pl",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| EXTS.contains(&ext))
}
