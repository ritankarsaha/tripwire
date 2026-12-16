#![forbid(unsafe_code)]

use std::path::Path;

use tripwire_core::{Finding, Severity};

pub(crate) fn check(path: &Path, rel: &str) -> Vec<Finding> {
    let tasks = match tripwire_parse::vscode::parse_vscode_tasks(path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };

    let mut findings = Vec::new();

    for task in &tasks.auto_run_tasks {
        let command = task.command.as_deref().unwrap_or("<unknown>");
        findings.push(Finding {
            rule_id: "TW-VSC-001".into(),
            severity: Severity::High,
            confidence: 0.95,
            file: rel.to_string(),
            line: None,
            message: format!(
                "VS Code task '{}' auto-runs on folder open: {}",
                task.label.as_deref().unwrap_or("<unnamed>"),
                truncate(command, 200),
            ),
            evidence: task.command.clone(),
        });
    }

    findings
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let mut t = s.chars().take(max).collect::<String>();
        t.push_str("...");
        t
    }
}
