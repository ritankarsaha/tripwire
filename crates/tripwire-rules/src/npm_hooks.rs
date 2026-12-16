#![forbid(unsafe_code)]

use std::path::Path;

use tripwire_core::{Finding, Severity};

pub(crate) fn check(path: &Path, rel: &str) -> Vec<Finding> {
    let manifest = match tripwire_parse::npm::parse_package_json(path) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };

    let mut findings = Vec::new();

    for hook in &manifest.lifecycle_hooks {
        let severity = classify_hook_command(&hook.command);
        findings.push(Finding {
            rule_id: "TW-NPM-001".into(),
            severity,
            confidence: 0.9,
            file: rel.to_string(),
            line: None,
            message: format!(
                "npm lifecycle hook '{}' executes: {}",
                hook.hook,
                truncate(&hook.command, 200),
            ),
            evidence: Some(hook.command.clone()),
        });
    }

    findings
}

fn classify_hook_command(cmd: &str) -> Severity {
    let lower = cmd.to_ascii_lowercase();
    if lower.contains("curl ") && (lower.contains("| sh") || lower.contains("| bash")) {
        return Severity::Critical;
    }
    if lower.contains("wget ") && (lower.contains("| sh") || lower.contains("| bash")) {
        return Severity::Critical;
    }
    if lower.contains("eval") || lower.contains("base64") {
        return Severity::High;
    }
    if lower.contains("node ") || lower.contains("python") || lower.contains("sh ") {
        return Severity::Medium;
    }
    Severity::Low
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
