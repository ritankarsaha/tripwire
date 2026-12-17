use std::fmt::Write as _;

use serde::Serialize;
use tripwire_core::{CLEAN_FOOTER, Report, Severity, Verdict, sanitize_for_terminal as clean};
use tripwire_rules::RuleSet;

pub const SCHEMA_VERSION: u32 = 1;

pub struct ScanView<'a> {
    pub report: &'a Report,
    pub rules: &'a RuleSet,
    pub skipped_symlinks: &'a [String],
    pub exit_code: u8,
}

pub fn text(view: &ScanView<'_>) -> String {
    let report = view.report;
    let mut out = String::new();
    let notes_only = report.label() == "CLEAN" && !report.findings.is_empty();
    if notes_only {
        let _ = writeln!(
            out,
            "Verdict: CLEAN, with {} low-weight note(s) below",
            report.findings.len()
        );
    } else {
        let _ = writeln!(out, "Verdict: {}", report.label());
    }
    let _ = writeln!(out, "{}", reason(view));

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\nFindings ({}):", report.findings.len());
        for f in &report.findings {
            let location = f
                .line
                .map_or_else(|| clean(&f.file), |l| format!("{}:{l}", clean(&f.file)));
            let _ = writeln!(
                out,
                "  [{}] {}  {location}",
                f.severity.as_str().to_uppercase(),
                f.rule_id
            );
            let _ = writeln!(out, "      {}", clean(&f.message));
            if let Some(rule) = view.rules.get(&f.rule_id) {
                let _ = writeln!(out, "      Why: {}", clean(&rule.explain));
            }
            if let Some(evidence) = &f.evidence {
                let _ = writeln!(out, "      Evidence: {}", clean(evidence));
            }
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(
            out,
            "\nWarnings ({}): the scan is incomplete.",
            report.warnings.len()
        );
        for w in &report.warnings {
            let _ = writeln!(out, "  - {}", clean(&w.message));
        }
    }
    if !view.skipped_symlinks.is_empty() {
        let _ = writeln!(
            out,
            "\nNote: {} symlink(s) inside the repository were not followed.",
            view.skipped_symlinks.len()
        );
    }

    let steps = precautions(view);
    if !steps.is_empty() {
        let _ = writeln!(out, "\nWhat to do:");
        for step in steps {
            let _ = writeln!(out, "  - {}", clean(&step));
        }
    }
    if report.verdict() == Verdict::Clean {
        let _ = write!(out, "\n{CLEAN_FOOTER}\n");
    }
    out
}

fn reason(view: &ScanView<'_>) -> String {
    let report = view.report;
    match report.findings.first() {
        Some(top) => {
            let at = top
                .line
                .map_or_else(|| clean(&top.file), |l| format!("{}:{l}", clean(&top.file)));
            format!(
                "{} finding(s); strongest: {} {} ({at}).",
                report.findings.len(),
                top.rule_id,
                clean(&top.message)
            )
        }
        None if report.warnings.is_empty() => {
            format!(
                "No known pattern matched ({} files scanned).",
                report.files_scanned
            )
        }
        None => format!(
            "No known pattern matched in what was scanned, but {} warning(s) mean it is incomplete.",
            report.warnings.len()
        ),
    }
}

fn precautions(view: &ScanView<'_>) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    for f in &view.report.findings {
        if let Some(rule) = view.rules.get(&f.rule_id) {
            for p in &rule.precautions {
                if !steps.contains(p) {
                    steps.push(p.clone());
                }
            }
        }
    }
    steps
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    rule_id: &'a str,
    severity: Severity,
    confidence: f32,
    file: &'a str,
    line: Option<u32>,
    title: &'a str,
    evidence: Option<&'a str>,
    explain: Option<&'a str>,
    precautions: &'a [String],
    references: &'a [String],
}

#[derive(Serialize)]
struct JsonReport<'a> {
    schema_version: u32,
    tool: &'static str,
    version: &'static str,
    verdict: &'static str,
    complete: bool,
    exit_code: u8,
    files_scanned: usize,
    findings: Vec<JsonFinding<'a>>,
    warnings: &'a [tripwire_core::ScanWarning],
    skipped_symlinks: &'a [String],
    footer: &'static str,
}

pub fn json(view: &ScanView<'_>) -> String {
    let report = view.report;
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let rule = view.rules.get(&f.rule_id);
            JsonFinding {
                rule_id: &f.rule_id,
                severity: f.severity,
                confidence: f.confidence,
                file: &f.file,
                line: f.line,
                title: &f.message,
                evidence: f.evidence.as_deref(),
                explain: rule.map(|r| r.explain.as_str()),
                precautions: rule.map_or(&[][..], |r| r.precautions.as_slice()),
                references: rule.map_or(&[][..], |r| r.references.as_slice()),
            }
        })
        .collect();
    let body = JsonReport {
        schema_version: SCHEMA_VERSION,
        tool: "tripwire",
        version: env!("CARGO_PKG_VERSION"),
        verdict: report.label(),
        complete: report.warnings.is_empty(),
        exit_code: view.exit_code,
        files_scanned: report.files_scanned,
        findings,
        warnings: &report.warnings,
        skipped_symlinks: view.skipped_symlinks,
        footer: CLEAN_FOOTER,
    };
    serde_json::to_string_pretty(&body).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}
