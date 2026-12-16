//! `tripwire` command line. Scan a repository before you open or run it.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tripwire_core::{CLEAN_FOOTER, EXIT_SCAN_FAILED, Report, Verdict, sanitize_for_terminal};

#[derive(Parser)]
#[command(
    name = "tripwire",
    version,
    about = "Scan a repository before you open or run it. Never executes scanned code."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a local folder and report a verdict.
    Scan {
        /// Folder to scan.
        path: PathBuf,
        /// Output format.
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path, format } => scan(&path, format),
    }
}

fn scan(path: &std::path::Path, format: OutputFormat) -> ExitCode {
    let walk = match tripwire_ingest::scan_root(path) {
        Ok(walk) => walk,
        Err(err) => {
            eprintln!(
                "tripwire: scan failed: {}",
                sanitize_for_terminal(&err.to_string())
            );
            return ExitCode::from(EXIT_SCAN_FAILED);
        }
    };

    let findings = tripwire_rules::run_all(&walk.root, &walk.files);

    let mut warnings = Vec::new();
    if walk.truncated {
        warnings.push(tripwire_core::ScanWarning {
            kind: tripwire_core::WarningKind::LimitHit,
            message: "file limit reached, scan is incomplete".into(),
        });
    }

    let report = Report {
        files_scanned: walk.files.len(),
        findings,
        warnings,
    };

    match format {
        OutputFormat::Text => print_text(&report),
        OutputFormat::Json => print_json(&report),
    }

    ExitCode::from(report.exit_code())
}

fn print_text(report: &Report) {
    let verdict = report.verdict();
    println!("Verdict: {}", verdict.label());

    match verdict {
        Verdict::Clean if report.warnings.is_empty() => {
            println!(
                "No known pattern matched ({} files scanned).",
                report.files_scanned
            );
        }
        _ => {
            println!(
                "{} finding(s), {} warning(s), {} files scanned.",
                report.findings.len(),
                report.warnings.len(),
                report.files_scanned,
            );
        }
    }

    for finding in &report.findings {
        let loc = match finding.line {
            Some(line) => format!("{}:{}", finding.file, line),
            None => finding.file.clone(),
        };
        println!(
            "  [{:>8}] {} [{}] {}",
            finding.severity.as_str().to_uppercase(),
            finding.rule_id,
            sanitize_for_terminal(&loc),
            sanitize_for_terminal(&finding.message),
        );
    }

    for warning in &report.warnings {
        println!("  [WARNING] {}", sanitize_for_terminal(&warning.message));
    }

    println!();
    println!("{CLEAN_FOOTER}");
}

fn print_json(report: &Report) {
    if let Ok(json) = serde_json::to_string_pretty(report) {
        println!("{json}");
    }
}
