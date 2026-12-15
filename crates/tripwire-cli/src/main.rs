//! `tripwire` command line. M0 provides `scan <path>` only.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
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
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path } => scan(&path),
    }
}

fn scan(path: &std::path::Path) -> ExitCode {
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

    let report = Report {
        files_scanned: walk.files.len(),
        ..Report::default()
    };
    print_text(&report);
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
        _ => println!(
            "{} finding(s), {} warning(s).",
            report.findings.len(),
            report.warnings.len()
        ),
    }
    println!();
    println!("{CLEAN_FOOTER}");
}
