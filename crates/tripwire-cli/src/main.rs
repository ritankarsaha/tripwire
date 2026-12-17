#![forbid(unsafe_code)]

mod render;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tripwire_core::{EXIT_SCAN_FAILED, Report, Verdict, sanitize_for_terminal as clean};
use tripwire_ingest::{Limits, scan_root};
use tripwire_rules::{Config, RuleSet, evaluate, test_rules};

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
    Scan(ScanArgs),
    /// List, explain and test detection rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Explain one rule (shorthand for `rules explain`).
    Explain { id: String },
}

#[derive(Args)]
struct ScanArgs {
    /// Folder to scan.
    path: PathBuf,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Load rules from this directory instead of the built-in set.
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Exit 0 for verdicts below this level (scan failures still exit 1).
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// List every rule.
    List {
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Show what a rule means and how to respond.
    Explain {
        id: String,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Run every rule against its positive and negative fixture.
    Test {
        /// Rules directory; fixtures resolve against its parent.
        #[arg(long, default_value = "rules")]
        rules: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Review,
    Suspicious,
    Malicious,
}

impl FailOn {
    const fn threshold(self) -> Verdict {
        match self {
            Self::Review => Verdict::Review,
            Self::Suspicious => Verdict::Suspicious,
            Self::Malicious => Verdict::MaliciousLikely,
        }
    }
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Scan(args) => scan(&args),
        Command::Rules { command } => match command {
            RulesCommand::List { rules } => with_rules(rules.as_deref(), list_rules),
            RulesCommand::Explain { id, rules } => {
                with_rules(rules.as_deref(), |set| explain(set, &id))
            }
            RulesCommand::Test { rules } => rules_test(&rules),
        },
        Command::Explain { id } => with_rules(None, |set| explain(set, &id)),
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("tripwire: {}", clean(message));
    ExitCode::from(EXIT_SCAN_FAILED)
}

fn load_rules(dir: Option<&Path>) -> Result<RuleSet, String> {
    match dir {
        Some(dir) => RuleSet::load_dir(dir),
        None => RuleSet::embedded(),
    }
    .map_err(|e| format!("cannot load rules: {e}"))
}

fn with_rules(dir: Option<&Path>, run: impl FnOnce(&RuleSet) -> ExitCode) -> ExitCode {
    match load_rules(dir) {
        Ok(set) => run(&set),
        Err(message) => fail(&message),
    }
}

fn scan(args: &ScanArgs) -> ExitCode {
    let rules = match load_rules(args.rules.as_deref()) {
        Ok(rules) => rules,
        Err(message) => return fail(&message),
    };
    let config = Config::default();
    let walk = match scan_root(&args.path, &Limits::default()) {
        Ok(walk) => walk,
        Err(err) => return fail(&format!("scan failed: {err}")),
    };
    let outcome = evaluate(&walk, &rules.rules, &config);

    let mut warnings = walk.warnings;
    warnings.extend(outcome.warnings);
    let report = Report {
        files_scanned: walk.files.len(),
        findings: outcome.findings,
        warnings,
    };
    let code = exit_code(&report, args.fail_on);
    let view = render::ScanView {
        report: &report,
        rules: &rules,
        skipped_symlinks: &walk.skipped_symlinks,
        exit_code: code,
    };
    let as_json = args.json || matches!(args.format, Format::Json);
    let rendered = if as_json {
        render::json(&view)
    } else {
        render::text(&view)
    };
    println!("{}", rendered.trim_end());
    ExitCode::from(code)
}

fn exit_code(report: &Report, fail_on: Option<FailOn>) -> u8 {
    let verdict = report.verdict();
    match fail_on {
        Some(level) if verdict != Verdict::Clean && verdict < level.threshold() => {
            if report.warnings.is_empty() {
                0
            } else {
                EXIT_SCAN_FAILED
            }
        }
        _ => report.exit_code(),
    }
}

fn list_rules(set: &RuleSet) -> ExitCode {
    for rule in &set.rules {
        println!(
            "{}  {:<10}  {:<8}  {}",
            rule.id,
            rule.kind.label(),
            rule.severity.as_str(),
            clean(&rule.title)
        );
    }
    ExitCode::SUCCESS
}

fn explain(set: &RuleSet, id: &str) -> ExitCode {
    let Some(rule) = set.get(id) else {
        return fail(&format!(
            "no rule with id '{id}' (try `tripwire rules list`)"
        ));
    };
    println!("{}  {}", rule.id, clean(&rule.title));
    println!(
        "kind: {}  severity: {}  confidence: {}",
        rule.kind.label(),
        rule.severity.as_str(),
        rule.confidence
    );
    println!("applies to: {}", rule.patterns.join(", "));
    println!("\n{}", clean(&rule.explain));
    println!("\nWhat to do:");
    for p in &rule.precautions {
        println!("  - {}", clean(p));
    }
    if !rule.benign_sources.is_empty() {
        println!("\nNot flagged when:");
        for b in &rule.benign_sources {
            println!("  - {}", clean(b));
        }
    }
    if !rule.references.is_empty() {
        println!("\nReferences:");
        for r in &rule.references {
            println!("  - {}", clean(r));
        }
    }
    ExitCode::SUCCESS
}

fn rules_test(dir: &Path) -> ExitCode {
    let set = match RuleSet::load_dir(dir) {
        Ok(set) => set,
        Err(e) => return fail(&format!("cannot load rules: {e}")),
    };
    let results = test_rules(&set, &Config::default());
    let mut failed = 0;
    for result in &results {
        if result.passed() {
            println!("ok    {}", result.id);
        } else {
            failed += 1;
            println!("FAIL  {}", result.id);
            for f in &result.failures {
                println!("      {}", clean(f));
            }
        }
    }
    println!("\n{} rule(s), {failed} failed", results.len());
    if failed == 0 && !results.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_SCAN_FAILED)
    }
}
