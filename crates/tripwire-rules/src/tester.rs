use std::path::Path;

use tripwire_ingest::scan_root;

use crate::engine::{Config, evaluate};
use crate::rule::Rule;
use crate::ruleset::RuleSet;

const MAX_COPY_DEPTH: usize = 16;
const GIT_PLACEHOLDER: &str = "dot-git";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestResult {
    pub id: String,
    pub failures: Vec<String>,
}

impl RuleTestResult {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Runs every rule against its positive and negative fixture. The positive
/// fixture must produce at least one hit for that rule, the negative none,
/// and neither may produce scan warnings.
#[must_use]
pub fn test_rules(set: &RuleSet, config: &Config) -> Vec<RuleTestResult> {
    let missing = set.missing_fixtures();
    set.rules
        .iter()
        .map(|rule| {
            let mut failures: Vec<String> = missing
                .iter()
                .filter(|e| e.source_name == rule.id)
                .map(|e| e.message.clone())
                .collect();
            if let Some(base) = &set.base {
                if failures.is_empty() {
                    failures.extend(check_fixture(rule, base, &rule.positive, true, config));
                    failures.extend(check_fixture(rule, base, &rule.negative, false, config));
                }
            } else {
                failures.push("no base directory to resolve fixtures against".to_string());
            }
            RuleTestResult {
                id: rule.id.clone(),
                failures,
            }
        })
        .collect()
}

fn check_fixture(
    rule: &Rule,
    base: &Path,
    fixture: &str,
    expect_hit: bool,
    config: &Config,
) -> Option<String> {
    let label = if expect_hit { "positive" } else { "negative" };
    let outcome = (|| -> Result<_, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        copy_fixture(&base.join(fixture), temp.path(), 0)?;
        let walk = scan_root(temp.path(), &config.ingest).map_err(|e| e.to_string())?;
        let mut out = evaluate(&walk, std::slice::from_ref(rule), config);
        out.warnings.extend(walk.warnings);
        Ok(out)
    })();

    match outcome {
        Err(e) => Some(format!("{label} fixture {fixture}: {e}")),
        Ok(out) if !out.warnings.is_empty() => Some(format!(
            "{label} fixture {fixture}: scan warning: {}",
            out.warnings.first().map_or("", |w| w.message.as_str())
        )),
        Ok(out) if expect_hit && out.hits.is_empty() => {
            Some(format!("positive fixture {fixture}: rule did not match"))
        }
        Ok(out) if !expect_hit && !out.hits.is_empty() => Some(format!(
            "negative fixture {fixture}: rule matched {} time(s), first at {}",
            out.hits.len(),
            out.hits.first().map_or(String::new(), |h| h.file.clone())
        )),
        Ok(_) => None,
    }
}

/// Copies a trusted fixture directory, renaming `dot-git` to `.git` so
/// fixtures can model git internals that git would refuse to commit.
fn copy_fixture(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_COPY_DEPTH {
        return Err("fixture nested too deeply".to_string());
    }
    for entry in std::fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let target_name = if name == GIT_PLACEHOLDER {
            ".git".into()
        } else {
            name
        };
        let target = dst.join(target_name);
        if meta.is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            copy_fixture(&entry.path(), &target, depth + 1)?;
        } else if meta.is_file() {
            std::fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const RULE: &str = "id: TRG-001\nkind: trigger\ntitle: t\nseverity: high\nconfidence: 0.9\napplies_to: [.vscode/tasks.json]\nmatch:\n  parser: jsonc\n  each: tasks[*]\n  where: runOptions.runOn == \"folderOpen\"\nextract:\n  command: command\nexplain: e\nprecautions: [p]\nbenign_when:\n  - command matches '^tsc( |$)'\ntests:\n  positive: fixtures/malicious/pos\n  negative: fixtures/benign/neg\n";

    fn task(dir: &Path, rel: &str, command: &str, run_on: &str) {
        let path = dir.join(rel).join(".vscode");
        fs::create_dir_all(&path).unwrap();
        let body = format!(
            r#"{{"tasks":[{{"command":"{command}","runOptions":{{"runOn":"{run_on}"}}}}]}}"#
        );
        fs::write(path.join("tasks.json"), body).unwrap();
    }

    fn setup(positive: (&str, &str), negative: (&str, &str)) -> (tempfile::TempDir, RuleSet) {
        let dir = tempfile::tempdir().unwrap();
        task(dir.path(), "fixtures/malicious/pos", positive.0, positive.1);
        task(dir.path(), "fixtures/benign/neg", negative.0, negative.1);
        fs::create_dir_all(dir.path().join("rules")).unwrap();
        fs::write(dir.path().join("rules/TRG-001.yml"), RULE).unwrap();
        let set = RuleSet::load_dir(&dir.path().join("rules")).unwrap();
        (dir, set)
    }

    #[test]
    fn a_rule_with_matching_positive_and_clean_negative_passes() {
        let (_dir, set) = setup(("echo hi", "folderOpen"), ("echo hi", "default"));
        let results = test_rules(&set, &Config::default());
        assert!(results[0].passed(), "{:?}", results[0].failures);
    }

    #[test]
    fn a_positive_fixture_that_does_not_match_fails() {
        let (_dir, set) = setup(("echo hi", "default"), ("echo hi", "default"));
        let results = test_rules(&set, &Config::default());
        assert!(results[0].failures[0].contains("did not match"));
    }

    #[test]
    fn a_negative_fixture_that_matches_fails() {
        let (_dir, set) = setup(("echo hi", "folderOpen"), ("echo hi", "folderOpen"));
        let results = test_rules(&set, &Config::default());
        assert!(results[0].failures[0].contains("negative fixture"));
    }

    #[test]
    fn benign_when_suppresses_a_hit() {
        let (_dir, set) = setup(("echo hi", "folderOpen"), ("tsc --watch", "folderOpen"));
        assert!(test_rules(&set, &Config::default())[0].passed());
    }

    #[test]
    fn missing_fixture_directories_fail() {
        let (dir, set) = setup(("a", "folderOpen"), ("a", "default"));
        fs::remove_dir_all(dir.path().join("fixtures/benign/neg")).unwrap();
        let results = test_rules(&set, &Config::default());
        assert!(results[0].failures[0].contains("negative fixture directory not found"));
    }

    #[test]
    fn dot_git_placeholder_becomes_a_real_git_dir() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src/dot-git/hooks");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("pre-commit"), "x").unwrap();
        let dst = dir.path().join("dst");
        fs::create_dir_all(&dst).unwrap();
        copy_fixture(&dir.path().join("src"), &dst, 0).unwrap();
        assert!(dst.join(".git/hooks/pre-commit").is_file());
    }
}
