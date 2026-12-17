use std::path::{Path, PathBuf};

use crate::embedded::EMBEDDED;
use crate::rule::{Rule, RuleError};

const MAX_RULE_BYTES: u64 = 256 * 1024;
const MAX_RULE_DEPTH: usize = 8;
const MAX_RULES: usize = 2000;

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    /// Directory fixture paths are resolved against.
    pub base: Option<PathBuf>,
}

impl RuleSet {
    /// # Errors
    /// Fails if any bundled rule is invalid or two share an ID.
    pub fn embedded() -> Result<Self, RuleError> {
        let sources = EMBEDDED
            .iter()
            .map(|(name, text)| ((*name).to_string(), (*text).to_string()))
            .collect();
        Self::from_sources(sources, None)
    }

    /// Loads every `.yml` / `.yaml` under `dir`. Symlinks are ignored and file
    /// size, depth and count are bounded. Fixture paths resolve against the
    /// parent of `dir`.
    ///
    /// # Errors
    /// Fails if the directory cannot be read, a rule is invalid, or two share an ID.
    pub fn load_dir(dir: &Path) -> Result<Self, RuleError> {
        let name = dir.display().to_string();
        let mut files = Vec::new();
        collect(dir, 0, &mut files).map_err(|m| RuleError::new(&name, m))?;
        files.sort();
        let mut sources = Vec::with_capacity(files.len());
        for path in files {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| RuleError::new(&path.display().to_string(), e.to_string()))?;
            sources.push((path.display().to_string(), text));
        }
        let base = dir.parent().map(Path::to_path_buf);
        Self::from_sources(sources, base)
    }

    /// # Errors
    /// Fails if any rule is invalid or two share an ID.
    pub fn from_sources(
        sources: Vec<(String, String)>,
        base: Option<PathBuf>,
    ) -> Result<Self, RuleError> {
        let mut rules: Vec<Rule> = Vec::with_capacity(sources.len());
        for (name, text) in &sources {
            let rule = Rule::from_yaml(text, name)?;
            if rules.iter().any(|r| r.id == rule.id) {
                return Err(RuleError::new(
                    name,
                    format!("duplicate rule id {}", rule.id),
                ));
            }
            rules.push(rule);
        }
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Self { rules, base })
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id.eq_ignore_ascii_case(id))
    }

    /// Problems with the fixtures every rule must ship: both directories
    /// must exist.
    #[must_use]
    pub fn missing_fixtures(&self) -> Vec<RuleError> {
        let Some(base) = &self.base else {
            return Vec::new();
        };
        let mut problems = Vec::new();
        for rule in &self.rules {
            for (label, path) in [("positive", &rule.positive), ("negative", &rule.negative)] {
                if !base.join(path).is_dir() {
                    problems.push(RuleError::new(
                        &rule.id,
                        format!("{label} fixture directory not found: {path}"),
                    ));
                }
            }
        }
        problems
    }
}

fn collect(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if depth > MAX_RULE_DEPTH {
        return Err("rules directory nested too deeply".to_string());
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            collect(&path, depth + 1, out)?;
        } else if meta.is_file() && is_rule_file(&path) {
            if meta.len() > MAX_RULE_BYTES {
                return Err(format!(
                    "{} is larger than {MAX_RULE_BYTES} bytes",
                    path.display()
                ));
            }
            out.push(path);
            if out.len() > MAX_RULES {
                return Err(format!("more than {MAX_RULES} rule files"));
            }
        }
    }
    Ok(())
}

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_text(id: &str) -> String {
        format!(
            "id: {id}\nkind: trigger\ntitle: t\nseverity: low\nconfidence: 0.5\napplies_to: [a.txt]\nmatch:\n  parser: file\nexplain: e\nprecautions: [p]\ntests:\n  positive: fixtures/malicious/x\n  negative: fixtures/benign/y\n"
        )
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let sources = vec![
            ("a.yml".to_string(), rule_text("TRG-001")),
            ("b.yml".to_string(), rule_text("TRG-001")),
        ];
        let err = RuleSet::from_sources(sources, None).unwrap_err();
        assert!(err.message.contains("duplicate rule id"));
    }

    #[test]
    fn rules_are_sorted_and_found_case_insensitively() {
        let sources = vec![
            ("b.yml".to_string(), rule_text("TRG-002")),
            ("a.yml".to_string(), rule_text("TRG-001")),
        ];
        let set = RuleSet::from_sources(sources, None).unwrap();
        assert_eq!(set.rules[0].id, "TRG-001");
        assert!(set.get("trg-002").is_some());
        assert!(set.get("TRG-009").is_none());
    }

    #[test]
    fn load_dir_reads_nested_rules_and_reports_missing_fixtures() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules/triggers");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("TRG-001.yml"), rule_text("TRG-001")).unwrap();
        std::fs::write(rules.join("notes.txt"), "ignored").unwrap();

        let set = RuleSet::load_dir(&dir.path().join("rules")).unwrap();
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.missing_fixtures().len(), 2);

        std::fs::create_dir_all(dir.path().join("fixtures/malicious/x")).unwrap();
        std::fs::create_dir_all(dir.path().join("fixtures/benign/y")).unwrap();
        assert!(set.missing_fixtures().is_empty());
    }

    #[test]
    fn an_invalid_rule_names_its_file() {
        let sources = vec![("bad.yml".to_string(), "id: nope".to_string())];
        assert!(
            RuleSet::from_sources(sources, None)
                .unwrap_err()
                .to_string()
                .starts_with("bad.yml")
        );
    }
}
