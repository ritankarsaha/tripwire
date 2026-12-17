use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use tripwire_core::Severity;
use tripwire_parse::{Node, ParseLimits, Value, parse_yaml};

use crate::expr::{Expr, Operand, compile_regex, parse_operand};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{source_name}: {message}")]
pub struct RuleError {
    pub source_name: String,
    pub message: String,
}

impl RuleError {
    pub(crate) fn new(source_name: &str, message: impl Into<String>) -> Self {
        Self {
            source_name: source_name.to_string(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Trigger,
    Capability,
    Indicator,
    Hygiene,
}

impl Kind {
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Trigger => "TRG",
            Self::Capability => "CAP",
            Self::Indicator => "IND",
            Self::Hygiene => "HYG",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Trigger => "trigger",
            Self::Capability => "capability",
            Self::Indicator => "indicator",
            Self::Hygiene => "hygiene",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "trigger" => Self::Trigger,
            "capability" => Self::Capability,
            "indicator" => Self::Indicator,
            "hygiene" => Self::Hygiene,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jsonc,
    Toml,
    Yaml,
}

impl Format {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Jsonc => "jsonc",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Matcher {
    File,
    Text(Regex),
    Structured {
        format: Format,
        each: Vec<Operand>,
        cond: Option<Expr>,
    },
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub severity: Severity,
    pub confidence: f32,
    pub applies_to: GlobSet,
    pub patterns: Vec<String>,
    pub except: GlobSet,
    pub matcher: Matcher,
    pub extract: Vec<(String, Operand)>,
    pub explain: String,
    pub precautions: Vec<String>,
    pub benign_when: Vec<Expr>,
    pub benign_sources: Vec<String>,
    pub references: Vec<String>,
    pub positive: String,
    pub negative: String,
}

const TOP_KEYS: &[&str] = &[
    "id",
    "kind",
    "title",
    "severity",
    "confidence",
    "applies_to",
    "except",
    "match",
    "extract",
    "explain",
    "precautions",
    "benign_when",
    "references",
    "tests",
];
const MATCH_KEYS: &[&str] = &["parser", "each", "where", "regex"];
const TEST_KEYS: &[&str] = &["positive", "negative"];

struct Obj<'a> {
    node: &'a Node,
    ctx: &'a str,
    source: &'a str,
}

impl<'a> Obj<'a> {
    fn new(
        node: &'a Node,
        ctx: &'a str,
        source: &'a str,
        allowed: &[&str],
    ) -> Result<Self, RuleError> {
        let Value::Object(entries) = &node.value else {
            return Err(RuleError::new(source, format!("{ctx} must be a mapping")));
        };
        for (i, (key, _)) in entries.iter().enumerate() {
            if !allowed.contains(&key.as_str()) {
                return Err(RuleError::new(
                    source,
                    format!(
                        "unknown field '{key}' in {ctx} (allowed: {})",
                        allowed.join(", ")
                    ),
                ));
            }
            if entries.iter().take(i).any(|(k, _)| k == key) {
                return Err(RuleError::new(
                    source,
                    format!("duplicate field '{key}' in {ctx}"),
                ));
            }
        }
        Ok(Self { node, ctx, source })
    }

    fn fail(&self, message: String) -> RuleError {
        RuleError::new(self.source, message)
    }

    fn opt(&self, key: &str) -> Option<&'a Node> {
        self.node.get(key)
    }

    fn req(&self, key: &str) -> Result<&'a Node, RuleError> {
        self.opt(key)
            .ok_or_else(|| self.fail(format!("missing required field '{key}' in {}", self.ctx)))
    }

    fn string(&self, key: &str) -> Result<String, RuleError> {
        let node = self.req(key)?;
        node.as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| self.fail(format!("'{key}' must be a non-empty string")))
    }

    fn opt_string(&self, key: &str) -> Result<Option<String>, RuleError> {
        match self.opt(key) {
            None => Ok(None),
            Some(_) => self.string(key).map(Some),
        }
    }

    fn string_or_list(&self, key: &str) -> Result<Vec<String>, RuleError> {
        match self.opt(key).map(|n| &n.value) {
            None => Ok(Vec::new()),
            Some(Value::Str(s)) if !s.trim().is_empty() => Ok(vec![s.clone()]),
            Some(Value::Array(_)) => self.strings(key, true),
            Some(_) => Err(self.fail(format!("'{key}' must be a string or a list of strings"))),
        }
    }

    fn strings(&self, key: &str, required: bool) -> Result<Vec<String>, RuleError> {
        let Some(node) = self.opt(key) else {
            return if required {
                Err(self.fail(format!("missing required field '{key}'")))
            } else {
                Ok(Vec::new())
            };
        };
        let Value::Array(items) = &node.value else {
            return Err(self.fail(format!("'{key}' must be a list of strings")));
        };
        let list: Vec<String> = items
            .iter()
            .map(|i| i.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or_else(|| self.fail(format!("'{key}' must contain only strings")))?;
        if required && list.is_empty() {
            return Err(self.fail(format!("'{key}' must not be empty")));
        }
        Ok(list)
    }
}

impl Rule {
    /// # Errors
    /// Fails if the YAML is invalid, has an unknown or missing field, or any
    /// expression, regex or glob in it does not compile.
    pub fn from_yaml(text: &str, source: &str) -> Result<Self, RuleError> {
        let root = parse_yaml(text, &ParseLimits::default())
            .map_err(|e| RuleError::new(source, e.to_string()))?;
        let top = Obj::new(&root, "the rule", source, TOP_KEYS)?;

        let id = top.string("id")?;
        let kind_text = top.string("kind")?;
        let kind = Kind::parse(&kind_text).ok_or_else(|| {
            top.fail(format!(
                "kind '{kind_text}' must be trigger, capability, indicator or hygiene"
            ))
        })?;
        check_id(&id, kind).map_err(|m| top.fail(m))?;

        let severity = parse_severity(&top.string("severity")?).map_err(|m| top.fail(m))?;
        let confidence = parse_confidence(top.req("confidence")?).map_err(|m| top.fail(m))?;
        let (applies_to, patterns) =
            build_globs(top.req("applies_to")?, true).map_err(|m| top.fail(m))?;
        let except = match top.opt("except") {
            Some(node) => build_globs(node, false).map_err(|m| top.fail(m))?.0,
            None => GlobSet::empty(),
        };
        let (matcher, extract) = build_matcher(&top)?;

        let benign_sources = top.strings("benign_when", false)?;
        let benign_when = benign_sources
            .iter()
            .map(|s| Expr::parse(s).map_err(|e| top.fail(format!("benign_when '{s}': {e}"))))
            .collect::<Result<_, _>>()?;

        let tests = Obj::new(top.req("tests")?, "tests", source, TEST_KEYS)?;
        Ok(Self {
            id,
            kind,
            title: top.string("title")?,
            severity,
            confidence,
            applies_to,
            patterns,
            except,
            matcher,
            extract,
            explain: top.string("explain")?,
            precautions: top.strings("precautions", true)?,
            benign_when,
            benign_sources,
            references: top.strings("references", false)?,
            positive: tests.string("positive")?,
            negative: tests.string("negative")?,
        })
    }
}

fn check_id(id: &str, kind: Kind) -> Result<(), String> {
    let digits = id
        .strip_prefix(kind.prefix())
        .and_then(|rest| rest.strip_prefix('-'))
        .filter(|d| d.len() == 3 && d.bytes().all(|b| b.is_ascii_digit()));
    if digits.is_none() {
        return Err(format!(
            "id '{id}' must look like {}-NNN for a {} rule",
            kind.prefix(),
            kind.label()
        ));
    }
    Ok(())
}

fn parse_severity(text: &str) -> Result<Severity, String> {
    Ok(match text {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => {
            return Err(format!(
                "severity '{other}' must be info, low, medium, high or critical"
            ));
        }
    })
}

fn parse_confidence(node: &Node) -> Result<f32, String> {
    match &node.value {
        Value::Num(n) => n
            .parse::<f32>()
            .ok()
            .filter(|c| *c > 0.0 && *c <= 1.0)
            .ok_or_else(|| "confidence must be greater than 0 and at most 1".to_string()),
        _ => Err("confidence must be a number".to_string()),
    }
}

fn build_globs(node: &Node, required: bool) -> Result<(GlobSet, Vec<String>), String> {
    let Value::Array(items) = &node.value else {
        return Err("applies_to and except must be lists".to_string());
    };
    let mut set = GlobSetBuilder::new();
    let mut patterns = Vec::new();
    for item in items {
        let pattern = match (&item.value, item.get("path")) {
            (Value::Str(s), _) => s.as_str(),
            (_, Some(path)) => path.as_str().ok_or("applies_to path must be a string")?,
            _ => return Err("applies_to entries must be a string or {path: <glob>}".to_string()),
        };
        let anchored = if pattern.contains('/') {
            pattern.to_string()
        } else {
            format!("**/{pattern}")
        };
        let glob: Glob = GlobBuilder::new(&anchored)
            .case_insensitive(true)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("bad glob '{pattern}': {e}"))?;
        set.add(glob);
        patterns.push(pattern.to_string());
    }
    if required && patterns.is_empty() {
        return Err("applies_to must not be empty".to_string());
    }
    Ok((set.build().map_err(|e| e.to_string())?, patterns))
}

fn build_matcher(top: &Obj<'_>) -> Result<(Matcher, Vec<(String, Operand)>), RuleError> {
    let m = Obj::new(top.req("match")?, "match", top.source, MATCH_KEYS)?;
    let parser = m.string("parser")?;
    let each = m.string_or_list("each")?;
    let cond = m.opt_string("where")?;
    let regex = m.opt_string("regex")?;

    let extract = match top.opt("extract") {
        None => Vec::new(),
        Some(node) => {
            let Value::Object(entries) = &node.value else {
                return Err(top.fail("extract must be a mapping of name to path".to_string()));
            };
            entries
                .iter()
                .map(|(name, value)| {
                    let src = value
                        .as_str()
                        .ok_or_else(|| top.fail(format!("extract '{name}' must be a string")))?;
                    let operand = parse_operand(src)
                        .map_err(|e| top.fail(format!("extract '{name}': {e}")))?;
                    Ok((name.clone(), operand))
                })
                .collect::<Result<_, RuleError>>()?
        }
    };

    let matcher = match parser.as_str() {
        "file" => {
            if !each.is_empty() || cond.is_some() || regex.is_some() {
                return Err(m.fail("parser 'file' takes no each, where or regex".to_string()));
            }
            Matcher::File
        }
        "text" => {
            if !each.is_empty() || cond.is_some() {
                return Err(m.fail("parser 'text' takes only regex".to_string()));
            }
            let pattern =
                regex.ok_or_else(|| m.fail("parser 'text' requires regex".to_string()))?;
            Matcher::Text(compile_regex(&pattern).map_err(|e| m.fail(format!("regex: {e}")))?)
        }
        "jsonc" | "json" | "toml" | "yaml" => {
            if regex.is_some() {
                return Err(m.fail("regex is only valid with parser 'text'".to_string()));
            }
            if each.is_empty() && cond.is_none() {
                return Err(m.fail("structured parsers need each, where or both".to_string()));
            }
            Matcher::Structured {
                format: match parser.as_str() {
                    "toml" => Format::Toml,
                    "yaml" => Format::Yaml,
                    _ => Format::Jsonc,
                },
                each: each
                    .iter()
                    .map(|s| parse_operand(s).map_err(|e| m.fail(format!("each: {e}"))))
                    .collect::<Result<_, _>>()?,
                cond: cond
                    .map(|s| Expr::parse(&s).map_err(|e| m.fail(format!("where: {e}"))))
                    .transpose()?,
            }
        }
        other => {
            return Err(m.fail(format!(
                "parser '{other}' must be file, text, jsonc, json, toml or yaml"
            )));
        }
    };
    Ok((matcher, extract))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
id: TRG-001
kind: trigger
title: VS Code task runs when the folder opens
severity: high
confidence: 0.9
applies_to:
  - path: ".vscode/tasks.json"
  - "*.code-workspace"
match:
  parser: jsonc
  each: tasks[*]
  where: runOptions.runOn == "folderOpen"
extract:
  command: command
explain: A task set this way runs a command as soon as you trust the folder.
precautions:
  - Do not open this folder in VS Code.
benign_when:
  - command matches '^tsc( |$)'
references:
  - https://example.invalid/report
tests:
  positive: fixtures/malicious/a
  negative: fixtures/benign/b
"#;

    fn load(text: &str) -> Result<Rule, RuleError> {
        Rule::from_yaml(text, "test.yml")
    }

    fn mutate(from: &str, to: &str) -> String {
        assert!(GOOD.contains(from), "test bug: {from}");
        GOOD.replacen(from, to, 1)
    }

    #[test]
    fn loads_a_complete_rule() {
        let rule = load(GOOD).unwrap();
        assert_eq!(rule.id, "TRG-001");
        assert_eq!(rule.kind, Kind::Trigger);
        assert_eq!(rule.severity, Severity::High);
        assert_eq!(rule.patterns, [".vscode/tasks.json", "*.code-workspace"]);
        assert!(rule.applies_to.is_match("a/b/x.code-workspace"));
        assert!(rule.applies_to.is_match(".vscode/tasks.json"));
        assert!(!rule.applies_to.is_match("sub/.vscode/tasks.json"));
        assert_eq!(rule.benign_when.len(), 1);
        assert_eq!(rule.positive, "fixtures/malicious/a");
    }

    #[test]
    fn each_accepts_a_list_and_except_excludes_paths() {
        let text = mutate(
            "  each: tasks[*]\n",
            "  each: [\"tasks[*]\", \"tasks.tasks[*]\"]\n",
        )
        .replace("applies_to:\n", "except:\n  - \"*.sample\"\napplies_to:\n");
        let rule = load(&text).unwrap();
        assert!(matches!(&rule.matcher, Matcher::Structured { each, .. } if each.len() == 2));
        assert!(rule.except.is_match(".git/hooks/pre-commit.sample"));
        assert!(!rule.except.is_match(".git/hooks/pre-commit"));
    }

    #[test]
    fn globs_are_case_insensitive() {
        assert!(
            load(GOOD)
                .unwrap()
                .applies_to
                .is_match(".VSCode/Tasks.JSON")
        );
    }

    #[test]
    fn rejects_unknown_and_duplicate_fields() {
        assert!(
            load(&mutate("explain:", "exlpain:"))
                .unwrap_err()
                .message
                .contains("unknown field 'exlpain'")
        );
        assert!(load(&format!("{GOOD}\nid: TRG-002\n")).is_err());
    }

    #[test]
    fn rejects_missing_required_parts() {
        for field in [
            "title",
            "severity",
            "confidence",
            "explain",
            "precautions",
            "tests",
            "match",
            "applies_to",
        ] {
            let broken = GOOD.replacen(&format!("\n{field}:"), &format!("\nx_{field}:"), 1);
            assert!(load(&broken).is_err(), "should fail without {field}");
        }
    }

    #[test]
    fn rejects_a_rule_missing_either_fixture() {
        assert!(load(&mutate("  positive: fixtures/malicious/a\n", "")).is_err());
        assert!(load(&mutate("  negative: fixtures/benign/b\n", "")).is_err());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(load(&mutate("severity: high", "severity: scary")).is_err());
        assert!(load(&mutate("confidence: 0.9", "confidence: 1.5")).is_err());
        assert!(load(&mutate("confidence: 0.9", "confidence: 0")).is_err());
        assert!(load(&mutate("kind: trigger", "kind: gadget")).is_err());
        assert!(load(&mutate("id: TRG-001", "id: CAP-001")).is_err());
        assert!(load(&mutate("id: TRG-001", "id: TRG-1")).is_err());
        assert!(load(&mutate("parser: jsonc", "parser: ini")).is_err());
    }

    #[test]
    fn rejects_bad_expressions_regexes_and_globs() {
        assert!(
            load(&mutate(
                r#"runOptions.runOn == "folderOpen""#,
                "runOptions.runOn ="
            ))
            .is_err()
        );
        assert!(
            load(&mutate(
                "command matches '^tsc( |$)'",
                "command matches '('"
            ))
            .is_err()
        );
        assert!(load(&mutate(r#"".vscode/tasks.json""#, r#""[""#)).is_err());
        assert!(load(&mutate("command: command", "command: 'a =='")).is_err());
    }

    #[test]
    fn parser_specific_fields_are_enforced() {
        assert!(load(&mutate("  each: tasks[*]\n", "  regex: x\n")).is_err());
        let file_rule = GOOD
            .replace(
                "  each: tasks[*]\n  where: runOptions.runOn == \"folderOpen\"\n",
                "",
            )
            .replace("jsonc", "file");
        assert!(load(&file_rule).is_ok());
        let text_without_regex = GOOD
            .replace(
                "  each: tasks[*]\n  where: runOptions.runOn == \"folderOpen\"\n",
                "",
            )
            .replace("jsonc", "text");
        assert!(load(&text_without_regex).is_err());
        let structured_empty = GOOD.replace(
            "  each: tasks[*]\n  where: runOptions.runOn == \"folderOpen\"\n",
            "",
        );
        assert!(load(&structured_empty).is_err());
    }
}
