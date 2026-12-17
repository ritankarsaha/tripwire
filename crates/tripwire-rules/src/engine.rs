use std::collections::{BTreeMap, HashSet};

use tripwire_core::{Finding, ScanWarning, WarningKind};
use tripwire_ingest::{FileEntry, Limits, ReadError, Walk, read_file};
use tripwire_parse::{Node, ParseError, ParseLimits, Value, parse_jsonc, parse_toml, parse_yaml};

use crate::expr::{Operand, Scope, select, text_of};
use crate::rule::{Format, Matcher, Rule};

const MAX_HITS_PER_RULE_PER_FILE: usize = 20;
const MAX_EVIDENCE_CHARS: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule_id: String,
    pub file: String,
    pub line: Option<u32>,
    pub extract: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub hits: Vec<Hit>,
    pub warnings: Vec<ScanWarning>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub ingest: Limits,
    pub parse: ParseLimits,
}

/// Runs `rules` over the files in `walk`. Files are read only when a rule
/// applies to them, and parsed at most once per format.
#[must_use]
pub fn evaluate(walk: &Walk, rules: &[Rule], config: &Config) -> Outcome {
    let mut out = Outcome::default();
    let mut seen = HashSet::new();

    for entry in &walk.files {
        let applicable: Vec<&Rule> = rules
            .iter()
            .filter(|r| r.applies_to.is_match(&entry.rel) && !r.except.is_match(&entry.rel))
            .collect();
        if applicable.is_empty() {
            continue;
        }
        let mut file = FileState::new(entry, walk, config);
        for rule in applicable {
            for hit in file.run(rule, &mut out.warnings) {
                if seen.insert((hit.rule_id.clone(), hit.file.clone(), hit.line)) {
                    out.findings.push(finding(rule, &hit));
                    out.hits.push(hit);
                }
            }
        }
    }

    out.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    out
}

fn make_hit(rule: &Rule, file: &str, line: Option<u32>, extract: BTreeMap<String, String>) -> Hit {
    Hit {
        rule_id: rule.id.clone(),
        file: file.to_string(),
        line,
        extract,
    }
}

fn finding(rule: &Rule, hit: &Hit) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        severity: rule.severity,
        confidence: rule.confidence,
        file: hit.file.clone(),
        line: hit.line,
        message: rule.title.clone(),
        evidence: rule
            .extract
            .iter()
            .find_map(|(name, _)| hit.extract.get(name))
            .map(|v| truncate(&crate::redact::redact(v))),
    }
}

fn truncate(text: &str) -> String {
    let mut chars = text.trim().chars();
    let head: String = chars.by_ref().take(MAX_EVIDENCE_CHARS).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

enum Content {
    Unread,
    Text(String),
    Skip,
}

struct FileState<'a> {
    entry: &'a FileEntry,
    walk: &'a Walk,
    config: &'a Config,
    content: Content,
    parsed: [Option<Option<Node>>; 3],
}

impl<'a> FileState<'a> {
    fn new(entry: &'a FileEntry, walk: &'a Walk, config: &'a Config) -> Self {
        Self {
            entry,
            walk,
            config,
            content: Content::Unread,
            parsed: [None, None, None],
        }
    }

    fn run(&mut self, rule: &Rule, warnings: &mut Vec<ScanWarning>) -> Vec<Hit> {
        let rel = self.entry.rel.clone();
        if matches!(rule.matcher, Matcher::File) {
            return vec![make_hit(rule, &rel, None, BTreeMap::new())];
        }
        let Some(text) = self.text(warnings) else {
            return Vec::new();
        };
        match &rule.matcher {
            Matcher::File => Vec::new(),
            Matcher::Text(regex) => text
                .lines()
                .enumerate()
                .filter(|(_, line)| regex.is_match(line))
                .take(MAX_HITS_PER_RULE_PER_FILE)
                .map(|(i, line)| {
                    let extract = BTreeMap::from([("match".to_string(), line.to_string())]);
                    make_hit(rule, &rel, u32::try_from(i + 1).ok(), extract)
                })
                .collect(),
            Matcher::Structured { format, each, cond } => {
                let Some(root) = self.tree(*format, warnings) else {
                    return Vec::new();
                };
                let root_scope = Scope {
                    node: root,
                    key: None,
                };
                let scopes: Vec<Scope<'_>> = if each.is_empty() {
                    vec![root_scope.clone()]
                } else {
                    each.iter().flat_map(|e| select(e, &root_scope)).collect()
                };

                let mut hits = Vec::new();
                for scope in scopes.iter().take(MAX_HITS_PER_RULE_PER_FILE * 10) {
                    let mut line = scope.node.line;
                    if let Some(cond) = cond {
                        let outcome = cond.eval(scope);
                        if !outcome.matched {
                            continue;
                        }
                        line = outcome.line.unwrap_or(line);
                    }
                    let extract = extract_values(rule, scope);
                    if is_benign(rule, &extract, line) {
                        continue;
                    }
                    hits.push(make_hit(rule, &rel, Some(line), extract));
                    if hits.len() >= MAX_HITS_PER_RULE_PER_FILE {
                        break;
                    }
                }
                hits
            }
        }
    }

    fn text(&mut self, warnings: &mut Vec<ScanWarning>) -> Option<&str> {
        if matches!(self.content, Content::Unread) {
            self.content = match read_file(self.entry, &self.walk.root, &self.config.ingest) {
                Ok(c) if c.binary => Content::Skip,
                Ok(c) => Content::Text(String::from_utf8_lossy(&c.bytes).into_owned()),
                Err(e) => {
                    let kind = match e {
                        ReadError::TooLarge => WarningKind::LimitHit,
                        ReadError::Refused => WarningKind::PathRefused,
                        ReadError::Io(_) => WarningKind::Unreadable,
                    };
                    warnings.push(ScanWarning::new(kind, format!("{}: {e}", self.entry.rel)));
                    Content::Skip
                }
            };
        }
        match &self.content {
            Content::Text(t) => Some(t),
            _ => None,
        }
    }

    fn tree(&mut self, format: Format, warnings: &mut Vec<ScanWarning>) -> Option<&Node> {
        let slot = match format {
            Format::Jsonc => 0,
            Format::Toml => 1,
            Format::Yaml => 2,
        };
        if self.parsed.get(slot).is_some_and(Option::is_none) {
            let limits = self.config.parse.clone();
            let rel = self.entry.rel.clone();
            let result = self.text(warnings).map(|text| match format {
                Format::Jsonc => parse_jsonc(text, &limits),
                Format::Toml => parse_toml(text, &limits),
                Format::Yaml => parse_yaml(text, &limits),
            });
            let tree = match result {
                Some(Ok(node)) => Some(node),
                Some(Err(e)) => {
                    warnings.push(parse_warning(&rel, format, &e));
                    None
                }
                None => None,
            };
            if let Some(cell) = self.parsed.get_mut(slot) {
                *cell = Some(tree);
            }
        }
        self.parsed.get(slot)?.as_ref()?.as_ref()
    }
}

fn parse_warning(rel: &str, format: Format, error: &ParseError) -> ScanWarning {
    let kind = if error.is_limit() {
        WarningKind::LimitHit
    } else {
        WarningKind::Unreadable
    };
    ScanWarning::new(
        kind,
        format!("{rel}: could not parse as {}: {error}", format.name()),
    )
}

fn extract_values(rule: &Rule, scope: &Scope<'_>) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for (name, operand) in &rule.extract {
        let value = match operand {
            Operand::Key => scope.key.clone(),
            Operand::This => text_of(scope.node),
            Operand::Path(_) => select(operand, scope).iter().find_map(|s| text_of(s.node)),
        };
        if let Some(value) = value {
            values.insert(name.clone(), value);
        }
    }
    values
}

fn is_benign(rule: &Rule, extract: &BTreeMap<String, String>, line: u32) -> bool {
    if rule.benign_when.is_empty() {
        return false;
    }
    let entries = extract
        .iter()
        .map(|(k, v)| (k.clone(), Node::new(Value::Str(v.clone()), line)))
        .collect();
    let node = Node::new(Value::Object(entries), line);
    let scope = Scope {
        node: &node,
        key: None,
    };
    rule.benign_when
        .iter()
        .any(|expr| expr.eval(&scope).matched)
}
