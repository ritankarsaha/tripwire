use regex::{Regex, RegexBuilder};
use tripwire_parse::{Node, Value};

const MAX_EXPR_BYTES: usize = 2048;
const MAX_NESTING: usize = 16;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ExprError(pub String);

fn err<T>(message: impl Into<String>) -> Result<T, ExprError> {
    Err(ExprError(message.into()))
}

#[derive(Debug, Clone)]
pub enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Test(Operand, Op),
}

#[derive(Debug, Clone)]
pub enum Operand {
    This,
    Key,
    Path(Vec<Seg>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg {
    Field(String),
    Index(usize),
    Wild,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lit {
    Str(String),
    Num(String),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone)]
pub enum Op {
    Eq(Lit),
    Ne(Lit),
    In(Vec<Lit>),
    Matches(Regex),
    Contains(String),
    StartsWith(String),
    Exists,
}

pub(crate) fn compile_regex(pattern: &str) -> Result<Regex, ExprError> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| ExprError(format!("invalid regex: {e}")))
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Num(String),
    Key,
    This,
    Dot,
    LBracket,
    RBracket,
    Star,
    LParen,
    RParen,
    Comma,
    EqEq,
    NotEq,
}

fn lex(src: &str) -> Result<Vec<Tok>, ExprError> {
    if src.len() > MAX_EXPR_BYTES {
        return err(format!("expression longer than {MAX_EXPR_BYTES} bytes"));
    }
    let mut toks = Vec::new();
    let mut chars = src.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            c if c.is_whitespace() => {
                chars.next();
            }
            '.' => {
                chars.next();
                toks.push(Tok::Dot);
            }
            '[' => {
                chars.next();
                toks.push(Tok::LBracket);
            }
            ']' => {
                chars.next();
                toks.push(Tok::RBracket);
            }
            '*' => {
                chars.next();
                toks.push(Tok::Star);
            }
            '(' => {
                chars.next();
                toks.push(Tok::LParen);
            }
            ')' => {
                chars.next();
                toks.push(Tok::RParen);
            }
            ',' => {
                chars.next();
                toks.push(Tok::Comma);
            }
            '@' => {
                chars.next();
                toks.push(Tok::This);
            }
            '=' => {
                chars.next();
                if chars.next() != Some('=') {
                    return err("expected '==' (single '=' is not an operator)");
                }
                toks.push(Tok::EqEq);
            }
            '!' => {
                chars.next();
                if chars.next() != Some('=') {
                    return err("expected '!='");
                }
                toks.push(Tok::NotEq);
            }
            '$' => {
                chars.next();
                let word: String =
                    std::iter::from_fn(|| chars.next_if(|c| c.is_ascii_alphabetic())).collect();
                if word != "key" {
                    return err(format!("unknown variable '${word}' (only $key exists)"));
                }
                toks.push(Tok::Key);
            }
            '"' | '\'' => {
                chars.next();
                let mut text = String::new();
                loop {
                    match chars.next() {
                        None => return err("unterminated string"),
                        Some('\\') => match chars.next_if_eq(&c) {
                            Some(quote) => text.push(quote),
                            None => text.push('\\'),
                        },
                        Some(q) if q == c => break,
                        Some(other) => text.push(other),
                    }
                }
                toks.push(Tok::Str(text));
            }
            c if c.is_ascii_digit() => {
                let num: String =
                    std::iter::from_fn(|| chars.next_if(|c| c.is_ascii_digit() || *c == '.'))
                        .collect();
                toks.push(Tok::Num(num));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let word: String = std::iter::from_fn(|| {
                    chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                })
                .collect();
                toks.push(Tok::Word(word));
            }
            other => return err(format!("unexpected character '{other}'")),
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Expr {
    /// # Errors
    /// Fails on a syntax error, an over-long or over-nested expression, or an
    /// invalid regex.
    pub fn parse(src: &str) -> Result<Self, ExprError> {
        let mut p = Parser {
            toks: lex(src)?,
            pos: 0,
            depth: 0,
        };
        let expr = p.or()?;
        if let Some(tok) = p.peek() {
            return err(format!("unexpected {tok:?} after expression"));
        }
        Ok(expr)
    }
}

/// Parses a path-like operand (`a.b[*]`, `@`, `$key`) used by `each` and `extract`.
///
/// # Errors
/// Fails on a syntax error.
pub fn parse_operand(src: &str) -> Result<Operand, ExprError> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        depth: 0,
    };
    let operand = p.operand()?;
    if let Some(tok) = p.peek() {
        return err(format!("unexpected {tok:?} after path"));
    }
    Ok(operand)
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        self.pos += 1;
        tok
    }

    fn eat(&mut self, tok: &Tok) -> bool {
        if self.peek() == Some(tok) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_word(&mut self, word: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(w)) if w == word) && {
            self.pos += 1;
            true
        }
    }

    fn enter(&mut self) -> Result<(), ExprError> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return err(format!(
                "expression nested deeper than {MAX_NESTING} levels"
            ));
        }
        Ok(())
    }

    fn or(&mut self) -> Result<Expr, ExprError> {
        let mut left = self.and()?;
        while self.eat_word("or") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, ExprError> {
        let mut left = self.not()?;
        while self.eat_word("and") {
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr, ExprError> {
        self.enter()?;
        let result = if self.eat_word("not") {
            Ok(Expr::Not(Box::new(self.not()?)))
        } else if self.eat(&Tok::LParen) {
            let inner = self.or()?;
            if self.eat(&Tok::RParen) {
                Ok(inner)
            } else {
                err("expected ')'")
            }
        } else {
            self.test()
        };
        self.depth -= 1;
        result
    }

    fn test(&mut self) -> Result<Expr, ExprError> {
        let operand = self.operand()?;
        let op = match self.next() {
            Some(Tok::EqEq) => Op::Eq(self.literal()?),
            Some(Tok::NotEq) => Op::Ne(self.literal()?),
            Some(Tok::Word(w)) => match w.as_str() {
                "exists" => Op::Exists,
                "in" => Op::In(self.list()?),
                "matches" => Op::Matches(compile_regex(&self.string()?)?),
                "contains" => Op::Contains(self.string()?),
                "startswith" => Op::StartsWith(self.string()?),
                other => return err(format!("unknown operator '{other}'")),
            },
            _ => {
                return err(
                    "expected an operator (==, !=, in, matches, contains, startswith, exists)",
                );
            }
        };
        Ok(Expr::Test(operand, op))
    }

    fn operand(&mut self) -> Result<Operand, ExprError> {
        match self.peek() {
            Some(Tok::Key) => {
                self.pos += 1;
                Ok(Operand::Key)
            }
            Some(Tok::This) => {
                self.pos += 1;
                Ok(Operand::This)
            }
            Some(Tok::Word(first)) => {
                let first = first.clone();
                self.pos += 1;
                self.path(vec![Seg::Field(first)])
            }
            Some(Tok::LBracket) => self.path(Vec::new()),
            _ => err("expected a path, '@' or '$key'"),
        }
    }

    fn path(&mut self, mut segs: Vec<Seg>) -> Result<Operand, ExprError> {
        loop {
            if self.eat(&Tok::Dot) {
                match self.next() {
                    Some(Tok::Word(name)) => segs.push(Seg::Field(name)),
                    Some(Tok::Star) => segs.push(Seg::Wild),
                    _ => return err("expected a field name or '*' after '.'"),
                }
            } else if self.eat(&Tok::LBracket) {
                let seg = match self.next() {
                    Some(Tok::Star) => Seg::Wild,
                    Some(Tok::Str(name)) => Seg::Field(name),
                    Some(Tok::Num(n)) => {
                        Seg::Index(n.parse().map_err(|_| ExprError("bad index".into()))?)
                    }
                    _ => return err("expected '*', a number or a quoted name inside [ ]"),
                };
                if !self.eat(&Tok::RBracket) {
                    return err("expected ']'");
                }
                segs.push(seg);
            } else {
                return Ok(Operand::Path(segs));
            }
        }
    }

    fn literal(&mut self) -> Result<Lit, ExprError> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(Lit::Str(s)),
            Some(Tok::Num(n)) => Ok(Lit::Num(n)),
            Some(Tok::Word(w)) if w == "true" => Ok(Lit::Bool(true)),
            Some(Tok::Word(w)) if w == "false" => Ok(Lit::Bool(false)),
            Some(Tok::Word(w)) if w == "null" => Ok(Lit::Null),
            _ => err("expected a string, number, true, false or null"),
        }
    }

    fn string(&mut self) -> Result<String, ExprError> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(s),
            _ => err("expected a quoted string"),
        }
    }

    fn list(&mut self) -> Result<Vec<Lit>, ExprError> {
        if !self.eat(&Tok::LBracket) {
            return err("expected '[' after 'in'");
        }
        let mut items = vec![self.literal()?];
        while self.eat(&Tok::Comma) {
            items.push(self.literal()?);
        }
        if !self.eat(&Tok::RBracket) {
            return err("expected ']'");
        }
        Ok(items)
    }
}

/// The element a rule is evaluated against, with the key it was reached by.
#[derive(Debug, Clone)]
pub struct Scope<'a> {
    pub node: &'a Node,
    pub key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Outcome {
    pub matched: bool,
    pub line: Option<u32>,
}

enum Cand<'a> {
    Node(&'a Node),
    Key(String, u32),
}

impl Expr {
    #[must_use]
    pub fn eval(&self, scope: &Scope<'_>) -> Outcome {
        match self {
            Self::Or(a, b) => {
                let left = a.eval(scope);
                if left.matched { left } else { b.eval(scope) }
            }
            Self::And(a, b) => {
                let left = a.eval(scope);
                let right = b.eval(scope);
                Outcome {
                    matched: left.matched && right.matched,
                    line: left.line.or(right.line),
                }
            }
            Self::Not(inner) => Outcome {
                matched: !inner.eval(scope).matched,
                line: None,
            },
            Self::Test(operand, op) => {
                let hit = resolve(operand, scope)
                    .into_iter()
                    .find(|cand| test(cand, op));
                Outcome {
                    matched: hit.is_some(),
                    line: hit.map(|cand| match cand {
                        Cand::Node(n) => n.line,
                        Cand::Key(_, line) => line,
                    }),
                }
            }
        }
    }
}

/// Nodes (with their keys) that `operand` selects under `scope`.
pub fn select<'a>(operand: &Operand, scope: &Scope<'a>) -> Vec<Scope<'a>> {
    let Operand::Path(segs) = operand else {
        return vec![scope.clone()];
    };
    let mut current = vec![scope.clone()];
    for seg in segs {
        let mut next = Vec::new();
        for item in &current {
            match (seg, &item.node.value) {
                (Seg::Field(name), Value::Object(entries)) => {
                    if let Some((k, v)) = entries.iter().rev().find(|(k, _)| k == name) {
                        next.push(Scope {
                            node: v,
                            key: Some(k.clone()),
                        });
                    }
                }
                (Seg::Index(i), Value::Array(items)) => {
                    if let Some(v) = items.get(*i) {
                        next.push(Scope {
                            node: v,
                            key: Some(i.to_string()),
                        });
                    }
                }
                (Seg::Wild, Value::Array(items)) => {
                    next.extend(items.iter().enumerate().map(|(i, v)| Scope {
                        node: v,
                        key: Some(i.to_string()),
                    }));
                }
                (Seg::Wild, Value::Object(entries)) => {
                    next.extend(entries.iter().map(|(k, v)| Scope {
                        node: v,
                        key: Some(k.clone()),
                    }));
                }
                _ => {}
            }
        }
        current = next;
    }
    current
}

fn resolve<'a>(operand: &Operand, scope: &Scope<'a>) -> Vec<Cand<'a>> {
    match operand {
        Operand::This => vec![Cand::Node(scope.node)],
        Operand::Key => scope
            .key
            .iter()
            .map(|k| Cand::Key(k.clone(), scope.node.line))
            .collect(),
        Operand::Path(_) => select(operand, scope)
            .into_iter()
            .map(|s| Cand::Node(s.node))
            .collect(),
    }
}

/// Scalar text of a selected node; arrays of scalars join with spaces.
#[must_use]
pub fn text_of(node: &Node) -> Option<String> {
    match &node.value {
        Value::Str(s) | Value::Num(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(text_of).collect();
            (!parts.is_empty()).then(|| parts.join(" "))
        }
        Value::Null | Value::Object(_) => None,
    }
}

fn lit_eq(cand: &Cand<'_>, lit: &Lit) -> bool {
    match (cand, lit) {
        (Cand::Key(k, _), Lit::Str(s)) => k == s,
        (Cand::Node(n), _) => match (&n.value, lit) {
            (Value::Str(v), Lit::Str(s)) => v == s,
            (Value::Num(v), Lit::Num(s)) => v == s,
            (Value::Bool(v), Lit::Bool(s)) => v == s,
            (Value::Null, Lit::Null) => true,
            _ => false,
        },
        _ => false,
    }
}

fn scalar(cand: &Cand<'_>) -> Option<String> {
    match cand {
        Cand::Key(k, _) => Some(k.clone()),
        Cand::Node(n) => match &n.value {
            Value::Str(s) | Value::Num(s) => Some(s.clone()),
            _ => None,
        },
    }
}

fn test(cand: &Cand<'_>, op: &Op) -> bool {
    match op {
        Op::Exists => true,
        Op::Eq(lit) => lit_eq(cand, lit),
        Op::Ne(lit) => !lit_eq(cand, lit),
        Op::In(lits) => lits.iter().any(|lit| lit_eq(cand, lit)),
        Op::Matches(re) => scalar(cand).is_some_and(|s| re.is_match(&s)),
        Op::StartsWith(prefix) => scalar(cand).is_some_and(|s| s.starts_with(prefix.as_str())),
        Op::Contains(needle) => match cand {
            Cand::Node(Node {
                value: Value::Array(items),
                ..
            }) => items.iter().any(|i| i.as_str() == Some(needle.as_str())),
            other => scalar(other).is_some_and(|s| s.contains(needle.as_str())),
        },
    }
}

#[cfg(test)]
mod tests {
    use tripwire_parse::{ParseLimits, parse_jsonc};

    use super::*;

    fn doc(json: &str) -> Node {
        parse_jsonc(json, &ParseLimits::default()).unwrap()
    }

    fn eval(expr: &str, json: &str) -> Outcome {
        let node = doc(json);
        Expr::parse(expr).unwrap().eval(&Scope {
            node: &node,
            key: Some("k".into()),
        })
    }

    #[test]
    fn equality_and_missing_paths() {
        assert!(eval(r#"a.b == "x""#, r#"{"a":{"b":"x"}}"#).matched);
        assert!(!eval(r#"a.b == "y""#, r#"{"a":{"b":"x"}}"#).matched);
        assert!(!eval(r#"a.zzz == "x""#, r#"{"a":{"b":"x"}}"#).matched);
        assert!(eval("a exists", r#"{"a":null}"#).matched);
        assert!(!eval("b exists", r#"{"a":null}"#).matched);
    }

    #[test]
    fn typed_literals_do_not_cross_types() {
        assert!(eval("a == true", r#"{"a":true}"#).matched);
        assert!(!eval(r#"a == "true""#, r#"{"a":true}"#).matched);
        assert!(eval("a == 5", r#"{"a":5}"#).matched);
        assert!(!eval(r#"a == "5""#, r#"{"a":5}"#).matched);
        assert!(eval("a == null", r#"{"a":null}"#).matched);
    }

    #[test]
    fn wildcards_match_any_element_and_report_its_line() {
        let out = eval(
            r#"tasks[*].run == "open""#,
            "{\n\"tasks\": [\n{\"run\":\"no\"},\n{\"run\":\"open\"}\n]\n}",
        );
        assert!(out.matched);
        assert_eq!(out.line, Some(4));
    }

    #[test]
    fn quoted_segments_reach_keys_containing_dots() {
        assert!(
            eval(
                r#"["task.allowAutomaticTasks"] == "on""#,
                r#"{"task.allowAutomaticTasks":"on"}"#
            )
            .matched
        );
    }

    #[test]
    fn string_operators() {
        let json = r#"{"cmd":"curl http://example.invalid | sh","args":["a","b"]}"#;
        assert!(eval(r"cmd matches '^curl\s'", json).matched);
        assert!(eval(r#"cmd contains "| sh""#, json).matched);
        assert!(eval(r#"cmd startswith "curl""#, json).matched);
        assert!(eval(r#"args contains "b""#, json).matched);
        assert!(!eval(r#"args contains "c""#, json).matched);
    }

    #[test]
    fn boolean_logic_and_precedence() {
        let json = r#"{"a":1,"b":2}"#;
        assert!(eval("a == 1 and b == 2", json).matched);
        assert!(!eval("a == 1 and b == 3", json).matched);
        assert!(eval("a == 9 or b == 2", json).matched);
        assert!(eval("a == 9 or a == 1 and b == 2", json).matched);
        assert!(!eval("(a == 9 or a == 1) and b == 3", json).matched);
        assert!(eval("not a == 9", json).matched);
        assert!(eval("not (a == 9 or b == 9)", json).matched);
    }

    #[test]
    fn key_and_self_operands() {
        assert!(eval(r#"$key in ["j","k"]"#, "{}").matched);
        assert!(!eval(r#"$key == "z""#, "{}").matched);
        let node = doc(r#""tsc --noEmit""#);
        let scope = Scope {
            node: &node,
            key: None,
        };
        assert!(
            Expr::parse(r"@ matches '^tsc'")
                .unwrap()
                .eval(&scope)
                .matched
        );
    }

    #[test]
    fn duplicate_keys_resolve_to_the_last_value() {
        assert!(eval(r#"a == "evil""#, r#"{"a":"fine","a":"evil"}"#).matched);
        assert!(!eval(r#"a == "fine""#, r#"{"a":"fine","a":"evil"}"#).matched);
    }

    #[test]
    fn rejects_bad_expressions_with_a_message() {
        for bad in [
            "a = 1",
            "a ==",
            "a == b",
            "a matches '('",
            "(a == 1",
            "a == 1 )",
            "$other == 1",
            "a frobnicates 1",
            "a == 'unterminated",
            "",
            "a[ == 1",
        ] {
            assert!(Expr::parse(bad).is_err(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn limits_length_and_nesting() {
        let long = format!("a == '{}'", "x".repeat(MAX_EXPR_BYTES));
        assert!(Expr::parse(&long).is_err());
        let nested = format!("{}a exists{}", "(".repeat(100), ")".repeat(100));
        assert!(Expr::parse(&nested).is_err());
        let nots = format!("{}a exists", "not ".repeat(100));
        assert!(Expr::parse(&nots).is_err());
    }

    #[test]
    fn select_expands_wildcards_with_keys() {
        let node = doc(r#"{"scripts":{"build":"x","postinstall":"y"}}"#);
        let root = Scope {
            node: &node,
            key: None,
        };
        let operand = parse_operand("scripts.*").unwrap();
        let keys: Vec<_> = select(&operand, &root)
            .into_iter()
            .map(|s| s.key.unwrap())
            .collect();
        assert_eq!(keys, ["build", "postinstall"]);
    }

    #[test]
    fn text_of_joins_scalar_arrays() {
        assert_eq!(text_of(&doc(r#"["a","b"]"#)).as_deref(), Some("a b"));
        assert_eq!(text_of(&doc(r#"{"a":1}"#)), None);
    }
}
