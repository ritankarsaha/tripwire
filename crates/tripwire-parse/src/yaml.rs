use saphyr_parser::{Event, Parser, ScalarStyle, Span, SpannedEventReceiver};

use crate::depth::{Comments, exceeds_depth, yaml_block_depth_exceeds};
use crate::limits::{Budget, ParseError, ParseLimits, check_size};
use crate::node::{Node, Value};

/// Parses the first YAML document. Aliases are never expanded (they become
/// null), so alias bombs cost nothing, and nesting is capped while building.
///
/// # Errors
/// Fails on a syntax error or when a size, depth or node limit is exceeded.
pub fn parse_yaml(text: &str, limits: &ParseLimits) -> Result<Node, ParseError> {
    check_size(text, limits)?;
    if yaml_block_depth_exceeds(text, limits.max_depth)
        || exceeds_depth(text, limits.max_depth, Comments::Hash)
    {
        return Err(ParseError::TooDeep(limits.max_depth));
    }
    let mut builder = Builder {
        stack: Vec::new(),
        root: None,
        budget: Budget::new(limits),
        max_depth: limits.max_depth,
        error: None,
        done: false,
    };
    Parser::new_from_str(text)
        .load(&mut builder, false)
        .map_err(|e| ParseError::Syntax(e.to_string()))?;
    if let Some(error) = builder.error {
        return Err(error);
    }
    Ok(builder.root.unwrap_or_else(|| Node::new(Value::Null, 1)))
}

enum Frame {
    Seq {
        line: u32,
        items: Vec<Node>,
    },
    Map {
        line: u32,
        entries: Vec<(String, Node)>,
        key: Option<String>,
    },
}

struct Builder {
    stack: Vec<Frame>,
    root: Option<Node>,
    budget: Budget,
    max_depth: usize,
    error: Option<ParseError>,
    done: bool,
}

impl Builder {
    fn fail(&mut self, error: ParseError) {
        self.error.get_or_insert(error);
    }

    fn wants_key(&self) -> bool {
        matches!(self.stack.last(), Some(Frame::Map { key: None, .. }))
    }

    fn open(&mut self, frame: Frame) {
        if self.stack.len() >= self.max_depth {
            self.fail(ParseError::TooDeep(self.max_depth));
            return;
        }
        if let Err(e) = self.budget.take() {
            self.fail(e);
            return;
        }
        self.stack.push(frame);
    }

    fn close(&mut self) {
        let node = match self.stack.pop() {
            Some(Frame::Seq { line, items }) => Node::new(Value::Array(items), line),
            Some(Frame::Map { line, entries, .. }) => Node::new(Value::Object(entries), line),
            None => return,
        };
        self.attach(node);
    }

    fn attach(&mut self, node: Node) {
        match self.stack.last_mut() {
            None => {
                self.root = Some(node);
                self.done = true;
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map { entries, key, .. }) => match key.take() {
                Some(k) => entries.push((k, node)),
                None => *key = Some(String::from("<complex key>")),
            },
        }
    }

    fn alias(&mut self, line: u32) {
        if self.wants_key() {
            self.scalar("<alias>", ScalarStyle::DoubleQuoted, line);
        } else if let Err(e) = self.budget.take() {
            self.fail(e);
        } else {
            self.attach(Node::new(Value::Null, line));
        }
    }

    fn scalar(&mut self, text: &str, style: ScalarStyle, line: u32) {
        if self.wants_key() {
            if let Some(Frame::Map { key, .. }) = self.stack.last_mut() {
                *key = Some(text.to_string());
            }
            return;
        }
        if let Err(e) = self.budget.take() {
            self.fail(e);
            return;
        }
        self.attach(Node::new(resolve(text, style), line));
    }
}

impl<'input> SpannedEventReceiver<'input> for Builder {
    fn on_event(&mut self, ev: Event<'input>, span: Span) {
        if self.error.is_some() || self.done {
            return;
        }
        let line = u32::try_from(span.start.line()).unwrap_or(u32::MAX);
        match ev {
            Event::Scalar(text, style, _, _) => self.scalar(&text, style, line),
            Event::SequenceStart(_, _) => self.open(Frame::Seq {
                line,
                items: Vec::new(),
            }),
            Event::MappingStart(_, _) => self.open(Frame::Map {
                line,
                entries: Vec::new(),
                key: None,
            }),
            Event::SequenceEnd | Event::MappingEnd => self.close(),
            Event::Alias(_) => self.alias(line),
            _ => {}
        }
    }
}

/// YAML 1.2 core schema for plain scalars; quoted and block scalars are strings.
fn resolve(text: &str, style: ScalarStyle) -> Value {
    if style != ScalarStyle::Plain {
        return Value::Str(text.to_string());
    }
    match text {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ if text.parse::<f64>().is_ok()
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b)) =>
        {
            Value::Num(text.to_string())
        }
        _ => Value::Str(text.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Node, ParseError> {
        parse_yaml(text, &ParseLimits::default())
    }

    #[test]
    fn parses_mappings_sequences_and_lines() {
        let node = parse("name: ci\njobs:\n  build:\n    steps:\n      - run: echo hi\n").unwrap();
        let steps = node
            .get("jobs")
            .unwrap()
            .get("build")
            .unwrap()
            .get("steps")
            .unwrap();
        let Value::Array(items) = &steps.value else {
            panic!("steps is not a sequence");
        };
        assert_eq!(items[0].get("run").unwrap().as_str(), Some("echo hi"));
        assert_eq!(items[0].get("run").unwrap().line, 5);
    }

    #[test]
    fn on_key_is_a_string_not_a_boolean() {
        let node = parse("on:\n  pull_request_target:\n    branches: [main]\n").unwrap();
        assert!(node.get("on").unwrap().get("pull_request_target").is_some());
    }

    #[test]
    fn plain_scalars_resolve_and_quoted_stay_strings() {
        let node = parse("a: true\nb: \"true\"\nc: 12\nd: ~\ne: 1.2.3\n").unwrap();
        assert_eq!(node.get("a").unwrap().value, Value::Bool(true));
        assert_eq!(node.get("b").unwrap().value, Value::Str("true".into()));
        assert_eq!(node.get("c").unwrap().value, Value::Num("12".into()));
        assert_eq!(node.get("d").unwrap().value, Value::Null);
        assert_eq!(node.get("e").unwrap().value, Value::Str("1.2.3".into()));
    }

    #[test]
    fn only_the_first_document_is_read() {
        let node = parse("a: 1\n---\na: 2\n").unwrap();
        assert_eq!(node.get("a").unwrap().value, Value::Num("1".into()));
    }

    #[test]
    fn empty_input_is_null() {
        assert_eq!(parse("").unwrap().value, Value::Null);
    }

    #[test]
    fn syntax_error_is_reported_not_panicked() {
        assert!(matches!(
            parse("a: [1, 2\nb: }"),
            Err(ParseError::Syntax(_))
        ));
    }

    #[test]
    fn alias_bomb_does_not_expand() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x]\n");
        for i in 1..30 {
            let refs = vec![format!("*a{}", i - 1); 9].join(", ");
            text.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
        }
        let node = parse(&text).unwrap();
        assert!(node.get("a29").is_some());
    }

    #[test]
    fn flow_nesting_bomb_is_rejected() {
        let bomb = "[".repeat(100_000);
        assert_eq!(parse(&bomb), Err(ParseError::TooDeep(64)));
    }

    #[test]
    fn block_nesting_bomb_is_rejected() {
        assert_eq!(parse(&"- ".repeat(100_000)), Err(ParseError::TooDeep(64)));
        assert_eq!(parse(&"? ".repeat(100_000)), Err(ParseError::TooDeep(64)));
        let indented: String = (0..200).map(|i| format!("{}a:\n", " ".repeat(i))).collect();
        assert_eq!(parse(&indented), Err(ParseError::TooDeep(64)));
    }

    #[test]
    fn node_limit_applies() {
        let limits = ParseLimits {
            max_nodes: 3,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_yaml("[1, 2, 3, 4]", &limits),
            Err(ParseError::TooManyNodes(3))
        );
    }
}
