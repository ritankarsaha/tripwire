use jsonc_parser::ast::{ObjectPropName, Value as Ast};
use jsonc_parser::common::Ranged;
use jsonc_parser::{CollectOptions, ParseOptions, parse_to_ast};

use crate::depth::{Comments, exceeds_depth};
use crate::limits::{Budget, ParseError, ParseLimits, check_size};
use crate::lines::LineIndex;
use crate::node::{Node, Value};

/// Parses JSON with comments and trailing commas, as VS Code accepts.
///
/// # Errors
/// Fails on a syntax error or when a size, depth or node limit is exceeded.
pub fn parse_jsonc(text: &str, limits: &ParseLimits) -> Result<Node, ParseError> {
    check_size(text, limits)?;
    if exceeds_depth(text, limits.max_depth, Comments::Slash) {
        return Err(ParseError::TooDeep(limits.max_depth));
    }
    let parsed = parse_to_ast(text, &CollectOptions::default(), &ParseOptions::default())
        .map_err(|e| ParseError::Syntax(e.to_string()))?;
    let Some(root) = parsed.value else {
        return Ok(Node::new(Value::Null, 1));
    };
    let mut ctx = Ctx {
        index: LineIndex::new(text),
        budget: Budget::new(limits),
        max_depth: limits.max_depth,
    };
    convert(&root, &mut ctx, 0)
}

struct Ctx {
    index: LineIndex,
    budget: Budget,
    max_depth: usize,
}

fn convert(ast: &Ast<'_>, ctx: &mut Ctx, depth: usize) -> Result<Node, ParseError> {
    if depth > ctx.max_depth {
        return Err(ParseError::TooDeep(ctx.max_depth));
    }
    ctx.budget.take()?;
    let line = ctx.index.line_of(ast.start());
    let value = match ast {
        Ast::StringLit(s) => Value::Str(s.value.to_string()),
        Ast::NumberLit(n) => Value::Num(n.value.to_string()),
        Ast::BooleanLit(b) => Value::Bool(b.value),
        Ast::NullKeyword(_) => Value::Null,
        Ast::Array(array) => Value::Array(
            array
                .elements
                .iter()
                .map(|e| convert(e, ctx, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        Ast::Object(object) => {
            let mut entries = Vec::with_capacity(object.properties.len());
            for prop in &object.properties {
                let key = match &prop.name {
                    ObjectPropName::String(s) => s.value.to_string(),
                    ObjectPropName::Word(w) => w.value.to_string(),
                };
                entries.push((key, convert(&prop.value, ctx, depth + 1)?));
            }
            Value::Object(entries)
        }
    };
    Ok(Node::new(value, line))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Node, ParseError> {
        parse_jsonc(text, &ParseLimits::default())
    }

    #[test]
    fn parses_comments_and_trailing_commas() {
        let node = parse("{\n // note\n \"a\": [1, 2,],\n}").unwrap();
        let a = node.get("a").unwrap();
        assert_eq!(a.line, 3);
        assert!(matches!(&a.value, Value::Array(items) if items.len() == 2));
    }

    #[test]
    fn records_the_line_of_each_value() {
        let node = parse("{\n\"tasks\": [\n{\n\"runOn\": \"folderOpen\"\n}\n]\n}").unwrap();
        let run_on = match &node.get("tasks").unwrap().value {
            Value::Array(items) => items[0].get("runOn").unwrap(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(run_on.as_str(), Some("folderOpen"));
        assert_eq!(run_on.line, 4);
    }

    #[test]
    fn duplicate_key_last_value_wins() {
        let node = parse(r#"{"runOn": "default", "runOn": "folderOpen"}"#).unwrap();
        assert_eq!(node.get("runOn").unwrap().as_str(), Some("folderOpen"));
    }

    #[test]
    fn empty_and_comment_only_files_are_null() {
        assert_eq!(parse("").unwrap().value, Value::Null);
        assert_eq!(parse("// nothing\n").unwrap().value, Value::Null);
    }

    #[test]
    fn syntax_error_is_reported_not_panicked() {
        assert!(matches!(parse("{\"a\": "), Err(ParseError::Syntax(_))));
    }

    #[test]
    fn nesting_bomb_is_rejected_fast() {
        let bomb = "[".repeat(1_000_000);
        let limits = ParseLimits {
            max_bytes: 2_000_000,
            ..ParseLimits::default()
        };
        assert_eq!(parse_jsonc(&bomb, &limits), Err(ParseError::TooDeep(64)));
    }

    #[test]
    fn size_and_node_limits_apply() {
        let limits = ParseLimits {
            max_bytes: 8,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_jsonc("[1,2,3,4,5,6]", &limits),
            Err(ParseError::TooLarge(8))
        );
        let limits = ParseLimits {
            max_nodes: 3,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_jsonc("[1,2,3,4]", &limits),
            Err(ParseError::TooManyNodes(3))
        );
    }
}
