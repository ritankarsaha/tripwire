use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::depth::{Comments, exceeds_depth};
use crate::limits::{Budget, ParseError, ParseLimits, check_size};
use crate::lines::LineIndex;
use crate::node::{Node, Value};

/// # Errors
/// Fails on a syntax error or when a size, depth or node limit is exceeded.
pub fn parse_toml(text: &str, limits: &ParseLimits) -> Result<Node, ParseError> {
    check_size(text, limits)?;
    if exceeds_depth(text, limits.max_depth, Comments::Hash) {
        return Err(ParseError::TooDeep(limits.max_depth));
    }
    let table = DeTable::parse(text).map_err(|e| ParseError::Syntax(e.to_string()))?;
    let mut ctx = Ctx {
        index: LineIndex::new(text),
        budget: Budget::new(limits),
        max_depth: limits.max_depth,
    };
    let line = ctx.index.line_of(table.span().start);
    table_node(table.get_ref(), line, &mut ctx, 0)
}

struct Ctx {
    index: LineIndex,
    budget: Budget,
    max_depth: usize,
}

fn table_node(
    table: &DeTable<'_>,
    line: u32,
    ctx: &mut Ctx,
    depth: usize,
) -> Result<Node, ParseError> {
    check_depth(ctx, depth)?;
    ctx.budget.take()?;
    let mut entries = Vec::with_capacity(table.len());
    for (key, value) in table {
        entries.push((key.get_ref().to_string(), convert(value, ctx, depth + 1)?));
    }
    Ok(Node::new(Value::Object(entries), line))
}

fn convert(
    spanned: &Spanned<DeValue<'_>>,
    ctx: &mut Ctx,
    depth: usize,
) -> Result<Node, ParseError> {
    let line = ctx.index.line_of(spanned.span().start);
    match spanned.get_ref() {
        DeValue::Table(table) => table_node(table, line, ctx, depth),
        DeValue::Array(items) => {
            check_depth(ctx, depth)?;
            ctx.budget.take()?;
            let nodes = items
                .iter()
                .map(|item| convert(item, ctx, depth + 1))
                .collect::<Result<_, _>>()?;
            Ok(Node::new(Value::Array(nodes), line))
        }
        scalar => {
            check_depth(ctx, depth)?;
            ctx.budget.take()?;
            let value = match scalar {
                DeValue::String(s) => Value::Str(s.to_string()),
                DeValue::Boolean(b) => Value::Bool(*b),
                DeValue::Integer(n) => Value::Num(n.as_str().to_string()),
                DeValue::Float(n) => Value::Num(n.as_str().to_string()),
                DeValue::Datetime(d) => Value::Str(d.to_string()),
                DeValue::Table(_) | DeValue::Array(_) => Value::Null,
            };
            Ok(Node::new(value, line))
        }
    }
}

fn check_depth(ctx: &Ctx, depth: usize) -> Result<(), ParseError> {
    if depth > ctx.max_depth {
        return Err(ParseError::TooDeep(ctx.max_depth));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Node, ParseError> {
        parse_toml(text, &ParseLimits::default())
    }

    #[test]
    fn parses_tables_and_reports_lines() {
        let node =
            parse("[package]\nname = \"demo\"\n\n[build-system]\nrequires = [\"setuptools\"]\n")
                .unwrap();
        assert_eq!(
            node.get("package").unwrap().get("name").unwrap().as_str(),
            Some("demo")
        );
        assert_eq!(
            node.get("build-system")
                .unwrap()
                .get("requires")
                .unwrap()
                .line,
            5
        );
    }

    #[test]
    fn syntax_error_is_reported_not_panicked() {
        assert!(matches!(parse("a = = 1"), Err(ParseError::Syntax(_))));
    }

    #[test]
    fn nesting_bomb_is_rejected() {
        let bomb = format!("a = {}", "[".repeat(100_000));
        assert_eq!(parse(&bomb), Err(ParseError::TooDeep(64)));
    }

    #[test]
    fn node_limit_applies() {
        let limits = ParseLimits {
            max_nodes: 3,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_toml("a = [1,2,3,4]", &limits),
            Err(ParseError::TooManyNodes(3))
        );
    }
}
