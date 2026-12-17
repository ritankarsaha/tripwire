#![no_main]

use libfuzzer_sys::fuzz_target;
use tripwire_parse::{ParseLimits, parse_jsonc};
use tripwire_rules::{Expr, Rule, Scope, parse_operand};

// Input layout: expression, a NUL byte, then a JSON document to evaluate it on.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (expr_src, doc_src) = text.split_once('\0').unwrap_or((text, "{}"));

    let _ = parse_operand(expr_src);
    let _ = Rule::from_yaml(text, "fuzz");

    let Ok(expr) = Expr::parse(expr_src) else {
        return;
    };
    let Ok(doc) = parse_jsonc(doc_src, &ParseLimits::default()) else {
        return;
    };
    let scope = Scope {
        node: &doc,
        key: Some("k".to_string()),
    };
    let _ = expr.eval(&scope);
});
