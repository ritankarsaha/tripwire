#[derive(Clone, Copy)]
pub(crate) enum Comments {
    Slash,
    Hash,
}

/// Iterative bracket-depth estimate, run before a recursive parser sees the
/// text. It over- or under-counts only on odd quoting; the real parsers and
/// the node budget remain the backstop.
pub(crate) fn exceeds_depth(text: &str, max: usize, comments: Comments) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if b == b'\\' {
                i += 1;
            } else if b == q || b == b'\n' {
                quote = None;
            }
        } else {
            match (b, comments) {
                (b'"' | b'\'', _) => quote = Some(b),
                (b'/', Comments::Slash) if bytes.get(i + 1) == Some(&b'/') => {
                    i = skip_to(bytes, i, |_, c| c == b'\n');
                }
                (b'/', Comments::Slash) if bytes.get(i + 1) == Some(&b'*') => {
                    i = skip_to(bytes, i + 2, |rest, c| {
                        c == b'*' && rest.first() == Some(&b'/')
                    }) + 1;
                }
                (b'#', Comments::Hash) => i = skip_to(bytes, i, |_, c| c == b'\n'),
                (b'[' | b'{', _) => {
                    depth += 1;
                    if depth > max {
                        return true;
                    }
                }
                (b']' | b'}', _) => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    false
}

/// Block-nesting estimate for YAML from indentation plus compact `- - -` and
/// `? ?` indicators. Over-counts on odd indentation, never under-counts.
pub(crate) fn yaml_block_depth_exceeds(text: &str, max: usize) -> bool {
    let mut indents: Vec<usize> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start_matches(' ');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        while indents.last().is_some_and(|top| *top >= indent) {
            indents.pop();
        }
        indents.push(indent);

        let mut compact = 0usize;
        let mut rest = trimmed;
        while let Some(next) = rest.strip_prefix("- ").or_else(|| rest.strip_prefix("? ")) {
            compact += 1;
            rest = next.trim_start_matches(' ');
        }
        if indents.len() + compact > max {
            return true;
        }
    }
    false
}

/// Index of the first byte at or after `from` for which `stop(rest, byte)` holds,
/// or the end of input.
fn skip_to(bytes: &[u8], from: usize, stop: impl Fn(&[u8], u8) -> bool) -> usize {
    let mut j = from;
    while let Some(&c) = bytes.get(j) {
        if stop(bytes.get(j + 1..).unwrap_or(&[]), c) {
            return j;
        }
        j += 1;
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shallow_documents_pass() {
        assert!(!exceeds_depth(r#"{"a":[1,{"b":2}]}"#, 4, Comments::Slash));
    }

    #[test]
    fn deep_nesting_is_caught() {
        let bomb = "[".repeat(100_000);
        assert!(exceeds_depth(&bomb, 64, Comments::Slash));
        assert!(exceeds_depth(&bomb, 64, Comments::Hash));
    }

    #[test]
    fn brackets_inside_strings_and_comments_are_ignored() {
        let text = format!(
            "{{\"a\":\"{}\"}} // {}\n/* {} */",
            "[".repeat(500),
            "[".repeat(500),
            "{".repeat(500)
        );
        assert!(!exceeds_depth(&text, 4, Comments::Slash));
        let toml = format!("a = \"{}\" # {}", "[".repeat(500), "[".repeat(500));
        assert!(!exceeds_depth(&toml, 4, Comments::Hash));
    }

    #[test]
    fn yaml_block_depth_counts_indentation_and_compact_markers() {
        assert!(yaml_block_depth_exceeds(&"- ".repeat(100), 64));
        let indented: String = (0..100).map(|i| format!("{}a:\n", " ".repeat(i))).collect();
        assert!(yaml_block_depth_exceeds(&indented, 64));
        assert!(!yaml_block_depth_exceeds(
            "a:\n  b:\n    - c\n    - d: 1\n",
            8
        ));
    }

    #[test]
    fn escaped_quote_does_not_end_the_string() {
        let text = format!("\"a\\\"{}\"", "[".repeat(500));
        assert!(!exceeds_depth(&text, 4, Comments::Slash));
    }
}
