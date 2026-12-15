/// Replaces control and bidi characters with `?`; newlines and tabs become spaces.
#[must_use]
pub fn sanitize_for_terminal(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            '\n' | '\t' => ' ',
            c if c.is_control() => '?',
            '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}' => '?',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            sanitize_for_terminal("tasks.json: eslint-check"),
            "tasks.json: eslint-check"
        );
    }

    #[test]
    fn ansi_escape_is_neutralised() {
        let out = sanitize_for_terminal("\u{1b}[2J\u{1b}[31mhi");
        assert!(!out.contains('\u{1b}'));
        assert_eq!(out, "?[2J?[31mhi");
    }

    #[test]
    fn carriage_return_and_bidi_override_are_neutralised() {
        let out = sanitize_for_terminal("safe\rEVIL \u{202E}txt.exe");
        assert!(!out.contains('\r'));
        assert!(!out.contains('\u{202E}'));
    }

    #[test]
    fn newlines_collapse_to_spaces() {
        assert_eq!(sanitize_for_terminal("a\nb\tc"), "a b c");
    }
}
