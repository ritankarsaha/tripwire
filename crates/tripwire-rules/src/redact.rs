use std::sync::OnceLock;

use regex::{Captures, Regex};
use tripwire_core::mask_secret;

const TOKEN_PREFIXES: &str = r"(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abprs]-|sk-|sk_live_|rk_live_|AKIA|ASIA|AIza|npm_)[A-Za-z0-9_\-]{8,}";
const LABELLED: &str = r#"(?i)((?:bearer|token|password|passwd|secret|api[_-]?key|authorization)["']?\s*(?:[=:]\s*|\s+)["']?)([^\s"']{8,})"#;

fn patterns() -> Option<&'static (Regex, Regex)> {
    static CELL: OnceLock<Option<(Regex, Regex)>> = OnceLock::new();
    CELL.get_or_init(|| Some((Regex::new(TOKEN_PREFIXES).ok()?, Regex::new(LABELLED).ok()?)))
        .as_ref()
}

/// Masks token-shaped substrings so evidence never prints a secret. If the
/// patterns cannot compile, the evidence is withheld rather than shown raw.
pub(crate) fn redact(text: &str) -> String {
    let Some((prefixed, labelled)) = patterns() else {
        return "[evidence withheld]".to_string();
    };
    let step = prefixed.replace_all(text, |c: &Captures<'_>| mask_secret(&c[0]));
    labelled
        .replace_all(&step, |c: &Captures<'_>| {
            format!("{}{}", &c[1], mask_secret(&c[2]))
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn masks_prefixed_tokens() {
        let out = redact("curl -u x:ghp_abcdefghijklmnopqrstuvwxyz0123456789 https://h.invalid");
        assert!(!out.contains("abcdefghijkl"), "{out}");
        assert!(out.contains("ghp_****"), "{out}");
    }

    #[test]
    fn masks_labelled_values_but_keeps_the_label() {
        let out =
            redact("curl -H 'Authorization: Bearer s3cr3tvalue123' --password=hunter2hunter2");
        assert!(!out.contains("s3cr3tvalue123"), "{out}");
        assert!(!out.contains("hunter2hunter2"), "{out}");
        assert!(out.contains("Bearer"), "{out}");
    }

    #[test]
    fn leaves_ordinary_commands_alone() {
        let cmd = "echo 'TRIPWIRE-FIXTURE harmless marker' && tsc --noEmit";
        assert_eq!(redact(cmd), cmd);
    }

    #[test]
    fn short_values_are_not_mistaken_for_secrets() {
        assert_eq!(redact("token=abc"), "token=abc");
    }
}
