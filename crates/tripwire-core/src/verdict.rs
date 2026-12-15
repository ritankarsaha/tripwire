use serde::{Deserialize, Serialize};

/// Exit code for "the scan failed or hit a limit". Never reported as CLEAN.
pub const EXIT_SCAN_FAILED: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum Verdict {
    /// No known pattern matched. This is not a claim that the repo is safe.
    Clean,
    Review,
    Suspicious,
    MaliciousLikely,
}

impl Verdict {
    /// Process exit code for this verdict: 0, 10, 20 or 30.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Review => 10,
            Self::Suspicious => 20,
            Self::MaliciousLikely => 30,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Review => "REVIEW",
            Self::Suspicious => "SUSPICIOUS",
            Self::MaliciousLikely => "MALICIOUS-LIKELY",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_the_spec() {
        assert_eq!(Verdict::Clean.exit_code(), 0);
        assert_eq!(Verdict::Review.exit_code(), 10);
        assert_eq!(Verdict::Suspicious.exit_code(), 20);
        assert_eq!(Verdict::MaliciousLikely.exit_code(), 30);
        assert_eq!(EXIT_SCAN_FAILED, 1);
    }

    #[test]
    fn verdicts_are_ordered_by_alarm() {
        assert!(Verdict::Clean < Verdict::Review);
        assert!(Verdict::Review < Verdict::Suspicious);
        assert!(Verdict::Suspicious < Verdict::MaliciousLikely);
    }

    #[test]
    fn labels_and_json_agree() {
        for verdict in [
            Verdict::Clean,
            Verdict::Review,
            Verdict::Suspicious,
            Verdict::MaliciousLikely,
        ] {
            let json = serde_json::to_string(&verdict).unwrap();
            assert_eq!(json, format!("\"{}\"", verdict.label()));
        }
    }
}
