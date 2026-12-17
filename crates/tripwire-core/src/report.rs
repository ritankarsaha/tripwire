use serde::{Deserialize, Serialize};

use crate::{EXIT_SCAN_FAILED, Severity, Verdict};

/// Shows at most 4 leading characters, fewer for short secrets.
#[must_use]
pub fn mask_secret(secret: &str) -> String {
    let total = secret.chars().count();
    let shown = (total / 4).min(4);
    let head: String = secret.chars().take(shown).collect();
    format!("{head}****")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: f32,
    pub file: String,
    pub line: Option<u32>,
    pub message: String,
    pub evidence: Option<String>,
}

impl Finding {
    #[must_use]
    pub fn weight(&self) -> f32 {
        #[allow(clippy::cast_precision_loss)]
        let base = self.severity.weight() as f32;
        base * self.confidence.clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarningKind {
    LimitHit,
    Unreadable,
    PathRefused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanWarning {
    pub kind: WarningKind,
    pub message: String,
}

impl ScanWarning {
    #[must_use]
    pub fn new(kind: WarningKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub warnings: Vec<ScanWarning>,
}

impl Report {
    /// Single-finding thresholds; combination rules and configurable
    /// thresholds arrive in M2.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let total: f32 = self.findings.iter().map(Finding::weight).sum();
        let any = |pred: &dyn Fn(&Finding) -> bool| self.findings.iter().any(pred);

        if any(&|f| f.severity == Severity::Critical) {
            Verdict::MaliciousLikely
        } else if any(&|f| f.severity == Severity::High && f.confidence >= 0.7) || total >= 10.0 {
            Verdict::Suspicious
        } else if any(&|f| f.severity >= Severity::Medium) || total >= 3.0 {
            Verdict::Review
        } else {
            Verdict::Clean
        }
    }

    /// Verdict label, or INCOMPLETE when nothing matched but the scan did not
    /// cover everything. A clean-but-incomplete scan must never read as CLEAN.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self.verdict() {
            Verdict::Clean if !self.warnings.is_empty() => "INCOMPLETE",
            verdict => verdict.label(),
        }
    }

    /// Warnings with no findings exit 1, never 0; a finding's code wins otherwise.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.verdict() {
            Verdict::Clean if !self.warnings.is_empty() => EXIT_SCAN_FAILED,
            verdict => verdict.exit_code(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity) -> Finding {
        Finding {
            rule_id: "TRG-001".into(),
            severity,
            confidence: 1.0,
            file: ".vscode/tasks.json".into(),
            line: Some(3),
            message: "demo".into(),
            evidence: None,
        }
    }

    #[test]
    fn empty_report_is_clean_with_exit_zero() {
        let report = Report::default();
        assert_eq!(report.verdict(), Verdict::Clean);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn warning_alone_is_never_clean() {
        let report = Report {
            warnings: vec![ScanWarning {
                kind: WarningKind::LimitHit,
                message: "too many files".into(),
            }],
            ..Report::default()
        };
        assert_eq!(report.exit_code(), EXIT_SCAN_FAILED);
    }

    #[test]
    fn incomplete_scan_is_labelled_not_clean() {
        let mut report = Report::default();
        assert_eq!(report.label(), "CLEAN");
        report
            .warnings
            .push(ScanWarning::new(WarningKind::LimitHit, "x"));
        assert_eq!(report.label(), "INCOMPLETE");
        report.findings.push(finding(Severity::High));
        assert_eq!(report.label(), "SUSPICIOUS");
    }

    #[test]
    fn finding_outranks_warning() {
        let report = Report {
            findings: vec![finding(Severity::High)],
            warnings: vec![ScanWarning {
                kind: WarningKind::Unreadable,
                message: "x".into(),
            }],
            ..Report::default()
        };
        assert_eq!(report.exit_code(), 20);
    }

    fn report_of(findings: &[(Severity, f32)]) -> Report {
        Report {
            findings: findings
                .iter()
                .map(|(severity, confidence)| Finding {
                    confidence: *confidence,
                    ..finding(*severity)
                })
                .collect(),
            ..Report::default()
        }
    }

    #[test]
    fn verdict_thresholds() {
        let cases = [
            (vec![], Verdict::Clean),
            (vec![(Severity::Info, 1.0)], Verdict::Clean),
            (vec![(Severity::Low, 1.0)], Verdict::Clean),
            (vec![(Severity::Low, 1.0); 3], Verdict::Review),
            (vec![(Severity::Medium, 0.6)], Verdict::Review),
            (vec![(Severity::High, 0.5)], Verdict::Review),
            (vec![(Severity::High, 0.7)], Verdict::Suspicious),
            (vec![(Severity::Medium, 1.0); 4], Verdict::Suspicious),
            (vec![(Severity::Critical, 0.1)], Verdict::MaliciousLikely),
        ];
        for (findings, expected) in cases {
            assert_eq!(report_of(&findings).verdict(), expected, "{findings:?}");
        }
    }

    #[test]
    fn adding_a_finding_never_lowers_the_verdict() {
        let severities = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let confidences = [0.1, 0.5, 0.7, 1.0];
        let mut pool = Vec::new();
        for s in severities {
            for c in confidences {
                pool.push((s, c));
            }
        }
        for base in &pool {
            for extra in &pool {
                let before = report_of(&[*base]).verdict();
                let after = report_of(&[*base, *extra]).verdict();
                assert!(after >= before, "{base:?} + {extra:?}");
            }
        }
    }

    #[test]
    fn weight_is_severity_times_confidence() {
        let mut f = finding(Severity::High);
        f.confidence = 0.5;
        assert!((f.weight() - 3.0).abs() < f32::EPSILON);
        f.confidence = 7.0; // out-of-range input is clamped, not trusted
        assert!((f.weight() - 6.0).abs() < f32::EPSILON);
    }

    #[test]
    fn masking_never_shows_more_than_four_characters() {
        assert_eq!(
            mask_secret("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            "ghp_****"
        );
        assert_eq!(mask_secret("abcd"), "a****");
        assert_eq!(mask_secret("ab"), "****");
        assert_eq!(mask_secret(""), "****");
    }

    #[test]
    fn masking_is_safe_on_multibyte_input() {
        assert_eq!(mask_secret("日本語のシークレットです"), "日本語****");
    }
}
