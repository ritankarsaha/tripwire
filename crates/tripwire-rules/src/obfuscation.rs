#![forbid(unsafe_code)]

use std::path::Path;

use tripwire_core::{Finding, Severity};
use tripwire_parse::script::{IndicatorKind, analyze_script};

pub(crate) fn check(path: &Path, rel: &str) -> Vec<Finding> {
    let analysis = match analyze_script(path) {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };

    analysis
        .indicators
        .iter()
        .map(|ind| {
            let (rule_id, severity, confidence) = classify(ind.kind);
            Finding {
                rule_id: rule_id.into(),
                severity,
                confidence,
                file: rel.to_string(),
                line: Some(ind.line),
                message: ind.kind.description().to_string(),
                evidence: Some(ind.snippet.clone()),
            }
        })
        .collect()
}

fn classify(kind: IndicatorKind) -> (&'static str, Severity, f32) {
    match kind {
        IndicatorKind::Base64Payload => ("TW-OBF-001", Severity::High, 0.7),
        IndicatorKind::HexPayload => ("TW-OBF-002", Severity::High, 0.6),
        IndicatorKind::EvalUsage => ("TW-OBF-003", Severity::High, 0.8),
        IndicatorKind::CurlPipe => ("TW-NET-001", Severity::Critical, 0.95),
        IndicatorKind::CredentialAccess => ("TW-CRED-001", Severity::High, 0.8),
        IndicatorKind::EnvTokenAccess => ("TW-CRED-002", Severity::Medium, 0.5),
        IndicatorKind::SuspiciousProcessSpawn => ("TW-EXEC-001", Severity::Medium, 0.6),
        IndicatorKind::HiddenFileAccess => ("TW-FS-001", Severity::Low, 0.4),
    }
}
