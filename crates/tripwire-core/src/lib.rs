#![forbid(unsafe_code)]

mod report;
mod sanitize;
mod severity;
mod verdict;

pub use report::{Finding, Report, ScanWarning, WarningKind, mask_secret};
pub use sanitize::sanitize_for_terminal;
pub use severity::Severity;
pub use verdict::{EXIT_SCAN_FAILED, Verdict};

pub const CLEAN_FOOTER: &str =
    "CLEAN means no known pattern matched. It is not a statement that this repository is safe.";
