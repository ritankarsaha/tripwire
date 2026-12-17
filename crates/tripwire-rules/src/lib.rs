#![forbid(unsafe_code)]

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}
mod engine;
mod expr;
mod redact;
mod rule;
mod ruleset;
mod tester;

pub use engine::{Config, Hit, Outcome, evaluate};
pub use expr::{Expr, ExprError, Operand, Scope, parse_operand};
pub use rule::{Format, Kind, Matcher, Rule, RuleError};
pub use ruleset::RuleSet;
pub use tester::{RuleTestResult, test_rules};
