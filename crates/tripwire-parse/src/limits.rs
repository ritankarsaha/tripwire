#[derive(Debug, Clone)]
pub struct ParseLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_bytes: 2 * 1024 * 1024,
            max_depth: 64,
            max_nodes: 200_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("input larger than {0} bytes")]
    TooLarge(usize),
    #[error("nesting deeper than {0} levels")]
    TooDeep(usize),
    #[error("more than {0} nodes")]
    TooManyNodes(usize),
    #[error("syntax error: {0}")]
    Syntax(String),
}

impl ParseError {
    #[must_use]
    pub const fn is_limit(&self) -> bool {
        !matches!(self, Self::Syntax(_))
    }
}

pub(crate) struct Budget {
    remaining: usize,
    max: usize,
}

impl Budget {
    pub(crate) const fn new(limits: &ParseLimits) -> Self {
        Self {
            remaining: limits.max_nodes,
            max: limits.max_nodes,
        }
    }

    pub(crate) fn take(&mut self) -> Result<(), ParseError> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(ParseError::TooManyNodes(self.max))?;
        Ok(())
    }
}

pub(crate) fn check_size(text: &str, limits: &ParseLimits) -> Result<(), ParseError> {
    if text.len() > limits.max_bytes {
        return Err(ParseError::TooLarge(limits.max_bytes));
    }
    Ok(())
}
