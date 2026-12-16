#![forbid(unsafe_code)]

pub mod npm;
pub mod script;
pub mod vscode;

use std::path::Path;

const MAX_PARSE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("file too large ({size} bytes, limit {MAX_PARSE_BYTES})")]
    TooLarge { size: u64 },
    #[error("cannot read {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON in {path}: {source}")]
    Json {
        path: std::path::PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

pub(crate) fn read_bounded(path: &Path) -> Result<String, ParseError> {
    let meta = std::fs::metadata(path).map_err(|source| ParseError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > MAX_PARSE_BYTES {
        return Err(ParseError::TooLarge { size: meta.len() });
    }
    std::fs::read_to_string(path).map_err(|source| ParseError::Io {
        path: path.to_path_buf(),
        source,
    })
}
