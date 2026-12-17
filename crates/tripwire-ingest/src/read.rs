use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::{FileEntry, Limits};

const BINARY_SNIFF_BYTES: usize = 8192;

#[derive(Debug)]
pub struct FileContent {
    pub bytes: Vec<u8>,
    pub binary: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("file exceeds the size limit")]
    TooLarge,
    #[error("not a regular file inside the scan root")]
    Refused,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Re-checks the path at read time, so a file swapped for a symlink after the
/// walk is refused rather than followed.
///
/// # Errors
/// Fails if the file is too large, is no longer a regular file inside `root`,
/// or cannot be read.
pub fn read_file(
    entry: &FileEntry,
    root: &Path,
    limits: &Limits,
) -> Result<FileContent, ReadError> {
    let meta = std::fs::symlink_metadata(&entry.abs)?;
    if !meta.file_type().is_file() {
        return Err(ReadError::Refused);
    }
    if !std::fs::canonicalize(&entry.abs)?.starts_with(root) {
        return Err(ReadError::Refused);
    }

    let mut bytes = Vec::new();
    File::open(&entry.abs)?
        .take(limits.max_file_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_file_bytes {
        return Err(ReadError::TooLarge);
    }

    let binary = bytes.iter().take(BINARY_SNIFF_BYTES).any(|b| *b == 0);
    Ok(FileContent { bytes, binary })
}
