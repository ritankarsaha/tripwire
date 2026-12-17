#![forbid(unsafe_code)]

mod limits;
mod read;
mod walk;

pub use limits::Limits;
pub use read::{FileContent, ReadError, read_file};
pub use walk::{FileEntry, IngestError, Walk, scan_root};
