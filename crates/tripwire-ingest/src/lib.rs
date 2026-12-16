#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 50_000;
const MAX_DEPTH: usize = 64;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".tox",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub root: PathBuf,
    pub files: Vec<PathBuf>,
    pub truncated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("path does not exist: {0}")]
    NotFound(PathBuf),
    #[error("not a directory: {0}")]
    NotADirectory(PathBuf),
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// # Errors
/// Fails if `root` is missing, not a directory, or unreadable.
pub fn scan_root(root: &Path) -> Result<Walk, IngestError> {
    let meta = match std::fs::metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IngestError::NotFound(root.to_path_buf()));
        }
        Err(source) => {
            return Err(IngestError::Io {
                path: root.to_path_buf(),
                source,
            });
        }
    };
    if !meta.is_dir() {
        return Err(IngestError::NotADirectory(root.to_path_buf()));
    }

    let mut files = Vec::new();
    let mut truncated = false;
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_DEPTH {
            continue;
        }

        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };

            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };

            if file_type.is_symlink() {
                continue;
            }

            if file_type.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if !SKIP_DIRS.contains(&name) {
                        queue.push_back((path, depth + 1));
                    }
                }
            } else if file_type.is_file() {
                if files.len() >= MAX_FILES {
                    truncated = true;
                    break;
                }
                files.push(path);
            }
        }

        if truncated {
            break;
        }
    }

    files.sort();

    Ok(Walk {
        root: root.to_path_buf(),
        files,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_directory_yields_empty_walk() {
        let dir = tempfile::tempdir().unwrap();
        let walk = scan_root(dir.path()).unwrap();
        assert!(walk.files.is_empty());
        assert!(!walk.truncated);
    }

    #[test]
    fn missing_path_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        assert!(matches!(scan_root(&missing), Err(IngestError::NotFound(_))));
    }

    #[test]
    fn file_is_not_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(
            scan_root(&file),
            Err(IngestError::NotADirectory(_))
        ));
    }

    #[test]
    fn discovers_nested_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("root.txt"), b"r").unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("nested.txt"), b"n").unwrap();

        let walk = scan_root(dir.path()).unwrap();
        assert_eq!(walk.files.len(), 2);
        assert!(walk.files.iter().any(|f| f.ends_with("root.txt")));
        assert!(walk.files.iter().any(|f| f.ends_with("nested.txt")));
    }

    #[test]
    fn skips_git_and_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        std::fs::create_dir(&git).unwrap();
        std::fs::write(git.join("HEAD"), b"ref").unwrap();

        let nm = dir.path().join("node_modules");
        std::fs::create_dir(&nm).unwrap();
        std::fs::write(nm.join("evil.js"), b"bad").unwrap();

        std::fs::write(dir.path().join("legit.rs"), b"fn main() {}").unwrap();

        let walk = scan_root(dir.path()).unwrap();
        assert_eq!(walk.files.len(), 1);
        assert!(walk.files[0].ends_with("legit.rs"));
    }

    #[test]
    fn files_are_sorted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("c.txt"), b"").unwrap();
        std::fs::write(dir.path().join("a.txt"), b"").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"").unwrap();

        let walk = scan_root(dir.path()).unwrap();
        let names: Vec<_> = walk
            .files
            .iter()
            .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(String::from))
            .collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
    }
}
