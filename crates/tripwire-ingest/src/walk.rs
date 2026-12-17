use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use tripwire_core::{ScanWarning, WarningKind};
use walkdir::WalkDir;

use crate::Limits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub rel: String,
    pub abs: PathBuf,
    pub size: u64,
}

#[derive(Debug, Default)]
pub struct Walk {
    pub root: PathBuf,
    pub files: Vec<FileEntry>,
    pub warnings: Vec<ScanWarning>,
    pub skipped_symlinks: Vec<String>,
}

impl Walk {
    fn warn(&mut self, kind: WarningKind, message: impl Into<String>) {
        self.warnings.push(ScanWarning::new(kind, message));
    }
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

/// Lists the files under `root` without following symlinks or honouring any
/// ignore file. Anything skipped for safety is reported in `Walk::warnings`.
///
/// # Errors
/// Fails if `root` is missing, not a directory, or unreadable.
pub fn scan_root(root: &Path, limits: &Limits) -> Result<Walk, IngestError> {
    let io_error = |source| IngestError::Io {
        path: root.to_path_buf(),
        source,
    };
    let meta = match std::fs::metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IngestError::NotFound(root.to_path_buf()));
        }
        Err(e) => return Err(io_error(e)),
    };
    if !meta.is_dir() {
        return Err(IngestError::NotADirectory(root.to_path_buf()));
    }

    let canonical = std::fs::canonicalize(root).map_err(io_error)?;
    let mut walk = Walk {
        root: canonical.clone(),
        ..Walk::default()
    };
    collect(&canonical, limits, &mut walk);
    Ok(walk)
}

fn collect(root: &Path, limits: &Limits, walk: &mut Walk) {
    let started = Instant::now();
    let mut it = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter();

    while let Some(next) = it.next() {
        if started.elapsed() >= limits.time_budget {
            walk.warn(
                WarningKind::LimitHit,
                "time budget exhausted; remaining files were not scanned",
            );
            return;
        }
        let entry = match next {
            Ok(entry) => entry,
            Err(err) => {
                walk.warn(WarningKind::Unreadable, err.to_string());
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let file_type = entry.file_type();
        let Some(rel) = relative(root, entry.path()) else {
            walk.warn(
                WarningKind::PathRefused,
                "path outside the scan root refused",
            );
            if file_type.is_dir() {
                it.skip_current_dir();
            }
            continue;
        };

        if file_type.is_symlink() {
            note_symlink(root, entry.path(), rel, walk);
        } else if file_type.is_dir() {
            if entry.depth() > limits.max_depth {
                walk.warn(
                    WarningKind::LimitHit,
                    format!(
                        "directory nested deeper than {} levels not scanned: {rel}",
                        limits.max_depth
                    ),
                );
                it.skip_current_dir();
            } else if !git_allowed(&rel) {
                it.skip_current_dir();
            }
        } else if file_type.is_file() && git_allowed(&rel) {
            if walk.files.len() >= limits.max_files {
                walk.warn(
                    WarningKind::LimitHit,
                    format!(
                        "more than {} files; remaining files were not scanned",
                        limits.max_files
                    ),
                );
                return;
            }
            push_file(&entry, rel, limits, walk);
        }
    }
}

fn push_file(entry: &walkdir::DirEntry, rel: String, limits: &Limits, walk: &mut Walk) {
    let size = match entry.metadata() {
        Ok(meta) => meta.len(),
        Err(err) => {
            walk.warn(WarningKind::Unreadable, err.to_string());
            return;
        }
    };
    if size > limits.max_file_bytes {
        walk.warn(
            WarningKind::LimitHit,
            format!(
                "file larger than {} bytes not scanned: {rel}",
                limits.max_file_bytes
            ),
        );
        return;
    }
    walk.files.push(FileEntry {
        rel,
        abs: entry.path().to_path_buf(),
        size,
    });
}

fn note_symlink(root: &Path, path: &Path, rel: String, walk: &mut Walk) {
    match std::fs::canonicalize(path) {
        Ok(target) if !target.starts_with(root) => walk.warn(
            WarningKind::PathRefused,
            format!("symlink points outside the scan root and was not followed: {rel}"),
        ),
        _ => walk.skipped_symlinks.push(rel),
    }
}

fn relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

/// Inside a `.git` directory only `config` and `hooks/` are read.
fn git_allowed(rel: &str) -> bool {
    let mut parts = rel.split('/');
    while let Some(part) = parts.next() {
        if part == ".git" {
            return match parts.next() {
                None | Some("hooks") => true,
                Some("config") => parts.next().is_none(),
                Some(_) => false,
            };
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;
    use crate::{ReadError, read_file};

    fn write(dir: &TempDir, rel: &str, content: &[u8]) {
        let path = dir.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn names(walk: &Walk) -> Vec<&str> {
        walk.files.iter().map(|f| f.rel.as_str()).collect()
    }

    fn has_warning(walk: &Walk, kind: WarningKind) -> bool {
        walk.warnings.iter().any(|w| w.kind == kind)
    }

    #[test]
    fn empty_directory_yields_empty_walk() {
        let dir = tempfile::tempdir().unwrap();
        let walk = scan_root(dir.path(), &Limits::default()).unwrap();
        assert!(walk.files.is_empty() && walk.warnings.is_empty());
    }

    #[test]
    fn missing_path_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        assert!(matches!(
            scan_root(&missing, &Limits::default()),
            Err(IngestError::NotFound(_))
        ));
    }

    #[test]
    fn file_is_not_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "a.txt", b"x");
        assert!(matches!(
            scan_root(&dir.path().join("a.txt"), &Limits::default()),
            Err(IngestError::NotADirectory(_))
        ));
    }

    #[test]
    fn lists_nested_and_hidden_files_with_forward_slashes() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, ".vscode/tasks.json", b"{}");
        write(&dir, "src/lib/a.js", b"x");
        let walk = scan_root(dir.path(), &Limits::default()).unwrap();
        assert_eq!(names(&walk), [".vscode/tasks.json", "src/lib/a.js"]);
    }

    #[test]
    fn gitignore_cannot_hide_a_file() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, ".gitignore", b"*\n");
        write(&dir, "hidden/payload.js", b"x");
        let walk = scan_root(dir.path(), &Limits::default()).unwrap();
        assert!(names(&walk).contains(&"hidden/payload.js"));
    }

    #[test]
    fn git_directory_exposes_only_config_and_hooks() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, ".git/config", b"[core]");
        write(&dir, ".git/hooks/pre-commit", b"x");
        write(&dir, ".git/HEAD", b"ref");
        write(&dir, ".git/objects/ab/cd", b"x");
        let walk = scan_root(dir.path(), &Limits::default()).unwrap();
        assert_eq!(names(&walk), [".git/config", ".git/hooks/pre-commit"]);
    }

    #[test]
    fn oversized_file_is_skipped_with_a_limit_warning() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "big.bin", &[b'a'; 64]);
        let limits = Limits {
            max_file_bytes: 16,
            ..Limits::default()
        };
        let walk = scan_root(dir.path(), &limits).unwrap();
        assert!(walk.files.is_empty());
        assert!(has_warning(&walk, WarningKind::LimitHit));
    }

    #[test]
    fn file_count_limit_warns_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            write(&dir, &format!("f{i}.txt"), b"x");
        }
        let limits = Limits {
            max_files: 2,
            ..Limits::default()
        };
        let walk = scan_root(dir.path(), &limits).unwrap();
        assert_eq!(walk.files.len(), 2);
        assert!(has_warning(&walk, WarningKind::LimitHit));
    }

    #[test]
    fn depth_limit_warns_and_skips_the_deep_directory() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "a/b/c/d/deep.txt", b"x");
        write(&dir, "a/shallow.txt", b"x");
        let limits = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        let walk = scan_root(dir.path(), &limits).unwrap();
        assert_eq!(names(&walk), ["a/shallow.txt"]);
        assert!(has_warning(&walk, WarningKind::LimitHit));
    }

    #[test]
    fn exhausted_time_budget_warns() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "a.txt", b"x");
        let limits = Limits {
            time_budget: Duration::ZERO,
            ..Limits::default()
        };
        let walk = scan_root(dir.path(), &limits).unwrap();
        assert!(has_warning(&walk, WarningKind::LimitHit));
    }

    #[test]
    fn binary_files_are_flagged_on_read() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "a.bin", b"ab\0cd");
        write(&dir, "a.txt", b"abcd");
        let walk = scan_root(dir.path(), &Limits::default()).unwrap();
        let limits = Limits::default();
        let read = |name: &str| {
            let entry = walk.files.iter().find(|f| f.rel == name).unwrap();
            read_file(entry, &walk.root, &limits).unwrap()
        };
        assert!(read("a.bin").binary);
        assert!(!read("a.txt").binary);
    }

    #[test]
    fn read_refuses_a_file_that_grew_past_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir, "a.txt", b"small");
        let limits = Limits {
            max_file_bytes: 8,
            ..Limits::default()
        };
        let walk = scan_root(dir.path(), &limits).unwrap();
        write(&dir, "a.txt", &[b'x'; 1024]);
        let result = read_file(&walk.files[0], &walk.root, &limits);
        assert!(matches!(result, Err(ReadError::TooLarge)));
    }

    #[cfg(unix)]
    mod symlinks {
        use std::os::unix::fs::symlink;

        use super::*;

        #[test]
        fn symlink_outside_root_is_refused_and_not_followed() {
            let outside = tempfile::tempdir().unwrap();
            write(&outside, "secret.txt", b"top secret");
            let dir = tempfile::tempdir().unwrap();
            symlink(
                outside.path().join("secret.txt"),
                dir.path().join("link.txt"),
            )
            .unwrap();
            symlink(outside.path(), dir.path().join("linkdir")).unwrap();

            let walk = scan_root(dir.path(), &Limits::default()).unwrap();
            assert!(walk.files.is_empty());
            assert_eq!(
                walk.warnings
                    .iter()
                    .filter(|w| w.kind == WarningKind::PathRefused)
                    .count(),
                2
            );
        }

        #[test]
        fn symlink_inside_root_is_skipped_and_recorded() {
            let dir = tempfile::tempdir().unwrap();
            write(&dir, "real.txt", b"x");
            symlink(dir.path().join("real.txt"), dir.path().join("alias.txt")).unwrap();

            let walk = scan_root(dir.path(), &Limits::default()).unwrap();
            assert_eq!(names(&walk), ["real.txt"]);
            assert_eq!(walk.skipped_symlinks, ["alias.txt"]);
            assert!(walk.warnings.is_empty());
        }

        #[test]
        fn symlink_loop_terminates() {
            let dir = tempfile::tempdir().unwrap();
            write(&dir, "a/file.txt", b"x");
            symlink(dir.path(), dir.path().join("a/loop")).unwrap();

            let walk = scan_root(dir.path(), &Limits::default()).unwrap();
            assert_eq!(names(&walk), ["a/file.txt"]);
        }

        #[test]
        fn file_swapped_for_an_outside_symlink_is_refused_on_read() {
            let outside = tempfile::tempdir().unwrap();
            write(&outside, "secret.txt", b"top secret");
            let dir = tempfile::tempdir().unwrap();
            write(&dir, "a.txt", b"x");
            let limits = Limits::default();
            let walk = scan_root(dir.path(), &limits).unwrap();

            fs::remove_file(dir.path().join("a.txt")).unwrap();
            symlink(outside.path().join("secret.txt"), dir.path().join("a.txt")).unwrap();
            let result = read_file(&walk.files[0], &walk.root, &limits);
            assert!(matches!(result, Err(ReadError::Refused)));
        }
    }
}
