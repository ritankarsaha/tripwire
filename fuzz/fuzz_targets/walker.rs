#![no_main]

use std::fs;
use std::path::Path;
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tripwire_ingest::{Limits, read_file, scan_root};

const SEGMENTS: &[&str] = &[
    "a",
    "b",
    ".vscode",
    "tasks.json",
    "package.json",
    ".git",
    "hooks",
    "config",
    "pre-commit",
    "node_modules",
    ".husky",
    "x y",
    "\u{202e}rtl",
    "deep",
];
const LINK_TARGETS: &[&str] = &[
    "../outside",
    "../outside/secret.txt",
    "/",
    ".",
    "..",
    "a",
    "a/b",
    "loop",
    "../root",
    "missing",
];
const MARKER: &str = "OUTSIDE-MARKER";

#[derive(Arbitrary, Debug)]
enum Entry {
    File { path: Vec<u8>, content: Vec<u8> },
    Dir { path: Vec<u8> },
    Link { path: Vec<u8>, target: u8 },
}

fn rel_path(picks: &[u8]) -> String {
    let parts: Vec<&str> = picks
        .iter()
        .take(6)
        .map(|b| SEGMENTS[usize::from(*b) % SEGMENTS.len()])
        .collect();
    parts.join("/")
}

fuzz_target!(|entries: Vec<Entry>| {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&root).expect("root");
    fs::create_dir_all(&outside).expect("outside");
    fs::write(outside.join("secret.txt"), MARKER).expect("secret");

    for entry in entries.iter().take(64) {
        match entry {
            Entry::Dir { path } => {
                let _ = fs::create_dir_all(root.join(rel_path(path)));
            }
            Entry::File { path, content } => {
                let target = root.join(rel_path(path));
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(target, content);
            }
            #[cfg(unix)]
            Entry::Link { path, target } => {
                let link = root.join(rel_path(path));
                if let Some(parent) = link.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let dest = LINK_TARGETS[usize::from(*target) % LINK_TARGETS.len()];
                let dest = match dest {
                    "../outside" | "../outside/secret.txt" | "../root" | "/" => {
                        // Point at the real sibling directories so escapes are reachable.
                        let abs = tmp.path().join(dest.trim_start_matches("../"));
                        if dest == "/" {
                            Path::new("/").to_path_buf()
                        } else {
                            abs
                        }
                    }
                    other => Path::new(other).to_path_buf(),
                };
                let _ = std::os::unix::fs::symlink(dest, link);
            }
            #[cfg(not(unix))]
            Entry::Link { .. } => {}
        }
    }

    let limits = Limits {
        max_files: 256,
        max_depth: 8,
        max_file_bytes: 4096,
        time_budget: Duration::from_secs(5),
        ..Limits::default()
    };
    let Ok(walk) = scan_root(&root, &limits) else {
        return;
    };
    let canon_root = root.canonicalize().expect("root exists");
    for file in &walk.files {
        let real = file.abs.canonicalize().expect("listed file exists");
        assert!(real.starts_with(&canon_root), "escaped root: {}", file.rel);
        if let Ok(content) = read_file(file, &root, &limits) {
            let text = String::from_utf8_lossy(&content.bytes);
            assert!(
                !text.contains(MARKER),
                "read outside the root: {}",
                file.rel
            );
        }
    }
});
