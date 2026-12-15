#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

use tripwire_core::CLEAN_FOOTER;

fn tripwire(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tripwire"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn empty_directory_is_clean_with_footer() {
    let dir = tempfile::tempdir().unwrap();
    let out = tripwire(&["scan".as_ref(), dir.path().as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.starts_with("Verdict: CLEAN"), "stdout: {stdout}");
    assert!(stdout.contains(CLEAN_FOOTER), "stdout: {stdout}");
}

#[test]
fn clean_output_never_claims_safety_unqualified() {
    let dir = tempfile::tempdir().unwrap();
    let out = tripwire(&["scan".as_ref(), dir.path().as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

    // The only mention of "safe" is inside the "not a statement" footer.
    assert_eq!(stdout.matches("safe").count(), 1);
    assert!(stdout.contains("not a statement that this repository is safe"));
}

#[test]
fn missing_path_fails_with_exit_one_not_clean() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let out = tripwire(&["scan".as_ref(), missing.as_os_str()]);

    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("CLEAN"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("scan failed"));
}

#[test]
fn file_instead_of_directory_fails_with_exit_one() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.txt");
    std::fs::write(&file, b"x").unwrap();
    let out = tripwire(&["scan".as_ref(), file.as_os_str()]);

    assert_eq!(out.status.code(), Some(1));
}
