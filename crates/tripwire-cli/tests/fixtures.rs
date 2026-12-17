#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn copy_fixture(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = if name == "dot-git" {
            ".git".into()
        } else {
            name
        };
        let dest = to.join(name);
        if entry.file_type().unwrap().is_dir() {
            copy_fixture(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn scan_fixture(rel: &str, extra: &[&str]) -> (i32, String) {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("repo");
    copy_fixture(&repo_root().join(rel), &target);
    let out = Command::new(env!("CARGO_BIN_EXE_tripwire"))
        .arg("scan")
        .arg(&target)
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn fixture_dirs(group: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(repo_root().join("fixtures").join(group))
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .map(|e| format!("fixtures/{group}/{}", e.file_name().to_string_lossy()))
        .collect();
    names.sort();
    names
}

#[test]
fn every_fixture_has_its_expected_findings() {
    let mut matrix = String::new();
    for rel in fixture_dirs("malicious")
        .into_iter()
        .chain(fixture_dirs("benign"))
    {
        let (code, stdout) = scan_fixture(&rel, &["--json"]);
        let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let _ = writeln!(matrix, "{rel}  exit={code}  {}", json["verdict"]);
        for f in json["findings"].as_array().unwrap() {
            let line = f["line"]
                .as_u64()
                .map_or(String::new(), |l| format!(":{l}"));
            let _ = writeln!(
                matrix,
                "    {} [{}] {}{line}",
                f["rule_id"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
                f["file"].as_str().unwrap()
            );
        }
        assert_eq!(json["warnings"].as_array().unwrap().len(), 0, "{rel}");
    }
    insta::assert_snapshot!(matrix);
}

#[test]
fn benign_fixtures_never_raise_a_finding() {
    for rel in fixture_dirs("benign") {
        let (code, stdout) = scan_fixture(&rel, &["--json"]);
        let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(code, 0, "{rel}");
        assert!(json["findings"].as_array().unwrap().is_empty(), "{rel}");
    }
}

#[test]
fn text_output_snapshot() {
    let (_, stdout) = scan_fixture("fixtures/malicious/vscode-folderopen-task", &[]);
    insta::assert_snapshot!(stdout);
}

#[test]
fn json_output_snapshot() {
    let (_, stdout) = scan_fixture("fixtures/malicious/npm-postinstall-script", &["--json"]);
    let mut json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    json["version"] = "[version]".into();
    insta::assert_snapshot!(serde_json::to_string_pretty(&json).unwrap());
}
