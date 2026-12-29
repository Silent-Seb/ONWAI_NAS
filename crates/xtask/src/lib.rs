//! Generator and checks for the NAS message model.

pub mod emit;
pub mod model;
pub mod names;
pub mod types;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The repository root.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rustfmt(source: &str) -> std::io::Result<String> {
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024", "--emit", "stdout", "--quiet"])
        .arg("--config-path")
        .arg(root().join("rustfmt.toml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("no stdin"))?;
    let input = source.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output()?;
    writer
        .join()
        .map_err(|_| std::io::Error::other("writer"))??;
    if !output.status.success() {
        return Err(std::io::Error::other("rustfmt failed on generated code"));
    }
    String::from_utf8(output.stdout).map_err(std::io::Error::other)
}

/// Every generated file (path relative to the root, content).
pub fn generate() -> std::io::Result<Vec<(String, String)>> {
    let json = std::fs::read_to_string(root().join("specs/model/messages.json"))?;
    let messages = model::messages(&json).map_err(std::io::Error::other)?;
    let mut files = Vec::new();
    for family in &emit::FAMILIES {
        for (path, source) in emit::family_files(family, &messages) {
            files.push((path, rustfmt(&source)?));
        }
    }
    files.push(("docs/ie-coverage.md".to_string(), emit::coverage(&messages)));
    Ok(files)
}
