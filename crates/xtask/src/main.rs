//! `cargo xtask gen` writes the generated code; `cargo xtask check` fails if a committed file differs from it.

use std::process::ExitCode;

fn run(command: &str) -> std::io::Result<bool> {
    let files = xtask::generate()?;
    let mut current = true;
    for (path, source) in files {
        let target = xtask::root().join(&path);
        match command {
            "gen" => {
                if let Some(dir) = target.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&target, source)?;
            }
            _ => {
                if std::fs::read_to_string(&target).ok().as_deref() != Some(source.as_str()) {
                    eprintln!("{path} is out of date: run `cargo xtask gen`");
                    current = false;
                }
            }
        }
    }
    Ok(current)
}

fn main() -> ExitCode {
    let command = std::env::args().nth(1).unwrap_or_default();
    if command != "gen" && command != "check" {
        eprintln!("usage: cargo xtask gen | check");
        return ExitCode::from(2);
    }
    match run(&command) {
        Ok(true) => {
            if command == "check" {
                println!("generated code is up to date");
            }
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
