//! `mini-claim-verify` -- see the library docs.
//!
//! ```text
//! mini-claim-verify verify  --evidence DIR   (request on stdin, answer on stdout)
//! mini-claim-verify fixture --out DIR        (DEV ONLY: writes genesis, evidence, plan)
//! ```

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn flag(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        return None;
    }
    let value = args.remove(i + 1);
    args.remove(i);
    Some(value)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: mini-claim-verify verify --evidence DIR | fixture --out DIR");
        return ExitCode::from(2);
    }
    let command = args.remove(0);
    match command.as_str() {
        "verify" => {
            let Some(dir) = flag(&mut args, "--evidence").map(PathBuf::from) else {
                eprintln!("--evidence DIR is required");
                return ExitCode::from(2);
            };
            if !args.is_empty() {
                return ExitCode::from(2);
            }
            let (code, out) = mini_claim_verify::run(&dir, &mut std::io::stdin().lock());
            if std::io::stdout().write_all(&out).is_err() {
                return ExitCode::from(2);
            }
            ExitCode::from(code as u8)
        }
        "fixture" => {
            let Some(out) = flag(&mut args, "--out").map(PathBuf::from) else {
                eprintln!("--out DIR is required");
                return ExitCode::from(2);
            };
            if !args.is_empty() {
                return ExitCode::from(2);
            }
            match mini_claim_verify::fixture::write(&out) {
                Ok(()) => {
                    println!("fixture_dir={}", out.display());
                    println!("fixture_note=DEV ONLY: random keys, no real value");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("unknown command {other:?}");
            ExitCode::from(2)
        }
    }
}
