//! `mininet-journey`: start the local journey service and print its single-use
//! launch link. Home: `--home PATH`, else `MININET_JOURNEY_HOME`, else
//! `~/.mininet-journey`. Offline only; not anonymous.

use std::io::Write;
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut home: Option<PathBuf> = None;
    let mut port: u16 = 0;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--home" => home = args.next().map(PathBuf::from),
            "--port" => port = args.next().and_then(|p| p.parse().ok()).unwrap_or(0),
            "--help" | "-h" => {
                println!("usage: mininet-journey [--home PATH] [--port N]\n\nStarts the local identity-journey service on a loopback port and prints a single-use link to open in your browser.\nThis profile signs with your identity root and is NOT anonymous. Offline only (file Import/Export); no Tor, no relay.");
                return;
            }
            other => {
                eprintln!("unknown argument {other:?}; try --help");
                std::process::exit(2);
            }
        }
    }
    let home = home
        .or_else(|| std::env::var_os("MININET_JOURNEY_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".mininet-journey")))
        .unwrap_or_else(|| {
            eprintln!("no home: set MININET_JOURNEY_HOME or pass --home");
            std::process::exit(2);
        });
    let running = match mini_journey_service::Running::start(&home, port) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mininet-journey: {e}");
            std::process::exit(1);
        }
    };
    let Some(url) = running.launch_url() else {
        eprintln!("mininet-journey: could not mint a launch link");
        std::process::exit(1);
    };
    println!("Identity journeys (identity root; NOT anonymous; offline file Import/Export only).");
    println!("Open this single-use link in your browser (valid for two minutes):");
    println!("{url}");
    let _ = std::io::stdout().flush();
    running.wait();
}
