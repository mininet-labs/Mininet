//! `mininet-credit-inspect`: reads one credit delivery envelope from stdin and
//! prints ONE line of JSON. Exit 0 when it inspected the object (even if the
//! verdict is a typed refusal); nonzero only for a usage or I/O error.
//! See the library docs for what it does and does not say.

use std::io::{Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match mini_credit_inspect::parse_args(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mininet-credit-inspect: {e}");
            std::process::exit(2);
        }
    };
    let mut bytes = Vec::new();
    let read = std::io::stdin()
        .lock()
        .take(mini_credit_inspect::MAX_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    if let Err(e) = read {
        eprintln!("mininet-credit-inspect: cannot read stdin: {e}");
        std::process::exit(3);
    }
    if bytes.len() > mini_credit_inspect::MAX_STDIN_BYTES {
        eprintln!(
            "mininet-credit-inspect: the object is larger than {} bytes; refused",
            mini_credit_inspect::MAX_STDIN_BYTES
        );
        std::process::exit(3);
    }
    let now_ms = parsed.now_ms.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    });
    let line = mini_credit_inspect::inspect(&parsed.mode, &bytes, now_ms);
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{line}").and_then(|_| out.flush()).is_err() {
        std::process::exit(3);
    }
}
