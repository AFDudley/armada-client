//! `crates/daemon` — the Stage 0 (S0-2) + Stage 1 (S1-1) imperative shell
//! (docs/process.md Layer 3): a native Linux daemon serving
//! `armada-core-model::step` over plain HTTP/1.1, persisted to SQLite via
//! `rusqlite::Connection` (`store.rs`), plus `routes.rs`'s audited
//! `armada-crypto` backup/`depositBinding` JSON routes. `#![forbid(unsafe_code)]`
//! lives here, in the crate root, matching `crates/core-model`'s own
//! convention (an inner attribute only takes effect at the crate root,
//! never in a submodule).
#![forbid(unsafe_code)]

pub mod channels;
pub mod dto;
pub mod http;
pub mod json;
pub mod relay;
pub mod routes;
pub mod server;
pub mod store;
pub mod transport;
pub mod watcher;

/// Re-exported so sibling `tests/` binaries (which are their own crate,
/// `use armada_daemon::{core_model, dto}`) can reach the pure core's types
/// without a new `[dev-dependencies]` entry — `core-model` is already a
/// normal dependency of this crate (see `Cargo.toml`).
pub use core_model;

use std::net::TcpListener;
use std::path::PathBuf;

/// Parsed `armada-daemon` CLI flags — see `main.rs` for the raw `--flag`
/// grammar. Kept as its own type so `run` never re-parses a `&[String]`.
pub struct Config {
    pub listen: String,
    pub db: PathBuf,
    pub enable_relayer: bool,
}

#[derive(Debug)]
pub struct CliError(pub String);

/// Parse `armada-daemon`'s CLI flags: `--listen <host:port>`, `--db <path>`,
/// and the optional `--enable-relayer` (AC-009: absent means disabled).
pub fn parse_args(args: &[String]) -> Result<Config, CliError> {
    let mut listen: Option<String> = None;
    let mut db: Option<PathBuf> = None;
    let mut enable_relayer = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--listen requires a value".to_string()))?;
                listen = Some(value.clone());
                i += 2;
            }
            "--db" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--db requires a value".to_string()))?;
                db = Some(PathBuf::from(value));
                i += 2;
            }
            "--enable-relayer" => {
                enable_relayer = true;
                i += 1;
            }
            other => return Err(CliError(format!("unknown flag '{other}'"))),
        }
    }

    Ok(Config {
        listen: listen.ok_or_else(|| CliError("--listen is required".to_string()))?,
        db: db.ok_or_else(|| CliError("--db is required".to_string()))?,
        enable_relayer,
    })
}

/// Bind, print `BOUND_ADDR=http://<ip>:<port>` (so a caller that passed
/// port `0` can discover the actual bound port), then serve requests
/// forever, one connection at a time — see `server.rs` for why that is the
/// right amount of concurrency for Stage 0.
pub fn run(config: Config) -> std::io::Result<()> {
    let mut state = server::AppState::open(config.db, config.enable_relayer)
        .map_err(|e| std::io::Error::other(e.0))?;

    let listener = TcpListener::bind(&config.listen)?;
    let local_addr = listener.local_addr()?;
    println!("BOUND_ADDR=http://{}:{}", local_addr.ip(), local_addr.port());
    use std::io::Write as _;
    std::io::stdout().flush()?;

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let request = match http::read_request(&stream) {
            Ok(request) => request,
            Err(_) => continue,
        };
        let response = server::handle(&mut state, &request);
        let _ = http::write_response(&stream, &response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_defaults_enable_relayer_to_false() {
        let config = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert_eq!(config.listen, "127.0.0.1:0");
        assert!(!config.enable_relayer);
    }

    #[test]
    fn parse_args_accepts_enable_relayer_flag() {
        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--enable-relayer".to_string(),
        ])
        .expect("parses");
        assert!(config.enable_relayer);
    }

    #[test]
    fn parse_args_requires_listen_and_db() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string()]).is_err());
    }
}
