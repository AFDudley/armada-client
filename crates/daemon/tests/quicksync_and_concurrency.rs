//! Live-HTTP tests against the real compiled `armada-daemon` binary
//! (`env!("CARGO_BIN_EXE_armada-daemon")`, never a mocked server) for the
//! two requirements that can only be proven over a real socket:
//!
//! - Requirement 2 (concurrency): a connection that sends its request
//!   slowly, one write at a time, must never block a concurrent connection
//!   from being accepted, read, and answered — only observable with a real
//!   `TcpListener`/`std::thread::spawn` accept loop, not `server::handle`
//!   called directly (that is what `crates/daemon/src/server.rs`'s and
//!   `src/watcher.rs`'s own `#[cfg(test)]` modules already do for the
//!   routing/persistence logic itself).
//! - `/v2/quick-sync/:chainId` + `--static-dir` wired together end to end
//!   through `lib.rs::run`'s real accept loop, the way
//!   `scripts/test.mjs --verify-interface-quicksync` exercises the daemon.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Daemon {
    child: Child,
    base_url: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("quicksync-concurrency");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&db);
    db
}

/// Spawns the real `armada-daemon` binary, reading its real stdout for the
/// `BOUND_ADDR=http://<ip>:<port>` line it announces once bound (same
/// pattern `scripts/test.mjs::spawnStage0Daemon` uses) — never a
/// fixed/guessed port.
fn spawn_daemon(db: &std::path::Path, static_dir: Option<&std::path::Path>) -> Daemon {
    let mut args = vec!["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string()];
    args.push(db.to_string_lossy().into_owned());
    if let Some(dir) = static_dir {
        args.push("--static-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_armada-daemon"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn armada-daemon");
    let stdout = child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read BOUND_ADDR line");
    let base_url = line.trim().strip_prefix("BOUND_ADDR=").expect("BOUND_ADDR line").to_string();
    // Drain the rest of stdout on a detached thread so the daemon never
    // blocks on a full pipe buffer for the remainder of the test.
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
    });
    Daemon { child, base_url }
}

#[test]
fn concurrent_requests_do_not_head_of_line_block() {
    let daemon = spawn_daemon(&scratch_db("concurrency"), None);
    let addr = daemon.base_url.trim_start_matches("http://").to_string();

    // A connection that sends its request line, then waits, then finishes
    // its headers — exercising the real per-connection accept-loop thread
    // for the whole 400ms it sits only partially read.
    let slow_addr = addr.clone();
    let slow = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(&slow_addr).expect("connect slow");
        stream.write_all(b"GET /health HTTP/1.1\r\n").expect("write request line");
        std::thread::sleep(Duration::from_millis(400));
        stream.write_all(b"\r\n").expect("write blank line");
        let mut response_text = String::new();
        stream.read_to_string(&mut response_text).expect("read slow response");
        response_text
    });

    // Give the slow connection time to connect and send its partial request
    // before the fast one starts, so a sequential (pre-fix) accept loop
    // would be stuck reading the slow connection when the fast one arrives.
    std::thread::sleep(Duration::from_millis(100));

    let start = Instant::now();
    let mut fast = TcpStream::connect(&addr).expect("connect fast");
    fast.write_all(b"GET /health HTTP/1.1\r\nContent-Length: 0\r\n\r\n").expect("write fast request");
    let mut fast_response = String::new();
    fast.read_to_string(&mut fast_response).expect("read fast response");
    let fast_elapsed = start.elapsed();

    assert!(fast_response.starts_with("HTTP/1.1 200"), "fast response: {fast_response}");
    assert!(
        fast_elapsed < Duration::from_millis(300),
        "fast request took {fast_elapsed:?} — a thread-per-connection accept loop must answer it \
         well before the slow connection's 400ms completes; this took as long as sequential \
         (head-of-line-blocked) handling would",
    );

    let slow_response = slow.join().expect("slow thread");
    assert!(slow_response.starts_with("HTTP/1.1 200"), "slow response: {slow_response}");
}

#[test]
fn quick_sync_cors_preflight_and_static_dir_spa_work_over_a_live_daemon() {
    let static_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("quicksync-concurrency").join("static-live");
    let _ = std::fs::remove_dir_all(&static_dir);
    std::fs::create_dir_all(&static_dir).expect("create static dir");
    std::fs::write(static_dir.join("index.html"), "<html>live shell</html>").expect("write index.html");

    let daemon = spawn_daemon(&scratch_db("quicksync-live"), Some(&static_dir));
    let base = daemon.base_url.clone();

    // OPTIONS preflight: 204 + full CORS headers, over a real socket.
    let addr = base.trim_start_matches("http://").to_string();
    let mut preflight = TcpStream::connect(&addr).expect("connect preflight");
    preflight.write_all(b"OPTIONS /v2/quick-sync/31337 HTTP/1.1\r\n\r\n").expect("write preflight");
    let mut preflight_text = String::new();
    preflight.read_to_string(&mut preflight_text).expect("read preflight response");
    assert!(preflight_text.starts_with("HTTP/1.1 204 No Content\r\n"), "preflight: {preflight_text}");
    assert!(preflight_text.contains("Access-Control-Allow-Origin: *"));
    assert!(preflight_text.contains("Access-Control-Allow-Headers: Content-Type, Authorization"));

    // Seed one Shield pool event for chain 31337 at block 1 via the
    // existing `/watcher/ingest-block` pipeline, then quick-sync it back.
    let genesis = ureq_post(&base, "/watcher/ingest-block", r#"{"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]}"#);
    assert_eq!(genesis.0, 200, "genesis: {}", genesis.1);
    let block1 = ureq_post(
        &base,
        "/watcher/ingest-block",
        r#"{"block_hash":"0xa","parent_hash":"0xg","block_number":1,"events":[
            {"contract":"ArmadaPool","event_name":"Shield","chain_id":31337,"log_index":0,"data":{"commitment":"0xaa"}}
        ]}"#,
    );
    assert_eq!(block1.0, 200, "block1: {}", block1.1);

    let (status, body) = ureq_get(&base, "/v2/quick-sync/31337");
    assert_eq!(status, 200, "quick-sync: {body}");
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("quick-sync valid json");
    assert_eq!(parsed["schemaVersion"], 1);
    assert_eq!(parsed["shields"].as_array().expect("array").len(), 1);
    assert_eq!(parsed["shields"][0]["commitment"], "0xaa");

    // `--static-dir` SPA fallback for a non-API route.
    let (spa_status, spa_body) = ureq_get(&base, "/wallet/settings");
    assert_eq!(spa_status, 200);
    assert_eq!(spa_body, "<html>live shell</html>");
}

/// Minimal raw-HTTP/1.1 GET over a fresh `TcpStream` — no new dependency,
/// mirroring `src/http.rs`'s own wire format this daemon speaks.
fn ureq_get(base_url: &str, path: &str) -> (u16, String) {
    let addr = base_url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.write_all(format!("GET {path} HTTP/1.1\r\nContent-Length: 0\r\n\r\n").as_bytes()).expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    split_status_and_body(&response)
}

fn ureq_post(base_url: &str, path: &str, body: &str) -> (u16, String) {
    let addr = base_url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    let request =
        format!("POST {path} HTTP/1.1\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}", body.len());
    stream.write_all(request.as_bytes()).expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    split_status_and_body(&response)
}

fn split_status_and_body(response: &str) -> (u16, String) {
    let mut parts = response.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("").to_string();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body)
}
