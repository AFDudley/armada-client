//! Phase 2 `MessageTransport` seam (docs/process.md Layer 3): a
//! protocol-clean trait for sending/subscribing over Armada content
//! topics, with an in-memory multi-peer router (`InMemoryRouter`) as the
//! Stage 2 transport, and an HTTP/Waku-shaped peer transport adapter
//! (`HttpPeerTransport`) in the exact shape this crate's own HTTP routes
//! expose (`POST /transport/send`, `GET /transport/messages?topic=`).
//! Swapping the router for a real Waku light-node REST client later
//! changes zero call sites — only which `MessageTransport` impl
//! `AppState` holds — because every transport implements the identical
//! two operations below.
//!
//! `HttpPeerTransport` is a minimal hand-rolled HTTP/1.1 client over
//! `std::net::TcpStream`, matching `http.rs`'s own "no crate, no
//! keep-alive" server (`crates/daemon` stays hermetic — no new
//! crates.io dependency for an HTTP client).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;

use serde::{Deserialize, Serialize};

/// A single message stored by a `MessageTransport` under its content
/// topic, with a per-topic monotonic sequence number so a subscriber can
/// observe delivery order even across repeated polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub struct TransportError(pub String);

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for TransportError {}

/// Protocol-clean seam over Armada content topics (e.g.
/// `/armada/1/<channel>/proto`) — every transport implements the
/// identical `send`/`messages` pair, so a caller never knows (or needs
/// to know) whether it is talking to the in-memory router or a real
/// peer.
pub trait MessageTransport {
    /// Publishes `payload` under `topic`, returning the message's
    /// per-topic sequence number.
    fn send(&mut self, topic: &str, payload: Vec<u8>) -> Result<u64, TransportError>;

    /// Every message ever published under `topic`, oldest first.
    fn messages(&self, topic: &str) -> Result<Vec<StoredMessage>, TransportError>;
}

/// In-memory multi-peer router: every topic is its own append-only log.
/// This is Stage 2's single-node transport — every "peer" sharing this
/// same `AppState` process observes the identical log; `HttpPeerTransport`
/// below is what a real multi-process/multi-peer deployment swaps in
/// without touching a single call site.
#[derive(Debug, Default)]
pub struct InMemoryRouter {
    topics: HashMap<String, Vec<Vec<u8>>>,
}

impl MessageTransport for InMemoryRouter {
    fn send(&mut self, topic: &str, payload: Vec<u8>) -> Result<u64, TransportError> {
        let log = self.topics.entry(topic.to_string()).or_default();
        let seq = log.len() as u64;
        log.push(payload);
        Ok(seq)
    }

    fn messages(&self, topic: &str) -> Result<Vec<StoredMessage>, TransportError> {
        Ok(match self.topics.get(topic) {
            Some(log) => log
                .iter()
                .enumerate()
                .map(|(i, payload)| StoredMessage { seq: i as u64, payload: payload.clone() })
                .collect(),
            None => Vec::new(),
        })
    }
}

#[derive(Serialize)]
struct SendWire<'a> {
    topic: &'a str,
    payload_hex: String,
}

#[derive(Deserialize)]
struct MessagesWire {
    messages: Vec<MessageWire>,
}

#[derive(Deserialize)]
struct MessageWire {
    seq: u64,
    payload_hex: String,
}

/// HTTP/Waku-shaped peer transport: speaks the exact
/// `POST /transport/send` / `GET /transport/messages?topic=` shape this
/// crate's own HTTP routes expose, so a peer `armada-daemon` is itself a
/// valid `MessageTransport` target — the shape a real Waku REST
/// light-node presents differs only in path, never in this trait's two
/// operations.
pub struct HttpPeerTransport {
    peer_addr: String,
}

impl HttpPeerTransport {
    /// `peer_addr` is a bare `host:port` (no scheme) — the daemon's own
    /// `BOUND_ADDR` announcement minus its `http://` prefix.
    pub fn new(peer_addr: impl Into<String>) -> Self {
        Self { peer_addr: peer_addr.into() }
    }

    fn request(&self, method: &str, path_and_query: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let mut stream = TcpStream::connect(&self.peer_addr)
            .map_err(|e| TransportError(format!("connect {}: {e}", self.peer_addr)))?;
        let head = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.peer_addr,
            body.len()
        );
        stream.write_all(head.as_bytes()).map_err(|e| TransportError(format!("write head: {e}")))?;
        stream.write_all(body).map_err(|e| TransportError(format!("write body: {e}")))?;

        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|e| TransportError(format!("read: {e}")))?;
        let header_end = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| TransportError("malformed HTTP response: no header terminator".to_string()))?;
        let header_text = core::str::from_utf8(&response[..header_end])
            .map_err(|_| TransportError("malformed HTTP response: non-UTF-8 header".to_string()))?;
        let status: u16 = header_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| TransportError("malformed HTTP response: no status line".to_string()))?;
        Ok((status, response[header_end + 4..].to_vec()))
    }
}

impl MessageTransport for HttpPeerTransport {
    fn send(&mut self, topic: &str, payload: Vec<u8>) -> Result<u64, TransportError> {
        let body = serde_json::to_vec(&SendWire { topic, payload_hex: armada_crypto::hex::encode(&payload) })
            .map_err(|e| TransportError(format!("encode request: {e}")))?;
        let (status, response_body) = self.request("POST", "/transport/send", &body)?;
        if status != 200 {
            return Err(TransportError(format!("peer rejected send with HTTP {status}")));
        }
        #[derive(Deserialize)]
        struct SendResponseWire {
            seq: u64,
        }
        let parsed: SendResponseWire =
            serde_json::from_slice(&response_body).map_err(|e| TransportError(format!("decode response: {e}")))?;
        Ok(parsed.seq)
    }

    fn messages(&self, topic: &str) -> Result<Vec<StoredMessage>, TransportError> {
        let (status, body) = self.request("GET", &format!("/transport/messages?topic={topic}"), &[])?;
        if status != 200 {
            return Err(TransportError(format!("peer rejected messages with HTTP {status}")));
        }
        let parsed: MessagesWire =
            serde_json::from_slice(&body).map_err(|e| TransportError(format!("decode response: {e}")))?;
        parsed
            .messages
            .into_iter()
            .map(|m| {
                armada_crypto::hex::decode(&m.payload_hex)
                    .map(|payload| StoredMessage { seq: m.seq, payload })
                    .map_err(|e| TransportError(format!("decode payload_hex: {e}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn in_memory_router_sends_and_subscribes_in_order() {
        let mut router = InMemoryRouter::default();
        assert_eq!(router.send("topic-a", vec![1]).unwrap(), 0);
        assert_eq!(router.send("topic-a", vec![2]).unwrap(), 1);
        router.send("topic-b", vec![9]).unwrap();

        let a = router.messages("topic-a").unwrap();
        assert_eq!(a, vec![
            StoredMessage { seq: 0, payload: vec![1] },
            StoredMessage { seq: 1, payload: vec![2] },
        ]);

        assert_eq!(router.messages("unknown-topic").unwrap(), Vec::new());
    }

    /// A tiny single-shot HTTP/1.1 server speaking exactly the daemon's own
    /// `/transport/send` + `/transport/messages` wire shape, standing in
    /// for a real peer `armada-daemon` so `HttpPeerTransport`'s client-side
    /// request/response parsing is exercised against a real socket — no
    /// mocked transport, a real `TcpListener`.
    fn spawn_fake_peer(responses: Vec<(u16, &'static str)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr").to_string();
        thread::spawn(move || {
            for (status, body) in responses {
                let (stream, _) = listener.accept().expect("accept");
                // Fully consume the request with the daemon's own HTTP
                // parser before responding and dropping the stream — a
                // bare one-shot `read()` can leave unread bytes in the
                // kernel's receive buffer, which turns the subsequent
                // close into a TCP RST (`ECONNRESET`) instead of a clean
                // FIN under load.
                let _ = crate::http::read_request(&stream);
                let reason = if status == 200 { "OK" } else { "Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = (&stream).write_all(response.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn http_peer_transport_round_trips_against_a_real_socket() {
        let addr = spawn_fake_peer(vec![
            (200, r#"{"seq":0}"#),
            (200, r#"{"messages":[{"seq":0,"payload_hex":"68656c6c6f"}]}"#),
        ]);
        let mut peer = HttpPeerTransport::new(addr);
        let seq = peer.send("stage2-topic", b"hello".to_vec()).expect("send");
        assert_eq!(seq, 0);
        let messages = peer.messages("stage2-topic").expect("messages");
        assert_eq!(messages, vec![StoredMessage { seq: 0, payload: b"hello".to_vec() }]);
    }

    #[test]
    fn http_peer_transport_reports_a_non_200_peer_response() {
        let addr = spawn_fake_peer(vec![(400, r#"{"error":"bad_request"}"#)]);
        let mut peer = HttpPeerTransport::new(addr);
        assert!(peer.send("topic", b"x".to_vec()).is_err());
    }
}
