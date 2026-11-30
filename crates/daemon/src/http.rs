//! A minimal HTTP/1.1 request reader and response writer over plain
//! `std::net::TcpStream` — no crate, no keep-alive: every response carries
//! `Connection: close` and the daemon closes the socket immediately after,
//! so there is exactly one request/response cycle per accepted connection.
//! That keeps the transport adapter thin, per docs/process.md's "imperative
//! shells ... thin, nothing else" — the one piece of real logic (routing,
//! `core_model::step` dispatch, persistence) lives in `server.rs`, not here.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct HttpError(pub String);

/// Read one HTTP/1.1 request off `stream`: the request line, headers up to
/// the blank line, then exactly `Content-Length` body bytes (0 if absent).
pub fn read_request(stream: &TcpStream) -> Result<Request, HttpError> {
    let mut reader = BufReader::new(stream);

    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| HttpError(format!("read request line: {e}")))?;
    let mut parts = request_line.trim_end().split(' ');
    let method = parts.next().ok_or_else(|| HttpError("empty request line".to_string()))?.to_string();
    let full_path = parts.next().ok_or_else(|| HttpError("missing request path".to_string()))?.to_string();
    // Strip any query string — no route here needs one except `/v1/logs`,
    // which reads `request.query` instead; routing itself still matches
    // only the query-stripped `path`.
    let mut path_parts = full_path.splitn(2, '?');
    let path = path_parts.next().unwrap_or("").to_string();
    let query = path_parts.next().unwrap_or("").to_string();

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| HttpError(format!("read header line: {e}")))?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| HttpError(format!("read body: {e}")))?;
    }

    Ok(Request { method, path, query, body })
}

pub struct Response {
    pub status: u16,
    pub reason: &'static str,
    pub body: String,
}

impl Response {
    pub fn json(status: u16, body: String) -> Response {
        Response { status, reason: reason_phrase(status), body }
    }

    pub fn no_content() -> Response {
        Response { status: 204, reason: "No Content", body: String::new() }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

/// Write `response` to `stream` with CORS headers permissive enough for a
/// browser page served from any origin to call the daemon directly (the
/// Stage 0 browser client has no separate API-gateway origin to reflect).
pub fn write_response(mut stream: &TcpStream, response: &Response) -> std::io::Result<()> {
    let body_bytes = response.body.as_bytes();
    write!(
        stream,
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Connection: close\r\n\r\n",
        response.status,
        response.reason,
        body_bytes.len(),
    )?;
    stream.write_all(body_bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A real loopback TCP round trip (no mock): a request is written to a
    /// real socket, `read_request` parses it off a real `TcpStream`, and
    /// `write_response` writes back over the same real connection — proving
    /// the transport adapter itself, not a stand-in for it.
    #[test]
    fn real_tcp_round_trip_reads_request_and_writes_cors_response() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let client = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).expect("connect");
            client
                .write_all(b"POST /action HTTP/1.1\r\nContent-Length: 12\r\n\r\n{\"type\":\"x\"}")
                .expect("write request");
            let mut response_text = String::new();
            client.read_to_string(&mut response_text).expect("read response");
            response_text
        });

        let (server_stream, _) = listener.accept().expect("accept");
        let request = read_request(&server_stream).expect("read_request");
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/action");
        assert_eq!(request.body, b"{\"type\":\"x\"}");
        write_response(&server_stream, &Response::json(200, "{\"ok\":true}".to_string()))
            .expect("write_response");
        drop(server_stream);

        let response_text = client.join().expect("client thread");
        assert!(response_text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response_text.contains("Access-Control-Allow-Origin: *"));
        assert!(response_text.contains("Connection: close"));
        assert!(response_text.ends_with("{\"ok\":true}"));
    }
}
