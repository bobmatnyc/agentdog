//! Loopback probes for local model runtimes: Ollama and llama-server.
//!
//! Why: #32. A local runtime shows which models are on the machine, but it keeps no usage
//! history, so its counts are unknown. The probe must never leave the host.
//! What: `get` sends one HTTP/1.0 GET to the literal address 127.0.0.1 (no name lookup)
//! with short timeouts and a 1 MiB cap; `ollama` and `llama_server` turn the answers
//! into a status and a model list. A refused connection is `absent`, not an error.
//! Test: the unit tests below and the mock runtimes in `tests/models.rs`.
// #32: no HTTP crate; std::net only, loopback only.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::clean;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RESPONSE: usize = 1024 * 1024;

/// What one GET produced.
#[derive(Debug, PartialEq, Eq)]
enum Fetch {
    /// Nothing listening.
    Refused,
    /// Connected but no complete answer in time.
    Timeout,
    /// Not a parseable HTTP response, or over the size cap.
    Bad,
    /// Status code and decoded body.
    Ok(u16, Vec<u8>),
}

/// One runtime's probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    pub source: &'static str,
    pub port: u16,
    /// `running`, `absent`, `unresponsive` or `unrecognized`.
    pub status: &'static str,
    /// Model name and `loaded` or `installed`.
    pub models: Vec<(String, &'static str)>,
}

/// GET `path` from 127.0.0.1:`port`. The address is a literal: no DNS, no proxy.
fn get(port: u16, path: &str) -> Fetch {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    debug_assert!(addr.ip().is_loopback());
    let mut s = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            return Fetch::Timeout;
        }
        Err(_) => return Fetch::Refused,
    };
    if s.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || s.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return Fetch::Bad;
    }
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nUser-Agent: agentdog\r\nConnection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_err() {
        return Fetch::Bad;
    }
    let start = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if start.elapsed() > TOTAL_TIMEOUT {
            return Fetch::Timeout;
        }
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE {
                    return Fetch::Bad;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Fetch::Timeout;
            }
            Err(_) => break,
        }
    }
    parse_response(&raw)
}

/// Splits an HTTP/1.x response into status and body, decoding a chunked body.
fn parse_response(raw: &[u8]) -> Fetch {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Fetch::Bad;
    };
    let Ok(head) = std::str::from_utf8(&raw[..split]) else {
        return Fetch::Bad;
    };
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|l| {
        let mut p = l.split(' ');
        p.next().filter(|v| v.starts_with("HTTP/1."))?;
        p.next()?.parse::<u16>().ok()
    });
    let Some(status) = status else {
        return Fetch::Bad;
    };
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let body = &raw[split + 4..];
    if !chunked {
        return Fetch::Ok(status, body.to_vec());
    }
    match dechunk(body) {
        Some(b) => Fetch::Ok(status, b),
        None => Fetch::Bad,
    }
}

fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = body.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&body[..eol]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        body = &body[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(body.get(..size)?);
        body = body.get(size + 2..)?;
    }
}

/// Model names under `key` in a JSON array of objects, by the first present `fields`.
fn names(body: &[u8], key: &str, fields: &[&str]) -> Option<Vec<String>> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let rows = v[key].as_array()?;
    Some(
        rows.iter()
            .filter_map(|r| fields.iter().find_map(|f| r[*f].as_str()))
            .filter(|s| !s.is_empty())
            .map(clean)
            .collect(),
    )
}

fn absent_or(source: &'static str, port: u16, f: &Fetch) -> Option<Runtime> {
    let status = match f {
        Fetch::Refused => "absent",
        Fetch::Timeout => "unresponsive",
        _ => return None,
    };
    Some(Runtime {
        source,
        port,
        status,
        models: Vec::new(),
    })
}

fn unrecognized(source: &'static str, port: u16) -> Runtime {
    Runtime {
        source,
        port,
        status: "unrecognized",
        models: Vec::new(),
    }
}

/// Ollama: `/api/ps` for loaded models, `/api/tags` for the installed rest.
pub fn ollama(port: u16) -> Runtime {
    let ps = get(port, "/api/ps");
    if let Some(r) = absent_or("ollama", port, &ps) {
        return r;
    }
    let loaded = match &ps {
        Fetch::Ok(200, body) => names(body, "models", &["name", "model"]),
        _ => None,
    };
    let Some(loaded) = loaded else {
        return unrecognized("ollama", port);
    };
    let mut models: Vec<(String, &'static str)> =
        loaded.iter().map(|m| (m.clone(), "loaded")).collect();
    if let Fetch::Ok(200, body) = get(port, "/api/tags") {
        for m in names(&body, "models", &["name", "model"]).unwrap_or_default() {
            if !loaded.contains(&m) {
                models.push((m, "installed"));
            }
        }
    }
    models.sort();
    models.dedup();
    Runtime {
        source: "ollama",
        port,
        status: "running",
        models,
    }
}

/// llama-server: `/v1/models`, falling back to `/props`; both name the loaded model.
pub fn llama_server(port: u16) -> Runtime {
    let first = get(port, "/v1/models");
    if let Some(r) = absent_or("llama-server", port, &first) {
        return r;
    }
    let mut loaded = match &first {
        Fetch::Ok(200, body) => names(body, "data", &["id"])
            .filter(|n| !n.is_empty())
            .or_else(|| names(body, "models", &["name", "model"])),
        _ => None,
    };
    if loaded.as_ref().is_none_or(Vec::is_empty) {
        if let Fetch::Ok(200, body) = get(port, "/props") {
            loaded = props_model(&body).map(|m| vec![m]);
        }
    }
    match loaded.filter(|n| !n.is_empty()) {
        Some(mut names) => {
            names.sort();
            names.dedup();
            Runtime {
                source: "llama-server",
                port,
                status: "running",
                models: names.into_iter().map(|m| (m, "loaded")).collect(),
            }
        }
        None => unrecognized("llama-server", port),
    }
}

/// The model file's base name from `/props`, never its directory.
fn props_model(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let path = v["model_path"].as_str().filter(|s| !s.is_empty())?;
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    Some(clean(base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_response_handles_length_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(plain), Fetch::Ok(200, b"{\"a\":1}".to_vec()));
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n";
        assert_eq!(
            parse_response(chunked),
            Fetch::Ok(200, b"{\"a\":1}".to_vec())
        );
        assert_eq!(parse_response(b"garbage"), Fetch::Bad);
        assert_eq!(parse_response(b"SSH-2.0\r\n\r\n"), Fetch::Bad);
        let bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        assert_eq!(parse_response(bad_chunk), Fetch::Bad);
    }

    #[test]
    fn props_model_keeps_only_the_file_name() {
        let body = br#"{"model_path":"/Users/x/models/qwen2.5-7b.gguf"}"#;
        assert_eq!(props_model(body).as_deref(), Some("qwen2.5-7b.gguf"));
        assert_eq!(props_model(b"{}"), None);
    }

    /// A loopback port held by the client end of an open connection, with no listener.
    /// The kernel assigns the port to no other socket while the returned sockets live,
    /// and a new connect to it gets an RST on Linux and macOS alike.
    // #55: a dropped listener's port is not reliably free. A child that another test
    // spawns at that moment holds a copy of the listener until its exec, so the probe
    // connects, then reads the RST of that close. A bound socket that never listens
    // refuses on Linux but times out on macOS, so the port comes from a client socket.
    fn unlistened_port() -> (std::net::TcpListener, std::net::TcpStream, u16) {
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let port = client.local_addr().unwrap().port();
        assert_ne!(port, server.local_addr().unwrap().port());
        (server, client, port)
    }

    /// A reserved loopback port with nothing listening: absent, not an error.
    #[test]
    fn nothing_listening_is_absent() {
        let (_server, _client, port) = unlistened_port();
        assert_eq!(ollama(port).status, "absent");
        assert_eq!(llama_server(port).status, "absent");
    }
}
