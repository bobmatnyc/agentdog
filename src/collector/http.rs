//! The loopback listener: `GET` only, one answer per connection.
//!
//! Why: every user and every web page of this host can reach a loopback port. A page can
//! point its own name at 127.0.0.1 (DNS rebinding), and a client can send nothing at all.
//! What: a request must name a loopback host. Its head is at most 8 KiB. Each connection
//! has its own short-lived thread, at most `CLIENTS` at a time, and `LIMIT` in all for
//! reading and as much for writing. No thread is waited for at the end.
//! Test: `src/collector/tests/http.rs`, `tests/collect.rs`.
// See #97

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const HEAD: usize = 8 * 1024;
const CLIENTS: usize = 8;
const LIMIT: Duration = Duration::from_secs(2);

pub const JSON: &str = "application/json";
pub const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub code: u16,
    pub kind: &'static str,
    pub body: String,
}

impl Answer {
    pub fn error(code: u16, reason: &str) -> Answer {
        Answer {
            code,
            kind: JSON,
            body: format!("{{\"error\":\"{reason}\"}}"),
        }
    }
}

/// What each path answers; `None` for a path that is not known.
pub type Pages = dyn Fn(&str) -> Option<Answer> + Send + Sync;

/// Binds `127.0.0.1:port`. A port in use is an error; no other one is tried.
pub fn bind(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

/// Accepts connections until the process ends.
pub fn serve(listener: &TcpListener, pages: &Arc<Pages>) {
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((stream, _)) = listener.accept() else {
            // Out of descriptors, for one: do not spin.
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        if busy.fetch_add(1, Ordering::SeqCst) >= CLIENTS {
            busy.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let guard = Busy(Arc::clone(&busy));
        let pages = Arc::clone(pages);
        // When no thread can be made, the closure is dropped, and with it the connection.
        let _ = std::thread::Builder::new()
            .name("collect-http".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                let _guard = guard;
                let _ = client(stream, &*pages);
            });
    }
}

struct Busy(Arc<AtomicUsize>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn client(mut stream: TcpStream, pages: &Pages) -> std::io::Result<()> {
    let answer = match head(&mut stream)? {
        Some(head) => answer(&head, pages),
        None => Answer::error(431, "request_too_large"),
    };
    send(&mut stream, &answer)
}

/// The time left until `end`; an error when there is none.
fn left(end: Instant) -> std::io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

/// Reads up to the empty line; `None` when the head is too long.
fn head(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let end = Instant::now() + LIMIT;
    let mut buf = Vec::with_capacity(1024);
    let mut part = [0u8; 1024];
    loop {
        // One limit for the whole head: a client that sends a byte a second gets no more.
        stream.set_read_timeout(Some(left(end)?))?;
        let n = stream.read(&mut part)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&part[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(at);
            return Ok((at <= HEAD).then_some(buf));
        }
        if buf.len() > HEAD {
            return Ok(None);
        }
    }
}

/// `localhost`, `127.x.x.x` or `[::1]`, each with or without a port.
fn loopback(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((name, port)) if port.is_empty() || port.starts_with(':') => name,
            _ => return false,
        },
        None => host.split_once(':').map_or(host, |(name, _)| name),
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The answer to one request head.
pub fn answer(head: &[u8], pages: &Pages) -> Answer {
    let bad = || Answer::error(400, "bad_request");
    let Ok(text) = std::str::from_utf8(head) else {
        return bad();
    };
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return bad();
    };
    if !version.starts_with("HTTP/1.") {
        return bad();
    }
    let mut hosts = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim());
    // A missing Host and a second one are refused like a wrong one.
    match (hosts.next(), hosts.next()) {
        (Some(h), None) if loopback(h) => {}
        _ => return Answer::error(403, "host_not_loopback"),
    }
    if method != "GET" {
        return Answer::error(405, "method_not_allowed");
    }
    let path = target.split('?').next().unwrap_or("");
    pages(path).unwrap_or_else(|| Answer::error(404, "not_found"))
}

fn send(stream: &mut TcpStream, a: &Answer) -> std::io::Result<()> {
    let reason = match a.code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        _ => "Service Unavailable",
    };
    let allow = if a.code == 405 { "Allow: GET\r\n" } else { "" };
    let mut all = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{allow}\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        a.code,
        a.kind,
        a.body.len()
    );
    all.push_str(&a.body);
    let end = Instant::now() + LIMIT;
    let mut rest = all.as_bytes();
    while !rest.is_empty() {
        stream.set_write_timeout(Some(left(end)?))?;
        let n = stream.write(rest)?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        rest = &rest[n..];
    }
    // With unread input, closing would send a reset, and the client could lose the
    // answer. Say that nothing follows, then drop a little of what still comes.
    stream.shutdown(std::net::Shutdown::Write)?;
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut sink = [0u8; 1024];
    while Instant::now() < end {
        match stream.read(&mut sink) {
            Ok(n) if n > 0 => {}
            _ => break,
        }
    }
    Ok(())
}
