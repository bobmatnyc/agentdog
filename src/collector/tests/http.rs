//! Requests to a real loopback listener. See #97

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::super::http::{Answer, JSON, Pages, answer, bind, serve};

fn page(path: &str) -> Option<Answer> {
    (path == "/v1/sample").then(|| Answer {
        code: 200,
        kind: JSON,
        body: "{}".to_string(),
    })
}

fn start() -> SocketAddr {
    let listener = bind(0).unwrap();
    let at = listener.local_addr().unwrap();
    let pages: Arc<Pages> = Arc::new(page);
    std::thread::spawn(move || serve(&listener, &pages));
    at
}

fn ask(at: SocketAddr, text: &[u8]) -> String {
    let mut s = TcpStream::connect(at).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // The server may answer and close before all of a long request is written.
    let _ = s.write_all(text);
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn code(head: &str) -> u16 {
    answer(head.as_bytes(), &page).code
}

#[test]
fn only_a_get_that_names_a_loopback_host_is_answered() {
    for host in [
        "localhost",
        "127.0.0.1:18463",
        "[::1]:18463",
        "LOCALHOST:1",
        "127.9.9.9",
    ] {
        assert_eq!(
            code(&format!("GET /v1/sample HTTP/1.1\r\nHost: {host}")),
            200,
            "{host}"
        );
    }
    for host in [
        "attacker.example",
        "localhost.attacker.example",
        "127.0.0.1.attacker.example:18463",
        "10.0.0.1",
        "[::1",
        "[::1]x",
        "",
    ] {
        assert_eq!(
            code(&format!("GET /v1/sample HTTP/1.1\r\nHost: {host}")),
            403,
            "{host}"
        );
    }
    let two = "GET /v1/sample HTTP/1.1\r\nHost: localhost\r\nHost: attacker.example";
    assert_eq!((code(two), code("GET /v1/sample HTTP/1.1")), (403, 403));
    for method in ["POST", "HEAD", "OPTIONS", "get"] {
        assert_eq!(
            code(&format!("{method} /v1/sample HTTP/1.1\r\nHost: localhost")),
            405
        );
    }
    assert_eq!(code("GET /other HTTP/1.1\r\nHost: localhost"), 404);
    assert_eq!(code("GET /v1/sample?x=1 HTTP/1.1\r\nHost: localhost"), 200);
    for bad in [
        "",
        "GET",
        "GET /v1/sample",
        "GET /v1/sample x HTTP/1.1",
        "GET / SPDY/3",
    ] {
        assert_eq!(code(&format!("{bad}\r\nHost: localhost")), 400, "{bad}");
    }
    assert_eq!(answer(b"\xff\xfe", &page).code, 400);
}

#[test]
fn an_answer_is_complete_and_a_head_is_bounded() {
    let at = start();
    let ok = ask(at, b"GET /v1/sample HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.ends_with("\r\n\r\n{}"),
        "{ok}"
    );
    assert!(ok.contains("Content-Length: 2\r\n"), "{ok}");
    let wrong = ask(at, b"POST /v1/sample HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        wrong.contains(" 405 ") && wrong.contains("Allow: GET\r\n"),
        "{wrong}"
    );
    let long = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\nX: {}\r\n\r\n",
        "x".repeat(9000)
    );
    let long = ask(at, long.as_bytes());
    assert!(long.starts_with("HTTP/1.1 431 "), "{long}");
}

#[test]
fn slow_and_broken_clients_hold_up_nobody() {
    let at = start();
    let mut silent = TcpStream::connect(at).unwrap();
    let mut slow = TcpStream::connect(at).unwrap();
    slow.write_all(b"GET /v1/").unwrap();
    drop(TcpStream::connect(at).unwrap());
    let begin = Instant::now();
    assert!(ask(at, b"GET /v1/sample HTTP/1.1\r\nHost: localhost\r\n\r\n").contains(" 200 "));
    assert!(begin.elapsed() < Duration::from_secs(1));
    // The silent one is closed by the server, not kept.
    silent
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut byte = [0u8; 1];
    match silent.read(&mut byte) {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
    }
    assert!(begin.elapsed() < Duration::from_secs(8));
}

#[test]
fn few_connections_at_a_time() {
    let at = start();
    let held: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(at).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    // The ninth is closed without an answer; the next ones after the eight are gone work.
    assert_eq!(
        ask(at, b"GET /v1/sample HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        ""
    );
    drop(held);
    std::thread::sleep(Duration::from_millis(300));
    assert!(ask(at, b"GET /v1/sample HTTP/1.1\r\nHost: localhost\r\n\r\n").contains(" 200 "));
}

#[test]
fn a_taken_port_is_an_error() {
    let first = bind(0).unwrap();
    let port = first.local_addr().unwrap().port();
    assert_eq!(bind(port).unwrap_err().kind(), ErrorKind::AddrInUse);
}
