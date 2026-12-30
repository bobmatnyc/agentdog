//! End-to-end test of `agentdog collect` (#97): the real binary on a synthetic home, and
//! the examples and tables of its document against what it answers.
// See #97

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const DOC: &str = include_str!("../docs/agent/collector.md");
const MARK: &str = "PRIVATE_FIXTURE_97";

struct Running {
    home: PathBuf,
    port: u16,
    child: Child,
}

fn command(home: &Path, port: u16) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    c.args(["collect", "--port", &port.to_string()])
        .env_clear()
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

impl Running {
    fn start(tag: &str) -> Running {
        let home =
            std::env::temp_dir().join(format!("agentdog-collect-{tag}-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".claude/projects/p")).unwrap();
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let child = command(&home, port).spawn().unwrap();
        Running { home, port, child }
    }

    /// Status code and body of one request; code 0 while nothing listens.
    fn get(&self, path: &str) -> (u16, String, String) {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", self.port)) else {
            return (0, String::new(), String::new());
        };
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        let (head, body) = all.split_once("\r\n\r\n").expect("a head and a body");
        let code = head.split(' ').nth(1).unwrap().parse().unwrap();
        (code, head.to_string(), body.to_string())
    }

    /// Asks until `done` accepts the answer.
    fn until(&self, path: &str, done: impl Fn(u16, &str) -> bool) -> (String, String) {
        let end = Instant::now() + Duration::from_secs(40);
        loop {
            let (code, head, body) = self.get(path);
            if done(code, &body) {
                return (head, body);
            }
            assert!(Instant::now() < end, "{path}: {code} {body}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Sends `signal`, and returns the exit code and all output.
    fn stop(mut self, signal: libc::c_int) -> (Option<i32>, String) {
        let begin = Instant::now();
        // SAFETY: the child was started here and is not waited for yet.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(begin.elapsed() < Duration::from_secs(2), "still runs");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut out = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        (status.code(), out)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// The text of the first fenced block of `language` after the heading `after`.
fn block(after: &str, language: &str) -> &'static str {
    let part = DOC.split_once(after).expect(after).1;
    let open = format!("```{language}\n");
    let inner = part.split_once(open.as_str()).expect(language).1;
    inner.split_once("```").expect(language).0
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

/// The metric families named in the state gauge of a page.
fn families(page: &str) -> BTreeSet<&str> {
    page.lines()
        .filter_map(|l| l.strip_prefix("agentdog_metric_state{metric=\""))
        .filter_map(|l| l.split('"').next())
        .collect()
}

#[test]
fn the_binary_collects_answers_and_stops() {
    let r = Running::start("run");
    let (_, early) = r.until("/v1/sample", |code, _| code == 503);
    let early: Value = serde_json::from_str(&early).unwrap();
    assert_eq!(early["field"], "history");
    assert_eq!(early["reason"], "starting");

    let record = format!(
        r#"{{"type":"assistant","timestamp":"2099-01-01T00:00:00Z","cwd":"/{MARK}","requestId":"{MARK}","message":{{"id":"{MARK}","model":"fixture-model","content":[{{"type":"text","text":"{MARK}"}}],"usage":{{"input_tokens":11,"output_tokens":3}}}}}}"#
    );
    std::fs::write(r.home.join(".claude/projects/p/s.jsonl"), record + "\n").unwrap();

    let (head, body) = r.until("/v1/sample", |code, body| {
        code == 200 && body.contains("fixture-model")
    });
    assert!(
        head.contains("Content-Type: application/json\r\n"),
        "{head}"
    );
    let d: Value = serde_json::from_str(&body).unwrap();
    assert!(d["cores"].as_u64() > Some(0) && d["capacity"].as_u64() > Some(1 << 20));
    assert!((0.0..=100.0).contains(&d["cpu"].as_f64().unwrap()));
    assert_eq!(d["core_load"].as_array().unwrap().len() as u64, d["cores"]);
    assert_eq!(d["model_receipts"][0][2], 11);

    let (head, page) = r.until("/metrics", |code, _| code == 200);
    assert!(
        head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
        "{head}"
    );
    assert!(
        page.contains("gen_ai_request_model=\"fixture-model\"} 11\n"),
        "{page}"
    );
    for name in ["system_cpu_time_seconds_total", "system_memory_limit_bytes"] {
        assert!(page.contains(&format!("\n{name}")), "{page}");
    }
    let home = r.home.to_str().unwrap().to_string();
    assert!(!body.contains(MARK) && !page.contains(MARK));
    assert!(!body.contains(&home) && !page.contains(&home));

    // The document: its sample has the fields that are sent, no more and no fewer.
    let sample: Value = serde_json::from_str(block("## `/v1/sample`", "json")).unwrap();
    assert_eq!(keys(&sample), keys(&d));
    assert_eq!(keys(&sample["history"]), keys(&d["history"]));
    // Its table names each metric family, and its command reads four of them.
    let known = families(&page);
    let table = DOC.split_once("## `/metrics`").unwrap().1;
    let named: BTreeSet<&str> = table
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .collect();
    assert_eq!(named, known);
    let line = block("One line", "sh");
    let read: Vec<&&str> = known.iter().filter(|n| line.contains(**n)).collect();
    assert_eq!(read.len(), 3, "{line}");
    for name in read {
        assert!(page.contains(&format!("\n{name} ")), "{name}");
    }

    let taken = command(&r.home, r.port).output().unwrap();
    assert_eq!(taken.status.code(), Some(1));
    let text = String::from_utf8(taken.stderr).unwrap();
    assert!(text.contains("cannot listen on 127.0.0.1:"), "{text}");

    let home = r.home.clone();
    let left = |dir: &str| std::fs::read_dir(home.join(dir)).unwrap().count();
    assert_eq!((left("."), left(".claude")), (1, 1), "nothing was written");
    assert_eq!(r.stop(libc::SIGTERM), (Some(0), String::new()));
}

#[test]
fn an_interrupt_ends_it_while_a_client_waits() {
    let r = Running::start("int");
    r.until("/metrics", |code, _| code == 200);
    let _silent = TcpStream::connect(("127.0.0.1", r.port)).unwrap();
    assert_eq!(r.stop(libc::SIGINT).0, Some(0));
}
