//! #91: the parent, the chain's end and the git word in traces and alert records.

use super::super::git_command::{BUILTINS, UNKNOWN, git_command};
use super::*;

/// The verdict on pid 700, whose parent is `ppid`, beside `others`.
fn verdict_under(ppid: i32, others: Vec<Proc>) -> Verdict {
    let mut procs = others;
    procs.push(mk(700, ppid, "/opt/x/worker"));
    verdict(&snap(Os::Macos, 0, procs, 1.0), 700)
}

#[test]
fn a_chain_says_why_it_ends() {
    // Under an agent; up to pid 1; a parent no snapshot holds.
    let agent = verdict_under(50, base_tree());
    assert_eq!(
        (agent.chain_end, agent.parent),
        ("agent", (50, Some("zsh".into())))
    );
    let root = verdict_under(1, base_tree());
    assert_eq!((root.chain_end, root.chain.len()), ("root", 1));
    let gone = verdict_under(4_000, base_tree());
    assert_eq!(
        (gone.chain_end, gone.parent.clone()),
        ("unreadable", (4_000, None))
    );
    assert_eq!(gone.parent_json()["unreadable"], true);
    assert_eq!(gone.parent_json()["name"], Value::Null);
    // A parent that is there, below one that is not.
    let below = verdict_under(701, vec![mk(701, 4_000, "/opt/x/shim")]);
    assert_eq!((below.chain_end, below.chain.len()), ("unreadable", 1));
    let cycle = verdict_under(701, vec![mk(701, 700, "/opt/x/shim")]);
    assert_eq!(cycle.chain_end, "cycle");
    // 16 ancestors fit; the 17th does not.
    let line = |n: i32| -> Vec<Proc> {
        let parent = |i: i32| if i == n { 0 } else { 701 + i };
        (1..=n)
            .map(|i| mk(700 + i, parent(i), "/opt/x/p"))
            .collect()
    };
    let full = verdict_under(701, line(16));
    assert_eq!((full.chain_end, full.chain.len()), ("root", 16));
    let deep = verdict_under(701, line(17));
    assert_eq!((deep.chain_end, deep.chain.len()), ("depth", 16));
}

#[test]
fn alert_records_name_the_parent() {
    let t = TempDir::new("wd-parent");
    let files = Files::new(t.path().join("watchdog"));
    let mut wd = Watchdog::new(cfg());
    let mut s = with_52(0, gib(9), 2.0);
    s.procs.push(fp(mk(700, 4_000, "/opt/x/worker"), gib(9)));
    persist(&wd.tick(&s), &files, &mut NoNotify);
    let alerts = lines(&files.dir.join(ALERTS_FILE));
    let of = |pid: i32| alerts.iter().find(|a| a["pid"] == pid).unwrap();
    assert_eq!(
        of(52)["parent"],
        serde_json::json!({"pid": 50, "name": "zsh"})
    );
    assert_eq!(of(52)["chain"][1]["name"], "claude");
    assert_eq!(of(52)["chain_end"], "agent");
    assert_eq!(
        of(700)["parent"],
        serde_json::json!({"pid": 4_000, "name": null, "unreadable": true})
    );
    assert!(of(52).get("git_command").is_none());
    let host = alerts.iter().find(|a| a["pid"].is_null()).unwrap();
    assert_eq!(host.get("parent"), Some(&Value::Null));
    // The trace has the same keys.
    let traces = lines(&files.dir.join(TRACES_FILE));
    let tr = traces.iter().find(|x| x["pid"] == 700).unwrap();
    assert_eq!(tr["parent"], of(700)["parent"]);
    assert_eq!(tr["chain_end"], "unreadable");
}

#[test]
fn git_word_list_is_sorted() {
    assert!(BUILTINS.is_sorted());
    assert!(!BUILTINS.contains(&UNKNOWN));
    for w in ["fetch", "gc", "pack-objects", "index-pack"] {
        assert!(BUILTINS.contains(&w), "{w}");
    }
}

#[test]
fn git_command_is_a_listed_word_or_unknown() {
    let git = |words: &[&str]| git_command(&argv(mk(5, 1, "/usr/bin/git"), words));
    let cases: [(&[&str], &str); 12] = [
        (&["git", "fetch", "origin"], "fetch"),
        (
            &["git", "-c", "k=v", "-C", "/r", "--git-dir", "/g", "gc"],
            "gc",
        ),
        (
            &["git", "--git-dir=/g", "--no-pager", "pack-objects"],
            "pack-objects",
        ),
        // The word after an option that takes one is never the command.
        (&["git", "-c", "fetch"], UNKNOWN),
        (&["git", "-C"], UNKNOWN),
        (&["git", "--some-new-option", "fetch"], UNKNOWN),
        (&["git", "--new=1", "fetch"], UNKNOWN),
        (&["git", "my-alias"], UNKNOWN),
        (&["git", "Fetch"], UNKNOWN),
        (&["git", "fetch "], UNKNOWN),
        (&["git"], UNKNOWN),
        (&[], UNKNOWN),
    ];
    for (words, want) in cases {
        assert_eq!(git(words), Some(want), "{words:?}");
    }
    let mut unread = mk(5, 1, "/usr/bin/git");
    unread.argv = None;
    assert_eq!(git_command(&unread), Some(UNKNOWN));
    // By short name when the path is unread; no other program has the key.
    unread.exe = None;
    assert_eq!(git_command(&unread), Some(UNKNOWN));
    let other = argv(mk(5, 1, "/opt/x/git-lfs"), &["git", "fetch"]);
    assert_eq!(git_command(&other), None);
}

/// #91: a real process whose arguments have git's shape (`-c VALUE WORD REST`), with a
/// marker in the option's value, after the command and as an unlisted command. No marker
/// reaches the state folder, a notify line or an action entry.
#[test]
fn git_markers_reach_no_record() {
    const OPTION: &str = "marker-option-91";
    const AFTER: &str = "marker-after-91";
    const UNLISTED: &str = "marker-unlisted-91";
    let script = format!("echo ready; read x # k={OPTION}");
    for (word, want) in [("fetch", "fetch"), (UNLISTED, UNKNOWN)] {
        let t = TempDir::new("wd-git");
        // It waits on stdin, so closing the pipe ends it without a signal.
        let mut child = Command::new("/bin/sh")
            .args(["-c", &script, word, AFTER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let pid = child.id() as i32;
        let mut s = SystemProcs.snapshot(0).unwrap();
        s.procs.retain(|p| p.pid == pid);
        s.host = with_52(0, 0, 0.0).host;
        s.host.pressure_raw = Some(if s.os == Os::Macos { 4.0 } else { 100.0 });
        s.own_uid = 1001;
        let p = &mut s.procs[0];
        // The markers are in memory, so their absence from the records means something.
        let words = p.argv.clone().unwrap();
        for m in [OPTION, AFTER, word] {
            assert!(words.iter().any(|w| w.contains(m)), "{m}");
        }
        p.uid = 1001;
        p.exe = Some("/opt/fixture/git".to_string());
        p.cwd = Some(format!("{REPO}/sub"));
        p.cgroup = Some(USER_CG.to_string());
        let files = Files::new(t.path().join("watchdog"));
        let mut wd = Watchdog::new(Config {
            limits: Some(Limits {
                soft: 1,
                hard: 2,
                growth_soft: u64::MAX,
                named_soft: Vec::new(),
            }),
            hard_samples: 1,
            hard_window: 0,
            linux_warn: Some(50.0),
            linux_critical: Some(90.0),
            ..enforcing()
        });
        let out = wd.tick(&s);
        let mut n = FakeNotify::default();
        persist(&out, &files, &mut n);
        let (actions, _) = enforce_with(&wd, &out, &Recorder::default(), &mut || s.clone());
        assert_eq!(actions.len(), 1);
        let mut text = all_text(t.path());
        for (_, line) in &n.0 {
            text.push_str(line);
        }
        text.push_str(&actions[0].to_json().to_string());
        for m in [OPTION, AFTER, UNLISTED] {
            assert!(!text.contains(m), "{m} in {text}");
        }
        let alerts = lines(&files.dir.join(ALERTS_FILE));
        let al = alerts.iter().find(|a| a["pid"] == pid).unwrap();
        assert_eq!(al["git_command"], want);
        assert_eq!(out.traces[0]["git_command"], want);
        assert_eq!(al["would_act"], true);
        drop(child.stdin.take());
        child.wait().unwrap();
    }
}

/// Records written before #91 have none of the new keys; the incident reader takes both.
#[test]
fn an_incident_with_the_new_keys_parses() {
    let mut wd = Watchdog::new(cfg());
    let out = wd.tick(&with_52(0, gib(30), 1.0));
    let text = out.alerts[0].incident().to_string();
    let inc = crate::explain::parse_incident(&text).unwrap();
    assert!(inc.evidence[0].excerpt.contains("chain_end"));
}
