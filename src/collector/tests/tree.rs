//! Large trees of logs: how fast a change shows, what is not known, and what it costs.
// See #97

use std::fs::{self, File};
use std::path::Path;

use super::super::tail::Limits;
use super::inference::{Home, ago, append, block, claude, claude_at, page, set_age};
use super::{extra, look, ring};

const DAY: u64 = 86_400;

/// `folders` project folders with `logs` empty logs each, all `age` seconds old.
fn tree(dir: &Path, folders: usize, logs: usize, age: u64) {
    let root = dir.join(".claude/projects");
    for f in 0..folders {
        let folder = root.join(format!("old{f}"));
        fs::create_dir(&folder).unwrap();
        for n in 0..logs {
            let log = folder.join(format!("{f}-{n}.jsonl"));
            File::create(&log).unwrap();
            set_age(&log, age);
        }
        set_age(&folder, age);
    }
}

fn state(h: &Home, state: &str) -> bool {
    let metric = "gen_ai_client_inference_usage_input_tokens_total";
    let line = format!("agentdog_metric_state{{metric=\"{metric}\",state=\"{state}\"}} 1\n");
    page(h).contains(&line)
}

fn calls(h: &Home) -> [u64; 2] {
    let page = page(h);
    ["stat", "list"].map(|call| {
        let name = format!("agentdog_collector_log_calls_total{{call=\"{call}\"}} ");
        let n = page.lines().find_map(|l| l.strip_prefix(name.as_str()));
        n.unwrap().parse().unwrap()
    })
}

#[test]
fn a_new_log_in_a_large_tree_is_counted_within_three_looks() {
    // More than the 50,000 logs that were remembered once, all changed since the start.
    let mut h = Home::new("large", |dir| tree(dir, 26, 2000, 60));
    while !h.view().searched {
        assert_eq!(h.poll(), None);
        assert!(h.at < 200.0 && (h.view().searched || state(&h, "searching")));
    }
    append(
        &h.dir.join(".claude/projects/old7/new.jsonl"),
        &claude("m1", 1),
    );
    let deep = h.dir.join(".claude/projects/new/s/subagents");
    fs::create_dir_all(&deep).unwrap();
    append(&deep.join("a.jsonl"), &claude("m2", 1));
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum()[0], 2);
    // The sweep needs more than 60 s here, so a write to an old log can be missing.
    for _ in 0..12 {
        h.poll();
    }
    assert_eq!(h.poll(), None);
    assert!(state(&h, "behind"));
}

#[test]
fn a_write_to_an_old_log_shows_within_a_minute() {
    let mut h = Home::new("idle", |dir| tree(dir, 10, 1000, 30 * DAY));
    let log = h.dir.join(".claude/projects/old9/9-999.jsonl");
    append(
        &log,
        &(claude_at(&ago(11 * 3600), "old", 1) + &claude("m1", 1)),
    );
    for _ in 0..12 {
        assert!(h.poll().is_some());
    }
    assert_eq!(h.sum()[0], 1);
}

#[test]
fn use_that_is_found_late_is_added_to_its_point() {
    let mut h = Home::new("past", |_| ());
    let mut r = ring(23, 2);
    append(&h.claude(), &claude_at(&ago(12), "m1", 5));
    h.at = 1115.0;
    let tokens = h.poll();
    assert_eq!(tokens, Some([0, 0]));
    let mut e = extra();
    e.tokens = tokens;
    r.take(look(24, 2), e, 64);
    for (at, tokens) in h.ai.late() {
        r.add_late(at, tokens);
    }
    let shown: Vec<_> = r.points.iter().rev().map(|p| p.tokens).collect();
    let before = [Some(200.0), Some(10.0)];
    assert_eq!(shown[0], [Some(0.0); 2]);
    assert_eq!(shown[1], before);
    assert_eq!(shown[2], [Some(219.0), Some(11.0)]);
    assert!(shown[3..].iter().all(|t| *t == before));
    // Without its usage, the point is not known, and more use does not change that.
    r.add_late(1110.0, None);
    r.add_late(1110.0, Some([5, 5]));
    assert_eq!(r.points[r.points.len() - 3].tokens, [None; 2]);
}

#[test]
fn tokens_are_unknown_while_a_folder_cannot_be_listed() {
    let mut h = Home::new("unreadable", |_| ());
    assert!(h.poll().is_some() && state(&h, "supported"));
    let folder = h.dir.join(".codex/sessions");
    let aside = block(&folder);
    assert_eq!(h.poll(), None);
    assert!(state(&h, "unreadable"));
    // The intervals since the last good look are taken back.
    let taken: Vec<_> = h.ai.late();
    assert_eq!(taken, [(h.at - 5.0, None), (h.at - 10.0, None)]);
    fs::remove_file(&folder).unwrap();
    fs::rename(&aside, &folder).unwrap();
    for _ in 0..4 {
        h.poll();
    }
    assert!(h.poll().is_some() && state(&h, "supported"));
}

#[test]
fn a_folder_that_stays_unreadable_does_not_keep_logs_of_others() {
    let mut h = Home::new("locked", |_| ());
    block(&h.dir.join(".codex/sessions"));
    // Without an id, only the place in the file tells a second reading.
    let line = claude("m1", 5)
        .replace("\"requestId\"", "\"x\"")
        .replace("\"id\"", "\"y\"")
        .replace("\"uuid\"", "\"z\"");
    append(&h.claude(), &line);
    h.poll();
    assert_eq!(h.sum()[0], 1);
    let away = h.dir.join("away");
    fs::rename(h.claude(), &away).unwrap();
    for _ in 0..3 {
        h.poll();
    }
    fs::rename(&away, h.claude()).unwrap();
    h.poll();
    assert_eq!(h.sum()[0], 2);
}

#[test]
fn a_limit_that_is_reached_is_a_state_and_no_zero() {
    let limits = Limits {
        files: 5,
        ..Limits::default()
    };
    // Logs that did not change since long before the start take no room.
    let mut h = Home::with("limit", limits, |dir| tree(dir, 2, 50, 30 * DAY));
    let folder = h.dir.join(".claude/projects/p");
    for n in 0..5 {
        append(
            &folder.join(format!("{n}.jsonl")),
            &claude(&format!("m{n}"), 1),
        );
    }
    assert!(h.poll().is_some() && state(&h, "supported"));
    assert_eq!(h.sum()[0], 5);
    append(&folder.join("one-more.jsonl"), &claude("m5", 1));
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.poll(), None);
    assert!(state(&h, "limit"));
    assert_eq!(h.sum()[0], 5);

    let limits = Limits {
        folders: 9,
        ..Limits::default()
    };
    let mut h = Home::with("folders", limits, |dir| tree(dir, 9, 1, 30 * DAY));
    assert_eq!(h.poll(), None);
    assert!(state(&h, "limit"));
}

/// One minute costs the same in every tree above the bounds: at most 1,000 looks at old
/// folders and 1,000 steps of the sweep per tick, each step at most one call.
#[test]
fn the_calls_per_minute_are_bounded() {
    let mut h = Home::new("calls", |dir| tree(dir, 4000, 1, 30 * DAY));
    // The first listing changed nothing, but the root itself is new.
    set_age(&h.dir.join(".claude/projects"), 60);
    for _ in 0..3 {
        h.poll();
    }
    let before = calls(&h);
    for _ in 0..12 {
        h.poll();
    }
    let after = calls(&h);
    let [stats, lists] = [after[0] - before[0], after[1] - before[1]];
    assert!(stats > 12_000 && stats <= 12 * 2010, "{stats}");
    assert!(lists > 1000 && lists <= 12 * 1010, "{lists}");
    assert!(stats + lists <= 12 * 2020, "{stats} {lists}");
    assert_eq!(h.poll(), None);
    assert!(state(&h, "behind"));
}
