//! Replayed counter sequences. See #97

use super::super::apps::{Apps, KEPT};
use super::super::label;
use super::super::parse;
use super::super::rates::{POINTS, Ring};
use super::super::raw::{Clock, Pair, Raw};
use super::{extra, look};

fn play(looks: impl IntoIterator<Item = Raw>, bits: u32) -> Ring {
    let mut r = Ring::default();
    for raw in looks {
        r.take(raw, extra(), bits);
    }
    r
}

fn nic(n: u64, pairs: &[(u64, u64)]) -> Raw {
    let nics = pairs.iter().map(|&(id, b)| Pair { id, bytes: [b, b] });
    Raw {
        nics: nics.collect(),
        ..look(n, 1)
    }
}

fn received(r: &Ring) -> Vec<Option<f64>> {
    r.points.iter().map(|p| p.rates[0]).collect()
}

#[test]
fn a_steady_host_gives_steady_rates() {
    let r = super::ring(40, 4);
    assert_eq!(r.points.len(), POINTS);
    let p = r.points.back().unwrap();
    assert_eq!((p.cpu, p.cores.len()), (25.0, 4));
    assert_eq!(
        p.rates,
        [Some(1000.0), Some(100.0), Some(2000.0), Some(4000.0)]
    );
    assert_eq!(p.tokens, [Some(200.0), Some(10.0)]);
    // Four cores at 25 %, of which 45 % is accounted for.
    assert_eq!(p.unseen, 55.0);
    assert_eq!(r.totals, [39 * 5000, 39 * 500, 39 * 10_000, 39 * 20_000]);
    let core: f64 = r.cpu_seconds[0].iter().sum();
    assert!((core - 39.0 * 5.0).abs() < 1e-6, "{core}");
}

#[test]
fn a_counter_reset_is_no_rate_and_no_jump() {
    let seq = [1_000_000, 1_005_000, 40, 5_040];
    let r = play((1..).zip(seq).map(|(n, b)| nic(n, &[(1, b)])), 64);
    assert_eq!(received(&r), [Some(1000.0), None, Some(1000.0)]);
    assert_eq!(r.totals[0], 10_000);
}

#[test]
fn an_interface_that_comes_or_goes_is_no_rate() {
    let r = play(
        [
            nic(1, &[(1, 0)]),
            nic(2, &[(1, 5000), (2, 9_000_000)]),
            nic(3, &[(1, 10_000), (2, 9_005_000)]),
            nic(4, &[(1, 15_000)]),
            nic(5, &[(1, 20_000)]),
        ],
        64,
    );
    assert_eq!(received(&r), [None, Some(2000.0), None, Some(1000.0)]);
    assert_eq!(r.totals[0], 25_000);
}

#[test]
fn cpu_ticks_of_32_bits_wrap() {
    let top = u64::from(u32::MAX);
    let mut looks = [look(1, 1), look(2, 1)];
    // 100 busy and 400 idle ticks, each across the end of 32 bits.
    looks[0].ticks = vec![[top - 49, 0, 0, top - 99]];
    looks[1].ticks = vec![[50, 0, 0, 300]];
    let r = play(looks, 32);
    assert_eq!(r.points[0].cpu, 20.0);
}

#[test]
fn an_impossible_tick_jump_or_a_new_core_gives_no_point() {
    let mut back = look(2, 1);
    back.ticks = vec![[0, 0, 0, 0]];
    assert!(play([look(1, 1), back], 32).points.is_empty());
    let r = play([look(1, 1), look(2, 2), look(3, 2)], 64);
    assert_eq!(r.points.len(), 1);
}

#[test]
fn a_sleep_is_no_spike() {
    let mut after = look(3, 1);
    // An hour passed, and the host was awake for 5 s of it.
    after.clock = Clock {
        at: 4610.0,
        awake: 1015.0,
    };
    after.nics[0].bytes = [90_000_000, 0];
    let mut next = look(4, 1);
    next.clock = Clock {
        at: 4615.0,
        awake: 1020.0,
    };
    next.nics[0].bytes = [90_005_000, 0];
    let r = play([look(1, 1), look(2, 1), after, next], 64);
    assert_eq!(r.gaps, 1);
    assert_eq!(r.points.len(), 2);
    assert_eq!(r.points[1].rates[0], Some(1000.0));
}

fn see(a: &mut Apps, pid: i32, start: u64, secs: f64, name: &str) {
    a.see(pid, start, (secs * 1e9) as u64, name.as_bytes(), || None);
}

#[test]
fn programs_are_summed_by_name() {
    let mut a = Apps::default();
    a.begin();
    for (pid, name) in [(1, "make"), (2, "cc"), (3, "cc"), (4, "sh")] {
        see(&mut a, pid, 9, 10.0, name);
    }
    assert!(a.end(5.0).0.is_empty(), "the first look is a baseline");
    a.begin();
    see(&mut a, 1, 9, 10.5, "make");
    see(&mut a, 2, 9, 12.0, "cc");
    see(&mut a, 3, 9, 11.0, "cc");
    // Number 4 belongs to a new process now: its time is no increase.
    see(&mut a, 4, 77, 99.0, "sh");
    let (top, sum) = a.end(5.0);
    let top: Vec<(&str, f64)> = top.iter().map(|(n, v)| (&**n, v.round())).collect();
    assert_eq!(top, [("cc", 60.0), ("make", 10.0)]);
    assert_eq!(sum.round(), 70.0);
    // The same process under a new name after an exec.
    a.begin();
    see(&mut a, 4, 77, 100.0, "server");
    assert_eq!(&*a.end(5.0).0[0].0, "server");
}

#[test]
fn many_programs_stay_bounded() {
    let mut a = Apps::default();
    for round in 0..2 {
        a.begin();
        for pid in 1..3000 {
            see(&mut a, pid, 1, f64::from(round), &format!("p{pid}"));
        }
        assert!(a.end(5.0).0.len() <= KEPT);
    }
}

#[test]
fn labels_hold_no_path_address_or_key() {
    for (text, want) in [
        ("Safari", "Safari"),
        ("Web Content", "Web Content"),
        ("kworker/3:1H", "kworker"),
        ("/private/place/tool", "other"),
        ("peer 10.1.2.3", "other"),
        ("[fe80::1]:22", "other"),
        ("user@place", "other"),
        ("peer:10.0.0.1", "other"),
        ("", "other"),
    ] {
        assert_eq!(label::program(text), want, "{text}");
    }
    let key = ["sk", "-ant-api03-", &"A1b2".repeat(24)].concat();
    assert_eq!(label::program(&key), "other");
    for (text, want) in [
        ("claude-opus-4-20250514", "claude-opus-4-20250514"),
        ("vendor/model:free", "vendor/model:free"),
        ("/data/models/x.gguf", "other"),
        ("arn:aws:bedrock:eu:123456789012:profile/x", "other"),
        ("http://10.0.0.1/x", "other"),
        ("ft:gpt-4o:my-org:my-project:id", "ft:gpt-4o"),
        ("openai/FT:gpt-4o:my-org::id", "openai/FT:gpt-4o"),
        ("ft:gpt-4o", "ft:gpt-4o"),
        ("models/my-project.gguf", "other"),
        ("my-project.GGUF:latest", "other"),
    ] {
        assert_eq!(label::model(text), want, "{text}");
    }
    assert_eq!(label::provider("my-own-gateway"), "other");
}

#[test]
fn linux_files_parse() {
    let mut cores = Vec::new();
    let stat = "cpu  9 9 9 9 9 9 9 9 0 0\ncpu0 1 2 3 4 5 6 7 8 0 0\ncpu1 1 1 1 1\nintr 5\n";
    parse::cpu(stat, &mut cores).unwrap();
    assert_eq!(cores, [[1, 2, 24, 9], [1, 1, 1, 1]]);
    assert!(parse::cpu("cpu0 x\n", &mut cores).is_err());

    let mut out = Vec::new();
    let dev = "Inter-|\n face |\n    lo: 9 0 0 0 0 0 0 0 9 0\n  eth0:77 1 0 0 0 0 0 0 88 1 0\n";
    parse::net_dev(dev, &mut out, |n| n != "lo").unwrap();
    assert_eq!((out.len(), out[0].bytes), (1, [77, 88]));
    assert!(parse::net_dev(dev, &mut out, |_| false).is_err());

    let disks = "   8  0 sda 10 0 4 0 20 0 6 0 0 0 0\n   8  1 sda1 1 0 1 0 1 0 1 0\n";
    parse::diskstats(disks, &mut out, |n| n == "sda").unwrap();
    assert_eq!(out[0].bytes, [2048, 3072]);

    let p = "12 (a) b (c) S 1 1 1 0 -1 4 0 0 0 0 30 12 0 0 20 0 1 0 555 0 0";
    let p = parse::process(p.as_bytes()).unwrap();
    assert_eq!((p.comm, p.ticks, p.start), (&b"a) b (c"[..], 42, 555));
    assert!(parse::process(b"12 (x").is_none());
}
