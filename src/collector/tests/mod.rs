//! Tests on synthetic counters, logs and requests. None reads this host.
// See #97

mod http;
mod inference;
mod metrics;
mod rates;
mod sample;
mod tree;

use std::sync::Arc;

use super::rates::{Extra, Ring};
use super::raw::{Clock, Pair, Raw};
use crate::health::Reason;

/// A clock without a sleep.
pub fn clock(at: f64) -> Clock {
    Clock { at, awake: at }
}

/// One look at a host with `cores` cores: each is 25 % busy after `n` periods of 5 s.
pub fn look(n: u64, cores: usize) -> Raw {
    Raw {
        clock: clock(1000.0 + 5.0 * n as f64),
        cpu: Ok(()),
        ticks: vec![[100 * n, 0, 25 * n, 375 * n]; cores],
        net: Ok(()),
        nics: vec![Pair {
            id: 1,
            bytes: [5000 * n, 500 * n],
        }],
        io: Ok(()),
        disks: vec![Pair {
            id: 7,
            bytes: [10_000 * n, 20_000 * n],
        }],
        memory: Ok([64 << 30, 16 << 30]),
        load: Ok([1.5, 2.5, 3.5]),
        volume: Ok([300, 100]),
        uptime: Ok(4321.0),
        gpu: Ok(12.0),
    }
}

pub fn extra() -> Extra {
    Extra {
        apps: vec![(Arc::from("builder"), 40.0), (Arc::from("editor"), 5.0)],
        apps_sum: 45.0,
        tokens: Some([1000, 50]),
    }
}

/// A ring after `looks` looks.
pub fn ring(looks: u64, cores: usize) -> Ring {
    let mut r = Ring::default();
    for n in 1..=looks {
        r.take(look(n, cores), extra(), 64);
    }
    r
}

#[test]
fn port_option() {
    let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(super::parse(&[]), Ok(18463));
    assert_eq!(super::parse(&words(&["--port", "1234"])), Ok(1234));
    for bad in [
        &["--port"][..],
        &["--port", "0"],
        &["--port", "65536"],
        &["x"],
    ] {
        assert_eq!(super::parse(&words(bad)), Err(()), "{bad:?}");
    }
}

/// One failing source is named; it does not take the others with it.
#[test]
fn a_failing_source_leaves_the_others() {
    let mut r = Ring::default();
    for n in 1..=3 {
        let mut raw = look(n, 2);
        raw.io = Err(Reason::PermissionDenied);
        raw.gpu = Err(Reason::Unsupported);
        r.take(raw, extra(), 64);
    }
    let p = r.points.back().unwrap();
    assert_eq!(p.rates, [Some(1000.0), Some(100.0), None, None]);
    assert_eq!((p.gpu, p.cpu), (None, 25.0));
}
