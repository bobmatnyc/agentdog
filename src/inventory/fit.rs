//! What goes into a new baseline when the paths found are too large for the file.
//!
//! Why: issue #73. Names, counts and depth in a scanned repository or skill folder are
//! untrusted, and `baseline::load` refuses a file over its size cap. Nothing found may
//! stop the baseline from being written, or push out what a smaller repository or skill
//! needs to be compared.
//! What: each `Owner` (a config root or a skill) offers its entries in forms from coarse
//! to complete. `full` is every complete form, used whenever it fits the file. Only when
//! it does not, `fit` gives each owner the most complete form the room allows, the
//! smallest first, after setting room aside for a mark per owner. An owner with no form
//! that fits is recorded by its mark, and by the section's `rest` entry when even the
//! marks are too large. A path under a mark is "not read", never absent.
//! Test: `small_owners_keep_their_full_form`, `marks_that_do_not_fit_become_the_rest`, and
//! `config_many_repositories_share_the_baseline` in `tests/inventory.rs`.
// See #73

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::{Value, json};

/// One baseline entry: section, key and value; `Null` for an entry of a list section.
pub type Put = (&'static str, String, Value);

/// One way to record an owner.
#[derive(Debug, Clone, Default)]
pub struct Form {
    pub puts: Vec<Put>,
    /// Paths this form records as unread although they were read.
    pub lost: Vec<PathBuf>,
}

/// A config root or a skill. No owner can make another lose its place by its own size.
#[derive(Debug, Clone)]
pub struct Owner {
    pub path: PathBuf,
    /// Says the owner was not read; `None` when the baseline can tell without it.
    pub mark: Option<Put>,
    /// Coarse to complete. Empty when nothing of the owner was read.
    pub forms: Vec<Form>,
}

/// The entries chosen, the paths read but recorded as unread, and the bytes used.
#[derive(Debug, Default)]
pub struct Fitted {
    pub puts: Vec<Put>,
    pub lost: Vec<PathBuf>,
    pub used: usize,
}

/// Bytes `put` takes in the JSON text, with its separators.
fn cost(put: &Put) -> usize {
    json!(put.1).to_string().len() + put.2.to_string().len() + 2
}

/// Every owner in its most complete form: the record when the size cap allows it (#75).
pub fn full(owners: &[Owner]) -> Vec<Put> {
    let puts = owners.iter().flat_map(|o| match o.forms.last() {
        Some(form) => form.puts.as_slice(),
        None => o.mark.as_slice(),
    });
    puts.cloned().collect()
}

/// For owners whose complete forms do not all fit: chooses a form per owner within `room`
/// bytes. At most a quarter of the room goes to marks, and the coarse forms leave half of
/// what is left for the complete ones.
pub fn fit(owners: &[Owner], room: usize, rest: Put) -> Fitted {
    let mut left = room.saturating_sub(cost(&rest));
    let mut marks: Vec<(usize, &str)> = owners
        .iter()
        .filter_map(|o| o.mark.as_ref())
        .map(|m| (cost(m), m.1.as_str()))
        .collect();
    marks.sort_unstable();
    marks.dedup();
    let mut for_marks = left / 4;
    let mut marked = BTreeSet::new();
    for (size, key) in marks {
        if size > for_marks {
            break;
        }
        for_marks -= size;
        left -= size;
        marked.insert(key);
    }
    let size = |f: &Form| f.puts.iter().map(cost).sum::<usize>();
    let sizes: Vec<Vec<usize>> = owners
        .iter()
        .map(|o| o.forms.iter().map(size).collect())
        .collect();
    let levels = sizes.iter().map(Vec::len).max().unwrap_or(0);
    let mut chosen: Vec<Option<usize>> = vec![None; owners.len()];
    let half = left / 2;
    let coarse = 0..levels.saturating_sub(1);
    let passes = coarse
        .clone()
        .map(|l| (l, half))
        .chain(levels.checked_sub(1).map(|l| (l, 0)))
        .chain(coarse.rev().map(|l| (l, 0)));
    for (level, spare) in passes {
        // An owner that has a coarse form goes before one that has none, then the extra
        // bytes decide: many owners too large for half the room cannot use up the rest.
        let mut order: Vec<(bool, usize, usize, usize)> = (0..owners.len())
            .filter(|&i| level < sizes[i].len() && chosen[i].is_none_or(|c| c < level))
            .map(|i| {
                let have = chosen[i].map_or(0, |c| sizes[i][c]);
                (
                    chosen[i].is_none(),
                    sizes[i][level].saturating_sub(have),
                    i,
                    have,
                )
            })
            .collect();
        order.sort_unstable();
        for (_, extra, i, have) in order {
            if extra + spare <= left {
                left = left + have - sizes[i][level].min(left + have);
                chosen[i] = Some(level);
            }
        }
    }
    let mut out = Fitted::default();
    for (i, o) in owners.iter().enumerate() {
        if let Some(form) = chosen[i].map(|c| &o.forms[c]) {
            out.puts.extend(form.puts.iter().cloned());
            out.lost.extend(form.lost.iter().cloned());
            continue;
        }
        if let Some(m) = &o.mark {
            let fits = marked.contains(m.1.as_str());
            out.puts.push(if fits { m.clone() } else { rest.clone() });
        }
        if !o.forms.is_empty() {
            out.lost.push(o.path.clone());
        }
    }
    // Skills under one directory share a mark.
    let mut seen = BTreeSet::new();
    out.puts.retain(|p| seen.insert((p.0, p.1.clone())));
    out.used = out.puts.iter().map(cost).sum();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(name: &str, sizes: &[usize]) -> Owner {
        let form = |n: &usize| Form {
            puts: vec![("s", format!("{name}{}", "x".repeat(*n)), Value::Null)],
            lost: Vec::new(),
        };
        Owner {
            path: name.into(),
            mark: Some(("s", format!("{name}/"), Value::Null)),
            forms: sizes.iter().map(form).collect(),
        }
    }

    const ROOM: usize = 10_000;

    fn run(owners: &[Owner]) -> Fitted {
        let f = fit(owners, ROOM, ("s", "/".into(), Value::Null));
        assert!(f.used <= ROOM, "{}", f.used);
        f
    }

    #[test]
    fn small_owners_keep_their_full_form() {
        let mut owners = vec![owner("a", &[900, 60_000]), owner("b", &[9_000, 9_500])];
        owners.extend((0..40).map(|i| owner(&format!("v{i}"), &[10, 100])));
        owners.push(owner("gone", &[]));
        let f = run(&owners);
        let keys: Vec<&str> = f.puts.iter().map(|p| p.1.as_str()).collect();
        // `a` falls back to its coarse form, `b` to its mark.
        assert_eq!(keys[0].len(), 901);
        assert_eq!(keys[1], "b/");
        assert!(keys[2..42].iter().all(|k| k.len() > 100), "{keys:?}");
        assert_eq!(keys[42], "gone/");
        assert_eq!(f.lost, vec![PathBuf::from("b")]);
    }

    #[test]
    fn marks_that_do_not_fit_become_the_rest() {
        let mut owners: Vec<Owner> = (0..20)
            .map(|i| owner(&format!("{i}{}", "y".repeat(5_000)), &[6_000]))
            .collect();
        owners.push(owner("v", &[10, 100]));
        let f = run(&owners);
        assert_eq!((f.puts[0].1.as_str(), f.puts.len()), ("/", 2));
        assert_eq!(f.puts[1].1.len(), 101);
        assert_eq!(f.lost.len(), 20);
    }
}
