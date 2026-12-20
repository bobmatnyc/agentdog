//! The scan budget of each owner: a config root, a skill folder, a package, a launcher.
//!
//! Why: issue #76. The file and byte limits were used up in scan order, so one full
//! repository or a flood of skill folders left every later owner unread.
//! What: `shares` splits a `Purse` of files and bytes over owners. Each owner may use an
//! equal part of what is left, the smallest demand goes first, and what an owner does not
//! use passes on, so nothing is cut while the total is enough. `claimable` is the part of
//! the run's limits that owners of the baseline share (`known`); the rest is a reserve,
//! so a new owner is always looked at. `Room` splits the raw directory entries of all
//! skill folders with a floor per folder.
//! Test: the tests below; `tests/owner_budget.rs` runs whole scans.
// See #76

use super::scan::Limits;

/// Files and bytes that may still be read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purse {
    pub files: usize,
    pub bytes: u64,
}

impl Purse {
    /// Everything one run may read.
    pub fn whole(limits: &Limits) -> Purse {
        Purse {
            files: limits.max_files,
            bytes: limits.max_bytes,
        }
    }

    /// The part that known owners share: all but a 20th of the files and a 16th of the
    /// bytes, which is 128 files and 16 MiB of the fixed limits.
    pub fn claimable(limits: &Limits) -> Purse {
        Purse {
            files: limits.max_files - limits.max_files / 20,
            bytes: limits.max_bytes - limits.max_bytes / 16,
        }
    }

    /// This and what `other` did not use.
    pub fn with(self, other: Purse) -> Purse {
        Purse {
            files: self.files + other.files,
            bytes: self.bytes + other.bytes,
        }
    }

    /// What is left without `used`.
    pub fn without(self, used: Purse) -> Purse {
        Purse {
            files: self.files.saturating_sub(used.files),
            bytes: self.bytes.saturating_sub(used.bytes),
        }
    }
}

/// Splits `total` over `owners`, each given as the sizes of its files in read order.
///
/// Returns what each owner may read, which is also what it will use. Files and bytes are
/// split apart: the owner that needs least goes first and may take an equal part, rounded
/// up, of what is left. So nothing is cut when everything fits, and an owner that needs
/// at most `total / owners` gets all of it. A file larger than the rest of a part is not
/// read and still counts as one file, as in `Scanner::read_open`.
// #76: bytes are planned per file. An equal part in bytes alone would leave five owners
// with one 60 MiB file each all unread out of 240 MiB.
pub fn shares(total: Purse, owners: &[Vec<u64>]) -> Vec<Purse> {
    let mut out = vec![Purse::default(); owners.len()];
    let mut left = total.files;
    for (i, waiting) in smallest_first(owners.iter().map(|o| o.len() as u128)) {
        out[i].files = owners[i].len().min(left.div_ceil(waiting));
        left -= out[i].files;
    }
    let counted: Vec<&[u64]> = owners
        .iter()
        .zip(&out)
        .map(|(o, p)| &o[..p.files])
        .collect();
    let need = |sizes: &&[u64]| sizes.iter().map(|s| u128::from(*s)).sum();
    let mut left = total.bytes;
    for (i, waiting) in smallest_first(counted.iter().map(need)) {
        let mut part = left.div_ceil(waiting as u64);
        for size in counted[i].iter() {
            if *size <= part {
                part -= size;
                left -= size;
                out[i].bytes += size;
            }
        }
    }
    out
}

/// The owners by what they need, each with how many of them are still to be served.
fn smallest_first(needs: impl Iterator<Item = u128>) -> impl Iterator<Item = (usize, usize)> {
    let mut order: Vec<(u128, usize)> = needs.zip(0..).collect();
    order.sort_unstable();
    let all = order.len();
    let order = order.into_iter().enumerate();
    order.map(move |(done, (_, i))| (i, all - done))
}

/// Full directory listings that all skill folders may read together, in units of
/// `Limits::max_dir_raw` (which bounds each folder), so a wide skill root cannot exhaust
/// memory.
pub const MAX_FULL_FOLDERS: usize = 16;

/// The raw directory entries that the skill folders may list together (#70).
pub struct Room {
    left: usize,
    cap: usize,
    /// Entries kept for each waiting folder, where the total allows it.
    floor: usize,
}

/// One folder as listed: what came out, the entries it took, and whether it has more.
pub struct Filled<T> {
    pub out: T,
    pub used: usize,
    pub cut: bool,
}

impl Room {
    /// The entries of one run.
    pub fn new(limits: &Limits) -> Room {
        Room {
            left: limits.max_dir_raw.saturating_mul(MAX_FULL_FOLDERS),
            cap: limits.max_dir_raw,
            floor: limits.max_dir_candidates,
        }
    }

    /// Lists a group of `folders`, which share what earlier groups left. `list` gets the
    /// place of a folder and the entries it may list: a full listing, unless that would
    /// take the floor from a folder still waiting. A folder cut by that rule is listed
    /// again with what the others left, so none is cut while the total is enough.
    // #76: what a folder holds is not known before it is listed.
    pub fn fill<T>(
        &mut self,
        folders: usize,
        mut list: impl FnMut(usize, usize) -> Filled<T>,
    ) -> Vec<T> {
        let floor = self.floor.min(self.left / folders.max(1));
        let mut out = Vec::new();
        for i in 0..folders {
            let kept = floor * (folders - 1 - i);
            let room = self.cap.min(self.left.saturating_sub(kept));
            let got = list(i, room);
            self.left -= got.used;
            out.push((room, got));
        }
        for (i, (room, got)) in out.iter_mut().enumerate().filter(|(_, o)| o.1.cut) {
            let more = self.cap.min(self.left + got.used);
            if more > *room {
                self.left += got.used;
                *got = list(i, more);
                self.left -= got.used;
            }
        }
        out.into_iter().map(|(_, got)| got.out).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn purse(files: usize, bytes: u64) -> Purse {
        Purse { files, bytes }
    }

    /// `n` owners of `files` files with `size` bytes each.
    fn owners(n: usize, files: usize, size: u64) -> Vec<Vec<u64>> {
        vec![vec![size; files]; n]
    }

    /// The fixed limits keep 128 files and 16 MiB for new owners.
    #[test]
    fn the_reserve_is_part_of_the_total() {
        let l = Limits::default();
        let part = Purse::claimable(&l);
        assert_eq!(part, purse(2_432, 240 * 1024 * 1024));
        let left = Purse::whole(&l).without(part);
        assert_eq!(left, purse(128, 16 * 1024 * 1024));
    }

    /// #76 (T5): over many mixes of demands the sum stays within the total, no owner gets
    /// more than it needs, and an owner that needs at most an equal part gets all of it.
    #[test]
    fn shares_stay_in_the_total_and_serve_small_owners() {
        let mut seed = 7u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % n
        };
        for _ in 0..500 {
            let total = purse(next(300) as usize, next(5_000));
            let owners: Vec<Vec<u64>> = (0..1 + next(40))
                .map(|_| (0..next(30)).map(|_| next(200)).collect())
                .collect();
            let got = shares(total, &owners);
            let files: usize = got.iter().map(|p| p.files).sum();
            let bytes: u64 = got.iter().map(|p| p.bytes).sum();
            assert!(files <= total.files && bytes <= total.bytes);
            let n = owners.len();
            for (need, got) in owners.iter().zip(&got) {
                let all = purse(need.len(), need.iter().sum());
                assert!(got.files <= all.files && got.bytes <= all.bytes);
                if all.files <= total.files / n && all.bytes <= total.bytes / n as u64 {
                    assert_eq!(*got, all);
                }
            }
        }
        assert!(shares(purse(5, 5), &[]).is_empty());
    }

    /// The numbers of the design: 64 owners of 80 files get 38 each, and 250 folders of 8
    /// files leave a folder of 41 whole.
    #[test]
    fn equal_parts_pass_on_what_is_not_used() {
        let total = Purse::claimable(&Limits::default());
        let got = shares(total, &owners(64, 80, 10));
        assert!(got.iter().all(|p| *p == purse(38, 380)));
        let mut mixed = owners(250, 8, 10);
        mixed.insert(0, vec![10; 41]);
        assert_eq!(shares(total, &mixed)[0], purse(41, 410));
    }

    /// Files are not cut in half: an equal part too small for one file passes on, so four
    /// of five files of 60 are read out of 240. More owners than files: the first in
    /// order are served.
    #[test]
    fn whole_files_are_planned() {
        let got = shares(purse(9, 240), &owners(5, 1, 60));
        let read = got.iter().filter(|p| p.bytes == 60).count();
        assert_eq!((read, got.len()), (4, 5));
        assert!(got.iter().all(|p| p.files == 1));
        let got = shares(purse(25, 99), &owners(30, 1, 1));
        let served: Vec<usize> = got.iter().map(|p| p.files).collect();
        assert_eq!(served, [vec![1; 25], vec![0; 5]].concat());
    }

    /// What each folder of `needs` entries may list, in order.
    fn lists(room: &mut Room, needs: &[usize]) -> Vec<usize> {
        room.fill(needs.len(), |i, allowed| Filled {
            out: allowed.min(needs[i]),
            used: allowed.min(needs[i]),
            cut: needs[i] > allowed,
        })
    }

    /// #76 (T9): an early folder of 300 entries among 250 is listed whole, and folders
    /// that use up the total leave a later one its floor.
    #[test]
    fn every_folder_keeps_a_floor_of_entries() {
        let l = Limits::default();
        let mut needs = vec![10; 250];
        needs[0] = 300;
        assert_eq!(lists(&mut Room::new(&l), &needs), needs);
        let mut needs = vec![4_096; 17];
        needs.push(200);
        let got = lists(&mut Room::new(&l), &needs);
        assert_eq!((got[0], got[16], got[17]), (4_096, 256, 200));
        assert!(got.iter().sum::<usize>() <= 4_096 * MAX_FULL_FOLDERS);
        // A second group shares only what the first left.
        let mut room = Room::new(&l);
        assert_eq!(lists(&mut room, &[4_096; 15]), [4_096; 15]);
        assert_eq!(lists(&mut room, &[4_096; 2]), [3_840, 256]);
    }

    /// #76: one folder is larger than what the floors of the others leave at first.
    /// Expected verdict: each folder is listed whole, at 256 and at 500 folders.
    #[test]
    fn no_folder_is_cut_while_the_entries_are_enough() {
        for (folders, first) in [(256, 300), (500, 200), (500, 4_096)] {
            let mut needs = vec![1; folders];
            needs[0] = first;
            assert_eq!(lists(&mut Room::new(&Limits::default()), &needs), needs);
        }
    }

    /// #76: a thousand files beside two owners of 100 MiB, and 520 beside four of 55 MiB.
    /// Expected verdict: both totals are enough, so nobody is cut.
    #[test]
    fn many_files_fit_beside_many_bytes() {
        let m = 1024 * 1024;
        for (files, large) in [(1_001, owners(2, 2, 50 * m)), (521, owners(4, 1, 55 * m))] {
            let mut all = vec![vec![1; files]];
            all.extend(large);
            let got = shares(Purse::claimable(&Limits::default()), &all);
            for (need, got) in all.iter().zip(&got) {
                assert_eq!(*got, purse(need.len(), need.iter().sum()));
            }
        }
    }

    /// #76: random needs, around totals that are sometimes enough and sometimes not.
    /// Expected verdict: files, bytes and entries are each cut only when the needs pass
    /// the total. Files and entries that are cut leave nothing unused, and no folder
    /// gets less than its floor.
    #[test]
    fn nothing_is_cut_when_everything_fits() {
        let mut seed = 76u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % n
        };
        let mut fits = [0; 3];
        for _ in 0..4_000 {
            // Most owners are small in one way and a few are large in one way.
            let n = 1 + next(20);
            let owners: Vec<Vec<u64>> = (0..n)
                .map(|_| {
                    let files = [3, 3, 3, 60][next(4) as usize];
                    let size = [5, 5, 5, 400][next(4) as usize];
                    (0..next(files)).map(|_| next(size)).collect()
                })
                .collect();
            let need = |o: &Vec<u64>| purse(o.len(), o.iter().sum());
            let files: usize = owners.iter().map(Vec::len).sum();
            let bytes: u64 = owners.iter().flatten().sum();
            // From half of the needs to one and a half.
            let some = |n: u64, r: u64| n / 2 + r * n / 8;
            let total = purse(some(files as u64, next(9)) as usize, some(bytes, next(9)));
            let got = shares(total, &owners);
            let used: usize = got.iter().map(|p| p.files).sum();
            assert_eq!(used, files.min(total.files));
            if files <= total.files && bytes <= total.bytes {
                fits[0] += 1;
                assert!(owners.iter().zip(&got).all(|(o, g)| need(o) == *g));
            } else if bytes <= total.bytes {
                fits[1] += 1;
                for (o, g) in owners.iter().zip(&got) {
                    assert_eq!(g.bytes, o[..g.files].iter().sum::<u64>());
                }
            }

            let needs: Vec<usize> = (0..1 + next(60))
                .map(|_| {
                    let most = [4, 4, 4, 40][next(4) as usize];
                    next(most) as usize
                })
                .collect();
            let limits = Limits {
                max_dir_raw: 1 + next(40) as usize,
                max_dir_candidates: 1 + next(20) as usize,
                ..Limits::default()
            };
            let total = limits.max_dir_raw * MAX_FULL_FOLDERS;
            let got = lists(&mut Room::new(&limits), &needs);
            let whole: Vec<usize> = needs.iter().map(|n| *n.min(&limits.max_dir_raw)).collect();
            let sum: usize = whole.iter().sum();
            assert_eq!(got.iter().sum::<usize>(), sum.min(total));
            if sum <= total {
                fits[2] += 1;
                assert_eq!(got, whole);
            }
            let floor = limits.max_dir_candidates.min(total / needs.len());
            assert!(whole.iter().zip(&got).all(|(w, g)| g >= w.min(&floor)));
        }
        assert!(fits.iter().all(|n| *n > 100), "{fits:?}");
    }
}
