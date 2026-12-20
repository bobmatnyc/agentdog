//! The scan budget of each owner: a config root, a skill folder, a package, a launcher.
//!
//! Why: issue #76. The file and byte limits were used up in scan order, so one full
//! repository or a flood of skill folders left every later owner unread.
//! What: `shares` splits a `Purse` of files and bytes over owners. Each owner may use an
//! equal part of what is left, the smallest demand goes first, and what an owner does not
//! use passes on. `claimable` is the part of the run's limits that owners of the baseline
//! share (`known`); the rest is a reserve, so a new owner is always looked at. `Room`
//! splits the raw directory entries of all skill folders with a floor per folder.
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
/// Returns what each owner may read, which is also what it will use: the owner with the
/// smallest demand goes first and may take an equal part, rounded up, of what is left. A
/// file larger than the rest of that part is not read and still counts as one file, as in
/// `Scanner::read_open`. An owner that needs at most `total / owners` gets all of it.
// #76: planned per file. An equal part in bytes alone would leave five owners with one
// 60 MiB file each all unread out of 240 MiB.
pub fn shares(total: Purse, owners: &[Vec<u64>]) -> Vec<Purse> {
    let mut out = vec![Purse::default(); owners.len()];
    let mut order: Vec<(u128, usize)> = owners
        .iter()
        .enumerate()
        .map(|(i, sizes)| {
            let bytes: u128 = sizes.iter().map(|s| u128::from(*s)).sum();
            // Compare files/total with bytes/total without dividing.
            let files = sizes.len() as u128 * u128::from(total.bytes);
            (files.max(bytes * total.files as u128), i)
        })
        .collect();
    order.sort_unstable();
    let mut left = total;
    for (done, (_, owner)) in order.into_iter().enumerate() {
        let waiting = owners.len() - done;
        let part = Purse {
            files: left.files.div_ceil(waiting),
            bytes: left.bytes.div_ceil(waiting as u64),
        };
        let used = &mut out[owner];
        for size in owners[owner].iter().take(part.files) {
            used.files += 1;
            if *size <= part.bytes - used.bytes {
                used.bytes += size;
            }
        }
        left = left.without(*used);
    }
    out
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
    waiting: usize,
}

impl Room {
    /// The entries of one run.
    pub fn new(limits: &Limits) -> Room {
        Room {
            left: limits.max_dir_raw.saturating_mul(MAX_FULL_FOLDERS),
            cap: limits.max_dir_raw,
            floor: limits.max_dir_candidates,
            waiting: 0,
        }
    }

    /// Starts a group of `folders`, which share what earlier groups left.
    pub fn split(&mut self, folders: usize) {
        self.waiting = folders;
        self.floor = self.floor.min(self.left / folders.max(1));
    }

    /// The entries the next folder of the group may list: a full listing, unless that
    /// would take the floor from a folder still waiting.
    // #76: a plain equal part would cut a folder of 300 entries among 250 small ones.
    pub fn next(&mut self) -> usize {
        self.waiting = self.waiting.saturating_sub(1);
        let kept = self.floor * self.waiting;
        self.cap.min(self.left.saturating_sub(kept))
    }

    /// Takes the `entries` that a folder listed.
    pub fn take(&mut self, entries: usize) {
        self.left = self.left.saturating_sub(entries);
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
        room.split(needs.len());
        let one = |need: &usize| {
            let got = room.next().min(*need);
            room.take(got);
            got
        };
        needs.iter().map(one).collect()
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
}
