//! Fixed-size names for paths the baseline could not read.
//!
//! Why: issue #75. Names and counts in a scanned folder are untrusted, so the baseline
//! cannot keep the text of every path it did not read. A digest has one size whatever the
//! name, and a later run can still ask whether a path it sees was read.
//! What: `of(tag, path)` is
//! `SHA-256("agentdog-baseline-2\0" | tag | le64(len F) | F | le64(len N) | N)[..16]`,
//! with `N` the last component and `F` = `SHA-256(tag | le64(len P) | P)` over the raw
//! bytes `P` of the parent path. `/` has an empty `P` and an empty `N`. Each field has its
//! length, so no two inputs share an encoding. `Dirs` computes `F` once per folder.
//! `given` is the text form of a root argument. A digest keeps accidents and hostile names
//! apart; it does not authenticate the baseline.
//! Test: `digest_matches_its_definition`, `digests_keep_tags_folders_and_bytes_apart`,
//! `given_paths_are_normalised_as_text`.
// See #75

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::sha256::Sha256;

/// The first 16 bytes of the SHA-256.
pub type Digest = [u8; 16];

const LABEL: &[u8] = b"agentdog-baseline-2\0";

/// What a path is to the baseline. The same path under two tags gives two digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Tag {
    /// A path under a config root.
    Config = b'c',
    /// A path under a skill root.
    Skill = b's',
    /// The identity of a config root.
    ConfigRoot = b'C',
    /// The identity of a skill root.
    SkillRoot = b'S',
}

fn field(h: &mut Sha256, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// A folder's prefix hash `F`, shared by the digests of its entries.
pub struct Dir {
    tag: Tag,
    prefix: [u8; 32],
}

impl Dir {
    pub fn new(tag: Tag, parent: &OsStr) -> Dir {
        let mut h = Sha256::default();
        h.update(&[tag as u8]);
        field(&mut h, parent.as_bytes());
        Dir {
            tag,
            prefix: h.finish_bytes(),
        }
    }

    /// The digest of the entry `name` of this folder.
    pub fn entry(&self, name: &OsStr) -> Digest {
        let mut h = Sha256::default();
        h.update(LABEL);
        h.update(&[self.tag as u8]);
        field(&mut h, &self.prefix);
        field(&mut h, name.as_bytes());
        let mut out = [0; 16];
        out.copy_from_slice(&h.finish_bytes()[..16]);
        out
    }
}

/// Digests of many paths, with `F` kept while the parent stays the same.
pub struct Dirs {
    tag: Tag,
    last: Option<(PathBuf, Dir)>,
}

impl Dirs {
    pub fn new(tag: Tag) -> Dirs {
        Dirs { tag, last: None }
    }

    /// The digest of `path`, which is absolute and has no `.` or `..` component.
    pub fn of(&mut self, path: &Path) -> Digest {
        let parent = path.parent().unwrap_or(Path::new(""));
        let name = path.file_name().unwrap_or_default();
        match &self.last {
            Some((p, dir)) if p == parent => dir.entry(name),
            _ => {
                let dir = Dir::new(self.tag, parent.as_os_str());
                let d = dir.entry(name);
                self.last = Some((parent.to_path_buf(), dir));
                d
            }
        }
    }
}

/// The digest of one path; see `Dirs::of`.
pub fn of(tag: Tag, path: &Path) -> Digest {
    Dirs::new(tag).of(path)
}

/// A root argument as text only: absolute against the working directory, with no `.`,
/// `..`, repeated or trailing slash. No link is read, so a deleted root keeps its form.
pub fn given(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in super::absolute(path).components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

/// 32 lowercase hex characters.
pub fn hex(d: &Digest) -> [u8; 32] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0; 32];
    for (i, b) in d.iter().enumerate() {
        out[2 * i] = HEX[usize::from(b >> 4)];
        out[2 * i + 1] = HEX[usize::from(b & 15)];
    }
    out
}

/// The digest `hex` wrote; `None` for any other text.
pub fn parse(text: &[u8]) -> Option<Digest> {
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    if text.len() != 32 {
        return None;
    }
    let mut out = [0; 16];
    for (i, pair) in text.chunks_exact(2).enumerate() {
        out[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The byte string of the definition, built by hand for one path and for `/`.
    #[test]
    fn digest_matches_its_definition() {
        for (path, parent, name) in [("/r/a", "/r", "a"), ("/a", "/", "a"), ("/", "", "")] {
            let mut p = b"c".to_vec();
            p.extend((parent.len() as u64).to_le_bytes());
            p.extend(parent.as_bytes());
            let mut h = Sha256::default();
            h.update(&p);
            let mut d = b"agentdog-baseline-2\0c".to_vec();
            d.extend(32u64.to_le_bytes());
            d.extend(h.finish_bytes());
            d.extend((name.len() as u64).to_le_bytes());
            d.extend(name.as_bytes());
            let mut h = Sha256::default();
            h.update(&d);
            let got = of(Tag::Config, Path::new(path));
            assert_eq!(hex(&got), h.finish().as_bytes()[..32], "{path}");
            assert_eq!(parse(&hex(&got)), Some(got));
        }
        assert_eq!(parse(&[b'A'; 32]), None);
        assert_eq!(parse(&[b'a'; 31]), None);
    }

    #[test]
    fn digests_keep_tags_folders_and_bytes_apart() {
        let path = |b: &[u8]| PathBuf::from(OsStr::from_bytes(b));
        let tags = [Tag::Config, Tag::Skill, Tag::ConfigRoot, Tag::SkillRoot];
        let paths: [&[u8]; 6] = [b"/", b"/a", b"/a/b", b"/b/a", b"/a/\xfe", b"/a/\xff"];
        let mut seen = BTreeSet::new();
        for tag in tags {
            let mut dirs = Dirs::new(tag);
            for p in paths {
                assert_eq!(dirs.of(&path(p)), of(tag, &path(p)));
                seen.insert(of(tag, &path(p)));
            }
        }
        assert_eq!(seen.len(), tags.len() * paths.len());
    }

    #[test]
    fn given_paths_are_normalised_as_text() {
        for text in ["/x/r", "/x/r/", "/x//r", "/x/./r/.", "/x/y/../r", "/../x/r"] {
            let path = given(Path::new(text));
            assert_eq!(path.as_os_str(), "/x/r", "{text}");
        }
        assert_eq!(given(Path::new("/")).as_os_str(), "/");
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(given(Path::new("r/")), cwd.join("r"));
    }
}
