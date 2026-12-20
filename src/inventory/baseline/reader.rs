//! Reads a schema 2 baseline straight into typed fields.
//!
//! Why: issue #75. A baseline can be near 96 MiB, and a generic JSON tree of it would take
//! several times that in memory. `serde_json` alone has no way to name the fields of a
//! struct, so this reads the object structure here and leaves each string to it.
//! What: `read` takes the fields in any order and returns `None` for a wrong type, an
//! unknown or missing field, a digest that is not 32 hex characters, a file that ends
//! early, or text after the object. `created_at` and, in a skill, `hash`, `files` and
//! `roots` may be missing; so may `config_roots`. Each says what an older baseline lacked.
//! Test: `baseline_round_trips_and_rejects_garbage`, `every_cut_of_a_baseline_is_refused`.
// See #75

use std::collections::BTreeMap;
use std::io::{BufReader, Read};

use super::{Config, ConfigRoot, SCHEMA_VERSION, Skill, Stored};
use crate::inventory::digest::{self, Digest};

/// The JSON tokens of `input`, one byte of lookahead.
struct Json<R: Read> {
    input: std::io::Bytes<BufReader<R>>,
    peeked: Option<u8>,
    /// The string being read, with its quotes; reused.
    raw: Vec<u8>,
}

pub(super) fn read(input: impl Read) -> Option<Stored> {
    let mut j = Json {
        input: BufReader::with_capacity(64 * 1024, input).bytes(),
        peeked: None,
        raw: Vec::new(),
    };
    let stored = j.baseline()?;
    j.end().then_some(stored)
}

impl<R: Read> Json<R> {
    fn byte(&mut self) -> Option<u8> {
        match self.peeked.take() {
            Some(b) => Some(b),
            None => self.input.next()?.ok(),
        }
    }

    /// The next byte that is not white space.
    fn token(&mut self) -> Option<u8> {
        loop {
            let b = self.byte()?;
            if !b.is_ascii_whitespace() {
                return Some(b);
            }
        }
    }

    fn expect(&mut self, want: u8) -> Option<()> {
        (self.token()? == want).then_some(())
    }

    /// True when only white space is left; a read error is not an end.
    fn end(&mut self) -> bool {
        loop {
            match self.peeked.take().map(Ok).or_else(|| self.input.next()) {
                None => return true,
                Some(Ok(b)) if b.is_ascii_whitespace() => {}
                Some(_) => return false,
            }
        }
    }

    /// Reads a string into `raw`, with its quotes.
    fn raw_string(&mut self) -> Option<()> {
        self.expect(b'"')?;
        self.raw.clear();
        self.raw.push(b'"');
        loop {
            let b = self.byte()?;
            self.raw.push(b);
            match b {
                b'"' => return Some(()),
                b'\\' => {
                    let escaped = self.byte()?;
                    self.raw.push(escaped);
                }
                _ => {}
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        self.raw_string()?;
        serde_json::from_slice(&self.raw).ok()
    }

    fn digest(&mut self) -> Option<Digest> {
        self.raw_string()?;
        digest::parse(&self.raw[1..self.raw.len() - 1])
    }

    fn boolean(&mut self) -> Option<bool> {
        let (rest, value) = match self.token()? {
            b't' => (&b"rue"[..], true),
            b'f' => (&b"alse"[..], false),
            _ => return None,
        };
        for want in rest {
            if self.byte()? != *want {
                return None;
            }
        }
        Some(value)
    }

    /// The schema version, the only number in the file.
    fn version(&mut self) -> Option<()> {
        self.expect(b'0' + SCHEMA_VERSION)?;
        let next = self.token()?;
        self.peeked = Some(next);
        matches!(next, b',' | b'}').then_some(())
    }

    /// Reads `item`s separated by commas up to `close`.
    fn items(
        &mut self,
        open: u8,
        close: u8,
        mut item: impl FnMut(&mut Self) -> Option<()>,
    ) -> Option<()> {
        self.expect(open)?;
        let first = self.token()?;
        if first == close {
            return Some(());
        }
        self.peeked = Some(first);
        loop {
            item(self)?;
            match self.token()? {
                b',' => {}
                b if b == close => return Some(()),
                _ => return None,
            }
        }
    }

    /// Reads an object; `field` reads the value of each key.
    fn object(&mut self, mut field: impl FnMut(&mut Self, String) -> Option<()>) -> Option<()> {
        self.items(b'{', b'}', |j| {
            let key = j.string()?;
            j.expect(b':')?;
            field(j, key)
        })
    }

    /// A list of digests, sorted for lookups.
    fn digests(&mut self) -> Option<Vec<Digest>> {
        let mut out = self.digests_in_order()?;
        out.sort_unstable();
        out.shrink_to_fit();
        Some(out)
    }

    fn digests_in_order(&mut self) -> Option<Vec<Digest>> {
        let mut out = Vec::new();
        self.items(b'[', b']', |j| {
            out.push(j.digest()?);
            Some(())
        })?;
        Some(out)
    }

    fn hashes(&mut self) -> Option<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        self.object(|j, key| {
            out.insert(key, j.string()?);
            Some(())
        })?;
        Some(out)
    }

    fn config_roots(&mut self) -> Option<Vec<ConfigRoot>> {
        let mut out = Vec::new();
        self.items(b'[', b']', |j| {
            let (mut id, mut unread) = (None, None);
            j.object(|j, key| {
                match key.as_str() {
                    "id" => id = Some(j.digests_in_order()?),
                    "unread" => unread = Some(j.digests()?),
                    _ => return None,
                }
                Some(())
            })?;
            out.push(ConfigRoot {
                id: id?,
                unread: unread?,
            });
            Some(())
        })?;
        Some(out)
    }

    fn skill(&mut self) -> Option<Skill> {
        let (mut hash, mut files) = (None, None);
        let (mut unread, mut roots) = (None, None);
        self.object(|j, key| {
            match key.as_str() {
                "hash" => hash = Some(j.string()?),
                "files" => files = Some(j.hashes()?),
                "unread" => unread = Some(j.digests()?),
                "roots" => roots = Some(j.digests()?),
                _ => return None,
            }
            Some(())
        })?;
        Some(Skill {
            hash,
            files,
            unread: unread?,
            roots,
        })
    }

    fn baseline(&mut self) -> Option<Stored> {
        let (mut version, mut created_at, mut rest) = (None, None, None);
        let (mut capped, mut files, mut roots) = (None, None, None);
        let (mut skills, mut skill_unread) = (None, None);
        self.object(|j, key| {
            match key.as_str() {
                "schema_version" => version = Some(j.version()?),
                "created_at" => created_at = Some(j.string()?),
                "rest" => rest = Some(j.boolean()?),
                "capped" => capped = Some(j.digests()?),
                "config" => files = Some(j.hashes()?),
                "config_roots" => roots = Some(j.config_roots()?),
                "skills" => {
                    let mut all = BTreeMap::new();
                    j.object(|j, key| {
                        all.insert(key, j.skill()?);
                        Some(())
                    })?;
                    skills = Some(all);
                }
                "skill_unread" => skill_unread = Some(j.digests()?),
                _ => return None,
            }
            Some(())
        })?;
        version?;
        Some(Stored {
            created_at,
            rest: rest?,
            capped: capped?,
            config: Some(Config {
                files: files?,
                roots,
                all_unread: false,
            }),
            skills: skills?,
            skill_files: true,
            skill_unread: skill_unread?,
            skills_unread: false,
        })
    }
}
