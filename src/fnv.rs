//! 64-bit FNV-1a hashing for incident dedup keys only.
//!
//! Why: an incident key must be short and stable across replay. A collision merges two
//! incidents and gives an attacker nothing, so a non-cryptographic hash is enough here.
//! Evidence hashes, cursor head hashes and baselines use `crate::sha256` instead.
//! Test: `fnv1a64_matches_published_vectors`, `key_hex_is_hash_of_joined_fields`.
// See #8

const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// Incremental FNV-1a 64 state.
#[derive(Debug, Clone, Copy)]
struct Fnv64(u64);

impl Fnv64 {
    /// A fresh hasher at the FNV-1a offset basis.
    fn new() -> Self {
        Fnv64(OFFSET_BASIS)
    }

    /// Mixes `bytes` into the state.
    fn write(&mut self, bytes: &[u8]) -> &mut Self {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(PRIME);
        }
        self
    }

    /// The current hash value.
    fn finish(&self) -> u64 {
        self.0
    }
}

/// FNV-1a 64 of `bytes`.
pub fn hash(bytes: &[u8]) -> u64 {
    Fnv64::new().write(bytes).finish()
}

/// FNV-1a 64 of `fields` joined by `|`, as 16 lowercase hex digits.
///
/// Why: the incident key must be stable across replay and restart, so it is a pure
/// function of the key fields.
/// What: hashes `f0 | f1 | ...` (the separator is part of the input, so `["a|b"]` and
/// `["a", "b"]` collide by design only when the joined text is equal).
/// Test: `key_hex_is_hash_of_joined_fields`.
pub fn key_hex(fields: &[&str]) -> String {
    let mut h = Fnv64::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            h.write(b"|");
        }
        h.write(f.as_bytes());
    }
    hex(h.finish())
}

/// Formats a hash as 16 lowercase hex digits.
pub fn hex(v: u64) -> String {
    format!("{v:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Published FNV-1a 64 test vectors (Fowler/Noll/Vo reference test suite).
    #[test]
    fn fnv1a64_matches_published_vectors() {
        let cases: [(&[u8], u64); 5] = [
            (b"", 0xcbf2_9ce4_8422_2325),
            (b"a", 0xaf63_dc4c_8601_ec8c),
            (b"b", 0xaf63_df4c_8601_f1a5),
            (b"foobar", 0x8594_4171_f739_67e8),
            (b"chongo was here!\n", 0x4681_0940_eff5_f915),
        ];
        for (input, want) in cases {
            assert_eq!(
                hash(input),
                want,
                "input={:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn incremental_writes_equal_one_shot() {
        let mut h = Fnv64::new();
        h.write(b"foo").write(b"bar");
        assert_eq!(h.finish(), hash(b"foobar"));
    }

    #[test]
    fn key_hex_is_hash_of_joined_fields() {
        assert_eq!(key_hex(&["a", "b"]), hex(hash(b"a|b")));
        assert_eq!(key_hex(&["foobar"]), "85944171f73967e8");
        assert_ne!(key_hex(&["a", "b"]), key_hex(&["b", "a"]));
    }
}
