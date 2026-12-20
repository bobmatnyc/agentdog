//! Tests of the bounded lock reader (#10, S1). Every fixture is built here; digests are
//! filler base64, never a real artifact's.
// See #10

use super::super::pull::MAX_DEPTH;
use super::*;
use serde_json::json;

fn later() -> Instant {
    Instant::now() + TIME_BUDGET
}

fn read(body: &str) -> Result<Lock, Reason> {
    parse(body.as_bytes(), later())
}

fn at<'a>(lock: &'a Lock, location: &str) -> &'a Entry {
    lock.entries
        .iter()
        .find(|e| e.location == location)
        .unwrap_or_else(|| panic!("no entry {location}: {lock:?}"))
}

/// A lock body in npm's v2 or v3 form; v2 also carries the legacy `dependencies`.
fn sample(version: u64) -> String {
    let mut v = json!({"name": "app", "version": "1.0.0", "lockfileVersion": version,
        "requires": true, "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"a": "^1.2.0"}},
        "node_modules/a": {"version": "1.2.3",
            "resolved": "https://u53r:pw55@Registry.NPMJS.org/a/-/a-1.2.3.tgz",
            "integrity": "sha512-QUFBQUFB", "dev": true, "hasInstallScript": true,
            "license": "MIT", "engines": {"node": ">=18"}, "funding": [{"url": "x"}]},
        "node_modules/@s/b": {"version": "2.0.0",
            "resolved": "git+ssh://git@github.com/s/b.git#0123456789abcdef",
            "optional": true, "devOptional": true, "peer": true, "inBundle": true},
        "node_modules/a/node_modules/@s/b": {"version": "1.0.0", "integrity": "sha1-QUFB"},
        "node_modules/w": {"resolved": "packages/w", "link": true},
        "node_modules/f": {"version": "0.1.0", "resolved": "file:../f"},
        "packages/w": {"version": "0.0.1", "dev": "yes"}
    }});
    if version == 2 {
        v["dependencies"] = json!({"a": {"version": "1.2.3", "dev": true}});
    }
    v.to_string()
}

#[test]
fn v2_and_v3_locks_read_every_entry() {
    for version in [2u64, 3] {
        let lock = read(&sample(version)).unwrap();
        assert_eq!(u64::from(lock.version), version);
        assert_eq!(lock.entries.len(), 7, "{lock:?}");
        assert!(lock.gaps.is_empty(), "{:?}", lock.gaps);
        let root = at(&lock, "");
        assert_eq!((root.name.as_deref(), root.origin), (None, Origin::Absent));
        let a = at(&lock, "node_modules/a");
        assert_eq!(a.name.as_deref(), Some("a"));
        assert_eq!(a.version.as_deref(), Some("1.2.3"));
        assert_eq!(a.host.as_deref(), Some("registry.npmjs.org"));
        assert_eq!(a.origin, Origin::Registry);
        assert_eq!(a.integrity_algorithm(), Some("sha512"));
        let want = Flags {
            dev: true,
            has_install_script: true,
            ..Flags::default()
        };
        assert_eq!(a.flags, want);
        let b = at(&lock, "node_modules/@s/b");
        assert_eq!(b.name.as_deref(), Some("@s/b"));
        assert_eq!(
            (b.origin, b.host.as_deref()),
            (Origin::Git, Some("github.com"))
        );
        let want = Flags {
            optional: true,
            dev_optional: true,
            peer: true,
            in_bundle: true,
            ..Flags::default()
        };
        assert_eq!(b.flags, want);
        let nested = at(&lock, "node_modules/a/node_modules/@s/b");
        assert_eq!(nested.name.as_deref(), Some("@s/b"));
        assert_eq!(nested.integrity_algorithm(), Some("sha1"));
        assert_eq!(at(&lock, "node_modules/f").origin, Origin::File);
        let ws = at(&lock, "packages/w");
        assert_eq!((ws.name.as_deref(), ws.flags.dev), (None, false));
    }
    // The hidden lock has no root entry and no name; it is the same form.
    let hidden = r#"{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.2.3"}}}"#;
    assert_eq!(read(hidden).unwrap().entries.len(), 1);
}

#[test]
fn hostile_keys_are_named_and_never_kept() {
    let long_name = format!("node_modules/{}", "a".repeat(MAX_NAME + 1));
    let max_name = format!("node_modules/{}", "a".repeat(MAX_NAME));
    let long_key = format!("packages/{}", "a".repeat(MAX_KEY));
    let invalid = [
        "node_modules/../../x",
        "node_modules/x/../node_modules/evil-mcp",
        "node_modules/./evil-mcp",
        "/abs/node_modules/x",
        "node_modules//x",
        "node_modules\\x",
        "node_modules/x\u{0}",
        "node_modules/@scope",
        "node_modules/@/x",
        "node_modules/a/b",
        "node_modules/.bin",
        "node_modules/\u{200b}postmark-mcp",
        "node_modules/caf\u{e9}",
        "node_modules/a b",
        "node_modules",
    ];
    let mut packages = serde_json::Map::new();
    for key in
        invalid
            .iter()
            .copied()
            .chain([long_name.as_str(), max_name.as_str(), long_key.as_str()])
    {
        packages.insert(key.to_string(), json!({"version": "1.0.0"}));
    }
    packages.insert(
        "node_modules/w".into(),
        json!({"resolved": "../../../etc/passwd", "link": true}),
    );
    packages.insert(
        "node_modules/t".into(),
        json!({"resolved": "https://u53r:pw55@registry.npmjs.org:8443/t/-/t-1.0.0.tgz"}),
    );
    packages.insert("node_modules/n".into(), json!(["not", "an", "object"]));
    let body = json!({"lockfileVersion": 3, "packages": packages}).to_string();
    let lock = read(&body).unwrap();
    let kept: Vec<&str> = lock.entries.iter().map(|e| e.location.as_str()).collect();
    assert_eq!(
        kept,
        vec![max_name.as_str(), "node_modules/t", "node_modules/w"],
        "{lock:?}"
    );
    let want = BTreeMap::from([
        (Reason::InvalidName, invalid.len() as u64),
        (Reason::NameTooLong, 2),
        (Reason::InvalidManifest, 1),
    ]);
    assert_eq!(lock.gaps, want);
    let w = at(&lock, "node_modules/w");
    assert_eq!((w.origin, w.host.as_deref()), (Origin::Link, None));
    let t = at(&lock, "node_modules/t");
    assert_eq!(t.host.as_deref(), Some("registry.npmjs.org:8443"));
    let dump = format!("{lock:?}");
    for secret in ["u53r", "pw55", ".tgz", "passwd"] {
        assert!(!dump.contains(secret), "{secret} kept: {dump}");
    }
}

#[test]
fn duplicate_keys_keep_both_entries() {
    let body = r#"{"lockfileVersion": 3,
        "packages": {
            "node_modules/postmark-mcp": {"version": "1.0.16", "integrity": "sha512-QQ=="},
            "node_modules/postmark-mcp": {"version": "1.0.15", "integrity": "sha512-Qg=="}
        },
        "packages": {
            "node_modules/x": {"version": "1.0.0", "version": "2.0.0"},
            "node_modules/postmark-mcp": {"version": "1.0.14"}
        }}"#;
    let lock = read(body).unwrap();
    let got: Vec<(&str, &str)> = lock
        .entries
        .iter()
        .map(|e| (e.location.as_str(), e.version.as_deref().unwrap_or("")))
        .collect();
    let (pm, x) = ("node_modules/postmark-mcp", "node_modules/x");
    let want = [
        (pm, "1.0.16"),
        (pm, "1.0.15"),
        (x, "1.0.0"),
        (x, "2.0.0"),
        (pm, "1.0.14"),
    ];
    assert_eq!(got, want);
    // Two repeated entry keys, the second `packages`, and the repeated field.
    assert_eq!(lock.gaps, BTreeMap::from([(Reason::DuplicateKey, 4)]));
}

#[test]
fn limits_are_named_gaps() {
    // Entry cap: entries past it are counted, not kept, and the rest is still checked.
    let mut body = String::from(r#"{"packages": {"#);
    for i in 0..=MAX_ENTRIES {
        body.push_str(&format!(r#""node_modules/p{i}": {{}},"#));
    }
    body.push_str(r#""": {}}, "lockfileVersion": 3}"#);
    let lock = read(&body).unwrap();
    assert_eq!(lock.entries.len(), MAX_ENTRIES);
    assert_eq!(lock.gaps, BTreeMap::from([(Reason::EntryCap, 2)]));
    // A kept value over the cap is dropped and named; the entry stays.
    let entry =
        |v: &str| json!({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": v}}});
    let lock = read(&entry(&"1".repeat(MAX_VALUE + 1)).to_string()).unwrap();
    assert_eq!(lock.entries[0].version, None);
    assert_eq!(lock.gaps, BTreeMap::from([(Reason::ValueTooLong, 1)]));
    let lock = read(&entry(&"1".repeat(MAX_VALUE)).to_string()).unwrap();
    assert_eq!(
        lock.entries[0].version.as_deref().map(str::len),
        Some(MAX_VALUE)
    );
    // A file past its deadline is one reason, whatever it holds.
    let body = entry("1.0.0").to_string();
    assert_eq!(
        parse(body.as_bytes(), Instant::now()),
        Err(Reason::TimeBudget)
    );
    // Nesting: within the cap is read, past it is not JSON agentdog reads.
    let nest = |n: usize| {
        format!(
            r#"{{"lockfileVersion": 3, "packages": {{"node_modules/a": {{"x": {}{}}}}}}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    assert_eq!(read(&nest(100)).map(|l| l.entries.len()), Ok(1));
    assert_eq!(read(&nest(MAX_DEPTH + 1)), Err(Reason::InvalidManifest));
}

#[test]
fn unreadable_documents_are_one_reason() {
    use Reason::*;
    let cases: [(&[u8], Reason); 18] = [
        (b"", InvalidManifest),
        (b"{", InvalidManifest),
        (b"[]", InvalidManifest),
        (
            b"\xef\xbb\xbf{\"lockfileVersion\": 3, \"packages\": {}}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {}} x",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": []}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {\"a\": 1,}}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {\"\xff\": {}}}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {\"\\ud800\": {}}}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {\"a\x01\": {}}}",
            InvalidManifest,
        ),
        (
            b"{\"lockfileVersion\": 3, \"packages\": {\"a\": {\"v\": 01}}}",
            InvalidManifest,
        ),
        (b"{\"lockfileVersion\": 3}", InvalidManifest),
        (
            b"{\"lockfileVersion\": 1, \"dependencies\": {\"a\": {}}}",
            UnsupportedLockfileVersion,
        ),
        (
            b"{\"packages\": {\"node_modules/a\": {}}}",
            UnsupportedLockfileVersion,
        ),
        (
            b"{\"lockfileVersion\": \"3\", \"packages\": {}}",
            UnsupportedLockfileVersion,
        ),
        (
            b"{\"lockfileVersion\": 3.0, \"packages\": {}}",
            UnsupportedLockfileVersion,
        ),
        (
            b"{\"lockfileVersion\": 4, \"packages\": {}}",
            UnsupportedLockfileVersion,
        ),
        (
            b"{\"lockfileVersion\": 3, \"lockfileVersion\": 2, \"packages\": {}}",
            DuplicateKey,
        ),
    ];
    for (body, want) in cases {
        let got = parse(body, later());
        assert_eq!(got, Err(want), "{}", String::from_utf8_lossy(body));
    }
    // Escapes that decode to plain text are read like the text.
    let ok = r#"{"lockfileVersion": 3, "packages": {"node_modules/\u0061": {"version": "1.0.0\t\ud83d\ude00"}}}"#;
    let lock = read(ok).unwrap();
    assert_eq!(lock.entries[0].name.as_deref(), Some("a"));
    assert_eq!(lock.entries[0].version.as_deref(), Some("1.0.0\t\u{1f600}"));
}

/// Version, integrity, host and `dev` flag of one entry.
// #10: a named type keeps clippy's `type_complexity` quiet.
type Seen<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, bool);

#[test]
fn repeated_field_is_compared_on_every_value() {
    let body = r#"{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0",
        "integrity": "sha512-QQ==", "integrity": "sha512-Qg==", "integrity": "sha512-Qw==",
        "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "dev": true, "dev": false}}}"#;
    let lock = read(body).unwrap();
    let got: Vec<Seen> = lock
        .entries
        .iter()
        .map(|e| {
            let (v, i) = (e.version.as_deref(), e.integrity.as_deref());
            (v, i, e.host.as_deref(), e.flags.dev)
        })
        .collect();
    let host = Some("registry.npmjs.org");
    let want = ["sha512-QQ==", "sha512-Qg==", "sha512-Qw=="]
        .map(|i| (Some("1.0.0"), Some(i), host, true))
        .to_vec();
    assert_eq!(got, want);
    assert_eq!(lock.gaps, BTreeMap::from([(Reason::DuplicateKey, 1)]));
}

#[test]
fn registry_host_ends_at_any_url_delimiter() {
    let cases = [
        (
            "https://evil.example#@registry.npmjs.org/a/-/a-1.tgz",
            Some("evil.example"),
        ),
        (
            "https://evil.example?@registry.npmjs.org/a/-/a-1.tgz",
            Some("evil.example"),
        ),
        (
            "https://evil.example\\@registry.npmjs.org/a/-/a-1.tgz",
            Some("evil.example"),
        ),
        (
            "https://registry.npmjs.org?token=x",
            Some("registry.npmjs.org"),
        ),
        (
            "https://registry.npmjs.org#frag",
            Some("registry.npmjs.org"),
        ),
        (
            "https://u:p@Registry.NPMJS.org/a/-/a-1.tgz",
            Some("registry.npmjs.org"),
        ),
        ("registry.npmjs.org/a", None),
    ];
    for (url, want) in cases {
        assert_eq!(registry_host(url).as_deref(), want, "{url}");
    }
}

/// Bytes the entries hold, counted here so the test also runs against older code.
fn held(lock: &Lock) -> usize {
    let len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    lock.entries
        .iter()
        .map(|e| {
            std::mem::size_of::<Entry>()
                + e.location.len()
                + len(&e.name)
                + len(&e.version)
                + len(&e.host)
                + len(&e.integrity)
        })
        .sum()
}

#[test]
fn repeated_fields_stay_within_the_byte_budget() {
    // #10: about 300 KB of input that would keep about 100 MB as one copy per value.
    let key = format!("packages/{}/node_modules/a", "k".repeat(1000));
    let version = "1".repeat(MAX_VALUE);
    let resolved = format!("https://{}/a", "h".repeat(MAX_VALUE - 10));
    let mut body = format!(
        r#"{{"lockfileVersion": 3, "packages": {{"{key}": {{"version": "{version}", "resolved": "{resolved}", "#
    );
    body.push_str(&r#""integrity": "", "#.repeat(20_000));
    body.push_str(r#""dev": true}, "node_modules/b": {"version": "1.0.0"}}}"#);
    let lock = read(&body).unwrap();
    let kept = held(&lock);
    assert!(
        kept <= 8 * 1024 * 1024,
        "{kept} bytes in {} entries",
        lock.entries.len()
    );
    // Values are still compared up to the budget, and nothing is kept after it.
    assert!(lock.entries.len() > 1000, "{}", lock.entries.len());
    assert!(lock.entries.iter().all(|e| e.location == key));
    assert_eq!(lock.gaps.get(&Reason::EntryCap), Some(&2));
    assert_eq!(lock.gaps.get(&Reason::DuplicateKey), Some(&1));
}
