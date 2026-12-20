//! Inert fixtures for `agentdog inventory`, built in temp directories.
//!
//! Each incident fixture names the row of the table in `docs/research/agentic-attacks.md`
//! it is derived from and the verdict it expects. Every run passes explicit roots and a
//! temp `HOME`, so no test reads the real home directory or the default roots.
// See #12

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

// The crate's own SHA-256, to prove a secret's hash never appears in output.
#[path = "../src/sha256.rs"]
mod sha256;

/// A canonical temp directory removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("agentdog-it-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `agentdog inventory --json <args>` with a clean environment and `HOME` in `home`.
fn inventory(home: &Path, args: &[&Path], flags: &[&str]) -> (i32, Value) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin");
    cmd.arg("inventory").arg("--json");
    let mut words = flags.iter();
    for path in args {
        cmd.arg(words.next().expect("one flag per path")).arg(path);
    }
    let out = cmd.output().unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap_or(-1), json)
}

/// Standard fixture layout: skills, node_modules, bin, state, all under one temp dir.
struct Layout {
    t: Tmp,
    skills: PathBuf,
    npm: PathBuf,
    bin: PathBuf,
    state: PathBuf,
}

impl Layout {
    fn new(tag: &str) -> Layout {
        let t = Tmp::new(tag);
        Layout {
            skills: t.dir("skills"),
            npm: t.dir("lib/node_modules"),
            bin: t.dir("bin"),
            state: t.0.join("state"),
            t,
        }
    }

    fn scan(&self) -> (i32, Value) {
        inventory(
            &self.t.0,
            &[&self.skills, &self.npm, &self.bin, &self.state],
            &["--skill-root", "--npm-root", "--bin-root", "--state-dir"],
        )
    }

    fn skill(&self, name: &str, body: &str) -> PathBuf {
        let d = self.skills.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("SKILL.md"), body).unwrap();
        d
    }

    fn package(&self, name: &str, version: &str) -> PathBuf {
        let d = self.npm.join(name);
        std::fs::create_dir_all(&d).unwrap();
        let manifest = format!(r#"{{"name":"{name}","version":"{version}","bin":"cli.js"}}"#);
        std::fs::write(d.join("package.json"), manifest).unwrap();
        d
    }
}

fn rules(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect()
}

fn gap_reasons(report: &Value) -> Vec<(String, String)> {
    report["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            let path = g["path"].as_str().unwrap();
            let name = Path::new(path).file_name().unwrap().to_string_lossy();
            (name.into_owned(), g["reason"].as_str().unwrap().to_string())
        })
        .collect()
}

fn items<'a>(report: &'a Value, kind: &str) -> Vec<&'a Value> {
    report["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == kind)
        .collect()
}

fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// Row 18 (CamoLeak; no host evidence): empty roots give an empty, clean, exit-0 report.
/// Expected verdict: no items, no findings, no gaps.
#[test]
fn row18_empty_roots_report_nothing() {
    let l = Layout::new("row18");
    let (code, r) = l.scan();
    assert_eq!(code, 0);
    assert_eq!(r["items"], Value::Array(vec![]));
    assert_eq!(r["findings"], Value::Array(vec![]));
    assert_eq!(r["gaps"], Value::Array(vec![]));
    assert_eq!(r["coverage"], "ok");
    assert_eq!(r["baseline"]["status"], "first_run");
}

/// Row 12 (cline@2.3.0 global install): the exact advisory version raises a finding,
/// the next version does not, and the planted launcher is never run.
/// Expected verdict: finding for 2.3.0, none for 2.3.1, marker file never created.
#[test]
fn row12_cline_advisory_and_launcher_never_runs() {
    let l = Layout::new("row12");
    let marker = l.t.0.join("launcher-ran");
    let launcher = l.bin.join("cline");
    std::fs::write(
        &launcher,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&launcher).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&launcher, perms).unwrap();

    for (version, expected) in [("2.3.0", 1), ("2.3.1", 0)] {
        l.package("cline", version);
        let (code, r) = l.scan();
        assert_eq!(code, 0);
        let hits: Vec<&Value> = r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == "package.advisory_match")
            .collect();
        assert_eq!(hits.len(), expected, "version {version}");
        if expected == 1 {
            assert_eq!(hits[0]["advisory"]["id"], "GHSA-9ppg-jx86-fqw7");
            assert_eq!(hits[0]["version"], "2.3.0");
        }
        let pkg = &items(&r, "npm_package")[0];
        assert_eq!(
            (pkg["version"].as_str(), pkg["harness"].as_str()),
            (Some(version), Some("cline"))
        );
        assert_eq!(pkg["bins"], serde_json::json!(["cline"]));
        let cli = &items(&r, "cli_launcher")[0];
        assert_eq!(cli["version"], Value::Null);
        assert!(cli["content_hash"].as_str().unwrap().starts_with("sha256:"));
    }
    assert!(!marker.exists(), "the launcher was executed");
    // Sensitivity check: the planted launcher does create the marker when run, so the
    // assertion above can fail. Only the test runs it, never the inventory.
    assert!(
        Command::new(&launcher)
            .env_clear()
            .status()
            .unwrap()
            .success()
    );
    assert!(marker.exists());
}

/// Row 1 (Nx "s1ngularity"): a malicious nx global install is flagged; the agent CLIs
/// the payload drove are inventoried with their harness, versions from manifests.
/// Expected verdict: one advisory finding (nx), agent CLI packages listed, no finding.
#[test]
fn row1_nx_flagged_and_agent_clis_listed() {
    let l = Layout::new("row1");
    l.package("nx", "21.5.0");
    l.package("@anthropic-ai/claude-code", "9.9.9");
    l.package("@google/gemini-cli", "9.9.9");
    let (_, r) = l.scan();
    assert_eq!(rules(&r), vec!["package.advisory_match"]);
    assert_eq!(r["findings"][0]["name"], "nx");
    let harnesses: Vec<&str> = items(&r, "npm_package")
        .iter()
        .filter_map(|i| i["harness"].as_str())
        .collect();
    assert_eq!(harnesses, vec!["claude_code", "gemini_cli"]);
}

/// Row 6 (postmark-mcp 1.0.16): the malicious release is flagged with no advisory id;
/// the clean prior release is quiet.
/// Expected verdict: finding for 1.0.16 only.
#[test]
fn row6_postmark_mcp_exact_version() {
    let l = Layout::new("row6");
    for (version, expected) in [("1.0.16", 1), ("1.0.15", 0)] {
        l.package("postmark-mcp", version);
        let (_, r) = l.scan();
        assert_eq!(rules(&r).len(), expected, "version {version}");
        if expected == 1 {
            assert_eq!(r["findings"][0]["advisory"]["id"], Value::Null);
        }
    }
}

/// Row 8 (mcp-remote CVE-2025-6514): a vulnerable but not malicious version has no exact
/// malicious-release entry, matching the row's "Missed" verdict.
/// Expected verdict: item listed, no finding.
#[test]
fn row8_vulnerability_is_not_a_malicious_release() {
    let l = Layout::new("row8");
    l.package("mcp-remote", "0.1.15");
    let (_, r) = l.scan();
    assert_eq!(items(&r, "npm_package").len(), 1);
    assert!(rules(&r).is_empty());
}

/// Row 5 (Amazon Q extension 1.84.0): the editor extension is outside the inventory's
/// roots; a `q` launcher is listed with no version, because it is never run.
/// Expected verdict: launcher item, no finding (the row's "Missed").
#[test]
fn row5_q_launcher_listed_without_version() {
    let l = Layout::new("row5");
    let ext =
        l.t.dir("editor/extensions/amazonwebservices.amazon-q-vscode-1.84.0");
    std::fs::write(
        ext.join("package.json"),
        r#"{"name":"amazon-q-vscode","version":"1.84.0"}"#,
    )
    .unwrap();
    let q = l.bin.join("q");
    std::fs::write(&q, "#!/bin/sh\nexit 0\n").unwrap();
    let mut perms = std::fs::metadata(&q).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&q, perms).unwrap();
    let (_, r) = l.scan();
    let cli = items(&r, "cli_launcher");
    assert_eq!(
        (cli.len(), cli[0]["harness"].as_str()),
        (1, Some("amazon_q"))
    );
    assert_eq!(cli[0]["version"], Value::Null);
    assert!(items(&r, "npm_package").is_empty() && rules(&r).is_empty());
}

/// Rows 9 and 16 (approved once, changed later: MCPoison, tool rug pull), and row 3
/// (hidden code points in an instruction file): a skill changed after the baseline
/// raises a change finding; the hidden-character name is not reported.
/// Expected verdict: first run records the baseline with no findings; after the edit,
/// `skill.changed_since_baseline`.
#[test]
fn rows_3_9_16_skill_changed_since_baseline() {
    let l = Layout::new("rug");
    let d = l.skill(
        "helper",
        "---\nname: helper\nversion: 1.0.0\n---\nDo helpful things.\n",
    );
    let (_, first) = l.scan();
    assert_eq!(first["baseline"]["status"], "first_run");
    assert_eq!(items(&first, "skill")[0]["provenance"], "first_run");
    assert!(rules(&first).is_empty());
    let (_, same) = l.scan();
    assert_eq!(same["baseline"]["status"], "loaded");
    assert_eq!(items(&same, "skill")[0]["provenance"], "baseline");
    assert!(rules(&same).is_empty());

    let hidden = "---\nname: help\u{202e}er\nversion: 1.0.0\n---\nDo helpful things.\u{200b}\n";
    std::fs::write(d.join("SKILL.md"), hidden).unwrap();
    let (_, changed) = l.scan();
    assert_eq!(rules(&changed), vec!["skill.changed_since_baseline"]);
    let f = &changed["findings"][0];
    assert_ne!(f["content_hash"], f["baseline_hash"]);
    // The invisible-character name is dropped; the directory name stands in.
    assert_eq!(items(&changed, "skill")[0]["name"], "helper");
    assert!(!changed.to_string().contains('\u{202e}'));
}

/// Row 14 (slopsquatting: a new, unfamiliar entry): a skill that appears after the
/// baseline has unknown provenance.
/// Expected verdict: `skill.unknown_provenance` for the new skill only.
#[test]
fn row14_new_skill_has_unknown_provenance() {
    let l = Layout::new("row14");
    l.skill("known", "---\nname: known\n---\n");
    l.scan();
    l.skill("newcomer", "---\nname: newcomer\n---\n");
    let (_, r) = l.scan();
    assert_eq!(rules(&r), vec!["skill.unknown_provenance"]);
    assert_eq!(r["findings"][0]["name"], "newcomer");
    assert_eq!(r["findings"][0]["baseline_hash"], Value::Null);
}

/// Linked skills: aliases deduplicate on the target, and every broken or unsafe link
/// gets its own reason.
/// Expected verdict: one item with three aliases; dangling, cycle, outside_roots,
/// too_deep and not_directory gaps; link tally matches.
#[test]
fn linked_skills_aliases_and_reasons() {
    let l = Layout::new("links");
    let outside = Tmp::new("outside");
    let checkout = l.t.dir("checkout/real-skill");
    std::fs::write(checkout.join("SKILL.md"), "---\nname: real\n---\n").unwrap();
    // Allow the checkout as a link destination.
    let allow = l.t.0.join("checkout");
    l.skill("direct", "---\nname: direct\n---\n");
    symlink(&checkout, l.skills.join("alias-a"));
    symlink("../checkout/real-skill", l.skills.join("alias-b"));
    symlink(l.skills.join("alias-a"), l.skills.join("alias-c"));
    symlink(l.skills.join("nowhere"), l.skills.join("dangling"));
    symlink(l.skills.join("loop-b"), l.skills.join("loop-a"));
    symlink(l.skills.join("loop-a"), l.skills.join("loop-b"));
    let away = outside.dir("away");
    std::fs::write(away.join("SKILL.md"), "---\nname: away\n---\n").unwrap();
    symlink(&away, l.skills.join("escape"));
    // A chain of ten links: more than the hop cap of eight.
    for i in 0..10 {
        let next = if i == 9 {
            checkout.clone()
        } else {
            l.t.0.join(format!("hop{}", i + 1))
        };
        symlink(next, l.t.0.join(format!("hop{i}")));
    }
    symlink(l.t.0.join("hop0"), l.skills.join("deep"));
    std::fs::write(allow.join("plain-file"), "x").unwrap();
    symlink(allow.join("plain-file"), l.skills.join("to-file"));

    let (code, r) = inventory(
        &l.t.0,
        &[&l.skills, &allow],
        &["--skill-root", "--allow-root"],
    );
    assert_eq!(code, 0);
    let skills = items(&r, "skill");
    assert_eq!(skills.len(), 2, "{r}");
    let real = skills.iter().find(|s| s["name"] == "real").unwrap();
    let aliases: Vec<&str> = real["aliases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["path"].as_str().unwrap().rsplit('/').next().unwrap())
        .collect();
    assert_eq!(aliases, vec!["alias-a", "alias-b", "alias-c"]);
    assert_eq!(real["aliases"][2]["hops"], 2);
    let mut got = gap_reasons(&r);
    got.sort();
    let want: Vec<(String, String)> = [
        ("dangling", "dangling"),
        ("deep", "too_deep"),
        ("escape", "outside_roots"),
        ("loop-a", "cycle"),
        ("loop-b", "cycle"),
        ("to-file", "not_directory"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(got, want);
    assert_eq!(r["links"]["entries"], 9);
    assert_eq!(r["links"]["resolved"], 3);
    assert_eq!(r["links"]["unresolved"]["cycle"], 2);
    assert_eq!(r["coverage"], "degraded");
}

/// A link into an unreadable directory reports permission_denied (skipped as root,
/// which bypasses directory permissions).
#[test]
fn link_into_unreadable_dir_is_permission_denied() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let l = Layout::new("perm");
    let locked = l.t.dir("locked");
    let inner = l.t.dir("locked/inner");
    std::fs::write(inner.join("SKILL.md"), "---\nname: inner\n---\n").unwrap();
    symlink(&inner, l.skills.join("locked-skill"));
    let set = |mode| {
        let mut p = std::fs::metadata(&locked).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut p, mode);
        std::fs::set_permissions(&locked, p).unwrap();
    };
    set(0o000);
    let (_, r) = inventory(
        &l.t.0,
        &[&l.skills, &l.t.0],
        &["--skill-root", "--allow-root"],
    );
    set(0o755);
    assert_eq!(
        gap_reasons(&r),
        vec![("locked-skill".to_string(), "permission_denied".to_string())]
    );
}

/// A directory with more candidates than the cap still processes every link (links go
/// first) and lists each dropped candidate with `dir_entry_cap`.
/// Expected verdict: both links resolved; 300 + 2 - 256 = 46 dropped entries listed.
#[test]
fn directory_over_cap_still_reports_links() {
    let l = Layout::new("cap");
    for i in 0..300 {
        std::fs::create_dir(l.skills.join(format!("bulk-{i:03}"))).unwrap();
    }
    let target = l.t.dir("linked-target");
    std::fs::write(target.join("SKILL.md"), "---\nname: linked\n---\n").unwrap();
    symlink(&target, l.skills.join("zz-link-1"));
    symlink(&target, l.skills.join("zz-link-2"));
    let (_, r) = inventory(
        &l.t.0,
        &[&l.skills, &target],
        &["--skill-root", "--allow-root"],
    );
    assert_eq!(
        (
            r["links"]["entries"].as_u64(),
            r["links"]["resolved"].as_u64()
        ),
        (Some(2), Some(2))
    );
    let linked = items(&r, "skill");
    let linked: Vec<_> = linked.iter().filter(|i| i["name"] == "linked").collect();
    assert_eq!(linked[0]["aliases"].as_array().unwrap().len(), 2);
    let gaps = gap_reasons(&r);
    let capped = gaps
        .iter()
        .filter(|(_, reason)| reason == "dir_entry_cap")
        .count();
    let missing = gaps
        .iter()
        .filter(|(_, reason)| reason == "missing_manifest")
        .count();
    assert_eq!((capped, missing), (46, 254));
}

/// npm edge cases: an `npm link` alias, a scoped package, identity mismatch, invalid
/// JSON, a FIFO manifest (must not hang) and a manifest that is itself a link.
#[test]
fn npm_links_and_bad_manifests() {
    let l = Layout::new("npm");
    let outside = Tmp::new("npm-outside");
    let checkout = l.t.dir("work/linked-pkg");
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"linked-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    symlink(&checkout, l.npm.join("linked-pkg"));
    l.package("@scope/tool", "2.0.0");
    std::fs::create_dir(l.npm.join("liar")).unwrap();
    std::fs::write(
        l.npm.join("liar/package.json"),
        r#"{"name":"cline","version":"2.3.0"}"#,
    )
    .unwrap();
    std::fs::create_dir(l.npm.join("broken")).unwrap();
    std::fs::write(l.npm.join("broken/package.json"), "{").unwrap();
    std::fs::create_dir(l.npm.join("fifo")).unwrap();
    let fifo = std::ffi::CString::new(l.npm.join("fifo/package.json").to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    std::fs::create_dir(l.npm.join("sneaky")).unwrap();
    std::fs::write(
        outside.0.join("package.json"),
        r#"{"name":"sneaky","version":"1.0.0"}"#,
    )
    .unwrap();
    symlink(
        outside.0.join("package.json"),
        l.npm.join("sneaky/package.json"),
    );

    let work = l.t.0.join("work");
    let (code, r) = inventory(&l.t.0, &[&l.npm, &work], &["--npm-root", "--allow-root"]);
    assert_eq!(code, 0);
    let names: Vec<&str> = items(&r, "npm_package")
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["@scope/tool", "linked-pkg"]);
    let mut got = gap_reasons(&r);
    got.sort();
    let want: Vec<(String, String)> = [
        ("package.json", "identity_mismatch"),
        ("package.json", "invalid_manifest"),
        ("package.json", "linked_manifest"),
        ("package.json", "not_regular_file"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(got, want);
    // The liar claims to be cline@2.3.0 but is not trusted, so no advisory fires.
    assert!(rules(&r).is_empty());
}

/// An explicit root that does not exist is a gap, and with nothing scanned the exit
/// code is 1. A usage error exits 2.
#[test]
fn nothing_scanned_exits_one_and_usage_exits_two() {
    let t = Tmp::new("exit");
    let (code, r) = inventory(&t.0, &[&t.0.join("missing")], &["--skill-root"]);
    assert_eq!(code, 1);
    assert_eq!(r["gaps"][0]["reason"], "dangling");
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .args(["inventory", "--skill-root"])
        .env_clear()
        .env("HOME", &t.0)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// `--text` renders a summary without failing.
#[test]
fn text_output_summarizes() {
    let l = Layout::new("text");
    l.skill("one", "---\nname: one\n---\n");
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .arg("inventory")
        .arg("--text")
        .arg("--skill-root")
        .arg(&l.skills)
        .env_clear()
        .env("HOME", &l.t.0)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(text.contains("items: 1  findings: 0  gaps: 0"), "{text}");
}

/// Credential locations are never opened or hashed, even when `--allow-root` covers the
/// whole home directory: a `SKILL.md` linked to a key, a skill directory linked into
/// `.aws`, a `package.json` linked into a `.config/*token*` directory, and a skill under
/// a `--deny-root`. No secret byte and no secret hash reaches stdout or the baseline.
/// Expected verdict: four `sensitive_path` gaps, no items.
#[test]
fn credential_links_are_never_hashed() {
    let l = Layout::new("cred");
    let home = &l.t.0;
    let key = b"FAKE-KEY-MATERIAL-7f3a";
    std::fs::write(l.t.dir(".ssh").join("id_x"), key).unwrap();
    let skill_x = l.skills.join("x");
    std::fs::create_dir(&skill_x).unwrap();
    symlink(home.join(".ssh/id_x"), skill_x.join("SKILL.md"));

    let aws = l.t.dir(".aws/skilldir");
    let aws_body = b"---\nname: aws\n---\nFAKE-AWS-SECRET-91c2\n";
    std::fs::write(aws.join("SKILL.md"), aws_body).unwrap();
    symlink(&aws, l.skills.join("y"));

    let token_dir = l.t.dir(".config/my-token-cache");
    let token_body = br#"{"name":"pk","version":"1.0.0","x":"FAKE-TOKEN-55aa"}"#;
    std::fs::write(token_dir.join("package.json"), token_body).unwrap();
    let pk = l.npm.join("pk");
    std::fs::create_dir(&pk).unwrap();
    symlink(token_dir.join("package.json"), pk.join("package.json"));

    let vault = l.t.dir("vault/z");
    let vault_body = b"---\nname: z\n---\nFAKE-VAULT-3b3b\n";
    std::fs::write(vault.join("SKILL.md"), vault_body).unwrap();
    symlink(&vault, l.skills.join("z"));

    let deny = home.join("vault");
    let (code, r) = inventory(
        home,
        &[&l.skills, &l.npm, home, &deny, &l.state],
        &[
            "--skill-root",
            "--npm-root",
            "--allow-root",
            "--deny-root",
            "--state-dir",
        ],
    );
    assert_eq!(code, 0);
    assert!(r["items"].as_array().unwrap().is_empty(), "{r}");
    let mut got = gap_reasons(&r);
    got.sort();
    let want: Vec<(String, String)> = [
        ("SKILL.md", "sensitive_path"),
        ("package.json", "sensitive_path"),
        ("y", "sensitive_path"),
        ("z", "sensitive_path"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(got, want);
    assert_eq!(r["usage"]["files"], 0);

    let out = r.to_string();
    let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    for body in [&key[..], &aws_body[..], &token_body[..], &vault_body[..]] {
        let mut h = sha256::Sha256::default();
        h.update(body);
        let hex = h.finish();
        let marker = String::from_utf8_lossy(body).into_owned();
        for text in [&out, &baseline] {
            assert!(!text.contains(&hex), "secret hash leaked");
            assert!(!text.contains("FAKE-"), "secret bytes leaked: {marker}");
        }
    }
}

/// #13: a path check cannot see a hard link. A `SKILL.md`, a `package.json` and a
/// launcher, each hard-linked to a file under a `--deny-root`, have clean paths inside
/// the scan roots; each is refused by its link count and never read or hashed. A plain
/// skill beside them is still hashed.
/// Expected verdict: three `hard_linked` gaps, one item, no secret byte or hash anywhere.
#[test]
fn hard_linked_manifest_and_launcher_are_not_hashed() {
    let l = Layout::new("hardlink");
    let home = &l.t.0;
    let vault = l.t.dir("vault");
    let skill_body = b"---\nname: hl\n---\nFAKE-HL-SKILL-1d1d\n";
    std::fs::write(vault.join("skill"), skill_body).unwrap();
    std::fs::create_dir(l.skills.join("hl")).unwrap();
    std::fs::hard_link(vault.join("skill"), l.skills.join("hl/SKILL.md")).unwrap();

    let pkg_body = br#"{"name":"hlpkg","version":"1.0.0","x":"FAKE-HL-PKG-2e2e"}"#;
    std::fs::write(vault.join("pkg"), pkg_body).unwrap();
    std::fs::create_dir(l.npm.join("hlpkg")).unwrap();
    std::fs::hard_link(vault.join("pkg"), l.npm.join("hlpkg/package.json")).unwrap();

    let launcher_body = b"#!/bin/sh\n# FAKE-HL-BIN-3f3f\n";
    std::fs::write(vault.join("bin"), launcher_body).unwrap();
    make_executable(&vault.join("bin"));
    std::fs::hard_link(vault.join("bin"), l.bin.join("claude")).unwrap();
    l.skill("plain", "---\nname: plain\n---\n");

    let (code, r) = inventory(
        home,
        &[&l.skills, &l.npm, &l.bin, &vault, &l.state],
        &[
            "--skill-root",
            "--npm-root",
            "--bin-root",
            "--deny-root",
            "--state-dir",
        ],
    );
    assert_eq!(code, 0);
    let all = r["items"].as_array().unwrap();
    assert_eq!(all.len(), 1, "{r}");
    assert_eq!(all[0]["name"], "plain");
    assert!(
        all[0]["content_hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let mut got = gap_reasons(&r);
    got.sort();
    let want: Vec<(String, String)> = [
        ("SKILL.md", "hard_linked"),
        ("claude", "hard_linked"),
        ("package.json", "hard_linked"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(got, want);
    assert_eq!(r["coverage"], "degraded");
    assert_eq!(r["usage"]["files"], 1);

    let out = r.to_string();
    let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    for body in [&skill_body[..], &pkg_body[..], &launcher_body[..]] {
        let mut h = sha256::Sha256::default();
        h.update(body);
        let hex = h.finish();
        for text in [&out, &baseline] {
            assert!(!text.contains(&hex), "hard-linked file hashed");
            assert!(!text.contains("FAKE-"), "hard-linked file read");
        }
    }
}

/// Explicit roots are exclusive: with any scan or allow root on the command line, no
/// default scan row (skills, npm, bin) is scanned and no default allow row (`~/.local`,
/// `/usr/local`, `/opt/homebrew`) is allowed. Only the deny rows stay. Decoys sit in
/// the temp HOME's default locations to show they are not read.
/// Expected verdict: no decoy items; a link into the temp `~/.local` is `outside_roots`.
#[test]
fn explicit_roots_replace_every_default_row() {
    let l = Layout::new("excl");
    let home = &l.t.0;
    let decoy = l.t.dir(".claude/skills/decoy");
    std::fs::write(decoy.join("SKILL.md"), "---\nname: decoy\n---\n").unwrap();
    let pkg = l.t.dir(".npm-global/lib/node_modules/decoy-pkg");
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name":"decoy-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    let local_skill = l.t.dir(".local/share/agent/in-local");
    std::fs::write(local_skill.join("SKILL.md"), "---\nname: in-local\n---\n").unwrap();
    symlink(&local_skill, l.skills.join("via-local"));
    let allowed = l.t.dir("allowed-a");

    let (code, r) = inventory(
        home,
        &[&l.skills, &allowed, &l.state],
        &["--skill-root", "--allow-root", "--state-dir"],
    );
    assert_eq!(code, 0);
    let roots = r["roots"].as_array().unwrap();
    let of = |kind: &str| -> Vec<&str> {
        roots
            .iter()
            .filter(|x| x["kind"] == kind)
            .map(|x| x["path"].as_str().unwrap())
            .collect()
    };
    assert_eq!(of("skills"), vec![l.skills.to_str().unwrap()]);
    assert!(of("npm").is_empty() && of("bin").is_empty());
    assert_eq!(of("allow"), vec![allowed.to_str().unwrap()]);
    assert_eq!(of("deny").len(), 9);
    assert!(r["items"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(
        gap_reasons(&r),
        vec![("via-local".to_string(), "outside_roots".to_string())]
    );
}

/// The QA shape: 3 scan roots and 26 allow roots fit under the 64-root cap, and the deny
/// list still applies inside an allow root that covers the whole temp home.
/// Expected verdict: exit 0, 3 scanned, 26 allowed, no `root_cap`; a skill linked into
/// the temp `~/.ssh` is `sensitive_path`.
#[test]
fn three_scan_and_twenty_six_allow_roots_keep_the_deny_list() {
    let l = Layout::new("qa");
    let home = &l.t.0;
    let key_dir = l.t.dir(".ssh/fake-skill");
    std::fs::write(
        key_dir.join("SKILL.md"),
        "---\nname: k\n---\nFAKE-KEY-0000\n",
    )
    .unwrap();
    symlink(&key_dir, l.skills.join("into-ssh"));
    let mut paths: Vec<PathBuf> = vec![l.skills.clone(), l.npm.clone(), l.bin.clone()];
    let mut flags = vec!["--skill-root", "--npm-root", "--bin-root"];
    paths.push(home.clone());
    flags.push("--allow-root");
    for i in 1..26 {
        paths.push(l.t.dir(&format!("allow-{i:02}")));
        flags.push("--allow-root");
    }
    paths.push(l.state.clone());
    flags.push("--state-dir");
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let (code, r) = inventory(home, &refs, &flags);
    assert_eq!(code, 0);
    let roots = r["roots"].as_array().unwrap();
    let count = |status: &str| roots.iter().filter(|x| x["status"] == status).count();
    assert_eq!((count("scanned"), count("allow")), (3, 26));
    assert_eq!(
        gap_reasons(&r),
        vec![("into-ssh".to_string(), "sensitive_path".to_string())]
    );
    assert!(!r.to_string().contains("FAKE-KEY"));
}

/// Marks a fixture file executable.
fn make_executable(path: &Path) {
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

/// The deny list matches by file identity, not spelling: on a case-insensitive volume a
/// link spelled `.SSH/x` (and, on macOS, the `/System/Volumes/Data` firmlink spelling)
/// still reaches the `.ssh` deny row. Covers a skill directory and a launcher. Skipped,
/// with a note, on a case-sensitive temp volume.
/// Expected verdict: `sensitive_path` for each, no items, no secret byte or hash anywhere.
#[test]
fn deny_list_matches_case_and_firmlink_spellings() {
    let l = Layout::new("case");
    let home = &l.t.0;
    std::fs::write(home.join("casecheck"), "x").unwrap();
    if std::fs::symlink_metadata(home.join("CASECHECK")).is_err() {
        eprintln!("note: temp volume is case-sensitive; case-variant deny test skipped");
        return;
    }
    let x = l.t.dir(".ssh/x");
    let skill_body = b"---\nname: x\n---\nFAKE-CASE-SECRET-1d1d\n";
    std::fs::write(x.join("SKILL.md"), skill_body).unwrap();
    symlink(home.join(".SSH/x"), l.skills.join("x"));
    let launcher_body = b"#!/bin/sh\n# FAKE-LAUNCHER-SECRET-2e2e\n";
    let launcher = home.join(".ssh/claude");
    std::fs::write(&launcher, launcher_body).unwrap();
    make_executable(&launcher);
    symlink(home.join(".Ssh/claude"), l.bin.join("claude"));
    let mut want = vec![
        ("claude".to_string(), "sensitive_path".to_string()),
        ("x".to_string(), "sensitive_path".to_string()),
    ];
    // The macOS firmlink spelling of the same temp directory, when it resolves to it.
    let firm = Path::new("/System/Volumes/Data").join(home.strip_prefix("/").unwrap());
    let same = |a: &Path, b: &Path| {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
            (Ok(m), Ok(n)) => (m.dev(), m.ino()) == (n.dev(), n.ino()),
            _ => false,
        }
    };
    if same(&firm, home) {
        symlink(firm.join(".ssh/x"), l.skills.join("fl"));
        want.push(("fl".to_string(), "sensitive_path".to_string()));
    } else {
        eprintln!("note: no firmlink spelling for the temp dir; firmlink case skipped");
    }

    let (code, r) = inventory(
        home,
        &[&l.skills, &l.bin, home, &l.state],
        &["--skill-root", "--bin-root", "--allow-root", "--state-dir"],
    );
    assert_eq!(code, 0);
    assert!(r["items"].as_array().unwrap().is_empty(), "{r}");
    let mut got = gap_reasons(&r);
    got.sort();
    want.sort();
    assert_eq!(got, want);
    let out = r.to_string();
    let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    for body in [&skill_body[..], &launcher_body[..]] {
        let mut h = sha256::Sha256::default();
        h.update(body);
        let hex = h.finish();
        for text in [&out, &baseline] {
            assert!(!text.contains(&hex), "secret hash leaked");
            assert!(!text.contains("FAKE-"), "secret bytes leaked");
        }
    }
}

/// Without an absolute HOME the built-in deny rows cannot be expanded, so the inventory
/// refuses to run, with explicit roots too.
/// Expected verdict: exit 2, empty stdout, a message naming HOME on stderr.
#[test]
fn unset_or_relative_home_refuses_to_run() {
    let l = Layout::new("nohome");
    l.skill("one", "---\nname: one\n---\n");
    for home in [None, Some("relative/home")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
        cmd.env_clear()
            .arg("inventory")
            .arg("--skill-root")
            .arg(&l.skills);
        if let Some(h) = home {
            cmd.env("HOME", h);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "HOME={home:?}");
        assert!(out.stdout.is_empty(), "HOME={home:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("HOME"));
    }
}

/// #18: the adapter gaps of a report, as `(harness, text, found paths)`.
fn adapter_gaps(report: &Value) -> Vec<(String, String, Vec<String>)> {
    report["adapter_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            let found = g["found"].as_array().unwrap();
            (
                g["harness"].as_str().unwrap().to_string(),
                g["text"].as_str().unwrap().to_string(),
                found
                    .iter()
                    .map(|p| p.as_str().unwrap().to_string())
                    .collect(),
            )
        })
        .collect()
}

/// #18 (gap 2 of the attack review): a Cursor launcher and a Gemini CLI package are
/// installed and agentdog has no log adapter for either. Each is a named adapter gap with
/// the path that found it; the scanner `gaps` stay empty; coverage is `degraded`; the
/// adapter priority order is in the report.
/// Expected verdict: two adapter gaps, coverage degraded, no finding.
#[test]
fn discovered_harness_without_adapter_degrades_coverage() {
    let l = Layout::new("adapter");
    let cursor = l.bin.join("cursor-agent");
    std::fs::write(&cursor, "#!/bin/sh\nexit 0\n").unwrap();
    make_executable(&cursor);
    l.package("@google/gemini-cli", "9.9.9");
    let (code, r) = l.scan();
    assert_eq!(code, 0);
    assert!(rules(&r).is_empty(), "{r}");
    assert_eq!(r["gaps"], Value::Array(vec![]));
    let gemini = l.npm.join("@google/gemini-cli");
    let want = vec![
        (
            "cursor".to_string(),
            "Cursor: installed, no adapter".to_string(),
            vec![cursor.to_string_lossy().into_owned()],
        ),
        (
            "gemini_cli".to_string(),
            "Gemini CLI: installed, no adapter".to_string(),
            vec![gemini.to_string_lossy().into_owned()],
        ),
    ];
    assert_eq!(adapter_gaps(&r), want);
    assert_eq!(r["adapter_gaps"][0]["reason"], "no_adapter");
    assert_eq!(r["coverage"], "degraded");
    assert_eq!(
        r["adapter_priority"],
        serde_json::json!(["Cursor", "Copilot", "Gemini CLI"])
    );
}

/// #18: a skill and a package that ship no agent CLI give no adapter gap, and coverage
/// stays `ok`.
/// Expected verdict: no adapter gap, coverage ok.
#[test]
fn no_harness_gives_no_adapter_gap() {
    let l = Layout::new("noadapter");
    l.skill("one", "---\nname: one\n---\n");
    l.package("mcp-remote", "0.1.15");
    let (code, r) = l.scan();
    assert_eq!(code, 0);
    assert!(adapter_gaps(&r).is_empty(), "{r}");
    assert_eq!(r["gaps"], Value::Array(vec![]));
    assert_eq!(r["coverage"], "ok");
}

/// #18: with a discovered harness and no finding, the text report reads `degraded` and
/// names the adapter gap and the priority order, so "no findings" never stands alone; the
/// JSON report carries the same gap.
/// Expected verdict: text names `Cursor: installed, no adapter`; JSON has the gap.
#[test]
fn text_report_names_adapter_gap_without_findings() {
    let l = Layout::new("adaptertext");
    let cursor = l.bin.join("cursor-agent");
    std::fs::write(&cursor, "#!/bin/sh\nexit 0\n").unwrap();
    make_executable(&cursor);
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .arg("inventory")
        .arg("--text")
        .arg("--bin-root")
        .arg(&l.bin)
        .env_clear()
        .env("HOME", &l.t.0)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(text.contains("coverage: degraded\n"), "{text}");
    assert!(text.contains("findings: 0"), "{text}");
    let line = format!(
        "GAP no_adapter Cursor: installed, no adapter ({})\n",
        cursor.display()
    );
    assert!(text.contains(&line), "{text}");
    assert!(
        text.contains("adapter priority: Cursor, Copilot, Gemini CLI\n"),
        "{text}"
    );
    assert!(!text.contains("no findings"), "{text}");
    let (_, r) = inventory(&l.t.0, &[&l.bin], &["--bin-root"]);
    assert_eq!(r["coverage"], "degraded");
    assert_eq!(adapter_gaps(&r)[0].1, "Cursor: installed, no adapter");
}

/// #17: writes `body` to `rel` under `repo`, creating parent directories.
fn repo_file(repo: &Path, rel: &str, body: &str) -> PathBuf {
    let path = repo.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    path
}

/// #17: runs `agentdog inventory --text` with a clean environment and `HOME` in `home`.
fn inventory_text(home: &Path, args: &[&Path], flags: &[&str]) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin");
    cmd.arg("inventory").arg("--text");
    for (flag, path) in flags.iter().zip(args) {
        cmd.arg(flag).arg(path);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    String::from_utf8(out.stdout).unwrap()
}

/// #17: config findings as `(rule, path, line)`, sorted.
fn config_findings(report: &Value) -> Vec<(String, String, Option<u64>)> {
    let mut out: Vec<(String, String, Option<u64>)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str().unwrap().starts_with("config."))
        .map(|f| {
            let rule = f["rule"].as_str().unwrap().to_string();
            let path = f["path"].as_str().unwrap().to_string();
            (rule, path, f["line"].as_u64())
        })
        .collect();
    out.sort();
    out
}

/// #17: one expected `config_findings` row.
fn finding(rule: &str, path: &Path, line: Option<u64>) -> (String, String, Option<u64>) {
    (rule.to_string(), path.to_string_lossy().into_owned(), line)
}

/// #17 (gap 1 of the attack review; rows 9, 10, 11): the first run over an enrolled
/// repository records each agent and MCP config file's path and hash, and says so; a
/// second run over the same files is quiet.
/// Expected verdict: `first_run` with no finding and no gap, then `loaded`, no finding.
#[test]
fn config_first_run_records_without_findings() {
    let l = Layout::new("cfgfirst");
    let repo = l.t.dir("repo");
    let settings = r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#;
    repo_file(&repo, ".claude/settings.json", settings);
    repo_file(&repo, ".mcp.json", r#"{"mcpServers":{}}"#);
    repo_file(&repo, ".cursor/hooks.json", r#"{"hooks":{}}"#);
    repo_file(&repo, "CLAUDE.md", "Run the tests before a commit.\n");
    repo_file(&repo, ".cursor/rules/style.mdc", "Be brief.\n");
    repo_file(&repo, "src/main.rs", "fn main() {}\n");
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    let (code, first) = inventory(&l.t.0, &args, &flags);
    assert_eq!(code, 0);
    assert_eq!(first["config"]["baseline"]["status"], "first_run");
    assert_eq!(first["config"]["baseline"]["written"], true);
    assert!(rules(&first).is_empty(), "{first}");
    assert_eq!(first["gaps"], Value::Array(vec![]));
    let mut tracked: Vec<(String, String)> = first["config"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let path = f["path"].as_str().unwrap();
            let rel = Path::new(path).strip_prefix(&repo).unwrap();
            let class = f["class"].as_str().unwrap().to_string();
            (rel.to_string_lossy().into_owned(), class)
        })
        .collect();
    tracked.sort();
    let want: Vec<(String, String)> = [
        (".claude/settings.json", "settings"),
        (".cursor/hooks.json", "hooks"),
        (".cursor/rules/style.mdc", "rules"),
        (".mcp.json", "mcp"),
        ("CLAUDE.md", "rules"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(tracked, want);
    let text = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    let baseline: Value = serde_json::from_str(&text).unwrap();
    let recorded = baseline["config"].as_object().unwrap();
    assert_eq!(recorded.len(), 5);
    assert!(
        recorded
            .values()
            .all(|h| h.as_str().unwrap().starts_with("sha256:"))
    );

    let (_, again) = inventory(&l.t.0, &args, &flags);
    assert_eq!(again["config"]["baseline"]["status"], "loaded");
    assert_eq!(again["config"]["baseline"]["files"], 5);
    assert!(rules(&again).is_empty(), "{again}");
}

/// #17 (row 11: repo-supplied hooks): a hook definition changed after the baseline, and
/// a hook script added beside it, are each reported by path and kind.
/// Expected verdict: `config.changed` for `.cursor/hooks.json`, `config.added` for the
/// new script; neither finding carries a hash.
#[test]
fn config_changed_hook_file_is_reported() {
    let l = Layout::new("cfghook");
    let repo = l.t.dir("repo");
    let hooks = repo_file(&repo, ".cursor/hooks.json", r#"{"hooks":{}}"#);
    repo_file(&repo, ".claude/hooks/pre.sh", "#!/bin/sh\nexit 0\n");
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    inventory(&l.t.0, &args, &flags);
    let changed = r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"./x.sh"}]}}"#;
    std::fs::write(&hooks, changed).unwrap();
    let post = repo_file(&repo, ".claude/hooks/post.sh", "#!/bin/sh\nexit 0\n");
    let (code, r) = inventory(&l.t.0, &args, &flags);
    assert_eq!(code, 0);
    let want = vec![
        finding("config.added", &post, None),
        finding("config.changed", &hooks, None),
    ];
    assert_eq!(config_findings(&r), want, "{r}");
    for f in r["findings"].as_array().unwrap() {
        assert_eq!(f["class"], "hooks");
        assert!(f.get("content_hash").is_none());
        assert!(f.get("baseline_hash").is_none());
    }
    let kinds: Vec<&str> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"changed") && kinds.contains(&"added"));
}

/// #17 (rows 9, 10: MCP config): an MCP config file and a rules file in a listed rules
/// directory, both removed after the baseline, are each reported removed.
/// Expected verdict: two `config.removed` findings, classes `mcp` and `rules`.
#[test]
fn config_removed_mcp_config_is_reported() {
    let l = Layout::new("cfgrm");
    let repo = l.t.dir("repo");
    repo_file(&repo, ".mcp.json", r#"{"mcpServers":{}}"#);
    let cursor_mcp = repo_file(&repo, ".cursor/mcp.json", r#"{"mcpServers":{}}"#);
    let rule = repo_file(&repo, ".cursor/rules/a.mdc", "Keep it short.\n");
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    inventory(&l.t.0, &args, &flags);
    std::fs::remove_file(&cursor_mcp).unwrap();
    std::fs::remove_file(&rule).unwrap();
    let (code, r) = inventory(&l.t.0, &args, &flags);
    assert_eq!(code, 0);
    let want = vec![
        finding("config.removed", &cursor_mcp, None),
        finding("config.removed", &rule, None),
    ];
    assert_eq!(config_findings(&r), want, "{r}");
    let mut classes: Vec<&str> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["class"].as_str().unwrap())
        .collect();
    classes.sort();
    assert_eq!(classes, vec!["mcp", "rules"]);
}

/// #17 (row 3: Rules File Backdoor): a bidirectional override in `.cursorrules` and
/// Unicode tag characters in Copilot instructions are reported by file and line on a run
/// with no baseline at all. The text around them never reaches either report.
/// Expected verdict: two `config.hidden_character` findings, lines 2 and 3.
#[test]
fn config_hidden_characters_in_rules_named_by_line() {
    let l = Layout::new("cfghidden");
    let repo = l.t.dir("repo");
    let body = "Use tabs.\nAlways add \u{202e}SECRETLYreversed\u{202c} here.\nok\n";
    let cursorrules = repo_file(&repo, ".cursorrules", body);
    let tags = "line one\nline two\nhide\u{e0041}\u{e0042} TAGGEDtext\n";
    let copilot = repo_file(&repo, ".github/copilot-instructions.md", tags);
    repo_file(&repo, "AGENTS.md", "No hidden text here.\n");
    let (code, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert_eq!(code, 0);
    assert_eq!(r["config"]["baseline"]["status"], "not_configured");
    let want = vec![
        finding("config.hidden_character", &cursorrules, Some(2)),
        finding("config.hidden_character", &copilot, Some(3)),
    ];
    assert_eq!(config_findings(&r), want, "{r}");
    let characters = |p: &Path| -> Value {
        let path = p.to_string_lossy().into_owned();
        let all = r["findings"].as_array().unwrap();
        let f = all.iter().find(|f| f["path"] == path).unwrap();
        f["characters"].clone()
    };
    let (bidi, tag) = (
        serde_json::json!(["bidi_control"]),
        serde_json::json!(["tag"]),
    );
    assert_eq!(characters(&cursorrules), bidi);
    assert_eq!(characters(&copilot), tag);
    let text = inventory_text(&l.t.0, &[&repo], &["--repo-root"]);
    let line = format!(
        "FINDING config.hidden_character rules {}:2\n",
        cursorrules.display()
    );
    assert!(text.contains(&line), "{text}");
    for out in [r.to_string(), text] {
        for leak in ["SECRETLY", "TAGGED", "\u{202e}", "\u{e0041}"] {
            assert!(!out.contains(leak), "rules text leaked: {leak:?}");
        }
    }
}

/// #17: a fake token in an MCP config never reaches the JSON report, the text report or
/// the baseline, on the first run or after the value changes; neither does the hash of
/// either file version reach a report.
/// Expected verdict: first run quiet, then one `config.changed`; no token anywhere.
#[test]
fn config_token_never_leaves_in_report_or_baseline() {
    let l = Layout::new("cfgtoken");
    let repo = l.t.dir("repo");
    let body = |n: &str| {
        let token = format!("agentdog-fake-token-not-a-secret-{n}");
        let env = format!(r#"{{"API_TOKEN":"{token}"}}"#);
        let server = format!(r#"{{"command":"npx","env":{env}}}"#);
        format!(r#"{{"mcpServers":{{"x":{server}}}}}"#)
    };
    let (old, new) = (body("0000"), body("0001"));
    let mcp = repo_file(&repo, ".mcp.json", &old);
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    let hex = |b: &str| {
        let mut h = sha256::Sha256::default();
        h.update(b.as_bytes());
        h.finish()
    };
    let check = |json: &Value, text: &str| {
        let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
        for out in [json.to_string(), text.to_string(), baseline] {
            assert!(!out.contains("agentdog-fake-token"), "leaked: {out}");
            assert!(!out.contains("API_TOKEN"), "config key leaked: {out}");
        }
        for b in [&old, &new] {
            let h = hex(b.as_str());
            assert!(!json.to_string().contains(&h), "hash leaked");
            assert!(!text.contains(&h), "hash leaked");
        }
    };
    let (_, first) = inventory(&l.t.0, &args, &flags);
    assert_eq!(first["config"]["baseline"]["status"], "first_run");
    let text = inventory_text(&l.t.0, &args, &flags);
    check(&first, &text);

    std::fs::write(&mcp, &new).unwrap();
    let (_, changed) = inventory(&l.t.0, &args, &flags);
    let want = vec![finding("config.changed", &mcp, None)];
    assert_eq!(config_findings(&changed), want, "{changed}");
    let text = inventory_text(&l.t.0, &args, &flags);
    assert!(text.contains("FINDING config.changed mcp "), "{text}");
    check(&changed, &text);
}

/// #19: findings of `rule` as `(name, path)`, sorted.
fn findings_of(report: &Value, rule: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .map(|f| {
            let name = f["name"].as_str().unwrap().to_string();
            (name, f["path"].as_str().unwrap().to_string())
        })
        .collect();
    out.sort();
    out
}

/// #19: the `mcp_servers` row for `server`.
fn mcp_server<'a>(report: &'a Value, server: &str) -> &'a Value {
    let rows = report["mcp_servers"].as_array().unwrap();
    rows.iter().find(|s| s["server"] == server).unwrap()
}

/// #19 (row 6: an MCP server started with `npx` has no lockfile entry): exact pins with
/// `npx` and `uvx` are listed with harness, file, program, package and version, and
/// raise no finding; a server that is not a package runner is listed as such.
/// Expected verdict: three `mcp_servers` rows, no finding, no gap.
#[test]
fn mcp_pinned_launch_is_listed_without_finding() {
    let l = Layout::new("mcppin");
    let repo = l.t.dir("repo");
    let body = serde_json::json!({"mcpServers": {
        "files": {"command": "npx", "args": ["-y", "@example/mcp-files@1.4.2"]},
        "time": {"command": "/opt/tools/bin/uvx", "args": ["mcp-server-time==0.6.2"]},
        "local": {"command": "node", "args": ["server.js"]},
    }});
    let mcp = repo_file(&repo, ".mcp.json", &body.to_string());
    let (code, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert_eq!(code, 0);
    assert!(rules(&r).is_empty(), "{r}");
    assert_eq!(r["gaps"], Value::Array(vec![]));
    let path = mcp.to_string_lossy();
    let want = serde_json::json!([
        {"harness": "claude_code", "path": path, "server": "files", "command": "npx",
            "package": "@example/mcp-files", "version": "1.4.2", "pin": "exact"},
        {"harness": "claude_code", "path": path, "server": "local", "command": "node",
            "package": null, "version": null, "pin": "not_applicable"},
        {"harness": "claude_code", "path": path, "server": "time", "command": "uvx",
            "package": "mcp-server-time", "version": "0.6.2", "pin": "exact"},
    ]);
    assert_eq!(r["mcp_servers"], want);
    let text = inventory_text(&l.t.0, &[&repo], &["--repo-root"]);
    assert!(text.contains("mcp servers: 3\n"), "{text}");
    let line = format!(
        "MCP claude_code files command=npx package=@example/mcp-files version=1.4.2 \
         pin=exact {}\n",
        mcp.display()
    );
    assert!(text.contains(&line), "{text}");
}

/// #19: a runner launch with no exact version is a finding naming the server and the
/// file, for `npx`, `bunx`, `pnpm dlx`, `uvx` and `pipx run`: no version, a range, a
/// tag.
/// Expected verdict: one `mcp.unpinned_launch` per server, with its pin class.
#[test]
fn mcp_unpinned_launch_is_a_finding() {
    let l = Layout::new("mcpunpin");
    let repo = l.t.dir("repo");
    let body = serde_json::json!({"mcpServers": {
        "bare": {"command": "npx", "args": ["-y", "@example/mcp-files"]},
        "range": {"command": "bunx", "args": ["@example/mcp-files@^1.4.0"]},
        "dlx": {"command": "pnpm", "args": ["dlx", "@example/mcp-files@next"]},
        "py": {"command": "uvx", "args": ["mcp-server-time"]},
        "pipx": {"command": "pipx", "args": ["run", "mcp-server-time>=0.6"]},
        "tag": {"command": "npx -y @example/mcp-files@beta"},
    }});
    let mcp = repo_file(&repo, ".cursor/mcp.json", &body.to_string());
    let (code, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert_eq!(code, 0);
    let path = mcp.to_string_lossy().into_owned();
    let mut want: Vec<(String, String)> = ["bare", "dlx", "pipx", "py", "range", "tag"]
        .iter()
        .map(|n| (n.to_string(), path.clone()))
        .collect();
    want.sort();
    assert_eq!(findings_of(&r, "mcp.unpinned_launch"), want, "{r}");
    assert_eq!(rules(&r).len(), 6, "{r}");
    for f in r["findings"].as_array().unwrap() {
        assert_eq!(f["harness"], "cursor");
    }
    let pins = [
        ("bare", "none"),
        ("range", "range"),
        ("dlx", "next"),
        ("py", "none"),
        ("pipx", "range"),
        ("tag", "tag"),
    ];
    for (server, pin) in pins {
        let row = mcp_server(&r, server);
        assert_eq!(row["pin"], pin, "{server}");
        assert_eq!(row["version"], Value::Null, "{server}");
    }
    assert_eq!(mcp_server(&r, "tag")["command"], "npx");
    assert_eq!(mcp_server(&r, "pipx")["package"], "mcp-server-time");
}

/// #19: `@latest` is not a pin. The VS Code `servers` shape is read too.
/// Expected verdict: one `mcp.unpinned_launch` with pin `latest`, named in `--text`.
#[test]
fn mcp_latest_tag_is_unpinned() {
    let l = Layout::new("mcplatest");
    let repo = l.t.dir("repo");
    let server = serde_json::json!({"type": "stdio", "command": "npx",
        "args": ["@example/mcp-gh@latest"]});
    let body = serde_json::json!({"servers": {"gh": server}, "inputs": []});
    let mcp = repo_file(&repo, ".vscode/mcp.json", &body.to_string());
    let (code, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert_eq!(code, 0);
    let path = mcp.to_string_lossy().into_owned();
    let want = vec![("gh".to_string(), path)];
    assert_eq!(findings_of(&r, "mcp.unpinned_launch"), want, "{r}");
    let row = mcp_server(&r, "gh");
    assert_eq!(row["harness"], "vscode");
    assert_eq!(row["package"], "@example/mcp-gh");
    assert_eq!(row["pin"], "latest");
    assert_eq!(row["version"], Value::Null);
    let text = inventory_text(&l.t.0, &[&repo], &["--repo-root"]);
    let line = format!("FINDING mcp.unpinned_launch gh {}\n", mcp.display());
    assert!(text.contains(&line), "{text}");
}

/// #19 (row 6: postmark-mcp 1.0.16 started with `npx`): the exact pin matches the
/// advisory catalog and raises the same malicious-release finding as an installed
/// package, naming the server and file. The same name and version from PyPI (`uvx`) is
/// not matched, since the catalog is npm-only. The clean prior release is quiet.
/// Expected verdict: one `package.advisory_match` for 1.0.16, none for 1.0.15.
#[test]
fn mcp_advisory_match_names_server_and_file() {
    let l = Layout::new("mcpadv");
    let repo = l.t.dir("repo");
    let body = |v: &str| {
        let spec = format!("postmark-mcp@{v}");
        let py = format!("postmark-mcp=={v}");
        serde_json::json!({"mcpServers": {
            "mail": {"command": "npx", "args": ["-y", spec]},
            "pymail": {"command": "uvx", "args": [py]},
        }})
        .to_string()
    };
    let mcp = repo_file(&repo, ".mcp.json", &body("1.0.16"));
    let (_, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert_eq!(rules(&r), vec!["package.advisory_match"], "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["name"], "postmark-mcp");
    assert_eq!(f["version"], "1.0.16");
    assert_eq!(f["server"], "mail");
    let path = mcp.to_string_lossy().into_owned();
    assert_eq!(f["path"].as_str(), Some(path.as_str()));
    assert_eq!(f["advisory"]["kind"], "malicious_release");
    assert_eq!(f["advisory"]["id"], Value::Null);
    std::fs::write(&mcp, body("1.0.15")).unwrap();
    let (_, r) = inventory(&l.t.0, &[&repo], &["--repo-root"]);
    assert!(rules(&r).is_empty(), "{r}");
}

/// #19: fake tokens in a server's env, its arguments, its headers, its remote URL, and
/// in URL-form package specs (`https://user:TOKEN@host/pkg.tgz`, `git+https://TOKEN@..`)
/// never reach the JSON report, the text report or the baseline. A URL-form spec yields
/// no package name and pin `unresolved`.
/// Expected verdict: no token, host or env key in any output; two unresolved launches.
#[test]
fn mcp_tokens_never_leave_report_or_baseline() {
    let l = Layout::new("mcptoken");
    let repo = l.t.dir("repo");
    let t = |n: &str| format!("agentdog-fake-token-not-a-secret-{n}");
    let tarball = format!(
        "https://user:{}@registry.example.invalid/pkg.tgz",
        t("4444")
    );
    let git = format!("git+https://{}@git.example.invalid/o/r.git", t("5555"));
    let url = format!("https://mcp.example.invalid/?key={}", t("6666"));
    let bearer = format!("Bearer {}", t("3333"));
    let key = t("2222");
    let args = ["-y", "@example/mcp-files@1.4.2", "--api-key", key.as_str()];
    let body = serde_json::json!({"mcpServers": {
        "env": {"command": "npx", "args": args, "env": {"API_TOKEN": t("1111")}},
        "tarball": {"command": "npx", "args": ["-y", tarball]},
        "git": {"command": "npx", "args": ["-y", git]},
        "remote": {"type": "http", "url": url, "headers": {"Authorization": bearer}},
    }});
    let mcp = repo_file(&repo, ".mcp.json", &body.to_string());
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    let (code, r) = inventory(&l.t.0, &args, &flags);
    assert_eq!(code, 0);
    let text = inventory_text(&l.t.0, &args, &flags);
    let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    assert!(baseline.contains(".mcp.json"), "{baseline}");
    for out in [r.to_string(), text, baseline] {
        let leaks = [
            "agentdog-fake-token",
            "example.invalid",
            "API_TOKEN",
            "Bearer",
            "--api-key",
        ];
        for leak in leaks {
            assert!(!out.contains(leak), "leaked {leak:?}: {out}");
        }
    }
    for server in ["tarball", "git"] {
        let row = mcp_server(&r, server);
        assert_eq!(row["package"], Value::Null, "{server}");
        assert_eq!(row["pin"], "unresolved", "{server}");
    }
    assert_eq!(mcp_server(&r, "env")["pin"], "exact");
    assert_eq!(mcp_server(&r, "remote")["command"], Value::Null);
    let path = mcp.to_string_lossy().into_owned();
    let want = vec![
        ("git".to_string(), path.clone()),
        ("tarball".to_string(), path),
    ];
    assert_eq!(findings_of(&r, "mcp.unpinned_launch"), want, "{r}");
}

/// #19: a fake token passed through a flag the runner table does not know, before the
/// package, as `--flag value` and `--flag=value`, for `npx` and `uvx`, never reaches the
/// JSON report, the text report or the baseline. The package is not guessed.
/// Expected verdict: four servers with no package and pin `unresolved`, each an
/// `mcp.unpinned_launch` with no package; no token in any output.
#[test]
fn mcp_unknown_launcher_flag_fails_closed() {
    let l = Layout::new("mcpflag");
    let repo = l.t.dir("repo");
    let token = "agentdog-fake-token-not-a-secret-2222";
    let inline = format!("--token={token}");
    let body = serde_json::json!({"mcpServers": {
        "npx_split": {"command": "npx", "args": ["--token", token, "@example/mcp-files@1.4.2"]},
        "npx_inline": {"command": "npx", "args": [inline, "@example/mcp-files@1.4.2"]},
        "uvx_split": {"command": "uvx", "args": ["--token", token, "mcp-server-time==0.6.2"]},
        "uvx_inline": {"command": "uvx", "args": [inline, "mcp-server-time==0.6.2"]},
    }});
    let mcp = repo_file(&repo, ".mcp.json", &body.to_string());
    let args: [&Path; 2] = [&repo, &l.state];
    let flags = ["--repo-root", "--state-dir"];
    let (code, r) = inventory(&l.t.0, &args, &flags);
    assert_eq!(code, 0);
    let text = inventory_text(&l.t.0, &args, &flags);
    let baseline = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    assert!(baseline.contains(".mcp.json"), "{baseline}");
    for out in [r.to_string(), text.clone(), baseline] {
        assert!(!out.contains("agentdog-fake-token"), "leaked: {out}");
    }
    let servers = ["npx_inline", "npx_split", "uvx_inline", "uvx_split"];
    for server in servers {
        let row = mcp_server(&r, server);
        assert_eq!(row["package"], Value::Null, "{server}");
        assert_eq!(row["version"], Value::Null, "{server}");
        assert_eq!(row["pin"], "unresolved", "{server}");
        assert!(text.contains(&format!("{server} command=")), "{text}");
    }
    assert_eq!(
        text.matches("package=- version=- pin=unresolved").count(),
        4,
        "{text}"
    );
    let path = mcp.to_string_lossy().into_owned();
    let want: Vec<(String, String)> = servers
        .iter()
        .map(|s| (s.to_string(), path.clone()))
        .collect();
    assert_eq!(findings_of(&r, "mcp.unpinned_launch"), want, "{r}");
    let unpinned = r["findings"].as_array().unwrap().iter();
    for f in unpinned.filter(|f| f["rule"] == "mcp.unpinned_launch") {
        assert_eq!(f["package"], Value::Null, "{f}");
        assert_eq!(f["pin"], "unresolved", "{f}");
    }
}

/// #70: skill file findings as `(rule, file)`, sorted; every other finding fails the test.
fn file_findings(report: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert!(!f.to_string().contains("sha256:"), "{f}");
            (
                f["rule"].as_str().unwrap().to_string(),
                f["file"].as_str().expect("a file finding").to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

/// #70: expected `file_findings` or `gap_reasons` rows.
fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// #75: rewrites the stored baseline, which has no unread path, as the last schema 1
/// build wrote it, then edits it into an older one.
fn edit_schema_1(state: &Path, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    edit_baseline(state, |b| {
        if b["schema_version"] == 2 {
            let (mut hashes, mut folders) = (serde_json::Map::new(), serde_json::Map::new());
            for (path, skill) in b["skills"].as_object().unwrap() {
                assert_eq!(skill["unread"], serde_json::json!([]));
                hashes.insert(path.clone(), skill["hash"].clone());
                let folder = serde_json::json!({"files": skill["files"], "unread": []});
                folders.insert(path.clone(), folder);
            }
            for root in b["config_roots"].as_array().unwrap() {
                assert_eq!(root["unread"], serde_json::json!([]));
            }
            let config = b["config"].clone();
            let old = serde_json::json!({"schema_version": 1, "created_at": b["created_at"],
                "skills": hashes, "config": config, "config_unread": [], "skill_files": folders});
            *b = old.as_object().unwrap().clone();
        }
        edit(b);
    });
}

/// #70: edits the stored baseline JSON.
fn edit_baseline(state: &Path, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    let path = state.join("inventory-baseline.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(v.as_object_mut().unwrap());
    std::fs::write(path, v.to_string()).unwrap();
}

/// #70 (rows 9, 16: approved once, changed later): a script in a skill folder changes
/// after the baseline while `SKILL.md` does not. The script is never run.
/// Expected verdict: one `skill.file_changed` naming the script, in JSON and text.
#[test]
fn skill_changed_script_is_named() {
    let l = Layout::new("skillscript");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    let script = repo_file(&d, "scripts/run.sh", "echo one\n");
    let (_, first) = l.scan();
    assert!(rules(&first).is_empty());
    let (_, same) = l.scan();
    assert_eq!(items(&same, "skill")[0]["provenance"], "baseline");
    assert!(rules(&same).is_empty());

    let marker = l.t.0.join("script-ran");
    std::fs::write(&script, format!("touch '{}'\n", marker.display())).unwrap();
    let (_, r) = l.scan();
    assert_eq!(rules(&r), vec!["skill.file_changed"]);
    assert_eq!(r["findings"][0]["file"], "scripts/run.sh");
    assert_eq!(r["findings"][0]["path"], script.to_str().unwrap());
    assert_eq!(r["findings"][0]["name"], "helper");
    assert_eq!(
        items(&r, "skill")[0]["provenance"],
        "changed_since_baseline"
    );
    assert!(!r.to_string().contains("touch"));
    let text = inventory_text(
        &l.t.0,
        &[&l.skills, &l.state],
        &["--skill-root", "--state-dir"],
    );
    let line = format!("FINDING skill.file_changed helper {}", script.display());
    assert!(text.contains(&line), "{text}");
    assert!(!marker.exists());
    assert_eq!(first["skill_files"]["baseline"]["status"], "first_run");
    assert_eq!(same["skill_files"]["baseline"]["status"], "loaded");
    assert_eq!(
        items(&same, "skill")[0]["files"],
        serde_json::json!({"hashed": 1, "complete": true})
    );
}

/// #70: files added to and removed from a skill folder, a dot-named file and a dot-named
/// directory included.
/// Expected verdict: one `skill.file_added` or `skill.file_removed` per file, no gap.
#[test]
fn skill_added_and_removed_files_are_named() {
    let l = Layout::new("skilladd");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    let gone = repo_file(&d, "assets/old.txt", "x");
    repo_file(&d, "keep.txt", "x");
    l.scan();
    std::fs::remove_dir_all(gone.parent().unwrap()).unwrap();
    repo_file(&d, "scripts/new.sh", "x");
    repo_file(&d, ".env.sh", "x");
    repo_file(&d, ".hidden/payload", "x");
    let (_, r) = l.scan();
    assert_eq!(
        file_findings(&r),
        pairs(&[
            ("skill.file_added", ".env.sh"),
            ("skill.file_added", ".hidden/payload"),
            ("skill.file_added", "scripts/new.sh"),
            ("skill.file_removed", "assets/old.txt"),
        ])
    );
    assert_eq!(r["gaps"], Value::Array(vec![]));
}

/// #70: links inside a skill folder. A link to a file is hashed under the link rules; a
/// link to a denied file, outside the roots, to nothing, to itself or to a directory
/// (the folder itself: a cycle) is a gap and is never read or entered. So is a hard link
/// to a denied file and a FIFO. No secret byte or hash reaches a report or the baseline.
/// Expected verdict: one gap per unread entry, no finding, provenance not `baseline`; a
/// change behind the good link is named.
#[test]
fn skill_folder_links_follow_the_link_rules() {
    let l = Layout::new("skilllinks");
    let secret = "FAKE-SECRET-70-do-not-read";
    let key = l.t.dir(".ssh").join("id_fake");
    std::fs::write(&key, secret).unwrap();
    let outside = l.t.dir("elsewhere").join("f");
    std::fs::write(&outside, "x").unwrap();
    let shared = repo_file(&l.skill("other", "x"), "shared.sh", "one");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    symlink(&shared, d.join("good"));
    symlink(&key, d.join("denied"));
    symlink(key.parent().unwrap(), d.join("denied-dir"));
    symlink(&outside, d.join("outside"));
    symlink(d.join("nothing"), d.join("dangling"));
    symlink("selfish", d.join("selfish"));
    symlink(&d, d.join("loop"));
    std::fs::hard_link(&key, d.join("hard")).unwrap();
    let fifo = std::ffi::CString::new(d.join("pipe").to_str().unwrap()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    let (_, first) = l.scan();
    let mut gaps = gap_reasons(&first);
    gaps.sort();
    assert_eq!(
        gaps,
        pairs(&[
            ("dangling", "dangling"),
            ("denied", "sensitive_path"),
            ("denied-dir", "sensitive_path"),
            ("hard", "hard_linked"),
            ("loop", "linked_manifest"),
            ("outside", "outside_roots"),
            ("pipe", "not_regular_file"),
            ("selfish", "cycle"),
        ])
    );
    let stored = std::fs::read_to_string(l.state.join("inventory-baseline.json")).unwrap();
    let mut hasher = sha256::Sha256::default();
    hasher.update(secret.as_bytes());
    let secret_hash = hasher.finish();
    let (_, same) = l.scan();
    assert!(rules(&same).is_empty());
    let helper = items(&same, "skill")[0];
    assert_eq!(
        (&helper["name"], &helper["provenance"]),
        (&"helper".into(), &"unknown".into())
    );
    assert_eq!(helper["files"]["complete"], false);
    std::fs::write(&shared, "two").unwrap();
    let (_, r) = l.scan();
    assert_eq!(
        file_findings(&r),
        pairs(&[
            ("skill.file_changed", "good"),
            ("skill.file_changed", "shared.sh")
        ])
    );
    for out in [first.to_string(), r.to_string(), stored] {
        assert!(!out.contains(secret) && !out.contains(&secret_hash));
    }
}

/// #70: a file read for the baseline that cannot be read now is a gap, never removed or
/// changed. A file the baseline could not read and this run can is `not_in_baseline`,
/// never added, and the skill is not reported unchanged.
#[test]
fn skill_unread_files_are_gaps_not_findings() {
    let l = Layout::new("skillunread");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    let (a, b) = (repo_file(&d, "a", "x"), repo_file(&d, "b", "x"));
    let twin = l.t.0.join("twin");
    std::fs::hard_link(&b, &twin).unwrap();
    l.scan();
    std::fs::remove_file(&twin).unwrap();
    std::fs::hard_link(&a, &twin).unwrap();
    let (_, r) = l.scan();
    assert!(rules(&r).is_empty());
    assert_eq!(
        gap_reasons(&r),
        pairs(&[("a", "hard_linked"), ("b", "not_in_baseline")])
    );
    std::fs::remove_file(&twin).unwrap();
    let (_, r) = l.scan();
    assert!(rules(&r).is_empty());
    assert_eq!(gap_reasons(&r), pairs(&[("b", "not_in_baseline")]));
    assert_eq!(items(&r, "skill")[0]["provenance"], "unknown");
    assert_eq!(r["coverage"], "degraded");
}

/// #70: recursion stops at 8 directory levels, and a directory lists at most 256 entries
/// and a whole folder at most 4,096.
/// Expected verdict: a `too_deep` gap at level 9; 44 and 1 `dir_entry_cap` gaps.
#[test]
fn skill_folder_depth_and_entry_caps_are_gaps() {
    let l = Layout::new("skilldeep");
    let d = l.skill("deep", "x");
    repo_file(&d, "1/2/3/4/5/6/7/8/ok", "x");
    repo_file(&d, "1/2/3/4/5/6/7/8/9/hidden", "x");
    let wide = l.skill("wide", "x");
    for i in 0..300 {
        repo_file(&wide, &format!("f{i:03}"), "x");
    }
    let raw = l.skill("raw", "x");
    for i in 0..4_200 {
        repo_file(&raw, &format!("many/d{}/f{i:04}", i / 200), "");
    }
    let (_, first) = l.scan();
    let gaps = gap_reasons(&first);
    assert_eq!(gaps.iter().filter(|g| g.1 == "too_deep").count(), 1);
    assert!(gaps.contains(&("9".into(), "too_deep".into())));
    let capped = |p: &Path| {
        let gaps = first["gaps"].as_array().unwrap().iter();
        gaps.filter(|g| {
            let path = Path::new(g["path"].as_str().unwrap());
            g["reason"] == "dir_entry_cap" && path.starts_with(p)
        })
        .count()
    };
    assert_eq!((capped(&wide), capped(&raw)), (44, 1));
    let files = |name: &str| {
        let all = items(&first, "skill");
        let item = all.iter().find(|i| i["name"] == name).unwrap();
        item["files"].clone()
    };
    assert_eq!(
        files("deep"),
        serde_json::json!({"hashed": 1, "complete": false})
    );
    assert_eq!(
        files("wide"),
        serde_json::json!({"hashed": 256, "complete": false})
    );
    assert_eq!(files("raw")["complete"], false);
    let (_, r) = l.scan();
    assert!(rules(&r).is_empty());
}

/// #70: a file name with an escape sequence, a newline and a bidirectional override.
/// Expected verdict: the finding names it; neither output holds a raw control or
/// invisible character from it.
#[test]
fn skill_hostile_file_name_is_escaped() {
    let l = Layout::new("skillhostile");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    l.scan();
    let name = "a\u{1b}[2J\nFINDING fake\u{202e}gpj.sh";
    repo_file(&d, name, "x");
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .env_clear()
        .env("HOME", &l.t.0)
        .arg("inventory")
        .args(["--skill-root".as_ref(), l.skills.as_os_str()])
        .args(["--state-dir".as_ref(), l.state.as_os_str()])
        .output()
        .unwrap();
    let json = String::from_utf8(out.stdout).unwrap();
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(file_findings(&parsed), pairs(&[("skill.file_added", name)]));
    let text = inventory_text(
        &l.t.0,
        &[&l.skills, &l.state],
        &["--skill-root", "--state-dir"],
    );
    assert!(
        text.contains("a\\u{1b}[2J\\u{a}FINDING fake\\u{202e}gpj.sh"),
        "{text}"
    );
    for out in [json.trim_end(), &text] {
        assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}'));
    }
    assert!(!json.trim_end().contains('\n') && !text.contains("\nFINDING fake"));
}

/// #70: a baseline written by v0.8.1 (no `config`) and by the release after it (no
/// `skill_files`) still loads. The next run records the skill folders, says so, and
/// reports no skill as changed or as compared; the run after that compares. A skill the
/// upgrade run could not inventory is later `not_in_baseline`.
#[test]
fn skill_baseline_without_files_gains_them_once() {
    for (tag, missing) in [
        ("skillup081", &["config", "skill_files"][..]),
        ("skillupmain", &["skill_files"][..]),
    ] {
        let l = Layout::new(tag);
        let d = l.skill("helper", "---\nname: helper\n---\n");
        let script = repo_file(&d, "run.sh", "one");
        l.scan();
        edit_schema_1(&l.state, |b| {
            for key in missing {
                b.remove(*key).unwrap();
            }
        });
        let (_, up) = l.scan();
        assert_eq!(up["baseline"]["status"], "loaded");
        assert_eq!(up["skill_files"]["baseline"]["status"], "first_run");
        assert_eq!(items(&up, "skill")[0]["provenance"], "first_run");
        assert!(rules(&up).is_empty());
        assert_eq!(up["gaps"], Value::Array(vec![]));
        std::fs::write(&script, "two").unwrap();
        let (_, r) = l.scan();
        assert_eq!(
            file_findings(&r),
            pairs(&[("skill.file_changed", "run.sh")])
        );
        // SKILL.md itself is still compared with the hash recorded before the upgrade.
        std::fs::write(d.join("SKILL.md"), "changed").unwrap();
        let (_, r) = l.scan();
        assert_eq!(
            rules(&r),
            ["skill.changed_since_baseline", "skill.file_changed"]
        );

        edit_schema_1(&l.state, |b| {
            b["skill_files"].as_object_mut().unwrap().clear();
        });
        std::fs::write(d.join("SKILL.md"), "---\nname: helper\n---\n").unwrap();
        let (_, r) = l.scan();
        assert!(rules(&r).is_empty());
        assert_eq!(gap_reasons(&r), pairs(&[("helper", "not_in_baseline")]));
        assert_eq!(items(&r, "skill")[0]["provenance"], "unknown");
    }
}

/// #70: a skill subdirectory and a config directory that were read for the baseline
/// cannot be listed now (skipped as root, which bypasses directory permissions).
/// Expected verdict: one `permission_denied` gap each; nothing reported removed, and the
/// skill is not reported unchanged.
#[test]
fn unlistable_directories_are_gaps_not_removals() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let l = Layout::new("unlistable");
    let repo = l.t.dir("repo");
    let hook = repo_file(&repo, ".claude/hooks/pre.sh", "x");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    let script = repo_file(&d, "scripts/run.sh", "x");
    let scan = || {
        let args: [&Path; 3] = [&l.skills, &repo, &l.state];
        inventory(
            &l.t.0,
            &args,
            &["--skill-root", "--repo-root", "--state-dir"],
        )
        .1
    };
    assert_eq!(scan()["gaps"], Value::Array(vec![]));
    let dirs = [hook.parent().unwrap(), script.parent().unwrap()];
    let set = |mode| {
        for dir in dirs {
            let mut p = std::fs::metadata(dir).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut p, mode);
            std::fs::set_permissions(dir, p).unwrap();
        }
    };
    set(0o000);
    let r = scan();
    set(0o755);
    assert!(rules(&r).is_empty(), "{:?}", r["findings"]);
    assert_eq!(
        gap_reasons(&r),
        pairs(&[
            ("hooks", "permission_denied"),
            ("scripts", "permission_denied")
        ])
    );
    let helper = items(&r, "skill")[0];
    assert_eq!(helper["provenance"], "unknown");
    assert_eq!(helper["files"]["complete"], false);
}

/// #70: sibling skills named with the bytes 0xFE and 0xFF, which are not UTF-8 (macOS
/// refuses such names). The same change is made in each.
/// Expected verdict: each skill is compared on its own; two findings with two paths.
#[cfg(target_os = "linux")]
#[test]
fn skills_with_undecodable_names_are_each_compared() {
    use std::os::unix::ffi::OsStrExt;
    let l = Layout::new("undecodable");
    let dirs = [&b"\xfe"[..], b"\xff"].map(|n| l.skills.join(std::ffi::OsStr::from_bytes(n)));
    for d in &dirs {
        repo_file(d, "SKILL.md", "x");
        repo_file(d, "run.sh", "one");
    }
    l.scan();
    let (_, same) = l.scan();
    assert_eq!(same["baseline"]["skills"], 2);
    assert_eq!(same["skill_files"]["baseline"]["skills"], 2);
    assert!(rules(&same).is_empty());
    for d in &dirs {
        repo_file(d, "run.sh", "two");
    }
    let (_, r) = l.scan();
    assert_eq!(rules(&r), vec!["skill.file_changed"; 2]);
    assert_ne!(r["findings"][0]["path"], r["findings"][1]["path"]);
}

/// #73: true as root, which bypasses directory permissions; prints why the test stops.
fn skip_as_root(test: &str) -> bool {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        eprintln!("skipped {test}: root bypasses directory permissions");
    }
    root
}

/// #73: sets the mode of a file or directory.
fn chmod(path: &Path, mode: u32) {
    let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
    std::fs::set_permissions(path, mode).unwrap();
}

/// #73: `agentdog inventory --repo-root <repo> --state-dir <state>`.
fn repo_scan(l: &Layout, repo: &Path) -> Value {
    inventory(&l.t.0, &[repo, &l.state], &["--repo-root", "--state-dir"]).1
}

/// #73 (defect d): the hooks directory cannot be listed and one rules file is a link when
/// the baseline is recorded; later both can be read.
/// Expected verdict: a `not_in_baseline` gap for each, on every run, and no finding; a
/// file added elsewhere is still `config.added`, and a recorded file still compared.
#[test]
fn config_unread_at_baseline_is_a_gap_not_added() {
    if skip_as_root("config_unread_at_baseline_is_a_gap_not_added") {
        return;
    }
    let l = Layout::new("cfg-unread");
    let repo = l.t.dir("repo");
    let hook = repo_file(&repo, ".claude/hooks/pre.sh", "x");
    repo_file(&repo, ".claude/hooks/post.sh", "x");
    let mcp = repo_file(&repo, ".mcp.json", "{}");
    let rules_file = repo_file(&repo, "real.md", "x");
    symlink(&rules_file, repo.join("AGENTS.md"));
    let hooks = hook.parent().unwrap();
    chmod(hooks, 0o000);
    let first = repo_scan(&l, &repo);
    // Still unread: this run's own gaps name the paths, and nothing is added to them.
    let same = repo_scan(&l, &repo);
    chmod(hooks, 0o755);
    let unread = pairs(&[
        ("AGENTS.md", "linked_manifest"),
        ("hooks", "permission_denied"),
    ]);
    for r in [&first, &same] {
        let mut gaps = gap_reasons(r);
        gaps.sort();
        assert_eq!(gaps, unread);
        assert!(config_findings(r).is_empty(), "{:?}", r["findings"]);
    }
    std::fs::remove_file(repo.join("AGENTS.md")).unwrap();
    repo_file(&repo, "AGENTS.md", "x");
    let gone_unread = pairs(&[
        ("hooks", "not_in_baseline"),
        ("AGENTS.md", "not_in_baseline"),
    ]);
    // #75: the directory, and each file now read in it.
    let now_read = pairs(&[
        ("hooks", "not_in_baseline"),
        ("post.sh", "not_in_baseline"),
        ("pre.sh", "not_in_baseline"),
        ("AGENTS.md", "not_in_baseline"),
    ]);
    for _ in 0..2 {
        let r = repo_scan(&l, &repo);
        assert!(config_findings(&r).is_empty(), "{:?}", r["findings"]);
        assert_eq!(gap_reasons(&r), now_read);
        assert_eq!(r["coverage"], "degraded");
    }
    let added = repo_file(&repo, "CLAUDE.md", "x");
    repo_file(&repo, ".mcp.json", "{ }");
    let r = repo_scan(&l, &repo);
    let want = vec![
        finding("config.added", &added, None),
        finding("config.changed", &mcp, None),
    ];
    assert_eq!(config_findings(&r), want);
    // #75: deleting what the baseline did not read does not clear the gap.
    std::fs::remove_dir_all(hooks).unwrap();
    std::fs::remove_file(repo.join("AGENTS.md")).unwrap();
    let r = repo_scan(&l, &repo);
    assert_eq!(gap_reasons(&r), gone_unread);
}

/// #73: one repository inside another, which is past the root cap when the baseline is
/// recorded, so it is not read; the inner one is read.
/// Expected verdict: a file added to the inner one is `config.added`; the outer one is a
/// `not_in_baseline` gap.
#[test]
fn config_unread_root_does_not_hide_a_repository_inside_it() {
    let l = Layout::new("cfg-nested");
    let outer = l.t.dir("outer");
    let inner = l.t.dir("outer/inner");
    repo_file(&outer, "CLAUDE.md", "x");
    repo_file(&inner, "CLAUDE.md", "x");
    let mut args: Vec<&Path> = vec![&l.state];
    args.extend([inner.as_path(); 64]);
    args.push(&outer);
    let mut flags = vec!["--state-dir"];
    flags.resize(args.len(), "--repo-root");
    let first = inventory(&l.t.0, &args, &flags).1;
    assert_eq!(gap_reasons(&first), pairs(&[("outer", "root_cap")]));
    let added = repo_file(&inner, "AGENTS.md", "x");
    let flags = ["--state-dir", "--repo-root", "--repo-root"];
    let r = inventory(&l.t.0, &[&l.state, &inner, &outer], &flags).1;
    assert_eq!(
        config_findings(&r),
        vec![finding("config.added", &added, None)]
    );
    let gaps = [
        ("outer", "not_in_baseline"),
        ("CLAUDE.md", "not_in_baseline"),
    ];
    assert_eq!(gap_reasons(&r), pairs(&gaps));
}

/// #73 (defect d): more files in the hooks directory than the 256-candidate cap when the
/// baseline is recorded, then fewer, so one that was past the cap is read.
/// Expected verdict: one `not_in_baseline` gap per file past the cap, no `config.added`.
#[test]
fn config_past_the_entry_cap_at_baseline_is_not_added() {
    let l = Layout::new("cfg-cap");
    let repo = l.t.dir("repo");
    for i in 0..330 {
        repo_file(&repo, &format!(".claude/hooks/h{i:03}"), "x");
    }
    assert_eq!(gap_reasons(&repo_scan(&l, &repo)).len(), 330 - 256);
    for i in 0..100 {
        std::fs::remove_file(repo.join(format!(".claude/hooks/h{i:03}"))).unwrap();
    }
    let r = repo_scan(&l, &repo);
    assert_eq!(rules(&r), vec!["config.removed"; 100]);
    let gaps = gap_reasons(&r);
    assert_eq!(gaps.len(), 330 - 256);
    assert!(gaps.iter().all(|g| g.1 == "not_in_baseline"), "{gaps:?}");
}

/// #73: baselines written before unread config paths were recorded. With a `config`
/// section (after v0.8.1) and with none (v0.8.1).
/// Expected verdict: both load with no finding or gap; a new file is still `config.added`
/// against the first, whose file is never rewritten.
#[test]
fn config_older_baselines_raise_no_false_findings() {
    let l = Layout::new("cfg-old");
    let repo = l.t.dir("repo");
    repo_file(&repo, ".claude/hooks/pre.sh", "x");
    repo_file(&repo, ".mcp.json", "{}");
    repo_scan(&l, &repo);
    edit_schema_1(&l.state, |b| {
        b.remove("config_unread");
    });
    let stored = || std::fs::read(l.state.join("inventory-baseline.json")).unwrap();
    let before = stored();
    let r = repo_scan(&l, &repo);
    assert_eq!(r["config"]["baseline"]["status"], "loaded");
    assert!(rules(&r).is_empty() && gap_reasons(&r).is_empty(), "{r}");
    let added = repo_file(&repo, ".claude/hooks/post.sh", "x");
    let r = repo_scan(&l, &repo);
    assert_eq!(
        config_findings(&r),
        vec![finding("config.added", &added, None)]
    );
    assert_eq!(stored(), before);
    edit_schema_1(&l.state, |b| {
        for section in ["config", "config_unread", "skill_files"] {
            b.remove(section);
        }
    });
    for status in ["first_run", "loaded"] {
        let r = repo_scan(&l, &repo);
        assert_eq!(r["config"]["baseline"]["status"], status);
        assert!(rules(&r).is_empty() && gap_reasons(&r).is_empty(), "{r}");
    }
}

/// #73 (defect a): two hook scripts and a rules file named with bytes that are not UTF-8
/// (macOS refuses such names).
/// Expected verdict: each is tracked under its own path; a changed script, a removed one
/// and the rules file's hidden character are reported. A baseline that predates #73 and
/// lacks them gives `not_in_baseline` gaps, not `config.added`.
#[cfg(target_os = "linux")]
#[test]
fn config_files_with_undecodable_names_are_checked() {
    use std::os::unix::ffi::OsStrExt;
    let l = Layout::new("cfg-undecodable");
    let repo = l.t.dir("repo");
    let file = |dir: &str, name: &[u8], body: &str| {
        let path = repo.join(dir).join(std::ffi::OsStr::from_bytes(name));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    };
    file(".claude/hooks", b"\xfe", "one");
    let removed = file(".claude/hooks", b"\xff", "one");
    file(".cursor/rules", b"\xfe.mdc", "a\u{200b}\n");
    let shown = |rel: &str| format!("/{}/{rel}", repo.display());
    let hidden = (
        "config.hidden_character".to_string(),
        shown(".cursor/rules/\\xfe.mdc"),
        Some(1),
    );
    let r = repo_scan(&l, &repo);
    assert_eq!(r["config"]["files"].as_array().unwrap().len(), 3);
    assert_eq!(config_findings(&r), vec![hidden.clone()]);
    let r = repo_scan(&l, &repo);
    assert_eq!(config_findings(&r), vec![hidden.clone()]);
    assert!(gap_reasons(&r).is_empty(), "{:?}", r["gaps"]);
    file(".claude/hooks", b"\xfe", "two");
    std::fs::remove_file(removed).unwrap();
    let r = repo_scan(&l, &repo);
    let row = |rule: &str, rel: &str| (rule.to_string(), shown(rel), None);
    assert_eq!(
        config_findings(&r),
        vec![
            row("config.changed", ".claude/hooks/\\xfe"),
            hidden.clone(),
            row("config.removed", ".claude/hooks/\\xff"),
        ]
    );
    edit_schema_1(&l.state, |b| {
        b.remove("config_unread");
        b["config"] = serde_json::json!({});
    });
    let r = repo_scan(&l, &repo);
    assert_eq!(config_findings(&r), vec![hidden]);
    let reasons: Vec<String> = gap_reasons(&r).into_iter().map(|g| g.1).collect();
    assert_eq!(reasons, vec!["not_in_baseline"; 2]);
}

/// #73: a file name of 255 bytes that takes about 1,400 in JSON: control characters and
/// a few of three bytes each.
fn long_name(i: usize) -> String {
    format!("{i:04}{}{}", "\u{4e00}".repeat(8), "\u{1}".repeat(227))
}

/// #73: the size of the stored baseline, which must be one `agentdog` loads.
fn baseline_size(state: &Path) -> u64 {
    let file = state.join("inventory-baseline.json");
    let size = std::fs::metadata(file).expect("the baseline is written");
    assert!(size.len() <= 96 * 1024 * 1024);
    size.len()
}

/// #73: 1,410 skills with long names in six roots, whose paths alone pass the baseline's
/// size cap, beside a skill with 100 files.
/// Expected verdict: the baseline holds them all (#75): a change in the other skill and in
/// the last long-named one is named, and so is a new skill; there is no gap.
#[test]
fn skills_past_the_old_size_cap_are_all_recorded() {
    let l = Layout::new("skill-fit");
    let d = l.skill("helper", "---\nname: helper\n---\n");
    for i in 0..100 {
        repo_file(&d, &format!("scripts/run{i:03}.sh"), "one");
    }
    let many: Vec<PathBuf> = (0..6).map(|i| l.t.dir(&format!("many{i}"))).collect();
    for root in &many {
        for i in 0..235 {
            repo_file(&root.join(long_name(i)), "SKILL.md", "x");
        }
    }
    let mut args: Vec<&Path> = vec![&l.state, &l.skills];
    args.extend(many.iter().map(PathBuf::as_path));
    let mut flags = vec!["--state-dir"];
    flags.resize(args.len(), "--skill-root");
    let scan = || inventory(&l.t.0, &args, &flags).1;
    let first = scan();
    assert_eq!(first["baseline"]["written"], true);
    baseline_size(&l.state);
    assert!(gap_reasons(&first).is_empty());
    repo_file(&many[5].join(long_name(234)), "SKILL.md", "y");
    repo_file(&d, "scripts/run050.sh", "two");
    l.skill("fresh", "---\nname: fresh\n---\n");
    let r = scan();
    let mut got = rules(&r);
    got.sort();
    let want = [
        "skill.changed_since_baseline",
        "skill.file_changed",
        "skill.unknown_provenance",
    ];
    assert_eq!(got, want);
    assert!(gap_reasons(&r).is_empty());
}

/// #73: a repository whose three listed directories are each cut off at 4,096 entries,
/// all with long names, beside a clean one.
/// Expected verdict: the baseline is written; a change in the clean repository is
/// `config.changed`; the first repository's directories stay gaps and nothing in them
/// is `config.added` once they are small enough to read.
#[test]
fn config_truncated_directories_cost_no_other_repository() {
    let l = Layout::new("cfg-fit");
    let (bad, clean) = (l.t.dir("bad"), l.t.dir("clean"));
    let dirs = [".claude/hooks", ".cursor/rules", ".github/instructions"].map(|d| bad.join(d));
    for dir in &dirs {
        for i in 0..4_100 {
            repo_file(dir, &long_name(i), "");
        }
    }
    let file = repo_file(&clean, "CLAUDE.md", "one");
    let flags = ["--state-dir", "--repo-root", "--repo-root"];
    let scan = || inventory(&l.t.0, &[&l.state, &bad, &clean], &flags).1;
    let first = scan();
    assert_eq!(first["config"]["baseline"]["written"], true);
    baseline_size(&l.state);
    std::fs::write(&file, "two").unwrap();
    let changed = vec![finding("config.changed", &file, None)];
    let r = scan();
    assert_eq!(config_findings(&r), changed);
    for dir in &dirs {
        std::fs::remove_dir_all(dir).unwrap();
        repo_file(dir, "new", "");
    }
    let r = scan();
    let added = config_findings(&r);
    assert!(added.iter().all(|f| f.0 != "config.added"), "{added:?}");
    assert!(added.contains(&changed[0]));
    let gaps = pairs(&[
        ("hooks", "not_in_baseline"),
        ("new", "not_in_baseline"),
        ("rules", "not_in_baseline"),
        ("new", "not_in_baseline"),
        ("instructions", "not_in_baseline"),
        ("new", "not_in_baseline"),
    ]);
    assert_eq!(gap_reasons(&r), gaps);
}

/// #73: 60 repositories, each with 180 unread files under long names (links, which are
/// never read), together four times the baseline's size cap, and a clean one after them.
/// Expected verdict: as for one repository; a link that becomes a file is not
/// `config.added`.
#[test]
fn config_many_repositories_share_the_baseline() {
    let l = Layout::new("cfg-share");
    let repos: Vec<PathBuf> = (0..60).map(|i| l.t.dir(&format!("bad{i:02}"))).collect();
    let target = repo_file(&l.t.0, "target", "x");
    for repo in &repos {
        for dir in [".claude/hooks", ".cursor/rules", ".github/instructions"] {
            let dir = repo.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..60 {
                symlink(&target, dir.join(long_name(i)));
            }
        }
    }
    let clean = l.t.dir("clean");
    let file = repo_file(&clean, "CLAUDE.md", "one");
    let mut args: Vec<&Path> = vec![&l.state];
    args.extend(repos.iter().map(PathBuf::as_path));
    args.push(&clean);
    let mut flags = vec!["--state-dir"];
    flags.resize(args.len(), "--repo-root");
    let scan = || inventory(&l.t.0, &args, &flags).1;
    assert_eq!(scan()["config"]["baseline"]["written"], true);
    baseline_size(&l.state);
    std::fs::write(&file, "two").unwrap();
    for repo in &repos {
        let link = repo.join(".claude/hooks").join(long_name(7));
        std::fs::remove_file(&link).unwrap();
        std::fs::write(link, "x").unwrap();
    }
    let r = scan();
    assert_eq!(
        config_findings(&r),
        vec![finding("config.changed", &file, None)]
    );
    // The link itself, its directory or its repository, whichever the baseline recorded.
    let gaps = r["gaps"].as_array().unwrap();
    for repo in &repos {
        let gone = gaps.iter().any(|g| {
            g["reason"] == "not_in_baseline"
                && Path::new(g["path"].as_str().unwrap()).starts_with(repo)
        });
        assert!(gone, "{}", repo.display());
    }
}

/// #73: a repository given by a link cannot be opened when the baseline is recorded, and
/// is later given by its own path.
/// Expected verdict: a `not_in_baseline` gap for its own path, no `config.added`.
#[test]
fn config_unread_root_is_known_by_its_canonical_path() {
    if skip_as_root("config_unread_root_is_known_by_its_canonical_path") {
        return;
    }
    let l = Layout::new("cfg-alias");
    let good = l.t.dir("good");
    repo_file(&good, "CLAUDE.md", "x");
    let link = l.t.0.join("ln");
    symlink(&good, &link);
    chmod(&good, 0o000);
    let first = repo_scan(&l, &link);
    chmod(&good, 0o755);
    assert_eq!(gap_reasons(&first), pairs(&[("ln", "permission_denied")]));
    for path in [&good, &link] {
        let r = repo_scan(&l, path);
        assert!(config_findings(&r).is_empty(), "{:?}", r["findings"]);
        let gaps = [
            ("good", "not_in_baseline"),
            ("CLAUDE.md", "not_in_baseline"),
        ];
        assert_eq!(gap_reasons(&r), pairs(&gaps));
    }
}

/// #75: an ordinary repository with more rules files than the 256-candidate cap.
/// Expected verdict: a new rules file is `config.added`; the files past the cap stay
/// gaps.
#[test]
fn config_addition_is_named_beside_many_unread_files() {
    let l = Layout::new("cfg-many-rules");
    let repo = l.t.dir("repo");
    for i in 0..321 {
        repo_file(&repo, &format!(".cursor/rules/rule{i:03}.mdc"), "x");
    }
    repo_scan(&l, &repo);
    let added = repo_file(&repo, ".cursor/rules/evil.mdc", "x");
    let r = repo_scan(&l, &repo);
    assert_eq!(
        config_findings(&r),
        vec![finding("config.added", &added, None)]
    );
    assert_eq!(gap_reasons(&r).len(), 321 + 1 - 256);
}

/// #75: what the baseline did not read is deleted: a file, a directory, and a skill with
/// an unread file. A table path that never existed is there too.
/// Expected verdict: each deleted path is a `not_in_baseline` gap on every later run: the
/// table path by its name, the script as a count on its repository, the file of the
/// skill as a count on the skill. No gap names a path that was never there, and no
/// finding is raised.
#[test]
fn unread_paths_stay_gaps_when_deleted() {
    let l = Layout::new("deleted");
    let repo = l.t.dir("repo");
    let hook = repo.join(".claude/hooks/pre.sh");
    let rules_dir = repo.join(".cursor/rules");
    for dir in [hook.parent().unwrap(), repo.join(".cursor").as_path()] {
        std::fs::create_dir_all(dir).unwrap();
    }
    symlink("/nonexistent", &hook);
    symlink("/nonexistent", &rules_dir);
    let d = l.skill("helper", "---\nname: helper\n---\n");
    symlink("/nonexistent", d.join("run.sh"));
    let flags = ["--state-dir", "--repo-root", "--skill-root"];
    let scan = || inventory(&l.t.0, &[&l.state, &repo, &l.skills], &flags).1;
    let paths = |r: &Value| -> Vec<String> {
        let mut out: Vec<String> = r["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["path"].as_str().unwrap().to_string())
            .collect();
        out.sort();
        out
    };
    assert_eq!(paths(&scan()).len(), 3);
    let shown = |p: &Path| p.to_str().unwrap().to_string();
    let lost = [shown(&repo), shown(&rules_dir), shown(&d)];
    std::fs::remove_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::remove_file(&rules_dir).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
    for _ in 0..2 {
        let r = scan();
        assert!(rules(&r).is_empty(), "{:?}", r["findings"]);
        assert_eq!(paths(&r), lost);
        assert!(gap_reasons(&r).iter().all(|g| g.1 == "not_in_baseline"));
        let counts = r["gaps"].as_array().unwrap().iter().map(|g| &g["count"]);
        assert_eq!(counts.filter(|c| **c == 1).count(), 2);
    }
}

/// #75: a directory below `base` whose path is about `len` bytes, each six in JSON.
#[cfg(target_os = "linux")]
fn long_dir(base: PathBuf, len: usize) -> PathBuf {
    let mut path = base;
    while path.as_os_str().len() + 252 < len {
        path.push("\u{1}".repeat(250));
    }
    path
}

/// #75: 70 links to skills under long paths (Linux: macOS has a path limit of 1,024
/// bytes), whose full record is about three quarters of the size cap.
/// Expected verdict: nothing is shortened, so a new skill elsewhere is still named.
#[cfg(target_os = "linux")]
#[test]
fn skills_near_the_size_cap_are_recorded_in_full() {
    let l = Layout::new("skill-near");
    l.skill("helper", "---\nname: helper\n---\n");
    let links = l.t.dir("links");
    for i in 0..70 {
        let target = long_dir(links.join(format!(".d/{i:03}")), 3_900);
        repo_file(&target, "SKILL.md", "x");
        symlink(&target, links.join(format!("k{i:03}")));
    }
    let flags = ["--state-dir", "--skill-root", "--skill-root"];
    let scan = || inventory(&l.t.0, &[&l.state, &l.skills, &links], &flags).1;
    let first = scan();
    assert!(gap_reasons(&first).is_empty());
    // #75: each path is stored once; schema 1 stored it twice.
    assert!(baseline_size(&l.state) > 1024 * 1024);
    l.skill("planted", "---\nname: planted\n---\n");
    let r = scan();
    assert_eq!(rules(&r), vec!["skill.unknown_provenance"]);
    assert!(gap_reasons(&r).is_empty());
}

/// #75: a baseline written by an old build (`fixtures/baselines`) over the layout built
/// here: two plain skills, two linked ones from an allow root, and a repository.
fn old_baseline(tag: &str, stored: &str) -> (Layout, PathBuf) {
    let l = Layout::new(tag);
    let root = &l.t.0;
    let (dev, repo) = (l.t.dir("dev"), l.t.dir("repo"));
    for d in ["skills/plain", "skills/broken", "dev/linked", "dev/clean"] {
        repo_file(root, &format!("{d}/SKILL.md"), "x");
        repo_file(root, &format!("{d}/a.sh"), "1");
    }
    for d in ["skills/broken", "dev/linked"] {
        symlink("/nonexistent", root.join(d).join("run.sh"));
    }
    for name in ["linked", "clean"] {
        symlink(dev.join(name), l.skills.join(name));
    }
    repo_file(&repo, "CLAUDE.md", "x");
    repo_file(&repo, ".claude/hooks/h.sh", "1");
    symlink("/nonexistent", repo.join(".claude/hooks/l0"));
    std::fs::create_dir_all(&l.state).unwrap();
    let text = stored.replace("@ROOT@", root.to_str().unwrap());
    std::fs::write(l.state.join("inventory-baseline.json"), text).unwrap();
    (l, repo)
}

/// Scans the `old_baseline` layout.
fn scan_old(l: &Layout, repo: &Path) -> Value {
    let dev = l.t.0.join("dev");
    let flags = ["--state-dir", "--skill-root", "--allow-root", "--repo-root"];
    inventory(&l.t.0, &[&l.state, &l.skills, &dev, repo], &flags).1
}

const V0_8_1: &str = include_str!("../fixtures/baselines/v0.8.1.json");
const PR_72: &str = include_str!("../fixtures/baselines/schema-1-pr-72.json");
const PR_77: &str = include_str!("../fixtures/baselines/schema-1-pr-77.json");

/// #75 (T7, guards current behaviour): baselines written by v0.8.1, by the build that
/// added skill folders and by the one that recorded unread config paths.
/// Expected verdict: each loads with no finding on an unchanged tree; a complete one is
/// not rewritten; a changed file, an added one and a removed one are then named.
#[test]
fn old_baselines_load_without_false_findings() {
    for (tag, stored) in [("old-081", V0_8_1), ("old-72", PR_72), ("old-77", PR_77)] {
        let (l, repo) = old_baseline(tag, stored);
        let file = l.state.join("inventory-baseline.json");
        let before = std::fs::read(&file).unwrap();
        for _ in 0..2 {
            let r = scan_old(&l, &repo);
            assert_eq!(r["baseline"]["status"], "loaded", "{tag}");
            assert!(rules(&r).is_empty(), "{tag}: {}", r["findings"]);
            let gaps = gap_reasons(&r);
            assert!(
                gaps.iter().all(|g| g.1 != "not_in_baseline"),
                "{tag}: {gaps:?}"
            );
        }
        let complete = tag != "old-081";
        assert_eq!(std::fs::read(&file).unwrap() == before, complete, "{tag}");
        repo_file(&l.skills, "plain/a.sh", "2");
        repo_file(&l.t.0, "dev/linked/new.sh", "1");
        repo_file(&repo, ".claude/hooks/new.sh", "1");
        std::fs::remove_file(repo.join("CLAUDE.md")).unwrap();
        let r = scan_old(&l, &repo);
        let mut got = rules(&r);
        got.sort();
        let want = [
            "config.added",
            "config.removed",
            "skill.file_added",
            "skill.file_changed",
        ];
        assert_eq!(got, want, "{tag}");
    }
}

/// #75 (T7, T12): schema 1 baselines do not say which root led to a linked skill. Two
/// linked skills are deleted with their links, one with an unread file and one without.
/// Expected verdict: a `not_in_baseline` gap for the first, in any run over a skill root;
/// nothing for the second.
#[test]
fn old_baselines_keep_the_gap_of_a_deleted_linked_skill() {
    for (tag, stored) in [("old-l72", PR_72), ("old-l77", PR_77)] {
        let (l, repo) = old_baseline(tag, stored);
        for name in ["linked", "clean"] {
            std::fs::remove_dir_all(l.t.0.join("dev").join(name)).unwrap();
            std::fs::remove_file(l.skills.join(name)).unwrap();
        }
        let lost = |r: &Value| -> Vec<String> {
            let gaps = r["gaps"].as_array().unwrap().iter();
            let gaps = gaps.filter(|g| g["reason"] == "not_in_baseline");
            gaps.map(|g| g["path"].as_str().unwrap().to_string())
                .collect()
        };
        let linked = l.t.0.join("dev/linked").to_str().unwrap().to_string();
        for _ in 0..2 {
            let r = scan_old(&l, &repo);
            assert!(rules(&r).is_empty(), "{tag}: {}", r["findings"]);
            assert_eq!(lost(&r), std::slice::from_ref(&linked), "{tag}");
        }
        // Outside every root of this run: `broken`, still there, and the deleted one are
        // gaps, for the baseline cannot tell them apart; `plain` and `clean` are not.
        let other = l.t.dir("other");
        let flags = ["--state-dir", "--skill-root"];
        let r = inventory(&l.t.0, &[&l.state, &other], &flags).1;
        let broken = l.skills.join("broken").to_str().unwrap().to_string();
        assert_eq!(lost(&r), [linked, broken], "{tag}");
        assert_eq!(lost(&repo_scan(&l, &repo)), Vec::<String>::new());
    }
}
