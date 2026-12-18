//! MCP servers listed from the MCP config files the config scan reads, with an
//! unpinned-launch check and an advisory match.
//!
//! Why: issue #19, gap 3 of `docs/research/agentic-attacks.md` (row 6). A server started
//! with `npx` or `uvx` leaves no lockfile entry, and a launch with no exact version runs
//! whatever the registry serves at start. A server entry also holds secrets: `env`,
//! `headers`, other arguments, and credentials in a URL-form package spec.
//! What: `harness_for` names the harness of a config-table path whose servers are
//! listed. `servers` parses one body that `config::read` kept and keeps, per server, the
//! harness, config path, server name, launch program name, package name, exact version
//! and a pin class. Every other value is dropped before return; a launch with a flag
//! the runner table does not know reports no package, pin `unresolved`. `findings` raises
//! `mcp.unpinned_launch` for a runner launch with no exact version, and
//! `package.advisory_match` for an npm-runner package whose exact version is in
//! `catalog::ADVISORIES`. Each server also carries `launch`, a SHA-256 of its program and
//! arguments (or URL), which is never rendered.
//! Drift (#8, research gap 3) lives in `drift`: the launch hash, a hash per tool
//! definition from an MCP `tools/list` result, and the version, digest and registry of
//! MCP-server lockfile entries, each compared with `mcp-baseline.json`.
//! Test: `package_specs_classify_pins`, `runner_flags_find_the_package`,
//! `servers_keep_names_and_drop_values`, `launch_hash_tracks_command_and_args`, and the
//! `mcp_*` fixtures in `tests/inventory.rs`.
// See #19

pub mod drift;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::catalog;
use super::manifest::printable;

/// Config-table paths whose MCP servers are listed, with the harness that reads them.
const HARNESS: &[(&str, &str)] = &[
    (".mcp.json", "claude_code"),
    (".cursor/mcp.json", "cursor"),
    (".vscode/mcp.json", "vscode"),
    (".codeium/windsurf/mcp_config.json", "windsurf"),
    ("Library/Application Support/Code/User/mcp.json", "vscode"),
    (".config/Code/User/mcp.json", "vscode"),
    (
        "Library/Application Support/Claude/claude_desktop_config.json",
        "claude_desktop",
    ),
    (".gemini/settings.json", "gemini_cli"),
];

/// The flags one runner is known to accept before the package. A flag in none of the
/// three lists fails the launch closed: its value could be the next word, so no word is
/// guessed to be the package (#19).
struct Flags {
    /// Flags that take a value, as `--flag value` or `--flag=value`.
    value: &'static [&'static str],
    /// Flags whose value is the package spec.
    package: &'static [&'static str],
    /// Flags that take no value; a `--flag=value` form of one is unknown.
    switch: &'static [&'static str],
}

/// `npx` and `bunx`.
const NPX: Flags = Flags {
    value: &[
        "-c",
        "--call",
        "--registry",
        "--cache",
        "--userconfig",
        "--node-options",
        "-w",
        "--workspace",
        "--prefix",
    ],
    package: &["-p", "--package"],
    switch: &[
        "-y",
        "--yes",
        "--no",
        "--no-yes",
        "-q",
        "--quiet",
        "-s",
        "--silent",
        "--ignore-existing",
        "--no-install",
        "--prefer-offline",
        "--prefer-online",
        "--offline",
        "--bun",
    ],
};
/// `pnpm dlx` and `yarn dlx`. `-c` is a switch there (shell mode) whose command takes
/// the package's place, so it is left unknown.
const DLX: Flags = Flags {
    value: &[],
    package: &["-p", "--package"],
    switch: &["-q", "--quiet", "-s", "--silent"],
};
/// `uvx`.
const UVX: Flags = Flags {
    value: &[
        "--with",
        "-w",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--index",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--default-index",
        "--find-links",
        "-f",
        "--constraints",
        "-c",
        "--overrides",
        "--directory",
        "--project",
        "--cache-dir",
        "--config-file",
        "--python-preference",
        "--color",
    ],
    package: &["--from"],
    switch: &[
        "--isolated",
        "--no-cache",
        "-n",
        "--offline",
        "--refresh",
        "--upgrade",
        "-U",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--native-tls",
        "--no-progress",
        "--no-config",
        "--no-python-downloads",
        "--managed-python",
        "--no-managed-python",
    ],
};
/// `pipx run`.
const PIPX: Flags = Flags {
    value: &["--python", "--index-url", "-i", "--pip-args"],
    package: &["--spec"],
    switch: &[
        "--no-cache",
        "-v",
        "--verbose",
        "-q",
        "--quiet",
        "--system-site-packages",
        "--pypackages",
    ],
};

/// The registry a runner fetches from. Advisories are npm-only, so only `Npm` is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Npm,
    Python,
}

/// How exactly a launch names the package version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// `@x.y.z` or `==x.y.z`.
    Exact,
    /// No version at all.
    None,
    Latest,
    Next,
    /// Another dist-tag.
    Tag,
    Range,
    /// No package, or a spec that is not a registry name (URL, git, path, alias).
    Unresolved,
    /// The command is not a package runner.
    NotRunner,
}

impl Pin {
    /// The schema string for this pin class.
    pub fn as_str(self) -> &'static str {
        match self {
            Pin::Exact => "exact",
            Pin::None => "none",
            Pin::Latest => "latest",
            Pin::Next => "next",
            Pin::Tag => "tag",
            Pin::Range => "range",
            Pin::Unresolved => "unresolved",
            Pin::NotRunner => "not_applicable",
        }
    }
}

/// One configured MCP server: names only, never a value from its entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub harness: &'static str,
    pub path: PathBuf,
    pub name: String,
    /// Program name of `command`, without directory; `None` for a remote server.
    pub command: Option<String>,
    pub package: Option<String>,
    /// Set only for an exact pin.
    pub version: Option<String>,
    pub pin: Pin,
    ecosystem: Option<Ecosystem>,
    /// #8: `sha256:<hex>` of the launch (program and arguments, or URL); baseline only.
    pub launch: Option<String>,
}

/// The harness of a config-table path whose servers are listed, if any.
pub fn harness_for(rel: &str) -> Option<&'static str> {
    HARNESS.iter().find(|(p, _)| *p == rel).map(|(_, h)| *h)
}

/// The servers of one config body: `mcpServers` (Claude Code, Cursor, Windsurf, Claude
/// Desktop, Gemini CLI) and `servers` (VS Code). `None` when the body is not a JSON
/// object; the parser's error is dropped, since it can quote the file.
pub fn servers(harness: &'static str, path: &Path, body: &[u8]) -> Option<Vec<Server>> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let root = v.as_object()?;
    let mut out = Vec::new();
    for key in ["mcpServers", "servers"] {
        let Some(map) = root.get(key).and_then(Value::as_object) else {
            continue;
        };
        for (name, def) in map {
            out.push(server(harness, path, name, def));
        }
    }
    Some(out)
}

/// One server entry. Reads `command` and `args` only; `env`, `headers` and `url` are
/// never touched.
fn server(harness: &'static str, path: &Path, name: &str, def: &Value) -> Server {
    let command = def.get("command").and_then(Value::as_str).unwrap_or("");
    // A `command` such as "npx -y pkg" carries its own arguments.
    let mut tokens = command.split_whitespace();
    let program = tokens.next().and_then(program_name);
    let mut words: Vec<&str> = tokens.collect();
    if let Some(args) = def.get("args").and_then(Value::as_array) {
        words.extend(args.iter().filter_map(Value::as_str));
    }
    // #8: the whole launch is hashed for drift; no part of it is kept.
    let launch_hash = launch_hash(command, &words, def.get("url").and_then(Value::as_str));
    let launch = program.as_deref().and_then(|p| runner(p, &words));
    let (package, version, pin, ecosystem) = match launch {
        None => (None, None, Pin::NotRunner, None),
        Some((eco, spec)) => {
            let (package, version, pin) = classify(eco, spec);
            (package, version, pin, Some(eco))
        }
    };
    Server {
        harness,
        path: path.to_path_buf(),
        name: name.to_string(),
        command: program,
        package,
        version,
        pin,
        ecosystem,
        launch: launch_hash,
    }
}

/// SHA-256 of a launch: the command line words, or the URL of a remote server, joined by
/// NUL. `None` for an entry with neither.
fn launch_hash(command: &str, args: &[&str], url: Option<&str>) -> Option<String> {
    let mut parts: Vec<&str> = command.split_whitespace().take(1).collect();
    parts.extend(args);
    if parts.is_empty() {
        parts.extend(url);
    }
    (!parts.is_empty()).then(|| crate::event::sha256_hex(parts.join("\0").as_bytes()))
}

/// The last path component of a command token, when it is a plain program name.
fn program_name(token: &str) -> Option<String> {
    let base = token.rsplit(['/', '\\']).next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "._+-".contains(c);
    let ok = !base.is_empty() && base.len() <= 64 && base.chars().all(plain);
    ok.then(|| base.to_string())
}

/// The registry and package spec of a package-runner launch; `None` when `program` is
/// not a runner. The spec is `None` when the arguments name no package.
fn runner<'a>(program: &str, words: &[&'a str]) -> Option<(Ecosystem, Option<&'a str>)> {
    let lower = program.to_ascii_lowercase();
    let stem = [".cmd", ".exe"]
        .into_iter()
        .find_map(|s| lower.strip_suffix(s))
        .unwrap_or(lower.as_str());
    let first = words.first().copied();
    match stem {
        "npx" | "bunx" => Some((Ecosystem::Npm, spec(words, &NPX))),
        "pnpm" | "yarn" if first == Some("dlx") => Some((Ecosystem::Npm, spec(&words[1..], &DLX))),
        "uvx" => Some((Ecosystem::Python, spec(words, &UVX))),
        "pipx" if first == Some("run") => Some((Ecosystem::Python, spec(&words[1..], &PIPX))),
        _ => None,
    }
}

/// The value of the first package flag, else the first positional argument. `None` on
/// any flag not in `flags`, or a switch given an inline value: the launch is then
/// unresolved rather than a guessed word reported as the package (#19).
fn spec<'a>(words: &[&'a str], flags: &Flags) -> Option<&'a str> {
    let mut it = words.iter().copied();
    while let Some(w) = it.next() {
        if w == "--" {
            return it.next();
        }
        if !w.starts_with('-') {
            return Some(w);
        }
        let (flag, inline) = match w.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (w, None),
        };
        let package = flags.package.contains(&flag);
        if package || flags.value.contains(&flag) {
            let value = inline.or_else(|| it.next());
            if package {
                return value;
            }
        } else if inline.is_some() || !flags.switch.contains(&flag) {
            // #19: fail closed on an unknown flag; never guess past it.
            return None;
        }
    }
    None
}

/// Package name, exact version and pin class of a spec. A spec with a `:` (URL, git,
/// `file:`, `npm:` alias) or a Python path yields no name, so no part of it is kept.
fn classify(eco: Ecosystem, spec: Option<&str>) -> (Option<String>, Option<String>, Pin) {
    let parsed = spec.filter(|s| !s.contains(':')).and_then(|s| match eco {
        Ecosystem::Npm => npm_spec(s),
        Ecosystem::Python if s.contains('/') => None,
        Ecosystem::Python => python_spec(s),
    });
    match parsed {
        None => (None, None, Pin::Unresolved),
        Some((name, pin, version)) => (Some(name.to_string()), version.map(str::to_string), pin),
    }
}

/// `name`, `name@version` or `@scope/name@version`.
fn npm_spec(spec: &str) -> Option<(&str, Pin, Option<&str>)> {
    // A scope keeps its leading `@`; the version starts at the next `@`.
    let start = usize::from(spec.starts_with('@'));
    let (name, version) = match spec[start..].find('@') {
        Some(i) => (&spec[..start + i], &spec[start + i + 1..]),
        None => (spec, ""),
    };
    if !npm_name(name) {
        return None;
    }
    let pin = match version {
        "" => Pin::None,
        "latest" => Pin::Latest,
        "next" => Pin::Next,
        v if exact_semver(v) => Pin::Exact,
        v if v.contains('/') || v.contains('#') => Pin::Unresolved,
        v if v.starts_with(|c: char| c.is_ascii_digit() || "^~<>=*".contains(c)) => Pin::Range,
        _ => Pin::Tag,
    };
    Some((name, pin, (pin == Pin::Exact).then_some(version)))
}

/// An npm package name: `name` or `@scope/name`, URL-safe characters only.
fn npm_name(name: &str) -> bool {
    let part = |s: &str| {
        let ok = |c: char| c.is_ascii_alphanumeric() || "-._~".contains(c);
        !s.is_empty() && s.len() <= 214 && s.chars().all(ok)
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(s, n)| part(s) && part(n)),
        None => part(name),
    }
}

/// `MAJOR.MINOR.PATCH`, with an optional pre-release or build suffix.
fn exact_semver(v: &str) -> bool {
    let end = v.find(['-', '+']).unwrap_or(v.len());
    let (core, suffix) = v.split_at(end);
    let mut parts = core.split('.');
    let numbers = (0..3).all(|_| digits(parts.next()));
    let suffix_ok = suffix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-+.".contains(c));
    numbers && parts.next().is_none() && suffix_ok
}

fn digits(part: Option<&str>) -> bool {
    part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// `name`, `name[extra]`, `name==version`, `name@version` (uvx) or `name<specifier>`.
fn python_spec(spec: &str) -> Option<(&str, Pin, Option<&str>)> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let end = spec.find(|c: char| !ok(c)).unwrap_or(spec.len());
    let name = &spec[..end];
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    let mut rest = &spec[end..];
    if let Some(extras) = rest.strip_prefix('[') {
        rest = &extras[extras.find(']')? + 1..];
    }
    let pinned = rest.strip_prefix("==").or_else(|| rest.strip_prefix('@'));
    let pin = match pinned {
        _ if rest.is_empty() => Pin::None,
        Some("latest") => Pin::Latest,
        Some(v) if python_exact(v) => Pin::Exact,
        Some(_) => Pin::Range,
        None if rest.starts_with(|c: char| "<>~!=".contains(c)) => Pin::Range,
        None => return None,
    };
    Some((name, pin, pinned.filter(|_| pin == Pin::Exact)))
}

/// A release number such as `1.2.3`, `0.6.2rc1` or `2.0.0.post1`; no wildcard.
fn python_exact(v: &str) -> bool {
    let ok = |c: char| c.is_ascii_alphanumeric() || ".+!-_".contains(c);
    v.starts_with(|c: char| c.is_ascii_digit()) && v.chars().all(ok)
}

/// `mcp.unpinned_launch` for every runner launch without an exact pin, and
/// `package.advisory_match` for an npm-runner package and exact version in the catalog.
/// Each names the server and the config file; neither carries a value from the entry.
pub fn findings(servers: &[Server]) -> Vec<Value> {
    let mut out = Vec::new();
    for s in servers {
        let path = s.path.to_string_lossy();
        if !matches!(s.pin, Pin::Exact | Pin::NotRunner) {
            out.push(json!({
                "rule": "mcp.unpinned_launch", "severity": "medium", "kind": "unpinned_launch",
                "name": s.name, "path": path, "harness": s.harness, "command": s.command,
                "package": s.package, "pin": s.pin.as_str(),
            }));
        }
        if s.ecosystem != Some(Ecosystem::Npm) {
            continue;
        }
        let (Some(package), Some(version)) = (&s.package, &s.version) else {
            continue;
        };
        for a in catalog::advisories_for(package, version) {
            out.push(json!({
                "rule": "package.advisory_match", "severity": "high",
                "name": package, "version": version, "path": path,
                "server": s.name, "harness": s.harness,
                "advisory": {"id": a.id, "kind": a.kind, "reference": a.reference},
            }));
        }
    }
    out
}

/// The `mcp_servers` section of the JSON report.
pub fn json(servers: &[Server]) -> Value {
    let rows = servers.iter().map(|s| {
        json!({
            "harness": s.harness, "path": s.path.to_string_lossy(), "server": s.name,
            "command": s.command, "package": s.package, "version": s.version,
            "pin": s.pin.as_str(),
        })
    });
    Value::Array(rows.collect())
}

/// One `MCP` line per server for `--text`; names and paths escaped with `printable`.
pub fn text(servers: &[Server], out: &mut String) {
    let p = |v: &Option<String>| printable(v.as_deref().unwrap_or("-"));
    for s in servers {
        let _ = writeln!(
            out,
            "MCP {} {} command={} package={} version={} pin={} {}",
            s.harness,
            printable(&s.name),
            p(&s.command),
            p(&s.package),
            p(&s.version),
            s.pin.as_str(),
            printable(&s.path.to_string_lossy())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_specs_classify_pins() {
        use Ecosystem::{Npm, Python};
        // One row: ecosystem, spec, expected name, expected version, expected pin.
        type Case = (
            Ecosystem,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Pin,
        );
        let cases: &[Case] = &[
            (Npm, "pkg@1.2.3", Some("pkg"), Some("1.2.3"), Pin::Exact),
            (
                Npm,
                "@s/pkg@1.2.3-rc.1",
                Some("@s/pkg"),
                Some("1.2.3-rc.1"),
                Pin::Exact,
            ),
            (Npm, "@s/pkg", Some("@s/pkg"), None, Pin::None),
            (Npm, "pkg", Some("pkg"), None, Pin::None),
            (Npm, "pkg@latest", Some("pkg"), None, Pin::Latest),
            (Npm, "pkg@next", Some("pkg"), None, Pin::Next),
            (Npm, "pkg@beta", Some("pkg"), None, Pin::Tag),
            (Npm, "pkg@^1.2.3", Some("pkg"), None, Pin::Range),
            (Npm, "pkg@1.2", Some("pkg"), None, Pin::Range),
            (Npm, "pkg@1.x", Some("pkg"), None, Pin::Range),
            (
                Npm,
                "https://u:t@host.invalid/p.tgz",
                None,
                None,
                Pin::Unresolved,
            ),
            (
                Npm,
                "git+https://t@host.invalid/o/r.git",
                None,
                None,
                Pin::Unresolved,
            ),
            (Npm, "github:o/r", None, None, Pin::Unresolved),
            (Npm, "pkg@npm:other@1.0.0", None, None, Pin::Unresolved),
            (Npm, "./local", None, None, Pin::Unresolved),
            (Python, "srv==0.6.2", Some("srv"), Some("0.6.2"), Pin::Exact),
            (Python, "srv@0.6.2", Some("srv"), Some("0.6.2"), Pin::Exact),
            (
                Python,
                "srv[cli]==1.0",
                Some("srv"),
                Some("1.0"),
                Pin::Exact,
            ),
            (Python, "srv", Some("srv"), None, Pin::None),
            (Python, "srv@latest", Some("srv"), None, Pin::Latest),
            (Python, "srv>=1.0", Some("srv"), None, Pin::Range),
            (Python, "srv==1.*", Some("srv"), None, Pin::Range),
            (
                Python,
                "git+https://t@host.invalid/r",
                None,
                None,
                Pin::Unresolved,
            ),
            (Python, "./srv", None, None, Pin::Unresolved),
        ];
        for (eco, spec, name, version, pin) in cases {
            let got = classify(*eco, Some(*spec));
            let want = (name.map(str::to_string), version.map(str::to_string), *pin);
            assert_eq!(got, want, "{spec}");
        }
        assert_eq!(classify(Npm, None), (None, None, Pin::Unresolved));
    }

    #[test]
    fn runner_flags_find_the_package() {
        let cases: &[(&str, &[&str], Option<&str>)] = &[
            ("npx", &["-y", "pkg@1.0.0", "--key", "v"], Some("pkg@1.0.0")),
            ("npx", &["--registry", "r", "pkg"], Some("pkg")),
            ("npx", &["-p", "pkg@2.0.0", "bin"], Some("pkg@2.0.0")),
            ("npx", &["--package=pkg@2.0.0", "bin"], Some("pkg@2.0.0")),
            ("npx.cmd", &["-y", "pkg"], Some("pkg")),
            ("bunx", &["pkg@1.0.0"], Some("pkg@1.0.0")),
            ("pnpm", &["dlx", "pkg@1.0.0"], Some("pkg@1.0.0")),
            ("yarn", &["dlx", "-p", "pkg", "bin"], Some("pkg")),
            (
                "uvx",
                &["--python", "3.12", "srv==1.0.0"],
                Some("srv==1.0.0"),
            ),
            ("uvx", &["--from", "srv==1.0.0", "bin"], Some("srv==1.0.0")),
            ("pipx", &["run", "--spec", "srv", "bin"], Some("srv")),
            ("npx", &["-y"], None),
            ("npx", &["-y", "--", "pkg"], Some("pkg")),
            ("bunx", &["--bun", "pkg"], Some("pkg")),
            (
                "uvx",
                &["--isolated", "--from=srv==1.0.0", "bin"],
                Some("srv==1.0.0"),
            ),
            // #19: an unknown flag, or a switch given a value, fails closed.
            ("npx", &["--token", "v", "pkg"], None),
            ("npx", &["--token=v", "pkg"], None),
            ("npx", &["-y=v", "pkg"], None),
            ("npx", &["-yq", "pkg"], None),
            ("pnpm", &["dlx", "-c", "v", "pkg"], None),
            ("uvx", &["--token", "v", "srv"], None),
            ("uvx", &["--token=v", "srv"], None),
            ("pipx", &["run", "--token", "v", "srv"], None),
        ];
        for (program, words, want) in cases {
            let got = runner(program, words).map(|(_, s)| s);
            assert_eq!(got, Some(*want), "{program} {words:?}");
        }
        let not_runners: [(&str, &[&str]); 3] =
            [("node", &["x.js"]), ("pnpm", &["add"]), ("pipx", &[])];
        for (program, words) in not_runners {
            assert_eq!(runner(program, words), None, "{program}");
        }
        assert_eq!(program_name("/opt/bin/uvx"), Some("uvx".to_string()));
        assert_eq!(program_name("https://t@h.invalid"), None);
    }

    #[test]
    fn servers_keep_names_and_drop_values() {
        let token = "agentdog-fake-token-not-a-secret-9999";
        let body = json!({"mcpServers": {
            "a": {"command": "npx", "args": ["-y", "pkg@1.0.0", "--key", token],
                "env": {"K": token}},
            "b": {"url": format!("https://{token}@h.invalid/mcp"),
                "headers": {"Authorization": token}},
            "c": {"command": format!("/usr/local/bin/node /srv/{token}.js")},
        }})
        .to_string();
        let path = Path::new("/r/.mcp.json");
        let got = servers("claude_code", path, body.as_bytes()).unwrap();
        let names: Vec<(&str, Option<&str>, Pin)> = got
            .iter()
            .map(|s| (s.name.as_str(), s.command.as_deref(), s.pin))
            .collect();
        let want = [
            ("a", Some("npx"), Pin::Exact),
            ("b", None, Pin::NotRunner),
            ("c", Some("node"), Pin::NotRunner),
        ];
        assert_eq!(names, want);
        let dump = format!("{got:?}{}", json(&got));
        assert!(
            !dump.contains("fake-token") && !dump.contains("h.invalid"),
            "{dump}"
        );
        assert!(got.iter().all(|s| s.launch.is_some()));
        assert!(servers("x", path, b"[1]").is_none());
        assert!(servers("x", path, b"{").is_none());
    }

    #[test]
    fn launch_hash_tracks_command_and_args() {
        let a = launch_hash("npx", &["-y", "pkg@1.0.0"], None);
        assert_eq!(a, launch_hash("npx", &["-y", "pkg@1.0.0"], None));
        assert_ne!(a, launch_hash("npx", &["-y", "pkg@1.0.1"], None));
        assert_ne!(a, launch_hash("bunx", &["-y", "pkg@1.0.0"], None));
        assert!(launch_hash("", &[], Some("https://h.invalid")).is_some());
        assert_eq!(launch_hash("", &[], None), None);
    }
}
