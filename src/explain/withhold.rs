//! Withholding of host paths, the home directory and the user name in a receipt.
//!
//! Why: an explain receipt is meant to be shared, and the plugin list (#15), the
//! transport path and the managed-policy paths (#63) can name the local account.
//! What: [`withhold_path`] is the #15 rule for one path-like value; [`Owner`] applies it
//! to every value that names the home directory or the user, and [`call`] applies that
//! to the path-bearing fields of one provider call.
//! Test: `list_withholds_home_paths` (src/explain/plugins.rs), the `owner_*` tests below,
//! and the `receipt_withholds_*` tests in src/explain/tests.rs.

use super::{Call, Host};

/// Stand-in for a path-like value that sits outside the Claude plugins folder.
pub const WITHHELD: &str = "[path withheld]";

/// The Claude Code plugins folder; a path under it is shown relative to it.
const PLUGINS_ROOT: &str = ".claude/plugins/";

/// #15: a stream value with any path in it withheld
///
/// Why: plugin paths and some sources are absolute paths under the user's home.
/// What: a value holding `/`, `\` or starting with `~` becomes `claude-plugins:<rest>`
/// when it lies under `.claude/plugins/` with no `..` segment, else [`WITHHELD`]. Any
/// other value is returned unchanged.
/// Test: `list_withholds_home_paths`.
// #63: moved here from plugins.rs, unchanged, so receipt fields share one rule.
pub fn withhold_path(raw: &str) -> String {
    if !(raw.contains('/') || raw.contains('\\') || raw.starts_with('~')) {
        return raw.to_string();
    }
    let unix = raw.replace('\\', "/");
    let Some(at) = unix.find(PLUGINS_ROOT) else {
        return WITHHELD.into();
    };
    let rest = &unix[at + PLUGINS_ROOT.len()..];
    if rest.is_empty() || rest.split('/').any(|s| s == "..") {
        return WITHHELD.into();
    }
    format!("claude-plugins:{rest}")
}

/// #63: the local account a receipt must not name.
///
/// What: the home directory without trailing separators, and the user names: `USER` and
/// the home directory's last segment. All are compared in ASCII lower case. An `Owner`
/// with neither home nor user knows nothing, so it treats every path as naming them.
/// Test: `owner_withholds_home_and_user_paths`, `owner_keeps_other_paths`,
/// `owner_unknown_withholds_every_path`, `owner_text_withholds_only_naming_tokens`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owner {
    home: Option<String>,
    users: Vec<String>,
}

impl Owner {
    pub fn new(home: Option<&str>, user: Option<&str>) -> Owner {
        let home = home
            .map(|h| h.trim_end_matches(['/', '\\']).to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        let base = home
            .as_deref()
            .and_then(|h| h.rsplit(['/', '\\']).next())
            .map(str::to_string);
        let mut users: Vec<String> = Vec::new();
        for u in [user.map(str::to_ascii_lowercase), base]
            .into_iter()
            .flatten()
        {
            if !u.is_empty() && !users.contains(&u) {
                users.push(u);
            }
        }
        Owner { home, users }
    }

    /// The host's home directory and `USER`.
    pub fn from_host(host: &dyn Host) -> Owner {
        Owner::new(host.home().as_deref(), host.env("USER").as_deref())
    }

    /// `true` when `raw` holds the home directory, a user name as a whole word, or starts
    /// with `~`; with nothing known, when it holds `/` or `\`.
    fn names(&self, raw: &str) -> bool {
        if raw.starts_with('~') {
            return true;
        }
        if self.home.is_none() && self.users.is_empty() {
            return raw.contains('/') || raw.contains('\\');
        }
        let raw = raw.to_ascii_lowercase();
        self.home.as_deref().is_some_and(|h| raw.contains(h))
            || raw
                .split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.')))
                .any(|w| self.users.iter().any(|u| u == w))
    }

    /// One path for a receipt: unchanged unless it names the owner, else
    /// [`withhold_path`], else [`WITHHELD`] when that still names the owner.
    pub fn path(&self, raw: &str) -> String {
        if !self.names(raw) {
            return raw.to_string();
        }
        let w = withhold_path(raw);
        if self.names(&w) { WITHHELD.into() } else { w }
    }

    /// Free text for a receipt: each space-separated word passed through [`Owner::path`],
    /// and the whole text [`WITHHELD`] if it still names the owner.
    pub fn text(&self, raw: &str) -> String {
        if !self.names(raw) {
            return raw.to_string();
        }
        let out: Vec<String> = raw.split(' ').map(|w| self.path(w)).collect();
        let out = out.join(" ");
        if self.names(&out) {
            WITHHELD.into()
        } else {
            out
        }
    }
}

/// #63: one provider call with every host path that names `owner` withheld
///
/// What: `transport.path` and each `managed_policy` path go through [`Owner::path`];
/// `transport.version` and the failure detail through [`Owner::text`], after each policy
/// path the detail quotes is replaced by its withheld form.
/// Test: `receipt_withholds_transport_path_and_version`,
/// `receipt_withholds_per_user_policy_path`, `receipt_withholds_home_in_error_detail`,
/// `ok_receipt_names_no_home_or_user`.
pub fn call<T>(mut call: Call<T>, owner: &Owner) -> Call<T> {
    if let Some(t) = &mut call.transport {
        t.path = owner.path(&t.path);
        t.version = owner.text(&t.version);
    }
    if let Err(f) = &mut call.result {
        for c in call.policy.iter().flatten() {
            let shown = owner.path(&c.path);
            if shown != c.path {
                f.detail = f.detail.replace(&c.path, &shown);
            }
        }
        f.detail = owner.text(&f.detail);
    }
    for c in call.policy.iter_mut().flatten() {
        c.path = owner.path(&c.path);
    }
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/Users/agentdog-synth-user";
    const PREFS: &str = "/Library/Managed Preferences";

    #[test]
    fn owner_withholds_home_and_user_paths() {
        let o = Owner::new(Some("/Users/agentdog-synth-user/"), Some("synth-login"));
        for raw in [
            format!("{HOME}/.local/bin/claude"),
            format!("{PREFS}/synth-login/com.anthropic.claudecode.plist"),
            format!("{PREFS}/agentdog-synth-user/com.anthropic.claudecode.plist"),
            format!("{PREFS}/SYNTH-LOGIN/com.anthropic.claudecode.plist"),
            "~/bin/claude".into(),
            "synth-login".into(),
        ] {
            assert_eq!(o.path(&raw), WITHHELD, "{raw}");
        }
        assert_eq!(
            o.path(&format!("{HOME}/.claude/plugins/cache/p")),
            "claude-plugins:cache/p"
        );
    }

    #[test]
    fn owner_keeps_other_paths() {
        let o = Owner::new(Some(HOME), Some("synth-login"));
        for raw in [
            format!("{PREFS}/com.anthropic.claudecode.plist"),
            "/Library/Application Support/ClaudeCode/managed-settings.json".into(),
            "/usr/bin/curl".into(),
            "/opt/synth-login-tools/claude".into(),
            "9.9.9 (Claude Code)".into(),
        ] {
            assert_eq!(o.path(&raw), raw);
        }
        assert_eq!(Owner::new(Some("/"), None), Owner::default());
    }

    #[test]
    fn owner_unknown_withholds_every_path() {
        let o = Owner::new(None, Some(""));
        assert_eq!(o.path("/usr/bin/curl"), WITHHELD);
        assert_eq!(o.path("curl 8.0"), "curl 8.0");
    }

    #[test]
    fn owner_text_withholds_only_naming_tokens() {
        let o = Owner::new(Some(HOME), Some("synth-login"));
        let raw = format!("claude exit 1: cannot read {HOME}/.claude.json (denied)");
        assert_eq!(
            o.text(&raw),
            "claude exit 1: cannot read [path withheld] (denied)"
        );
        assert_eq!(o.text("hooks/plugins: x"), "hooks/plugins: x");
        // A home with a space cannot be cut into words; the whole text is withheld.
        let spaced = Owner::new(Some("/Users/synth login"), None);
        assert_eq!(spaced.text("at /Users/synth login/x"), WITHHELD);
    }
}
