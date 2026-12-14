//! Builds the explanation prompt from the Markdown template in docs/agent/explain.md.
//!
//! Why: agent instructions live as editable Markdown; the binary embeds them at build
//! time, so a prompt change is a reviewed docs diff, not a runtime file read.
// See #3

use super::incident::Incident;

const TEMPLATE: &str = include_str!("../../docs/agent/explain.md");
const MARKER: &str = "<!-- incident -->";
const PLACEHOLDER: &str = "{{incident_json}}";
/// Largest prompt (system plus user) sent to any provider, in bytes.
pub const PROMPT_MAX_BYTES: usize = 32 * 1024;

/// A rendered prompt.
#[derive(Debug, Clone)]
pub struct Prompt {
    pub system: String,
    pub user: String,
}

/// Drops editor comment lines (`<!-- ... -->` on one line) and trims.
fn strip_comments(s: &str) -> String {
    s.lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with("<!--") && t.ends_with("-->"))
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// Renders the prompt for `incident`.
///
/// What: the system part is the template above the marker; the user part is the template
/// below it with the placeholder replaced by the redacted incident JSON, which is one line,
/// so it cannot close the fence around it.
/// Test: `build_embeds_redacted_incident_once`.
pub fn build(incident: &Incident) -> Result<Prompt, String> {
    let (system, user) = TEMPLATE
        .split_once(MARKER)
        .ok_or("prompt template lacks the incident marker")?;
    let user = strip_comments(user).replacen(PLACEHOLDER, &incident.prompt_json(), 1);
    let prompt = Prompt {
        system: strip_comments(system),
        user,
    };
    if prompt.system.len() + prompt.user.len() > PROMPT_MAX_BYTES {
        return Err("prompt exceeds the input budget".into());
    }
    Ok(prompt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain::incident::tests::sample;

    #[test]
    fn build_embeds_redacted_incident_once() {
        let p = build(&sample()).unwrap();
        assert!(!p.system.contains("<!--") && !p.user.contains("<!--"));
        assert!(!p.user.contains(PLACEHOLDER));
        assert_eq!(p.user.matches("\"ev1\"").count(), 1);
        assert!(p.system.contains("evidence_refs") && !p.system.contains("ev1"));
    }
}
