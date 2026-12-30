//! `agentdog` command-line entry point: `version`, read-only `health`, `inventory` and
//! `models`, the off-by-default `explain`, and on-demand `account` usage readers.
// See #1
// See #12
// See #3
// #32: `account` exists only with the `cloud-account` feature; `models` in every build.
// #38: `first-run` in every build; only the default build can prompt.

#[cfg(feature = "cloud-account")]
mod account;
// #8: the Claude Code pilot, the event store and the sampler.
mod claude_log;
mod collect;
// #97: host metrics and inference counts on a loopback port.
mod collector;
mod event;
mod explain;
// #38: detection, consent and the decline path.
mod first_run;
mod fnv;
// #9: read-only system Git at a fixed path, for the Git pilot.
mod git;
mod health;
mod inventory;
mod json;
mod models;
mod parse;
mod redact;
mod sampler;
mod sha256;
mod state;
mod store;
// #10: npm lock file reader for supply-chain observation.
mod supply;
mod time;
// The runaway-process watchdog, observe mode only.
mod watchdog;

use std::io::Write;
use std::process::ExitCode;

// #32: the help text names only the commands and providers this build contains.
const USAGE_COMMANDS: &str = "\
Usage: agentdog <command>

Commands:
  health [--json | --text]  Print read-only host health (JSON by default)
  inventory [--json | --text] [options]
                            List installed agent skills, global npm packages and
                            agent CLI launchers (JSON by default); nothing found
                            is ever run
  models [--json | --text] [--all] [--claude-projects DIR] [--bin-root DIR]...
         [--ollama-port PORT] [--llama-server-port PORT]
                            List models used on this machine from Claude Code
                            logs (last 7 days; --all for all history) and
                            loopback Ollama and llama-server (JSON by default);
                            an unknown count is never 0; see docs/agent/models.md
  first-run [--json | --text] [--no-prompt] [--config FILE] [--bin-root DIR]...
            [--npm-root DIR]...
                            Detect Claude Code and Codex from local files only,
                            then start on local rules (text on a terminal, JSON
                            otherwise); see docs/agent/first-run.md
  run [--once] [--interval SECS] [--config-interval SECS] [--state-dir DIR]
      [--claude-config DIR] [--hook-log FILE]... [--repo-root DIR]...
      [--mcp-tools FILE]... [--watchdog-config FILE]
                            Sampler service: tail Claude Code transcripts and hook
                            logs, check agent config, and keep events in a bounded
                            store; see docs/agent/sampler.md. The watchdog in it
                            observes and alerts only; see docs/agent/watchdog.md
  collect [--port N]        Collect host metrics and inference counts every 5 s until
                            stopped and serve them on 127.0.0.1 only (port 18463):
                            /v1/sample (JSON) and /metrics (Prometheus); see
                            docs/agent/collector.md
  watchdog-status [--state-dir DIR]
                            Say whether the watchdog in `run` looked recently;
                            exit 0 healthy, 1 stale, missing or unreadable; see
                            docs/agent/watchdog.md
  events [--state-dir DIR] [--since RFC3339] [--limit N]
                            Print stored events as JSON lines, oldest first
  git enroll --pilot --repo DIR
                            PILOT ONLY: enroll one Git repository; installs a
                            pre-commit hook that never rejects a commit and runs
                            the hook that was there before, and records it in a
                            per-user file. A second repository is refused;
                            without --pilot it is refused (it needs the settings
                            unlock). See docs/agent/git-pilot.md
  git undo --pilot
                            PILOT ONLY: remove the pilot hook, put the earlier
                            hook back and drop the record; anything changed
                            since enroll is left in place and named
";

// #38 (d): the accept path exists only in the default build.
#[cfg(feature = "hosted-explain")]
const USAGE_FIRST_RUN_ASSIST: &str = "\
  first-run --assist claude-code --payload-sha256 HASH [--config FILE] ...
                            Consent to the one Claude Code setup call for the
                            payload with this hash; a config write still needs a
                            second y on a terminal
";
#[cfg(not(feature = "hosted-explain"))]
const USAGE_FIRST_RUN_ASSIST: &str = "";

#[cfg(feature = "hosted-explain")]
const USAGE_EXPLAIN: &str = "\
  explain --incident FILE [--provider NAME] [--config FILE] [--json | --text]
                            Print the incident's redacted evidence and, when a
                            provider is configured, its explanation (JSON by
                            default). Off unless configured; see
                            docs/agent/explain-config.md
";

#[cfg(not(feature = "hosted-explain"))]
const USAGE_EXPLAIN: &str = "\
  explain --incident FILE [--config FILE] [--json | --text]
                            Print the incident's redacted evidence (JSON by
                            default). This local-only build has no hosted
                            providers; see docs/agent/explain-config.md
";

#[cfg(feature = "cloud-account")]
const USAGE_ACCOUNT: &str = "\
  account openrouter        Read the last completed UTC day's provider usage (JSON)
  account bedrock --aws-profile NAME [--since WINDOW] [--config FILE]
                  [--json | --text]
  account vertex --gcp-project ID (--gcloud-config NAME | --gcloud-account EMAIL)
                 [--since WINDOW] [--config FILE] [--json | --text]
                            Read-only model usage and billed cost through the
                            aws or gcloud CLI, for the named identity only
                            (window like 24h or 7d, default 24h); see
                            docs/agent/account.md
";

#[cfg(not(feature = "cloud-account"))]
const USAGE_ACCOUNT: &str = "";

const USAGE_TAIL: &str = "\
  version                   Print the agentdog version
  help                      Print this help

Options:
  -V, --version             Same as `version`
  -h, --help                Same as `help`

Inventory options (each root option repeats; any scan or allow root replaces all
default scan and allow roots):
  --skill-root DIR          Scan DIR for skill directories holding SKILL.md
  --npm-root DIR            Scan DIR as a global node_modules
  --bin-root DIR            Scan DIR for agent CLI launchers
  --allow-root DIR          Allow links to resolve into DIR without scanning it
  --deny-root DIR           Never open anything under DIR (adds to the built-in
                            credential deny list)
  --state-dir DIR           Keep the skill baseline in DIR
";

/// The help text for this build.
fn usage() -> String {
    [
        USAGE_COMMANDS,
        USAGE_FIRST_RUN_ASSIST,
        USAGE_EXPLAIN,
        USAGE_ACCOUNT,
        USAGE_TAIL,
    ]
    .concat()
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    #[cfg(feature = "cloud-account")]
    AccountOpenRouter,
    #[cfg(feature = "cloud-account")]
    AccountCloud(account::Options),
    Version,
    Help,
    Health {
        text: bool,
    },
    Inventory(inventory::Options),
    Explain(explain::Options),
    Models(models::Options),
    FirstRun(first_run::Options),
    Run(sampler::Options),
    Events(sampler::EventsOptions),
    /// #97: the port.
    Collect(u16),
    /// #92: the check on the watchdog's status file, for this state directory.
    WatchdogStatus(Option<std::path::PathBuf>),
    GitEnroll(git::pilot::Options),
    GitUndo(git::pilot::UndoOptions),
    /// Feature `watchdog-proof` only; not in the help text.
    #[cfg(feature = "watchdog-proof")]
    WatchdogProof(std::path::PathBuf),
    #[cfg(feature = "watchdog-proof")]
    WatchdogFixture(String),
}

/// Parses arguments after the program name; `Err` means print usage and exit 2.
fn parse_args(args: &[String]) -> Result<Command, ()> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        #[cfg(feature = "cloud-account")]
        ["account", "openrouter"] => Ok(Command::AccountOpenRouter),
        // #26: read-only cloud usage and cost receipts.
        #[cfg(feature = "cloud-account")]
        ["account", "bedrock", ..] => {
            account::parse_cloud(account::Cloud::Bedrock, &args[2..]).map(Command::AccountCloud)
        }
        #[cfg(feature = "cloud-account")]
        ["account", "vertex", ..] => {
            account::parse_cloud(account::Cloud::Vertex, &args[2..]).map(Command::AccountCloud)
        }
        ["version" | "--version" | "-V"] => Ok(Command::Version),
        ["help" | "--help" | "-h"] => Ok(Command::Help),
        ["health"] | ["health", "--json"] => Ok(Command::Health { text: false }),
        ["health", "--text"] => Ok(Command::Health { text: true }),
        ["inventory", ..] => inventory::parse(&args[1..]).map(Command::Inventory),
        ["explain", ..] => explain::parse(&args[1..]).map(Command::Explain),
        ["models", ..] => models::parse(&args[1..]).map(Command::Models),
        ["first-run", ..] => first_run::parse(&args[1..]).map(Command::FirstRun),
        // #8: the sampler service and its store reader.
        ["run", ..] => sampler::parse(&args[1..]).map(Command::Run),
        ["events", ..] => sampler::parse_events(&args[1..]).map(Command::Events),
        // #97: the collector is a process of its own.
        ["collect", ..] => collector::parse(&args[1..]).map(Command::Collect),
        // #92: is the watchdog looking?
        ["watchdog-status"] => Ok(Command::WatchdogStatus(None)),
        ["watchdog-status", "--state-dir", dir] if !dir.is_empty() => {
            Ok(Command::WatchdogStatus(Some(sampler::absolute(dir))))
        }
        // #9: the one-repository pilot and its undo.
        ["git", "enroll", ..] => git::pilot::parse_enroll(&args[2..]).map(Command::GitEnroll),
        ["git", "undo", ..] => git::pilot::parse_undo(&args[2..]).map(Command::GitUndo),
        #[cfg(feature = "watchdog-proof")]
        ["watchdog-proof", "--scratch", dir] if dir.starts_with('/') => {
            Ok(Command::WatchdogProof(std::path::PathBuf::from(*dir)))
        }
        #[cfg(feature = "watchdog-proof")]
        [watchdog::proof::FIXTURE_COMMAND, mode] if watchdog::proof::MODES.contains(mode) => {
            Ok(Command::WatchdogFixture(mode.to_string()))
        }
        _ => Err(()),
    }
}

/// The package version plus the build commit when one was recorded.
// #92: the watchdog status file names it too; the version alone can fit two builds.
fn version_text() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match option_env!("AGENTDOG_GIT_COMMIT") {
        Some(commit) => format!("{version} ({commit})"),
        None => version.to_string(),
    }
}

/// Version line: the program name and [`version_text`].
fn version_line() -> String {
    format!("agentdog {}", version_text())
}

/// Prints an error to stderr through the credential redactor and returns `code`.
// #38: config errors quote the offending key or value from the file.
fn fail(command: &str, message: &str, code: u8) -> ExitCode {
    eprintln!("agentdog {command}: {}", redact::redact(message).0);
    ExitCode::from(code)
}

/// Writes to stdout, ignoring a closed pipe so `agentdog health | head` does not panic.
fn emit(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        #[cfg(feature = "cloud-account")]
        Ok(Command::AccountOpenRouter) => match account::openrouter() {
            Ok(report) => {
                emit(&format!("{report}\n"));
                ExitCode::SUCCESS
            }
            Err(reason) => fail("account", reason, 1),
        },
        #[cfg(feature = "cloud-account")]
        Ok(Command::AccountCloud(opts)) => match account::run_cloud(&opts) {
            // Exit 0 for any report, including a typed failure status, as `explain` does.
            Ok(report) => {
                emit(&if opts.text {
                    report.to_text()
                } else {
                    report.to_json()
                });
                ExitCode::SUCCESS
            }
            Err(message) => fail("account", &message, 2),
        },
        Ok(Command::Version) => {
            emit(&format!("{}\n", version_line()));
            ExitCode::SUCCESS
        }
        Ok(Command::Help) => {
            emit(&usage());
            ExitCode::SUCCESS
        }
        Ok(Command::Health { text }) => {
            let report = collect::collect();
            emit(&if text {
                report.to_text()
            } else {
                report.to_json()
            });
            ExitCode::from(report.exit_code())
        }
        Ok(Command::Inventory(opts)) => {
            let env = |k: &str| std::env::var_os(k);
            let report = match inventory::run(&opts, inventory::Limits::default(), &env) {
                Ok(r) => r,
                Err(message) => {
                    eprintln!("{message}");
                    return ExitCode::from(2);
                }
            };
            emit(&if opts.text {
                report.to_text()
            } else {
                report.to_json()
            });
            ExitCode::from(report.exit_code())
        }
        Ok(Command::Explain(opts)) => {
            // One explicit request per process; exit 0 includes typed provider failures.
            let limiter = explain::Limiter::default();
            match explain::run(&opts, &explain::SystemHost, &limiter) {
                Ok(receipt) => {
                    emit(&if opts.text {
                        receipt.to_text()
                    } else {
                        receipt.to_json()
                    });
                    ExitCode::SUCCESS
                }
                Err(message) => fail("explain", &message, 2),
            }
        }
        Ok(Command::Models(opts)) => {
            // Exit 0 for any report: an absent source is a result, not an error.
            let env = |k: &str| std::env::var_os(k);
            let report = models::run(&opts, &env);
            emit(&if opts.text {
                report.to_text()
            } else {
                report.to_json()
            });
            ExitCode::SUCCESS
        }
        // #38: exit 0 for any report, including a decline; 1 when detection cannot run
        // (HOME unset); 2 for a usage or config error.
        Ok(Command::FirstRun(opts)) => {
            let env = |k: &str| std::env::var_os(k);
            // SAFETY: isatty only inspects the descriptor.
            let tty = |fd| unsafe { libc::isatty(fd) } == 1;
            // #38: the prompt goes to stderr, so a consent needs it on a terminal too.
            let interactive = tty(0) && tty(1) && tty(2) && !opts.no_prompt;
            let text = opts.text.unwrap_or_else(|| tty(1));
            let mut prompt = std::io::stderr();
            let mut answer = std::io::stdin().lock();
            match first_run::run(&opts, &env, interactive, &mut prompt, &mut answer) {
                #[allow(unused_mut)]
                Ok(mut report) => {
                    // #38 (d): after `accepted` only; the one setup call and the second
                    // confirmation. The local-only build has no accept path.
                    #[cfg(feature = "hosted-explain")]
                    report.assist(&explain::SystemHost, interactive, &mut prompt, &mut answer);
                    emit(&if text {
                        report.to_text()
                    } else {
                        report.to_json()
                    });
                    ExitCode::from(report.exit_code())
                }
                Err((code, message)) => fail("first-run", &message, code),
            }
        }
        // #8: exit 0 on a clean stop; 1 when the store cannot open (a second instance).
        Ok(Command::Run(opts)) => {
            let env = |k: &str| std::env::var_os(k);
            match sampler::run(&opts, &env) {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, message)) => fail("run", &message, code),
            }
        }
        Ok(Command::Events(opts)) => match sampler::events(&opts) {
            Ok(lines) => {
                emit(&lines);
                ExitCode::SUCCESS
            }
            Err(message) => fail("events", &message, 1),
        },
        // #97: exit 0 on a clean stop; 1 when the port is taken.
        Ok(Command::Collect(port)) => {
            let env = |k: &str| std::env::var_os(k);
            match collector::run(port, &env) {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, message)) => fail("collect", &message, code),
            }
        }
        // #92: the reason goes to stdout too, so a poller needs one stream.
        Ok(Command::WatchdogStatus(dir)) => {
            let (line, healthy) = watchdog::status::command(dir.as_deref());
            emit(&line);
            ExitCode::from(u8::from(!healthy))
        }
        // #9: exit 0 when enrolled or fully undone; 1 for a refusal or a gap left by undo.
        Ok(Command::GitEnroll(opts)) => {
            let env = |k: &str| std::env::var_os(k);
            match git::pilot::run_enroll(&opts, &env) {
                Ok(report) => {
                    emit(&format!("{report:#}\n"));
                    ExitCode::SUCCESS
                }
                Err(refusal) => fail("git enroll", &refusal.message(), 1),
            }
        }
        Ok(Command::GitUndo(_)) => {
            let env = |k: &str| std::env::var_os(k);
            match git::pilot::run_undo(&env) {
                Ok((report, clean)) => {
                    emit(&format!("{report:#}\n"));
                    ExitCode::from(if clean { 0 } else { 1 })
                }
                Err(refusal) => fail("git undo", &refusal.message(), 1),
            }
        }
        #[cfg(feature = "watchdog-proof")]
        Ok(Command::WatchdogProof(dir)) => match watchdog::proof::run(dir) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => fail("watchdog-proof", "an outcome was not as expected", 1),
            Err(e) => fail("watchdog-proof", &e, 2),
        },
        #[cfg(feature = "watchdog-proof")]
        Ok(Command::WatchdogFixture(mode)) => {
            ExitCode::from(u8::try_from(watchdog::proof::fixture(&mode)).unwrap_or(1))
        }
        Err(()) => {
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_known_commands_only() {
        let cases: [(&[&str], Result<Command, ()>); 20] = [
            (&["version"], Ok(Command::Version)),
            (&["--version"], Ok(Command::Version)),
            (&["help"], Ok(Command::Help)),
            (&["--help"], Ok(Command::Help)),
            (&["health"], Ok(Command::Health { text: false })),
            (&["health", "--text"], Ok(Command::Health { text: true })),
            (&["health", "--json"], Ok(Command::Health { text: false })),
            (&[], Err(())),
            (&["health", "--bogus"], Err(())),
            (&["frobnicate"], Err(())),
            (&["collect"], Ok(Command::Collect(18463))),
            (&["collect", "--port", "9"], Ok(Command::Collect(9))),
            (&["collect", "--port", "0"], Err(())),
            (&["collect", "--port"], Err(())),
            (&["watchdog-status"], Ok(Command::WatchdogStatus(None))),
            (
                &["watchdog-status", "--state-dir", "/s"],
                Ok(Command::WatchdogStatus(Some("/s".into()))),
            ),
            (&["watchdog-status", "--state-dir"], Err(())),
            (&["watchdog-status", "--bogus"], Err(())),
            (
                &["inventory", "--text"],
                Ok(Command::Inventory(inventory::Options {
                    text: true,
                    ..Default::default()
                })),
            ),
            (&["inventory", "--bogus"], Err(())),
        ];
        for (input, want) in cases {
            let args: Vec<String> = input.iter().map(|s| s.to_string()).collect();
            assert_eq!(parse_args(&args), want, "args={input:?}");
        }
    }

    /// #9: both pilot commands are marked pilot only in the help text.
    #[test]
    fn help_marks_the_git_commands_pilot_only() {
        let help = usage();
        for cmd in ["git enroll --pilot", "git undo --pilot"] {
            let at = help.find(cmd).unwrap_or_else(|| panic!("{cmd} missing"));
            let rest = &help[at..];
            let next = rest[1..].find("\n  git ").map_or(rest.len(), |n| n + 1);
            assert!(rest[..next].contains("PILOT ONLY"), "{cmd}");
        }
    }

    #[test]
    fn version_line_names_the_package_version() {
        assert!(version_line().starts_with(&format!("agentdog {}", env!("CARGO_PKG_VERSION"))));
    }
}
