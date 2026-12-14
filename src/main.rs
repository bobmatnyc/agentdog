//! `agentdog` command-line entry point: `version`, read-only `health` and `inventory`,
//! the off-by-default `explain`, and on-demand `account` usage readers.
// See #1
// See #12
// See #3

mod account;
mod collect;
mod explain;
mod health;
mod inventory;
mod json;
mod parse;
mod redact;
mod sha256;
mod time;

use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: agentdog <command>

Commands:
  health [--json | --text]  Print read-only host health (JSON by default)
  inventory [--json | --text] [options]
                            List installed agent skills, global npm packages and
                            agent CLI launchers (JSON by default); nothing found
                            is ever run
  explain --incident FILE [--provider NAME] [--config FILE] [--json | --text]
                            Print the incident's redacted evidence and, when a
                            provider is configured, its explanation (JSON by
                            default). Off unless configured; see
                            docs/agent/explain-config.md
  account openrouter        Read the last completed UTC day's provider usage (JSON)
  account bedrock --aws-profile NAME [--since WINDOW] [--config FILE]
                  [--json | --text]
  account vertex --gcp-project ID (--gcloud-config NAME | --gcloud-account EMAIL)
                 [--since WINDOW] [--config FILE] [--json | --text]
                            Read-only model usage and billed cost through the
                            aws or gcloud CLI, for the named identity only
                            (window like 24h or 7d, default 24h); see
                            docs/agent/account.md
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

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    AccountOpenRouter,
    AccountCloud(account::Options),
    Version,
    Help,
    Health { text: bool },
    Inventory(inventory::Options),
    Explain(explain::Options),
}

/// Parses arguments after the program name; `Err` means print usage and exit 2.
fn parse_args(args: &[String]) -> Result<Command, ()> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["account", "openrouter"] => Ok(Command::AccountOpenRouter),
        // #26: read-only cloud usage and cost receipts.
        ["account", "bedrock", ..] => {
            account::parse_cloud(account::Cloud::Bedrock, &args[2..]).map(Command::AccountCloud)
        }
        ["account", "vertex", ..] => {
            account::parse_cloud(account::Cloud::Vertex, &args[2..]).map(Command::AccountCloud)
        }
        ["version" | "--version" | "-V"] => Ok(Command::Version),
        ["help" | "--help" | "-h"] => Ok(Command::Help),
        ["health"] | ["health", "--json"] => Ok(Command::Health { text: false }),
        ["health", "--text"] => Ok(Command::Health { text: true }),
        ["inventory", ..] => inventory::parse(&args[1..]).map(Command::Inventory),
        ["explain", ..] => explain::parse(&args[1..]).map(Command::Explain),
        _ => Err(()),
    }
}

/// Version line: package version plus the build commit when one was recorded.
fn version_line() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match option_env!("AGENTDOG_GIT_COMMIT") {
        Some(commit) => format!("agentdog {version} ({commit})"),
        None => format!("agentdog {version}"),
    }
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
        Ok(Command::AccountOpenRouter) => match account::openrouter() {
            Ok(report) => {
                emit(&format!("{report}\n"));
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("agentdog account: {reason}");
                ExitCode::FAILURE
            }
        },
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
            Err(message) => {
                eprintln!("agentdog account: {message}");
                ExitCode::from(2)
            }
        },
        Ok(Command::Version) => {
            emit(&format!("{}\n", version_line()));
            ExitCode::SUCCESS
        }
        Ok(Command::Help) => {
            emit(USAGE);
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
                Err(message) => {
                    eprintln!("agentdog explain: {message}");
                    ExitCode::from(2)
                }
            }
        }
        Err(()) => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_known_commands_only() {
        let cases: [(&[&str], Result<Command, ()>); 12] = [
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

    #[test]
    fn version_line_names_the_package_version() {
        assert!(version_line().starts_with(&format!("agentdog {}", env!("CARGO_PKG_VERSION"))));
    }
}
