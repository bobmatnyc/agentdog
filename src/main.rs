//! `agentdog` command-line entry point: `version` and read-only `health`.
// See #1

mod collect;
mod health;
mod json;
mod parse;
mod time;

use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: agentdog <command>

Commands:
  health [--json | --text]  Print read-only host health (JSON by default)
  version                   Print the agentdog version
  help                      Print this help

Options:
  -V, --version             Same as `version`
  -h, --help                Same as `help`
";

/// A parsed command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Version,
    Help,
    Health { text: bool },
}

/// Parses arguments after the program name; `Err` means print usage and exit 2.
fn parse_args(args: &[String]) -> Result<Command, ()> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["version" | "--version" | "-V"] => Ok(Command::Version),
        ["help" | "--help" | "-h"] => Ok(Command::Help),
        ["health"] | ["health", "--json"] => Ok(Command::Health { text: false }),
        ["health", "--text"] => Ok(Command::Health { text: true }),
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
        let cases: [(&[&str], Result<Command, ()>); 10] = [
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
