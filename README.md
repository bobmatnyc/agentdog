# Agentdog

Agentdog is a standalone personal laptop monitor for macOS and Linux. Use it to check host health, see which AI agent skills and command-line tools are installed, and investigate incidents from redacted evidence. Health checks and inventory run locally without a model or cloud account.

Start with `agentdog health --text` for a readable snapshot. Use `agentdog inventory` to inspect installed tools, or `agentdog explain` to examine a specific incident.

For suspected prompt injection or API key theft, review the local evidence and check provider usage with a dedicated read-only management key. [AI threat guide](docs/agent/ai-threats.md)

## Build from source

Prerequisites:

- Rust 1.85 or newer, installed with [rustup](https://rustup.rs).
- The system linker that Rust uses: Xcode Command Line Tools on macOS (`xcode-select --install`), or `gcc` or `clang` on Linux. Nothing else is compiled from C.

Build from a clean checkout with one command:

```sh
cargo build --release --locked
```

For the local-only build, which has no cloud account commands and no hosted explain providers and makes no network call except to `127.0.0.1`, add `--no-default-features`. See [docs/PRD.md](docs/PRD.md#local-only-build).

The executable is `target/release/agentdog`. Run it:

```sh
./target/release/agentdog version        # version and build commit
./target/release/agentdog health         # read-only host health as JSON
./target/release/agentdog health --text  # the same report as a table
./target/release/agentdog inventory      # installed skills, global npm packages, agent CLIs
./target/release/agentdog models         # local model use: Claude Code and Codex logs, Ollama, llama-server
./target/release/agentdog first-run      # detect Claude Code and Codex offline; start on local rules
./target/release/agentdog explain --incident fixtures/incidents/disk-reserve.json  # evidence; explanation when configured
./target/release/agentdog account bedrock --aws-profile NAME  # read-only usage and billed cost
```

`health` only reads the host. It exits 0 when at least one measurement was read and 1 when none could be. A measurement it cannot read is listed under `unavailable` with a reason, and `coverage` becomes `degraded`.

`inventory` lists installed agent skills, global npm packages and agent CLI launchers from manifests and file hashes only, and with `--state-dir` names each skill file changed since the last recorded baseline; it never runs or sources anything it finds. See [docs/agent/inventory.md](docs/agent/inventory.md).

`models` lists the models used on this machine with prompt, request and token counts from Claude Code and Codex session logs, and the models a local Ollama or llama-server holds. A count it cannot know is `unknown`, never 0. It keeps no prompt text and writes no file. See [docs/agent/models.md](docs/agent/models.md).

`collect` reads host metrics and counts model requests every 5 s until it is stopped, and serves them on `127.0.0.1` only, as JSON and as Prometheus text. See [docs/agent/collector.md](docs/agent/collector.md).

`first-run` detects Claude Code and Codex from local files only, never runs either, and starts on local rules. It writes no file and, in this version, makes no model call on any answer. See [docs/agent/first-run.md](docs/agent/first-run.md).

`explain` is off by default: it prints an incident's redacted evidence and, only when a provider is configured, asks it for an explanation. See [docs/agent/explain-config.md](docs/agent/explain-config.md).

`account bedrock` and `account vertex` read model usage and billed cost through the `aws` or `gcloud` CLI, read-only, and only for a profile or project you name. See [docs/agent/account.md](docs/agent/account.md).

`git enroll --pilot` and `git undo --pilot` are pilot only: they enroll one Git repository by installing a `pre-commit` hook that never rejects a commit and runs the hook that was there before, and undo it byte for byte. Enrolling outside the pilot needs the settings unlock and is refused. See [docs/agent/git-pilot.md](docs/agent/git-pilot.md).
