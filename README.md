# Agentdog

Agentdog is a proposed standalone app for performance, security, and maintenance on macOS and Linux. It identifies workload bottlenecks, discovers agent harnesses, flags dangerous tool activity in their logs, detects host security changes, and keeps services and disk usage healthy. It watches system events, explains incidents through a user-selected inference process, and verifies the outcome of policy-approved maintenance.

The first release will provide downloadable native binaries for macOS and Linux and a documented build from source.

The [product requirements document](docs/PRD.md) contains the research, first-release scope, interface design, migration plan and acceptance tests. This repository is at the design stage.

## Engineering handoff

Start with the [handoff guide](docs/HANDOFF.md) and [first implementation issue](https://github.com/bobmatnyc/agentdog/issues/1). The guide maps the five work items to their dependencies, acceptance evidence and outstanding decisions.

## Build from source

Prerequisites:

- Rust 1.85 or newer, installed with [rustup](https://rustup.rs).
- The system linker that Rust uses: Xcode Command Line Tools on macOS (`xcode-select --install`), or `gcc` or `clang` on Linux. Nothing else is compiled from C.

Build from a clean checkout with one command:

```sh
cargo build --release --locked
```

The executable is `target/release/agentdog`. Run it:

```sh
./target/release/agentdog version        # version and build commit
./target/release/agentdog health         # read-only host health as JSON
./target/release/agentdog health --text  # the same report as a table
./target/release/agentdog inventory      # installed skills, global npm packages, agent CLIs
./target/release/agentdog explain --incident fixtures/incidents/disk-reserve.json  # evidence; explanation when configured
```

`health` only reads the host. It exits 0 when at least one measurement was read and 1 when none could be. A measurement it cannot read is listed under `unavailable` with a reason, and `coverage` becomes `degraded`.

`inventory` lists installed agent skills, global npm packages and agent CLI launchers from manifests only; it never runs or sources anything it finds. See [docs/agent/inventory.md](docs/agent/inventory.md).

`explain` is off by default: it prints an incident's redacted evidence and, only when a provider is configured, asks it for an explanation. See [docs/agent/explain-config.md](docs/agent/explain-config.md).
