# Agentdog

Agentdog is a proposed standalone app for performance, security, and maintenance on macOS and Linux. It identifies workload bottlenecks, discovers agent harnesses, flags dangerous tool activity in their logs, detects host security changes, and keeps services and disk usage healthy. It watches system events, explains incidents through a user-selected inference process, and verifies the outcome of policy-approved maintenance.

The first release will provide downloadable native binaries for macOS and Linux and a documented build from source.

The [product requirements document](docs/PRD.md) contains the research, first-release scope, interface design, migration plan and acceptance tests. This repository is at the design stage.

## Engineering handoff

Start with the [handoff guide](docs/HANDOFF.md) and [first implementation issue](https://github.com/bobmatnyc/agentdog/issues/1). The guide maps the five work items to their dependencies, acceptance evidence and outstanding decisions.
