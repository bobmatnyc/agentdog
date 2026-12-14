# Agentdog engineering handoff

Start with [issue #1](https://github.com/bobmatnyc/agentdog/issues/1). The first reviewable change is a native executable built from one checkout that reports its version and returns timestamped host health on both macOS and Linux. Attach the build command and sanitized output from each host to the pull request. A developer picking up the repo today will find design documents and an issue backlog. Implementation, CI, benchmarks and downloadable releases are pending.

The [PRD](../docs/PRD.md) defines the product contract. Performance, security and maintenance share one incident model across both platforms. Detection must work offline. A chosen model may explain evidence or propose an action. Local policy controls execution.

## Work order

| Issue | Deliverable | Depends on |
| --- | --- | --- |
| [#1 Native CLI](https://github.com/bobmatnyc/agentdog/issues/1) | Build and snapshot host health on a Mac and a Linux machine | Can start now |
| [#2 Observe](https://github.com/bobmatnyc/agentdog/issues/2) | Harness inventory, behavioral log rules, durable OS incidents and native delivery | #1 |
| [#3 Explain and integrate](https://github.com/bobmatnyc/agentdog/issues/3) | Local semantic API and MCP for host health, harness inventory and incidents, plus optional inference | #1, #2 |
| [#4 Maintain](https://github.com/bobmatnyc/agentdog/issues/4) | Preview, execute and verify bounded disk cleanup, service recovery and tuning | #2, #3 |
| [#5 Release](https://github.com/bobmatnyc/agentdog/issues/5) | Measured resource use and verified downloads for each advertised target | Build automation can begin with #1. Release after #2–4. |

## Existing work to bring forward

The source owner can provide the earlier Sentinel scanner and relay, pressure sampler and cache pruner. Use the [migration table](design-notes.md#bring-the-existing-scripts-forward) to compare behavior. A contributor without those sources can start with public OS interfaces and synthetic fixtures. Keep private operator settings and live telemetry out of the public repository.

The first regression fixture should capture a build that hits its own memory limit while the host remains healthy. Verify that the incident identifies the workload when the OS exposes it and records missing attribution when it cannot. For cleanup, begin with a disposable cache containing one active entry and one idle entry. Verify the active entry survives planning, concurrent use and execution.

## Decisions to record

- **Source owner:** choose the distribution license before importing or releasing implementation code. Confirm redistribution rights for each imported component.
- **Implementation lead:** record the language, toolchain, minimum OS versions and architectures once native builds are exercised. The first release covers both macOS and systemd Linux.
- **Pilot operator:** identify disposable cache roots and named services for each platform. Begin in observation mode. Use measured pilot results to decide which maintenance policies to enable.

For the release handoff, attach the per-platform measurements in the [release criteria](design-notes.md#performance-and-release-criteria) and test the actual downloads using the [build and download contract](design-notes.md#build-and-download). A passing source build alone leaves download verification open.
