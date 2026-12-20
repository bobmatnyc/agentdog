# Agentdog product requirements

Agentdog is a standalone personal laptop monitor for macOS and Linux. Use it to check host health, identify installed agent tools, and investigate an incident from local evidence.

Host health, installed-tool inventory, and redacted incident evidence must work on a machine with no provider account, cloud CLI, or inference service. Cloud usage and billing are optional integrations.

## Available today

| Question | Command | What you get |
| --- | --- | --- |
| Is my laptop under pressure? | `agentdog health --text` | A snapshot of host measurements. Unavailable measurements include a reason. |
| Which agent tools are installed? | `agentdog inventory` | Installed skills, global npm packages and recognized CLI launchers. The report names paths the scanner could not inspect. |
| Why did a job stop? | `agentdog explain --incident FILE` | Redacted evidence for the incident. A configured provider can add an explanation with references to that evidence. |
| Which models are used on this machine, and how much? | `agentdog models` | Each model seen in Claude Code and Codex session logs, with prompt, request and token counts, plus models loaded or installed in a local Ollama or llama-server. A count Agentdog cannot know shows as unknown, never zero. [Models reference](agent/models.md) |

For example, a compiler can exhaust its build’s 8 GiB memory limit while the host still has 41 GiB available. The kernel record identifies the affected build. The host pressure reading tells you whether other workloads are also short of memory. You can inspect both pieces of evidence in the [sample incident](../fixtures/incidents/build-oom.json).

## Local-only build

Agentdog has a local-only build that needs no cloud account, cloud CLI or sign-in, and makes no network call except to loopback (`127.0.0.1`). Build it with `cargo build --release --no-default-features`. The default build adds two cargo features: `cloud-account` (the `account openrouter|bedrock|vertex` commands) and `hosted-explain` (the `explain` providers that call a hosted model). The local build compiles both out: `account` is an unknown command there (exit 2), and `explain` with a hosted provider configured is refused (exit 2). `health`, `inventory`, `models` and `explain` with inference off work in both builds.

V1 of the local build answers one question: which models are used on this machine, and how much. `agentdog models` reports:

- Model use recorded by local clients. V1 reads Claude Code session logs from both `$CLAUDE_CONFIG_DIR` and `~/.claude`, each once, and Codex session logs from `$CODEX_HOME` (default `~/.codex`): per model, first and last time, human prompts, model requests and input, output, cache and reasoning tokens. A Codex log that records no request count reports requests as unknown. Compressed Codex sessions (`*.jsonl.zst`) are counted but not read. By default it reads logs modified in the last 7 days; `--all` reads all history. The report states the window.
- Local runtimes. V1 probes Ollama and llama-server on their default loopback ports and lists the models they have loaded or installed. A runtime does not record how often a model was used, so those counts are unknown.
- Other agent clients found by the inventory as discovered with unknown usage. Codex is listed this way only when no Codex session file is found.

Rules for V1:

- A count Agentdog cannot know is reported as unknown, never as zero.
- No prompt text, response text or tool output appears in the output, and `models` writes no file. Each run reads the logs in its window from the start, so two runs over unchanged logs give identical output. There is no cursor, cache, daemon or database.
- Follow-ups, not V1: reading compressed Codex sessions, a configurable window, and LM Studio probes.

## AI threats and provider access

Agentdog helps you investigate prompt injection and credential exposure. A suspicious instruction, an agent action and subsequent provider usage are separate observations. Preserve those distinctions when reporting what happened. [Threat guide](agent/ai-threats.md)

Attacks on hosted services and CI runners are out of scope, because Agentdog sees only the machine it runs on. CamoLeak (row 18 of [agentic attacks](research/agentic-attacks.md)) is the example: a hidden pull request comment made a hosted assistant leak private repository content, and nothing happened on the host. For that class, "no findings" is not a safety claim.

Provider account monitoring is optional and must use a dedicated credential with provider-enforced read-only grants. Use the narrowest available scope. Keep management credentials separate from inference credentials, prompts, incident files and website configuration. The first integration reads OpenRouter activity on demand. Additional providers require a documented read-only permission for the specific data collected.

## Privacy and control

Health checks and inventory run locally. Inventory reads manifests and hashes files without executing the tools it finds. To track skill changes, set a state directory so later scans can compare the files in each skill folder with their baseline. The report distinguishes a change from a match against a known malicious package release. [Inventory reference](agent/inventory.md)

Incident explanations are optional. With inference off, Agentdog prints the redacted evidence locally. When you configure a provider and request an explanation, that provider receives the redacted incident. The receipt identifies the provider and reports missing credentials, timeouts and unsupported configurations. [Explanation settings](agent/explain-config.md)

## Planned monitoring capabilities

| Capability | Intended behavior |
| --- | --- |
| Continuous monitoring | A background service records resource pressure, security-relevant changes and coverage gaps. Desktop notifications and a persistent feed make incidents available after logout. |
| Agent activity | Correlate suspicious instructions and tool requests with recorded outcomes. Distinguish a request, a denial and an observed execution. |
| Git protection | Scan staged changes for secrets. Would-block mode lets the commit proceed and reports what the hook would have blocked. Show which repositories and hooks are covered. |
| Supply-chain monitoring | Flag changes to monitored dependencies and upstream projects. Distinguish a known malicious release from an ordinary update. |
| Protected settings | Require biometric or OS password authentication before changing monitoring or enforcement settings. |
| Maintenance | Preview a bounded repair, verify authorization and record the result. Disk cleanup must skip active cache entries. Service recovery must respect restart limits. |

## Performance targets

For continuous monitoring, the targets are average idle CPU below 0.5% of one core, 95th-percentile resident memory below 32 MiB, and median build slowdown below 2%. These figures are targets for macOS and Linux. An optional model call has a separate runtime and memory cost.

## Builds and downloads

Build the native CLI from source on macOS or Linux. Published milestone previews include platform-specific archives and SHA-256 checksums. [Build instructions](../README.md#build-from-source) · [Downloads](https://github.com/bobmatnyc/agentdog/releases)

## First-run configuration

The website offers a verified download and an interactive first-run preview. The installed app, started with `agentdog first-run`, detects Claude Code and Codex from local metadata only, with no model call and no network before consent. If one is detected, it asks before using it to help with configuration, and shows the estimated tokens to finish installation and to monitor. A decline, or no detected client, leaves deterministic local monitoring that uses zero model tokens. In the first version only Claude Code can assist, and the answer is no when the app runs without a terminal. Ongoing model assistance with a stored grant and budget is not in the first version. [Native first-run specification](agent/first-run.md) · [Website flow](../engineering/first-run.md)
