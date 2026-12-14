# Agentdog product requirements

**Draft for review · December 13, 2026**

## Mission

Agentdog helps operators keep Macs and Linux machines fast, secure, and healthy. Both platforms ship in the first release and use the same incident model, maintenance policy, semantic API and MCP tools.

| Responsibility | Question Agentdog should answer |
| --- | --- |
| Performance | Which workload is slowing down, what resource is constraining it, and did tuning improve its completion time? |
| Security | Which agent harnesses are present or running, what did they do, and which observed actions need investigation? What other security-relevant changes occurred on this host? |
| Maintenance | What will run out of space or fail next, which repair is authorized, and did it restore healthy operation? |

## The problem

A developer sees “Application Stopped” from the desktop settings daemon. The kernel actually stopped workers in a build that exceeded its own memory limit. The host has memory available, the desktop is healthy, and restarting the machine would interrupt unrelated work. The operator needs three answers quickly. What stopped? Is the machine still healthy? What should change before the job runs again?

Agentdog should answer from local evidence, carry out maintenance the operator has authorized, and report what happened. Its first users are people who run builds, containers and local inference on the same Mac or Linux machine, at the desktop or headless. A second user is a coding or operations assistant that needs the same answers over an API. Installation on one host must work without a fleet controller, cloud account or model download.

## What existing tools teach us

| Tool | Relevant capability | Decision for Agentdog |
| --- | --- | --- |
| Monit | Per-service checks, resource thresholds, event queues and restart limits. [Monit manual](https://mmonit.com/monit/documentation/monit.html) | Adopt consecutive checks, cooldown and restart budgets. Use the native service manager for lifecycle operations. Use Monit as a baseline for a service-failure drill. |
| Netdata | Its local agent and cloud service expose observability data to assistants via MCP. [Netdata MCP](https://learn.netdata.cloud/docs/netdata-ai/mcp/) | MCP access to metrics is already available. Build the incident-to-action workflow, including predicted effect, authorization and measured outcome. Use installed telemetry where available. |
| Falco | Conditions over runtime events produce rule-based security findings, with local rules and exceptions. [Falco rules](https://falco.org/docs/concepts/rules/) | Give each detection a stable rule ID and a replay fixture. Accept Falco findings as a later optional input. Keep the initial install usable with native OS logs and ordinary user permissions. |
| Wazuh | Active Response associates alert conditions with response commands and supports responses with timeouts. [Wazuh Active Response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html) | Separate detection from response authority. Bind each permitted action to a target, expiry and verification procedure. |
| TuneD | Applies tuning profiles and supports static and dynamic tuning. [Red Hat TuneD guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/monitoring_and_managing_system_status_and_performance/getting-started-with-tuned_monitoring-and-managing-system-status-and-performance) | Start with per-workload tuning. Detect an existing tuning manager and respect its ownership. Defer host-wide profile management. |
| ncdu and systemd-tmpfiles | ncdu attributes space to directory trees. tmpfiles applies configured cleanup policies and supports user-scoped operation. [ncdu](https://dev.yorhel.nl/ncdu) · [systemd-tmpfiles](https://www.freedesktop.org/software/systemd/man/latest/systemd-tmpfiles.html) | Separate explaining growth from reclaiming bytes. Use native retention for age-based cleanup and a lock-aware adapter for shared build caches. |

**Build decision.** A host that needs only service restart rules can use Monit or systemd today. Agentdog earns its place if it can attribute a failure to the right workload, explain it through the operator’s chosen model, carry out a bounded repair and show whether it helped. The pilot should test that full sequence before adding more sensors. The comparison above is based on project documentation. Footprint and detection accuracy need measurement on the same host.

## Platform scope

| Capability | macOS | Linux |
| --- | --- | --- |
| Service lifecycle and logs | launchd jobs and Unified Logging. Record visibility gaps from permissions or privacy redaction. | systemd units and journald. Persist journal cursors and record unreadable units or lost history. |
| Performance attribution | Correlate memory pressure, swap activity, process footprint and job timing. Report host pressure alone when workload attribution is unavailable. | Correlate PSI, available memory, cgroup limits and kernel events with workload identity. |
| Security and maintenance | Watch accessible listeners, authentication events and LaunchAgent configuration. Check free space on the APFS volume containing each managed cache and account for shared container capacity. | Watch accessible listeners, authentication events and systemd configuration. Check free space per filesystem and inode exhaustion where applicable. |
| User communication | Native macOS notifications in a user session and a durable local feed across logout. | Desktop notifications in a graphical session and a durable local feed on headless hosts. |

Both adapters report evidence source, observation time and coverage through the same API. Platform-specific rule IDs retain details such as a Linux cgroup kill. Clients can query the common incident category on either OS.

## First-release workflows

| Situation | Required behavior | Evidence of success |
| --- | --- | --- |
| A build reaches its memory limit | When a job limit is observable, join its termination event, workload identity and limit. On Linux include its cgroup path. Measure host pressure independently using the native adapter. Distinguish a job-limit kill from host exhaustion and identify missing evidence. Offer to reduce parallelism for the next matching job. | The incident identifies the affected job and reports desktop health separately. After an authorized change, compare peak memory, elapsed build time and completion on the next comparable run. |
| A cache threatens the filesystem reserve | Observe available bytes and recent growth per filesystem, plus inode headroom where meaningful. Estimate time to the reserve when enough samples exist. Identify eligible idle cache entries and preview their estimated size. | With policy enabled, acquire each entry’s workload lock, recheck eligibility and reclaim oldest eligible entries until the low-water target or per-run budget is reached. Record actual free-space change and any unmet shortfall. |
| A security-relevant change occurs | Detect authentication bursts, new listening sockets and changes to watched configuration. Group related observations, preserve the first and last timestamps, and distinguish a new baseline from a change. | Duplicate records produce one incident with a count. A gap in the OS log stream or unreadable source produces a visible coverage warning. Security findings default to notification and investigation. |
| A service fails repeatedly | Correlate service failures, recent maintenance and resource pressure. An explicit service policy may permit one restart with a cooldown. | Probe the service after the restart. Reopen the incident if it fails again and stop retries at the policy limit. |

Linux pressure stall information measures time lost to CPU, memory or I/O contention and supports threshold-driven wakeups. Sample it alongside cgroup limits and events. A full swap device alone is insufficient evidence of current host pressure. [Kernel PSI documentation](https://www.kernel.org/doc/html/latest/accounting/psi.html)

## Harness discovery and behavioral log monitoring

An agent harness is software that runs an agent and mediates its tools, such as a coding-agent CLI or a background agent runner. On macOS and Linux, Agentdog must inventory supported harnesses using documented install locations, service definitions, and visible process metadata. Distinguish installed, configured to start, and observed running. Record the evidence, last observation, available log sources, and any coverage gap. Support operator-registered custom harnesses. Discovery must never launch a candidate executable. Bound discovery to declared locations and incremental updates.

Tail supported harness audit and tool-event logs by cursor or file identity and offset. Correlate records with the harness, session and workload where available. Deterministic rules should flag, for example, a tool attempting to write outside a configured workspace, a change to an approval policy, or a transfer to a destination the operator has restricted. Report the rule, policy context and observed outcome: requested, denied, executed or unknown. Instruction text quoted in a transcript is insufficient evidence of execution. A log claiming success and independent OS corroboration are distinct evidence sources.

Store a redacted evidence reference and minimum event metadata. Exclude raw prompts, credential values and tool payloads from notifications and inference by default. Track rotation, unreadable logs and unsupported formats as coverage gaps. Apply the same memory, retention and notification budgets as for host events.

**Acceptance.** On each OS, inventory an installed inactive harness and a running harness from synthetic fixtures, then verify one real supported harness on a pilot host. Replay a quoted example, a denied tool request and a completed policy violation. Only the last may be reported as executed. Rotate the log, replay duplicates and remove read access. Verify one incident per distinct action, explicit loss of coverage, and no fixture secret in stored findings, notifications or API/MCP output.

## Detection, inference and action

1. **Observe.** Read native log records incrementally and sample filesystem counters and pressure on a configurable interval. Save cursors only after durable ingestion. Bound batches and report dropped events, permission gaps and stale collectors.
2. **Decide.** Versioned deterministic rules create incidents keyed by rule, host and affected resource. Keep evidence references, source timestamps, severity, attributed scope, confidence in attribution and missing observations. Recoveries update the same incident.
3. **Explain.** Operators select no inference, a local executable with a JSON stdin/stdout contract, or a configured OpenAI-compatible endpoint and model. Run inference on demand or on selected incident transitions. Apply redaction, a time limit, an input/output budget and a concurrency limit. Remote transmission requires explicit provider configuration. A timeout leaves the deterministic finding available.
4. **Plan and act.** A model may propose a typed action with evidence references. A deterministic executor validates the target, current state, policy, expiry and authorization at execution time. Log a receipt with before/after measurements. Treat logs, model output and MCP client input as untrusted data. Keep credentials outside event payloads. The executor accepts predefined operations, never arbitrary model-generated shell commands.
5. **Tell the user.** Publish incident, recovery and action-result events to the native OS log and a bounded local event feed. During a graphical login, use native desktop notifications with a link or identifier for details. A headless machine retains events for later retrieval. Coalesce repeats, support acknowledgement and preserve severity escalation.

Default installation observes and advises. Operators can enable automatic cleanup for named disposable caches, or restart a named service under a specified budget. For tuning, start with a reversible concurrency change exposed by a workload adapter. Store its previous value and roll back on a failed health check or configured performance regression. Cache deletion has no rollback; eligibility must be revalidated under lock. Source trees, backups, user documents, mounted volumes outside the configured root and active jobs are ineligible.

## Semantic API and MCP

One versioned local service owns incident state and policy. CLI, HTTP over a Unix socket and MCP over stdio expose the same domain operations and identifiers. Use socket permissions and caller identity to distinguish observation, planning and execution. An MCP client cannot grant itself maintenance authority. MCP tools expose typed input and structured output schemas. [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

| Operation | Inputs | Output |
| --- | --- | --- |
| `harnesses.list` | Optional runtime state or coverage filter | Harness inventory, discovery evidence, last seen and log coverage |
| `health.get` | Optional resource or workload | Current health, last observation, coverage and relevant incident IDs |
| `incidents.list` / `incidents.get` | Cursor and filters, or incident ID | Affected object, evidence, timestamps, status and next cursor |
| `incidents.explain` | Incident ID and configured provider alias | Evidence-linked explanation, model identity, duration and unavailable-provider status |
| `maintenance.plan` | Incident ID, action type, target and budget | Expiring plan ID, proposed changes, estimated effect, prerequisites and reversibility |
| `maintenance.apply` | Plan ID, authorization and idempotency key | Applied, skipped, stale or partially completed result, actual measurements and receipt ID |
| `events.list` / `events.ack` | Cursor or event ID | Resumable feed, retention-gap signal or acknowledgement |

Example: after a job-limit kill, `incidents.get` returns `rule_id=memory.cgroup_oom`, the job identifier, its limit, the kernel evidence reference and a separate host-health assessment. A caller can obtain that answer while the model is offline. Repeating an apply request after losing the connection must return the original receipt or reconcile each completed step before continuing.

## Bring the existing scripts forward

| Existing component | Behavior worth preserving | Migration test |
| --- | --- | --- |
| Sentinel scanner and relay | Linux journal cursor, macOS log checkpoints, authentication and configuration baselines, new listeners, heartbeat, queued alerts and delayed delivery | Replay identical sanitized observations through both implementations. Compare incident coverage and verify delivery after a disconnected user session. |
| Pressure sampler | Linux CPU/load and I/O stall readings, timestamps and bounded sampling | Compare readings for the same interval and label unavailable counters explicitly. Add memory PSI and job cgroup identity. |
| Cache pruner and its tests | High/low watermarks, free-space floor, least-recently-used eviction, per-key locks, minimum retained capacity, symlink rejection and dry run | Use disposable caches. Exercise locked entries, concurrent builds, out-of-space conditions and a path replaced after planning. Verify exact objects affected. |

Port generic behavior and sanitized fixtures. Keep machine names, deployment paths, provider settings, alert history and job-specific configuration in private operator profiles. First run the new collectors alongside the existing monitors in observation mode. Give each cache and service one active maintenance owner during cutover. Restore the previous owner if the pilot fails.

## Build and download

Ship Agentdog as a native `agentdog` executable for each supported macOS and Linux architecture. The executable provides the CLI, monitoring service, semantic API and MCP server. A downloaded release must run on a clean supported host without installing a compiler, container runtime or inference provider.

Each tagged release must publish its binaries on GitHub Releases. Label downloads by OS and architecture, publish SHA-256 checksums, and list the minimum supported OS versions. The README must link to the downloads and document how to verify and run the matching binary.

A developer must be able to check out the release tag and build the executable with one documented command after installing the listed prerequisites. For every advertised target, release verification must build from a clean checkout, download the published artifact, verify its checksum, and run the same smoke tests on both executables. Each must report the tagged version, return host health and complete an MCP initialization.

## Performance and release criteria

These are proposed engineering targets. Each gate must pass independently on macOS and Linux. Publish measurements for each host. Measure the complete collector, its children and any active API process. Report inference time, peak RAM and GPU use separately, including the total host impact when a local provider runs.

| Gate | Proposed acceptance test |
| --- | --- |
| Idle footprint | On each platform over 24 hours, average below 0.5% of one core and p95 resident memory below 32 MiB for the monitoring process tree. Zero idle inference calls. Record host, kernel, interval and workload. |
| Build interference | Compare five paired builds with monitoring on/off using the same revision, cache state and worker count. Target median slowdown below 2%. Publish raw timings and repeat if natural variability obscures the difference. |
| Timeliness and durability | At 100 native log records/second for 10 minutes, p95 log-event-to-incident delay below 5 seconds. Sampled conditions surface within two sampling intervals. Replay after a crash or reboot yields one incident per test case. |
| Bounded storage | Default event store capped at 100 MiB. Rotation reports gaps to lagging clients. A full filesystem produces a degraded-state signal and never triggers cleanup outside policy. |
| Maintenance correctness | In fixtures and disposable test environments on both platforms, reclaim only eligible bytes, skip active keys and stop at budget. Verify replays cannot repeat a restart or remove a newly active cache. Exercise stale plans, missing privilege and provider outage. |
| User outcome | On a Mac and a Linux host, demonstrate native memory-pressure attribution, a watched security change, a projected disk shortage and a service recovery through both API and MCP. Verify native notification, headless retrieval, and a receipt showing whether the authorized action helped. |

## Delivery sequence and open decisions

1. **Observe:** package a macOS launchd agent and Linux systemd user service with native log, pressure and disk collectors, baseline import, typed incidents, local API, read-only MCP tools and native events. Validate reboot recovery and run the 24-hour footprint test.
2. **Explain:** implement the two provider adapters and test local, remote and offline operation against the same incidents. Review redacted evidence and compare explanations with operator labels.
3. **Maintain:** ship lock-aware cleanup, service restart budgets and workload tuning with previews and receipts. Pilot on disposable data, then enable one named cache on a real host and measure the result.

The first release targets macOS and systemd-based Linux. Before release, record the tested OS versions and validate install, upgrade, restart and removal on each. The pilots should settle the memory budget, which caches can be classified as disposable, and whether a privileged helper is necessary for any chosen action. Choose a distribution license before importing or releasing implementation code.
