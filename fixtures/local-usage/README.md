# Local prompt accounting fixture

Place `claude.jsonl` under the test user's `.claude/projects/fixture/` directory on an offline host. Run the local usage collector twice against the same records.

| Observation | Expected |
| --- | --- |
| Human prompts | 1 |
| Model requests | 2 |
| Model | fixture-model |
| Reported input tokens | 24 |
| Reported output tokens | 8 |
| Snapshot totals on the second scan | 1 prompt, 2 requests, 24 input and 8 output tokens |

A tool result has the user role in this format. Counting all user-role messages would incorrectly report two human prompts. The three private canaries belong only in the synthetic input. Inspect the report and any persisted AgentDog state for accidental copies.

For Codex, place `codex.jsonl` under `.codex/sessions/2026/12/14/rollout-fixture.jsonl`. The same prompt is recorded as both a message and a user event. Count it once. The recorded session totals are 24 input tokens and 8 output tokens. Adding cumulative samples would incorrectly report 35 input and 11 output tokens.
