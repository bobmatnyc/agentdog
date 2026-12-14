# Local prompt accounting fixture

Place `claude.jsonl` under the test user's `.claude/projects/fixture/` directory on an offline host. Run the local usage collector twice against the same records.

| Observation | Expected |
| --- | --- |
| Human prompts | 1 |
| Model requests | 2 |
| Model | fixture-model |
| Reported input tokens | 24 |
| Reported output tokens | 8 |
| Malformed lines skipped | 1 |
| Second scan | Identical output; no file written |

A tool result has the user role in this format. Counting all user-role messages would incorrectly report two human prompts. The private canaries belong only in the synthetic input. Inspect the report and any persisted AgentDog state for accidental copies.

The file also carries the other record shapes that real Claude Code transcripts contain and that must not change the totals:

- Claude Code writes one record per content block, so one model request can appear on several lines with the same `message.id`, `requestId` and `usage`. Records `a2` and `a3` are one request. An early record of a streamed request can carry a placeholder `output_tokens` that a later record replaces (a minority of repeated requests), so `a2` reports 1 output token and `a3` the final 5. Count the final value.
- A user record with `isMeta: true`, or whose text starts with a harness tag such as `<task-notification>`, is not a human prompt.
- An assistant record with model `<synthetic>` is a client-side error placeholder, not a model request.
- The last line is cut short, as a transcript being written can be. It is skipped and counted.

## Codex

Place `codex.jsonl` under the test user's `.codex/sessions/2026/12/14/` directory. Expected: model `fixture-model`, 1 human prompt, 24 input and 8 output tokens, and an unknown request count.

The file uses the Codex format that has no `token_usage_record` records:

- The prompt is recorded twice, as a `response_item` user message and as an `event_msg` `user_message`. Count it once.
- `token_count` events carry the session's cumulative `total_token_usage`. The session total is the last cumulative value, 24 input and 8 output tokens. Adding the samples would report 35 and 11.
