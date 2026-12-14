# Local prompt accounting fixture

Place `claude.jsonl` under the test user's `.claude/projects/fixture/` directory on an offline host. Run the local usage collector twice against the same records.

| Observation | Expected |
| --- | --- |
| Human prompts | 1 |
| Model requests | 2 |
| Model | fixture-model |
| Reported input tokens | 24 |
| Reported output tokens | 8 |
| Additional activity on the second scan | 0 |

A tool result has the user role in this format. Counting all user-role messages would incorrectly report two human prompts. The three private canaries belong only in the synthetic input. Inspect the report and any persisted AgentDog state for accidental copies.
