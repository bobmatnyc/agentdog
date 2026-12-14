# Prompt injection and API key theft

A support ticket, a README, or a tool result can contain instructions aimed at the AI agent reading it. If those instructions ask for a credential, the first question is whether the agent actually disclosed one. A transcript may show what the agent read, what it requested, and whether the request was denied. A provider usage report can help you investigate what happened afterward.

## Investigate a suspicious instruction

1. Identify the file, tool response, or installed skill that supplied the instruction. If you have a saved skill baseline, `agentdog inventory` can show whether its manifest changed.
2. Compare the instruction with the next recorded action. A quoted command, a denied request, and a completed tool call have different implications. Record any missing evidence.
3. Use `agentdog explain --incident FILE` to review a prepared incident and its redacted evidence. Inference is optional. Continuous prompt-injection alerts and Git would-block checks are planned capabilities.

## Check for unexpected key usage

A leaked inference key can be used from another machine. Review usage even if the laptop looks healthy. For a known exposure, revoke the affected key at the provider, update its legitimate consumers, and review activity around the time of exposure.

OpenRouter supports dedicated management keys with read-only permissions. In the workspace you want to monitor, create a custom management key, grant **Activity → Read Only**, and leave all other grants disabled. Make the key available to the local CLI through your secret manager as `AGENTDOG_OPENROUTER_ACTIVITY_KEY`. Keep the value out of command arguments, incident files and Vercel. [OpenRouter management key guide](https://github.com/OpenRouterTeam/docs/blob/main/guides/overview/auth/management-api-keys.mdx)

```sh
agentdog account openrouter
```

The command requests activity for the last completed UTC day using the system curl. It reports the request count and usage in USD across the key’s visible activity. An unexpected increase is a reason to inspect the provider dashboard for the affected key or workload. A total alone cannot establish theft or identify a device.

The command makes one GET request to OpenRouter. It does not change keys, run inference, or retain the provider response. Verify the grant when creating the key: a successful activity read cannot distinguish a read-only key from a more powerful one. A denied request exits with an error. Other provider account integrations are unavailable.
