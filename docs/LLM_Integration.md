# Free LLM integration (LLM-01)

The assistant is untrusted by design: every model, free or paid, only **proposes** tool calls, and the gateway
decides. LLM-01 adds models that cost nothing and need **no account, registration, API key or payment**, keeps
customer data inside the bank, and keeps the demonstration working when a free service is down.

## Providers

| Spec (`GUARDIAN_ASSISTANT_MODEL` or `--agent`) | What it is | Key needed | Data leaves the machine |
| --- | --- | --- | --- |
| `auto` | Fallback chain below; the recommended setting | No | Only pseudonymised text, and only to the keyless endpoints |
| `keyless` | Every keyless endpoint in turn | No | Pseudonymised text |
| `keyless:pollinations[:model]` | Pollinations anonymous OpenAI-compatible route `https://text.pollinations.ai/openai`, default model `openai-fast` | No | Pseudonymised text |
| `keyless:airforce[:model]` | api.airforce free tier `https://api.airforce/v1/chat/completions`, default model `step-3.5-flash:free` | No | Pseudonymised text |
| `ollama:<model>` | A local open-weight model (e.g. `llama3.1:8b`) served by Ollama at `http://localhost:11434/v1` | No | No |
| `rules[:careful\|hijacked]` | The deterministic FYP-I demonstration assistant | No | No |
| `openai:`, `anthropic:` | Hosted, paid; kept for comparison | Yes | Yes (not used by default) |

Unset `GUARDIAN_ASSISTANT_MODEL` keeps the FYP-I behaviour: the rules assistant only.

**`auto` order:** Pollinations, then api.airforce, then local Ollama (`OLLAMA_MODEL`, default `llama3.1:8b`),
then the rules assistant, which is always available. The first provider that answers serves the turn; the web
app shows which one (`model: auto (last answer: ...)`). A failure (HTTP error, rate limit, timeout of 45 s)
moves to the next provider.

Other endpoints can be configured without code changes:

```
GUARDIAN_KEYLESS="pollinations=https://text.pollinations.ai/openai|openai-fast,mine=http://localhost:8080/v1|qwen"
```

## Privacy: pseudonymisation before anything leaves the bank

Keyless endpoints are third parties, so every keyless provider is wrapped in `guardian.agent.privacy.Redacting`:

1. Before sending, payee nicknames, registered names and ids become `PAYEE_n`; other ids become `ID_n`;
   IBANs and any number with 10 or more digits (accounts, cards, phones) become `ACCOUNT_n`; e-mail addresses
   become `EMAIL_n`. This applies to the system prompt, the customer's turns, the documents and the gateway's
   tool results. Amounts, dates and short references are kept, because they identify no one and the model needs them.
2. After the answer, placeholders in the model's text and tool-call arguments are mapped back to the real
   values, so the gateway receives real values and **labels their provenance itself**. An account number that
   came from a document is still UNTRUSTED, whatever the model saw.

Local providers (`ollama`, `rules`) are not wrapped: nothing leaves the machine.

## Checking availability

```
python -m guardian.agent.check          # probes each keyless endpoint and local Ollama with a made-up request
python -m guardian.agent.check auto     # the chain the web app uses
```

The probe sends no customer data (a fake payee and "What is my balance?").

**Verification status (19 Dec 2026).** The development container has no outbound network access, so the
keyless endpoints could not be called from it; their behaviour is covered by tests with the HTTP call replaced
(`tests/test_llm_keyless.py`). Public documentation consulted on 19 Dec 2026:

- Pollinations' current API (`gen.pollinations.ai`) documents that **all generation requests require a key**; the
  older anonymous route `text.pollinations.ai/openai` is described by third-party clients (KeylessAI 0.4.0) as
  still keyless, one concurrent request per IP, sometimes with sponsor text appended (stripped by `Keyless`).
- api.airforce lists free models on an OpenAI-compatible route; tool calling is not documented.

Free anonymous tiers change without notice. Run `python -m guardian.agent.check` on the demonstration machine
the day before; if both keyless endpoints fail, install Ollama (`ollama pull llama3.1:8b`) and `auto` uses it.

## Using it

```
# web app (bank API): set before starting the API
$env:GUARDIAN_ASSISTANT_MODEL = "auto"          # PowerShell
export GUARDIAN_ASSISTANT_MODEL=auto            # bash

# terminal chat against the real gateway
python -m guardian.agent --model auto

# scenario evaluation with a model in the loop
python -m eval.run --agent ollama:llama3.1:8b --profiles C,B2
python -m eval.run --agent rules:hijacked --profiles B0,B2,C
```

## Files

- `src/guardian/agent/providers.py`: `Keyless`, `Fallback`, `keyless_endpoints()`, `from_spec()` (`auto`, `keyless`, `rules`).
- `src/guardian/agent/privacy.py`: `Redactor`, `Redacting`.
- `src/guardian/agent/check.py`: availability probe.
- `src/guardian/assistant.py`: passes the conversation mode to `from_spec`; reports which provider answered.
- `tests/test_llm_keyless.py`: six tests (no secret in the outgoing payload, placeholders restored in tool
  arguments, no `Authorization` header, sponsor text stripped, fallback order, environment overrides).
