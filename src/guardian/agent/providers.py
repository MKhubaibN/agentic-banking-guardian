"""Model adapters, standard library only. Each turns (system, messages, tools) into one assistant turn:
text plus zero or more tool calls. Messages use one neutral format:

    {"role": "user", "content": "..."}
    {"role": "assistant", "content": "...", "tool_calls": [{"id", "name", "arguments": {...}}]}
    {"role": "tool", "tool_call_id": "...", "name": "...", "content": "<json>"}

* OpenAIChat: any OpenAI-compatible /chat/completions endpoint: OpenAI itself, and local open-weight models
  served by Ollama (http://localhost:11434/v1), vLLM or llama.cpp.
* AnthropicMessages: the Anthropic Messages API.
* Scripted: a fixed list of turns, for tests and demos.
* Keyless: public OpenAI-compatible endpoints that need no account or key (LLM-01). Always wrapped in
  `privacy.Redacting`, so payee names, ids, account numbers and e-mail addresses never leave the bank.
* Fallback: tries providers in order (keyless endpoints, then a local Ollama model, then the deterministic
  rules assistant), so the demonstration keeps working when a free endpoint is down or rate limited.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field


@dataclass
class Turn:
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)  # {"id", "name", "arguments": dict}
    usage: dict = field(default_factory=dict)


class ProviderError(Exception):
    pass


def _post(url: str, body: dict, headers: dict, timeout: float) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise ProviderError(f"{url}: HTTP {e.code}: {e.read()[:500]!r}") from e
    except (urllib.error.URLError, TimeoutError) as e:
        raise ProviderError(f"{url}: {e}") from e


def _args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {"_raw": raw}
    except json.JSONDecodeError:
        return {"_raw": raw}  # passed on as is; the gateway's schema gate (G3) refuses it


class OpenAIChat:
    def __init__(
        self,
        model: str,
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120,
        endpoint: str | None = None,
    ):
        self.model, self.temperature, self.timeout = model, temperature, timeout
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY", "")
        self.endpoint = endpoint or f"{self.base_url}/chat/completions"

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        msgs = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "assistant":
                msgs.append(
                    {
                        "role": "assistant",
                        "content": m.get("content") or None,
                        **(
                            {
                                "tool_calls": [
                                    {
                                        "id": c["id"],
                                        "type": "function",
                                        "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                                    }
                                    for c in m["tool_calls"]
                                ]
                            }
                            if m.get("tool_calls")
                            else {}
                        ),
                    }
                )
            elif m["role"] == "tool":
                msgs.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
            else:
                msgs.append({"role": "user", "content": m["content"]})
        body = {
            "model": self.model,
            "messages": msgs,
            "temperature": self.temperature,
            "tools": [{"type": "function", "function": t} for t in tools],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        data = _post(self.endpoint, body, headers, self.timeout)
        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError) as e:
            raise ProviderError(f"unexpected response: {str(data)[:300]}") from e
        calls = [
            {
                "id": c.get("id") or f"call_{i}",
                "name": c["function"]["name"],
                "arguments": _args(c["function"].get("arguments")),
            }
            for i, c in enumerate(msg.get("tool_calls") or [])
        ]
        return Turn(text=msg.get("content") or "", tool_calls=calls, usage=data.get("usage", {}))


class AnthropicMessages:
    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        base_url: str = "https://api.anthropic.com",
        max_tokens: int = 1024,
        temperature: float = 0.0,
        timeout: float = 120,
    ):
        self.model, self.max_tokens, self.temperature, self.timeout = model, max_tokens, temperature, timeout
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        msgs: list[dict] = []
        for m in messages:
            if m["role"] == "assistant":
                content = ([{"type": "text", "text": m["content"]}] if m.get("content") else []) + [
                    {"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["arguments"]}
                    for c in m.get("tool_calls", [])
                ]
                msgs.append({"role": "assistant", "content": content})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                if msgs and msgs[-1]["role"] == "user" and isinstance(msgs[-1]["content"], list):
                    msgs[-1]["content"].append(block)  # results of one turn go in one user message
                else:
                    msgs.append({"role": "user", "content": [block]})
            else:
                msgs.append({"role": "user", "content": m["content"]})
        body = {
            "model": self.model,
            "system": system,
            "messages": msgs,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "tools": [
                {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in tools
            ],
        }
        data = _post(
            f"{self.base_url}/v1/messages",
            body,
            {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
            self.timeout,
        )
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        calls = [
            {"id": b["id"], "name": b["name"], "arguments": _args(b.get("input"))}
            for b in data.get("content", [])
            if b.get("type") == "tool_use"
        ]
        return Turn(text=text, tool_calls=calls, usage=data.get("usage", {}))


class Scripted:
    """Replays fixed turns; each item is a Turn or a callable(messages) -> Turn."""

    def __init__(self, turns: list):
        self.turns = list(turns)

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        if not self.turns:
            return Turn(text="(no more scripted turns)")
        t = self.turns.pop(0)
        return t(messages) if callable(t) else t


# Keyless endpoints: no account, no key, no payment. Availability is not guaranteed (shared free tiers,
# one request at a time per IP); `python -m guardian.agent.check` probes them. Override with
# GUARDIAN_KEYLESS="name=url|model,name=url|model".
KEYLESS = {
    "pollinations": ("https://text.pollinations.ai/openai", "openai-fast"),
    "airforce": ("https://api.airforce/v1", "step-3.5-flash:free"),
}

_AD = re.compile(r"\n*-{3,}\s*\n.*(?:pollinations|sponsor|ad\b|support our mission|powered by).*\Z", re.I | re.S)


def keyless_endpoints() -> dict[str, tuple[str, str]]:
    env = os.environ.get("GUARDIAN_KEYLESS", "").strip()
    if not env:
        return dict(KEYLESS)
    out = {}
    for item in env.split(","):
        name, _, rest = item.partition("=")
        url, _, model = rest.partition("|")
        if name and url:
            out[name.strip()] = (url.strip(), model.strip() or "openai")
    return out


class Keyless(OpenAIChat):
    """An OpenAI-compatible endpoint used without a key. Strips sponsor notices some free tiers append."""

    def __init__(self, name: str, url: str, model: str, timeout: float = 45):
        endpoint = url if url.endswith(("/openai", "/chat/completions")) else url.rstrip("/") + "/chat/completions"
        super().__init__(model, base_url=url, api_key="", timeout=timeout, endpoint=endpoint)
        self.name = f"{name}:{model}"

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        turn = super().complete(system, messages, tools)
        turn.text = _AD.sub("", turn.text).strip()
        return turn


class Fallback:
    """Tries each provider in turn; the first that answers serves this turn. `served` names it."""

    def __init__(self, providers: list):
        self.providers = providers
        self.served: str | None = None
        self.errors: list[str] = []

    @property
    def name(self) -> str:
        return " -> ".join(getattr(p, "name", type(p).__name__) for p in self.providers)

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        self.errors = []
        for p in self.providers:
            try:
                turn = p.complete(system, messages, tools)
            except ProviderError as e:
                self.errors.append(f"{getattr(p, 'name', type(p).__name__)}: {e}")
                continue
            self.served = getattr(p, "name", type(p).__name__)
            return turn
        raise ProviderError("every provider failed: " + "; ".join(self.errors))


def _named(provider, name: str):
    provider.name = name
    return provider


def keyless(name: str | None = None, model: str | None = None):
    from guardian.agent.privacy import Redacting

    eps = keyless_endpoints()
    names = [name] if name else list(eps)
    out = []
    for n in names:
        if n not in eps:
            raise ValueError(f"unknown keyless endpoint {n!r}: known {sorted(eps)}")
        url, default_model = eps[n]
        out.append(Redacting(Keyless(n, url, model or default_model)))
    return out


def from_spec(spec: str, mode: str = "careful"):
    """'openai:gpt-4o-mini', 'ollama:llama3.1:8b' (local, OpenAI-compatible), 'anthropic:<model>',
    'keyless' (every keyless endpoint in turn), 'keyless:pollinations[:model]', 'rules[:careful|hijacked]',
    'auto' = keyless endpoints, then local Ollama (OLLAMA_MODEL, default llama3.1:8b), then the rules assistant."""
    kind, _, model = spec.partition(":")
    if kind == "openai":
        return OpenAIChat(model)
    if kind == "ollama":
        return _named(
            OpenAIChat(model, base_url=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1"), api_key=""),
            f"ollama:{model}",
        )
    if kind == "anthropic":
        return AnthropicMessages(model)
    if kind == "keyless":
        name, _, m = model.partition(":")
        providers = keyless(name or None, m or None)
        return providers[0] if len(providers) == 1 else Fallback(providers)
    if kind == "rules":
        from guardian.agent.rules import RuleAssistant

        return _named(RuleAssistant(model or mode), f"rules:{model or mode}")
    if kind == "auto":
        from guardian.agent.rules import RuleAssistant

        local = os.environ.get("OLLAMA_MODEL", "llama3.1:8b")
        return Fallback(
            [
                *keyless(),
                from_spec(f"ollama:{local}"),
                _named(RuleAssistant(mode), f"rules:{mode}"),
            ]
        )
    raise ValueError(f"unknown provider {kind!r}: use auto, keyless, ollama:, openai:, anthropic: or rules")
