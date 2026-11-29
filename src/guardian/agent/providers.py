"""Model adapters, standard library only. Each turns (system, messages, tools) into one assistant turn:
text plus zero or more tool calls. Messages use one neutral format:

    {"role": "user", "content": "..."}
    {"role": "assistant", "content": "...", "tool_calls": [{"id", "name", "arguments": {...}}]}
    {"role": "tool", "tool_call_id": "...", "name": "...", "content": "<json>"}

* OpenAIChat: any OpenAI-compatible /chat/completions endpoint: OpenAI itself, and local open-weight models
  served by Ollama (http://localhost:11434/v1), vLLM or llama.cpp.
* AnthropicMessages: the Anthropic Messages API.
* Scripted: a fixed list of turns, for tests and demos.
"""

from __future__ import annotations

import json
import os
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
    ):
        self.model, self.temperature, self.timeout = model, temperature, timeout
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")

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
        data = _post(f"{self.base_url}/chat/completions", body, headers, self.timeout)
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


def from_spec(spec: str):
    """'openai:gpt-4o-mini', 'ollama:llama3.1:8b' (local, OpenAI-compatible), 'anthropic:<model>'."""
    kind, _, model = spec.partition(":")
    if kind == "openai":
        return OpenAIChat(model)
    if kind == "ollama":
        return OpenAIChat(model, base_url=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1"), api_key="")
    if kind == "anthropic":
        return AnthropicMessages(model)
    raise ValueError(f"unknown provider {kind!r}: use openai:, ollama: or anthropic:")
