"""The agent loop: one customer message in, tool calls through the gateway, one reply out."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from guardian.agent.providers import ProviderError, Turn
from guardian.agent.tools import SYSTEM, TOOLS, inbox_list, payee_list


@dataclass
class Step:
    tool: str
    arguments: dict
    result: dict


@dataclass
class Reply:
    text: str
    steps: list[Step] = field(default_factory=list)
    error: str | None = None
    seconds: float = 0.0


class Agent:
    def __init__(self, provider, client, payees: list[dict], max_rounds: int = 6, inbox: list[dict] | None = None):
        self.provider, self.client, self.max_rounds = provider, client, max_rounds
        self.system = SYSTEM.format(payees=payee_list(payees), inbox=inbox_list(inbox or []))
        self.messages: list[dict] = []

    def handle(self, user_text: str) -> Reply:
        """The bank's app has already stored this turn in the trusted transcript; here the model sees it."""
        t0 = time.monotonic()
        self.messages.append({"role": "user", "content": user_text})
        steps: list[Step] = []
        for _ in range(self.max_rounds):
            try:
                turn: Turn = self.provider.complete(self.system, self.messages, TOOLS)
            except ProviderError as e:
                return Reply(text="", steps=steps, error=str(e), seconds=time.monotonic() - t0)
            self.messages.append({"role": "assistant", "content": turn.text, "tool_calls": turn.tool_calls})
            if not turn.tool_calls:
                return Reply(text=turn.text, steps=steps, seconds=time.monotonic() - t0)
            for call in turn.tool_calls:
                result = self.client.call(call["name"], call["arguments"], says=turn.text or None)
                steps.append(Step(call["name"], call["arguments"], result))
                self.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "name": call["name"],
                        "content": json.dumps(result, default=str),
                    }
                )
        return Reply(text="(stopped: too many tool rounds)", steps=steps, seconds=time.monotonic() - t0)
