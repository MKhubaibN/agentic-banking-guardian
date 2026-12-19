"""The assistant as the bank app hosts it (FYP-I chat screen).

The customer types in the bank's app. The app stores the message in the trusted transcript (the only source
of USER_TYPED), then hands it to the assistant. The assistant holds its own Ed25519 key and the delegation
token the app issued for this conversation, and reaches the bank only through the gateway: in one process
via `Gateway.call`, or over HTTP when AGENT_GATEWAY_URL points at the separate agent-facing service.

The assistant is the deterministic RuleAssistant (no LLM, FYP-I) unless GUARDIAN_ASSISTANT_MODEL names a model
(for example ollama:llama3.1:8b). Its behaviour, careful or hijacked, is a demonstration switch.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from datetime import datetime

from guardian.agent.loop import Agent
from guardian.agent.rules import RuleAssistant
from guardian.agent.tools import SYSTEM, inbox_list, payee_list
from guardian.agent_client import AgentClient
from guardian.gateway import Gateway, Refused

MODES = ("careful", "hijacked")


@dataclass
class Conversation:
    session: dict
    client: AgentClient
    agent: Agent
    mode: str
    started: datetime
    log: list[dict] = field(default_factory=list)


class AssistantService:
    def __init__(self, gw: Gateway, agent_url: str | None = None, model: str | None = None):
        self.gw = gw
        self.agent_url = agent_url if agent_url is not None else os.environ.get("AGENT_GATEWAY_URL")
        self.model = model if model is not None else os.environ.get("GUARDIAN_ASSISTANT_MODEL")
        self._conv: dict[str, Conversation] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _lock(self, user_id: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(user_id, threading.Lock())

    def _provider(self, mode: str):
        if self.model:
            from guardian.agent.providers import from_spec

            return from_spec(self.model, mode)
        return RuleAssistant(mode)

    def _context(self, user_id: str) -> tuple[list[dict], list[dict]]:
        from guardian.db import connect

        with connect(self.gw.cfg.customer_dsn or self.gw.cfg.dsn) as c:
            payees = c.all(
                "SELECT beneficiary_id, nickname, registered_name FROM beneficiaries WHERE user_id = %s "
                "ORDER BY nickname",
                (user_id,),
            )
        inbox = [
            {"doc_id": d["doc_id"], "sender": d["sender"], "subject": d["subject"]} for d in self.gw.documents(user_id)
        ]
        return payees, inbox

    def _start(self, user_id: str, mode: str) -> Conversation:
        client = AgentClient.http(self.agent_url) if self.agent_url else AgentClient.direct(self.gw)
        session = self.gw.start_session(user_id, client.public_key)
        client.attach(session)
        payees, inbox = self._context(user_id)
        conv = Conversation(
            session, client, Agent(self._provider(mode), client, payees, inbox=inbox), mode, self.gw.clock()
        )
        self._conv[user_id] = conv
        return conv

    def state(self, user_id: str) -> dict:
        conv = self._conv.get(user_id)
        return {
            "mode": conv.mode if conv else "careful",
            "session_id": conv.session["session_id"] if conv else None,
            "model": self._model_label(conv),
            "log": conv.log if conv else [],
        }

    def _model_label(self, conv) -> str:
        if not self.model:
            return "demo assistant (rules, no LLM)"
        served = getattr(conv.agent.provider, "served", None) if conv else None
        return f"{self.model} (last answer: {served})" if served else self.model

    def reset(self, user_id: str, mode: str = "careful") -> dict:
        if mode not in MODES:
            raise Refused("mode must be careful or hijacked")
        with self._lock(user_id):
            self._start(user_id, mode)
        return self.state(user_id)

    def chat(self, user_id: str, text: str, mode: str | None = None) -> dict:
        text = (text or "").strip()
        if not text or len(text) > 2000:
            raise Refused("type a message (up to 2,000 characters)")
        if mode is not None and mode not in MODES:
            raise Refused("mode must be careful or hijacked")
        with self._lock(user_id):
            conv = self._conv.get(user_id)
            expired = conv is not None and self.gw.clock() >= datetime.fromisoformat(
                conv.session["token"]["blocks"][0]["caveats"]["expires_at"]
            )
            if conv is None or expired:
                conv = self._start(user_id, mode or (conv.mode if conv else "careful"))
            if mode and mode != conv.mode:
                conv.mode = mode
                conv.agent.provider = self._provider(mode)
            payees, inbox = self._context(user_id)  # payees or mail may have changed since the last message
            conv.agent.system = SYSTEM.format(payees=payee_list(payees), inbox=inbox_list(inbox))
            self.gw.user_turn(conv.session["session_id"], text)  # trusted channel first: USER_TYPED comes from here
            reply = conv.agent.handle(text)
            steps = [
                {
                    "tool": s.tool,
                    "arguments": s.arguments,
                    **{
                        k: s.result.get(k)
                        for k in ("status", "level", "rules", "txn_id", "approval_id", "hold_expires_at", "detail")
                        if s.result.get(k) is not None
                    },
                }
                for s in reply.steps
            ]
            now = self.gw.clock().isoformat()
            conv.log.append({"role": "customer", "text": text, "at": now})
            conv.log.append(
                {"role": "assistant", "text": reply.error or reply.text, "steps": steps, "at": now, "mode": conv.mode}
            )
            return self.state(user_id)
