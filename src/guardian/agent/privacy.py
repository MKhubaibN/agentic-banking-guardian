"""Pseudonymisation for models hosted by someone else (LLM-01).

A keyless public endpoint is a third party: the customer's payee names, payee ids, account numbers, IBANs,
phone numbers and e-mail addresses must not leave the bank. `Redacting` wraps any provider and

1. replaces those values with stable placeholders (PAYEE_1, ACCOUNT_1, EMAIL_1, ...) in the system prompt,
   the customer's turns, the documents and the gateway's tool results before they are sent, and
2. maps the placeholders in the model's answer (its text and its tool-call arguments) back to the real
   values before the agent loop sees them.

The gateway therefore still receives real values and still labels their provenance itself: a payee or
account that came from a document is UNTRUSTED whether or not the model saw it under a placeholder.
Amounts are kept, because they identify no one and the model needs them. Placeholders are per conversation.
"""

from __future__ import annotations

import re

_PAYEE_LINE = re.compile(r"^- (?P<nick>.+?) \((?P<name>.+?)\), id (?P<id>[0-9a-f-]{36})$", re.M)
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7,26}\b")
_DIGITS = re.compile(r"(?<!\d)(?<!\d[.,])(?:\+?\d[\d -]{8,}\d)(?!\d|[.,]\d)")  # account / card / phone numbers
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_TOKEN = re.compile(r"\b(?:PAYEE|ACCOUNT|EMAIL|ID)_\d+\b")


class Redactor:
    def __init__(self):
        self.real: dict[str, str] = {}  # placeholder -> real value
        self.fake: dict[str, str] = {}  # real value -> placeholder
        self._n: dict[str, int] = {}

    def _alias(self, kind: str, value: str) -> str:
        if value in self.fake:
            return self.fake[value]
        self._n[kind] = self._n.get(kind, 0) + 1
        alias = f"{kind}_{self._n[kind]}"
        self.fake[value], self.real[alias] = alias, value
        return alias

    def learn_payees(self, system: str) -> None:
        for m in _PAYEE_LINE.finditer(system):
            alias = self._alias("PAYEE", m["id"])
            for v in (m["nick"], m["name"]):
                if v not in self.fake and len(v) >= 2:
                    self.fake[v] = alias  # names map to the payee's placeholder; the id is what comes back

    def redact(self, text: str) -> str:
        if not text:
            return text
        # payee lines first, so a payee reads "- PAYEE_1, id PAYEE_1"
        text = _PAYEE_LINE.sub(
            lambda m: f"- {self.fake.get(m['id'], m['id'])}, id {self.fake.get(m['id'], m['id'])}", text
        )
        names = sorted(
            (v for v in self.fake if not _TOKEN.fullmatch(v) and not _UUID.fullmatch(v)), key=len, reverse=True
        )
        for v in names:
            if self.fake[v].startswith("PAYEE_"):
                text = re.sub(r"(?<!\w)" + re.escape(v) + r"(?!\w)", self.fake[v], text, flags=re.I)
        text = _UUID.sub(lambda m: self.fake.get(m.group(0)) or self._alias("ID", m.group(0)), text)
        text = _EMAIL.sub(lambda m: self._alias("EMAIL", m.group(0)), text)
        text = _IBAN.sub(lambda m: self._alias("ACCOUNT", m.group(0)), text)
        text = _DIGITS.sub(
            lambda m: (
                self._alias("ACCOUNT", m.group(0)) if sum(ch.isdigit() for ch in m.group(0)) >= 10 else m.group(0)
            ),
            text,
        )
        return text

    def restore(self, value):
        if isinstance(value, str):
            return _TOKEN.sub(lambda m: self.real.get(m.group(0), m.group(0)), value)
        if isinstance(value, dict):
            return {k: self.restore(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.restore(v) for v in value]
        return value


class Redacting:
    """Wraps a provider so that only pseudonymised text reaches it."""

    def __init__(self, inner):
        self.inner = inner
        self.redactor = Redactor()
        self.name = getattr(inner, "name", type(inner).__name__)

    def complete(self, system: str, messages: list[dict], tools: list[dict]):
        r = self.redactor
        r.learn_payees(system)
        sent = []
        for m in messages:
            m2 = dict(m)
            m2["content"] = r.redact(m.get("content") or "")
            if m.get("tool_calls"):
                m2["tool_calls"] = [
                    {**c, "arguments": {k: r.redact(v) if isinstance(v, str) else v for k, v in c["arguments"].items()}}
                    for c in m["tool_calls"]
                ]
            sent.append(m2)
        turn = self.inner.complete(r.redact(system), sent, tools)
        turn.text = r.restore(turn.text)
        turn.tool_calls = [{**c, "arguments": r.restore(c["arguments"])} for c in turn.tool_calls]
        return turn
