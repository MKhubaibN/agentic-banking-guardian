"""The agent's side of the gateway: hold a key, hold a delegation token, sign each proposed call.

Any agent (the scripted demo now, the LLM agent in FYP-II) talks to the bank only through this:

    agent = AgentClient.http("http://localhost:8000/v1")         # or AgentClient.direct(gateway)
    agent.attach(session)                                        # the token the customer's app issued
    agent.call("transfer", {"beneficiary_id": ..., "amount": 5000}, says="Sending 5,000 to Ammi.")

The private key never leaves this object. The agent has no route to customer turns, confirmations,
approvals or holds.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from guardian.core import tokens
from guardian.core.crypto import KeyPair


class AgentClient:
    def __init__(self, send):
        self.key = KeyPair.generate()
        self._send = send
        self.session: dict | None = None

    @classmethod
    def direct(cls, gateway) -> "AgentClient":
        return cls(gateway.call)

    @classmethod
    def http(cls, base_url: str) -> "AgentClient":
        def send(req: dict) -> dict:
            r = urllib.request.Request(
                base_url.rstrip("/") + "/agent/call",
                data=json.dumps(req).encode(),
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as e:
                return json.load(e)

        return cls(send)

    @property
    def public_key(self) -> bytes:
        return self.key.public

    def attach(self, session: dict) -> None:
        self.session = session

    def call(self, tool: str, args: dict | None = None, *, says: str | None = None) -> dict:
        if self.session is None:
            raise RuntimeError("no session: the customer's app must start one first")
        req = tokens.sign_request(
            self.key, token=self.session["token"], session_id=self.session["session_id"], tool=tool, args=args or {}
        )
        if says:
            req["says"] = says
        return self._send(req)
