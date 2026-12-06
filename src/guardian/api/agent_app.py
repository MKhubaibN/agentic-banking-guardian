"""The agent-facing gateway as its own process (GWY-02).

    uvicorn guardian.api.agent_app:app --port 8100

It serves only POST /agent/call. It connects as guardian_gateway (DATABASE_URL), which cannot act as the
customer, and holds only the issuer's public key (GUARDIAN_ISSUER_PUBLIC or KEY_DIR/issuer.pub): it can
verify delegation tokens but not issue them. The customer-facing app (guardian.api.main, role
guardian_bankapp) issues tokens, handles approvals and holds, and runs the hold scheduler.
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.routing import Route

from guardian.api.gateway_app import _body, _json
from guardian.gateway import Config, Gateway, Refused


def build(gateway: Gateway | None = None) -> Starlette:
    gw = gateway or Gateway(Config(customer_dsn=None))

    async def call(request: Request):
        try:
            return _json(await run_in_threadpool(gw.call, await _body(request)))
        except Refused as e:
            return _json({"error": str(e)}, e.status)

    async def health(request: Request):
        return _json({"status": "ok", "role": "agent-facing gateway"})

    app = Starlette(routes=[Route("/agent/call", call, methods=["POST"]), Route("/health", health)])
    app.state.gateway = gw
    return app


app = build()
