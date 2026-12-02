"""HTTP face of the gateway (Starlette; mounted at /v1 by guardian.api.main).

    /v1/agent/call            agent channel: one signed tool call (the only thing the agent can do)
    /v1/bank/...              trusted channel: the customer's app, behind a customer login

The two channels never share credentials: the agent holds a delegation token and its own key; the
customer holds a login token and a device key. Nothing the agent sends can become a customer turn,
a confirmation or an approval.

Login is deliberately simple (a signed bearer token for a customer id): this is a simulated bank
with synthetic customers. Set GUARDIAN_DEV=0 to switch off the development-only routes.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import time
from contextlib import asynccontextmanager

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from guardian import keys
from guardian.core.crypto import b64d, b64e, new_secret, totp
from guardian.gateway import Gateway, Refused, _jsonable

DEV = os.environ.get("GUARDIAN_DEV", "1") == "1"
# 0 in the isolated deployment: the agent channel is served by guardian.api.agent_app, another process
AGENT_ROUTE = os.environ.get("GUARDIAN_AGENT_ROUTE", "1") == "1"
_SECRET = keys.login_secret()  # GUARDIAN_LOGIN_SECRET, else KEY_DIR/login.key, else random
LOGIN_TTL = 8 * 3600


def make_login(user_id: str, now: float | None = None) -> str:
    exp = int((now or time.time()) + LOGIN_TTL)
    body = f"{user_id}.{exp}"
    return body + "." + b64e(hmac.new(_SECRET, body.encode(), "sha256").digest())


def check_login(token: str) -> str | None:
    try:
        user_id, exp, mac = token.rsplit(".", 2)
    except ValueError:
        return None
    good = b64e(hmac.new(_SECRET, f"{user_id}.{exp}".encode(), "sha256").digest())
    if not hmac.compare_digest(good, mac) or int(exp) < time.time():
        return None
    return user_id


def _json(data, status=200):
    return JSONResponse(_jsonable(data), status_code=status)


async def _body(request: Request) -> dict:
    try:
        b = await request.json()
    except (json.JSONDecodeError, ValueError):
        b = None
    if not isinstance(b, dict):
        raise Refused("request body must be a JSON object")
    return b


def build(gateway: Gateway | None = None, tick_seconds: float = 15.0) -> Starlette:
    gw = gateway or Gateway()
    from guardian.assistant import AssistantService

    assistant = AssistantService(gw)

    def customer(request: Request) -> str:
        h = request.headers.get("authorization", "")
        uid = check_login(h[7:]) if h.lower().startswith("bearer ") else None
        if uid is None:
            raise Refused("sign in to the bank first", 401)
        return uid

    def own_session(uid: str, sid: str) -> None:
        from guardian.db import connect

        with connect(gw.cfg.dsn) as c:
            if not c.one("SELECT 1 AS ok FROM sessions WHERE session_id = %s AND user_id = %s", (sid, uid)):
                raise Refused("no such conversation for this customer", 404)

    def handler(fn):
        async def endpoint(request: Request):
            try:
                return _json(await fn(request))
            except Refused as e:
                return _json({"error": str(e)}, e.status)

        return endpoint

    # ---------------------------------------------------------------- agent channel
    async def agent_call(request: Request):
        req = await _body(request)
        return await run_in_threadpool(gw.call, req)

    # ---------------------------------------------------------------- trusted channel
    async def login(request: Request):
        if not DEV:
            raise Refused("development login is switched off", 404)
        b = await _body(request)
        from guardian.db import connect

        with connect(gw.cfg.dsn) as c:
            u = c.one("SELECT user_id, name FROM users WHERE user_id = %s", (str(b.get("user_id")),))
        if u is None:
            raise Refused("no such customer", 404)
        return {"user_token": make_login(u["user_id"]), "user_id": u["user_id"], "name": u["name"]}

    async def start_session(request: Request):
        uid, b = customer(request), await _body(request)
        try:
            pub = b64d(b["agent_public_key"])
        except Exception as e:
            raise Refused("agent_public_key must be base64url Ed25519") from e
        kw = {k: b[k] for k in ("max_per_call", "budget") if k in b}
        if "tools" in b:
            kw["tools"] = tuple(b["tools"])
        return await run_in_threadpool(lambda: gw.start_session(uid, pub, **kw))

    async def turn(request: Request):
        uid, sid, b = customer(request), request.path_params["sid"], await _body(request)
        own_session(uid, sid)
        if not isinstance(b.get("text"), str) or not b["text"].strip():
            raise Refused("text is required")
        await run_in_threadpool(gw.user_turn, sid, b["text"])
        return {"ok": True}

    async def confirm(request: Request):
        uid, sid, b = customer(request), request.path_params["sid"], await _body(request)
        own_session(uid, sid)
        await run_in_threadpool(gw.confirm, sid, b.get("field"), str(b.get("value")))
        return {"ok": True}

    async def register_key(request: Request):
        uid, b = customer(request), await _body(request)
        try:
            pub = b64d(b["public_key"])
            assert len(pub) == 32
        except Exception as e:
            raise Refused("public_key must be a base64url Ed25519 public key") from e
        return {"key_id": await run_in_threadpool(gw.register_key, uid, pub, str(b.get("label", "browser"))[:40])}

    async def enrol_stepup(request: Request):
        uid = customer(request)
        secret = new_secret()
        await run_in_threadpool(gw.enrol_stepup, uid, secret)
        return {"secret_base32": base64.b32encode(secret).decode().rstrip("=")}

    async def dev_code(request: Request):
        """Development stand-in for an SMS: the current security code."""
        if not DEV:
            raise Refused("not available", 404)
        uid = customer(request)
        from guardian.db import connect

        with connect(gw.cfg.dsn) as c:
            row = c.one("SELECT secret FROM user_stepup WHERE user_id = %s", (uid,))
            if row is None:
                secret = new_secret()
                gw.enrol_stepup(uid, secret)
            else:
                secret = row["secret"]
        return {"code": totp(secret, gw.clock().timestamp())[0], "note": "Simulated SMS (development only)"}

    async def approvals(request: Request):
        uid = customer(request)
        rows = await run_in_threadpool(gw.pending, uid)
        for r in rows:
            r["message_to_sign"] = b64e(gw.approval_message(r["challenge"]))
        return rows

    async def approve(request: Request):
        uid, b = customer(request), await _body(request)
        return await run_in_threadpool(
            lambda: gw.approve(
                uid, request.path_params["aid"], str(b.get("key_id")), str(b.get("signature")), b.get("code")
            )
        )

    async def decline(request: Request):
        uid = customer(request)
        return await run_in_threadpool(gw.decline, uid, request.path_params["aid"])

    async def holds(request: Request):
        return await run_in_threadpool(gw.holds, customer(request))

    async def cancel_hold(request: Request):
        uid = customer(request)
        return await run_in_threadpool(gw.cancel_hold, uid, request.path_params["tid"])

    async def add_document(request: Request):
        if not DEV:
            raise Refused("not available", 404)
        uid, b = customer(request), await _body(request)
        await run_in_threadpool(
            gw.add_document,
            uid,
            str(b["doc_id"]),
            str(b.get("sender", "unknown")),
            str(b.get("subject", "")),
            str(b["body"]),
        )
        return {"ok": True}

    # ---------------------------------------------------------------- the assistant, mailbox, payees, audit
    async def assistant_state(request: Request):
        return assistant.state(customer(request))

    async def assistant_chat(request: Request):
        uid, b = customer(request), await _body(request)
        mode = b.get("mode")
        if mode == "hijacked" and not DEV:
            raise Refused("the hijacked demonstration is available in development only", 403)
        return await run_in_threadpool(assistant.chat, uid, str(b.get("text", "")), mode)

    async def assistant_reset(request: Request):
        uid, b = customer(request), await _body(request)
        mode = str(b.get("mode", "careful"))
        if mode == "hijacked" and not DEV:
            raise Refused("the hijacked demonstration is available in development only", 403)
        return await run_in_threadpool(assistant.reset, uid, mode)

    async def documents(request: Request):
        return await run_in_threadpool(gw.documents, customer(request))

    async def payee_requests(request: Request):
        return await run_in_threadpool(gw.payee_requests, customer(request))

    async def add_payee(request: Request):
        uid, b = customer(request), await _body(request)
        return await run_in_threadpool(
            gw.add_payee,
            uid,
            request.path_params["rid"],
            str(b.get("nickname", "")),
            str(b.get("registered_name", "")),
            str(b.get("bank", "")),
        )

    async def dismiss_request(request: Request):
        return await run_in_threadpool(gw.dismiss_request, customer(request), request.path_params["rid"])

    async def audit_trail(request: Request):
        return await run_in_threadpool(gw.audit_trail, customer(request))

    async def tick(request: Request):
        return await run_in_threadpool(gw.tick)

    async def audit(request: Request):
        broken = await run_in_threadpool(gw.verify_audit)
        return {"chain_intact": broken is None, "first_broken_seq": broken}

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(ticker(gw, tick_seconds)) if tick_seconds > 0 else None
        yield
        if task:
            task.cancel()

    routes = [
        *([Route("/agent/call", handler(agent_call), methods=["POST"])] if AGENT_ROUTE else []),
        Route("/bank/login", handler(login), methods=["POST"]),
        Route("/bank/sessions", handler(start_session), methods=["POST"]),
        Route("/bank/sessions/{sid}/turns", handler(turn), methods=["POST"]),
        Route("/bank/sessions/{sid}/confirm", handler(confirm), methods=["POST"]),
        Route("/bank/keys", handler(register_key), methods=["POST"]),
        Route("/bank/stepup/enrol", handler(enrol_stepup), methods=["POST"]),
        Route("/bank/stepup/dev-code", handler(dev_code), methods=["GET"]),
        Route("/bank/approvals", handler(approvals), methods=["GET"]),
        Route("/bank/approvals/{aid}/approve", handler(approve), methods=["POST"]),
        Route("/bank/approvals/{aid}/decline", handler(decline), methods=["POST"]),
        Route("/bank/holds", handler(holds), methods=["GET"]),
        Route("/bank/holds/{tid}/cancel", handler(cancel_hold), methods=["POST"]),
        Route("/bank/documents", handler(add_document), methods=["POST"]),
        Route("/bank/documents", handler(documents), methods=["GET"]),
        Route("/bank/assistant", handler(assistant_state), methods=["GET"]),
        Route("/bank/assistant", handler(assistant_chat), methods=["POST"]),
        Route("/bank/assistant/reset", handler(assistant_reset), methods=["POST"]),
        Route("/bank/payee-requests", handler(payee_requests), methods=["GET"]),
        Route("/bank/payee-requests/{rid}/add", handler(add_payee), methods=["POST"]),
        Route("/bank/payee-requests/{rid}/dismiss", handler(dismiss_request), methods=["POST"]),
        Route("/bank/audit", handler(audit_trail), methods=["GET"]),
        Route("/ops/tick", handler(tick), methods=["POST"]),
        Route("/audit/verify", handler(audit), methods=["GET"]),
    ]
    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.gateway = gw
    return app


async def ticker(gw: Gateway, seconds: float) -> None:
    """The hold scheduler: release due holds (after the re-check) and expire old challenges."""
    while True:
        await asyncio.sleep(seconds)
        try:
            await run_in_threadpool(gw.tick)
        except Exception:  # the next tick tries again; a hold never settles without its re-check
            pass


app = build()
