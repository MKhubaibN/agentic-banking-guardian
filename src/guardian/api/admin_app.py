"""HTTP face of the administrator (ADM-01), mounted at /v1/admin by guardian.api.main.

Every route except /login needs ``Authorization: Bearer <admin token>``. Write actions take a JSON body
with a ``reason`` (kept in the audit log) and, for critical actions, ``code`` (the authenticator code).
"""

from __future__ import annotations

import json
import os

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from guardian.admin import AdminError, AdminService, StepUpFailed, _jsonable

DEV = os.environ.get("GUARDIAN_DEV", "1") == "1"


def _json(data, status=200):
    return JSONResponse(_jsonable(data), status_code=status, headers={"Cache-Control": "no-store"})


async def _body(request: Request) -> dict:
    try:
        b = await request.json()
    except (json.JSONDecodeError, ValueError):
        b = None
    if not isinstance(b, dict):
        raise AdminError("request body must be a JSON object")
    return b


def _client(request: Request) -> str:
    host = request.client.host if request.client else "?"
    return f"{host} {request.headers.get('user-agent', '')[:80]}".strip()


def build(service: AdminService | None = None) -> Starlette:
    svc = service or AdminService(dev=DEV)

    def token(request: Request) -> str | None:
        h = request.headers.get("authorization", "")
        return h[7:] if h.lower().startswith("bearer ") else None

    def route(fn, *, temporary_ok: bool = False, public: bool = False):
        async def endpoint(request: Request):
            ctx = None
            try:
                if not public:
                    touch = request.headers.get("x-admin-background") != "1"  # background refreshes are not activity
                    ctx = await run_in_threadpool(
                        lambda: svc.authenticate(token(request), allow_temporary=temporary_ok, touch=touch)
                    )
                res = await fn(request, ctx)
                return res if isinstance(res, Response) else _json(res)
            except StepUpFailed as e:  # accounting: the refused attempt is kept, the action is not
                actor, action = svc._actor(ctx), e.action
                await run_in_threadpool(lambda: svc._record("step_up_failed", actor=actor, action=action))
                return _json({"error": str(e), "step_up": True}, e.status)
            except AdminError as e:
                return _json({"error": str(e), **({"step_up": True} if e.status == 428 else {})}, e.status)

        return endpoint

    async def login(request, _):
        b = await _body(request)
        return await run_in_threadpool(
            svc.login, str(b.get("username", "")), str(b.get("password", "")), _client(request)
        )

    async def logout(request, ctx):
        return await run_in_threadpool(svc.logout, ctx)

    async def me(request, ctx):
        return await run_in_threadpool(svc.me, ctx)

    async def password(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(svc.change_password, ctx, str(b.get("current", "")), str(b.get("new", "")))

    async def mfa_enrol(request, ctx):
        return await run_in_threadpool(svc.mfa_enrol, ctx)

    async def mfa_confirm(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(svc.mfa_confirm, ctx, str(b.get("code", "")))

    async def mfa_dev_code(request, ctx):
        return await run_in_threadpool(svc.mfa_dev_code, ctx)

    async def end_session(request, ctx):
        return await run_in_threadpool(svc.end_session, ctx, request.path_params["sid"])

    async def overview(request, ctx):
        return await run_in_threadpool(svc.overview)

    async def customers(request, ctx):
        return await run_in_threadpool(svc.customers, request.query_params.get("q", ""))

    async def customer(request, ctx):
        return await run_in_threadpool(svc.customer, request.path_params["uid"])

    async def customer_status(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(
            svc.set_customer_status,
            ctx,
            request.path_params["uid"],
            str(b.get("status")),
            b.get("reason"),
            b.get("code"),
        )

    async def policy(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(
            svc.set_policy, ctx, request.path_params["uid"], b.get("changes") or {}, b.get("reason"), b.get("code")
        )

    async def account_status(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(
            svc.set_account_status,
            ctx,
            request.path_params["aid"],
            str(b.get("status")),
            b.get("reason"),
            b.get("code"),
        )

    async def payee_frozen(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(
            svc.set_payee_frozen, ctx, request.path_params["bid"], bool(b.get("frozen")), b.get("reason"), b.get("code")
        )

    async def payments(request, ctx):
        return await run_in_threadpool(svc.payments, request.query_params.get("state", "open"))

    async def cancel_payment(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(svc.cancel_payment, ctx, request.path_params["tid"], b.get("reason"))

    async def agents(request, ctx):
        return await run_in_threadpool(svc.agents)

    async def revoke_agent(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(svc.revoke_agent, ctx, request.path_params["gid"], b.get("reason"))

    async def agent_mode(request, ctx):
        b = await _body(request)
        return await run_in_threadpool(svc.set_agent_mode, ctx, str(b.get("mode")), b.get("reason"), b.get("code"))

    async def audit(request, ctx):
        q = request.query_params
        return await run_in_threadpool(svc.audit, q.get("scope") == "admin", int(q.get("limit", "100") or 100))

    async def audit_csv(request, ctx):
        text = await run_in_threadpool(svc.audit_export, ctx, request.query_params.get("scope") == "admin")
        return Response(
            text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="guardian-audit-log.csv"',
                "Cache-Control": "no-store",
            },
        )

    routes = [
        Route("/login", route(login, public=True), methods=["POST"]),
        Route("/logout", route(logout, temporary_ok=True), methods=["POST"]),
        Route("/me", route(me, temporary_ok=True), methods=["GET"]),
        Route("/password", route(password, temporary_ok=True), methods=["POST"]),
        Route("/mfa/enrol", route(mfa_enrol), methods=["POST"]),
        Route("/mfa/confirm", route(mfa_confirm), methods=["POST"]),
        Route("/mfa/dev-code", route(mfa_dev_code), methods=["GET"]),
        Route("/sessions/{sid}/end", route(end_session), methods=["POST"]),
        Route("/overview", route(overview), methods=["GET"]),
        Route("/customers", route(customers), methods=["GET"]),
        Route("/customers/{uid}", route(customer), methods=["GET"]),
        Route("/customers/{uid}/status", route(customer_status), methods=["POST"]),
        Route("/customers/{uid}/policy", route(policy), methods=["POST"]),
        Route("/accounts/{aid}/status", route(account_status), methods=["POST"]),
        Route("/payees/{bid}/frozen", route(payee_frozen), methods=["POST"]),
        Route("/payments", route(payments), methods=["GET"]),
        Route("/audit.csv", route(audit_csv), methods=["GET"]),
        Route("/payments/{tid}/cancel", route(cancel_payment), methods=["POST"]),
        Route("/agents", route(agents), methods=["GET"]),
        Route("/agents/{gid}/revoke", route(revoke_agent), methods=["POST"]),
        Route("/agent-mode", route(agent_mode), methods=["POST"]),
        Route("/audit", route(audit), methods=["GET"]),
    ]
    app = Starlette(routes=routes)
    app.state.admin = svc
    return app


app = build()
