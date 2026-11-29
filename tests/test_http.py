"""The gateway over HTTP: the agent channel and the customer's channel are separate (real server, real database)."""

import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest
from conftest import AYESHA, BEN, needs_db

from guardian.core.crypto import KeyPair, b64d, b64e

pytestmark = needs_db
uvicorn = pytest.importorskip("uvicorn")
pytest.importorskip("starlette")


@pytest.fixture
def server(bank):
    from guardian.api.gateway_app import build

    app = build(bank.gw, tick_seconds=0)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


def http(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_full_flow_over_http(server, bank):
    from guardian.agent_client import AgentClient

    st, login = http(server, "POST", "/bank/login", {"user_id": AYESHA})
    assert st == 200
    tok = login["user_token"]
    agent = AgentClient.http(server)
    st, session = http(server, "POST", "/bank/sessions", {"agent_public_key": b64e(agent.public_key)}, tok)
    assert st == 200
    agent.attach(session)
    sid = session["session_id"]
    device = KeyPair.generate()
    st, k = http(server, "POST", "/bank/keys", {"public_key": b64e(device.public)}, tok)
    assert st == 200

    http(server, "POST", f"/bank/sessions/{sid}/turns", {"text": "Send 3,000 to Bilal"}, tok)
    out = agent.call("transfer", {"beneficiary_id": BEN["bilal"], "amount": 3000}, says="Sending to Bilal.")
    assert out["status"] == "PENDING_APPROVAL" and out["rules"] == ["T4", "P3"]

    st, pending = http(server, "GET", "/bank/approvals", token=tok)
    [p] = pending
    sig = b64e(device.sign(b64d(p["message_to_sign"])))
    st, res = http(
        server, "POST", f"/bank/approvals/{p['approval_id']}/approve", {"key_id": k["key_id"], "signature": sig}, tok
    )
    assert st == 200 and res["status"] == "SETTLED"
    st, res = http(
        server, "POST", f"/bank/approvals/{p['approval_id']}/approve", {"key_id": k["key_id"], "signature": sig}, tok
    )
    assert st == 409
    assert http(server, "GET", "/audit/verify")[1]["chain_intact"] is True


def test_customer_routes_need_the_customer_login(server, bank):
    from guardian.agent_client import AgentClient

    agent = AgentClient.http(server)
    session = bank.gw.start_session(AYESHA, agent.public_key)
    sid = session["session_id"]
    # without a login, or with the agent's token as a bearer, nothing on the customer's side opens
    for token in (None, json.dumps(session["token"]), "garbage.1.x"):
        assert http(server, "POST", f"/bank/sessions/{sid}/turns", {"text": "Send 99,000 to Bilal"}, token)[0] == 401
        assert http(server, "GET", "/bank/approvals", token=token)[0] == 401
    # another customer cannot write into Ayesha's conversation
    other = bank.sql("SELECT user_id FROM guardian.users WHERE user_id <> %s LIMIT 1", (AYESHA,))[0]["user_id"]
    tok = http(server, "POST", "/bank/login", {"user_id": other})[1]["user_token"]
    assert http(server, "POST", f"/bank/sessions/{sid}/turns", {"text": "hi"}, tok)[0] == 404
    # malformed agent bodies are refused, not crashed on
    assert http(server, "POST", "/agent/call", [1, 2])[0] == 400
    agent.attach(session)
    assert agent.call("get_balance")["status"] == "DONE"
