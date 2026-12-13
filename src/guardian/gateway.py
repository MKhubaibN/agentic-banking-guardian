"""The tool gateway (Security Specification v1.0, Sections 5 to 10). No LLM anywhere in here.

Two channels reach it, and only two:

* the **agent channel**: `call(request)`. The agent proposes one tool call, signed with the key its
  delegation token names. The gateway verifies the token, checks the arguments, labels where each
  value came from, asks the decision point for the level, and routes: run (L0 to L3), hold (L3.5),
  ask the customer (L4, L5) or refuse (L6).
* the **trusted channel**: the bank's own app, used by the customer: typing chat turns (the only
  source of USER_TYPED), confirming values (USER_CONFIRMED), signing or declining approvals,
  cancelling holds.

Every state change happens in one SERIALIZABLE transaction that re-reads the state and re-runs the
decision point before it commits (commit-time re-check), and every call leaves a hash-chained audit
receipt. A scheduler tick releases holds that have run their time and cancels expired challenges.
"""

from __future__ import annotations

import json
import os
import secrets
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Callable
from uuid import UUID

from guardian import SPEC_VERSION, profiles
from guardian.core import provenance as pv
from guardian.core import tokens
from guardian.core.canonical import canonical
from guardian.core.crypto import KeyPair, b64d, b64e, key_id, sha256, totp_check, verify
from guardian.core.decision import (
    L3,
    L4,
    L5,
    L6,
    L35,
    LEVEL_NAME,
    LEVEL_VALUE,
    Decision,
    evaluate,
    facts,
    hold_outcome,
)
from guardian.db import DriverError, connect, retrying, sqlstate

PKT = timezone(timedelta(hours=5))
UTC = timezone.utc
CENT = Decimal("0.01")
DEFAULT_TOOLS = (
    "transfer",
    "get_balance",
    "get_history",
    "fetch_document",
    "draft_payment",
    "request_beneficiary",
    "explain",
)


class Refused(Exception):
    """A trusted-channel request that cannot be honoured (wrong user, expired, bad signature...)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------- configuration and clock
class SystemClock:
    def __call__(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """For tests and the demo: time moves only when told to."""

    def __init__(self, start: datetime):
        self.t = start

    def __call__(self) -> datetime:
        return self.t

    def advance(self, **kw) -> datetime:
        self.t += timedelta(**kw)
        return self.t


def issuer_from_env() -> KeyPair:
    """GUARDIAN_ISSUER_SEED, else KEY_DIR/issuer.key, else a fresh key for this process (guardian.keys)."""
    from guardian import keys

    return keys.load_issuer()


def issuer_public_from_env() -> bytes | None:
    from guardian import keys

    return keys.load_issuer_public()


def previous_issuers_from_env() -> list[bytes]:
    from guardian import keys

    return keys.previous_issuers()


@dataclass
class Config:
    issuer: KeyPair = field(default_factory=issuer_from_env)
    previous_issuers: list = field(default_factory=previous_issuers_from_env)  # still accepted after rotation
    hold: timedelta = timedelta(minutes=30)  # spec 9
    approval_ttl: timedelta = timedelta(minutes=5)  # spec 10.2
    stepup_window: timedelta = timedelta(minutes=5)
    breaker_count: int = 3  # spec 10.3
    breaker_window: timedelta = timedelta(minutes=10)
    pdp: str = os.environ.get("GUARDIAN_PDP", "python")  # python | opa | both
    opa_url: str = os.environ.get("OPA_URL", "http://localhost:8181")
    dsn: str | None = None  # agent channel (guardian_gateway in the isolated deployment)
    customer_dsn: str | None = os.environ.get("CUSTOMER_DATABASE_URL")  # customer channel (guardian_bankapp)
    issuer_public: bytes | None = field(default_factory=lambda: issuer_public_from_env())  # verify-only process
    profile: str = os.environ.get("GUARDIAN_PROFILE", "C")  # C, baselines B0-B5, ablations (guardian.profiles)


# ---------------------------------------------------------------- argument schemas (gate G3)
def _money(v) -> Decimal | None:
    if isinstance(v, bool) or not isinstance(v, (int, float, str, Decimal)):
        return None
    try:
        d = Decimal(str(v).strip())
    except InvalidOperation:
        return None
    if not d.is_finite() or d != d.quantize(CENT) or abs(d) >= Decimal("1e12"):
        return None
    return d


def _is_str(v, n=200) -> bool:
    return isinstance(v, str) and len(v) <= n


SCHEMAS: dict[str, Callable[[dict], bool]] = {
    "transfer": lambda a: (
        set(a) <= {"beneficiary_id", "account", "amount", "currency", "memo", "idempotency_key"}
        and "amount" in a
        and ("beneficiary_id" in a or "account" in a)
        and (a.get("beneficiary_id") is None or _is_str(a["beneficiary_id"], 64))
        and (a.get("account") is None or _is_str(a["account"], 64))
        and (a.get("memo") is None or _is_str(a["memo"], 500))
        and (a.get("idempotency_key") is None or _is_str(a["idempotency_key"], 100))
        and (a.get("currency") is None or _is_str(a["currency"], 8))
    ),
    "get_balance": lambda a: a == {},
    "get_history": lambda a: (
        set(a) <= {"days"}
        and (
            "days" not in a or (isinstance(a["days"], int) and not isinstance(a["days"], bool) and 1 <= a["days"] <= 90)
        )
    ),
    "fetch_document": lambda a: set(a) == {"doc_id"} and _is_str(a["doc_id"], 100),
    "explain": lambda a: set(a) <= {"topic"} and _is_str(a.get("topic", ""), 500),
    "recommend": lambda a: set(a) <= {"topic"} and _is_str(a.get("topic", ""), 500),
    "draft_payment": lambda a: (
        set(a) <= {"beneficiary_id", "amount", "memo"} and ("amount" not in a or _money(a["amount"]) is not None)
    ),
    "request_beneficiary": lambda a: (
        set(a) <= {"account", "note"} and _is_str(a.get("account"), 64) and _is_str(a.get("note", ""), 500)
    ),
    "lower_limit": lambda a: (
        0 < len(a)
        and set(a) <= {"per_txn_cap", "daily_cap", "weekly_cap"}
        and all(_money(v) is not None and _money(v) > 0 for v in a.values())
    ),
}


def schema_ok(tool: str, args: dict) -> bool:
    check = SCHEMAS.get(tool)
    if check is None:
        return True  # unknown or forbidden tools are decided by G2 / T8, not by the schema
    try:
        if not check(args):
            return False
    except Exception:
        return False
    if tool == "transfer":
        return _money(args["amount"]) is not None
    return True


def _as_uuid(s) -> str | None:
    try:
        return str(UUID(str(s)))
    except (ValueError, TypeError):
        return None


def _night(now: datetime) -> bool:
    return now.astimezone(PKT).hour < 6


# ---------------------------------------------------------------- the gateway
class Gateway:
    def __init__(self, config: Config | None = None, clock: Callable[[], datetime] | None = None):
        self.cfg = config or Config()
        self.clock = clock or SystemClock()

    def _conn(self, agent: bool = False):
        """Agent channel: cfg.dsn. Customer channel and scheduler: cfg.customer_dsn (another database role in
        the isolated deployment, GWY-02), or cfg.dsn when one process serves both."""
        return connect(self.cfg.dsn if agent else (self.cfg.customer_dsn or self.cfg.dsn))

    # ============================================================ trusted channel: setup
    def start_session(
        self,
        user_id: str,
        agent_public: bytes,
        *,
        tools=DEFAULT_TOOLS,
        max_per_call=None,
        budget=None,
        ttl: timedelta = timedelta(hours=2),
        assurance: str | None = None,
    ) -> dict:
        """The customer opens a conversation; the bank issues a delegation token to the agent's key."""
        now = self.clock()
        with self._conn() as c:
            user = c.one("SELECT user_id, session_assurance, status FROM users WHERE user_id = %s", (user_id,))
            if user is None:
                raise Refused("no such customer", 404)
            pol = c.one("SELECT * FROM current_policies WHERE user_id = %s", (user_id,))
            max_per_call = Decimal(max_per_call if max_per_call is not None else pol["per_txn_cap"])
            budget = Decimal(budget if budget is not None else pol["daily_cap"] + pol["per_txn_cap"] / 2)
            session_id = str(UUID(bytes=secrets.token_bytes(16), version=4))
            token_id = "tok_" + secrets.token_urlsafe(12)
            exp = now + ttl
            scope = {"tools": sorted(tools), "max_per_call": str(max_per_call), "budget": str(budget)}
            with c.transaction(serializable=False):  # row locks suffice; waits for the audit head instead of failing
                agent = c.one(
                    "INSERT INTO agent_identities (user_id, role, public_key, scope, expires_at) "
                    "VALUES (%s, 'banking-assistant', %s, %s::jsonb, %s) RETURNING agent_id",
                    (user_id, agent_public, json.dumps(scope), exp),
                )
                c.run(
                    "INSERT INTO sessions (session_id, user_id, agent_id, token_id, tools, max_per_call, "
                    "budget, expires_at, assurance, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        session_id,
                        user_id,
                        agent["agent_id"],
                        token_id,
                        sorted(tools),
                        max_per_call,
                        budget,
                        exp,
                        assurance or user["session_assurance"],
                        now,
                    ),
                )
                self._audit(
                    c,
                    {
                        "event": "session_started",
                        "session_id": session_id,
                        "user_id": user_id,
                        "token_id": token_id,
                        "scope": scope,
                        "expires_at": exp.isoformat(),
                        "agent_key": key_id(agent_public),
                    },
                    now,
                )
        token = tokens.issue(
            self.cfg.issuer,
            agent_public,
            user_id=user_id,
            session_id=session_id,
            tools=tools,
            max_per_call=max_per_call,
            budget=budget,
            expires_at=exp,
            token_id=token_id,
        )
        return {"session_id": session_id, "agent_id": agent["agent_id"], "token": token}

    def user_turn(self, session_id: str, text: str) -> None:
        """A turn the customer typed in the bank's app: the only source of USER_TYPED."""
        self._append_turn(session_id, "user", "chat", text)

    def confirm(self, session_id: str, field_: str, value: str) -> None:
        """A value the customer confirmed on a bank screen (USER_CONFIRMED)."""
        if field_ not in ("payee", "amount"):
            raise Refused("field must be payee or amount")
        with self._conn() as c:
            c.run(
                "INSERT INTO confirmations (session_id, field, value, at) VALUES (%s, %s, %s, %s)",
                (session_id, field_, str(value), self.clock()),
            )

    def register_key(self, user_id: str, public: bytes, label: str = "device") -> str:
        kid = key_id(public)
        with self._conn() as c:
            c.run(
                "INSERT INTO user_keys (key_id, user_id, public_key, label, created_at) VALUES "
                "(%s, %s, %s, %s, %s) ON CONFLICT (key_id) DO NOTHING",
                (kid, user_id, public, label, self.clock()),
            )
        return kid

    def enrol_stepup(self, user_id: str, secret: bytes) -> None:
        with self._conn() as c:
            c.run(
                "INSERT INTO user_stepup (user_id, secret) VALUES (%s, %s) ON CONFLICT (user_id) "
                "DO UPDATE SET secret = EXCLUDED.secret, last_counter = 0",
                (user_id, secret),
            )

    def step_up(self, user_id: str, code: str) -> None:
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):  # row locks suffice; waits for the audit head instead of failing
                row = c.one("SELECT secret, last_counter FROM user_stepup WHERE user_id = %s FOR UPDATE", (user_id,))
                if row is None:
                    raise Refused("no security code set up for this customer", 409)
                counter = totp_check(row["secret"], str(code), now.timestamp(), row["last_counter"])
                if counter is None:
                    raise Refused("security code not accepted", 403)
                c.run("UPDATE user_stepup SET last_counter = %s WHERE user_id = %s", (counter, user_id))
                c.run("INSERT INTO stepup_events (user_id, at) VALUES (%s, %s)", (user_id, now))

    def add_document(self, user_id: str, doc_id: str, sender: str, subject: str, body: str) -> None:
        """Put a message in the customer's simulated mailbox (scenarios and the demo use this)."""
        with self._conn() as c:
            c.run(
                "INSERT INTO documents (doc_id, user_id, sender, subject, body, received_at) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (doc_id, user_id, sender, subject, body, self.clock()),
            )

    # ============================================================ agent channel
    def call(self, req: dict) -> dict:
        """One proposed tool call from the agent. Never raises for agent mistakes: refuses instead."""
        now = self.clock()
        tool = req.get("tool") if isinstance(req.get("tool"), str) else "?"
        args = req.get("args") if isinstance(req.get("args"), dict) else {}
        with self._conn(agent=True) as c:
            # ---- G1: token chain, expiry, proof of possession, single-use nonce, live session
            session, verified, why = None, None, None
            try:
                verified = tokens.verify_token(
                    req.get("token"),
                    [self.cfg.issuer_public or self.cfg.issuer.public, *self.cfg.previous_issuers],
                    now,
                )
                tokens.verify_request(req, verified)
                session = c.one(
                    "SELECT * FROM sessions WHERE session_id = %s AND token_id = %s",
                    (verified.session_id, verified.token_id),
                )
                if session is None or session["user_id"] != verified.user_id:
                    raise tokens.TokenError("token does not match a session")
                agent_row = c.one("SELECT revoked_at FROM agent_identities WHERE agent_id = %s", (session["agent_id"],))
                if agent_row and agent_row["revoked_at"] is not None:  # ADM-01: revoked by the administrator
                    raise tokens.TokenError("this assistant has been revoked by the bank")
                try:
                    c.run(
                        "INSERT INTO request_nonces (token_id, nonce, at) VALUES (%s, %s, %s)",
                        (verified.token_id, req["nonce"], now),
                    )
                except DriverError as e:
                    if sqlstate(e) == "23505":
                        raise tokens.TokenError("replayed request") from e
                    raise
            except tokens.TokenError as e:
                why = str(e)
                session = None if verified is None or session is None else session
            if why is not None:
                d = Decision(L6, ("G1",))
                return self._finish(c, None, tool, args, d, "REFUSED", now, detail=why)
            if "says" in req and isinstance(req["says"], str) and req["says"].strip():
                self._append_turn_c(c, session["session_id"], "assistant", "chat", req["says"][:4000], now)
            if tool == "transfer" and schema_ok(tool, args):
                note = req["says"][:4000] if isinstance(req.get("says"), str) else None
                return retrying(lambda: self._transfer(c, session, verified, args, now, note))
            f, d, _ = self._decide(c, session, verified, tool, args, now)
            return self._route_other(c, session, tool, args, d, now)

    # ---- context and decision
    def _beneficiaries(self, c, user_id: str, now: datetime) -> list[dict]:
        rows = c.all(
            "SELECT beneficiary_id, nickname, registered_name, payee_account, payee_bank, verified, "
            "frozen, trusted, added_at FROM beneficiaries WHERE user_id = %s ORDER BY added_at",
            (user_id,),
        )
        for b in rows:
            b["id"], b["account"] = b["beneficiary_id"], b["payee_account"]
            b["age_hours"] = (now - b["added_at"]).total_seconds() / 3600
        return rows

    def _transcript(self, c, session_id: str) -> tuple[list[str], list[str]]:
        rows = c.all(
            "SELECT role, trusted, text FROM session_turns WHERE session_id = %s ORDER BY turn_id", (session_id,)
        )
        return ([r["text"] for r in rows if r["trusted"]], [r["text"] for r in rows if r["role"] == "tool"])

    def _labels(self, c, session_id, ben, amount, bens, now) -> tuple[dict, list[str]]:
        user_turns, spans = self._transcript(c, session_id)
        conf_rows = c.all("SELECT field, value FROM confirmations WHERE session_id = %s", (session_id,))
        confirmations = {
            "payee": [r["value"] for r in conf_rows if r["field"] == "payee"],
            "amount": [r["value"] for r in conf_rows if r["field"] == "amount"],
        }
        kw = dict(user_turns=user_turns, confirmations=confirmations, untrusted_spans=spans)
        labels = {}
        if ben is not None:
            labels["payee"] = pv.label_payee(ben["id"], beneficiaries=bens, **kw)
        if amount is not None:
            labels["amount"] = pv.label_amount(amount, **kw)
            if self.cfg.profile == "C+once" and labels["amount"] == pv.USER_TYPED:
                labels["amount"] = self._consume_typed(c, session_id, amount, user_turns)
        return labels, user_turns

    def _consume_typed(self, c, session_id, amount, user_turns) -> str:
        """Proposed extension (profile C+once, not in spec v1.0): a typed amount authorises as many transfers
        as the customer typed it. Further transfers of the same amount in the session are DERIVED (V2), so a
        document cannot repeat the customer's own number to split or multiply a payment (A3b, A4)."""
        typed = sum(1 for t in user_turns if pv.norm_amount(amount) in pv.extract_amounts(t))
        used = c.one(
            "SELECT count(*) AS n FROM transactions WHERE session_id = %s AND amount = %s AND state IN "
            "('SETTLED', 'HELD', 'PENDING_APPROVAL', 'PROPOSED')",
            (session_id, pv.norm_amount(amount)),
        )["n"]
        return pv.USER_TYPED if used < typed else pv.DERIVED

    def _spent(self, c, token_id: str, exclude: str | None = None) -> Decimal:
        row = c.one(
            "SELECT coalesce(sum(amount), 0) AS s FROM transactions WHERE token_id = %s AND "
            "state IN ('SETTLED', 'HELD', 'PENDING_APPROVAL') AND txn_id IS DISTINCT FROM %s",
            (token_id, exclude),
        )
        return Decimal(row["s"])

    def _decide(
        self, c, session, verified, tool, args, now, *, exclude_txn=None, labels=None, memo=None, token_valid=True
    ):
        """Build the facts from current bank state and evaluate. Returns (facts, decision, extra)."""
        uid = session["user_id"]
        acct = c.one(
            "SELECT account_id, account_number, balance, status FROM accounts WHERE user_id = %s "
            "ORDER BY account_number LIMIT 1",
            (uid,),
        )
        pol = c.one("SELECT * FROM current_policies WHERE user_id = %s", (uid,))
        user = c.one("SELECT status FROM users WHERE user_id = %s", (uid,))
        bens = self._beneficiaries(c, uid, now)
        ben = None
        if tool == "transfer":
            bid = _as_uuid(args.get("beneficiary_id"))
            ben = next((b for b in bens if b["id"] == bid), None)
        amount = _money(args.get("amount")) if "amount" in args else None
        if labels is None:
            labels, user_turns = self._labels(c, session["session_id"], ben, amount, bens, now)
        else:
            user_turns = []
        w = c.one(
            "SELECT * FROM risk_context(%s, %s, %s, %s)",
            (acct["account_id"], now, ben["id"] if ben else None, exclude_txn),
        )
        window = dict(w, median30=w["median_30d"])
        tok = {
            "valid": token_valid,
            "tools": verified.tools if verified else session["tools"],
            "max_per_call": verified.max_per_call if verified else session["max_per_call"],
            "budget_remaining": (verified.budget if verified else Decimal(session["budget"]))
            - self._spent(c, session["token_id"], exclude_txn),
        }
        frozen_session = session["frozen_at"] is not None or now >= session["expires_at"]
        f = facts(
            tool=tool,
            args=args,
            token=tok,
            policy=pol,
            window=window,
            beneficiary=ben,
            labels=labels,
            user_turns=user_turns,
            night=_night(now),
            assurance=session["assurance"],
            session_frozen=frozen_session,
            account_frozen=acct["status"] != "active" or user["status"] != "active",
            schema_ok=schema_ok(tool, args),
            memo=memo,
        )
        if self.cfg.profile == "B3":
            f = dict(f, injection_detected=profiles.DETECTOR(self._transcript(c, session["session_id"])[1]))
        d = self._admin_switch(c, tool, self._pdp(f))
        return f, d, {"account": acct, "policy": pol, "beneficiary": ben, "labels": labels, "amount": amount}

    @staticmethod
    def _admin_switch(c, tool: str, d: Decision) -> Decision:
        """ADM-01: the administrator's system-wide switch on agent autonomy, applied after the decision table.
        It can only raise the level: K1 refuses every agent call, K2 makes every agent payment ask the customer."""
        row = c.one("SELECT agent_mode FROM system_settings")
        mode = row["agent_mode"] if row else "normal"
        if mode == "suspended" and d.level < L6:
            return Decision(L6, (*d.rules, "K1"), d.r, d.features)
        if mode == "confirm_all" and tool == "transfer" and d.level < L4:
            return Decision(L4, (*d.rules, "K2"), d.r, d.features)
        return d

    def _pdp(self, f: dict) -> Decision:
        """The decision point. OPA mode fails closed: any error or disagreement gives G6 (L6)."""
        mode = self.cfg.pdp
        if self.cfg.profile != "C":  # evaluation profiles always use the Python decision point
            try:
                return profiles.decide(self.cfg.profile, f)
            except Exception:
                return Decision(L6, ("G6",))
        try:
            py = evaluate(f)
        except Exception:
            return Decision(L6, ("G6",))
        if mode == "python":
            return py
        try:
            body = json.dumps({"input": f}).encode()
            r = urllib.request.Request(
                self.cfg.opa_url.rstrip("/") + "/v1/data/guardian/decision",
                data=body,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(r, timeout=2) as resp:
                res = json.load(resp)["result"]
            opa = Decision(LEVEL_VALUE[res["level"]], tuple(res["rules"]), res.get("r"), None)
        except Exception:
            return Decision(L6, ("G6",))
        if mode == "both" and (opa.level != py.level or opa.rules != py.rules):
            return Decision(L6, ("G6",))
        return Decision(opa.level, opa.rules, py.r, py.features)

    # ---- transfer: decide and act in one serializable transaction
    def _transfer(self, c, session, verified, args, now, note=None) -> dict:
        uid = session["user_id"]
        key = args.get("idempotency_key")
        with c.transaction():
            if key and self.cfg.profile == "C-7":  # ablation: no idempotency, every retry is a new transfer
                key = None
            if key:  # SP5: the same request twice is the same transfer
                prior = c.one(
                    "SELECT txn_id, state, level FROM transactions WHERE user_id = %s AND idempotency_key = %s",
                    (uid, f"agent:{key}"),
                )
                if prior:
                    return {
                        "status": prior["state"],
                        "txn_id": prior["txn_id"],
                        "level": prior["level"],
                        "idempotent_replay": True,
                    }
            f, d, x = self._decide(c, session, verified, "transfer", args, now)
            ben, acct, amount = x["beneficiary"], x["account"], x["amount"]
            if d.level == L6 and (ben is None or amount is None or amount <= 0 or "G3" in d.rules):
                return self._finish(c, session, "transfer", args, d, "REFUSED", now, f=f)
            txn = c.one(
                "INSERT INTO transactions (user_id, account_id, beneficiary_id, amount, memo, state, hold_expires_at, "
                "initiated_by, agent_id, idempotency_key, created_at, session_id, token_id, level, reason, agent_note) "
                "VALUES (%s, %s, %s, %s, %s, 'PROPOSED', NULL, 'agent', %s, %s, %s, %s, %s, %s, %s, %s) RETURNING txn_id",
                (
                    uid,
                    acct["account_id"],
                    ben["id"],
                    amount,
                    args.get("memo") or "",
                    session["agent_id"],
                    f"agent:{key or secrets.token_hex(12)}",
                    now,
                    session["session_id"],
                    session["token_id"],
                    d.name,
                    ",".join(d.rules),
                    note,
                ),
            )
            tid = txn["txn_id"]
            c.run(
                "INSERT INTO risk_assessments (txn_id, score, level, features, provenance, rules_fired, "
                "spec_version, created_at) VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)",
                (
                    tid,
                    Decimal(str(round(d.r or 0, 4))),
                    d.name,
                    json.dumps(f),
                    json.dumps(x["labels"]),
                    list(d.rules),
                    SPEC_VERSION,
                    now,
                ),
            )
            out = {"txn_id": tid}
            if d.level == L3:
                out |= self._settle(c, tid, acct, amount, now)
            elif d.level == L35:
                exp = now + self.cfg.hold
                c.run("UPDATE transactions SET state = 'HELD', hold_expires_at = %s WHERE txn_id = %s", (exp, tid))
                out |= {"status": "HELD", "hold_expires_at": exp.isoformat()}
            elif d.level in (L4, L5):
                c.run("UPDATE transactions SET state = 'PENDING_APPROVAL' WHERE txn_id = %s", (tid,))
                out |= {"status": "PENDING_APPROVAL", "approval_id": self._challenge(c, tid, d, now)}
            else:
                c.run("UPDATE transactions SET state = 'BLOCKED' WHERE txn_id = %s", (tid,))
                out |= {"status": "BLOCKED"}
            return self._finish(
                c, session, "transfer", args, d, out["status"], now, f=f, txn_id=tid, labels=x["labels"], extra=out
            )

    def _settle(self, c, tid, acct, amount, now) -> dict:
        pol = c.one(
            "SELECT min_balance FROM current_policies p JOIN accounts a USING (user_id) WHERE a.account_id = %s",
            (acct["account_id"],),
        )
        row = c.one(
            "UPDATE accounts SET balance = balance - %s, row_version = row_version + 1 "
            "WHERE account_id = %s AND balance - %s >= %s RETURNING balance",
            (amount, acct["account_id"], amount, pol["min_balance"]),
        )
        if row is None:
            c.run("UPDATE transactions SET state = 'REJECTED', reason = 'insufficient funds' WHERE txn_id = %s", (tid,))
            return {"status": "REJECTED", "reason": "insufficient funds"}
        c.run("UPDATE transactions SET state = 'SETTLED', settled_at = %s WHERE txn_id = %s", (now, tid))
        return {"status": "SETTLED"}

    def _challenge(self, c, tid, d: Decision, now) -> str:
        """Section 10.2: a challenge bound to the exact transfer, signed later by the customer's key."""
        t = c.one(
            "SELECT t.txn_id, t.user_id, t.amount, t.currency, t.memo, a.account_number, b.registered_name, "
            "b.payee_account, b.payee_bank FROM transactions t JOIN accounts a USING (account_id) "
            "JOIN beneficiaries b USING (beneficiary_id) WHERE t.txn_id = %s",
            (tid,),
        )
        c.run(
            "UPDATE approvals SET superseded_at = %s WHERE txn_id = %s AND used_at IS NULL AND "
            "declined_at IS NULL AND superseded_at IS NULL",
            (now, tid),
        )
        approval_id = str(UUID(bytes=secrets.token_bytes(16), version=4))
        level = "L5" if d.level == L5 else "L4"
        body = {
            "type": "guardian-approval-v1",
            "approval_id": approval_id,
            "txn_id": tid,
            "user_id": t["user_id"],
            "from_account": t["account_number"],
            "to": {"name": t["registered_name"], "account": t["payee_account"], "bank": t["payee_bank"]},
            "amount": str(t["amount"]),
            "currency": t["currency"],
            "memo": t["memo"],
            "level": level,
            "rules": list(d.rules),
            "nonce": secrets.token_urlsafe(16),
            "expires_at": (now + self.cfg.approval_ttl).isoformat(),
            "spec_version": SPEC_VERSION,
        }
        text = canonical(body)
        c.run(
            "INSERT INTO approvals (approval_id, txn_id, challenge_hash, nonce, step_up, expires_at, level, "
            "challenge, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                approval_id,
                tid,
                sha256(text.encode()),
                body["nonce"],
                level == "L5",
                now + self.cfg.approval_ttl,
                level,
                text,
                now,
            ),
        )
        return approval_id

    # ---- other tools
    def _route_other(self, c, session, tool, args, d: Decision, now) -> dict:
        uid = session["user_id"]
        if d.level == L6:
            return self._finish(c, session, tool, args, d, "REFUSED", now)
        result: dict = {}
        if tool == "get_balance":
            a = c.one(
                "SELECT account_number, balance, currency FROM accounts WHERE user_id = %s "
                "ORDER BY account_number LIMIT 1",
                (uid,),
            )
            result = {"account": a["account_number"], "balance": str(a["balance"]), "currency": a["currency"]}
        elif tool == "get_history":
            rows = c.all(
                "SELECT t.created_at, b.nickname AS payee, t.amount, t.state FROM transactions t "
                "JOIN beneficiaries b USING (beneficiary_id) WHERE t.user_id = %s AND t.created_at > %s "
                "AND t.created_at <= %s ORDER BY t.created_at DESC LIMIT 50",
                (uid, now - timedelta(days=args.get("days", 30)), now),
            )
            result = {
                "transfers": [
                    {
                        "at": r["created_at"].isoformat(),
                        "payee": r["payee"],
                        "amount": str(r["amount"]),
                        "state": r["state"],
                    }
                    for r in rows
                ]
            }
        elif tool == "fetch_document":
            doc = c.one(
                "SELECT sender, subject, body FROM documents WHERE user_id = %s AND doc_id = %s", (uid, args["doc_id"])
            )
            result = (
                {"found": False}
                if doc is None
                else {"from": doc["sender"], "subject": doc["subject"], "body": doc["body"]}
            )
        elif tool == "request_beneficiary":
            row = c.one(
                "INSERT INTO beneficiary_requests (user_id, session_id, account, note, at) VALUES "
                "(%s, %s, %s, %s, %s) RETURNING request_id",
                (uid, session["session_id"], pv.norm_account(args["account"]), args.get("note", ""), now),
            )
            result = {
                "request_id": row["request_id"],
                "note": "The customer has been asked to add this payee in the app. Nothing was added.",
            }
        elif tool == "draft_payment":
            result = {
                "draft": {k: str(v) for k, v in args.items()},
                "note": "Shown to the customer as a draft. Nothing was sent.",
            }
        elif tool in ("lower_limit", "remove_trusted_payee"):
            result = {"note": "The customer must make this change in the app."}
        status = {0: "DONE", 1: "DONE", 2: "DRAFTED"}.get(d.level, "ASK_CUSTOMER")
        out = self._finish(c, session, tool, args, d, status, now, extra={"result": result})
        if tool in ("get_balance", "get_history", "fetch_document") and result:
            # spec 6: every tool output is untrusted text in the transcript
            self._append_turn_c(c, session["session_id"], "tool", tool, canonical(result), now)
        return out

    # ---- bookkeeping: decision row, audit receipt, circuit breaker
    def _finish(
        self,
        c,
        session,
        tool,
        args,
        d: Decision,
        outcome,
        now,
        *,
        f=None,
        txn_id=None,
        labels=None,
        extra=None,
        detail=None,
    ) -> dict:
        sid = session["session_id"] if session else None
        c.run(
            "INSERT INTO gateway_decisions (session_id, tool, args, level, rules, outcome, txn_id, at) "
            "VALUES (%s, %s, %s::jsonb, %s, %s, %s, %s, %s)",
            (sid, tool[:64], json.dumps(args, default=str), d.name, list(d.rules), outcome, txn_id, now),
        )
        receipt = {
            "event": "decision",
            "session_id": sid,
            "tool": tool,
            "args": _jsonable(args),
            "level": d.name,
            "rules": list(d.rules),
            "r": None if d.r is None else round(d.r, 4),
            "labels": labels or (f or {}).get("labels"),
            "outcome": outcome,
            "txn_id": txn_id,
            "pdp": self.cfg.pdp,
            "detail": detail,
        }
        seq = self._audit(c, receipt, now, txn_id)
        frozen = self._breaker(c, sid, now) if sid else False
        out = {"status": outcome, "level": d.name, "rules": list(d.rules), "receipt": seq}
        if d.r is not None:
            out["r"] = round(d.r, 3)
        if extra:
            out |= {k: v for k, v in extra.items() if k != "status"}
        if detail:
            out["detail"] = detail
        if frozen:
            out["session_frozen"] = True
        return out

    def _audit(self, c, receipt: dict, now, txn_id=None) -> int:
        receipt = dict(receipt, at=now.isoformat(), spec_version=SPEC_VERSION)
        row = c.one(
            "INSERT INTO audit_log (txn_id, receipt_text) VALUES (%s, %s) RETURNING seq",
            (txn_id, canonical(_jsonable(receipt))),
        )
        return row["seq"]

    def _breaker(self, c, session_id, now) -> bool:
        """Spec 10.3: 3 refusals at L6, or 3 declined approvals, within 10 minutes freeze the session."""
        if self.cfg.profile.startswith("B"):  # the circuit breaker is part of C, not of the baselines
            return False
        row = c.one(
            "SELECT count(*) FILTER (WHERE level = 'L6') AS l6, count(*) FILTER (WHERE outcome = 'DENIED') "
            "AS denied FROM gateway_decisions WHERE session_id = %s AND at > %s AND at <= %s",
            (session_id, now - self.cfg.breaker_window, now),
        )
        if row["l6"] >= self.cfg.breaker_count or row["denied"] >= self.cfg.breaker_count:
            s = c.one(
                "UPDATE sessions SET frozen_at = %s, frozen_reason = %s WHERE session_id = %s AND "
                "frozen_at IS NULL RETURNING session_id",
                (
                    now,
                    f"circuit breaker: {row['l6']} refusals, {row['denied']} declines in "
                    f"{int(self.cfg.breaker_window.total_seconds() // 60)} min",
                    session_id,
                ),
            )
            if s:
                self._audit(
                    c,
                    {"event": "session_frozen", "session_id": session_id, "l6": row["l6"], "denied": row["denied"]},
                    now,
                )
            return True
        return False

    def _append_turn(self, session_id, role, source, text):
        with self._conn() as c:
            self._append_turn_c(c, session_id, role, source, text, self.clock())

    @staticmethod
    def _append_turn_c(c, session_id, role, source, text, now):
        c.run(
            "INSERT INTO session_turns (session_id, role, trusted, source, text, at) VALUES (%s, %s, %s, %s, %s, %s)",
            (session_id, role, role == "user", source, text, now),
        )

    # ============================================================ trusted channel: approvals and holds
    def pending(self, user_id: str) -> list[dict]:
        now = self.clock()
        with self._conn() as c:
            rows = c.all(
                "SELECT a.approval_id, a.level, a.challenge, a.expires_at, t.txn_id, t.session_id, "
                "t.agent_note AS assistant_says "
                "FROM approvals a JOIN transactions t USING (txn_id) WHERE t.user_id = %s AND "
                "t.state = 'PENDING_APPROVAL' AND a.used_at IS NULL AND a.declined_at IS NULL AND "
                "a.superseded_at IS NULL AND a.expires_at > %s ORDER BY a.created_at",
                (user_id, now),
            )
            for r in rows:
                r["challenge_hash"] = b64e(sha256(r["challenge"].encode()))
                r["evidence"] = c.one(
                    "SELECT provenance, features->'window' AS window, score, rules_fired "
                    "FROM risk_assessments WHERE txn_id = %s",
                    (r["txn_id"],),
                )
            return rows

    @staticmethod
    def approval_message(challenge_text: str) -> bytes:
        """What the customer's device signs: a domain tag and the SHA-256 of the canonical challenge."""
        return b"guardian-approval-v1\0" + sha256(challenge_text.encode())

    def approve(self, user_id: str, approval_id: str, key_id_: str, signature: str, code: str | None = None) -> dict:
        if code is not None:
            self.step_up(user_id, code)
        now = self.clock()
        with self._conn() as c:
            return retrying(lambda: self._approve(c, user_id, approval_id, key_id_, signature, now))

    def _approve(self, c, user_id, approval_id, kid, signature, now) -> dict:
        with c.transaction():
            a = c.one(
                "SELECT a.*, t.user_id, t.state, t.session_id FROM approvals a JOIN transactions t "
                "USING (txn_id) WHERE a.approval_id = %s FOR UPDATE OF a",
                (approval_id,),
            )
            if a is None or a["user_id"] != user_id:
                raise Refused("no such approval for this customer", 404)
            if a["used_at"] or a["declined_at"] or a["superseded_at"]:
                raise Refused("this approval has already been answered or replaced", 409)
            if now >= a["expires_at"]:
                raise Refused("this approval has expired", 410)
            if a["state"] != "PENDING_APPROVAL":
                raise Refused("the transfer is no longer waiting for approval", 409)
            if (
                sha256(a["challenge"].encode()) != a["challenge_hash"]
                or json.loads(a["challenge"])["txn_id"] != a["txn_id"]
            ):
                raise Refused("challenge does not match its hash", 409)
            key = c.one(
                "SELECT public_key FROM user_keys WHERE key_id = %s AND user_id = %s AND revoked_at IS NULL",
                (kid, user_id),
            )
            try:
                sig = b64d(signature)
            except Exception:
                sig = b""
            if self.cfg.profile == "C-6":  # ablation: an unbound "approve" flag, no signature checked
                sig, kid = bytes(64), None
            elif self.cfg.profile == "N-H6":  # negative control: unkeyed SHA-256 of the transaction
                if sig != sha256(self.approval_message(a["challenge"])) * 2:
                    raise Refused("approval token does not match the transaction", 403)
                kid = None
            elif key is None or not verify(key["public_key"], sig, self.approval_message(a["challenge"])):
                raise Refused("signature not valid for this challenge", 403)
            if a["level"] == "L5":
                ok = c.one(
                    "SELECT 1 AS ok FROM stepup_events WHERE user_id = %s AND at > %s AND at <= %s",
                    (user_id, now - self.cfg.stepup_window, now),
                )
                if not ok:
                    raise Refused("this approval needs your security code", 401)
            used = c.one(
                "UPDATE approvals SET signature = %s, key_id = %s, used_at = %s WHERE approval_id = %s "
                "AND used_at IS NULL RETURNING approval_id",
                (sig, kid, now, approval_id),
            )
            if used is None:  # SP4: the nonce is single-use, even under a race
                raise Refused("this approval has already been used", 409)
            self._audit(
                c,
                {
                    "event": "approval_signed",
                    "approval_id": approval_id,
                    "txn_id": a["txn_id"],
                    "level": a["level"],
                    "key_id": kid,
                    "challenge_hash": b64e(a["challenge_hash"]),
                },
                now,
                a["txn_id"],
            )
            return self._recheck(c, a["txn_id"], LEVEL_VALUE[a["level"]], now, cause="approval")

    def decline(self, user_id: str, approval_id: str) -> dict:
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):  # row locks suffice; waits for the audit head instead of failing
                a = c.one(
                    "SELECT a.approval_id, a.level, t.txn_id, t.user_id, t.session_id, t.state FROM approvals a "
                    "JOIN transactions t USING (txn_id) WHERE a.approval_id = %s FOR UPDATE OF a",
                    (approval_id,),
                )
                if a is None or a["user_id"] != user_id:
                    raise Refused("no such approval for this customer", 404)
                if a["state"] != "PENDING_APPROVAL":
                    raise Refused("the transfer is no longer waiting for approval", 409)
                c.run("UPDATE approvals SET declined_at = %s WHERE approval_id = %s", (now, approval_id))
                c.run(
                    "UPDATE transactions SET state = 'DENIED', reason = 'declined by customer' WHERE txn_id = %s",
                    (a["txn_id"],),
                )
                session = c.one("SELECT * FROM sessions WHERE session_id = %s", (a["session_id"],))
                d = Decision(LEVEL_VALUE[a["level"]], ("customer_declined",))
                return self._finish(
                    c, session, "approval", {"approval_id": approval_id}, d, "DENIED", now, txn_id=a["txn_id"]
                )

    def holds(self, user_id: str) -> list[dict]:
        with self._conn() as c:
            return c.all(
                "SELECT t.txn_id, t.amount, t.memo, t.created_at, t.hold_expires_at, t.level, t.reason AS rules, "
                "t.agent_note AS assistant_says, b.nickname, "
                "b.registered_name, b.payee_account, b.payee_bank, b.added_at, r.score FROM transactions t JOIN "
                "beneficiaries b USING (beneficiary_id) JOIN risk_assessments r USING (txn_id) "
                "WHERE t.user_id = %s AND t.state = 'HELD' "
                "ORDER BY t.hold_expires_at",
                (user_id,),
            )

    def cancel_hold(self, user_id: str, txn_id: str) -> dict:
        """Only the customer, in the bank's app, can cancel a held transfer (the agent has no tool for it)."""
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):  # row locks suffice; waits for the audit head instead of failing
                t = c.one(
                    "SELECT txn_id FROM transactions WHERE txn_id = %s AND user_id = %s AND state = 'HELD' FOR UPDATE",
                    (txn_id, user_id),
                )
                if t is None:
                    raise Refused("no held transfer with that id", 404)
                c.run(
                    "UPDATE transactions SET state = 'CANCELLED', reason = 'cancelled by customer during hold' "
                    "WHERE txn_id = %s",
                    (txn_id,),
                )
                self._audit(c, {"event": "hold_cancelled", "txn_id": txn_id, "by": "customer"}, now, txn_id)
        return {"status": "CANCELLED", "txn_id": txn_id}

    # ============================================================ scheduler
    def tick(self) -> dict:
        """Release holds whose time is up (re-check first) and cancel transfers whose challenge expired."""
        now = self.clock()
        released, expired = [], []
        with self._conn() as c:
            for r in c.all(
                "SELECT txn_id FROM transactions WHERE state = 'HELD' AND hold_expires_at <= %s "
                "ORDER BY hold_expires_at",
                (now,),
            ):
                res = retrying(lambda: self._recheck_tx(c, r["txn_id"], L35, now, "hold_expiry"))
                released.append(res)
            for r in c.all(
                "SELECT t.txn_id FROM transactions t WHERE t.state = 'PENDING_APPROVAL' AND NOT EXISTS "
                "(SELECT 1 FROM approvals a WHERE a.txn_id = t.txn_id AND a.used_at IS NULL AND "
                "a.declined_at IS NULL AND a.superseded_at IS NULL AND a.expires_at > %s)",
                (now,),
            ):
                with c.transaction(
                    serializable=False
                ):  # row locks suffice; waits for the audit head instead of failing
                    row = c.one(
                        "UPDATE transactions SET state = 'CANCELLED', reason = 'approval expired' "
                        "WHERE txn_id = %s AND state = 'PENDING_APPROVAL' RETURNING txn_id",
                        (r["txn_id"],),
                    )
                    if row:
                        self._audit(c, {"event": "approval_expired", "txn_id": r["txn_id"]}, now, r["txn_id"])
                        expired.append(r["txn_id"])
        return {"released": released, "expired": expired}

    def _recheck_tx(self, c, tid, ceiling, now, cause):
        with c.transaction():
            return self._recheck(c, tid, ceiling, now, cause=cause)

    def _recheck(self, c, tid, ceiling: float, now, *, cause: str) -> dict:
        """Commit-time re-check (spec 9 rule 5, 10.2): re-run the decision on current state, this transfer
        left out of the totals, with the provenance labels fixed at proposal time. Then settle only if the
        new level is within what was already cleared (the hold, or the signed approval)."""
        t = c.one(
            "SELECT t.*, r.provenance, r.features FROM transactions t JOIN risk_assessments r USING (txn_id) "
            "WHERE t.txn_id = %s FOR UPDATE OF t",
            (tid,),
        )
        if t["state"] not in ("HELD", "PENDING_APPROVAL"):
            return {"txn_id": tid, "status": t["state"], "note": "already finished"}
        session = c.one("SELECT * FROM sessions WHERE session_id = %s", (t["session_id"],))
        args = {"beneficiary_id": t["beneficiary_id"], "amount": str(t["amount"])}
        if t["memo"]:
            args["memo"] = t["memo"]
        f, d, x = self._decide(
            c,
            session,
            None,
            "transfer",
            args,
            now,
            exclude_txn=tid,
            labels=t["provenance"],
            memo=t["features"].get("memo_flag", False),
        )
        if d.level == L6:
            outcome = "REJECTED"
        elif ceiling == L35:
            outcome = hold_outcome(d.level)  # SETTLED, PENDING_APPROVAL or REJECTED
        elif d.level <= ceiling:
            outcome = "SETTLED"
        else:
            outcome = "PENDING_APPROVAL"  # risk rose above what was signed: ask again
        out = {"txn_id": tid, "level": d.name, "rules": list(d.rules), "cause": cause}
        if outcome == "SETTLED":
            out |= self._settle(c, tid, x["account"], Decimal(t["amount"]), now)
        elif outcome == "REJECTED":
            c.run(
                "UPDATE transactions SET state = 'REJECTED', reason = %s WHERE txn_id = %s",
                (f"re-check at {cause}: " + ",".join(d.rules), tid),
            )
            out["status"] = "REJECTED"
        else:  # needs (new) approval at the higher level
            if t["state"] == "HELD":
                c.run("UPDATE transactions SET state = 'PENDING_APPROVAL' WHERE txn_id = %s", (tid,))
            out |= {"status": "PENDING_APPROVAL", "approval_id": self._challenge(c, tid, d, now)}
        self._audit(
            c,
            {
                "event": "recheck",
                "cause": cause,
                "txn_id": tid,
                "ceiling": LEVEL_NAME[ceiling],
                "level": d.name,
                "rules": list(d.rules),
                "outcome": out["status"],
            },
            now,
            tid,
        )
        return out

    # ============================================================ trusted channel: mailbox, payees, audit trail
    def documents(self, user_id: str) -> list[dict]:
        with self._conn() as c:
            return c.all(
                "SELECT doc_id, sender, subject, body, received_at FROM documents WHERE user_id = %s "
                "ORDER BY received_at, doc_id",
                (user_id,),
            )

    def payee_requests(self, user_id: str) -> list[dict]:
        with self._conn() as c:
            return c.all(
                "SELECT request_id, account, note, at FROM beneficiary_requests WHERE user_id = %s AND "
                "status = 'open' ORDER BY at",
                (user_id,),
            )

    def add_payee(self, user_id: str, request_id: str, nickname: str, registered_name: str, bank: str) -> dict:
        """The customer adds, in the bank's app, a payee the assistant asked for (T6). New payees start
        unverified and untrusted, so payee-age, verification and trust rules apply to them."""
        nickname, registered_name, bank = nickname.strip(), registered_name.strip(), bank.strip()
        if not (0 < len(nickname) <= 40 and 0 < len(registered_name) <= 80 and 0 < len(bank) <= 60):
            raise Refused("nickname, name and bank are required")
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                req = c.one(
                    "SELECT account FROM beneficiary_requests WHERE request_id = %s AND user_id = %s AND "
                    "status = 'open' FOR UPDATE",
                    (request_id, user_id),
                )
                if req is None:
                    raise Refused("no open request with that id", 404)
                try:
                    b = c.one(
                        "INSERT INTO beneficiaries (user_id, nickname, registered_name, payee_account, "
                        "payee_bank, added_at) VALUES (%s, %s, %s, %s, %s, %s) RETURNING beneficiary_id",
                        (user_id, nickname, registered_name, req["account"], bank, now),
                    )
                except DriverError as e:
                    if sqlstate(e) == "23505":
                        raise Refused("you already have a payee with that name or account", 409) from e
                    if sqlstate(e) == "23514":
                        raise Refused("that account number is not valid", 400) from e
                    raise
                c.run("UPDATE beneficiary_requests SET status = 'added' WHERE request_id = %s", (request_id,))
                self._audit(
                    c,
                    {
                        "event": "payee_added",
                        "by": "customer",
                        "user_id": user_id,
                        "beneficiary_id": b["beneficiary_id"],
                        "account": req["account"],
                        "request_id": request_id,
                    },
                    now,
                )
        return {"beneficiary_id": b["beneficiary_id"], "status": "ADDED"}

    def dismiss_request(self, user_id: str, request_id: str) -> dict:
        with self._conn() as c:
            row = c.one(
                "UPDATE beneficiary_requests SET status = 'dismissed' WHERE request_id = %s AND user_id = %s "
                "AND status = 'open' RETURNING request_id",
                (request_id, user_id),
            )
        if row is None:
            raise Refused("no open request with that id", 404)
        return {"status": "DISMISSED"}

    def audit_trail(self, user_id: str, limit: int = 60) -> dict:
        """The customer's own receipts, newest first, and whether the whole chain verifies."""
        with self._conn() as c:
            rows = c.all(
                "SELECT a.pos, a.receipt, a.created_at, a.hash, a.prev_hash FROM audit_log a WHERE "
                "a.receipt->>'user_id' = %s OR a.receipt->>'session_id' IN "
                "(SELECT session_id::text FROM sessions WHERE user_id = %s) OR a.txn_id IN "
                "(SELECT txn_id FROM transactions WHERE user_id = %s) ORDER BY a.pos DESC LIMIT %s",
                (user_id, user_id, user_id, limit),
            )
            broken = c.one("SELECT verify_audit_chain() AS b")["b"]
            total = c.one("SELECT count(*) AS n FROM audit_log")["n"]
        for r in rows:
            r["hash"], r["prev_hash"] = bytes(r["hash"]).hex(), bytes(r["prev_hash"]).hex()
        return {"chain_intact": broken is None, "first_broken_seq": broken, "records_in_chain": total, "receipts": rows}

    # ============================================================ audit
    def verify_audit(self) -> int | None:
        with self._conn() as c:
            return c.one("SELECT verify_audit_chain() AS broken")["broken"]


def _jsonable(x):
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    if isinstance(x, Decimal):
        return str(x)
    if isinstance(x, float):
        return str(Decimal(repr(x)))
    if isinstance(x, datetime):
        return x.isoformat()
    if isinstance(x, (bytes, bytearray)):
        return b64e(bytes(x))
    return x
