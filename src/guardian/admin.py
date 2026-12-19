"""ADM-01: the bank's super administrator, with authentication, authorization and accounting (AAA).

Authentication
    * one super-admin account (``admins``), created on first use with a temporary password that must be
      changed at the first sign-in
    * passwords stored as salted scrypt hashes; a password policy for new passwords
    * lockout: after MAX_FAILURES wrong passwords the account is locked for LOCKOUT
    * server-side sessions: the browser holds a random token, the database only its SHA-256, with an idle
      timeout (IDLE) and an absolute timeout (ABSOLUTE); signing out ends the session
    * step-up: an authenticator (TOTP) code before each critical action, each code accepted once

Authorization
    * the admin works through its own database role, guardian_admin (db/init/008_admin.sql), whose grants
      make money movement impossible even with a bug here: no new transfers, no balances, no signatures,
      and transfers can only be set to CANCELLED
    * here: every route needs a live session; a temporary password allows nothing but changing it; critical
      actions need a fresh authenticator code

Accounting
    * every sign-in (successful, failed, locked), sign-out and action is a receipt in the hash-chained audit
      log, with who, what, the target, before and after, the reason given, and whether step-up was used
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Callable
from urllib.parse import quote, urlparse, urlunparse

from guardian import SPEC_VERSION
from guardian.core.canonical import canonical
from guardian.core.crypto import new_secret, totp, totp_check
from guardian.db import connect

MAX_FAILURES = 5
LOCKOUT = timedelta(minutes=15)
IDLE = timedelta(minutes=15)
ABSOLUTE = timedelta(hours=8)
BOOTSTRAP_USER = "superadmin"
DEFAULT_PASSWORD = "Guardian-Admin-2026!"  # development only; must be changed at the first sign-in
AGENT_MODES = ("normal", "confirm_all", "suspended")
_SCRYPT = (2**14, 8, 1)


class AdminError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class StepUpFailed(AdminError):
    def __init__(self, action: str):
        super().__init__("This is a critical action: enter the current code from your authenticator app.", 403)
        self.action = action


# ---------------------------------------------------------------- passwords
def hash_password(password: str, salt: bytes | None = None) -> str:
    n, r, p = _SCRYPT
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    enc = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"scrypt${n}${r}${p}${enc(salt)}${enc(h)}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, h = stored.split("$")
        assert algo == "scrypt"
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got, base64.b64decode(h))
    except Exception:
        return False


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # same work for unknown usernames (no timing oracle)


def password_problems(password: str, username: str) -> list[str]:
    out = []
    if len(password) < 12:
        out.append("at least 12 characters")
    if not re.search(r"[a-z]", password) or not re.search(r"[A-Z]", password):
        out.append("upper- and lower-case letters")
    if not re.search(r"[0-9]", password):
        out.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        out.append("a symbol")
    if username.lower() in password.lower():
        out.append("not the username")
    return out


def admin_dsn() -> str:
    """ADMIN_DATABASE_URL, else DATABASE_URL with the guardian_admin role (same host and database)."""
    if os.environ.get("ADMIN_DATABASE_URL"):
        return os.environ["ADMIN_DATABASE_URL"]
    base = os.environ.get("DATABASE_URL", "postgresql://guardian_app:guardian_app_dev@localhost:5432/guardian")
    u = urlparse(base)
    host = u.netloc.rsplit("@", 1)[-1]
    return urlunparse(u._replace(netloc=f"guardian_admin:{quote('guardian_admin_dev')}@{host}"))


def _token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def _jsonable(x):
    if isinstance(x, dict):
        return {k: _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    if isinstance(x, Decimal):
        return str(x)
    if isinstance(x, datetime):
        return x.isoformat()
    if isinstance(x, (bytes, memoryview)):
        return bytes(x).hex()
    return x


def _money(v, field: str) -> Decimal:
    try:
        d = Decimal(str(v))
    except (InvalidOperation, ValueError) as e:
        raise AdminError(f"{field} must be an amount in PKR") from e
    if not d.is_finite() or d < 0 or d != d.quantize(Decimal("0.01")) or d > Decimal("100000000"):
        raise AdminError(f"{field} must be an amount in PKR with at most 2 decimals")
    return d


class AdminService:
    def __init__(self, dsn: str | None = None, clock: Callable[[], datetime] | None = None, dev: bool = False):
        self.dsn = dsn or admin_dsn()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.dev = dev

    def _conn(self):
        return connect(self.dsn)

    # ============================================================ accounting
    @staticmethod
    def _audit(c, event: str, now: datetime, *, actor: dict | None, txn_id: str | None = None, **detail) -> int:
        receipt = {
            "event": f"admin.{event}",
            "actor": actor,
            **{k: _jsonable(v) for k, v in detail.items() if v is not None},
            "at": now.isoformat(),
            "spec_version": SPEC_VERSION,
        }
        return c.one(
            "INSERT INTO audit_log (txn_id, receipt_text) VALUES (%s, %s) RETURNING seq",
            (txn_id, canonical(receipt)),
        )["seq"]

    def _record(self, event: str, *, actor: dict | None, **detail) -> None:
        """Accounting for refused attempts: written in its own transaction, so it is kept even though the
        attempt itself is rolled back."""
        with self._conn() as c:
            self._audit(c, event, self.clock(), actor=actor, **detail)

    @staticmethod
    def _actor(ctx: dict) -> dict:
        return {"admin_id": ctx["admin_id"], "username": ctx["username"], "session": ctx["admin_session_id"][:8]}

    # ============================================================ authentication
    def bootstrap(self) -> bool:
        """Create the super administrator with the temporary password, once. True if it was created."""
        now = self.clock()
        password = os.environ.get("GUARDIAN_ADMIN_PASSWORD", DEFAULT_PASSWORD)
        with self._conn() as c:
            with c.transaction(serializable=False):
                if c.one("SELECT 1 AS ok FROM admins"):
                    return False
                row = c.one(
                    "INSERT INTO admins (username, display_name, password_hash, must_change_password, created_at) "
                    "VALUES (%s, %s, %s, true, %s) ON CONFLICT DO NOTHING RETURNING admin_id",
                    (BOOTSTRAP_USER, "Super administrator", hash_password(password), now),
                )
                if row is None:
                    return False
                self._audit(
                    c,
                    "account_created",
                    now,
                    actor=None,
                    admin_id=row["admin_id"],
                    username=BOOTSTRAP_USER,
                    note="temporary password; must be changed at first sign-in",
                )
        return True

    def login(self, username: str, password: str, client: str = "") -> dict:
        self.bootstrap()
        now = self.clock()
        username = (username or "").strip().lower()[:32]
        err: AdminError | None = None
        with self._conn() as c:
            with c.transaction(serializable=False):
                a = c.one("SELECT * FROM admins WHERE username = %s FOR UPDATE", (username,))
                actor = {"admin_id": a["admin_id"], "username": a["username"]} if a else None
                if a is None:
                    check_password(password or "", _DUMMY_HASH)
                    self._audit(
                        c, "login_failed", now, actor=None, username=username, client=client, why="unknown username"
                    )
                    err = AdminError("Wrong username or password.", 401)
                elif a["disabled"]:
                    self._audit(c, "login_failed", now, actor=actor, client=client, why="account disabled")
                    err = AdminError("This administrator account is disabled.", 403)
                elif a["locked_until"] and a["locked_until"] > now:
                    self._audit(c, "login_failed", now, actor=actor, client=client, why="account locked")
                    mins = max(1, int((a["locked_until"] - now).total_seconds() // 60) + 1)
                    err = AdminError(f"Too many wrong passwords. Try again in {mins} minutes.", 423)
                elif not check_password(password or "", a["password_hash"]):
                    fails = a["failed_attempts"] + 1
                    locked = now + LOCKOUT if fails >= MAX_FAILURES else None
                    c.run(
                        "UPDATE admins SET failed_attempts = %s, locked_until = %s WHERE admin_id = %s",
                        (0 if locked else fails, locked, a["admin_id"]),
                    )
                    self._audit(
                        c,
                        "login_failed",
                        now,
                        actor=actor,
                        client=client,
                        why="wrong password",
                        failed_attempts=fails,
                        locked_until=locked,
                    )
                    err = AdminError(
                        "Too many wrong passwords. The account is locked for 15 minutes."
                        if locked
                        else "Wrong username or password.",
                        423 if locked else 401,
                    )
                else:
                    token = secrets.token_urlsafe(32)
                    s = c.one(
                        "INSERT INTO admin_sessions (admin_id, token_hash, client, created_at, last_seen_at, "
                        "expires_at) VALUES (%s, %s, %s, %s, %s, %s) RETURNING admin_session_id",
                        (a["admin_id"], _token_hash(token), client[:120], now, now, now + ABSOLUTE),
                    )
                    c.run(
                        "UPDATE admins SET failed_attempts = 0, locked_until = NULL, last_login_at = %s "
                        "WHERE admin_id = %s",
                        (now, a["admin_id"]),
                    )
                    self._audit(c, "login", now, actor=actor | {"session": s["admin_session_id"][:8]}, client=client)
        if err:
            raise err
        return {
            "token": token,
            "username": a["username"],
            "display_name": a["display_name"],
            "must_change_password": a["must_change_password"],
            "mfa_enabled": a["totp_enabled"],
            "idle_minutes": int(IDLE.total_seconds() // 60),
            "expires_at": (now + ABSOLUTE).isoformat(),
        }

    def authenticate(self, token: str | None, *, allow_temporary: bool = False, touch: bool = True) -> dict:
        """The session behind a bearer token, or AdminError(401). Ends sessions that timed out.
        touch=False (background refreshes of an open console) does not count as activity."""
        if not token:
            raise AdminError("Sign in as the administrator first.", 401)
        now = self.clock()
        with self._conn() as c:
            row = c.one(
                "SELECT s.admin_session_id, s.last_seen_at, s.expires_at, s.ended_at, a.admin_id, a.username, "
                "a.display_name, a.must_change_password, a.totp_enabled, a.disabled FROM admin_sessions s "
                "JOIN admins a USING (admin_id) WHERE s.token_hash = %s",
                (_token_hash(token),),
            )
            if row is None or row["ended_at"] is not None or row["disabled"]:
                raise AdminError("Your admin session has ended. Sign in again.", 401)
            why = "expired" if now >= row["expires_at"] else "idle" if now - row["last_seen_at"] > IDLE else None
            if why:
                with c.transaction(serializable=False):
                    c.run(
                        "UPDATE admin_sessions SET ended_at = %s, end_reason = %s WHERE admin_session_id = %s "
                        "AND ended_at IS NULL",
                        (now, why, row["admin_session_id"]),
                    )
                    self._audit(c, "session_ended", now, actor=self._actor(row), why=why)
                raise AdminError(
                    "You were signed out after 15 minutes without activity."
                    if why == "idle"
                    else "Your admin session reached its 8-hour limit. Sign in again.",
                    401,
                )
            if touch:
                c.run(
                    "UPDATE admin_sessions SET last_seen_at = %s WHERE admin_session_id = %s",
                    (now, row["admin_session_id"]),
                )
        if row["must_change_password"] and not allow_temporary:
            raise AdminError("Change the temporary password before doing anything else.", 403)
        return row

    def logout(self, ctx: dict) -> dict:
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                c.run(
                    "UPDATE admin_sessions SET ended_at = %s, end_reason = 'signed_out' WHERE admin_session_id = %s "
                    "AND ended_at IS NULL",
                    (now, ctx["admin_session_id"]),
                )
                self._audit(c, "logout", now, actor=self._actor(ctx))
        return {"ok": True}

    def change_password(self, ctx: dict, current: str, new: str) -> dict:
        now = self.clock()
        try:
            return self._change_password(ctx, current, new, now)
        except AdminError as e:
            if e.status == 403:
                self._record("password_change_failed", actor=self._actor(ctx), why="wrong current password")
            raise

    def _change_password(self, ctx: dict, current: str, new: str, now: datetime) -> dict:
        with self._conn() as c:
            with c.transaction(serializable=False):
                a = c.one("SELECT * FROM admins WHERE admin_id = %s FOR UPDATE", (ctx["admin_id"],))
                if not check_password(current or "", a["password_hash"]):
                    wrong = True
                else:
                    wrong = False
                if wrong:
                    raise AdminError("The current password is wrong.", 403)
                problems = password_problems(new or "", a["username"])
                if check_password(new or "", a["password_hash"]):
                    problems.append("different from the current password")
                if problems:
                    raise AdminError("The new password needs " + ", ".join(problems) + ".")
                c.run(
                    "UPDATE admins SET password_hash = %s, must_change_password = false, password_changed_at = %s "
                    "WHERE admin_id = %s",
                    (hash_password(new), now, a["admin_id"]),
                )
                ended = c.all(
                    "UPDATE admin_sessions SET ended_at = %s, end_reason = 'password_changed' WHERE admin_id = %s "
                    "AND ended_at IS NULL AND admin_session_id <> %s RETURNING admin_session_id",
                    (now, a["admin_id"], ctx["admin_session_id"]),
                )
                self._audit(c, "password_changed", now, actor=self._actor(ctx), other_sessions_ended=len(ended))
        return {"ok": True, "other_sessions_ended": len(ended)}

    # ---- step-up (authenticator app)
    def mfa_enrol(self, ctx: dict) -> dict:
        """A new authenticator secret, not active until confirmed with a code from the app."""
        if ctx["totp_enabled"]:
            raise AdminError("An authenticator is already set up.", 409)
        now, secret = self.clock(), new_secret()
        with self._conn() as c:
            with c.transaction(serializable=False):
                c.run(
                    "UPDATE admins SET totp_secret = %s, totp_last_counter = 0 WHERE admin_id = %s",
                    (secret, ctx["admin_id"]),
                )
                self._audit(c, "mfa_enrol_started", now, actor=self._actor(ctx))
        b32 = base64.b32encode(secret).decode().rstrip("=")
        uri = f"otpauth://totp/Guardian%20Bank:{ctx['username']}?secret={b32}&issuer=Guardian%20Bank"
        return {"secret_base32": b32, "otpauth_uri": uri}

    def mfa_confirm(self, ctx: dict, code: str) -> dict:
        try:
            return self._mfa_confirm(ctx, code)
        except AdminError as e:
            if e.status == 403:
                self._record("mfa_confirm_failed", actor=self._actor(ctx))
            raise

    def _mfa_confirm(self, ctx: dict, code: str) -> dict:
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                a = c.one(
                    "SELECT totp_secret, totp_enabled, totp_last_counter FROM admins WHERE admin_id = %s FOR UPDATE",
                    (ctx["admin_id"],),
                )
                if a["totp_enabled"]:
                    raise AdminError("An authenticator is already set up.", 409)
                if a["totp_secret"] is None:
                    raise AdminError("Start the authenticator set-up first.", 409)
                counter = totp_check(bytes(a["totp_secret"]), str(code or ""), now.timestamp(), a["totp_last_counter"])
                if counter is None:
                    raise AdminError("That code is not right. Check the time on your phone and try again.", 403)
                c.run(
                    "UPDATE admins SET totp_enabled = true, totp_last_counter = %s WHERE admin_id = %s",
                    (counter, ctx["admin_id"]),
                )
                self._audit(c, "mfa_enabled", now, actor=self._actor(ctx))
        return {"ok": True}

    def mfa_dev_code(self, ctx: dict) -> dict:
        """Development stand-in for the phone: the current code. Off when GUARDIAN_DEV=0."""
        if not self.dev:
            raise AdminError("not available", 404)
        with self._conn() as c:
            a = c.one("SELECT totp_secret FROM admins WHERE admin_id = %s", (ctx["admin_id"],))
        if a["totp_secret"] is None:
            raise AdminError("Start the authenticator set-up first.", 409)
        return {
            "code": totp(bytes(a["totp_secret"]), self.clock().timestamp())[0],
            "note": "Simulated authenticator app (development only)",
        }

    def _step_up(self, c, ctx: dict, code: str | None, action: str, now: datetime) -> None:
        """Inside the action's transaction: the code is checked and used up, or the action is refused."""
        a = c.one(
            "SELECT totp_secret, totp_enabled, totp_last_counter FROM admins WHERE admin_id = %s FOR UPDATE",
            (ctx["admin_id"],),
        )
        if not a["totp_enabled"]:
            raise AdminError("Set up your authenticator app (Security page) before critical actions.", 428)
        counter = totp_check(bytes(a["totp_secret"]), str(code or ""), now.timestamp(), a["totp_last_counter"])
        if counter is None:
            raise StepUpFailed(action)
        c.run("UPDATE admins SET totp_last_counter = %s WHERE admin_id = %s", (counter, ctx["admin_id"]))

    # ============================================================ authorization helpers
    @staticmethod
    def _reason(reason: str | None) -> str:
        r = (reason or "").strip()
        if len(r) < 5:
            raise AdminError("Give a reason (at least 5 characters). It is kept in the audit log.")
        return r[:300]

    # ============================================================ reads
    def overview(self) -> dict:
        now = self.clock()
        with self._conn() as c:
            counts = c.one(
                "SELECT (SELECT count(*) FROM users) AS customers, "
                "(SELECT count(*) FROM users WHERE status <> 'active') AS customers_frozen, "
                "(SELECT count(*) FROM accounts WHERE status <> 'active') AS accounts_frozen, "
                "(SELECT count(*) FROM beneficiaries WHERE frozen) AS payees_frozen, "
                "(SELECT count(*) FROM transactions WHERE state = 'HELD') AS held, "
                "(SELECT count(*) FROM transactions WHERE state = 'PENDING_APPROVAL') AS waiting, "
                "(SELECT count(*) FROM sessions WHERE frozen_at IS NULL AND expires_at > %s) AS live_sessions, "
                "(SELECT count(*) FROM agent_identities WHERE revoked_at IS NOT NULL) AS agents_revoked, "
                "(SELECT coalesce(sum(amount), 0) FROM transactions WHERE state = 'SETTLED' "
                "  AND settled_at > %s::timestamptz - interval '24 hours') AS settled_24h, "
                "(SELECT count(*) FROM transactions WHERE state IN ('BLOCKED', 'REJECTED') "
                "  AND created_at > %s::timestamptz - interval '24 hours') AS stopped_24h, "
                "(SELECT count(*) FROM audit_log) AS audit_records",
                (now, now, now),
            )
            settings = c.one("SELECT agent_mode, changed_at, reason FROM system_settings")
            broken = c.one("SELECT verify_audit_chain() AS b")["b"]
        return {**counts, "agent_mode": settings, "chain_intact": broken is None, "first_broken_seq": broken}

    def customers(self, q: str = "") -> list[dict]:
        with self._conn() as c:
            return c.all(
                "SELECT u.user_id, u.name, u.status, u.session_assurance, a.account_id, a.account_number, a.balance, "
                "a.status AS account_status, p.version AS policy_version, p.per_txn_cap, p.daily_cap, p.weekly_cap, "
                "(SELECT count(*) FROM transactions t WHERE t.user_id = u.user_id AND t.state IN "
                " ('HELD', 'PENDING_APPROVAL')) AS open_payments "
                "FROM users u LEFT JOIN LATERAL (SELECT * FROM accounts x WHERE x.user_id = u.user_id "
                "ORDER BY account_number LIMIT 1) a ON true LEFT JOIN current_policies p ON p.user_id = u.user_id "
                "WHERE u.name ILIKE %s ORDER BY u.name LIMIT 500",
                (f"%{q.strip()}%",),
            )

    def customer(self, user_id: str) -> dict:
        with self._conn() as c:
            u = c.one(
                "SELECT user_id, name, status, session_assurance, created_at FROM users WHERE user_id = %s", (user_id,)
            )
            if u is None:
                raise AdminError("No such customer.", 404)
            u["accounts"] = c.all(
                "SELECT account_id, account_number, balance, status FROM accounts WHERE user_id = %s "
                "ORDER BY account_number",
                (user_id,),
            )
            u["policy"] = c.one(
                "SELECT version, per_txn_cap, daily_cap, weekly_cap, min_balance, "
                "agent_trusted_payees_only, effective_from FROM current_policies WHERE user_id = %s",
                (user_id,),
            )
            u["payees"] = c.all(
                "SELECT beneficiary_id, nickname, registered_name, payee_account, payee_bank, verified, "
                "frozen, trusted, added_at FROM beneficiaries WHERE user_id = %s ORDER BY nickname",
                (user_id,),
            )
            u["payments"] = c.all(
                "SELECT t.txn_id, t.created_at, t.amount, t.state, t.level, t.initiated_by, b.nickname AS payee "
                "FROM transactions t JOIN beneficiaries b USING (beneficiary_id) WHERE t.user_id = %s "
                "ORDER BY t.created_at DESC LIMIT 15",
                (user_id,),
            )
            u["sessions"] = c.all(
                "SELECT s.session_id, s.agent_id, s.created_at, s.expires_at, s.frozen_at, s.frozen_reason, "
                "g.revoked_at FROM sessions s JOIN agent_identities g USING (agent_id) WHERE s.user_id = %s "
                "ORDER BY s.created_at DESC LIMIT 10",
                (user_id,),
            )
        return u

    def payments(self, state: str = "open") -> list[dict]:
        states = {
            "open": ("HELD", "PENDING_APPROVAL"),
            "stopped": ("BLOCKED", "REJECTED", "DENIED", "CANCELLED"),
            "settled": ("SETTLED",),
        }.get(state, ("HELD", "PENDING_APPROVAL"))
        with self._conn() as c:
            return c.all(
                "SELECT t.txn_id, t.created_at, t.amount, t.state, t.level, t.reason, t.initiated_by, "
                "t.hold_expires_at, u.name AS customer, t.user_id, b.nickname AS payee, b.payee_account "
                "FROM transactions t JOIN users u USING (user_id) JOIN beneficiaries b USING (beneficiary_id) "
                "WHERE t.state = ANY(%s) ORDER BY t.created_at DESC LIMIT 200",
                (list(states),),
            )

    def agents(self) -> list[dict]:
        now = self.clock()
        with self._conn() as c:
            rows = c.all(
                "SELECT g.agent_id, g.role, g.created_at, g.expires_at, g.revoked_at, g.revoked_reason, u.name AS customer, "
                "g.user_id, s.session_id, s.frozen_at, s.frozen_reason, "
                "(SELECT count(*) FROM gateway_decisions d WHERE d.session_id = s.session_id) AS calls, "
                "(SELECT count(*) FROM gateway_decisions d WHERE d.session_id = s.session_id AND d.level = 'L6') "
                "AS refused FROM agent_identities g JOIN users u USING (user_id) "
                "LEFT JOIN sessions s ON s.agent_id = g.agent_id ORDER BY g.created_at DESC LIMIT 200",
            )
        for r in rows:
            r["live"] = r["revoked_at"] is None and r["frozen_at"] is None and r["expires_at"] > now
        return rows

    def audit(self, only_admin: bool = False, limit: int = 100) -> dict:
        with self._conn() as c:
            rows = c.all(
                "SELECT pos, created_at, receipt, encode(hash, 'hex') AS hash FROM audit_log "
                + ("WHERE receipt->>'event' LIKE 'admin.%%' " if only_admin else "")
                + "ORDER BY pos DESC LIMIT %s",
                (min(max(limit, 1), 500),),
            )
            broken = c.one("SELECT verify_audit_chain() AS b")["b"]
        for r in rows:
            if isinstance(r["receipt"], str):
                r["receipt"] = json.loads(r["receipt"])
        return {"chain_intact": broken is None, "first_broken_seq": broken, "records": rows}

    def audit_export(self, ctx: dict, only_admin: bool = False) -> str:
        """The whole audit log (or the administrator part) as CSV, oldest first, with each record's hash and
        whether the chain verified at export time. The export itself is recorded (accounting)."""
        with self._conn() as c:
            rows = c.all(
                "SELECT pos, created_at, receipt, encode(hash, 'hex') AS hash FROM audit_log "
                + ("WHERE receipt->>'event' LIKE 'admin.%%' " if only_admin else "")
                + "ORDER BY pos"
            )
            broken = c.one("SELECT verify_audit_chain() AS b")["b"]
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(
            ["position", "created_at", "event", "actor", "txn_id", "decision", "level", "rules", "receipt", "hash"]
        )
        for r in rows:
            rec = json.loads(r["receipt"]) if isinstance(r["receipt"], str) else r["receipt"]
            actor = rec.get("actor")
            if isinstance(actor, dict):
                actor = actor.get("username") or actor.get("admin_id") or json.dumps(actor, sort_keys=True)
            w.writerow(
                [
                    r["pos"],
                    r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else r["created_at"],
                    rec.get("event", ""),
                    actor or rec.get("user_id", ""),
                    rec.get("txn_id", ""),
                    rec.get("decision", ""),
                    rec.get("level", ""),
                    " ".join(rec.get("rules", []) or []) if isinstance(rec.get("rules"), list) else "",
                    json.dumps(rec, sort_keys=True, separators=(",", ":")),
                    r["hash"],
                ]
            )
        w.writerow([])
        w.writerow(["chain_intact", broken is None, "first_broken_seq", broken if broken is not None else ""])
        self._record(
            "audit_exported", actor=self._actor(ctx), scope="admin" if only_admin else "all", records=len(rows)
        )
        return out.getvalue()

    def me(self, ctx: dict) -> dict:
        with self._conn() as c:
            a = c.one(
                "SELECT username, display_name, role, must_change_password, password_changed_at, totp_enabled, "
                "last_login_at, created_at FROM admins WHERE admin_id = %s",
                (ctx["admin_id"],),
            )
            a["sessions"] = c.all(
                "SELECT admin_session_id, client, created_at, last_seen_at, expires_at, ended_at, end_reason "
                "FROM admin_sessions WHERE admin_id = %s ORDER BY created_at DESC LIMIT 10",
                (ctx["admin_id"],),
            )
        for s in a["sessions"]:
            s["current"] = s["admin_session_id"] == ctx["admin_session_id"]
        return a

    # ============================================================ actions (control without money movement)
    def set_customer_status(self, ctx: dict, user_id: str, status: str, reason: str, code: str | None = None) -> dict:
        """Freeze: protective, no step-up; also freezes the customer's live assistant sessions.
        Unfreeze: restores access, so it is critical."""
        if status not in ("active", "frozen"):
            raise AdminError("status must be active or frozen")
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                u = c.one("SELECT user_id, name, status FROM users WHERE user_id = %s FOR UPDATE", (user_id,))
                if u is None:
                    raise AdminError("No such customer.", 404)
                if u["status"] == status:
                    raise AdminError(f"{u['name']} is already {status}.", 409)
                if status == "active":
                    self._step_up(c, ctx, code, "unfreeze_customer", now)
                c.run("UPDATE users SET status = %s WHERE user_id = %s", (status, user_id))
                sessions = 0
                if status == "frozen":
                    sessions = len(
                        c.all(
                            "UPDATE sessions SET frozen_at = %s, frozen_reason = 'customer frozen by administrator' "
                            "WHERE user_id = %s AND frozen_at IS NULL AND expires_at > %s RETURNING session_id",
                            (now, user_id, now),
                        )
                    )
                self._audit(
                    c,
                    "customer_status",
                    now,
                    actor=self._actor(ctx),
                    target={"user_id": user_id, "name": u["name"]},
                    before=u["status"],
                    after=status,
                    reason=reason,
                    step_up=status == "active",
                    sessions_frozen=sessions,
                )
        return {"ok": True, "status": status, "sessions_frozen": sessions}

    def set_account_status(self, ctx: dict, account_id: str, status: str, reason: str, code: str | None = None) -> dict:
        if status not in ("active", "frozen"):
            raise AdminError("status must be active or frozen")
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                a = c.one(
                    "SELECT account_id, account_number, status, user_id FROM accounts WHERE account_id = %s FOR UPDATE",
                    (account_id,),
                )
                if a is None:
                    raise AdminError("No such account.", 404)
                if a["status"] == status:
                    raise AdminError(f"The account is already {status}.", 409)
                if status == "active":
                    self._step_up(c, ctx, code, "unfreeze_account", now)
                c.run("UPDATE accounts SET status = %s WHERE account_id = %s", (status, account_id))
                self._audit(
                    c,
                    "account_status",
                    now,
                    actor=self._actor(ctx),
                    target={"account_id": account_id, "account_number": a["account_number"], "user_id": a["user_id"]},
                    before=a["status"],
                    after=status,
                    reason=reason,
                    step_up=status == "active",
                )
        return {"ok": True, "status": status}

    def set_payee_frozen(
        self, ctx: dict, beneficiary_id: str, frozen: bool, reason: str, code: str | None = None
    ) -> dict:
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                b = c.one(
                    "SELECT beneficiary_id, user_id, nickname, payee_account, frozen FROM beneficiaries "
                    "WHERE beneficiary_id = %s FOR UPDATE",
                    (beneficiary_id,),
                )
                if b is None:
                    raise AdminError("No such payee.", 404)
                if b["frozen"] == bool(frozen):
                    raise AdminError("The payee is already " + ("frozen." if frozen else "active."), 409)
                if not frozen:
                    self._step_up(c, ctx, code, "unfreeze_payee", now)
                c.run("UPDATE beneficiaries SET frozen = %s WHERE beneficiary_id = %s", (bool(frozen), beneficiary_id))
                self._audit(
                    c,
                    "payee_frozen",
                    now,
                    actor=self._actor(ctx),
                    target={
                        "beneficiary_id": beneficiary_id,
                        "user_id": b["user_id"],
                        "nickname": b["nickname"],
                        "account": b["payee_account"],
                    },
                    before=b["frozen"],
                    after=bool(frozen),
                    reason=reason,
                    step_up=not frozen,
                )
        return {"ok": True, "frozen": bool(frozen)}

    def set_policy(self, ctx: dict, user_id: str, changes: dict, reason: str, code: str | None = None) -> dict:
        """A new policy version. Raising a cap or lifting the trusted-payees rule is critical (step-up);
        lowering limits is protective and needs only a reason."""
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                if c.one("SELECT 1 AS ok FROM users WHERE user_id = %s FOR UPDATE", (user_id,)) is None:
                    raise AdminError("No such customer.", 404)
                old = c.one(
                    "SELECT version, per_txn_cap, daily_cap, weekly_cap, min_balance, agent_trusted_payees_only "
                    "FROM current_policies WHERE user_id = %s",
                    (user_id,),
                )
                new = dict(old)
                for k in ("per_txn_cap", "daily_cap", "weekly_cap", "min_balance"):
                    if changes.get(k) not in (None, ""):
                        new[k] = _money(changes[k], k)
                if "agent_trusted_payees_only" in changes and changes["agent_trusted_payees_only"] is not None:
                    new["agent_trusted_payees_only"] = bool(changes["agent_trusted_payees_only"])
                if new["per_txn_cap"] <= 0 or not (new["per_txn_cap"] <= new["daily_cap"] <= new["weekly_cap"]):
                    raise AdminError("Limits must satisfy 0 < per-payment ≤ daily ≤ weekly.")
                if all(new[k] == old[k] for k in new if k != "version"):
                    raise AdminError("Nothing changed.", 409)
                relaxed = (
                    any(Decimal(new[k]) > Decimal(old[k]) for k in ("per_txn_cap", "daily_cap", "weekly_cap"))
                    or Decimal(new["min_balance"]) < Decimal(old["min_balance"])
                    or (old["agent_trusted_payees_only"] and not new["agent_trusted_payees_only"])
                )
                if relaxed:
                    self._step_up(c, ctx, code, "relax_limits", now)
                c.run(
                    "INSERT INTO financial_policies (user_id, version, per_txn_cap, daily_cap, weekly_cap, min_balance, "
                    "agent_trusted_payees_only, effective_from) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        user_id,
                        old["version"] + 1,
                        new["per_txn_cap"],
                        new["daily_cap"],
                        new["weekly_cap"],
                        new["min_balance"],
                        new["agent_trusted_payees_only"],
                        now,
                    ),
                )
                before = {k: old[k] for k in new if k != "version"}
                after = {k: new[k] for k in new if k != "version"}
                self._audit(
                    c,
                    "policy_changed",
                    now,
                    actor=self._actor(ctx),
                    target={"user_id": user_id},
                    version=old["version"] + 1,
                    before=before,
                    after=after,
                    reason=reason,
                    step_up=relaxed,
                )
        return {"ok": True, "version": old["version"] + 1, "step_up": relaxed}

    def cancel_payment(self, ctx: dict, txn_id: str, reason: str) -> dict:
        """Stop a transfer that is on hold or waiting for the customer. Protective: no step-up.
        The database lets the admin role set only CANCELLED, so nothing can be sent this way."""
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                t = c.one(
                    "SELECT txn_id, user_id, amount, state FROM transactions WHERE txn_id = %s FOR UPDATE", (txn_id,)
                )
                if t is None:
                    raise AdminError("No such payment.", 404)
                if t["state"] not in ("HELD", "PENDING_APPROVAL"):
                    raise AdminError(
                        f"Only payments on hold or waiting for approval can be cancelled (this one is {t['state']}).",
                        409,
                    )
                c.run(
                    "UPDATE approvals SET superseded_at = %s WHERE txn_id = %s AND used_at IS NULL AND "
                    "declined_at IS NULL AND superseded_at IS NULL",
                    (now, txn_id),
                )
                c.run(
                    "UPDATE transactions SET state = 'CANCELLED', reason = %s WHERE txn_id = %s",
                    (f"cancelled by administrator: {reason}"[:300], txn_id),
                )
                self._audit(
                    c,
                    "payment_cancelled",
                    now,
                    actor=self._actor(ctx),
                    txn_id=txn_id,
                    target={"txn_id": txn_id, "user_id": t["user_id"], "amount": t["amount"]},
                    before=t["state"],
                    after="CANCELLED",
                    reason=reason,
                )
        return {"ok": True, "status": "CANCELLED"}

    def revoke_agent(self, ctx: dict, agent_id: str, reason: str) -> dict:
        """Revoke an assistant identity: its tokens are refused (G1) and its sessions are frozen."""
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                g = c.one(
                    "SELECT agent_id, user_id, revoked_at FROM agent_identities WHERE agent_id = %s FOR UPDATE",
                    (agent_id,),
                )
                if g is None:
                    raise AdminError("No such assistant.", 404)
                if g["revoked_at"] is not None:
                    raise AdminError("This assistant is already revoked.", 409)
                c.run(
                    "UPDATE agent_identities SET revoked_at = %s, revoked_reason = %s WHERE agent_id = %s",
                    (now, reason, agent_id),
                )
                n = len(
                    c.all(
                        "UPDATE sessions SET frozen_at = %s, frozen_reason = 'assistant revoked by administrator' "
                        "WHERE agent_id = %s AND frozen_at IS NULL RETURNING session_id",
                        (now, agent_id),
                    )
                )
                self._audit(
                    c,
                    "agent_revoked",
                    now,
                    actor=self._actor(ctx),
                    target={"agent_id": agent_id, "user_id": g["user_id"]},
                    sessions_frozen=n,
                    reason=reason,
                )
        return {"ok": True, "sessions_frozen": n}

    def set_agent_mode(self, ctx: dict, mode: str, reason: str, code: str | None = None) -> dict:
        """The system-wide switch on agent autonomy. Always critical."""
        if mode not in AGENT_MODES:
            raise AdminError("mode must be normal, confirm_all or suspended")
        reason, now = self._reason(reason), self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                old = c.one("SELECT agent_mode FROM system_settings FOR UPDATE")
                if old["agent_mode"] == mode:
                    raise AdminError("That mode is already on.", 409)
                self._step_up(c, ctx, code, "agent_mode", now)
                c.run(
                    "UPDATE system_settings SET agent_mode = %s, changed_at = %s, changed_by = %s, reason = %s",
                    (mode, now, ctx["admin_id"], reason),
                )
                self._audit(
                    c,
                    "agent_mode",
                    now,
                    actor=self._actor(ctx),
                    before=old["agent_mode"],
                    after=mode,
                    reason=reason,
                    step_up=True,
                )
        return {"ok": True, "agent_mode": mode}

    def end_session(self, ctx: dict, admin_session_id: str) -> dict:
        """Sign out one of the admin's other sessions (for example a forgotten browser)."""
        now = self.clock()
        with self._conn() as c:
            with c.transaction(serializable=False):
                row = c.one(
                    "UPDATE admin_sessions SET ended_at = %s, end_reason = 'revoked' WHERE admin_session_id = %s "
                    "AND admin_id = %s AND ended_at IS NULL RETURNING admin_session_id",
                    (now, admin_session_id, ctx["admin_id"]),
                )
                if row is None:
                    raise AdminError("No such live session.", 404)
                self._audit(c, "session_revoked", now, actor=self._actor(ctx), target={"session": admin_session_id[:8]})
        return {"ok": True}
