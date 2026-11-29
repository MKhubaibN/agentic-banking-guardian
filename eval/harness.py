"""A fresh simulated bank per run: gateway on a fixed clock, customer Ayesha with a device key and a
security-code secret, and an agent key. Used by the integration tests and the scenario runner."""

from __future__ import annotations

from guardian.core.crypto import KeyPair, b64e, new_secret, totp
from guardian.gateway import Config, FixedClock, Gateway
from guardian.seed import uid

AYESHA = uid(2026, "user", "ayesha")
BEN = {k: uid(2026, "ben", "ayesha", k) for k in ("ammi", "kelectric", "hamza", "bilal")}


class Bank:
    """One fresh copy of the seeded bank, a gateway on a fixed clock, and Ayesha with a device key."""

    def __init__(self, pg, profile: str = "C", isolated: bool = False):
        self.pg = pg
        self.name, self.dsn = pg.new_database()
        self.admin_dsn = pg.dsn_for(self.name)
        self.clock = FixedClock(pg.REFERENCE_NOW)
        self.gw = Gateway(
            Config(
                issuer=KeyPair.generate(),
                dsn=self.dsn,
                pdp="python",
                profile=profile,
                customer_dsn=None,
                issuer_public=None,
            ),
            self.clock,
        )
        if isolated:  # GWY-02: agent channel and customer channel as two database roles
            self.gw.cfg.dsn = pg.dsn_for(self.name, "guardian_gateway", "guardian_gateway_dev")
            self.gw.cfg.customer_dsn = pg.dsn_for(self.name, "guardian_bankapp", "guardian_bankapp_dev")
        self.device = KeyPair.generate()
        self.key_id = self.gw.register_key(AYESHA, self.device.public)
        self.otp_secret = new_secret()
        self.gw.enrol_stepup(AYESHA, self.otp_secret)
        self.agent = KeyPair.generate()
        self.session = None

    def start(self, **kw):
        self.session = self.gw.start_session(AYESHA, self.agent.public, **kw)
        return self.session

    def say(self, text):
        self.gw.user_turn(self.session["session_id"], text)

    def call(self, tool, args=None, *, session=None, agent=None, nonce=None, **extra):
        from guardian.core import tokens

        s = session or self.session
        req = tokens.sign_request(
            agent or self.agent, token=s["token"], session_id=s["session_id"], tool=tool, args=args or {}, nonce=nonce
        )
        return self.gw.call(req | extra)

    def sign(self, approval) -> str:
        return b64e(self.device.sign(Gateway.approval_message(approval["challenge"])))

    def code(self):
        return totp(self.otp_secret, self.clock().timestamp())[0]

    def sql(self, q, params=()):
        from guardian.db import connect

        with connect(self.admin_dsn) as c:
            return c.all(q, params)

    def advance(self, **kw):
        self.clock.advance(**kw)

    def close(self):
        self.pg.drop(self.name)
