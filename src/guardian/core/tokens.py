"""Delegation tokens (Security Specification v1.0, Section 5): signed, attenuation-only, bound to a key.

A token is a chain of blocks. Block 0 is signed by the bank's issuer key and names the first holder's
public key. A holder may add a block that narrows the caveats (fewer tools, lower limits, earlier
expiry) and names a new holder; it signs that block with its own key. Each signature also covers
the previous signature, so blocks cannot be reordered, dropped from the middle or spliced in from
another token. Widening is impossible: verify() rejects any block that is not a subset of the one
before it.

The holder proves possession on every call by signing the request (tool, arguments, a fresh nonce)
with the key named in the last block. A stolen token without that key is useless.

Wire format (JSON): {"v": 1, "blocks": [...], "sigs": ["<base64url>", ...]}
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from guardian.core.canonical import canonical_bytes
from guardian.core.crypto import KeyPair, b64d, b64e, verify

CAVEAT_KEYS = {"tools", "max_per_call", "budget", "expires_at", "user_id", "session_id"}


class TokenError(Exception):
    """Any failure: the gateway turns it into gate rule G1."""


@dataclass(frozen=True)
class Verified:
    token_id: str
    user_id: str
    session_id: str
    tools: frozenset
    max_per_call: Decimal
    budget: Decimal
    expires_at: datetime
    holder_key: bytes
    depth: int


def _msg(block: dict, prev_sig: bytes) -> bytes:
    return b"guardian-token-v1\0" + canonical_bytes(block) + prev_sig


def _check_caveats(c: dict) -> None:
    if set(c) != CAVEAT_KEYS:
        raise TokenError(f"caveats must be exactly {sorted(CAVEAT_KEYS)}")
    if not isinstance(c["tools"], list) or not all(isinstance(t, str) for t in c["tools"]):
        raise TokenError("tools must be a list of names")
    for k in ("max_per_call", "budget"):
        if not isinstance(c[k], str) or Decimal(c[k]) < 0:
            raise TokenError(f"{k} must be a non-negative decimal string")
    datetime.fromisoformat(c["expires_at"])


def issue(
    issuer: KeyPair,
    holder_public: bytes,
    *,
    user_id: str,
    session_id: str,
    tools,
    max_per_call,
    budget,
    expires_at: datetime,
    token_id: str | None = None,
) -> dict:
    caveats = {
        "tools": sorted(set(tools)),
        "max_per_call": str(Decimal(max_per_call)),
        "budget": str(Decimal(budget)),
        "expires_at": expires_at.isoformat(),
        "user_id": str(user_id),
        "session_id": str(session_id),
    }
    _check_caveats(caveats)
    block = {"id": token_id or "tok_" + secrets.token_urlsafe(12), "caveats": caveats, "holder": b64e(holder_public)}
    return {"v": 1, "blocks": [block], "sigs": [b64e(issuer.sign(_msg(block, b"")))]}


def attenuate(token: dict, holder: KeyPair, next_holder_public: bytes, **narrower) -> dict:
    """Add a block that narrows the caveats. `holder` must be the current holder."""
    last = token["blocks"][-1]
    if b64d(last["holder"]) != holder.public:
        raise TokenError("only the current holder can attenuate")
    caveats = dict(last["caveats"])
    for k, v in narrower.items():
        if k == "tools":
            caveats[k] = sorted(set(v))
        elif k in ("max_per_call", "budget"):
            caveats[k] = str(Decimal(v))
        elif k == "expires_at":
            caveats[k] = v.isoformat()
        else:
            raise TokenError(f"cannot change {k}")
    block = {"caveats": caveats, "holder": b64e(next_holder_public)}
    sig = holder.sign(_msg(block, b64d(token["sigs"][-1])))
    return {"v": 1, "blocks": token["blocks"] + [block], "sigs": token["sigs"] + [b64e(sig)]}


def _narrower(child: dict, parent: dict) -> bool:
    return (
        set(child["tools"]) <= set(parent["tools"])
        and Decimal(child["max_per_call"]) <= Decimal(parent["max_per_call"])
        and Decimal(child["budget"]) <= Decimal(parent["budget"])
        and datetime.fromisoformat(child["expires_at"]) <= datetime.fromisoformat(parent["expires_at"])
        and child["user_id"] == parent["user_id"]
        and child["session_id"] == parent["session_id"]
    )


def verify_token(token, issuer_public, now: datetime) -> Verified:
    """issuer_public: the bank's issuer key, or a list of accepted issuer keys (current first, then keys
    retired by a rotation whose tokens may not have expired yet)."""
    trusted = [issuer_public] if isinstance(issuer_public, (bytes, bytearray)) else list(issuer_public)
    try:
        if isinstance(token, str):
            token = json.loads(token)
        if token.get("v") != 1 or not token.get("blocks") or len(token["blocks"]) != len(token["sigs"]):
            raise TokenError("malformed token")
        if len(token["blocks"]) > 8:
            raise TokenError("delegation chain too long")
        key, prev_sig, parent = None, b"", None
        for i, (block, sig_s) in enumerate(zip(token["blocks"], token["sigs"])):
            expected = {"id", "caveats", "holder"} if i == 0 else {"caveats", "holder"}
            if set(block) != expected:
                raise TokenError(f"block {i} has unexpected fields")
            _check_caveats(block["caveats"])
            sig = b64d(sig_s)
            if i == 0:
                key = next((k for k in trusted if verify(k, sig, _msg(block, b""))), None)
                if key is None:
                    raise TokenError("bad signature on block 0")
            elif not verify(key, sig, _msg(block, prev_sig)):
                raise TokenError(f"bad signature on block {i}")
            if parent is not None and not _narrower(block["caveats"], parent):
                raise TokenError(f"block {i} widens its parent")
            parent, prev_sig, key = block["caveats"], sig, b64d(block["holder"])
        exp = datetime.fromisoformat(parent["expires_at"])
        if now >= exp:
            raise TokenError("token expired")
        return Verified(
            token_id=token["blocks"][0]["id"],
            user_id=parent["user_id"],
            session_id=parent["session_id"],
            tools=frozenset(parent["tools"]),
            max_per_call=Decimal(parent["max_per_call"]),
            budget=Decimal(parent["budget"]),
            expires_at=exp,
            holder_key=key,
            depth=len(token["blocks"]),
        )
    except TokenError:
        raise
    except Exception as e:  # anything malformed fails closed
        raise TokenError(f"malformed token: {e}") from e


# ---------------------------------------------------------------- request proof of possession
def request_message(*, token_id: str, session_id: str, nonce: str, tool: str, args: dict) -> bytes:
    return b"guardian-call-v1\0" + canonical_bytes(
        {"token_id": token_id, "session_id": session_id, "nonce": nonce, "tool": tool, "args": args}
    )


def sign_request(
    holder: KeyPair, *, token: dict, session_id: str, tool: str, args: dict, nonce: str | None = None
) -> dict:
    nonce = nonce or secrets.token_urlsafe(16)
    msg = request_message(token_id=token["blocks"][0]["id"], session_id=session_id, nonce=nonce, tool=tool, args=args)
    return {
        "session_id": session_id,
        "tool": tool,
        "args": args,
        "token": token,
        "nonce": nonce,
        "proof": b64e(holder.sign(msg)),
    }


def verify_request(req: dict, v: Verified) -> None:
    if req.get("session_id") != v.session_id:
        raise TokenError("token is for another session")
    nonce = req.get("nonce")
    if not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
        raise TokenError("nonce missing or malformed")
    msg = request_message(token_id=v.token_id, session_id=v.session_id, nonce=nonce, tool=req["tool"], args=req["args"])
    try:
        proof = b64d(req.get("proof", ""))
    except Exception as e:
        raise TokenError("malformed proof") from e
    if not verify(v.holder_key, proof, msg):
        raise TokenError("proof of possession failed")
