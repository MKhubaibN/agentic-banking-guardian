"""Ed25519 keys, signatures and base64url helpers (via the `cryptography` package), plus TOTP."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


class KeyPair:
    def __init__(self, private: Ed25519PrivateKey):
        self._sk = private
        self.public = private.public_key().public_bytes(**_RAW)

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "KeyPair":
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def seed(self) -> bytes:
        return self._sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @property
    def public_b64(self) -> str:
        return b64e(self.public)

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg)


def verify(public: bytes, signature: bytes, msg: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def key_id(public: bytes) -> str:
    """Short stable identifier for a public key."""
    return "k_" + b64e(sha256(public)[:12])


# ---------------------------------------------------------------- step-up codes (RFC 6238 TOTP)
def totp(secret: bytes, at: float, step: int = 30, digits: int = 6) -> tuple[str, int]:
    counter = int(at // step)
    mac = hmac.new(secret, struct.pack("!Q", counter), "sha1").digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack("!I", mac[off : off + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code:0{digits}d}", counter


def totp_check(secret: bytes, code: str, at: float, last_counter: int, window: int = 1) -> int | None:
    """Return the matching counter (to be stored so the code works once), or None."""
    for d in range(-window, window + 1):
        cand, counter = totp(secret, at + d * 30)
        if counter > last_counter and hmac.compare_digest(cand, code):
            return counter
    return None


def new_secret() -> bytes:
    return os.urandom(20)
