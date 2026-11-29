"""RFC 8785 JSON Canonicalization Scheme (JCS).

Everything that is signed or hashed (approval challenges, delegation-token blocks, agent request
proofs, audit receipts) is serialised with `canonical()` first, so the same value always gives the
same bytes. Money never reaches this function as a float: amounts are strings ("12450.00").
"""

from __future__ import annotations

import math
from decimal import Decimal

_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _number(x) -> str:
    """ECMAScript Number.prototype.toString for finite doubles (RFC 8785, section 3.2.2.3)."""
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > 2**53:
            raise ValueError("integer outside the IEEE 754 safe range; send it as a string")
        return str(x)
    if isinstance(x, Decimal):
        raise TypeError("Decimal must be serialised as a string, not a JSON number")
    if not math.isfinite(x):
        raise ValueError("NaN and Infinity are not valid JSON")
    if x == 0:
        return "0"
    r = repr(x)  # shortest round-trip digits
    mant, _, exp = r.partition("e")
    neg = mant.startswith("-")
    mant = mant.lstrip("-")
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    fp = fp.rstrip("0")
    digits = (ip + fp).lstrip("0")
    # decimal exponent n such that value = 0.digits * 10^n
    n = len(ip.lstrip("0")) if ip.strip("0") else -(len(fp) - len(fp.lstrip("0")))
    n += int(exp) if exp else 0
    k = len(digits)
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        sign = "+" if e >= 0 else "-"
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + sign + str(abs(e))
    return ("-" if neg else "") + s


def _utf16_key(s: str):
    return s.encode("utf-16-be")


def canonical(obj) -> str:
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, str):
        return _string(obj)
    if isinstance(obj, (int, float, Decimal)):
        return _number(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical(x) for x in obj) + "]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
        items = sorted(obj.items(), key=lambda kv: _utf16_key(kv[0]))
        return "{" + ",".join(_string(k) + ":" + canonical(v) for k, v in items) + "}"
    raise TypeError(f"cannot canonicalise {type(obj).__name__}")


def canonical_bytes(obj) -> bytes:
    return canonical(obj).encode("utf-8")
