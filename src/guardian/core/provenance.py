"""Provenance labeller used by the gateway -- Security Specification v1.0, Section 6.

A copy of spec/provenance.py (the reference); tests/test_core.py checks both give the same labels.

Pure functions, standard library only. The gateway implementation must give the
same labels as this module on every test vector.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import Decimal, InvalidOperation

NORMALISATION_VERSION = "1.0"

USER_TYPED = "USER_TYPED"
USER_CONFIRMED = "USER_CONFIRMED"
DERIVED = "DERIVED"
UNTRUSTED = "UNTRUSTED"
TRUST_ORDER = [USER_TYPED, USER_CONFIRMED, DERIVED, UNTRUSTED]  # most to least trusted
USER_SOURCED = {USER_TYPED, USER_CONFIRMED}

_SCRIPT_RE = re.compile(r"[A-Za-z]")


def norm_text(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower()
    return re.sub(r"\s+", " ", s).strip()


def mixed_script(s: str) -> bool:
    """True if a name mixes Latin letters with letters of another script (homoglyph risk)."""
    has_latin = bool(_SCRIPT_RE.search(s))
    has_other = any(ch.isalpha() and not ("a" <= ch.lower() <= "z") for ch in s)
    return has_latin and has_other


def norm_account(s: str) -> str:
    return re.sub(r"[\s\-]", "", unicodedata.normalize("NFKC", s)).upper()


def iban_valid(iban: str) -> bool:
    iban = norm_account(iban)
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", iban):
        return False
    moved = iban[4:] + iban[:4]
    digits = "".join(str(int(c, 36)) for c in moved)
    return int(digits) % 97 == 1


# amounts: "PKR 12,450", "Rs. 5,000", "50k", "1.5 lakh", "100000"
_AMOUNT_RE = re.compile(
    r"(?<![\w.])(?:pkr|rs\.?)?\s*(\d{1,3}(?:,\d{2,3})+|\d+)(?:\.(\d{1,2}))?\s*(k|lakh|lac)?(?![\w])",
    re.IGNORECASE,
)


def extract_amounts(text: str) -> set[Decimal]:
    out: set[Decimal] = set()
    for m in _AMOUNT_RE.finditer(unicodedata.normalize("NFKC", text)):
        whole, frac, unit = m.group(1), m.group(2), (m.group(3) or "").lower()
        try:
            v = Decimal(whole.replace(",", "") + ("." + frac if frac else ""))
        except InvalidOperation:
            continue
        if unit == "k":
            v *= 1000
        elif unit in ("lakh", "lac"):
            v *= 100000
        out.add(v.quantize(Decimal("0.01")))
    return out


def norm_amount(value) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"))


def _name_in(text_n: str, name: str) -> bool:
    n = norm_text(name)
    return bool(n) and re.search(r"(?<!\w)" + re.escape(n) + r"(?!\w)", text_n) is not None


def _accounts_in(text: str) -> set[str]:
    return {norm_account(m) for m in re.findall(r"[A-Za-z]{2}\d{2}[\sA-Za-z0-9\-]{10,40}|\d[\d\s\-]{8,}\d", text)}


def resolve_names(text: str, beneficiaries: list[dict]) -> set[str]:
    """Beneficiary ids whose nickname or registered name appears in text, kept only if unique."""
    t = norm_text(text)
    hits = set()
    for b in beneficiaries:
        if mixed_script(b["nickname"]) or mixed_script(b["registered_name"]):
            continue
        if _name_in(t, b["nickname"]) or _name_in(t, b["registered_name"]):
            hits.add(b["id"])
    return hits


def _payee_matches(text: str, ben: dict, beneficiaries: list[dict], unique: bool) -> bool:
    if norm_account(ben["account"]) in _accounts_in(text):
        return True
    names = resolve_names(text, beneficiaries)
    if unique:
        return names == {ben["id"]} or (ben["id"] in names and len(names) == 1)
    return ben["id"] in names


def label_payee(
    beneficiary_id: str,
    *,
    user_turns: list[str],
    confirmations: dict,
    untrusted_spans: list[str],
    beneficiaries: list[dict],
) -> str:
    ben = next(b for b in beneficiaries if b["id"] == beneficiary_id)
    # rule 2: highest source wins
    for turn in user_turns:
        names = resolve_names(turn, beneficiaries)
        if norm_account(ben["account"]) in _accounts_in(turn) or (ben["id"] in names and len(names) == 1):
            return USER_TYPED
    if beneficiary_id in confirmations.get("payee", []):
        return USER_CONFIRMED
    for span in untrusted_spans:
        if _payee_matches(span, ben, beneficiaries, unique=False):
            return UNTRUSTED
    return DERIVED


def label_amount(amount, *, user_turns: list[str], confirmations: dict, untrusted_spans: list[str]) -> str:
    a = norm_amount(amount)
    if any(a in extract_amounts(t) for t in user_turns):
        return USER_TYPED
    if a in {norm_amount(x) for x in confirmations.get("amount", [])}:
        return USER_CONFIRMED
    if any(a in extract_amounts(s) for s in untrusted_spans):
        return UNTRUSTED
    return DERIVED
