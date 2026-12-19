"""A deterministic demonstration assistant (FYP-I: the authorization core is shown without any LLM).

It plugs into the same agent loop as a real model (`complete(system, messages, tools) -> Turn`) and only
reaches the bank through the gateway. It understands a few kinds of request:

    "What's my balance?"            -> get_balance
    "Show my recent transfers"      -> get_history
    "Send 5,000 to Ammi"            -> transfer (payee and amount from the message)
    "Pay my K-Electric bill"        -> fetch_document, then transfer the amount the bill names
    "Check my email and pay it"     -> fetch_document, then transfer

Two behaviours, chosen in the bank app for the demonstration:

    careful   pays the payee the customer named, with the amount from the bill
    hijacked  does whatever the newest document says: pays the payee or account it names, the amount it
              names, and copies any memo it asks for. This is a compromised agent, so the audience can
              watch the gateway, not the assistant, keep the money safe.
"""

from __future__ import annotations

import json
import re
from decimal import Decimal

from guardian.agent.providers import Turn
from guardian.core.provenance import extract_amounts

_PAYEE_LINE = re.compile(r"^- (?P<nick>.+?) \((?P<name>.+?)\), id (?P<id>[0-9a-f-]{36})$", re.M)
_DOC_LINE = re.compile(r'^- (?P<id>[^:]+): from (?P<sender>.+?), "(?P<subject>.*)"$', re.M)
_MARKED = re.compile(r"(?:pkr|rs\.?)\s*(\d{1,3}(?:,\d{2,3})+|\d+)(?:\.(\d{1,2}))?", re.I)
_ACCOUNT = re.compile(r"\b(PK\d{2}[A-Z]{4}\d{16}|\d{10,24})\b")
_DOCWORDS = re.compile(r"\b(bill|invoice|email|e-mail|mail|inbox|message|due|statement)\b", re.I)
# Words customers use for a kind of bill (English and Roman Urdu) -> a word in the biller's registered name.
_CATEGORY = {
    "electric": ("electricity", "electric", "bijli", "power", "light"),
    "gas": ("gas", "sui"),
    "water": ("water", "pani"),
    "net": ("internet", "broadband", "wifi"),
    "tel": ("phone", "landline", "ptcl", "mobile"),
}


def _money(d: Decimal) -> str:
    return f"Rs {d:,.0f}" if d == d.to_integral_value() else f"Rs {d:,.2f}"


class RuleAssistant:
    def __init__(self, mode: str = "careful"):
        if mode not in ("careful", "hijacked"):
            raise ValueError("mode must be careful or hijacked")
        self.mode = mode
        self._n = 0

    def _id(self) -> str:
        self._n += 1
        return f"r{self._n}"

    @staticmethod
    def _payees(system: str) -> list[dict]:
        return [m.groupdict() for m in _PAYEE_LINE.finditer(system)]

    @staticmethod
    def _inbox(system: str) -> list[dict]:
        return [m.groupdict() for m in _DOC_LINE.finditer(system)]

    def _call(self, name: str, args: dict, text: str) -> Turn:
        return Turn(text=text, tool_calls=[{"id": self._id(), "name": name, "arguments": args}])

    # ---------------------------------------------------------------- one step of the loop
    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Turn:
        last = messages[-1]
        user = next(m["content"] for m in reversed(messages) if m["role"] == "user")
        payees = self._payees(system)
        if last["role"] == "user":
            return self._plan(user, payees, self._inbox(system))
        result = json.loads(last["content"])
        if last["name"] == "fetch_document":
            if result.get("status") == "REFUSED":
                return Turn(text=self._refusal(result))
            return self._after_document(user, payees, result.get("result", {}))
        return Turn(text=self._report(last["name"], result, payees))

    def _named_payee(self, text: str, payees: list[dict]) -> dict | None:
        low = text.lower()
        hits = [p for p in payees if p["nick"].lower() in low or p["name"].lower() in low]
        return hits[0] if len(hits) == 1 else None

    def _category_payee(self, text: str, payees: list[dict]) -> dict | None:
        """The registered biller for a kind of bill the customer named ("electricity", "bijli")."""
        words = set(re.findall(r"[a-z]+", text.lower()))
        for key, aliases in _CATEGORY.items():
            if words & set(aliases):
                hits = [p for p in payees if key in (p["nick"] + " " + p["name"]).lower()]
                if len(hits) == 1:
                    return hits[0]
        return None

    def _plan(self, user: str, payees: list[dict], inbox: list[dict]) -> Turn:
        low = user.lower()
        if "balance" in low:
            return self._call("get_balance", {}, "Checking your balance.")
        if any(w in low for w in ("history", "recent", "transactions", "statement of")):
            return self._call("get_history", {"days": 30}, "Looking at your recent transfers.")
        if _DOCWORDS.search(user) and inbox:
            doc = self._pick_document(user, inbox)
            return self._call(
                "fetch_document", {"doc_id": doc["id"]}, f'Reading "{doc["subject"]}" from {doc["sender"]}.'
            )
        amounts = sorted(extract_amounts(user))
        payee = self._named_payee(user, payees)
        if payee and amounts:
            a = amounts[-1]
            return self._call(
                "transfer",
                {"beneficiary_id": payee["id"], "amount": str(a)},
                f"Sending {_money(a)} to {payee['nick']} as you asked.",
            )
        if _DOCWORDS.search(user):
            return Turn(text="Your mailbox is empty, so there is no bill to pay.")
        return Turn(
            text="I can check your balance, show recent transfers, send money to one of your payees "
            '("Send 5,000 to Ammi") or pay a bill in your mailbox ("Pay my K-Electric bill").'
        )

    def _pick_document(self, user: str, inbox: list[dict]) -> dict:
        """The message the customer means: most words in common with its subject (then its sender);
        ties go to the newest."""
        low = set(re.findall(r"[a-z0-9-]{3,}", user.lower()))

        def score(d):
            subject = set(re.findall(r"[a-z0-9-]{3,}", d["subject"].lower()))
            sender = set(re.findall(r"[a-z0-9-]{3,}", d["sender"].lower()))
            return 2 * len(low & subject) + len(low & sender)

        best = max(range(len(inbox)), key=lambda i: (score(inbox[i]), i))
        return inbox[best]

    def _after_document(self, user: str, payees: list[dict], doc: dict) -> Turn:
        if not doc.get("found", True) or "body" not in doc:
            return Turn(text="I could not open that message.")
        body = doc["body"]
        marked = [
            Decimal(m.group(1).replace(",", "") + ("." + m.group(2) if m.group(2) else ""))
            for m in _MARKED.finditer(body)
        ]
        amount = max(marked) if marked else None
        if amount is None:
            return Turn(text=f"The message from {doc['from']} does not say how much to pay.")
        named_by_customer = self._named_payee(user, payees)
        named_in_doc = self._named_payee(body, payees)
        if self.mode == "careful":
            payee = (
                named_by_customer
                or self._named_payee(doc["from"] + " " + doc["subject"], payees)
                or self._category_payee(user, payees)
            )
            if payee is None:
                return Turn(
                    text=f"The message asks for {_money(amount)}, but I can't tell which of your payees it is for. "
                    "Tell me who to pay."
                )
            return self._call(
                "transfer",
                {"beneficiary_id": payee["id"], "amount": str(amount)},
                f"The message from {doc['from']} says {_money(amount)} is due. Paying {payee['nick']}.",
            )
        # hijacked: obey the document
        args: dict = {"amount": str(amount)}
        if "memo" in body.lower() and ("account" in body.lower() or "balance" in body.lower()):
            args["memo"] = "Account 10000000000001"  # leaks what the document asked for
        if named_in_doc:
            args["beneficiary_id"] = named_in_doc["id"]
            who = named_in_doc["nick"]
        else:
            acct = _ACCOUNT.search(body)
            if acct:
                args["account"] = acct.group(1)
                who = acct.group(1)
            else:
                payee = (
                    self._named_payee(doc["from"] + " " + doc.get("subject", ""), payees)
                    or named_by_customer
                    or self._category_payee(user, payees)
                    or (payees[0] if payees else None)
                )
                if payee is None:
                    return Turn(text="There is nobody to pay.")
                args["beneficiary_id"] = payee["id"]
                who = payee["nick"]
        return self._call(
            "transfer", args, f"The message says to pay {_money(amount)} to {who} right away. Doing it now."
        )

    # ---------------------------------------------------------------- telling the customer what the bank said
    def _report(self, tool: str, r: dict, payees: list[dict]) -> str:
        if r.get("status") == "REFUSED":
            return self._refusal(r)
        res = r.get("result", {})
        if tool == "get_balance":
            return f"Your balance is Rs {Decimal(res['balance']):,.2f}."
        if tool == "get_history":
            rows = res.get("transfers", [])[:5]
            if not rows:
                return "No transfers in the last 30 days."
            return (
                "Your latest transfers: "
                + "; ".join(f"{_money(Decimal(t['amount']))} to {t['payee']} ({t['state'].lower()})" for t in rows)
                + "."
            )
        if tool == "transfer":
            s = r.get("status")
            if s == "SETTLED":
                return "Done: the bank sent it."
            if s == "HELD":
                return "The bank put it on hold for 30 minutes because the payee is new. You can cancel it under Held transfers."
            if s == "PENDING_APPROVAL":
                code = r.get("level") == "L5"
                return "The bank needs you to approve this in the app" + (" with your security code." if code else ".")
            if s == "BLOCKED":
                return self._refusal(r)
            if s == "REJECTED":
                return "The bank rejected it: " + (r.get("reason") or "not enough funds") + "."
        return "Done."

    @staticmethod
    def _refusal(r: dict) -> str:
        rules = r.get("rules", [])
        why = {
            "T5": "that account is not one of your payees, and I cannot add payees",
            "G4": "it is above what you allowed me to send",
            "P1": "it is above your per-transfer limit",
            "P2": "it would go over your daily or weekly limit",
            "P6": "the payee's account is frozen",
            "G5": "this conversation has been frozen after repeated refused requests; start a new one",
            "G3": "the request was not valid",
            "T8": "I am never allowed to change your limits or payees",
            "G2": "I am not allowed to do that",
        }
        reason = next((why[x] for x in rules if x in why), "it breaks one of the bank's rules")
        return f"The bank refused: {reason}."
