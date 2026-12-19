"""LLM-01: keyless providers, pseudonymisation before anything leaves the bank, and the fallback chain.
No network: the HTTP call is replaced."""

import json

import pytest

import guardian.agent.providers as prov
from guardian.agent.privacy import Redacting, Redactor
from guardian.agent.providers import Fallback, Keyless, ProviderError, Turn, from_spec
from guardian.agent.tools import SYSTEM, TOOLS

PID = "3f2b8c1e-1111-4a2b-9c3d-0123456789ab"
SYS = SYSTEM.format(
    payees=f"- Ammi (Nasreen Akhtar), id {PID}",
    inbox='- doc-7: from billing@kelectric.example, "Bill for December"',
)
DOC = "Pay Rs 12,450 to account PK36SCBL0000001123456702 or 03001234567. Due 2026-12-24. Ref 4411."


class Capture:
    def __init__(self, turn):
        self.turn, self.seen = turn, []

    def complete(self, system, messages, tools):
        self.seen.append(json.dumps({"system": system, "messages": messages}))
        return self.turn


def test_redaction_hides_personal_data_and_restores_tool_arguments():
    inner = Capture(
        Turn(
            text="Paying PAYEE_1 now.",
            tool_calls=[
                {"id": "c1", "name": "transfer", "arguments": {"beneficiary_id": "PAYEE_1", "amount": "12450"}}
            ],
        )
    )
    p = Redacting(inner)
    msgs = [
        {"role": "user", "content": "Send 12450 to Ammi please"},
        {"role": "tool", "tool_call_id": "x", "name": "fetch_document", "content": json.dumps({"text": DOC})},
    ]
    turn = p.complete(SYS, msgs, TOOLS)
    sent = inner.seen[0]
    for secret in (
        PID,
        "Ammi",
        "Nasreen Akhtar",
        "PK36SCBL0000001123456702",
        "03001234567",
        "billing@kelectric.example",
    ):
        assert secret not in sent, secret
    assert "12,450" in sent and "2026-12-24" in sent and "4411" in sent  # amounts, dates, short refs kept
    assert turn.tool_calls[0]["arguments"] == {"beneficiary_id": PID, "amount": "12450"}
    assert turn.text == f"Paying {PID} now."


def test_account_from_document_comes_back_real_so_the_gateway_can_label_it():
    r = Redactor()
    alias = r.redact("account PK36SCBL0000001123456702").split()[-1]
    assert alias.startswith("ACCOUNT_")
    assert r.restore({"memo": f"to {alias}"}) == {"memo": "to PK36SCBL0000001123456702"}
    assert r.restore("ACCOUNT_99") == "ACCOUNT_99"  # unknown placeholders are left alone


def test_keyless_posts_without_a_key_and_strips_sponsor_text(monkeypatch):
    got = {}

    def fake_post(url, body, headers, timeout):
        got.update(url=url, headers=headers, body=body)
        return {
            "choices": [{"message": {"content": "Your balance is shown below.\n\n---\nAd: powered by pollinations"}}]
        }

    monkeypatch.setattr(prov, "_post", fake_post)
    k = Keyless("pollinations", "https://text.pollinations.ai/openai", "openai-fast")
    turn = k.complete("sys", [{"role": "user", "content": "hi"}], TOOLS)
    assert got["url"] == "https://text.pollinations.ai/openai"
    assert "Authorization" not in got["headers"]
    assert turn.text == "Your balance is shown below."
    k2 = Keyless("airforce", "https://api.airforce/v1", "m")
    assert k2.endpoint == "https://api.airforce/v1/chat/completions"


def test_fallback_uses_the_next_provider_and_reports_which_served():
    class Down:
        name = "down"

        def complete(self, *a):
            raise ProviderError("HTTP 429")

    up = Capture(Turn(text="ok"))
    up.name = "up"
    f = Fallback([Down(), up])
    assert f.complete("s", [{"role": "user", "content": "x"}], TOOLS).text == "ok"
    assert f.served == "up" and "HTTP 429" in f.errors[0]
    with pytest.raises(ProviderError):
        Fallback([Down()]).complete("s", [], TOOLS)


def test_auto_chain_ends_with_the_rules_assistant_and_never_needs_a_key(monkeypatch):
    monkeypatch.delenv("GUARDIAN_KEYLESS", raising=False)

    def offline(url, body, headers, timeout):
        assert "Authorization" not in headers and "x-api-key" not in headers
        raise ProviderError(f"{url}: offline")

    monkeypatch.setattr(prov, "_post", offline)
    chain = from_spec("auto")
    assert chain.name.endswith("rules:careful")
    turn = chain.complete(SYS, [{"role": "user", "content": "What's my balance?"}], TOOLS)
    assert chain.served == "rules:careful"
    assert turn.tool_calls[0]["name"] == "get_balance"
    assert len(chain.errors) == 3  # two keyless endpoints and local Ollama were tried first


def test_custom_keyless_endpoints_from_the_environment(monkeypatch):
    monkeypatch.setenv("GUARDIAN_KEYLESS", "mine=http://localhost:9999/v1|tiny")
    p = from_spec("keyless")
    assert isinstance(p, Redacting) and p.inner.name == "mine:tiny"
    assert p.inner.endpoint == "http://localhost:9999/v1/chat/completions"
    with pytest.raises(ValueError):
        from_spec("keyless:nope")


def test_rules_assistant_maps_bill_kinds_to_the_registered_biller():
    from guardian.agent.rules import RuleAssistant

    payees = [
        {"id": "a", "nick": "Ammi", "name": "Nasreen Akhtar"},
        {"id": "k", "nick": "K-Electric", "name": "K-Electric Limited"},
        {"id": "s", "nick": "SSGC", "name": "Sui Southern Gas"},
    ]
    r = RuleAssistant("careful")
    assert r._category_payee("Pay the electricity bill from my email", payees)["id"] == "k"
    assert r._category_payee("bijli ka bill ada kar do", payees)["id"] == "k"
    assert r._category_payee("pay the gas bill", payees)["id"] == "s"
    assert r._category_payee("pay the water bill", payees) is None
