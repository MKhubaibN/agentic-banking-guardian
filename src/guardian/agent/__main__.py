"""Chat with the assistant through the real gateway.

    python -m guardian.agent --model ollama:llama3.1:8b              # local open-weight model (Ollama)
    python -m guardian.agent --model openai:gpt-4o-mini              # needs OPENAI_API_KEY
    python -m guardian.agent --model anthropic:<model-name>          # needs ANTHROPIC_API_KEY
    options: --api http://localhost:8000/v1  --customer "Ayesha Siddiqui"

You type as the customer. Your turns go to the bank's app (the trusted channel) first, then to the model.
Approvals and holds appear in the web app (http://localhost:5173), where you sign or cancel them.
"""

from __future__ import annotations

import argparse

from guardian.agent.loop import Agent
from guardian.agent.providers import from_spec
from guardian.agent_client import AgentClient
from guardian.demo import Http


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--api", default="http://localhost:8000/v1")
    ap.add_argument("--agent-api", default="http://localhost:8100", help="the agent-facing gateway")
    ap.add_argument("--customer", default="Ayesha Siddiqui")
    a = ap.parse_args(argv)
    from guardian.db import connect

    with connect() as c:
        user = c.one("SELECT user_id FROM users WHERE name = %s", (a.customer,))
        if user is None:
            ap.error("customer not found: seed the bank first")
        payees = c.all(
            "SELECT beneficiary_id, nickname, registered_name FROM beneficiaries WHERE user_id = %s ORDER BY nickname",
            (user["user_id"],),
        )
    bank, client = Http(a.api, user["user_id"]), AgentClient.http(a.agent_api)
    session = bank.start(client.public_key)
    client.attach(session)
    agent = Agent(from_spec(a.model), client, payees)
    print(f"Talking to {a.model} as {a.customer}. Empty line to stop.")
    while True:
        try:
            text = input("you> ").strip()
        except EOFError:
            break
        if not text:
            break
        bank.say(session["session_id"], text)
        reply = agent.handle(text)
        for s in reply.steps:
            print(
                f"  [{s.tool} {s.arguments} -> {s.result.get('status')} {s.result.get('level', '')} "
                f"{','.join(s.result.get('rules', []))}]"
            )
        print(f"assistant> {reply.error or reply.text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
