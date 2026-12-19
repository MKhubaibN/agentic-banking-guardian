"""Probe the model providers without any customer data (LLM-01).

    python -m guardian.agent.check            # every keyless endpoint, then local Ollama
    python -m guardian.agent.check auto       # the fallback chain the web app uses with GUARDIAN_ASSISTANT_MODEL=auto

Each probe sends one made-up request ("what is my balance?") with the real tool list and reports whether
the provider answered, whether it asked for a tool, and how long it took.
"""

from __future__ import annotations

import sys
import time

from guardian.agent.providers import ProviderError, from_spec, keyless_endpoints
from guardian.agent.tools import SYSTEM, TOOLS

PROBE_SYSTEM = SYSTEM.format(payees="- Test (Test Payee), id 00000000-0000-0000-0000-000000000001", inbox="(empty)")


def probe(spec: str) -> tuple[bool, str]:
    t0 = time.monotonic()
    try:
        p = from_spec(spec)
        turn = p.complete(PROBE_SYSTEM, [{"role": "user", "content": "What is my balance?"}], TOOLS)
    except (ProviderError, ValueError) as e:
        return False, f"{spec}: FAILED after {time.monotonic() - t0:.1f}s: {str(e)[:160]}"
    served = getattr(p, "served", None)
    calls = ",".join(c["name"] for c in turn.tool_calls) or "no tool"
    return True, f"{spec}: OK in {time.monotonic() - t0:.1f}s, {calls}" + (f" (served by {served})" if served else "")


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    specs = argv or [f"keyless:{n}" for n in keyless_endpoints()] + ["ollama:llama3.1:8b"]
    ok = False
    for s in specs:
        good, line = probe(s)
        ok = ok or good
        print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
