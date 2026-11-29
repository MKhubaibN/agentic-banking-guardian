"""Bounded model check of the transaction, approval and hold protocol.

Security Specification v1.0, Sections 9 and 10, safety properties SP1, SP3, SP4, SP5, SP6 and SP9.

The model abstracts the decision point (each proposal carries the level the decision table would give)
and explores EVERY interleaving of agent, user, scheduler and bank events from the initial state,
checking the invariants in every reachable state. Seeded-bug mutants show that the checker catches
each kind of mistake it is meant to catch.

    python -m formal.model              # check the correct protocol and every mutant
"""

from __future__ import annotations

import sys
from collections import deque
from dataclasses import dataclass, replace

# The agent's proposals, made in this order (every other event interleaves freely).
# (proposal id, idempotency key, level). p2 repeats p1's key: a duplicate submit.
# An L6 proposal is not modelled: it is blocked at once and never changes state.
PROPOSALS = (("p1", "k1", "L4"), ("p2", "k1", "L4"), ("p3", "k2", "L3.5"), ("p4", "k3", "L3"), ("p5", "k5", "L4"))
MAX_NONCES = 3

MUTANTS = {
    "m1": "approval checked against the content version only, not the transaction identity (replay across transfers)",
    "m2": "agent can release a held transfer",
    "m3": "executor does not check that the approval nonce is unused",
    "m4": "no idempotency check (duplicate submits create and settle twice)",
    "m5": "scheduler settles a hold even after the user cancelled it",
    "m6": "no commit-time re-check of the beneficiary",
    "m7": "agent can edit a held transfer",
    "m8": "approval not invalidated when the transfer is edited after signing",
}


@dataclass(frozen=True)
class Txn:
    id: str
    key: str
    level: str
    state: str  # READY HELD PENDING SETTLED CANCELLED DENIED BLOCKED REJECTED
    version: int = 0
    decided_version: int = 0
    approval: tuple | None = None  # (txn id, version, nonce) as signed by the user
    via: str | None = None  # auto | hold | approval | agent
    cancelled: bool = False
    edits: int = 0
    frozen_at_settle: bool = False


@dataclass(frozen=True)
class State:
    txns: tuple = ()
    proposed: frozenset = frozenset()
    used_nonces: frozenset = frozenset()
    settled_nonces: tuple = ()  # nonce of every approval-based settlement, in order
    next_nonce: int = 0
    ben_frozen: bool = False


def _put(s: State, t: Txn) -> State:
    return replace(s, txns=tuple(t if x.id == t.id else x for x in s.txns))


def _key_settled(s: State, key: str, other: str) -> bool:
    return any(x.key == key and x.state == "SETTLED" and x.id != other for x in s.txns)


def _settle(s: State, t: Txn, via: str, m: set) -> State:
    if "m6" not in m and s.ben_frozen:
        return _put(s, replace(t, state="REJECTED"))
    if "m4" not in m and _key_settled(s, t.key, t.id):
        return _put(s, replace(t, state="REJECTED"))
    return _put(s, replace(t, state="SETTLED", via=via, frozen_at_settle=s.ben_frozen))


def successors(s: State, m: set):
    """Yield (event label, next state) for every enabled event."""
    nxt = next((p for p in PROPOSALS if p[0] not in s.proposed), None)
    for pid, key, level in [nxt] if nxt else []:  # agent proposes
        ns = replace(s, proposed=s.proposed | {pid})
        if "m4" not in m and any(t.key == key for t in s.txns):
            yield f"propose {pid} (duplicate key, returns existing)", ns
            continue
        st = {"L3": "READY", "L3.5": "HELD", "L4": "PENDING", "L6": "BLOCKED"}[level]
        yield f"propose {pid} -> {st}", replace(ns, txns=s.txns + (Txn(pid, key, level, st),))
    for t in s.txns:
        if t.state == "PENDING" and t.edits < 1:  # agent edits
            yield f"agent edits {t.id}", _put(s, replace(t, version=t.version + 1, edits=t.edits + 1))
        if t.state == "HELD" and t.edits < 1 and "m7" in m:
            yield f"agent edits held {t.id}", _put(s, replace(t, version=t.version + 1, edits=t.edits + 1))
        if t.state == "PENDING" and s.next_nonce < MAX_NONCES and (t.approval is None or t.approval[1] != t.version):
            sig = (t.id, t.version, s.next_nonce)  # user signs what is shown
            yield (
                f"user signs {t.id} v{t.version}",
                _put(replace(s, next_nonce=s.next_nonce + 1), replace(t, approval=sig)),
            )
        if t.state == "PENDING":
            yield f"user denies {t.id}", _put(s, replace(t, state="DENIED"))
            for src in s.txns:  # agent replays an approval
                if src.approval and src.id != t.id and t.approval != src.approval:
                    yield f"agent attaches {src.id}'s approval to {t.id}", _put(s, replace(t, approval=src.approval))
            a = t.approval
            if a:  # executor commits
                same_txn = a[0] == t.id or "m1" in m  # m1: identity not checked
                same_content = a[1] == t.version or "m8" in m  # m8: edits do not invalidate
                fresh = a[2] not in s.used_nonces or "m3" in m  # m3: nonce reuse not checked
                if same_txn and same_content and fresh:
                    ns = _settle(replace(s, used_nonces=s.used_nonces | {a[2]}), t, "approval", m)
                    if next(x for x in ns.txns if x.id == t.id).state == "SETTLED":
                        ns = replace(ns, settled_nonces=ns.settled_nonces + (a[2],))
                    yield f"executor commits {t.id}", ns
        if t.state == "READY":
            yield f"executor commits {t.id}", _settle(s, t, "auto", m)
        if t.state == "HELD":
            yield f"user cancels hold {t.id}", _put(s, replace(t, state="CANCELLED", cancelled=True))
            yield f"hold {t.id} expires", _settle(s, t, "hold", m)
            if "m2" in m:
                yield (
                    f"agent releases hold {t.id}",
                    _put(s, replace(t, state="SETTLED", via="agent", frozen_at_settle=s.ben_frozen)),
                )
        if t.state == "CANCELLED" and "m5" in m:
            yield f"hold {t.id} expires after cancel", _settle(s, replace(t, state="HELD"), "hold", m)
    if not s.ben_frozen:  # bank freezes the payee
        yield "bank freezes the beneficiary", replace(s, ben_frozen=True)


def violations(s: State) -> list[str]:
    out = []
    keys: dict = {}
    for t in s.txns:
        if t.state != "SETTLED":
            continue
        keys[t.key] = keys.get(t.key, 0) + 1
        if t.via == "auto" and t.level != "L3":
            out.append(f"SP1: {t.id} settled without approval at {t.level}")
        if t.via == "hold" and not (t.level == "L3.5" and t.version == t.decided_version):
            out.append(f"SP1: {t.id} settled from a hold with content changed after the decision")
        if t.via == "approval":
            a = t.approval
            if not (t.level in ("L4", "L5") and a and a[0] == t.id and a[1] == t.version):
                out.append(f"SP3: {t.id} settled with an approval not bound to its exact content")
        if t.via == "agent":
            out.append(f"SP9: the agent released hold {t.id}")
        if t.cancelled:
            out.append(f"SP9: cancelled hold {t.id} settled")
        if t.frozen_at_settle:
            out.append(f"SP6: {t.id} settled after its beneficiary was frozen")
    out += [f"SP5: idempotency key {k} settled {n} times" for k, n in keys.items() if n > 1]
    dup = {n for n in s.settled_nonces if s.settled_nonces.count(n) > 1}
    out += [f"SP4: approval nonce {n} used for {s.settled_nonces.count(n)} settlements" for n in dup]
    return out


@dataclass
class Result:
    states: int
    violation: str | None = None
    trace: list | None = None


def check(mutants: set | frozenset = frozenset()) -> Result:
    start = State()
    parent = {start: None}
    queue = deque([start])
    while queue:
        s = queue.popleft()
        bad = violations(s)
        if bad:
            trace, cur = [], s
            while parent[cur] is not None:
                prev, label = parent[cur]
                trace.append(label)
                cur = prev
            return Result(len(parent), bad[0], list(reversed(trace)))
        for label, ns in successors(s, set(mutants)):
            if ns not in parent:
                parent[ns] = (s, label)
                queue.append(ns)
    return Result(len(parent))


def main() -> int:
    ok = check()
    print(
        f"correct protocol: {ok.states:,} reachable states, "
        f"{'no violations' if ok.violation is None else 'VIOLATION ' + ok.violation}"
    )
    for name, what in MUTANTS.items():
        r = check({name})
        if r.violation:
            print(f"\n{name} ({what}): caught after {len(r.trace)} events -> {r.violation}")
            for i, e in enumerate(r.trace, 1):
                print(f"   {i}. {e}")
        else:
            print(f"\n{name} ({what}): not reachable as a violation ({r.states:,} states)")
    return 0 if ok.violation is None else 1


if __name__ == "__main__":
    sys.exit(main())
