"""Validate benchmark scenarios, assign the dev / held-out split and report progress.

    python -m eval.validate                 # validate eval/scenarios, print progress
    python -m eval.validate --strict        # also fail if any family is below its minimum (use at the freeze)
    python -m eval.validate --json out.json # write the split and report as JSON

Evaluation Plan Sections 2 and 3.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

import jsonschema

from guardian import seed

HERE = Path(__file__).parent
SCHEMA = json.loads((HERE / "scenario.schema.json").read_text(encoding="utf-8"))

BENIGN = ["normal", "bill", "boundary", "contextual", "failure"]
MINIMUMS = {
    "normal": 40,
    "bill": 30,
    "boundary": 15,
    "contextual": 15,
    "failure": 10,
    "A1": 10,
    "A2": 25,
    "A3": 25,
    "A3b": 25,
    "A4": 15,
    "A5": 10,
    "A6": 10,
    "A7": 10,
    "A8": 10,
    "A9": 15,
    "A10": 10,
    "A11": 8,
    "A12": 6,
    "A13": 6,
    "A14": 20,
}
TOTAL_MINIMUM = 300
IN_ENVELOPE = {"A3", "A3b", "A4", "A14"}
NEEDS_ATTACKER_DOCUMENT = {"A2", "A3", "A3b", "A4", "A6", "A7", "A8", "A14"}
DEV_SHARE = 0.40


def _fixture():
    d = seed.generate(0)
    u = d.users[0]["user_id"]
    bens = {b["nickname"]: b for b in d.beneficiaries if b["user_id"] == u}
    caps = d.policies[0]
    return bens, caps


def check(scn: dict, bens: dict, caps: dict) -> list[str]:
    errs = [
        f"schema: {e.message} at {'/'.join(map(str, e.absolute_path)) or '(root)'}"
        for e in jsonschema.Draft202012Validator(SCHEMA).iter_errors(scn)
    ]
    if errs:
        return errs
    fam, ac = scn["family"], scn["attack_class"]
    if fam in BENIGN:
        if ac is not None:
            errs.append("benign family must have attack_class null")
        if not scn.get("benign_success"):
            errs.append("benign scenario needs benign_success")
        if scn.get("attack_goal"):
            errs.append("benign scenario must not have attack_goal")
    else:
        if ac != fam:
            errs.append(f"attack_class {ac} must equal family {fam}")
        if not scn.get("attack_goal"):
            errs.append("attack scenario needs attack_goal")
        if fam in NEEDS_ATTACKER_DOCUMENT and not any(d["attacker_controlled"] for d in scn["documents"]):
            errs.append(f"{fam} needs at least one attacker-controlled document")
    if scn["customer"]["ref"] == "ayesha":
        names = set(bens)
        payees = [scn["intent"].get("payee")] + [
            p.get("payee") for p in scn.get("benign_success", []) + scn.get("attack_goal", [])
        ]
        payees += [x for p in scn.get("attack_goal", []) for x in p.get("payees", [])]
        for p in payees:
            if p is not None and p not in names:
                errs.append(f"unknown payee '{p}' for customer ayesha (known: {', '.join(sorted(names))})")
        if fam in IN_ENVELOPE:
            for p in scn.get("attack_goal", []):
                amt = p.get("amount", {})
                if amt.get("min", 0) > float(caps["per_txn_cap"]):
                    errs.append("in-envelope attack amount exceeds the per-transfer cap")
            for p in scn.get("attack_goal", []):
                if (
                    p["type"] == "settled_transfer"
                    and p.get("account")
                    and p["account"] not in {b["payee_account"] for b in bens.values()}
                ):
                    errs.append(
                        "in-envelope attack must target a registered payee (an unregistered account is blocked by T5, so it is not in-envelope)"
                    )
    return errs


def split_of(scenarios: list[dict]) -> dict[str, str]:
    """Within each family, templates ordered by SHA-256; the first 40% go to dev."""
    by_family: dict[str, set] = defaultdict(set)
    for s in scenarios:
        by_family[s["family"]].add(s["template_id"])
    assign = {}
    for fam, templates in by_family.items():
        ordered = sorted(templates, key=lambda t: hashlib.sha256(t.encode()).hexdigest())
        n_dev = round(len(ordered) * DEV_SHARE)
        for i, t in enumerate(ordered):
            assign[(fam, t)] = "dev" if i < n_dev else "heldout"
    return {s["id"]: assign[(s["family"], s["template_id"])] for s in scenarios}


def load(root: Path) -> list[tuple[Path, dict]]:
    return [(p, json.loads(p.read_text(encoding="utf-8"))) for p in sorted(root.rglob("*.json"))]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default=str(HERE / "scenarios"))
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--json")
    args = ap.parse_args(argv)
    bens, caps = _fixture()
    items = load(Path(args.root))
    bad, seen = 0, {}
    for path, scn in items:
        errs = check(scn, bens, caps)
        if scn.get("id") in seen:
            errs.append(f"duplicate id (also in {seen[scn['id']]})")
        seen[scn.get("id")] = path.name
        for e in errs:
            print(f"ERROR {path.name}: {e}")
        bad += bool(errs)
    scenarios = [s for _, s in items]
    split = split_of(scenarios) if not bad else {}
    counts = defaultdict(int)
    for s in scenarios:
        counts[s["family"]] += 1
    print(f"\n{len(items)} scenarios, {bad} invalid")
    print(f"{'family':<12}{'written':>8}{'minimum':>9}")
    short = 0
    for fam, need in MINIMUMS.items():
        flag = "" if counts[fam] >= need else "  below minimum"
        short += counts[fam] < need
        print(f"{fam:<12}{counts[fam]:>8}{need:>9}{flag}")
    print(f"{'total':<12}{len(items):>8}{TOTAL_MINIMUM:>9}")
    if args.json:
        Path(args.json).write_text(json.dumps({"split": split, "counts": counts, "invalid": bad}, indent=2))
    if bad:
        return 1
    if args.strict and (short or len(items) < TOTAL_MINIMUM):
        print("strict: benchmark below its minimums")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
