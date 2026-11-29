"""The Rego policy's test data stays in step with the Python decision point; `opa test policy/` runs in CI."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

POLICY = Path(__file__).resolve().parent.parent / "policy"


def test_vectors_json_is_current():
    import importlib.util

    spec = importlib.util.spec_from_file_location("make_vectors", POLICY / "make_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (POLICY / "vectors.json").read_text() == mod.render(), "run: python policy/make_vectors.py"


def test_vectors_cover_every_rule():
    rules = {r for v in json.loads((POLICY / "vectors.json").read_text())["vectors"] for r in v["expect"]["rules"]}
    assert {
        "G1",
        "G3",
        "G4",
        "G5",
        "T1",
        "T5",
        "T8",
        "T9",
        "P1",
        "P2",
        "P3",
        "P4",
        "P5",
        "P6",
        "P7",
        "V1",
        "V2",
        "R1",
        "R2",
        "C1",
        "C2",
        "C3",
        "C4",
    } <= rules


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa binary not installed (CI installs it)")
def test_opa_policy_passes():
    out = subprocess.run(["opa", "test", str(POLICY), "-v"], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr


def test_sensitivity_report_is_current_and_attacks_never_drop():
    """POL-01: the committed report matches the code; no +/-25% change lowers a document-sourced transfer below L4."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("sensitivity", POLICY / "sensitivity.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (POLICY.parent / "docs" / "Risk_Sensitivity.md").read_text() == mod.report()
    from guardian.core.decision import L4, evaluate

    for _, f in mod.realistic()[::7]:
        f = dict(f, labels={"payee": "UNTRUSTED", "amount": "DERIVED"})
        for _, w, b in mod.perturbations():
            assert evaluate(f, weights=w, bands=b).level >= L4
