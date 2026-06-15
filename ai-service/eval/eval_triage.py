"""
Offline evaluation harness for the triage priority policy.

Loads an analyst-labeled set of (risk_score, severity, exposure, criticality)
scenarios, runs the canonical `aegis.agent.tools.derive_priority` on each, and
reports how well the deterministic policy reproduces analyst judgement:

* exact-match accuracy,
* within-one-band accuracy (P0..P4 treated as an ordered scale), and
* a compact confusion summary of the mismatches.

Runs fully offline — no LLM, no network, no embedding model. Run from the
``ai-service/`` directory::

    python eval/eval_triage.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# Make the `aegis` package importable when run as a loose script.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from aegis.agent.tools import derive_priority  # noqa: E402
from aegis.schemas import AssetCriticality, Severity, TriagePriority  # noqa: E402

LABELED_SET_PATH = Path(__file__).resolve().parent / "labeled_set.json"

# Ordered P0..P4 scale used for the "within one band" metric and band distance.
_PRIORITY_ORDER: list[TriagePriority] = [
    TriagePriority.P0_IMMEDIATE,
    TriagePriority.P1_URGENT,
    TriagePriority.P2_SCHEDULED,
    TriagePriority.P3_MONITOR,
    TriagePriority.P4_ACCEPT,
]
_PRIORITY_RANK: dict[TriagePriority, int] = {
    p: i for i, p in enumerate(_PRIORITY_ORDER)
}


def _load_labeled_set() -> list[dict]:
    """Read the labeled scenarios from disk."""
    return json.loads(LABELED_SET_PATH.read_text(encoding="utf-8"))


def evaluate(cases: list[dict]) -> dict:
    """Score `derive_priority` against the labeled cases.

    Returns a metrics dict with total/exact/within-one counts, the per-case
    rows, and a confusion list of (expected, predicted, name) mismatches.
    """
    rows: list[dict] = []
    exact = 0
    within_one = 0
    confusion: list[tuple[str, str, str]] = []

    for case in cases:
        expected = TriagePriority(case["expected_priority"])
        predicted = derive_priority(
            risk_score=float(case["risk_score"]),
            severity=Severity(case["severity"]),
            internet_facing=bool(case["internet_facing"]),
            asset_criticality=AssetCriticality(case["asset_criticality"]),
        )
        distance = abs(_PRIORITY_RANK[expected] - _PRIORITY_RANK[predicted])
        is_exact = distance == 0
        if is_exact:
            exact += 1
        if distance <= 1:
            within_one += 1
        else:
            confusion.append((expected.value, predicted.value, case["name"]))
        rows.append(
            {
                "name": case["name"],
                "expected": expected,
                "predicted": predicted,
                "distance": distance,
            }
        )

    total = len(cases)
    return {
        "total": total,
        "exact": exact,
        "within_one": within_one,
        "exact_accuracy": exact / total if total else 0.0,
        "within_one_accuracy": within_one / total if total else 0.0,
        "rows": rows,
        "confusion": confusion,
    }


def _print_report(metrics: dict) -> None:
    """Print a clean, human-readable evaluation report."""
    total = metrics["total"]
    print("=" * 60)
    print("Aegis triage-priority policy evaluation")
    print("=" * 60)
    print(f"Scenarios evaluated   : {total}")
    print(
        f"Exact-match accuracy  : {metrics['exact']}/{total} "
        f"({metrics['exact_accuracy']:.1%})"
    )
    print(
        f"Within-one-band acc.  : {metrics['within_one']}/{total} "
        f"({metrics['within_one_accuracy']:.1%})"
    )

    # Per-expected-band breakdown.
    print("\nPer-expected-band counts:")
    for priority in _PRIORITY_ORDER:
        band_rows = [r for r in metrics["rows"] if r["expected"] is priority]
        if not band_rows:
            continue
        hits = sum(1 for r in band_rows if r["distance"] == 0)
        print(f"  {priority.value:<16} {hits}/{len(band_rows)} exact")

    confusion = metrics["confusion"]
    if confusion:
        print("\nMismatches beyond one band:")
        for expected, predicted, name in confusion:
            print(f"  {name:<42} expected {expected:<14} got {predicted}")
    else:
        print("\nNo mismatches beyond one band.")
    print("=" * 60)


def main() -> None:
    """Load the labeled set, evaluate the policy, and print the report."""
    cases = _load_labeled_set()
    metrics = evaluate(cases)
    _print_report(metrics)


if __name__ == "__main__":
    main()
