"""
Tests for the canonical priority policy `aegis.agent.tools.derive_priority`.

These pin the high-level behavioural contract the whole platform (and the eval
harness) relies on: dangerous exposed exposures escalate to P0, negligible
low-context exposures land at P3/P4, and the severity floor caps low/none CVEs.
"""
from __future__ import annotations

from aegis.agent.tools import derive_priority
from aegis.schemas import AssetCriticality, Severity, TriagePriority


def test_high_risk_exposed_mission_critical_is_p0():
    p = derive_priority(
        risk_score=0.92,
        severity=Severity.CRITICAL,
        internet_facing=True,
        asset_criticality=AssetCriticality.MISSION_CRITICAL,
    )
    assert p is TriagePriority.P0_IMMEDIATE


def test_moderate_high_exposed_mission_critical_escalates_to_p0():
    # Below the 0.80 floor, but internet-facing + mission-critical escalates.
    p = derive_priority(
        risk_score=0.66,
        severity=Severity.CRITICAL,
        internet_facing=True,
        asset_criticality=AssetCriticality.MISSION_CRITICAL,
    )
    assert p is TriagePriority.P0_IMMEDIATE


def test_low_risk_low_criticality_is_p4():
    p = derive_priority(
        risk_score=0.05,
        severity=Severity.HIGH,
        internet_facing=False,
        asset_criticality=AssetCriticality.LOW,
    )
    assert p is TriagePriority.P4_ACCEPT


def test_low_but_nontrivial_risk_is_p3_monitor():
    p = derive_priority(
        risk_score=0.18,
        severity=Severity.HIGH,
        internet_facing=False,
        asset_criticality=AssetCriticality.MEDIUM,
    )
    assert p is TriagePriority.P3_MONITOR


def test_high_model_score_on_low_severity_is_capped_at_monitor():
    # Severity floor: a big model score on a LOW-severity CVE never exceeds P3.
    p = derive_priority(
        risk_score=0.95,
        severity=Severity.LOW,
        internet_facing=True,
        asset_criticality=AssetCriticality.MISSION_CRITICAL,
    )
    assert p is TriagePriority.P3_MONITOR


def test_high_risk_without_exposure_is_p1():
    p = derive_priority(
        risk_score=0.62,
        severity=Severity.HIGH,
        internet_facing=False,
        asset_criticality=AssetCriticality.MEDIUM,
    )
    assert p is TriagePriority.P1_URGENT


def test_moderate_risk_is_scheduled():
    p = derive_priority(
        risk_score=0.35,
        severity=Severity.HIGH,
        internet_facing=False,
        asset_criticality=AssetCriticality.LOW,
    )
    assert p is TriagePriority.P2_SCHEDULED


def test_priority_is_monotonic_in_risk_for_fixed_context():
    """Higher model risk never yields a lower-urgency band (P0 < P4 ordinally)."""
    order = {
        TriagePriority.P0_IMMEDIATE: 0,
        TriagePriority.P1_URGENT: 1,
        TriagePriority.P2_SCHEDULED: 2,
        TriagePriority.P3_MONITOR: 3,
        TriagePriority.P4_ACCEPT: 4,
    }
    ranks = [
        order[
            derive_priority(
                risk_score=score,
                severity=Severity.CRITICAL,
                internet_facing=True,
                asset_criticality=AssetCriticality.MISSION_CRITICAL,
            )
        ]
        for score in (0.0, 0.2, 0.4, 0.6, 0.8, 1.0)
    ]
    # Non-increasing rank as risk increases (urgency never decreases).
    assert all(a >= b for a, b in zip(ranks, ranks[1:]))
