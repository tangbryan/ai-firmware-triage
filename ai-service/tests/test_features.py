"""
Tests for risk-model feature extraction.

Covers the public contract `aegis.ml.features` exposes to the rest of the
platform: a 9-element `FEATURE_ORDER`, a matching `to_vector`, and correct
ordinal mapping of severity / asset criticality.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from aegis.ml.features import (
    FEATURE_ORDER,
    REFERENCE_NOW,
    extract_features,
    to_vector,
)
from aegis.schemas import (
    AssetCriticality,
    CVERecord,
    FirmwareComponent,
    RiskFeatures,
    ServerNode,
    Severity,
)


def _component(version: str = "2.45") -> FirmwareComponent:
    return FirmwareComponent(
        component_id="bmc-ilo5",
        name="iLO Management Controller",
        vendor="HPE",
        model="iLO 5",
        version=version,
    )


def _cve(
    severity: Severity = Severity.CRITICAL,
    cvss: float = 9.8,
    published: datetime | None = None,
) -> CVERecord:
    return CVERecord(
        cve_id="AEGIS-2023-0001",
        description="auth bypass",
        severity=severity,
        cvss_score=cvss,
        published=published or datetime(2023, 3, 14),
        affected_vendors=["HPE"],
        affected_products=["iLO 5"],
        exploit_available=True,
        remote_exploitable=True,
    )


def _node(
    criticality: AssetCriticality = AssetCriticality.MISSION_CRITICAL,
    internet_facing: bool = True,
) -> ServerNode:
    return ServerNode(
        node_id="rack1-node01",
        hostname="host.aegis.example",
        asset_criticality=criticality,
        internet_facing=internet_facing,
        components=[_component()],
    )


def test_feature_order_has_nine_columns():
    assert len(FEATURE_ORDER) == 9
    # Must line up with the RiskFeatures field order (the model's columns).
    assert FEATURE_ORDER == list(RiskFeatures.model_fields.keys())


def test_extract_features_returns_risk_features():
    f = extract_features(_component(), _cve(), _node(), similarity=0.83)
    assert isinstance(f, RiskFeatures)


def test_to_vector_length_and_order():
    f = extract_features(_component(), _cve(), _node(), similarity=0.83)
    vec = to_vector(f)
    assert len(vec) == 9
    assert all(isinstance(x, float) for x in vec)
    # Values are emitted in FEATURE_ORDER.
    expected = [float(getattr(f, name)) for name in FEATURE_ORDER]
    assert vec == expected


@pytest.mark.parametrize(
    "severity,ordinal",
    [
        (Severity.NONE, 0),
        (Severity.LOW, 1),
        (Severity.MEDIUM, 2),
        (Severity.HIGH, 3),
        (Severity.CRITICAL, 4),
    ],
)
def test_severity_ordinal_mapping(severity, ordinal):
    f = extract_features(_component(), _cve(severity=severity), _node(), 0.5)
    assert f.severity_ordinal == ordinal


@pytest.mark.parametrize(
    "criticality,ordinal",
    [
        (AssetCriticality.LOW, 0),
        (AssetCriticality.MEDIUM, 1),
        (AssetCriticality.HIGH, 2),
        (AssetCriticality.MISSION_CRITICAL, 3),
    ],
)
def test_asset_criticality_ordinal_mapping(criticality, ordinal):
    f = extract_features(_component(), _cve(), _node(criticality=criticality), 0.5)
    assert f.asset_criticality_ordinal == ordinal


def test_boolean_features_map_to_zero_one():
    node = _node(internet_facing=False)
    f = extract_features(_component(), _cve(), node, 0.5)
    assert f.internet_facing == 0
    assert f.exploit_available == 1
    assert f.remote_exploitable == 1


def test_similarity_is_clamped():
    f_high = extract_features(_component(), _cve(), _node(), similarity=1.7)
    f_low = extract_features(_component(), _cve(), _node(), similarity=-0.3)
    assert f_high.semantic_similarity == 1.0
    assert f_low.semantic_similarity == 0.0


def test_cve_age_days_uses_reference_now():
    published = datetime(2023, 1, 1)
    f = extract_features(_component(), _cve(published=published), _node(), 0.5)
    assert f.cve_age_days == float((REFERENCE_NOW - published).days)
