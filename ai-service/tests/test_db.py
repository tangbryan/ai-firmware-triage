"""
Tests for the SQLite persistence layer.

`config.DB_PATH` is monkeypatched to a per-test temp file so the suite never
touches the real artifact DB and each test gets an isolated, empty store.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aegis import config, db
from aegis.schemas import (
    AssetCriticality,
    FirmwareComponent,
    ServerNode,
    Severity,
    TriagePriority,
    TriageReport,
    VulnerabilityFinding,
)


@pytest.fixture
def tmp_db(tmp_path, monkeypatch):
    """Point the db module at a fresh temp SQLite file and init the schema."""
    db_file = tmp_path / "aegis_test.db"
    monkeypatch.setattr(config, "DB_PATH", db_file)
    db.init_db()
    return db_file


def _sample_node() -> ServerNode:
    return ServerNode(
        node_id="rack9-node99",
        hostname="test-host.aegis.example",
        asset_criticality=AssetCriticality.HIGH,
        internet_facing=True,
        components=[
            FirmwareComponent(
                component_id="bmc-ilo5",
                name="iLO Management Controller",
                vendor="HPE",
                model="iLO 5",
                version="2.44",
                installed_at=datetime(2022, 6, 1, tzinfo=timezone.utc),
                redfish_uri="/redfish/v1/UpdateService/FirmwareInventory/BMC",
            ),
            FirmwareComponent(
                component_id="bios-uefi",
                name="System BIOS",
                vendor="AMI",
                model="Aptio V UEFI",
                version="1.42",
            ),
        ],
    )


def test_upsert_and_get_node_round_trip(tmp_db):
    node = _sample_node()
    db.upsert_node(node)

    fetched = db.get_node(node.node_id)
    assert fetched is not None
    assert fetched.node_id == node.node_id
    assert fetched.hostname == node.hostname
    assert fetched.asset_criticality is AssetCriticality.HIGH
    assert fetched.internet_facing is True
    assert len(fetched.components) == 2
    by_id = {c.component_id: c for c in fetched.components}
    assert by_id["bmc-ilo5"].vendor == "HPE"
    assert by_id["bmc-ilo5"].model == "iLO 5"
    assert by_id["bmc-ilo5"].redfish_uri.endswith("/BMC")
    assert by_id["bios-uefi"].redfish_uri is None


def test_get_missing_node_returns_none(tmp_db):
    assert db.get_node("does-not-exist") is None


def test_list_nodes_and_count(tmp_db):
    assert db.node_count() == 0
    assert db.list_nodes() == []

    node = _sample_node()
    db.upsert_node(node)
    second = _sample_node()
    second.node_id = "rack9-node98"
    second.hostname = "second-host.aegis.example"
    db.upsert_node(second)

    assert db.node_count() == 2
    ids = {n.node_id for n in db.list_nodes()}
    assert ids == {"rack9-node99", "rack9-node98"}


def test_upsert_is_idempotent_update(tmp_db):
    node = _sample_node()
    db.upsert_node(node)
    # Mutate and re-upsert: should update in place, not duplicate.
    node.hostname = "renamed.aegis.example"
    node.internet_facing = False
    db.upsert_node(node)

    assert db.node_count() == 1
    fetched = db.get_node(node.node_id)
    assert fetched is not None
    assert fetched.hostname == "renamed.aegis.example"
    assert fetched.internet_facing is False


def test_save_and_latest_report_round_trip(tmp_db):
    node = _sample_node()
    db.upsert_node(node)

    generated = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    report = TriageReport(
        node_id=node.node_id,
        hostname=node.hostname,
        generated_at=generated,
        findings=[
            VulnerabilityFinding(
                component_id="bmc-ilo5",
                cve_id="AEGIS-2023-0001",
                severity=Severity.CRITICAL,
                risk_score=0.91,
                priority=TriagePriority.P0_IMMEDIATE,
                rationale="auth bypass on exposed iLO 5",
                remediation="update iLO 5 firmware",
            )
        ],
        executive_summary="1 P0 finding.",
        model="deterministic-rag-ml",
        components_scanned=2,
        cves_considered=5,
    )
    db.save_report(report)

    latest = db.latest_report(node.node_id)
    assert latest is not None
    assert latest.node_id == node.node_id
    assert latest.generated_at == generated
    assert len(latest.findings) == 1
    assert latest.findings[0].cve_id == "AEGIS-2023-0001"
    assert latest.findings[0].priority is TriagePriority.P0_IMMEDIATE


def test_latest_report_picks_most_recent(tmp_db):
    node = _sample_node()
    db.upsert_node(node)

    older = TriageReport(
        node_id=node.node_id,
        hostname=node.hostname,
        generated_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
        executive_summary="older",
    )
    newer = TriageReport(
        node_id=node.node_id,
        hostname=node.hostname,
        generated_at=datetime(2025, 6, 1, tzinfo=timezone.utc),
        executive_summary="newer",
    )
    db.save_report(older)
    db.save_report(newer)

    latest = db.latest_report(node.node_id)
    assert latest is not None
    assert latest.executive_summary == "newer"


def test_latest_report_missing_returns_none(tmp_db):
    assert db.latest_report("no-such-node") is None
