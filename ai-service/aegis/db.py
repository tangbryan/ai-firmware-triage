"""
SQLite persistence for firmware inventory and triage history.

Mirrors the HPE migration story: a JSON datastore promoted to an indexed
relational store. Inventory is stored normalized (nodes + components) with an
index on (vendor, model) so the agent's lookups stay fast as the fleet grows.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Iterator, Optional

from aegis import config
from aegis.schemas import (
    AssetCriticality,
    FirmwareComponent,
    ServerNode,
    TriageReport,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    node_id           TEXT PRIMARY KEY,
    hostname          TEXT NOT NULL,
    asset_criticality TEXT NOT NULL,
    internet_facing   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS components (
    component_id  TEXT NOT NULL,
    node_id       TEXT NOT NULL,
    name          TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    model         TEXT NOT NULL,
    version       TEXT NOT NULL,
    installed_at  TEXT,
    redfish_uri   TEXT,
    PRIMARY KEY (node_id, component_id),
    FOREIGN KEY (node_id) REFERENCES nodes(node_id) ON DELETE CASCADE
);

-- Advanced indexing: the agent repeatedly filters CVEs by component vendor/model.
CREATE INDEX IF NOT EXISTS idx_components_vendor_model
    ON components(vendor, model);

CREATE TABLE IF NOT EXISTS triage_reports (
    node_id      TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    report_json  TEXT NOT NULL,
    PRIMARY KEY (node_id, generated_at)
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


def upsert_node(node: ServerNode) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO nodes (node_id, hostname, asset_criticality, internet_facing)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(node_id) DO UPDATE SET
                 hostname=excluded.hostname,
                 asset_criticality=excluded.asset_criticality,
                 internet_facing=excluded.internet_facing""",
            (node.node_id, node.hostname, node.asset_criticality.value, int(node.internet_facing)),
        )
        for c in node.components:
            conn.execute(
                """INSERT INTO components
                   (component_id, node_id, name, vendor, model, version, installed_at, redfish_uri)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(node_id, component_id) DO UPDATE SET
                     name=excluded.name, vendor=excluded.vendor, model=excluded.model,
                     version=excluded.version, installed_at=excluded.installed_at,
                     redfish_uri=excluded.redfish_uri""",
                (
                    c.component_id, node.node_id, c.name, c.vendor, c.model, c.version,
                    c.installed_at.isoformat() if c.installed_at else None, c.redfish_uri,
                ),
            )


def _row_to_component(r: sqlite3.Row) -> FirmwareComponent:
    return FirmwareComponent(
        component_id=r["component_id"], name=r["name"], vendor=r["vendor"],
        model=r["model"], version=r["version"],
        installed_at=datetime.fromisoformat(r["installed_at"]) if r["installed_at"] else None,
        redfish_uri=r["redfish_uri"],
    )


def get_node(node_id: str) -> Optional[ServerNode]:
    with connect() as conn:
        nrow = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
        if nrow is None:
            return None
        crows = conn.execute(
            "SELECT * FROM components WHERE node_id = ? ORDER BY component_id", (node_id,)
        ).fetchall()
    return ServerNode(
        node_id=nrow["node_id"], hostname=nrow["hostname"],
        asset_criticality=AssetCriticality(nrow["asset_criticality"]),
        internet_facing=bool(nrow["internet_facing"]),
        components=[_row_to_component(r) for r in crows],
    )


def list_nodes() -> list[ServerNode]:
    with connect() as conn:
        ids = [r["node_id"] for r in conn.execute("SELECT node_id FROM nodes ORDER BY node_id")]
    return [n for n in (get_node(i) for i in ids) if n is not None]


def node_count() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM nodes").fetchone()["c"]


def save_report(report: TriageReport) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO triage_reports (node_id, generated_at, report_json) VALUES (?, ?, ?)",
            (report.node_id, report.generated_at.isoformat(), report.model_dump_json()),
        )


def latest_report(node_id: str) -> Optional[TriageReport]:
    with connect() as conn:
        row = conn.execute(
            "SELECT report_json FROM triage_reports WHERE node_id = ? ORDER BY generated_at DESC LIMIT 1",
            (node_id,),
        ).fetchone()
    return TriageReport(**json.loads(row["report_json"])) if row else None
