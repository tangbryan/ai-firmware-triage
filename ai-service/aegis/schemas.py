"""
Aegis shared data contract.

Every subsystem (RAG, ML, agent, API, CLI-over-REST) speaks these Pydantic
models. Treat this file as the single source of truth — changing a field here
ripples through the whole platform, so it stays deliberately small and stable.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #
class Severity(str, Enum):
    """CVSS v3 qualitative severity bands."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetCriticality(str, Enum):
    """How important the host is to the business — feeds the risk model."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    MISSION_CRITICAL = "mission_critical"


class TriagePriority(str, Enum):
    """Final action band emitted by the agent."""

    P0_IMMEDIATE = "P0_immediate"
    P1_URGENT = "P1_urgent"
    P2_SCHEDULED = "P2_scheduled"
    P3_MONITOR = "P3_monitor"
    P4_ACCEPT = "P4_accept_risk"


# --------------------------------------------------------------------------- #
# Inventory domain (mirrors a Redfish firmware inventory)
# --------------------------------------------------------------------------- #
class FirmwareComponent(BaseModel):
    """A single firmware element on a server (BIOS, BMC, NIC, drive, ...)."""

    component_id: str = Field(..., description="Stable id, e.g. 'bmc-ilo5'")
    name: str
    vendor: str
    model: str
    version: str
    installed_at: Optional[datetime] = None
    redfish_uri: Optional[str] = Field(
        None, description="Source Redfish @odata.id this was scraped from"
    )


class ServerNode(BaseModel):
    """A managed server and its firmware inventory."""

    node_id: str = Field(..., description="Stable id, e.g. 'rack3-node12'")
    hostname: str
    asset_criticality: AssetCriticality = AssetCriticality.MEDIUM
    internet_facing: bool = False
    components: list[FirmwareComponent] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# CVE / RAG domain
# --------------------------------------------------------------------------- #
class CVERecord(BaseModel):
    """A vulnerability record from the NVD-style corpus the RAG layer indexes."""

    cve_id: str
    description: str
    severity: Severity
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    published: Optional[datetime] = None
    affected_vendors: list[str] = Field(default_factory=list)
    affected_products: list[str] = Field(default_factory=list)
    # Coarse exploit/impact signals used both by RAG context and the ML model.
    exploit_available: bool = False
    remote_exploitable: bool = False
    cwe_ids: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class CVEMatch(BaseModel):
    """A CVE surfaced by semantic search for a given firmware component."""

    cve: CVERecord
    similarity: float = Field(..., ge=0.0, le=1.0, description="cosine similarity")


# --------------------------------------------------------------------------- #
# ML risk-scoring domain
# --------------------------------------------------------------------------- #
class RiskFeatures(BaseModel):
    """Numeric feature vector handed to the trained risk model.

    Produced by `aegis.ml.features.extract_features`. Field order is the model's
    expected column order — keep it in sync with training.
    """

    cvss_score: float
    severity_ordinal: int = Field(..., description="0=none ... 4=critical")
    exploit_available: int = Field(..., description="0/1")
    remote_exploitable: int = Field(..., description="0/1")
    internet_facing: int = Field(..., description="0/1")
    asset_criticality_ordinal: int = Field(..., description="0..3")
    cve_age_days: float
    version_lag_releases: float = Field(
        ..., description="how many releases behind the fixed version, est."
    )
    semantic_similarity: float = Field(..., ge=0.0, le=1.0)


class RiskScore(BaseModel):
    """Output of the risk model for one (component, CVE) pair."""

    score: float = Field(..., ge=0.0, le=1.0, description="P(exploited-in-wild proxy)")
    band: Severity = Field(..., description="bucketed score")
    top_factors: list[str] = Field(
        default_factory=list, description="human-readable feature attributions"
    )


# --------------------------------------------------------------------------- #
# Agent output domain
# --------------------------------------------------------------------------- #
class VulnerabilityFinding(BaseModel):
    """One triaged vulnerability on a component."""

    component_id: str
    cve_id: str
    severity: Severity
    risk_score: float
    priority: TriagePriority
    rationale: str = Field(..., description="agent's plain-language justification")
    remediation: str = Field(..., description="recommended fix / mitigation")


class TriageReport(BaseModel):
    """Full agent output for a server node."""

    node_id: str
    hostname: str
    generated_at: datetime
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    executive_summary: str = ""
    model: str = "claude-opus-4-8"
    components_scanned: int = 0
    cves_considered: int = 0


# --------------------------------------------------------------------------- #
# REST request/response envelopes (CLI <-> API contract)
# --------------------------------------------------------------------------- #
class ScanRequest(BaseModel):
    node_id: str


class HealthResponse(BaseModel):
    status: str = "ok"
    vector_store_loaded: bool
    risk_model_loaded: bool
    cve_count: int
    node_count: int
