"""
Feature extraction for the risk model.

Maps a (`FirmwareComponent`, `CVERecord`, `ServerNode`) triple plus the RAG
semantic-similarity score into the numeric `RiskFeatures` vector the model
consumes. `FEATURE_ORDER` is the canonical column order shared between training
(`aegis.scripts.gen_training_data`) and inference (`aegis.ml.risk_model`) — keep
the three in lockstep.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re

from aegis.schemas import (
    AssetCriticality,
    CVERecord,
    FirmwareComponent,
    RiskFeatures,
    ServerNode,
    Severity,
)

# Canonical column order. Must match `RiskFeatures` field order and the order
# `to_vector` / the training data generator emit values in.
FEATURE_ORDER: list[str] = [
    "cvss_score",
    "severity_ordinal",
    "exploit_available",
    "remote_exploitable",
    "internet_facing",
    "asset_criticality_ordinal",
    "cve_age_days",
    "version_lag_releases",
    "semantic_similarity",
]

# Fixed reference "now" so feature extraction is deterministic and training data
# is reproducible regardless of wall-clock time.
REFERENCE_NOW = datetime(2025, 1, 1)

# Severity -> ordinal (none=0 ... critical=4).
_SEVERITY_ORDINAL: dict[Severity, int] = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Asset criticality -> ordinal (low=0 ... mission_critical=3).
_CRITICALITY_ORDINAL: dict[AssetCriticality, int] = {
    AssetCriticality.LOW: 0,
    AssetCriticality.MEDIUM: 1,
    AssetCriticality.HIGH: 2,
    AssetCriticality.MISSION_CRITICAL: 3,
}

# Fallback when no trailing integer can be parsed from a version string.
_DEFAULT_VERSION_LAG = 1.0


def _cve_age_days(cve: CVERecord, now: datetime = REFERENCE_NOW) -> float:
    """Days between a CVE's publication and `now`, clamped at >= 0.

    Returns 0.0 when the CVE has no publication date.
    """
    if cve.published is None:
        return 0.0
    # CVE corpus dates may be timezone-aware (parsed from ISO with offset) while
    # REFERENCE_NOW is naive — normalize both to naive UTC before subtracting.
    published = cve.published
    if published.tzinfo is not None:
        published = published.astimezone(timezone.utc).replace(tzinfo=None)
    reference = now
    if reference.tzinfo is not None:
        reference = reference.astimezone(timezone.utc).replace(tzinfo=None)
    delta_days = (reference - published).days
    return float(max(delta_days, 0))


def _version_lag_releases(version: str) -> float:
    """Estimate how many releases behind the component is.

    Heuristic: pull the last integer in the version string (e.g. ``2.45`` ->
    45, ``iLO5-1.10`` -> 10) and treat distance from a notional "latest" as the
    lag. Because we don't ship a per-product release index here, we approximate
    the lag as the trailing patch number capped at 10 — newer (higher) patch
    numbers imply more accumulated revisions/known gaps. When no integer can be
    parsed we fall back to a small constant (`_DEFAULT_VERSION_LAG`).
    """
    matches = re.findall(r"\d+", version or "")
    if not matches:
        return _DEFAULT_VERSION_LAG
    trailing = int(matches[-1])
    return float(min(trailing, 10))


def extract_features(
    component: FirmwareComponent,
    cve: CVERecord,
    node: ServerNode,
    similarity: float,
) -> RiskFeatures:
    """Build the `RiskFeatures` vector for one (component, CVE, node) triple.

    `similarity` is the RAG cosine similarity (0..1) tying the CVE to the
    component; it is clamped into range defensively.
    """
    return RiskFeatures(
        cvss_score=float(cve.cvss_score),
        severity_ordinal=_SEVERITY_ORDINAL.get(cve.severity, 0),
        exploit_available=int(cve.exploit_available),
        remote_exploitable=int(cve.remote_exploitable),
        internet_facing=int(node.internet_facing),
        asset_criticality_ordinal=_CRITICALITY_ORDINAL.get(node.asset_criticality, 1),
        cve_age_days=_cve_age_days(cve),
        version_lag_releases=_version_lag_releases(component.version),
        semantic_similarity=float(min(max(similarity, 0.0), 1.0)),
    )


def to_vector(f: RiskFeatures) -> list[float]:
    """Return the 9 feature values as floats in `FEATURE_ORDER`."""
    return [float(getattr(f, name)) for name in FEATURE_ORDER]
