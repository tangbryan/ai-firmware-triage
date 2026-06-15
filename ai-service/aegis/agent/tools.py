"""
Shared triage primitives and Claude tool definitions.

This module holds the deterministic building blocks the triage agent uses in
both modes: the RAG query helper, the (component, CVE) scoring helper, and the
`derive_priority` mapping from a numeric risk score + context to a final
`TriagePriority`. The same primitives back the Claude tool-use loop, whose JSON
schemas are exported as `ANTHROPIC_TOOLS`.

`derive_priority` is the canonical priority policy for the whole platform — the
evaluation suite imports it directly, so its banding is documented and stable.
"""
from __future__ import annotations

from aegis.ml.features import extract_features
from aegis.schemas import (
    AssetCriticality,
    CVEMatch,
    FirmwareComponent,
    RiskScore,
    Severity,
    TriagePriority,
)

# --------------------------------------------------------------------------- #
# Priority policy
# --------------------------------------------------------------------------- #
# Asset criticality -> ordinal (low=0 .. mission_critical=3). Used to nudge the
# priority band up for important hosts.
_CRITICALITY_ORDINAL: dict[AssetCriticality, int] = {
    AssetCriticality.LOW: 0,
    AssetCriticality.MEDIUM: 1,
    AssetCriticality.HIGH: 2,
    AssetCriticality.MISSION_CRITICAL: 3,
}

# Severities that count as "severe" for the escalation rules below.
_SEVERE = {Severity.HIGH, Severity.CRITICAL}


def derive_priority(
    risk_score: float,
    severity: Severity,
    internet_facing: bool,
    asset_criticality: AssetCriticality,
) -> TriagePriority:
    """Map a (risk_score, severity, exposure, criticality) tuple to a priority.

    Deterministic policy — the single source of truth for action banding.

    The model risk score (0..1) sets a base band; exposure (internet-facing) and
    asset criticality escalate it; low severity de-escalates it. Bands:

    * **P0 (immediate)** — very high model risk (>= 0.80), OR high risk
      (>= 0.60) on a host that is *both* internet-facing and mission-critical.
      These are exploitable, exposed, business-critical exposures.
    * **P1 (urgent)** — high model risk (>= 0.60), OR moderate risk (>= 0.45)
      that is internet-facing or on a high/mission-critical asset. Patch on a
      short clock.
    * **P2 (scheduled)** — moderate model risk (>= 0.30). Remediate in the next
      maintenance window.
    * **P3 (monitor)** — low-but-non-trivial model risk (>= 0.15), or anything
      whose CVE severity is only LOW/NONE regardless of score. Track, don't act.
    * **P4 (accept risk)** — negligible model risk (< 0.15) and low criticality.

    The severity floor matters: a high model score on a genuinely LOW/NONE
    severity CVE is capped at P3 so the band reflects real-world impact, not
    just feature interactions.
    """
    crit = _CRITICALITY_ORDINAL.get(asset_criticality, 1)
    important_asset = crit >= 2  # high or mission_critical
    mission_critical = crit >= 3
    severe = severity in _SEVERE

    # Severity floor: low/none-severity CVEs never rise above "monitor".
    if not severe:
        if risk_score >= 0.15:
            return TriagePriority.P3_MONITOR
        if crit <= 0:
            return TriagePriority.P4_ACCEPT
        return TriagePriority.P3_MONITOR

    # P0: exploitable, exposed, business-critical.
    if risk_score >= 0.80:
        return TriagePriority.P0_IMMEDIATE
    if risk_score >= 0.60 and internet_facing and mission_critical:
        return TriagePriority.P0_IMMEDIATE

    # P1: high risk, or moderate risk with an aggravating factor.
    if risk_score >= 0.60:
        return TriagePriority.P1_URGENT
    if risk_score >= 0.45 and (internet_facing or important_asset):
        return TriagePriority.P1_URGENT

    # P2: moderate risk.
    if risk_score >= 0.30:
        return TriagePriority.P2_SCHEDULED

    # P3 / P4: low risk.
    if risk_score >= 0.15:
        return TriagePriority.P3_MONITOR
    if crit <= 0:
        return TriagePriority.P4_ACCEPT
    return TriagePriority.P3_MONITOR


# --------------------------------------------------------------------------- #
# Retrieval + scoring primitives
# --------------------------------------------------------------------------- #
def _component_query(component: FirmwareComponent) -> str:
    """Build the semantic-search query text for a firmware component.

    Joins the most discriminating identifiers (vendor, model, name, version) so
    the embedding lands near CVEs that name the same firmware.
    """
    parts = [
        component.vendor,
        component.model,
        component.name,
        f"firmware version {component.version}",
    ]
    return " ".join(p for p in parts if p)


def search_cves_for_component(store, component: FirmwareComponent) -> list[CVEMatch]:
    """Run RAG retrieval for one component, returning ranked `CVEMatch`es."""
    return store.search(_component_query(component))


def score_component_cve(
    scorer,
    component: FirmwareComponent,
    cve,
    node,
    similarity: float,
) -> RiskScore:
    """Extract features and run the ML risk model for one (component, CVE) pair."""
    features = extract_features(component, cve, node, similarity)
    return scorer.predict(features)


# --------------------------------------------------------------------------- #
# Claude tool definitions
# --------------------------------------------------------------------------- #
# Tools the model can call mid-reasoning to drive retrieval and scoring itself.
# The agent maps each call back to the primitives above. Kept deterministic and
# sorted so the prompt prefix (and its cache) stays stable across requests.
ANTHROPIC_TOOLS: list[dict] = [
    {
        "name": "search_cve",
        "description": (
            "Search the CVE corpus for vulnerabilities semantically relevant to "
            "a firmware component on this node. Returns ranked candidate CVEs "
            "with their cosine similarity to the component. Call this once per "
            "component you are investigating before scoring."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "component_id": {
                    "type": "string",
                    "description": "The component_id of a component on this node.",
                }
            },
            "required": ["component_id"],
        },
    },
    {
        "name": "score_risk",
        "description": (
            "Run the trained ML risk model for one (component, CVE) pair. Returns "
            "a 0-1 exploit-risk score, a severity band, and the top contributing "
            "factors. Call this for each candidate CVE you consider credible for "
            "a component."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "component_id": {
                    "type": "string",
                    "description": "The component_id of a component on this node.",
                },
                "cve_id": {
                    "type": "string",
                    "description": "A cve_id returned by search_cve for this component.",
                },
            },
            "required": ["component_id", "cve_id"],
        },
    },
]
