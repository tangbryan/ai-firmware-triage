"""
The Aegis triage agent.

`TriageAgent.triage(node)` produces a full `TriageReport` for a server node by
combining RAG retrieval (`CVEVectorStore`) with ML risk scoring (`RiskScorer`).

Two execution paths:

* **Deterministic** (no Claude client / no API key): a transparent RAG+ML
  pipeline that retrieves candidate CVEs per component, scores each, keeps the
  credible ones, and emits templated rationale/remediation. Always available.
* **Agentic** (Claude client present): Claude drives the same retrieval and
  scoring via a manual tool-use loop, then submits structured findings through a
  `submit_triage` tool. Any API error falls back to the deterministic path, so
  `.triage()` never raises.

Claude usage follows the current Anthropic API surface: model `claude-opus-4-8`
with adaptive thinking and effort set via `output_config`.
"""
from __future__ import annotations

from datetime import datetime, timezone

from aegis import config
from aegis.agent.tools import (
    ANTHROPIC_TOOLS,
    derive_priority,
    score_component_cve,
    search_cves_for_component,
)
from aegis.schemas import (
    CVEMatch,
    FirmwareComponent,
    ServerNode,
    Severity,
    TriagePriority,
    TriageReport,
    VulnerabilityFinding,
)

# A finding is only emitted when both the semantic match and the model risk
# clear these floors — keeps low-confidence noise out of the report.
MIN_FINDING_SIMILARITY = 0.30
MIN_FINDING_RISK = 0.20

# Cap on the agentic tool-use loop so a model that never calls submit_triage
# can't spin forever — we fall back to the deterministic path instead.
MAX_AGENT_ITERATIONS = 12

# Final tool the model calls to hand back its findings.
SUBMIT_TRIAGE_TOOL: dict = {
    "name": "submit_triage",
    "description": (
        "Submit the final triage result for this node once you have investigated "
        "every component. Provide one finding per credible (component, CVE) pair "
        "plus a short executive summary."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "executive_summary": {
                "type": "string",
                "description": "2-4 sentence summary for a security lead.",
            },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "component_id": {"type": "string"},
                        "cve_id": {"type": "string"},
                        "severity": {
                            "type": "string",
                            "enum": [s.value for s in Severity],
                        },
                        "risk_score": {
                            "type": "number",
                            "description": "Model exploit-risk, 0.0-1.0.",
                        },
                        "priority": {
                            "type": "string",
                            "enum": [p.value for p in TriagePriority],
                        },
                        "rationale": {"type": "string"},
                        "remediation": {"type": "string"},
                    },
                    "required": [
                        "component_id",
                        "cve_id",
                        "severity",
                        "risk_score",
                        "priority",
                        "rationale",
                        "remediation",
                    ],
                },
            },
        },
        "required": ["executive_summary", "findings"],
    },
}


class TriageAgent:
    """Triages a `ServerNode` into a `TriageReport` (deterministic or agentic)."""

    def __init__(self, store, scorer, client=None) -> None:
        self.store = store
        self.scorer = scorer
        # Resolve a Claude client: explicit > env-key default > deterministic.
        if client is None and config.ANTHROPIC_API_KEY:
            try:
                import anthropic

                client = anthropic.Anthropic()
            except Exception:
                client = None
        self.client = client

    # ------------------------------------------------------------------ #
    # Public entry point
    # ------------------------------------------------------------------ #
    def triage(self, node: ServerNode) -> TriageReport:
        """Produce a full triage report for `node`. Never raises."""
        if self.client is not None:
            try:
                return self._triage_agentic(node)
            except Exception:
                # Any API/parse failure: degrade gracefully to deterministic.
                return self._triage_deterministic(node)
        return self._triage_deterministic(node)

    # ------------------------------------------------------------------ #
    # Deterministic path
    # ------------------------------------------------------------------ #
    def _triage_deterministic(self, node: ServerNode) -> TriageReport:
        """RAG + ML pipeline with templated rationale/remediation."""
        findings: list[VulnerabilityFinding] = []
        cves_considered = 0

        for component in node.components:
            matches = search_cves_for_component(self.store, component)
            cves_considered += len(matches)
            for match in matches:
                if match.similarity < MIN_FINDING_SIMILARITY:
                    continue
                score = score_component_cve(
                    self.scorer, component, match.cve, node, match.similarity
                )
                if score.score < MIN_FINDING_RISK:
                    continue
                priority = derive_priority(
                    score.score,
                    match.cve.severity,
                    node.internet_facing,
                    node.asset_criticality,
                )
                findings.append(
                    VulnerabilityFinding(
                        component_id=component.component_id,
                        cve_id=match.cve.cve_id,
                        severity=match.cve.severity,
                        risk_score=round(score.score, 4),
                        priority=priority,
                        rationale=self._rationale(match, score),
                        remediation=self._remediation(component),
                    )
                )

        findings.sort(key=_finding_sort_key)
        return TriageReport(
            node_id=node.node_id,
            hostname=node.hostname,
            generated_at=_now(),
            findings=findings,
            executive_summary=self._summary(node, findings),
            model="deterministic-rag-ml",
            components_scanned=len(node.components),
            cves_considered=cves_considered,
        )

    @staticmethod
    def _rationale(match: CVEMatch, score) -> str:
        """Templated plain-language justification for a deterministic finding."""
        factors = "; ".join(score.top_factors) if score.top_factors else "n/a"
        return (
            f"Matched {match.cve.cve_id} (sim {match.similarity:.2f}); "
            f"model risk {score.score:.2f} [{score.band.value}]; {factors}."
        )

    @staticmethod
    def _remediation(component: FirmwareComponent) -> str:
        """Templated remediation guidance for a component."""
        return (
            f"Update {component.vendor} {component.name} from {component.version} "
            f"to the latest fixed release; review the vendor advisory and apply "
            f"the firmware update during the next maintenance window."
        )

    @staticmethod
    def _summary(node: ServerNode, findings: list[VulnerabilityFinding]) -> str:
        """Build an executive summary counting the top-priority bands."""
        p0 = sum(1 for f in findings if f.priority is TriagePriority.P0_IMMEDIATE)
        p1 = sum(1 for f in findings if f.priority is TriagePriority.P1_URGENT)
        if not findings:
            return (
                f"No credible firmware vulnerabilities surfaced for {node.hostname} "
                f"across {len(node.components)} component(s)."
            )
        return (
            f"{len(findings)} finding(s) on {node.hostname}: "
            f"{p0} P0 (immediate), {p1} P1 (urgent). "
            f"Prioritize internet-facing and mission-critical exposures first."
        )

    # ------------------------------------------------------------------ #
    # Agentic path
    # ------------------------------------------------------------------ #
    def _triage_agentic(self, node: ServerNode) -> TriageReport:
        """Claude-driven manual tool-use loop. Falls back on failure / no submit."""
        # Index node components for fast tool dispatch.
        components: dict[str, FirmwareComponent] = {
            c.component_id: c for c in node.components
        }

        system = self._system_prompt(node)
        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    "Triage this node. Investigate each component with search_cve "
                    "and score_risk, then call submit_triage exactly once with your "
                    "findings and an executive summary."
                ),
            }
        ]
        tools = ANTHROPIC_TOOLS + [SUBMIT_TRIAGE_TOOL]

        submission: dict | None = None
        cves_considered = 0

        for _ in range(MAX_AGENT_ITERATIONS):
            response = self.client.messages.create(
                model=config.CLAUDE_MODEL,
                max_tokens=config.CLAUDE_MAX_TOKENS,
                thinking={"type": "adaptive"},
                output_config={"effort": config.CLAUDE_EFFORT},
                system=system,
                tools=tools,
                messages=messages,
            )

            if response.stop_reason != "tool_use":
                break

            messages.append({"role": "assistant", "content": response.content})

            tool_results: list[dict] = []
            for block in response.content:
                if getattr(block, "type", None) != "tool_use":
                    continue
                if block.name == "submit_triage":
                    submission = block.input
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": "Triage recorded.",
                        }
                    )
                elif block.name == "search_cve":
                    result, n = self._do_search(components, block.input)
                    cves_considered += n
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": result,
                        }
                    )
                elif block.name == "score_risk":
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": self._do_score(components, node, block.input),
                        }
                    )
                else:
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": f"Unknown tool: {block.name}",
                            "is_error": True,
                        }
                    )

            if submission is not None:
                break

            messages.append({"role": "user", "content": tool_results})

        if submission is None:
            # Model never submitted within the iteration cap — fall back.
            return self._triage_deterministic(node)

        return self._build_report_from_submission(node, submission, cves_considered)

    @staticmethod
    def _system_prompt(node: ServerNode) -> str:
        """Describe the node + its components for the agentic system prompt."""
        lines = [
            "You are Aegis, a firmware-vulnerability triage analyst. You triage one "
            "server node's firmware inventory into prioritized, actionable findings.",
            "",
            f"Node: {node.node_id} ({node.hostname})",
            f"Asset criticality: {node.asset_criticality.value}",
            f"Internet-facing: {node.internet_facing}",
            "",
            "Firmware components:",
        ]
        for c in node.components:
            lines.append(
                f"  - {c.component_id}: {c.vendor} {c.name} {c.model} v{c.version}"
            )
        lines += [
            "",
            "For each component: call search_cve to retrieve candidate CVEs, then "
            "score_risk on the credible ones. Only report findings whose semantic "
            "match and model risk are meaningful. Set each finding's priority using "
            "the model risk, CVE severity, node exposure, and asset criticality "
            "(P0 immediate is for exploitable, exposed, business-critical issues; "
            "P4 accept_risk is for negligible exposure). When done, call "
            "submit_triage exactly once.",
        ]
        return "\n".join(lines)

    def _do_search(
        self, components: dict[str, FirmwareComponent], tool_input: dict
    ) -> tuple[str, int]:
        """Execute a search_cve tool call; return (formatted text, n_matches)."""
        component = components.get(tool_input.get("component_id", ""))
        if component is None:
            return ("No such component on this node.", 0)
        matches = search_cves_for_component(self.store, component)
        if not matches:
            return ("No matching CVEs found for this component.", 0)
        lines = []
        for m in matches:
            lines.append(
                f"{m.cve.cve_id} | sim {m.similarity:.2f} | "
                f"severity {m.cve.severity.value} | cvss {m.cve.cvss_score} | "
                f"exploit_available={m.cve.exploit_available} | "
                f"remote_exploitable={m.cve.remote_exploitable} | "
                f"{m.cve.description}"
            )
        return ("\n".join(lines), len(matches))

    def _do_score(
        self,
        components: dict[str, FirmwareComponent],
        node: ServerNode,
        tool_input: dict,
    ) -> str:
        """Execute a score_risk tool call; return the formatted RiskScore."""
        component = components.get(tool_input.get("component_id", ""))
        if component is None:
            return "No such component on this node."
        cve_id = tool_input.get("cve_id", "")
        # Re-run retrieval to recover the CVE record + its similarity.
        match = next(
            (
                m
                for m in search_cves_for_component(self.store, component)
                if m.cve.cve_id == cve_id
            ),
            None,
        )
        if match is None:
            return f"{cve_id} did not match this component; call search_cve first."
        score = score_component_cve(
            self.scorer, component, match.cve, node, match.similarity
        )
        factors = "; ".join(score.top_factors) if score.top_factors else "n/a"
        suggested = derive_priority(
            score.score, match.cve.severity, node.internet_facing, node.asset_criticality
        )
        return (
            f"risk_score={score.score:.3f} band={score.band.value} "
            f"factors=[{factors}] suggested_priority={suggested.value}"
        )

    def _build_report_from_submission(
        self, node: ServerNode, submission: dict, cves_considered: int
    ) -> TriageReport:
        """Convert a captured submit_triage payload into a `TriageReport`."""
        findings: list[VulnerabilityFinding] = []
        for raw in submission.get("findings", []) or []:
            try:
                findings.append(
                    VulnerabilityFinding(
                        component_id=str(raw["component_id"]),
                        cve_id=str(raw["cve_id"]),
                        severity=Severity(raw["severity"]),
                        risk_score=float(raw["risk_score"]),
                        priority=TriagePriority(raw["priority"]),
                        rationale=str(raw.get("rationale", "")),
                        remediation=str(raw.get("remediation", "")),
                    )
                )
            except (KeyError, ValueError, TypeError):
                # Skip malformed findings rather than failing the whole report.
                continue

        findings.sort(key=_finding_sort_key)
        summary = str(submission.get("executive_summary", "")) or self._summary(
            node, findings
        )
        return TriageReport(
            node_id=node.node_id,
            hostname=node.hostname,
            generated_at=_now(),
            findings=findings,
            executive_summary=summary,
            model=config.CLAUDE_MODEL,
            components_scanned=len(node.components),
            cves_considered=cves_considered,
        )


# --------------------------------------------------------------------------- #
# Module helpers
# --------------------------------------------------------------------------- #
# Stable priority ordering (P0 first) for sorting findings within a report.
_PRIORITY_RANK: dict[TriagePriority, int] = {
    TriagePriority.P0_IMMEDIATE: 0,
    TriagePriority.P1_URGENT: 1,
    TriagePriority.P2_SCHEDULED: 2,
    TriagePriority.P3_MONITOR: 3,
    TriagePriority.P4_ACCEPT: 4,
}


def _finding_sort_key(f: VulnerabilityFinding) -> tuple[int, float]:
    """Sort by priority (P0 first), then by descending risk score."""
    return (_PRIORITY_RANK.get(f.priority, 5), -f.risk_score)


def _now() -> datetime:
    """Timezone-aware UTC timestamp for report generation."""
    return datetime.now(timezone.utc)
