"""
Agentic triage layer for Aegis.

Wraps the RAG retrieval and ML risk-scoring subsystems behind a single
`TriageAgent`. The agent runs in one of two modes: a deterministic RAG+ML
pipeline (no Claude API key required) or a Claude-driven tool-use loop that lets
the model investigate each firmware component before submitting findings.
"""
from __future__ import annotations

from aegis.agent.triage_agent import TriageAgent

__all__ = ["TriageAgent"]
