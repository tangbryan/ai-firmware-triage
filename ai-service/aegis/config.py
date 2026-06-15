"""Central configuration. Reads from environment with sensible local defaults."""
from __future__ import annotations

import os
from pathlib import Path

# Repo-relative paths so the service runs the same locally and in Docker.
AI_SERVICE_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", AI_SERVICE_ROOT / "data"))
ARTIFACT_DIR = Path(os.getenv("AEGIS_ARTIFACT_DIR", AI_SERVICE_ROOT / "artifacts"))

DATA_DIR.mkdir(parents=True, exist_ok=True)
ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

# Storage artifacts
DB_PATH = Path(os.getenv("AEGIS_DB_PATH", ARTIFACT_DIR / "aegis.db"))
VECTOR_STORE_PATH = Path(os.getenv("AEGIS_VECTOR_PATH", ARTIFACT_DIR / "cve_index"))
RISK_MODEL_PATH = Path(os.getenv("AEGIS_RISK_MODEL_PATH", ARTIFACT_DIR / "risk_model.joblib"))

# Seed data
CVE_SEED_PATH = Path(os.getenv("AEGIS_CVE_SEED", DATA_DIR / "cves.json"))
INVENTORY_SEED_PATH = Path(os.getenv("AEGIS_INVENTORY_SEED", DATA_DIR / "firmware_inventory.json"))

# Embedding model — small, fast, runs on CPU. Local-first.
EMBEDDING_MODEL = os.getenv("AEGIS_EMBEDDING_MODEL", "all-MiniLM-L6-v2")
EMBEDDING_DIM = int(os.getenv("AEGIS_EMBEDDING_DIM", "384"))

# Claude (agentic layer)
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
CLAUDE_MODEL = os.getenv("AEGIS_CLAUDE_MODEL", "claude-opus-4-8")
CLAUDE_MAX_TOKENS = int(os.getenv("AEGIS_CLAUDE_MAX_TOKENS", "8000"))
CLAUDE_EFFORT = os.getenv("AEGIS_CLAUDE_EFFORT", "high")  # low|medium|high|max

# Retrieval
RAG_TOP_K = int(os.getenv("AEGIS_RAG_TOP_K", "5"))
RAG_MIN_SIMILARITY = float(os.getenv("AEGIS_RAG_MIN_SIMILARITY", "0.25"))

# API
API_HOST = os.getenv("AEGIS_API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("AEGIS_API_PORT", "8088"))
