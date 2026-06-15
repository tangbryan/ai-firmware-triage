"""
Smoke tests for the FastAPI app.

Skipped cleanly in minimal environments: the app's startup builds/loads the CVE
vector index, which needs sentence-transformers (and possibly a model
download), so we `importorskip` it. Artifact paths are redirected to a temp dir
so the test never mutates real artifacts and is self-contained.
"""
from __future__ import annotations

import pytest

pytest.importorskip("sentence_transformers")

from fastapi.testclient import TestClient  # noqa: E402

from aegis import config  # noqa: E402
from aegis.schemas import HealthResponse  # noqa: E402


@pytest.fixture
def isolated_artifacts(tmp_path, monkeypatch):
    """Redirect DB / vector store / model paths into a temp directory."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "aegis.db")
    monkeypatch.setattr(config, "VECTOR_STORE_PATH", tmp_path / "cve_index")
    monkeypatch.setattr(config, "RISK_MODEL_PATH", tmp_path / "risk_model.joblib")
    # No API key -> deterministic agent, no network from the agent path.
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "")
    return tmp_path


def test_app_builds_and_health_responds(isolated_artifacts):
    # Import here so monkeypatched config is in effect before app construction.
    from aegis.api.main import create_app

    app = create_app()
    # TestClient context manager drives the lifespan (startup builds the index).
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200

        body = resp.json()
        # Body conforms to HealthResponse.
        health = HealthResponse(**body)
        assert health.status == "ok"
        assert isinstance(health.vector_store_loaded, bool)
        assert isinstance(health.risk_model_loaded, bool)
        assert health.cve_count >= 0
        assert health.node_count >= 0
        # The lifespan builds the CVE index from the seed corpus.
        assert health.vector_store_loaded is True
        assert health.cve_count > 0


def test_health_field_names_match_schema(isolated_artifacts):
    from aegis.api.main import create_app

    app = create_app()
    with TestClient(app) as client:
        body = client.get("/health").json()
    assert set(HealthResponse.model_fields.keys()) <= set(body.keys())
