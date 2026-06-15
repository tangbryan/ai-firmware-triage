"""
FastAPI service for Aegis.

Exposes the inventory, triage, and health endpoints over REST. The application
factory (`create_app`) wires up the database, the RAG vector store, the ML risk
model, and the `TriageAgent`, storing them on app state for the request
handlers. A module-level `app` is exported so `uvicorn aegis.api.main:app`
works out of the box.
"""
from __future__ import annotations

from aegis.api.main import app, create_app

__all__ = ["app", "create_app"]
