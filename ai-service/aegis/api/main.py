"""
Aegis FastAPI application.

Endpoints
---------
* ``GET  /health``               -> `HealthResponse`
* ``GET  /inventory``            -> list[`ServerNode`]
* ``GET  /inventory/{node_id}``  -> `ServerNode`        (404 if missing)
* ``POST /scan``                 -> `TriageReport`      (404 if node missing)
* ``GET  /triage/{node_id}``     -> `TriageReport`      (404 if none)

On startup the app initializes the DB, loads (or builds) the CVE vector store,
loads the risk model, best-effort seeds inventory if empty, and constructs the
`TriageAgent`. Store, scorer, and agent live on ``app.state``. The service still
serves with an empty inventory if seeding is unavailable.

Run with ``uvicorn aegis.api.main:app`` or ``python -m aegis.api.main``.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from aegis import config, db
from aegis.agent.triage_agent import TriageAgent
from aegis.ml.risk_model import RiskScorer
from aegis.rag.cve_ingest import build_index
from aegis.rag.embeddings import Embedder
from aegis.rag.vector_store import CVEVectorStore
from aegis.schemas import (
    HealthResponse,
    ScanRequest,
    ServerNode,
    TriageReport,
)


def _seed_inventory_if_empty() -> None:
    """Best-effort inventory seed; never fatal if no seeding helper exists.

    Tries known seeding entry points so the API has something to scan on a fresh
    checkout. The platform serves fine with an empty inventory, so any failure
    here is swallowed.
    """
    if db.node_count() > 0:
        return
    # Try a dedicated seed script first, then a generic inventory loader.
    for module_name, fn_name in (
        ("aegis.scripts.seed", "seed_inventory"),
        ("aegis.scripts.seed_inventory", "seed_inventory"),
        ("aegis.scripts.seed", "main"),
    ):
        try:
            module = __import__(module_name, fromlist=[fn_name])
            seed_fn = getattr(module, fn_name, None)
            if callable(seed_fn):
                seed_fn()
                if db.node_count() > 0:
                    return
        except Exception:
            continue


def _load_store() -> CVEVectorStore:
    """Load the CVE vector store from disk, building the index if absent."""
    store = CVEVectorStore(Embedder(), path=config.VECTOR_STORE_PATH)
    if store.exists():
        store.load()
    else:
        store = build_index(store)
    return store


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize DB, RAG store, risk model, and the triage agent on startup."""
    db.init_db()

    # Seed FIRST: on a fresh install this builds the vector index and trains the
    # risk model, so the store/scorer loaded below pick up the real artifacts
    # rather than an empty index and an untrained (heuristic) scorer.
    _seed_inventory_if_empty()

    store = _load_store()
    scorer = RiskScorer.load(config.RISK_MODEL_PATH)

    app.state.store = store
    app.state.scorer = scorer
    app.state.agent = TriageAgent(store, scorer)
    yield


def create_app() -> FastAPI:
    """Construct and configure the Aegis FastAPI application."""
    app = FastAPI(
        title="Aegis",
        description="AI firmware-vulnerability-triage platform.",
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        store: CVEVectorStore = app.state.store
        scorer: RiskScorer = app.state.scorer
        return HealthResponse(
            status="ok",
            vector_store_loaded=store.count() > 0,
            risk_model_loaded=scorer.model is not None,
            cve_count=store.count(),
            node_count=db.node_count(),
        )

    @app.get("/inventory", response_model=list[ServerNode])
    def inventory() -> list[ServerNode]:
        return db.list_nodes()

    @app.get("/inventory/{node_id}", response_model=ServerNode)
    def inventory_node(node_id: str) -> ServerNode:
        node = db.get_node(node_id)
        if node is None:
            raise HTTPException(status_code=404, detail=f"node {node_id!r} not found")
        return node

    @app.post("/scan", response_model=TriageReport)
    def scan(request: ScanRequest) -> TriageReport:
        node = db.get_node(request.node_id)
        if node is None:
            raise HTTPException(
                status_code=404, detail=f"node {request.node_id!r} not found"
            )
        agent: TriageAgent = app.state.agent
        report = agent.triage(node)
        db.save_report(report)
        return report

    @app.get("/triage/{node_id}", response_model=TriageReport)
    def triage(node_id: str) -> TriageReport:
        report = db.latest_report(node_id)
        if report is None:
            raise HTTPException(
                status_code=404, detail=f"no triage report for node {node_id!r}"
            )
        return report

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=config.API_HOST, port=config.API_PORT)
