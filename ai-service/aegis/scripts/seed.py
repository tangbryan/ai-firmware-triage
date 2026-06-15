"""
One-shot environment bootstrap for Aegis.

`seed_inventory()` is the canonical "prepare everything" routine the API calls
on first startup (and an operator runs from the CLI). It is idempotent: it
initializes the SQLite store, loads the firmware inventory seed into it, ensures
the CVE vector index is built, and ensures a risk model is trained — skipping
any step whose artifact already exists.

The heavy artifacts (embedding model, trained classifier) are only created when
absent, so re-running this is cheap on an already-seeded checkout.
"""
from __future__ import annotations

import json

from aegis import config, db
from aegis.schemas import ServerNode


def _load_inventory() -> list[ServerNode]:
    """Read and validate the firmware inventory seed corpus."""
    raw = json.loads(config.INVENTORY_SEED_PATH.read_text(encoding="utf-8"))
    return [ServerNode(**item) for item in raw]


def _seed_db() -> int:
    """Init the DB and upsert every seed node. Returns the resulting count."""
    db.init_db()
    nodes = _load_inventory()
    for node in nodes:
        db.upsert_node(node)
    return db.node_count()


def _ensure_vector_index() -> int:
    """Ensure a persisted CVE vector index exists. Returns its record count.

    Imports the embedding stack lazily so callers that only need the DB seed
    don't pay for (or require) sentence-transformers.
    """
    from aegis.rag.cve_ingest import build_index
    from aegis.rag.embeddings import Embedder
    from aegis.rag.vector_store import CVEVectorStore

    store = CVEVectorStore(Embedder(), path=config.VECTOR_STORE_PATH)
    if store.exists() and store.load():
        return store.count()
    # build_index embeds the seed corpus and persists the index.
    store = build_index(store)
    return store.count()


def _ensure_risk_model() -> bool:
    """Ensure a trained risk model is persisted. Returns True if one is present.

    Trains via the canonical `aegis.ml.train.main` entry point only when no
    model artifact exists yet.
    """
    from aegis.ml.risk_model import RiskScorer

    if RiskScorer.exists(config.RISK_MODEL_PATH):
        return True
    from aegis.ml.train import main as train_main

    train_main()
    return RiskScorer.exists(config.RISK_MODEL_PATH)


def seed_inventory() -> None:
    """Prepare the full Aegis environment. Idempotent; prints a short summary."""
    node_count = _seed_db()
    print(f"[seed] inventory: {node_count} node(s) in {config.DB_PATH}")

    cve_count = _ensure_vector_index()
    print(f"[seed] vector index: {cve_count} CVE(s) at {config.VECTOR_STORE_PATH}")

    has_model = _ensure_risk_model()
    state = "ready" if has_model else "heuristic-only"
    print(f"[seed] risk model: {state} ({config.RISK_MODEL_PATH})")

    print("[seed] done.")


def main() -> None:
    """CLI entry point: run the full seed routine."""
    seed_inventory()


if __name__ == "__main__":
    main()
