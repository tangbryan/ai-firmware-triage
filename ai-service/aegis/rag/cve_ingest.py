"""
CVE corpus ingestion: seed JSON -> validated records -> persisted vector index.

`load_seed_cves` only touches Pydantic + JSON, so it works with no embedding
stack installed. `build_index` is the one-shot bootstrap that turns the seed
corpus into a searchable, persisted `CVEVectorStore`, and is idempotent-friendly:
if a persisted index already exists it is loaded rather than rebuilt.
"""
from __future__ import annotations

import json

from aegis import config
from aegis.rag.embeddings import Embedder
from aegis.rag.vector_store import CVEVectorStore
from aegis.schemas import CVERecord


def load_seed_cves() -> list[CVERecord]:
    """Read and validate the seed CVE corpus from `config.CVE_SEED_PATH`."""
    raw = json.loads(config.CVE_SEED_PATH.read_text(encoding="utf-8"))
    return [CVERecord(**item) for item in raw]


def build_index(store: CVEVectorStore | None = None) -> CVEVectorStore:
    """Build (or load) the persisted CVE vector index.

    If `store` is None a fresh one is created with a new `Embedder`; when an
    index has already been persisted it is loaded and returned as-is. Pass an
    explicit `store` to force a rebuild from the seed corpus.
    """
    if store is None:
        store = CVEVectorStore(Embedder())
        if store.exists() and store.load():
            return store

    store.add_cves(load_seed_cves())
    store.save()
    return store
