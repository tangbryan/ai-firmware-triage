"""
Aegis RAG (retrieval) subsystem.

Semantic search over a firmware-vulnerability corpus: an `Embedder` produces
normalized sentence embeddings, a brute-force NumPy `CVEVectorStore` indexes and
queries them, and `cve_ingest` bootstraps the index from the seed JSON corpus.
"""
from __future__ import annotations

from aegis.rag.cve_ingest import build_index, load_seed_cves
from aegis.rag.embeddings import Embedder
from aegis.rag.vector_store import CVEVectorStore, cve_to_text

__all__ = [
    "Embedder",
    "CVEVectorStore",
    "cve_to_text",
    "load_seed_cves",
    "build_index",
]
