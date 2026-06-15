"""
Brute-force persistent vector store for the CVE corpus.

Deliberately dependency-light: the index is just a normalized NumPy matrix plus
the parallel list of `CVERecord`s in row order. Because every embedding is unit
length (see `embeddings.Embedder`), a single ``matrix @ query`` dot product
yields cosine similarities, and an ``argpartition`` picks the top-k. For a
few-thousand-row firmware-CVE corpus this is faster to load and reason about
than a full vector database.

Persistence lives in `config.VECTOR_STORE_PATH` (a directory):
    vectors.npy  -- the float32 [n, EMBEDDING_DIM] matrix
    cves.json    -- the records, JSON list, in the same row order
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from aegis import config
from aegis.rag.embeddings import Embedder
from aegis.schemas import CVEMatch, CVERecord

VECTORS_FILE = "vectors.npy"
CVES_FILE = "cves.json"


def cve_to_text(cve: CVERecord) -> str:
    """Flatten a CVE into the text used for embedding (and as document text).

    Combines the id, description and the structured firmware metadata most
    useful for matching a component to a vulnerability: affected vendors,
    products and weakness (CWE) ids.
    """
    parts = [cve.cve_id, cve.description]
    if cve.affected_vendors:
        parts.append("Vendors: " + ", ".join(cve.affected_vendors))
    if cve.affected_products:
        parts.append("Products: " + ", ".join(cve.affected_products))
    if cve.cwe_ids:
        parts.append("Weaknesses: " + ", ".join(cve.cwe_ids))
    return "\n".join(parts)


class CVEVectorStore:
    """In-memory normalized matrix + record list, persisted to a directory."""

    def __init__(self, embedder: Embedder, path: Path = config.VECTOR_STORE_PATH) -> None:
        self.embedder = embedder
        self.path = Path(path)
        # Empty index until `add_cves` / `load` populates it.
        self._matrix: np.ndarray = np.empty((0, config.EMBEDDING_DIM), dtype=np.float32)
        self._records: list[CVERecord] = []

    # ------------------------------------------------------------------ #
    # Mutation
    # ------------------------------------------------------------------ #
    def add_cves(self, cves: list[CVERecord]) -> None:
        """Embed and append `cves` to the in-memory matrix and record list."""
        if not cves:
            return
        vectors = self.embedder.encode([cve_to_text(c) for c in cves])
        self._matrix = np.vstack([self._matrix, vectors]) if self._records else vectors
        self._records.extend(cves)

    # ------------------------------------------------------------------ #
    # Query
    # ------------------------------------------------------------------ #
    def search(
        self,
        query: str,
        k: int = config.RAG_TOP_K,
        min_similarity: float = config.RAG_MIN_SIMILARITY,
    ) -> list[CVEMatch]:
        """Return up to `k` `CVEMatch`es with cosine similarity >= threshold."""
        if not self._records or k <= 0:
            return []
        query_vec = self.embedder.encode_one(query)
        # Both sides are L2-normalized => dot product is cosine similarity.
        scores = self._matrix @ query_vec

        k = min(k, len(self._records))
        # Cheap top-k selection, then sort just that slice by score desc.
        top_idx = np.argpartition(-scores, k - 1)[:k]
        top_idx = top_idx[np.argsort(-scores[top_idx])]

        matches: list[CVEMatch] = []
        for i in top_idx:
            sim = float(scores[i])
            if sim < min_similarity:
                break  # argsort is descending, so the rest are below too
            # Clamp into [0, 1] for CVEMatch's validator (FP drift / antipodal).
            sim = max(0.0, min(1.0, sim))
            matches.append(CVEMatch(cve=self._records[int(i)], similarity=sim))
        return matches

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #
    def _vectors_path(self) -> Path:
        return self.path / VECTORS_FILE

    def _cves_path(self) -> Path:
        return self.path / CVES_FILE

    def exists(self) -> bool:
        """True if both persistence files are present on disk."""
        return self._vectors_path().exists() and self._cves_path().exists()

    def save(self) -> None:
        """Persist the matrix and records to `path` (creating it if needed)."""
        self.path.mkdir(parents=True, exist_ok=True)
        np.save(self._vectors_path(), self._matrix)
        payload = [r.model_dump(mode="json") for r in self._records]
        self._cves_path().write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def load(self) -> bool:
        """Load matrix + records from disk. Returns False if files are absent."""
        if not self.exists():
            return False
        self._matrix = np.load(self._vectors_path()).astype(np.float32)
        raw = json.loads(self._cves_path().read_text(encoding="utf-8"))
        self._records = [CVERecord(**item) for item in raw]
        return True

    def count(self) -> int:
        """Number of CVE records currently indexed."""
        return len(self._records)
