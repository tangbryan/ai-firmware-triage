"""
Tests for the CVE vector store.

Uses a deterministic, dependency-free fake embedder (hash-seeded unit vectors)
so the suite never imports sentence-transformers or hits the network. The fake
mirrors the real `Embedder` contract: L2-normalized float32 vectors of width
`config.EMBEDDING_DIM`, so a dot product is cosine similarity.
"""
from __future__ import annotations

import hashlib

import numpy as np

from aegis import config
from aegis.rag.vector_store import CVEVectorStore, cve_to_text
from aegis.schemas import CVEMatch, CVERecord


class FakeEmbedder:
    """Deterministic hash-based stand-in for `rag.embeddings.Embedder`."""

    def __init__(self, dim: int = config.EMBEDDING_DIM) -> None:
        self.dim = dim

    def _vector(self, text: str) -> np.ndarray:
        # Seed an RNG from a stable hash of the text -> reproducible vector.
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        seed = int.from_bytes(digest[:8], "big")
        rng = np.random.default_rng(seed)
        vec = rng.standard_normal(self.dim).astype(np.float32)
        norm = float(np.linalg.norm(vec))
        if norm > 0:
            vec = vec / norm
        return vec

    def encode(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.empty((0, self.dim), dtype=np.float32)
        return np.vstack([self._vector(t) for t in texts]).astype(np.float32)

    def encode_one(self, text: str) -> np.ndarray:
        return self._vector(text)


def _cve(cve_id: str, description: str) -> CVERecord:
    return CVERecord(
        cve_id=cve_id,
        description=description,
        severity="high",
        cvss_score=8.0,
        affected_vendors=["HPE"],
        affected_products=["iLO 5"],
    )


def _records() -> list[CVERecord]:
    return [
        _cve("AEGIS-2023-0001", "HPE iLO 5 Redfish authentication bypass"),
        _cve("AEGIS-2023-0002", "Dell iDRAC9 cross-site request forgery"),
        _cve("AEGIS-2023-0005", "Broadcom BCM5719 NIC firmware buffer overflow"),
    ]


def test_add_and_count(tmp_path):
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    assert store.count() == 0
    store.add_cves(_records())
    assert store.count() == 3


def test_search_returns_sorted_matches(tmp_path):
    records = _records()
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    store.add_cves(records)

    # Query the exact text a record was embedded from -> it must rank first
    # (cosine 1.0 with itself). The store embeds `cve_to_text(cve)`, not the
    # bare description, so we reproduce that here.
    target = records[0]
    query = cve_to_text(target)
    # min_similarity=-1 so every record is returned regardless of hash geometry.
    matches = store.search(query, k=3, min_similarity=-1.0)
    assert matches
    assert all(isinstance(m, CVEMatch) for m in matches)
    # Descending by similarity.
    sims = [m.similarity for m in matches]
    assert sims == sorted(sims, reverse=True)
    # The exact-text query ranks its own record first.
    assert matches[0].cve.cve_id == target.cve_id
    assert matches[0].similarity == 1.0


def test_search_respects_min_similarity(tmp_path):
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    store.add_cves(_records())
    # A near-impossible threshold yields nothing.
    assert store.search("anything", k=3, min_similarity=0.999) == []


def test_search_empty_store(tmp_path):
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    assert store.search("query") == []


def test_save_and_load_round_trip(tmp_path):
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    store.add_cves(_records())
    assert not store.exists()
    store.save()
    assert store.exists()

    reloaded = CVEVectorStore(FakeEmbedder(), path=tmp_path)
    assert reloaded.load() is True
    assert reloaded.count() == 3
    ids = {r.cve_id for r in reloaded._records}
    assert ids == {"AEGIS-2023-0001", "AEGIS-2023-0002", "AEGIS-2023-0005"}

    # Search results match before/after persistence.
    q = "Broadcom BCM5719 NIC firmware buffer overflow"
    before = store.search(q, k=3, min_similarity=-1.0)
    after = reloaded.search(q, k=3, min_similarity=-1.0)
    assert [m.cve.cve_id for m in before] == [m.cve.cve_id for m in after]


def test_load_missing_returns_false(tmp_path):
    store = CVEVectorStore(FakeEmbedder(), path=tmp_path / "empty")
    assert store.load() is False
