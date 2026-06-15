"""
Sentence-embedding wrapper for the RAG layer.

Wraps a local `sentence-transformers` model (default ``all-MiniLM-L6-v2``) and
always returns **L2-normalized float32** vectors, so a plain dot product between
any two outputs is their cosine similarity. The heavy model import is lazy —
nothing touches `sentence_transformers` at import time, so modules that only
need the JSON corpus (e.g. `cve_ingest.load_seed_cves`) work without it
installed.
"""
from __future__ import annotations

import numpy as np

from aegis import config


class Embedder:
    """Lazy-loading wrapper around a `SentenceTransformer` model."""

    def __init__(self, model_name: str = config.EMBEDDING_MODEL) -> None:
        self.model_name = model_name
        self._model = None  # populated on first use by `_get_model`

    def _get_model(self):
        """Import and instantiate the transformer on first call (lazy)."""
        if self._model is None:
            # Imported here, not at module top, so the corpus loaders stay
            # usable when sentence-transformers is not installed.
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)
        return self._model

    def encode(self, texts: list[str]) -> np.ndarray:
        """Embed `texts` -> ``[len(texts), EMBEDDING_DIM]`` normalized float32."""
        if not texts:
            return np.empty((0, config.EMBEDDING_DIM), dtype=np.float32)
        model = self._get_model()
        vectors = model.encode(
            texts,
            convert_to_numpy=True,
            normalize_embeddings=True,  # unit vectors => dot == cosine
        )
        return np.asarray(vectors, dtype=np.float32)

    def encode_one(self, text: str) -> np.ndarray:
        """Embed a single string -> ``[EMBEDDING_DIM]`` normalized float32."""
        return self.encode([text])[0]
