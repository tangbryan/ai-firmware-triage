"""
Convenience launcher so ``python scripts/seed_db.py`` works from ``ai-service/``.

Thin wrapper that makes the ``aegis`` package importable (by putting this file's
parent — the ``ai-service`` root — on ``sys.path``) and then delegates to the
canonical seed routine in :mod:`aegis.scripts.seed`.
"""
from __future__ import annotations

import sys
from pathlib import Path

# ai-service/ root (parent of scripts/) -> import path for the `aegis` package.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from aegis.scripts.seed import main  # noqa: E402  (after sys.path setup)

if __name__ == "__main__":
    main()
