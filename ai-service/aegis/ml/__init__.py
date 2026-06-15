"""ML risk-scoring subsystem for Aegis.

Turns a (component, CVE, host) triple into a calibrated risk score. The public
surface other subsystems rely on:

* `aegis.ml.features` — `FEATURE_ORDER`, `extract_features`, `to_vector`.
* `aegis.ml.risk_model.RiskScorer` — predict / save / load / fit, with a
  transparent heuristic fallback when no trained model is present.
* `aegis.ml.train` — `python -m aegis.ml.train` trains and persists the model.
"""
from __future__ import annotations
