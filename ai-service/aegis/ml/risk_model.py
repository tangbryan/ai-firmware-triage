"""
Risk model: turns a `RiskFeatures` vector into a `RiskScore`.

`RiskScorer` wraps an optional scikit-learn classifier. When a trained model is
loaded it uses `predict_proba`; otherwise it falls back to a transparent,
weighted heuristic so the platform always produces a sensible, explainable
score (e.g. fresh checkout, model not yet trained). Either way it returns the
2-3 highest-contributing factors as human-readable strings.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from aegis import config
from aegis.ml.features import FEATURE_ORDER, to_vector
from aegis.schemas import RiskFeatures, RiskScore, Severity

# --------------------------------------------------------------------------- #
# Heuristic configuration
# --------------------------------------------------------------------------- #
# Per-feature normalizers map each raw feature into roughly [0, 1] before the
# weighted sum, so the heuristic score is bounded and comparable across inputs.
_NORMALIZERS: dict[str, float] = {
    "cvss_score": 10.0,
    "severity_ordinal": 4.0,
    "exploit_available": 1.0,
    "remote_exploitable": 1.0,
    "internet_facing": 1.0,
    "asset_criticality_ordinal": 3.0,
    "cve_age_days": 1825.0,  # ~5 years; older known-bugs are slightly riskier
    "version_lag_releases": 10.0,
    "semantic_similarity": 1.0,
}

# Relative weights of each normalized feature in the heuristic. Tuned so that
# exploitability + exposure dominate, matching how a triage analyst reasons.
_HEURISTIC_WEIGHTS: dict[str, float] = {
    "cvss_score": 0.22,
    "severity_ordinal": 0.10,
    "exploit_available": 0.18,
    "remote_exploitable": 0.13,
    "internet_facing": 0.13,
    "asset_criticality_ordinal": 0.10,
    "cve_age_days": 0.03,
    "version_lag_releases": 0.04,
    "semantic_similarity": 0.07,
}

# Score band cut points: < 0.2 low, < 0.4 medium, < 0.6 high(ish)... mapped to
# the shared Severity enum. NONE is reserved for a (near) zero score.
_BAND_THRESHOLDS: list[tuple[float, Severity]] = [
    (0.05, Severity.NONE),
    (0.20, Severity.LOW),
    (0.40, Severity.MEDIUM),
    (0.80, Severity.HIGH),
    (1.01, Severity.CRITICAL),
]


def _band_for(score: float) -> Severity:
    """Bucket a 0..1 score into a `Severity` band."""
    for upper, band in _BAND_THRESHOLDS:
        if score < upper:
            return band
    return Severity.CRITICAL


def _normalized(f: RiskFeatures) -> dict[str, float]:
    """Per-feature normalized contributions clamped to [0, 1]."""
    out: dict[str, float] = {}
    for name in FEATURE_ORDER:
        raw = float(getattr(f, name))
        out[name] = min(max(raw / _NORMALIZERS[name], 0.0), 1.0)
    return out


def _top_factors(f: RiskFeatures, norm: dict[str, float]) -> list[str]:
    """Build 2-3 plain-language attributions for the highest contributors."""
    # Contribution = normalized value * heuristic weight (used purely for ranking
    # the human-readable explanation, independent of which path produced score).
    contributions = {n: norm[n] * _HEURISTIC_WEIGHTS[n] for n in FEATURE_ORDER}
    ranked = sorted(contributions, key=contributions.get, reverse=True)

    factors: list[str] = []
    for name in ranked:
        if contributions[name] <= 0.0:
            continue
        phrase = _describe(name, f)
        if phrase:
            factors.append(phrase)
        if len(factors) >= 3:
            break

    if not factors:
        factors.append("low overall exposure")
    return factors[:3]


def _describe(name: str, f: RiskFeatures) -> str:
    """Human-readable phrase for a single contributing feature."""
    if name == "cvss_score":
        return f"CVSS {f.cvss_score:.1f}"
    if name == "severity_ordinal":
        labels = ["none", "low", "medium", "high", "critical"]
        idx = min(max(f.severity_ordinal, 0), 4)
        return f"{labels[idx]} severity"
    if name == "exploit_available":
        return "public exploit available" if f.exploit_available else ""
    if name == "remote_exploitable":
        return "remotely exploitable" if f.remote_exploitable else ""
    if name == "internet_facing":
        return "internet-facing host" if f.internet_facing else ""
    if name == "asset_criticality_ordinal":
        labels = ["low", "medium", "high", "mission-critical"]
        idx = min(max(f.asset_criticality_ordinal, 0), 3)
        return f"{labels[idx]} asset criticality"
    if name == "cve_age_days":
        return f"{int(f.cve_age_days)}-day-old CVE"
    if name == "version_lag_releases":
        return f"~{f.version_lag_releases:.0f} releases behind"
    if name == "semantic_similarity":
        return f"strong CVE match ({f.semantic_similarity:.2f})"
    return ""


class RiskScorer:
    """Predicts exploit-risk for a (component, CVE) pair.

    Holds an optional sklearn classifier. With a model loaded, scoring uses
    `predict_proba`; otherwise a transparent weighted heuristic is used. The
    factor attribution is always heuristic-derived so explanations stay stable.
    """

    def __init__(self, model=None) -> None:
        # `model` is a fitted sklearn classifier or None (heuristic mode).
        self.model = model

    # ------------------------------------------------------------------ #
    # Inference
    # ------------------------------------------------------------------ #
    def predict(self, features: RiskFeatures) -> RiskScore:
        """Score one feature vector into a `RiskScore`."""
        norm = _normalized(features)
        if self.model is not None:
            x = np.asarray([to_vector(features)], dtype=np.float64)
            score = float(self.model.predict_proba(x)[0, 1])
        else:
            score = self._heuristic_score(norm)
        score = min(max(score, 0.0), 1.0)
        return RiskScore(
            score=score,
            band=_band_for(score),
            top_factors=_top_factors(features, norm),
        )

    @staticmethod
    def _heuristic_score(norm: dict[str, float]) -> float:
        """Weighted sum of normalized features, bounded to [0, 1]."""
        total = sum(norm[n] * _HEURISTIC_WEIGHTS[n] for n in FEATURE_ORDER)
        weight_sum = sum(_HEURISTIC_WEIGHTS.values())
        return total / weight_sum if weight_sum else 0.0

    # ------------------------------------------------------------------ #
    # Training
    # ------------------------------------------------------------------ #
    def fit(self, X, y) -> dict:
        """Train a gradient-boosted classifier on `X`/`y`.

        Returns a metrics dict with at least ``auc`` and ``accuracy`` measured
        on a held-out split, plus per-feature importances.
        """
        from sklearn.ensemble import GradientBoostingClassifier
        from sklearn.metrics import accuracy_score, roc_auc_score
        from sklearn.model_selection import train_test_split

        X = np.asarray(X, dtype=np.float64)
        y = np.asarray(y).astype(int)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=7, stratify=y
        )

        model = GradientBoostingClassifier(random_state=7)
        model.fit(X_train, y_train)
        self.model = model

        proba = model.predict_proba(X_test)[:, 1]
        preds = (proba >= 0.5).astype(int)
        importances = {
            name: float(imp)
            for name, imp in zip(FEATURE_ORDER, model.feature_importances_)
        }
        return {
            "auc": float(roc_auc_score(y_test, proba)),
            "accuracy": float(accuracy_score(y_test, preds)),
            "n_train": int(X_train.shape[0]),
            "n_test": int(X_test.shape[0]),
            "feature_importances": importances,
        }

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #
    def save(self, path: Path = config.RISK_MODEL_PATH) -> None:
        """Persist the fitted model to `path` via joblib."""
        if self.model is None:
            raise ValueError("cannot save an untrained RiskScorer (no model)")
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "feature_order": FEATURE_ORDER}, path)

    @classmethod
    def load(cls, path: Path = config.RISK_MODEL_PATH) -> "RiskScorer":
        """Load a persisted model, or return an untrained (heuristic) instance."""
        path = Path(path)
        if not path.exists():
            return cls(model=None)
        payload = joblib.load(path)
        model = payload["model"] if isinstance(payload, dict) else payload
        return cls(model=model)

    @staticmethod
    def exists(path: Path = config.RISK_MODEL_PATH) -> bool:
        """True if a persisted model file is present at `path`."""
        return Path(path).exists()
