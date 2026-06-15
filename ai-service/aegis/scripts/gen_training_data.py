"""
Synthetic training-data generator for the risk model.

There is no public ground-truth dataset of "firmware CVE exploited on *this*
host", so we synthesize a labeled corpus. Feature vectors are sampled from
plausible marginal distributions (in `FEATURE_ORDER`), and the binary
"exploited-in-wild proxy" label is drawn from a logistic latent function that
rewards the signals a real analyst weighs most: high CVSS, a public exploit,
remote + internet-facing exposure, mission-critical assets, and a strong
semantic CVE match. Logistic noise keeps the boundary non-separable so the
model has to generalize rather than memorize.

Run directly to (re)train and persist the model::

    python -m aegis.scripts.gen_training_data
"""
from __future__ import annotations

import numpy as np

from aegis.ml.features import FEATURE_ORDER
from aegis.ml.risk_model import RiskScorer


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-z))


def generate(n: int = 4000, seed: int = 7) -> tuple[np.ndarray, np.ndarray]:
    """Synthesize `n` labeled feature vectors.

    Returns ``(X, y)`` where ``X`` has shape ``(n, 9)`` with columns in
    `FEATURE_ORDER` and ``y`` is a 0/1 label array of length ``n``.
    """
    rng = np.random.default_rng(seed)

    # --- sample plausible marginal distributions per feature ---------------- #
    cvss = np.clip(rng.normal(7.0, 2.0, n), 0.0, 10.0)
    # Severity ordinal correlates with CVSS bands (0..4) with a little slack.
    severity = np.clip(np.round(cvss / 2.5).astype(int), 0, 4)
    exploit_available = rng.binomial(1, 0.35, n)
    remote_exploitable = rng.binomial(1, 0.55, n)
    internet_facing = rng.binomial(1, 0.40, n)
    asset_criticality = rng.integers(0, 4, n)  # 0..3
    cve_age_days = np.clip(rng.exponential(400.0, n), 0.0, 4000.0)
    version_lag = np.clip(rng.poisson(2.0, n).astype(float), 0.0, 10.0)
    similarity = np.clip(rng.beta(2.0, 2.0, n), 0.0, 1.0)

    X = np.column_stack(
        [
            cvss,
            severity.astype(float),
            exploit_available.astype(float),
            remote_exploitable.astype(float),
            internet_facing.astype(float),
            asset_criticality.astype(float),
            cve_age_days,
            version_lag,
            similarity,
        ]
    )
    assert X.shape[1] == len(FEATURE_ORDER)

    # --- latent risk -> logistic label ------------------------------------- #
    # Coefficients on *normalized* features so each term is comparable. The
    # intercept is tuned for a roughly balanced (~40-55% positive) label split.
    z = (
        -4.6
        + 2.6 * (cvss / 10.0)
        + 0.8 * (severity / 4.0)
        + 1.7 * exploit_available
        + 1.1 * remote_exploitable
        + 1.2 * internet_facing
        + 1.0 * (asset_criticality / 3.0)
        + 0.3 * (cve_age_days / 4000.0)
        + 0.4 * (version_lag / 10.0)
        + 1.0 * similarity
        # Interaction: remote AND internet-facing is disproportionately bad.
        + 1.3 * (remote_exploitable * internet_facing)
    )
    # Logistic noise on the latent score keeps the boundary soft.
    z = z + rng.logistic(0.0, 0.5, n)
    p = _sigmoid(z)
    y = (rng.uniform(0.0, 1.0, n) < p).astype(int)

    return X, y


def main() -> None:
    """Generate data, fit + save a `RiskScorer`, and print metrics."""
    X, y = generate()
    pos_rate = float(y.mean())
    print(f"Generated {X.shape[0]} samples, {X.shape[1]} features, "
          f"positive rate {pos_rate:.3f}")

    scorer = RiskScorer()
    metrics = scorer.fit(X, y)
    scorer.save()

    print(f"AUC      : {metrics['auc']:.4f}")
    print(f"Accuracy : {metrics['accuracy']:.4f}")
    print("Top feature importances:")
    ranked = sorted(
        metrics["feature_importances"].items(), key=lambda kv: kv[1], reverse=True
    )
    for name, imp in ranked[:5]:
        print(f"  {name:<26} {imp:.4f}")


if __name__ == "__main__":
    main()
