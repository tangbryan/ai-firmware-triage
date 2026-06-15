"""
Training entry point for the risk model.

``python -m aegis.ml.train`` synthesizes a labeled dataset, fits a
`RiskScorer`, persists it to `config.RISK_MODEL_PATH`, and prints held-out AUC,
accuracy, and the top feature importances. Thin wrapper over
`aegis.scripts.gen_training_data` so the training story has one canonical CLI.
"""
from __future__ import annotations

from aegis import config
from aegis.ml.risk_model import RiskScorer
from aegis.scripts.gen_training_data import generate


def main() -> None:
    """Generate data, train, save to RISK_MODEL_PATH, and report metrics."""
    X, y = generate()
    print(
        f"Training on {X.shape[0]} samples ({X.shape[1]} features), "
        f"positive rate {float(y.mean()):.3f}"
    )

    scorer = RiskScorer()
    metrics = scorer.fit(X, y)
    scorer.save(config.RISK_MODEL_PATH)

    print(f"Saved model -> {config.RISK_MODEL_PATH}")
    print(f"AUC      : {metrics['auc']:.4f}")
    print(f"Accuracy : {metrics['accuracy']:.4f}")
    print(f"Held-out : {metrics['n_test']} of "
          f"{metrics['n_train'] + metrics['n_test']} samples")
    print("Top feature importances:")
    ranked = sorted(
        metrics["feature_importances"].items(), key=lambda kv: kv[1], reverse=True
    )
    for name, imp in ranked[:5]:
        print(f"  {name:<26} {imp:.4f}")


if __name__ == "__main__":
    main()
