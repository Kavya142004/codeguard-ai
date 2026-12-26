"""Predicts how likely a function is to need a bug fix, and explains why.

Two models work together and we take the mean of their scores (log-odds):
- a logistic regression, which is good at the general trend,
- gradient boosted trees (LightGBM), which also see combinations, for example "long and changed often".

The reasons are SHAP values: they say how much each feature moved the score up or down, and
together they give exactly the score. For the regression that is ``weight x standardized
value``, for the trees LightGBM calculates it (TreeSHAP).
"""

import json
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np

ARTIFACTS = Path(__file__).parent / "artifacts"
HIGH_RISK, MEDIUM_RISK = 95, 80  # percentiles


@lru_cache
def load_model() -> dict:
    return joblib.load(ARTIFACTS / "model.joblib")


@lru_cache
def load_model_card() -> dict:
    return json.loads((ARTIFACTS / "model_card.json").read_text())


def risk_level(percentile: float) -> str:
    if percentile >= HIGH_RISK:
        return "high"
    return "medium" if percentile >= MEDIUM_RISK else "low"


def explain_scores(regression, trees, values: np.ndarray) -> np.ndarray:
    """One row per function and one column per feature. The last column is the start value."""
    scaler, classifier = regression
    linear = scaler.transform(np.log1p(values)) * classifier.coef_[0]
    start = np.full((len(values), 1), classifier.intercept_[0])
    from_trees = trees.booster_.predict(values, pred_contrib=True, num_threads=1)
    return (np.hstack([linear, start]) + from_trees) / 2


def predict_risks(functions: list[dict]) -> list[dict]:
    """Each function is a dict with code metrics and history features."""
    if not functions:
        return []
    saved = load_model()
    names = saved["features"]
    values = np.array([[f[name] for name in names] for f in functions], dtype=float)
    parts = explain_scores(saved["regression"], saved["trees"], values)
    probabilities = 1 / (1 + np.exp(-parts.sum(axis=1)))
    percentiles = np.searchsorted(saved["risk_percentiles"], probabilities) / 10

    results = []
    for row in range(len(functions)):
        percentile = min(float(percentiles[row]), 99.9)
        reasons = sorted(zip(names, values[row], parts[row], strict=False),
                         key=lambda r: -abs(r[2]))  # fmt: skip
        results.append(
            {
                "probability": round(float(probabilities[row]), 4),
                "percentile": round(percentile, 1),
                "level": risk_level(percentile),
                "reasons": [
                    {"feature": n, "value": round(float(v), 2), "effect": round(float(e), 3)}
                    for n, v, e in reasons[:6]
                ],
            }
        )
    return results
