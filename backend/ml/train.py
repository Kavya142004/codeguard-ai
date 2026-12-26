"""Train the model that predicts which functions will need a bug fix in the next year.

1. Five complete repositories are kept for the final test. The app scores projects the
   model has never seen, so the test must do the same.
2. The candidates are compared on the other 15 repositories with 5-fold cross-validation,
   where a repository is never in both the training and the validation part.
3. The winner is the candidate with the best average precision.
4. It is tested once. Then it is trained again on all data and saved.

    python -m ml.train
"""

import json
from datetime import date

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.analysis.history import HISTORY_FEATURES
from app.analysis.metrics import FEATURE_NAMES
from app.ml.predictor import explain_scores

TEST_REPOSITORIES = ["scrapy", "aiohttp", "jinja", "redis-py", "paramiko"]
ARTIFACTS = "app/ml/artifacts"
CODE, HISTORY = list(FEATURE_NAMES), list(HISTORY_FEATURES)
FEATURES = CODE + HISTORY


class Regression:
    def __init__(self, columns):
        self.columns = columns

    def fit(self, data):
        self.model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
        self.model.fit(np.log1p(data[self.columns].to_numpy(float)), data["buggy"])
        return self

    def score(self, data):  # log-odds
        return self.model.decision_function(np.log1p(data[self.columns].to_numpy(float)))


class Trees:
    def __init__(self, columns):
        self.columns = columns

    def fit(self, data):
        self.model = LGBMClassifier(
            n_estimators=250, learning_rate=0.05, num_leaves=15, min_child_samples=200, reg_lambda=5,
            subsample=0.7, subsample_freq=1, colsample_bytree=0.6, n_jobs=3, random_state=0, verbose=-1,
        )  # fmt: skip
        self.model.fit(data[self.columns].to_numpy(float), data["buggy"])
        return self

    def score(self, data):
        return self.model.predict(data[self.columns].to_numpy(float), raw_score=True)


class Both:
    def __init__(self, columns):
        self.regression, self.trees = Regression(columns), Trees(columns)

    def fit(self, data):
        self.regression.fit(data)
        self.trees.fit(data)
        return self

    def score(self, data):
        return (self.regression.score(data) + self.trees.score(data)) / 2


CANDIDATES = {
    "function size only": lambda: Regression(["sloc"]),
    "logistic regression, code only": lambda: Regression(CODE),
    "logistic regression": lambda: Regression(FEATURES),
    "gradient boosting (LightGBM)": lambda: Trees(FEATURES),
    "regression and gradient boosting together": lambda: Both(FEATURES),
}


def found_in_first_20_percent(truth: np.ndarray, risk: np.ndarray, sloc: np.ndarray) -> float:
    """If we review 20% of all code lines, riskiest functions first: what share of the
    buggy functions do we find? Random order finds about 20%."""
    order = np.argsort(-risk, kind="stable")
    reviewed = np.cumsum(sloc[order]) <= 0.2 * sloc.sum()
    return truth[order][reviewed].sum() / truth.sum()


def evaluate(data: pd.DataFrame, risk: np.ndarray) -> dict:
    truth, sloc = data["buggy"].to_numpy(), data["sloc"].to_numpy(float)
    top = np.argsort(-risk, kind="stable")[: len(risk) // 10]
    scores = {
        "roc_auc": roc_auc_score(truth, risk),
        "average_precision": average_precision_score(truth, risk),
        "found_in_20_percent_of_code": found_in_first_20_percent(truth, risk, sloc),
        "lift_in_top_10_percent": truth[top].mean() / truth.mean(),
    }
    return {name: round(float(value), 4) for name, value in scores.items()}


def fit_and_predict(name: str, train: pd.DataFrame, test: pd.DataFrame) -> np.ndarray:
    score = CANDIDATES[name]().fit(train).score(test)
    return 1 / (1 + np.exp(-score))


def cross_validate(name: str, data: pd.DataFrame) -> dict:
    folds = []
    for train, test in GroupKFold(5).split(data, data["buggy"], data["repo"]):
        risk = fit_and_predict(name, data.iloc[train], data.iloc[test])
        folds.append(evaluate(data.iloc[test], risk))
    return {metric: round(float(np.mean([f[metric] for f in folds])), 4) for metric in folds[0]}


def main() -> None:
    data = pd.read_csv("ml/data/functions.csv.gz")
    # A function that did not change appears again every year. Count it only once.
    data = data.drop_duplicates(["repo", "path", "function", *CODE, *HISTORY, "buggy"])
    is_test = data["repo"].isin(TEST_REPOSITORIES)
    train, test = data[~is_test], data[is_test]
    print(f"train {len(train):,} ({train['buggy'].mean():.1%} buggy), test {len(test):,}")

    results = {}
    for name in CANDIDATES:
        results[name] = cross_validate(name, train)
        print(f"  {name:36}", results[name], flush=True)
    chosen = max(results, key=lambda name: results[name]["average_precision"])

    risk = fit_and_predict(chosen, train, test)
    baseline = fit_and_predict("function size only", train, test)
    precision, recall, _ = precision_recall_curve(test["buggy"], risk)
    points = np.linspace(0, len(recall) - 1, 60).astype(int)
    groups = np.array_split(np.argsort(risk), 10)
    truth = test["buggy"].to_numpy()

    # The app always uses both models, so that has to be the winner.
    assert chosen == "regression and gradient boosting together", chosen
    final = Both(FEATURES).fit(data)
    all_risks = 1 / (1 + np.exp(-final.score(data)))
    card = {
        "version": date.today().isoformat(),
        "model": chosen,
        "features": FEATURES,
        "rows": len(data),
        "buggy": int(data["buggy"].sum()),
        "repositories": sorted(data["repo"].unique()),
        "test_repositories": sorted(TEST_REPOSITORIES),
        "test_rows": len(test),
        "test_buggy_rate": round(float(test["buggy"].mean()), 4),
        "cross_validation": results,
        "test": evaluate(test, risk),
        "test_size_only": evaluate(test, baseline),
        "precision_recall": [
            [round(float(recall[i]), 3), round(float(precision[i]), 3)] for i in points
        ],
        "calibration": [
            {
                "predicted": round(float(risk[g].mean()), 4),
                "actual": round(float(truth[g].mean()), 4),
            }
            for g in groups
        ],
    }
    # How important is a feature? The mean size of its SHAP values.
    sample = data[FEATURES].sample(20_000, random_state=0).to_numpy(float)
    effects = np.abs(explain_scores(final.regression.model, final.trees.model, sample)).mean(0)
    order = np.argsort(-effects[:-1])[:12]
    card["importance"] = {FEATURES[i]: round(float(effects[i]), 3) for i in order}
    joblib.dump(
        {
            "regression": final.regression.model,
            "trees": final.trees.model,
            "version": card["version"],
            "features": FEATURES,
            # Used to say "riskier than 93% of the functions in the training projects".
            "risk_percentiles": np.quantile(all_risks, np.linspace(0, 1, 1001)),
        },
        f"{ARTIFACTS}/model.joblib",
        compress=3,
    )
    with open(f"{ARTIFACTS}/model_card.json", "w") as file:
        json.dump(card, file, indent=2)
    print("chosen:", chosen)
    print("test:", card["test"])
    print("test, size only:", card["test_size_only"])
    print(card["importance"])


if __name__ == "__main__":
    main()
