"""Train, compare, select (by F1-score), and persist the best spam detection pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple

import joblib
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import ComplementNB
from sklearn.svm import LinearSVC

from src.config import DEFAULT_DATASET_PATH, METRICS_PATH, MODEL_PATH, RANDOM_STATE
from src.data_generator import generate_dataset
from src.data_loader import load_csv_dataset, split_dataset
from src.modeling.evaluate import evaluate_binary_classifier
from src.modeling.pipeline import build_model_pipeline


def _candidate_models() -> Dict[str, Any]:
    return {
        "LogisticRegression": LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            C=1.5,
            random_state=RANDOM_STATE,
        ),
        "CalibratedLinearSVC": CalibratedClassifierCV(
            estimator=LinearSVC(class_weight="balanced", random_state=RANDOM_STATE),
            cv=3,
        ),
        "ComplementNB": ComplementNB(alpha=0.5),
        "RandomForest": RandomForestClassifier(
            n_estimators=150,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=1,
        ),
    }


def train_and_select(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_output_path: Path = MODEL_PATH,
    metrics_output_path: Path = METRICS_PATH,
) -> Tuple[Any, Dict[str, Any]]:
    """Run stratified split, train candidate pipelines, select best by F1, and evaluate on Test."""
    if not dataset_path.exists():
        generate_dataset(output_path=dataset_path)

    X, y = load_csv_dataset(dataset_path)
    splits = split_dataset(X, y)

    validation_results: Dict[str, Dict[str, Any]] = {}
    trained_pipelines: Dict[str, Any] = {}

    for name, clf in _candidate_models().items():
        pipe = build_model_pipeline(clf)
        pipe.fit(splits.X_train, splits.y_train)
        val_pred = pipe.predict(splits.X_val)
        val_prob = pipe.predict_proba(splits.X_val)[:, 1]
        metrics = evaluate_binary_classifier(splits.y_val, val_pred, val_prob)
        validation_results[name] = metrics
        trained_pipelines[name] = pipe

    # Select best model primarily by spam F1-score, then PR-AUC, then macro F1
    best_name = max(
        validation_results.keys(),
        key=lambda m: (
            validation_results[m]["f1_spam"],
            validation_results[m]["pr_auc"],
            validation_results[m]["f1_macro"],
        ),
    )
    best_pipeline = trained_pipelines[best_name]

    test_pred = best_pipeline.predict(splits.X_test)
    test_prob = best_pipeline.predict_proba(splits.X_test)[:, 1]
    test_metrics = evaluate_binary_classifier(splits.y_test, test_pred, test_prob)

    # Compute TF-IDF vocabulary metadata for transparency
    features_step = best_pipeline.named_steps["features"]
    body_vocab_size = len(features_step.named_transformers_["body_tfidf"].vocabulary_)
    url_vocab_size = len(features_step.named_transformers_["url_tfidf"].vocabulary_)

    report = {
        "dataset": {
            "path": str(dataset_path),
            "total_samples": int(len(X)),
            "spam_samples": int(y.sum()),
            "ham_samples": int(len(y) - y.sum()),
            "spam_ratio": round(float(y.mean()), 4),
            "splits": {
                "train": int(len(splits.X_train)),
                "validation": int(len(splits.X_val)),
                "test": int(len(splits.X_test)),
            },
        },
        "feature_space": {
            "body_tfidf_features": body_vocab_size,
            "url_tfidf_features": url_vocab_size,
            "engineered_numeric_features": 27,
        },
        "primary_selection_metric": "f1_spam",
        "metric_note": (
            "F1-score, Precision, Recall, and PR-AUC are prioritized over raw accuracy "
            "because real-world spam datasets are class-imbalanced."
        ),
        "best_model": best_name,
        "validation_comparison": validation_results,
        "test_metrics": test_metrics,
    }

    model_output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"pipeline": best_pipeline, "model_name": best_name, "metrics": report},
        model_output_path,
    )

    metrics_output_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return best_pipeline, report
