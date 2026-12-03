"""F1-centric evaluation utilities for imbalanced spam classification."""

from __future__ import annotations

from typing import Any, Dict

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_binary_classifier(
    y_true: Any,
    y_pred: Any,
    y_prob: Any,
) -> Dict[str, Any]:
    """Compute F1, Precision, Recall, ROC-AUC, PR-AUC, and confusion matrix."""
    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)
    y_prob_arr = np.asarray(y_prob)

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    roc_auc = float(roc_auc_score(y_true_arr, y_prob_arr)) if len(np.unique(y_true_arr)) > 1 else 0.0
    pr_auc = float(average_precision_score(y_true_arr, y_prob_arr)) if len(np.unique(y_true_arr)) > 1 else 0.0

    return {
        "f1_spam": round(float(f1_score(y_true_arr, y_pred_arr, pos_label=1, zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true_arr, y_pred_arr, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_true_arr, y_pred_arr, average="weighted", zero_division=0)), 4),
        "precision_spam": round(float(precision_score(y_true_arr, y_pred_arr, pos_label=1, zero_division=0)), 4),
        "recall_spam": round(float(recall_score(y_true_arr, y_pred_arr, pos_label=1, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "accuracy_reference": round(float(accuracy_score(y_true_arr, y_pred_arr)), 4),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
    }
