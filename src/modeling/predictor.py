"""Inference engine returning spam/ham classification, confidence %, and explainability."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd

from src.config import METRICS_PATH, MODEL_PATH
from src.features.feature_extractor import NUMERIC_FEATURE_COLUMNS, inspect_single_email


def _risk_tier(spam_prob: float) -> str:
    if spam_prob >= 0.85:
        return "CRITICAL"
    if spam_prob >= 0.65:
        return "HIGH"
    if spam_prob >= 0.45:
        return "SUSPICIOUS"
    return "LOW"


class SpamPredictor:
    """Loads the trained TF-IDF + feature pipeline and explains predictions."""

    def __init__(self, model_path: Path = MODEL_PATH, metrics_path: Path = METRICS_PATH) -> None:
        if not model_path.exists():
            raise FileNotFoundError(
                f"Trained model artifact not found at {model_path}. Run scripts/train_pipeline.py first."
            )
        bundle = joblib.load(model_path)
        self.pipeline = bundle["pipeline"]
        self.model_name: str = bundle.get("model_name", "Unknown")
        self.metrics: Dict[str, Any] = bundle.get("metrics", {})
        if not self.metrics and metrics_path.exists():
            self.metrics = json.loads(metrics_path.read_text(encoding="utf-8"))

        self._feature_names = self._resolve_feature_names()

    def _resolve_feature_names(self) -> List[str]:
        preprocessor = self.pipeline.named_steps["features"]
        body_vec = preprocessor.named_transformers_["body_tfidf"]
        url_vec = preprocessor.named_transformers_["url_tfidf"]
        body_names = [f"text:{t}" for t in body_vec.get_feature_names_out()]
        url_names = [f"url:{t}" for t in url_vec.get_feature_names_out()]
        num_names = [f"signal:{c}" for c in NUMERIC_FEATURE_COLUMNS]
        return body_names + url_names + num_names

    def _explain_top_features(self, df_row: pd.DataFrame, top_k: int = 8) -> List[Dict[str, Any]]:
        """Extract top contributing TF-IDF tokens and engineered signals for this email."""
        extracted = self.pipeline.named_steps["extract"].transform(df_row)
        vec = self.pipeline.named_steps["features"].transform(extracted)
        if hasattr(vec, "toarray"):
            vec_arr = vec.toarray()[0]
        else:
            vec_arr = np.asarray(vec)[0]

        clf = self.pipeline.named_steps["clf"]
        if hasattr(clf, "coef_"):
            weights = clf.coef_[0]
            contributions = vec_arr * weights
            nonzero_idx = np.where(vec_arr > 0)[0]
            sorted_idx = sorted(nonzero_idx, key=lambda idx: abs(contributions[idx]), reverse=True)[:top_k]
            return [
                {
                    "feature": self._feature_names[idx],
                    "impact": round(float(contributions[idx]), 4),
                    "direction": "spam" if contributions[idx] > 0 else "ham",
                }
                for idx in sorted_idx
            ]

        # Fallback for non-linear or calibrated models: show highest active TF-IDF weights
        body_len = len(self.pipeline.named_steps["features"].named_transformers_["body_tfidf"].get_feature_names_out())
        url_len = len(self.pipeline.named_steps["features"].named_transformers_["url_tfidf"].get_feature_names_out())
        tfidf_limit = body_len + url_len
        nonzero_idx = [idx for idx in np.where(vec_arr[:tfidf_limit] > 0)[0]]
        sorted_idx = sorted(nonzero_idx, key=lambda idx: vec_arr[idx], reverse=True)[:top_k]
        return [
            {
                "feature": self._feature_names[idx],
                "impact": round(float(vec_arr[idx]), 4),
                "direction": "active_tfidf",
            }
            for idx in sorted_idx
        ]

    def predict_email(
        self,
        subject: str = "",
        body: str = "",
        raw_headers: str = "",
    ) -> Dict[str, Any]:
        """Classify a single email and return confidence %, URL scan, header audit, and explanation."""
        df_row = pd.DataFrame([{"subject": subject, "body": body, "raw_headers": raw_headers}])
        probs = self.pipeline.predict_proba(df_row)[0]
        ham_prob = float(probs[0])
        spam_prob = float(probs[1])

        label = "SPAM" if spam_prob >= 0.5 else "HAM"
        confidence_pct = round(max(ham_prob, spam_prob) * 100.0, 2)
        spam_probability_pct = round(spam_prob * 100.0, 2)
        ham_probability_pct = round(ham_prob * 100.0, 2)

        inspection = inspect_single_email(subject, body, raw_headers)
        url_analysis = inspection["url_analysis"]
        header_analysis = inspection["header_analysis"]
        top_features = self._explain_top_features(df_row)

        return {
            "label": label,
            "is_spam": label == "SPAM",
            "confidence_pct": confidence_pct,
            "spam_probability_pct": spam_probability_pct,
            "ham_probability_pct": ham_probability_pct,
            "risk_tier": _risk_tier(spam_prob),
            "model_used": self.model_name,
            "keywords": {
                "urgency": inspection["matched_urgency"],
                "financial_promo": inspection["matched_financial"],
            },
            "url_analysis": {
                "url_count": url_analysis.url_count,
                "url_risk_score": url_analysis.url_risk_score,
                "has_ip_url": bool(url_analysis.has_ip_url),
                "shortener_count": url_analysis.shortener_count,
                "suspicious_tld_count": url_analysis.suspicious_tld_count,
                "http_only_count": url_analysis.http_only_count,
                "urls": url_analysis.findings,
            },
            "header_analysis": header_analysis.to_summary_dict(),
            "lexical_signals": inspection["lexical"],
            "top_contributing_features": top_features,
        }
