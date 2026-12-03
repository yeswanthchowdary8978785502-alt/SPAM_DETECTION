"""Scikit-learn pipeline combining dual TF-IDF vectorizers and engineered numerical features."""

from __future__ import annotations

from typing import Any

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler

from src.features.feature_extractor import EmailFeatureFrameTransformer, NUMERIC_FEATURE_COLUMNS


def build_model_pipeline(classifier: Any) -> Pipeline:
    """Build an end-to-end NLP + URL/header feature pipeline around a scikit-learn classifier."""
    body_tfidf = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        sublinear_tf=True,
        stop_words="english",
        min_df=2,
    )
    url_tfidf = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=1500,
        sublinear_tf=True,
        token_pattern=r"(?u)\b[a-zA-Z0-9_-]{2,}\b",
        min_df=1,
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("body_tfidf", body_tfidf, "clean_text"),
            ("url_tfidf", url_tfidf, "url_tokens"),
            ("numeric", MinMaxScaler(), NUMERIC_FEATURE_COLUMNS),
        ],
        remainder="drop",
    )

    return Pipeline(
        steps=[
            ("extract", EmailFeatureFrameTransformer()),
            ("features", preprocessor),
            ("clf", classifier),
        ]
    )
