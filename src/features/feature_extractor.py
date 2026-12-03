"""Unified feature extractor combining TF-IDF inputs with URL, header, and lexical features."""

from __future__ import annotations

import re
from typing import Any, Dict, List

import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

from src.config import FINANCIAL_PROMO_KEYWORDS, URGENCY_KEYWORDS
from src.features.header_analyzer import HeaderAnalysis, analyze_headers
from src.features.text_cleaner import count_html_tags, separate_urls_and_text
from src.features.url_analyzer import UrlAnalysis, analyze_urls

_CURRENCY_RE = re.compile(r"[$€£₹¥]")

NUMERIC_FEATURE_COLUMNS: List[str] = [
    # URL features
    "url_count",
    "has_ip_url",
    "shortener_count",
    "suspicious_tld_count",
    "http_only_count",
    "at_symbol_in_url",
    "max_url_length",
    "max_subdomain_depth",
    "suspicious_url_keyword_count",
    # Header features
    "header_present",
    "from_reply_to_mismatch",
    "from_return_path_mismatch",
    "spf_fail",
    "dkim_fail",
    "dmarc_fail",
    "received_hop_count",
    "subject_caps_ratio",
    "subject_urgency_hits",
    # Lexical / content features
    "char_count",
    "word_count",
    "uppercase_ratio",
    "digit_ratio",
    "exclamation_count",
    "currency_symbol_count",
    "html_tag_count",
    "urgency_keyword_count",
    "financial_keyword_count",
]


def _extract_lexical_features(subject: str, body: str) -> Dict[str, Any]:
    combined_raw = f"{subject}\n{body}".strip()
    letters = [ch for ch in combined_raw if ch.isalpha()]
    digits = [ch for ch in combined_raw if ch.isdigit()]
    lower_text = combined_raw.lower()

    matched_urgency = [kw for kw in URGENCY_KEYWORDS if kw in lower_text]
    matched_financial = [kw for kw in FINANCIAL_PROMO_KEYWORDS if kw in lower_text]

    clean_subject, _ = separate_urls_and_text(subject)
    clean_body, body_urls = separate_urls_and_text(body)
    _, subj_urls = separate_urls_and_text(subject)
    all_urls = list(dict.fromkeys(subj_urls + body_urls))

    clean_text = f"{clean_subject} {clean_body}".strip()

    lexical = {
        "char_count": float(len(combined_raw)),
        "word_count": float(len(clean_text.split())) if clean_text else 0.0,
        "uppercase_ratio": round(sum(1 for ch in letters if ch.isupper()) / len(letters), 4) if letters else 0.0,
        "digit_ratio": round(len(digits) / max(1, len(combined_raw)), 4),
        "exclamation_count": float(combined_raw.count("!")),
        "currency_symbol_count": float(len(_CURRENCY_RE.findall(combined_raw))),
        "html_tag_count": float(count_html_tags(body)),
        "urgency_keyword_count": float(len(matched_urgency)),
        "financial_keyword_count": float(len(matched_financial)),
    }
    return {
        "clean_text": clean_text,
        "urls": all_urls,
        "lexical": lexical,
        "matched_urgency": sorted(matched_urgency),
        "matched_financial": sorted(matched_financial),
    }


def inspect_single_email(subject: str = "", body: str = "", raw_headers: str = "") -> Dict[str, Any]:
    """Extract all features and detailed security breakdowns for a single email."""
    lex_info = _extract_lexical_features(subject, body)
    url_analysis: UrlAnalysis = analyze_urls(lex_info["urls"])
    header_analysis: HeaderAnalysis = analyze_headers(raw_headers, subject)

    row: Dict[str, Any] = {
        "clean_text": lex_info["clean_text"],
        "url_tokens": url_analysis.url_tokens,
    }
    row.update(url_analysis.to_feature_dict())
    row.update(header_analysis.to_feature_dict())
    row.update(lex_info["lexical"])

    return {
        "model_row": row,
        "url_analysis": url_analysis,
        "header_analysis": header_analysis,
        "matched_urgency": lex_info["matched_urgency"],
        "matched_financial": lex_info["matched_financial"],
        "lexical": lex_info["lexical"],
    }


class EmailFeatureFrameTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting raw email DataFrame into clean_text, url_tokens, and numeric columns."""

    def fit(self, X: pd.DataFrame, y: Any = None) -> "EmailFeatureFrameTransformer":
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        if not isinstance(X, pd.DataFrame):
            X = pd.DataFrame(X, columns=["subject", "body", "raw_headers"])

        subjects = X["subject"].fillna("").astype(str).tolist() if "subject" in X else [""] * len(X)
        bodies = X["body"].fillna("").astype(str).tolist() if "body" in X else [""] * len(X)
        headers = X["raw_headers"].fillna("").astype(str).tolist() if "raw_headers" in X else [""] * len(X)

        rows: List[Dict[str, Any]] = []
        for subj, body, hdr in zip(subjects, bodies, headers):
            info = inspect_single_email(subj, body, hdr)
            rows.append(info["model_row"])

        return pd.DataFrame(rows)
