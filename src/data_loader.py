"""Dataset loading, normalization, .eml parsing, and stratified splitting."""

from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.parser import Parser
from pathlib import Path
from typing import Dict, Tuple

import pandas as pd
from sklearn.model_selection import train_test_split

from src.config import RANDOM_STATE, TEST_RATIO, TRAIN_RATIO, VAL_RATIO


@dataclass
class DatasetSplits:
    """Container for stratified Train / Validation / Test splits."""

    X_train: pd.DataFrame
    y_train: pd.Series
    X_val: pd.DataFrame
    y_val: pd.Series
    X_test: pd.DataFrame
    y_test: pd.Series


_TEXT_COL_CANDIDATES = ("body", "text", "message", "email", "content", "v2")
_SUBJECT_COL_CANDIDATES = ("subject", "title")
_HEADER_COL_CANDIDATES = ("raw_headers", "headers")
_LABEL_COL_CANDIDATES = ("label", "spam", "target", "class", "category", "v1")


def _normalize_label(val: object) -> int:
    """Convert common spam/ham label representations to binary 0/1."""
    if isinstance(val, (int, float)) and not pd.isna(val):
        return 1 if int(val) == 1 else 0
    s = str(val).strip().lower()
    if s in {"1", "spam", "phishing", "malicious", "true", "yes"}:
        return 1
    if s in {"0", "ham", "legit", "legitimate", "benign", "false", "no"}:
        return 0
    raise ValueError(f"Unrecognized label value: {val!r}")


def _find_column(df: pd.DataFrame, candidates: Tuple[str, ...]) -> str | None:
    lower_map = {col.lower(): col for col in df.columns}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    return None


def load_csv_dataset(csv_path: Path) -> Tuple[pd.DataFrame, pd.Series]:
    """Load an email CSV dataset and normalize columns to (subject, body, raw_headers) and y."""
    df = pd.read_csv(csv_path, encoding="utf-8", on_bad_lines="skip")
    if df.empty:
        raise ValueError(f"Dataset at {csv_path} is empty.")

    body_col = _find_column(df, _TEXT_COL_CANDIDATES)
    label_col = _find_column(df, _LABEL_COL_CANDIDATES)
    if body_col is None or label_col is None:
        raise ValueError(
            f"CSV must contain a text column ({_TEXT_COL_CANDIDATES}) and label column ({_LABEL_COL_CANDIDATES}). "
            f"Found columns: {list(df.columns)}"
        )

    subject_col = _find_column(df, _SUBJECT_COL_CANDIDATES)
    header_col = _find_column(df, _HEADER_COL_CANDIDATES)

    normalized = pd.DataFrame({
        "subject": df[subject_col].fillna("").astype(str) if subject_col else "",
        "body": df[body_col].fillna("").astype(str),
        "raw_headers": df[header_col].fillna("").astype(str) if header_col else "",
    })
    y = df[label_col].apply(_normalize_label).astype(int)
    return normalized, y


def split_dataset(
    X: pd.DataFrame,
    y: pd.Series,
    train_ratio: float = TRAIN_RATIO,
    val_ratio: float = VAL_RATIO,
    test_ratio: float = TEST_RATIO,
    random_state: int = RANDOM_STATE,
) -> DatasetSplits:
    """Split dataset into stratified Train / Validation / Test partitions."""
    total = train_ratio + val_ratio + test_ratio
    if abs(total - 1.0) > 1e-6:
        raise ValueError(f"Split ratios must sum to 1.0, got {total}")

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        train_size=train_ratio,
        test_size=round(1.0 - train_ratio, 6),
        stratify=y,
        random_state=random_state,
    )

    val_share_of_temp = round(val_ratio / (val_ratio + test_ratio), 6)
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        train_size=val_share_of_temp,
        test_size=round(1.0 - val_share_of_temp, 6),
        stratify=y_temp,
        random_state=random_state,
    )

    return DatasetSplits(
        X_train=X_train.reset_index(drop=True),
        y_train=y_train.reset_index(drop=True),
        X_val=X_val.reset_index(drop=True),
        y_val=y_val.reset_index(drop=True),
        X_test=X_test.reset_index(drop=True),
        y_test=y_test.reset_index(drop=True),
    )


def parse_raw_eml(raw_eml_text: str) -> Dict[str, str]:
    """Parse a raw RFC-5322 email (.eml) string into subject, body, and raw_headers."""
    msg = Parser(policy=policy.default).parsestr(raw_eml_text)
    header_lines = [f"{k}: {v}" for k, v in msg.items()]
    raw_headers = "\n".join(header_lines)
    subject = str(msg.get("Subject", "") or "")

    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            if ctype in ("text/plain", "text/html") and "attachment" not in disp.lower():
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        try:
            body_parts.append(str(msg.get_content()))
        except Exception:
            payload = msg.get_payload(decode=True)
            body_parts.append(
                payload.decode("utf-8", errors="replace") if payload else str(msg.get_payload() or "")
            )

    body_text = "\n".join(p for p in body_parts if p).strip()
    if not body_text:
        # Fallback: if MIME parsing returned nothing, treat raw input as body
        body_text = raw_eml_text.strip()

    if not subject and body_text:
        # If no Subject header, attempt to infer from first line
        lines = [line.strip() for line in body_text.splitlines() if line.strip()]
        if lines and len(lines[0]) < 120 and lines[0].lower().startswith("subject:"):
            subject = lines[0][8:].strip()
            body_text = "\n".join(lines[1:]).strip()

    return {
        "subject": subject,
        "body": body_text,
        "raw_headers": raw_headers,
    }
