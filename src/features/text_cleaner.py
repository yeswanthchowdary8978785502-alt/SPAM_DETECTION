"""Text normalization, HTML stripping, and URL separation."""

from __future__ import annotations

import html
import re
from typing import List, Tuple

_URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    flags=re.IGNORECASE,
)
_HTML_TAG_PATTERN = re.compile(r"<[^>]+>")
_WHITESPACE_PATTERN = re.compile(r"\s+")
_NON_ALPHA_KEEP_NUM_PATTERN = re.compile(r"[^a-zA-Z0-9\s]")


def count_html_tags(text: str) -> int:
    """Count HTML tags present in raw email content."""
    if not text:
        return 0
    return len(_HTML_TAG_PATTERN.findall(text))


def extract_urls(text: str) -> List[str]:
    """Extract all HTTP/HTTPS/www URLs from text, stripping trailing punctuation."""
    if not text:
        return []
    raw_urls = _URL_PATTERN.findall(text)
    cleaned: List[str] = []
    for url in raw_urls:
        trimmed = url.rstrip(".,;:!?\"'")
        if trimmed:
            cleaned.append(trimmed)
    return cleaned


def separate_urls_and_text(text: str) -> Tuple[str, List[str]]:
    """Separate URLs from body text and return (cleaned_natural_text, extracted_urls)."""
    if not text:
        return "", []

    unescaped = html.unescape(text)
    urls = extract_urls(unescaped)

    # Remove URLs before stripping HTML and normalizing so URL hashes don't pollute word TF-IDF
    no_urls = _URL_PATTERN.sub(" ", unescaped)
    no_html = _HTML_TAG_PATTERN.sub(" ", no_urls)
    alpha_num = _NON_ALPHA_KEEP_NUM_PATTERN.sub(" ", no_html)
    normalized = _WHITESPACE_PATTERN.sub(" ", alpha_num).strip().lower()
    return normalized, urls
