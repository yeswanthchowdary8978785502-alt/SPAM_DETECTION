"""URL security heuristic scanner and tokenizer."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List
from urllib.parse import urlparse

from src.config import SUSPICIOUS_TLDS, SUSPICIOUS_URL_KEYWORDS, URL_SHORTENERS

_TOKEN_SPLIT = re.compile(r"[^a-zA-Z0-9]+")


@dataclass
class UrlAnalysis:
    """Numerical features, tokens, and human-readable security findings for URLs."""

    url_count: int = 0
    has_ip_url: int = 0
    shortener_count: int = 0
    suspicious_tld_count: int = 0
    http_only_count: int = 0
    at_symbol_in_url: int = 0
    max_url_length: int = 0
    max_subdomain_depth: int = 0
    suspicious_url_keyword_count: int = 0
    url_risk_score: float = 0.0
    url_tokens: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_feature_dict(self) -> Dict[str, float]:
        return {
            "url_count": float(self.url_count),
            "has_ip_url": float(self.has_ip_url),
            "shortener_count": float(self.shortener_count),
            "suspicious_tld_count": float(self.suspicious_tld_count),
            "http_only_count": float(self.http_only_count),
            "at_symbol_in_url": float(self.at_symbol_in_url),
            "max_url_length": float(self.max_url_length),
            "max_subdomain_depth": float(self.max_subdomain_depth),
            "suspicious_url_keyword_count": float(self.suspicious_url_keyword_count),
        }


def _is_ip_host(host: str) -> bool:
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def analyze_urls(urls: List[str]) -> UrlAnalysis:
    """Scan a list of extracted URLs for phishing/spam risk signals and extract tokens."""
    if not urls:
        return UrlAnalysis()

    analysis = UrlAnalysis(url_count=len(urls))
    token_bag: List[str] = []
    max_risk = 0.0

    for raw_url in urls:
        normalized_url = raw_url if raw_url.lower().startswith(("http://", "https://")) else f"http://{raw_url}"
        parsed = urlparse(normalized_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        path_and_query = f"{parsed.path} {parsed.query}".lower()

        flags: List[str] = []
        item_risk = 0.0

        if scheme == "http" and raw_url.lower().startswith("http://"):
            analysis.http_only_count += 1
            flags.append("Unencrypted HTTP")
            item_risk += 18.0

        if "@" in raw_url:
            analysis.at_symbol_in_url += 1
            flags.append("Contains '@' obfuscation")
            item_risk += 30.0

        is_ip = _is_ip_host(host) if host else False
        if is_ip:
            analysis.has_ip_url = 1
            flags.append("Direct IP address instead of domain")
            item_risk += 45.0

        if host in URL_SHORTENERS:
            analysis.shortener_count += 1
            flags.append(f"URL shortener ({host})")
            item_risk += 30.0

        parts = [p for p in host.split(".") if p]
        tld = parts[-1] if len(parts) >= 2 and not is_ip else ""
        if tld in SUSPICIOUS_TLDS:
            analysis.suspicious_tld_count += 1
            flags.append(f"High-risk TLD (.{tld})")
            item_risk += 25.0

        subdomain_depth = max(0, len(parts) - 2) if not is_ip else 0
        if subdomain_depth > analysis.max_subdomain_depth:
            analysis.max_subdomain_depth = subdomain_depth
        if subdomain_depth >= 2:
            flags.append(f"Deep subdomain nesting ({subdomain_depth} levels)")
            item_risk += 15.0

        if len(raw_url) > analysis.max_url_length:
            analysis.max_url_length = len(raw_url)
        if len(raw_url) > 85:
            flags.append("Abnormally long URL")
            item_risk += 10.0

        combined_lower = f"{host} {path_and_query}"
        matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in combined_lower]
        if matched_kw:
            analysis.suspicious_url_keyword_count += len(matched_kw)
            flags.append(f"Sensitive keywords: {', '.join(sorted(matched_kw)[:4])}")
            item_risk += min(30.0, 10.0 * len(matched_kw))

        # Digit-substitution lookalike check (e.g. paypa1, micr0soft, netf1ix)
        if any(ch.isdigit() for ch in host) and not is_ip:
            flags.append("Digits in domain name (possible lookalike)")
            item_risk += 20.0

        item_risk = min(100.0, item_risk)
        if item_risk > max_risk:
            max_risk = item_risk

        # Tokenize URL host + path for URL TF-IDF
        raw_tokens = [t.lower() for t in _TOKEN_SPLIT.split(f"{host} {path_and_query}") if len(t) >= 2]
        token_bag.extend(raw_tokens)

        analysis.findings.append(
            {
                "url": raw_url,
                "host": host or "unknown",
                "scheme": scheme,
                "risk_score": round(item_risk, 1),
                "flags": flags if flags else ["Standard HTTPS link"],
            }
        )

    analysis.url_tokens = " ".join(token_bag)
    analysis.url_risk_score = round(max_risk, 1)
    return analysis
