"""Lightweight RFC-5322 email header analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import HeaderParser
from email.utils import parseaddr
from typing import Any, Dict, List

from src.config import URGENCY_KEYWORDS

_AUTH_STATUS_RE = {
    "spf": re.compile(r"spf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", re.IGNORECASE),
    "dkim": re.compile(r"dkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)", re.IGNORECASE),
    "dmarc": re.compile(r"dmarc\s*=\s*(pass|fail|bestguesspass|none)", re.IGNORECASE),
}


@dataclass
class HeaderAnalysis:
    """Extracted email header security signals and human-readable summary."""

    header_present: int = 0
    from_reply_to_mismatch: int = 0
    from_return_path_mismatch: int = 0
    spf_fail: int = 0
    dkim_fail: int = 0
    dmarc_fail: int = 0
    received_hop_count: int = 0
    subject_caps_ratio: float = 0.0
    subject_urgency_hits: int = 0
    header_risk_score: float = 0.0
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    spf_status: str = "not_provided"
    dkim_status: str = "not_provided"
    dmarc_status: str = "not_provided"
    findings: List[str] = field(default_factory=list)

    def to_feature_dict(self) -> Dict[str, float]:
        return {
            "header_present": float(self.header_present),
            "from_reply_to_mismatch": float(self.from_reply_to_mismatch),
            "from_return_path_mismatch": float(self.from_return_path_mismatch),
            "spf_fail": float(self.spf_fail),
            "dkim_fail": float(self.dkim_fail),
            "dmarc_fail": float(self.dmarc_fail),
            "received_hop_count": float(self.received_hop_count),
            "subject_caps_ratio": float(self.subject_caps_ratio),
            "subject_urgency_hits": float(self.subject_urgency_hits),
        }

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "header_present": bool(self.header_present),
            "from_domain": self.from_domain or None,
            "reply_to_domain": self.reply_to_domain or None,
            "return_path_domain": self.return_path_domain or None,
            "from_reply_to_mismatch": bool(self.from_reply_to_mismatch),
            "from_return_path_mismatch": bool(self.from_return_path_mismatch),
            "spf_status": self.spf_status,
            "dkim_status": self.dkim_status,
            "dmarc_status": self.dmarc_status,
            "received_hop_count": self.received_hop_count,
            "header_risk_score": self.header_risk_score,
            "findings": self.findings,
        }


def _extract_domain(header_value: str) -> str:
    _, addr = parseaddr(header_value or "")
    if "@" not in addr:
        return ""
    return addr.split("@", 1)[1].strip("> ").lower()


def _domains_mismatch(domain_a: str, domain_b: str) -> bool:
    if not domain_a or not domain_b:
        return False
    # Allow subdomain alignment like amazonses.com vs aws.amazon.com only if exact root match
    return domain_a != domain_b and not domain_a.endswith(f".{domain_b}") and not domain_b.endswith(f".{domain_a}")


def analyze_headers(raw_headers: str = "", subject: str = "") -> HeaderAnalysis:
    """Parse RFC-5322 headers and subject metadata for spoofing and auth failures."""
    result = HeaderAnalysis()

    effective_subject = subject or ""
    if raw_headers and raw_headers.strip():
        result.header_present = 1
        msg = HeaderParser(policy=policy.default).parsestr(raw_headers.strip())

        if not effective_subject:
            effective_subject = str(msg.get("Subject", "") or "")

        result.from_domain = _extract_domain(str(msg.get("From", "") or ""))
        result.reply_to_domain = _extract_domain(str(msg.get("Reply-To", "") or ""))
        result.return_path_domain = _extract_domain(str(msg.get("Return-Path", "") or ""))
        result.received_hop_count = len(msg.get_all("Received", []) or [])

        if _domains_mismatch(result.from_domain, result.reply_to_domain):
            result.from_reply_to_mismatch = 1
            result.findings.append(
                f"From ({result.from_domain}) does not match Reply-To ({result.reply_to_domain})"
            )

        if _domains_mismatch(result.from_domain, result.return_path_domain):
            result.from_return_path_mismatch = 1
            result.findings.append(
                f"From ({result.from_domain}) does not match Return-Path ({result.return_path_domain})"
            )

        auth_blob = " ".join(
            str(v)
            for v in (msg.get_all("Authentication-Results", []) or [])
            + (msg.get_all("Received-SPF", []) or [])
        )

        spf_m = _AUTH_STATUS_RE["spf"].search(auth_blob)
        if spf_m:
            result.spf_status = spf_m.group(1).lower()
            if result.spf_status in ("fail", "softfail", "permerror"):
                result.spf_fail = 1
                result.findings.append(f"SPF check failed ({result.spf_status})")
        else:
            # Check standalone Received-SPF value such as "pass" or "fail"
            rec_spf = str(msg.get("Received-SPF", "") or "").strip().lower()
            if rec_spf:
                token = rec_spf.split()[0]
                result.spf_status = token
                if token in ("fail", "softfail", "permerror"):
                    result.spf_fail = 1
                    result.findings.append(f"SPF check failed ({token})")

        dkim_m = _AUTH_STATUS_RE["dkim"].search(auth_blob)
        if dkim_m:
            result.dkim_status = dkim_m.group(1).lower()
            if result.dkim_status in ("fail", "permerror", "none"):
                result.dkim_fail = 1
                result.findings.append(f"DKIM verification missing or failed ({result.dkim_status})")

        dmarc_m = _AUTH_STATUS_RE["dmarc"].search(auth_blob)
        if dmarc_m:
            result.dmarc_status = dmarc_m.group(1).lower()
            if result.dmarc_status in ("fail", "none"):
                result.dmarc_fail = 1
                result.findings.append(f"DMARC policy failed or absent ({result.dmarc_status})")

    # Subject lexical checks
    letters = [ch for ch in effective_subject if ch.isalpha()]
    if letters:
        result.subject_caps_ratio = round(sum(1 for ch in letters if ch.isupper()) / len(letters), 4)
    subj_lower = effective_subject.lower()
    result.subject_urgency_hits = sum(1 for kw in URGENCY_KEYWORDS if kw in subj_lower)

    if result.subject_caps_ratio > 0.45 and len(letters) >= 8:
        result.findings.append("High uppercase ratio in subject line")
    if result.subject_urgency_hits > 0:
        result.findings.append("Urgency trigger phrase in subject line")

    risk = (
        result.from_reply_to_mismatch * 25.0
        + result.from_return_path_mismatch * 20.0
        + result.spf_fail * 20.0
        + result.dkim_fail * 15.0
        + result.dmarc_fail * 15.0
        + min(15.0, result.subject_urgency_hits * 8.0)
        + (10.0 if result.subject_caps_ratio > 0.45 else 0.0)
    )
    result.header_risk_score = round(min(100.0, risk), 1)
    if result.header_present and not result.findings:
        result.findings.append("Sender domains and authentication headers look consistent")

    return result
