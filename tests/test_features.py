"""Unit tests for URL separation, URL risk scanning, and email header analysis."""

from src.features.feature_extractor import inspect_single_email
from src.features.header_analyzer import analyze_headers
from src.features.text_cleaner import separate_urls_and_text
from src.features.url_analyzer import analyze_urls


def test_separate_urls_and_text():
    raw = "<p>Urgent! Verify at http://192.168.1.50/login?id=99 or https://bit.ly/abc123.</p>"
    clean, urls = separate_urls_and_text(raw)
    assert len(urls) == 2
    assert "http://192.168.1.50/login?id=99" in urls
    assert "https://bit.ly/abc123" in urls
    assert "192" not in clean
    assert "verify" in clean


def test_url_analyzer_flags_ip_shortener_and_risky_tld():
    urls = [
        "http://192.168.10.5/paypal/login/verify.php",
        "https://bit.ly/free-claim",
        "http://promo-deals.xyz/wallet/otp",
    ]
    res = analyze_urls(urls)
    assert res.url_count == 3
    assert res.has_ip_url == 1
    assert res.shortener_count == 1
    assert res.suspicious_tld_count == 1
    assert res.http_only_count == 2
    assert res.suspicious_url_keyword_count >= 4
    assert res.url_risk_score >= 70.0
    assert "paypal" in res.url_tokens


def test_header_analyzer_detects_spoofing_and_auth_failures():
    headers = (
        "From: security@paypal.com\n"
        "Reply-To: attacker@evil-domain.top\n"
        "Return-Path: <bounce@unknown-relay.xyz>\n"
        "Authentication-Results: mx.local; spf=fail; dkim=fail; dmarc=fail\n"
        "Received: from a by b\n"
        "Received: from b by c\n"
    )
    res = analyze_headers(headers, subject="URGENT: ACCOUNT SUSPENDED")
    assert res.header_present == 1
    assert res.from_reply_to_mismatch == 1
    assert res.from_return_path_mismatch == 1
    assert res.spf_fail == 1
    assert res.dkim_fail == 1
    assert res.dmarc_fail == 1
    assert res.received_hop_count == 2
    assert res.header_risk_score >= 80.0


def test_header_analyzer_handles_missing_headers():
    res = analyze_headers("", subject="Team meeting tomorrow")
    assert res.header_present == 0
    assert res.spf_status == "not_provided"
    assert res.header_risk_score == 0.0


def test_inspect_single_email_combines_all_signals():
    info = inspect_single_email(
        subject="Claim your $5000 lottery prize now!",
        body="Click http://mega-win.xyz/claim to get your guaranteed cash bonus!",
        raw_headers="",
    )
    assert info["model_row"]["url_count"] == 1.0
    assert "lottery" in info["matched_financial"]
