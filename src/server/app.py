"""Async aiohttp web application serving the ML API and SOC dashboard UI."""

from __future__ import annotations

import asyncio
import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from aiohttp import web

from src.config import METRICS_PATH, MODEL_PATH
from src.data_loader import parse_raw_eml
from src.modeling.predictor import SpamPredictor
from src.server.gemini_advisor import explain_with_gemini, resolve_gemini_key

STATIC_DIR = Path(__file__).resolve().parent / "static"

_SAMPLE_EMAILS: List[Dict[str, str]] = [
    {
        "id": "phishing_paypal",
        "title": "Phishing: Spoofed PayPal + IP URL",
        "subject": "URGENT: Your PayPal account has been SUSPENDED!!",
        "raw_headers": (
            "From: security@paypa1-verify.xyz\n"
            "Reply-To: bounce@mailer-unknown.top\n"
            "Return-Path: <bounce-912@mailer-unknown.top>\n"
            "Authentication-Results: mx.receiver.local; spf=fail; dkim=fail; dmarc=fail\n"
            "Received-SPF: fail\n"
            "Received: from relay1.mailer-unknown.top (10.22.4.9) by mx.receiver.local; Tue, 25 Nov 2026 10:12:00 +0000\n"
            "Received: from relay2.mailer-unknown.top (10.22.4.18) by mx.receiver.local; Tue, 25 Nov 2026 10:14:00 +0000"
        ),
        "body": (
            "Dear Customer,\n\nWe detected unauthorized login attempts on your account. "
            "Your access will be permanently terminated within 24 hours unless you verify your identity immediately!\n"
            "Click below to restore access now: http://192.168.45.12/paypal/login/verify.php?id=88421\n"
            "Failure to confirm your password and billing card will result in account closure."
        ),
    },
    {
        "id": "promo_lottery",
        "title": "Spam: Lottery & URL Shortener",
        "subject": "CONGRATULATIONS! You Won a $1,000,000 Cash Prize #44912",
        "raw_headers": (
            "From: rewards@mega-jackpot-claim.win\n"
            "Reply-To: claim@promo-bulk.xyz\n"
            "Authentication-Results: mx.receiver.local; spf=softfail; dkim=none; dmarc=fail"
        ),
        "body": (
            "CONGRATULATIONS!!\n\nYour email was randomly selected in our international lottery draw! "
            "Claim your 100% FREE cash bonus of $1,000,000 USD today! Limited time offer — expires today!\n"
            "Claim your reward here: https://bit.ly/claim-prize-44912 or http://mega-jackpot-claim.win/winner?ref=44912\n"
            "Reply with your bank details for instant wire transfer."
        ),
    },
    {
        "id": "ham_github",
        "title": "Ham: Legitimate GitHub PR Merge",
        "subject": "Pull Request #418 merged in nlp-spam-classifier",
        "raw_headers": (
            "From: notifications@github.com\n"
            "Reply-To: notifications@github.com\n"
            "Return-Path: <noreply@github.com>\n"
            "Authentication-Results: mx.receiver.local; spf=pass; dkim=pass; dmarc=pass\n"
            "Received-SPF: pass\n"
            "Received: from out-1.smtp.github.com (192.30.252.1) by mx.receiver.local; Tue, 25 Nov 2026 09:30:00 +0000"
        ),
        "body": (
            "Hi Aarav,\n\nYour pull request #418 ('Refactor TF-IDF tokenizer and add unit tests') "
            "has been reviewed and merged into main by the engineering team.\n"
            "View the build log and commit diff at https://github.com/org/nlp-spam-classifier/pull/418.\n\n"
            "Best regards,\nGitHub Notifications"
        ),
    },
    {
        "id": "ham_bank",
        "title": "Ham: Legitimate Bank UPI Alert",
        "subject": "Transaction alert: INR 1,450 debited via UPI",
        "raw_headers": (
            "From: alerts@hdfcbank.net\n"
            "Reply-To: alerts@hdfcbank.net\n"
            "Return-Path: <alerts@hdfcbank.net>\n"
            "Authentication-Results: mx.receiver.local; spf=pass; dkim=pass; dmarc=pass"
        ),
        "body": (
            "Dear Priya,\n\nYour account ending in 4821 was debited INR 1,450.00 at Metro Books. "
            "Available balance is updated in your mobile banking app. For legitimate statement inquiries, "
            "visit https://www.hdfcbank.net/personal/ways-to-bank/netbanking.\n\nHDFC Bank Alerts"
        ),
    },
]


def _get_predictor(app: web.Application) -> SpamPredictor:
    predictor = app.get("predictor")
    if predictor is None:
        predictor = SpamPredictor(model_path=app["model_path"], metrics_path=app["metrics_path"])
        app["predictor"] = predictor
    return predictor


async def _on_startup(app: web.Application) -> None:
    app["http_session"] = app.get("http_session") or __import__("aiohttp").ClientSession()
    if app["model_path"].exists():
        _get_predictor(app)


async def _on_cleanup(app: web.Application) -> None:
    session = app.get("http_session")
    if session and not session.closed:
        await session.close()


async def handle_index(request: web.Request) -> web.FileResponse:
    return web.FileResponse(STATIC_DIR / "index.html")


async def handle_health(request: web.Request) -> web.Response:
    predictor = request.app.get("predictor")
    return web.json_response(
        {
            "status": "ok",
            "model_loaded": predictor is not None,
            "model_name": predictor.model_name if predictor else None,
            "gemini_env_configured": bool(resolve_gemini_key()),
        }
    )


async def handle_samples(request: web.Request) -> web.Response:
    return web.json_response({"samples": _SAMPLE_EMAILS})


async def handle_metrics(request: web.Request) -> web.Response:
    metrics_path: Path = request.app["metrics_path"]
    if metrics_path.exists():
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
        return web.json_response(data)
    predictor = request.app.get("predictor")
    if predictor and predictor.metrics:
        return web.json_response(predictor.metrics)
    return web.json_response({"error": "Metrics file not found. Run training first."}, status=404)


async def handle_analyze(request: web.Request) -> web.Response:
    try:
        payload = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON body."}, status=400)

    subject = str(payload.get("subject", "") or "")
    body = str(payload.get("body", "") or "")
    raw_headers = str(payload.get("raw_headers", "") or "")
    use_gemini = bool(payload.get("use_gemini", False))

    if not subject.strip() and not body.strip() and not raw_headers.strip():
        return web.json_response({"error": "Provide at least an email subject or body."}, status=400)

    predictor = _get_predictor(request.app)
    ml_result = await asyncio.to_thread(predictor.predict_email, subject, body, raw_headers)

    if use_gemini:
        req_key = request.headers.get("X-Gemini-Api-Key")
        api_key = resolve_gemini_key(req_key)
        gemini_result = await explain_with_gemini(
            session=request.app["http_session"],
            api_key=api_key,
            subject=subject,
            body=body,
            ml_result=ml_result,
        )
    else:
        gemini_result = {"enabled": False, "summary": None, "recommended_action": None, "error": None}

    ml_result["gemini_analysis"] = gemini_result
    return web.json_response(ml_result)


async def handle_analyze_eml(request: web.Request) -> web.Response:
    content_type = request.headers.get("Content-Type", "")
    raw_eml_text = ""
    use_gemini = request.query.get("use_gemini", "false").lower() == "true"

    if "multipart/form-data" in content_type:
        reader = await request.multipart()
        async for part in reader:
            if part.name in ("file", "eml"):
                raw_bytes = await part.read()
                raw_eml_text = raw_bytes.decode("utf-8", errors="replace")
            elif part.name == "use_gemini":
                use_gemini = (await part.text()).strip().lower() == "true"
    else:
        raw_eml_text = await request.text()

    if not raw_eml_text.strip():
        return web.json_response({"error": "Uploaded file is empty."}, status=400)

    # Check if uploaded file is actually a CSV
    first_line = raw_eml_text.strip().splitlines()[0].lower() if raw_eml_text.strip() else ""
    if any(k in first_line for k in ("body,", "subject,", "text,", "message,", "label,", "category,")):
        try:
            reader = csv.DictReader(io.StringIO(raw_eml_text))
            first_row = next(reader, {})
            lower = {str(k).lower(): str(v or "") for k, v in first_row.items()}
            parsed = {
                "subject": lower.get("subject") or lower.get("title") or "CSV Sample Email",
                "body": lower.get("body") or lower.get("text") or lower.get("message") or "",
                "raw_headers": lower.get("raw_headers") or lower.get("headers") or "",
            }
        except Exception:
            parsed = parse_raw_eml(raw_eml_text)
    else:
        parsed = parse_raw_eml(raw_eml_text)

    if not parsed["body"] and not parsed["subject"]:
        parsed["body"] = raw_eml_text.strip()

    predictor = _get_predictor(request.app)
    ml_result = await asyncio.to_thread(
        predictor.predict_email,
        parsed["subject"],
        parsed["body"],
        parsed["raw_headers"],
    )
    ml_result["parsed_email"] = parsed

    if use_gemini:
        api_key = resolve_gemini_key(request.headers.get("X-Gemini-Api-Key"))
        ml_result["gemini_analysis"] = await explain_with_gemini(
            session=request.app["http_session"],
            api_key=api_key,
            subject=parsed["subject"],
            body=parsed["body"],
            ml_result=ml_result,
        )
    else:
        ml_result["gemini_analysis"] = {"enabled": False, "summary": None, "recommended_action": None, "error": None}

    return web.json_response(ml_result)


async def handle_batch(request: web.Request) -> web.Response:
    content_type = request.headers.get("Content-Type", "")
    items: List[Dict[str, str]] = []

    if "multipart/form-data" in content_type:
        reader = await request.multipart()
        csv_text = ""
        async for part in reader:
            if part.name == "file":
                csv_text = (await part.read()).decode("utf-8", errors="replace")
        if not csv_text.strip():
            return web.json_response({"error": "Uploaded CSV file is empty."}, status=400)
        dict_reader = csv.DictReader(io.StringIO(csv_text))
        for idx, row in enumerate(dict_reader):
            lower_row = {str(k).lower(): str(v or "") for k, v in row.items() if k is not None}
            body = (
                lower_row.get("body")
                or lower_row.get("text")
                or lower_row.get("message")
                or lower_row.get("email")
                or ""
            )
            subject = lower_row.get("subject") or lower_row.get("title") or ""
            raw_headers = lower_row.get("raw_headers") or lower_row.get("headers") or ""
            items.append({"id": lower_row.get("id") or f"row_{idx+1}", "subject": subject, "body": body, "raw_headers": raw_headers})
    else:
        try:
            payload = await request.json()
        except Exception:
            return web.json_response({"error": "Expected JSON list or multipart CSV file."}, status=400)
        raw_items = payload.get("emails", []) if isinstance(payload, dict) else []
        for idx, row in enumerate(raw_items):
            items.append(
                {
                    "id": str(row.get("id") or f"item_{idx+1}"),
                    "subject": str(row.get("subject", "") or ""),
                    "body": str(row.get("body", "") or ""),
                    "raw_headers": str(row.get("raw_headers", "") or ""),
                }
            )

    if not items:
        return web.json_response({"error": "No emails found to scan."}, status=400)

    items = items[:200]  # Bound single batch size for responsiveness
    predictor = _get_predictor(request.app)
    semaphore = asyncio.Semaphore(8)

    async def _scan_one(item: Dict[str, str]) -> Dict[str, Any]:
        async with semaphore:
            res = await asyncio.to_thread(
                predictor.predict_email,
                item["subject"],
                item["body"],
                item["raw_headers"],
            )
            return {
                "id": item["id"],
                "subject": item["subject"] or "(No subject)",
                "label": res["label"],
                "confidence_pct": res["confidence_pct"],
                "spam_probability_pct": res["spam_probability_pct"],
                "risk_tier": res["risk_tier"],
                "url_count": res["url_analysis"]["url_count"],
                "url_risk_score": res["url_analysis"]["url_risk_score"],
                "header_risk_score": res["header_analysis"]["header_risk_score"],
            }

    results = await asyncio.gather(*(_scan_one(item) for item in items))
    spam_count = sum(1 for r in results if r["label"] == "SPAM")
    avg_conf = round(sum(r["confidence_pct"] for r in results) / len(results), 2)

    return web.json_response(
        {
            "summary": {
                "total": len(results),
                "spam_count": spam_count,
                "ham_count": len(results) - spam_count,
                "avg_confidence_pct": avg_conf,
            },
            "results": results,
        }
    )


def create_app(
    model_path: Path = MODEL_PATH,
    metrics_path: Path = METRICS_PATH,
) -> web.Application:
    """Create and configure the aiohttp web application."""
    app = web.Application(client_max_size=10 * 1024 * 1024)
    app["model_path"] = model_path
    app["metrics_path"] = metrics_path

    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)

    app.router.add_get("/", handle_index)
    app.router.add_get("/api/health", handle_health)
    app.router.add_get("/api/samples", handle_samples)
    app.router.add_get("/api/metrics", handle_metrics)
    app.router.add_post("/api/analyze", handle_analyze)
    app.router.add_post("/api/analyze-eml", handle_analyze_eml)
    app.router.add_post("/api/batch", handle_batch)
    app.router.add_static("/static", STATIC_DIR, show_index=False)

    return app
