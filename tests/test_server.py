"""Async unit and integration tests for the aiohttp routes, predictor, and Gemini wrapper."""

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from src.data_generator import generate_dataset
from src.modeling.predictor import SpamPredictor
from src.modeling.train import train_and_select
from src.server.app import (
    create_app,
    handle_analyze,
    handle_analyze_eml,
    handle_batch,
    handle_health,
    handle_index,
    handle_metrics,
    handle_samples,
)


def _setup_app(tmp_path: Path) -> web.Application:
    csv_path = tmp_path / "emails.csv"
    model_path = tmp_path / "model.joblib"
    metrics_path = tmp_path / "metrics.json"
    generate_dataset(output_path=csv_path, num_samples=200, spam_ratio=0.33, seed=42)
    train_and_select(dataset_path=csv_path, model_output_path=model_path, metrics_output_path=metrics_path)
    app = create_app(model_path=model_path, metrics_path=metrics_path)
    app["predictor"] = SpamPredictor(model_path=model_path, metrics_path=metrics_path)
    app["http_session"] = object()
    return app


class _FakeStreamReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._consumed = False

    def set_read_chunk_size(self, size: int) -> None:
        return None

    async def read(self, n: int = -1) -> bytes:
        if self._consumed:
            return b""
        self._consumed = True
        return self._data

    async def readany(self) -> bytes:
        return await self.read()


def _json_request(app: web.Application, method: str, path: str, payload: dict, headers: dict | None = None):
    raw = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    return make_mocked_request(
        method,
        path,
        headers=req_headers,
        payload=_FakeStreamReader(raw),
        app=app,
    )


def _text_request(app: web.Application, method: str, path: str, body: str):
    return make_mocked_request(
        method,
        path,
        headers={"Content-Type": "text/plain"},
        payload=_FakeStreamReader(body.encode("utf-8")),
        app=app,
    )


def test_aiohttp_routes_registered(tmp_path: Path):
    app = _setup_app(tmp_path)
    paths = {r.resource.canonical for r in app.router.routes() if r.resource}
    assert "/" in paths
    assert "/api/health" in paths
    assert "/api/metrics" in paths
    assert "/api/samples" in paths
    assert "/api/analyze" in paths
    assert "/api/analyze-eml" in paths
    assert "/api/batch" in paths


def test_aiohttp_handlers_end_to_end(tmp_path: Path):
    async def _run():
        app = _setup_app(tmp_path)

        # 1. Index FileResponse & Health & Samples & Metrics
        idx_resp = await handle_index(make_mocked_request("GET", "/", app=app))
        assert idx_resp.status == 200

        health_resp = await handle_health(make_mocked_request("GET", "/api/health", app=app))
        health = json.loads(health_resp.text)
        assert health["status"] == "ok"
        assert health["model_loaded"] is True

        samples_resp = await handle_samples(make_mocked_request("GET", "/api/samples", app=app))
        assert len(json.loads(samples_resp.text)["samples"]) == 4

        metrics_resp = await handle_metrics(make_mocked_request("GET", "/api/metrics", app=app))
        metrics = json.loads(metrics_resp.text)
        assert "f1_spam" in metrics["test_metrics"]

        # 2. Single analyze (Spam)
        req_spam = _json_request(
            app,
            "POST",
            "/api/analyze",
            {
                "subject": "CONGRATULATIONS! Claim your $1,000,000 prize!",
                "body": "Click https://bit.ly/claim-now to verify bank details.",
                "raw_headers": "From: win@lottery.win\nAuthentication-Results: mx; spf=fail; dkim=none; dmarc=fail",
                "use_gemini": False,
            },
        )
        spam_resp = await handle_analyze(req_spam)
        assert spam_resp.status == 200
        spam_data = json.loads(spam_resp.text)
        assert spam_data["label"] == "SPAM"
        assert spam_data["confidence_pct"] > 50.0
        assert spam_data["url_analysis"]["shortener_count"] == 1

        # 3. Analyze with mocked Gemini API
        mock_gem = AsyncMock(
            return_value={
                "enabled": True,
                "model": "gemini-2.5-flash",
                "summary": "Suspicious lottery lure using shortened URL and failed SPF.",
                "recommended_action": "Delete the message and do not click the link.",
                "error": None,
            }
        )
        with patch("src.server.app.explain_with_gemini", mock_gem):
            req_gem = _json_request(
                app,
                "POST",
                "/api/analyze",
                {
                    "subject": "URGENT password reset",
                    "body": "Verify at http://192.168.1.9/login",
                    "use_gemini": True,
                },
                headers={"X-Gemini-Api-Key": "fake-test-key"},
            )
            gem_resp = await handle_analyze(req_gem)
            gem_data = json.loads(gem_resp.text)
            assert gem_data["gemini_analysis"]["enabled"] is True
            assert "shortened URL" in gem_data["gemini_analysis"]["summary"]

        # 4. Raw .eml analysis
        eml_payload = (
            "From: notifications@github.com\n"
            "Subject: Pull request merged\n"
            "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\n"
            "Hi, your commit was merged at https://github.com/org/repo/pull/10."
        )
        eml_resp = await handle_analyze_eml(_text_request(app, "POST", "/api/analyze-eml", eml_payload))
        assert eml_resp.status == 200
        eml_data = json.loads(eml_resp.text)
        assert eml_data["label"] == "HAM"

        # 5. Concurrent batch scan
        req_batch = _json_request(
            app,
            "POST",
            "/api/batch",
            {
                "emails": [
                    {"id": "1", "subject": "URGENT password expires", "body": "Verify at http://192.168.1.5/login"},
                    {"id": "2", "subject": "Meeting agenda", "body": "See https://docs.google.com/document/d/1"},
                ]
            },
        )
        batch_resp = await handle_batch(req_batch)
        assert batch_resp.status == 200
        batch_data = json.loads(batch_resp.text)
        assert batch_data["summary"]["total"] == 2
        assert len(batch_data["results"]) == 2

    asyncio.run(_run())
