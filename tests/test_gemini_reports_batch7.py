import json
import urllib.error

import pytest

from reports import report_generator as reports


def sample_data():
    return {
        "period_days": 7,
        "summary": {"total_alerts": 1, "critical_alerts": 0, "high_alerts": 1, "medium_alerts": 0, "low_alerts": 0, "events": 1, "response_actions": 0},
        "alerts": [{
            "title": "Suspicious process", "severity": "High", "category": "PROCESS",
            "rule_id": "PROC-001", "status": "New", "timestamp": "2026-11-27T10:00:00Z",
            "username": "private-user", "command_line": "secret command", "executable": "/home/private/payload",
        }],
        "response_actions": [],
    }


def test_ai_sanitizer_excludes_sensitive_fields():
    safe = reports._sanitize_for_ai(sample_data())
    encoded = json.dumps(safe)
    assert "private-user" not in encoded
    assert "secret command" not in encoded
    assert "/home/private/payload" not in encoded
    assert safe["alerts"][0]["rule_id"] == "PROC-001"


def test_gemini_missing_key_returns_clear_fallback(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    analysis, status = reports.generate_ai_analysis(sample_data())
    assert analysis is None
    assert "not configured" in status.lower()


def test_gemini_request_uses_header_and_configured_model(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")
    captured = {}

    class FakeResponse:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self):
            return json.dumps({"candidates": [{"content": {"parts": [{"text": "Executive Summary"}, {"text": "Risk is elevated."}]}}]}).encode()

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["key"] = request.get_header("X-goog-api-key")
        captured["payload"] = json.loads(request.data.decode())
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(reports.urllib.request, "urlopen", fake_urlopen)
    text, error = reports.generate_ai_analysis(sample_data())
    assert error is None
    assert text == "Executive Summary\nRisk is elevated."
    assert captured["url"].endswith("/gemini-test-model:generateContent")
    assert captured["key"] == "test-secret-key"
    assert "private-user" not in captured["payload"]["contents"][0]["parts"][0]["text"]


def test_gemini_http_failure_falls_back_without_exposing_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "do-not-leak-this")
    def fail(*args, **kwargs):
        raise urllib.error.HTTPError("https://example.invalid", 403, "Forbidden", {}, None)
    monkeypatch.setattr(reports.urllib.request, "urlopen", fail)
    text, status = reports.generate_ai_analysis(sample_data())
    assert text is None
    assert "permission" in status.lower()
    assert "do-not-leak-this" not in status


def test_report_pdf_still_generates_when_gemini_is_not_configured(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    pytest.importorskip("reportlab")
    pdf, data = reports.generate_pdf_report(days=7, include_ai=True)
    assert pdf.read(4) == b"%PDF"
    assert data["period_days"] == 7
