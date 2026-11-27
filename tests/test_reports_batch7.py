import pytest
from alerts.alert_manager import save_alert
from reports.report_generator import collect_report_data, generate_pdf_report
from app import create_app


def test_report_data_contains_alerts_and_summary():
    saved = save_alert({
        "title": "Batch 7 report test", "severity": "High",
        "source": "Report Test", "rule_id": "REPORT-TEST-001",
        "category": "TEST", "description": "Report data integration test",
    })
    data = collect_report_data(days=7)
    assert data["summary"]["total_alerts"] >= 1
    assert any(item["id"] == saved["alert_id"] for item in data["alerts"])
    assert data["summary"]["high_alerts"] >= 1


def test_report_rejects_invalid_period():
    with pytest.raises(ValueError):
        collect_report_data(days=0)
    with pytest.raises(ValueError):
        collect_report_data(days=91)


def test_report_pdf_generation():
    pytest.importorskip("reportlab")
    pdf, data = generate_pdf_report(days=7, include_ai=False)
    content = pdf.read()
    assert content.startswith(b"%PDF")
    assert data["period_days"] == 7


def test_report_api_validation_and_pdf():
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()
    assert client.get("/reports/generate?days=0").status_code == 400
    pytest.importorskip("reportlab")
    response = client.get("/reports/generate?days=7")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"


def test_ai_analysis_falls_back_when_not_configured(monkeypatch):
    from reports.report_generator import generate_ai_analysis
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    analysis, status = generate_ai_analysis(collect_report_data(days=7))
    assert analysis is None
    assert "not configured" in status
