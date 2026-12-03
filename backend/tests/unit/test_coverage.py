from app.threat_model.coverage import coverage_report
from app.threat_model.loader import load_threat_model


def test_stride_totals_match_threat_count():
    model = load_threat_model()
    report = coverage_report(model)
    assert sum(row["threats"] for row in report["stride"]) == report["total_threats"] == len(model.threats)
    assert report["total_mitigations"] == sum(len(t.mitigations) for t in model.threats)


def test_owasp_gap_is_reported():
    report = coverage_report(load_threat_model())
    assert any("LLM08" in gap for gap in report["gaps"])
    assert any(row["id"] == "LLM01" and row["threat_ids"] for row in report["owasp"])
