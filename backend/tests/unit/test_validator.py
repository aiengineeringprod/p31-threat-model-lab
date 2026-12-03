import shutil
from pathlib import Path

from app.config import BACKEND_ROOT
from app.taxonomy import STRIDE_IDS
from app.threat_model.loader import MODEL_DIR, load_threat_model
from app.threat_model.validator import resolve_test_ref, validate_model


def _codes(report):
    return {finding.code for finding in report.findings}


def _model():
    return load_threat_model().model_copy(deep=True)


def test_reference_model_is_valid():
    report = validate_model(load_threat_model(), BACKEND_ROOT)
    assert report.valid is True, [f.model_dump() for f in report.findings if f.severity == "error"]
    assert report.error_count == 0
    assert report.test_refs_checked is True
    assert len(load_threat_model().threats) == 18


def test_threat_without_mitigation_is_an_error():
    model = _model()
    model.threats[0].mitigations = []
    report = validate_model(model, BACKEND_ROOT)
    assert "THREAT_WITHOUT_MITIGATION" in _codes(report)
    assert report.valid is False


def test_mitigation_without_test_ref_is_an_error():
    model = _model()
    model.threats[0].mitigations[0].test_ref = ""
    assert "MITIGATION_WITHOUT_TEST" in _codes(validate_model(model, BACKEND_ROOT))


def test_unresolved_test_ref_is_an_error():
    model = _model()
    model.threats[0].mitigations[0].test_ref = "tests/unit/test_policy.py::test_does_not_exist"
    assert "TEST_REF_UNRESOLVED" in _codes(validate_model(model, BACKEND_ROOT))
    assert resolve_test_ref("../etc/passwd.py::x", BACKEND_ROOT) is False
    assert resolve_test_ref("tests/unit/test_policy.py", BACKEND_ROOT) is False


def test_unknown_owasp_id_is_an_error():
    model = _model()
    model.threats[0].owasp_llm = ["LLM99"]
    assert "OWASP_UNKNOWN" in _codes(validate_model(model, BACKEND_ROOT))


def test_unknown_asset_reference_is_an_error():
    model = _model()
    model.threats[0].assets = ["A99"]
    assert "ASSET_UNKNOWN" in _codes(validate_model(model, BACKEND_ROOT))


def test_category_must_match_file():
    model = _model()
    model.threats[0].category = "tampering"
    assert "CATEGORY_MISMATCH" in _codes(validate_model(model, BACKEND_ROOT))


def test_duplicate_ids_are_an_error():
    model = _model()
    model.threats[1].id = model.threats[0].id
    assert "DUPLICATE_ID" in _codes(validate_model(model, BACKEND_ROOT))


def test_residual_risk_must_reference_known_threat():
    model = _model()
    model.risks[0].threat_ids = ["T-X-99"]
    assert "RISK_UNKNOWN_THREAT" in _codes(validate_model(model, BACKEND_ROOT))


def test_uncovered_stride_category_is_an_error():
    model = _model()
    model.threats = [t for t in model.threats if t.category != "repudiation"]
    report = validate_model(model, BACKEND_ROOT)
    assert any(f.code == "STRIDE_GAP" and f.subject == "repudiation" for f in report.findings)
    assert "repudiation" in STRIDE_IDS


def test_high_severity_with_single_mitigation_warns():
    model = _model()
    threat = next(t for t in model.threats if t.severity == "critical")
    threat.severity = "high"
    threat.mitigations = threat.mitigations[:1]
    report = validate_model(model, BACKEND_ROOT)
    assert "SINGLE_MITIGATION" in _codes(report)
    assert report.valid is True


def test_model_digest_changes_with_content(tmp_path: Path):
    copy = tmp_path / "threat_model"
    shutil.copytree(MODEL_DIR, copy)
    before = load_threat_model(copy).digest
    target = copy / "threats" / "spoofing.yaml"
    target.write_text(target.read_text().replace("high", "medium", 1), encoding="utf-8")
    after = load_threat_model(copy).digest
    assert before != after
    assert len(before) == 64
