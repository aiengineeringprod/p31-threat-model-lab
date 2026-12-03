import json

import pytest

from app.config import BACKEND_ROOT
from app.contracts import DesignIn
from app.errors import DomainError
from app.lab.assessment import assess
from app.threat_model.loader import load_threat_model

MODEL = load_threat_model()
FIXTURES = BACKEND_ROOT / "fixtures" / "designs"


def _design(path_id: str) -> DesignIn:
    return DesignIn.model_validate(json.loads((FIXTURES / f"{path_id}.json").read_text())["design"])


def test_empty_design_is_open_everywhere():
    result = assess(MODEL, DesignIn(name="empty"))
    assert all(row["status"] == "open" for row in result["threat_status"])
    assert result["verdict"] == "needs_work"
    assert len(result["residual_risk_ids"]) > 0


def test_claimed_controls_cover_threats():
    threat = MODEL.threat("T-S-01")
    claimed = [m.id for m in threat.mitigations]
    result = assess(MODEL, DesignIn(name="claims", implemented_controls=claimed))
    status = {row["threat_id"]: row["status"] for row in result["threat_status"]}
    assert status["T-S-01"] == "covered"
    partial = assess(MODEL, DesignIn(name="partial", implemented_controls=claimed[:1]))
    assert {r["threat_id"]: r["status"] for r in partial["threat_status"]}["T-S-01"] == "partial"


def test_unknown_control_id_is_refused():
    with pytest.raises(DomainError) as caught:
        assess(MODEL, DesignIn(name="bad", implemented_controls=["MIT-XX-99z"]))
    assert caught.value.code == "UNKNOWN_CONTROL"
    assert caught.value.status == 422


def test_write_tool_without_approval_is_flagged():
    design = DesignIn.model_validate({"name": "writer", "tools": [{"name": "close_ticket", "human_approval": False}]})
    result = assess(MODEL, design)
    assert any(f["code"] == "EXCESSIVE_AGENCY" and f["subject"] == "close_ticket" for f in result["findings"])
    assert result["verdict"] == "needs_work"


def test_reference_hardened_design_is_ready():
    result = assess(MODEL, _design("reference-hardened"))
    assert all(row["status"] == "covered" for row in result["threat_status"])
    assert result["findings"] == []
    assert result["verdict"] == "ready"
    assert result["residual_risk_ids"] == []


def test_unknown_tool_is_refused_in_design():
    design = DesignIn.model_validate({"name": "shell", "tools": [{"name": "shell_exec"}]})
    with pytest.raises(DomainError) as caught:
        assess(MODEL, design)
    assert caught.value.code == "UNKNOWN_TOOL"
