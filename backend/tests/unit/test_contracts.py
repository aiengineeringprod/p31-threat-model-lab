import pytest
from pydantic import ValidationError

from app.contracts import MAX_DESCRIPTION, AssessmentRequest, DesignIn, DraftRequest


def test_design_list_bounds():
    base = {"name": "bounded"}
    DesignIn.model_validate({**base, "components": [f"C{i}" for i in range(20)]})
    with pytest.raises(ValidationError):
        DesignIn.model_validate({**base, "components": [f"C{i}" for i in range(21)]})
    with pytest.raises(ValidationError):
        DesignIn.model_validate({**base, "tools": [{"name": "search_tickets"}] * 11})


def test_extra_fields_are_forbidden():
    with pytest.raises(ValidationError):
        DesignIn.model_validate({"name": "x", "role": "admin"})


def test_description_length_bound():
    DraftRequest(description="x" * MAX_DESCRIPTION, purpose="p")
    with pytest.raises(ValidationError):
        DraftRequest(description="x" * (MAX_DESCRIPTION + 1), purpose="p")


def test_assessment_requires_exactly_one_design():
    with pytest.raises(ValidationError):
        AssessmentRequest(purpose="p")
    with pytest.raises(ValidationError):
        AssessmentRequest(purpose="p", design_id="baseline-agent", design={"name": "x"})
    AssessmentRequest(purpose="p", design_id="baseline-agent")
