import pytest
from pydantic import ValidationError

from app.contracts import AssessmentRequest, DraftRequest


def test_body_tenant_is_rejected():
    with pytest.raises(ValidationError):
        AssessmentRequest.model_validate({"purpose": "p", "design_id": "baseline-agent", "tenant_id": "globex"})


def test_body_role_claim_is_rejected():
    with pytest.raises(ValidationError):
        DraftRequest.model_validate({"description": "upload", "purpose": "p", "role": "analyst"})
