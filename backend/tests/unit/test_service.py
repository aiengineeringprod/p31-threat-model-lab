import pytest

from app.contracts import AssessmentRequest
from app.errors import UnknownRemoteOutcome
from app.policy import Principal
from tests.support import build_service

PRINCIPAL = Principal(tenant_id="acme", caller_id="analyst.acme", role="analyst")


class SlowStore:
    """A store whose commit does not return in time. The write may still have landed."""

    async def get_idempotent(self, tenant_id, idem_key):
        return None

    async def save_assessment(self, **kwargs):
        import asyncio

        await asyncio.sleep(1)
        return {}


class MemoryStore:
    def __init__(self):
        self.saved = {}

    async def get_idempotent(self, tenant_id, idem_key):
        return self.saved.get((tenant_id, idem_key))

    async def save_assessment(self, **kwargs):
        response = {
            "id": "a-1",
            "created_at": "now",
            "policy_version": "p",
            "request_id": kwargs["request_id"],
            **kwargs["result"],
        }
        self.saved[(kwargs["tenant_id"], kwargs["idem_key"])] = {
            "request_hash": kwargs["request_hash"],
            "response": response,
        }
        return response


async def test_slow_persist_reports_unknown_outcome():
    service = build_service(SlowStore(), persist_deadline_ms=20)
    req = AssessmentRequest(purpose="review", design_id="baseline-agent")
    with pytest.raises(UnknownRemoteOutcome) as caught:
        await service.create_assessment(PRINCIPAL, "req-1", "key-1", b"{}", req)
    assert caught.value.code == "UNKNOWN_REMOTE_OUTCOME"
    assert caught.value.status == 502


async def test_same_key_and_body_replays_the_stored_result():
    service = build_service(MemoryStore())
    req = AssessmentRequest(purpose="review", design_id="baseline-agent")
    first = await service.create_assessment(PRINCIPAL, "req-1", "key-2", b"{}", req)
    second = await service.create_assessment(PRINCIPAL, "req-2", "key-2", b"{}", req)
    assert first["idempotent_replay"] is False
    assert second["idempotent_replay"] is True
    assert second["id"] == first["id"]
