import asyncio
import json

import httpx
import pytest

from app.config import BACKEND_ROOT
from app.errors import DomainError
from app.lab.drafter import AzureDrafter, FixtureDrafter, propose_with_deadline, review_proposals
from app.threat_model.loader import load_threat_model

MODEL = load_threat_model()


def _azure(handler, max_retries=2):
    return AzureDrafter(
        "https://example.invalid",
        "drafts",
        "fixture-key-not-a-secret",
        "2024-10-21",
        transport=httpx.MockTransport(handler),
        max_retries=max_retries,
        backoff_seconds=0.0,
    )


async def test_fixture_drafter_accepts_valid_templates():
    raw = await FixtureDrafter().propose("Users upload documents and the assistant emails a summary.")
    accepted, rejected = review_proposals(raw, MODEL, BACKEND_ROOT)
    assert {item["id"] for item in accepted} == {"DRAFT-UPLOAD", "DRAFT-EMAIL"}
    assert rejected == []


async def test_fixture_drafter_rejects_invalid_template():
    raw = await FixtureDrafter().propose("A legacy header is still used.")
    accepted, rejected = review_proposals(raw, MODEL, BACKEND_ROOT)
    assert accepted == []
    assert len(rejected) == 1
    assert any("MITIGATION_WITHOUT_TEST" in reason for reason in rejected[0]["reasons"])


async def test_azure_retries_are_bounded():
    calls = {"n": 0}

    def throttled(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, json={"error": {"code": "busy"}})

    with pytest.raises(DomainError) as caught:
        await _azure(throttled, max_retries=2).propose("describe a system")
    assert caught.value.code == "DEPENDENCY_UNAVAILABLE"
    assert calls["n"] == 3, "one attempt plus exactly two retries"


async def test_azure_deadline_maps_to_dependency_timeout():
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1)
        return httpx.Response(200, json={})

    with pytest.raises(DomainError) as caught:
        await propose_with_deadline(_azure(slow), "describe a system", deadline_ms=20)
    assert caught.value.code == "DEPENDENCY_TIMEOUT"
    assert caught.value.status == 504


async def test_azure_success_parses_proposals():
    content = json.dumps({"threats": [{"id": "DRAFT-X", "title": "x"}, "not-an-object"]})

    def ok(request: httpx.Request) -> httpx.Response:
        assert request.headers["api-key"] == "fixture-key-not-a-secret"
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    proposals = await _azure(ok).propose("describe")
    assert proposals == [{"id": "DRAFT-X", "title": "x"}]
