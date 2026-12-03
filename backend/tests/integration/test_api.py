"""API contract, authorization, tenant isolation and durability tests. These need PostgreSQL (TEST_DATABASE_URL)."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import create_app
from tests.conftest import reset_database
from tests.support import key_for, make_settings

pytestmark = pytest.mark.db

BODY = {"purpose": "quarterly review", "design_id": "baseline-agent"}


def _headers(base: dict, key: str | None = None, **extra) -> dict:
    out = dict(base)
    out.update(extra)
    return out


async def test_health_ready_and_openapi(client):
    assert (await client.get("/health/live")).json()["status"] == "ok"
    assert (await client.get("/health/ready")).json()["status"] == "ready"
    spec = (await client.get("/openapi.json")).json()
    assert "/api/v1/assessments" in spec["paths"]
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            assert operation.get("summary"), f"{method} {path} has no summary"


async def test_unauthenticated_request_is_refused(client):
    response = await client.get("/api/v1/model")
    assert response.status_code == 401
    body = response.json()
    assert body["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert body["request_id"]


async def test_response_carries_request_id(client, analyst_acme):
    response = await client.post("/api/v1/assessments", json=BODY, headers={**analyst_acme, "Idempotency-Key": "rid-1"})
    assert response.status_code == 201
    assert response.headers["X-Request-ID"] == response.json()["request_id"]
    denied = await client.get("/api/v1/model")
    assert denied.json()["request_id"] == denied.headers["X-Request-ID"]


async def test_header_tenant_override_is_ignored(client, analyst_globex, analyst_acme):
    headers = {**analyst_globex, "X-Tenant-ID": "acme", "Idempotency-Key": "hdr-1"}
    created = await client.post("/api/v1/assessments", json=BODY, headers=headers)
    assert created.status_code == 201
    listed = (await client.get("/api/v1/assessments", headers=analyst_acme)).json()
    assert created.json()["id"] not in {row["id"] for row in listed}


async def test_cross_tenant_assessment_is_not_found(client, analyst_acme, analyst_globex):
    created = await client.post("/api/v1/assessments", json=BODY, headers={**analyst_acme, "Idempotency-Key": "xt-1"})
    assessment_id = created.json()["id"]
    foreign = await client.get(f"/api/v1/assessments/{assessment_id}", headers=analyst_globex)
    missing = await client.get("/api/v1/assessments/00000000-0000-4000-8000-000000000000", headers=analyst_globex)
    assert foreign.status_code == 404 and missing.status_code == 404
    assert foreign.json()["error"]["code"] == missing.json()["error"]["code"] == "ASSESSMENT_NOT_FOUND"


async def test_idempotency_keys_are_tenant_scoped(client, analyst_acme, analyst_globex):
    acme = await client.post(
        "/api/v1/assessments", json=BODY, headers={**analyst_acme, "Idempotency-Key": "shared-key"}
    )
    globex = await client.post(
        "/api/v1/assessments", json=BODY, headers={**analyst_globex, "Idempotency-Key": "shared-key"}
    )
    assert acme.status_code == 201 and globex.status_code == 201
    assert acme.json()["id"] != globex.json()["id"]
    assert "Idempotent-Replayed" not in globex.headers


async def test_idempotent_replay_and_conflict(client, analyst_acme):
    headers = {**analyst_acme, "Idempotency-Key": "replay-1"}
    first = await client.post("/api/v1/assessments", json=BODY, headers=headers)
    again = await client.post("/api/v1/assessments", json=BODY, headers=headers)
    assert again.status_code == 200 and again.headers["Idempotent-Replayed"] == "true"
    assert again.json()["id"] == first.json()["id"]
    other = await client.post("/api/v1/assessments", json={**BODY, "design_id": "partial-gateway"}, headers=headers)
    assert other.status_code == 409
    assert other.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"


async def test_viewer_cannot_create_assessment(client, viewer_acme, operator_acme):
    response = await client.post("/api/v1/assessments", json=BODY, headers={**viewer_acme, "Idempotency-Key": "v-1"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    audit = (await client.get("/api/v1/audit", headers=operator_acme)).json()
    assert any(row["action"] == "assessments.write" and row["outcome"] == "denied" for row in audit)


async def test_assessment_writes_audit_event(client, analyst_acme):
    created = await client.post("/api/v1/assessments", json=BODY, headers={**analyst_acme, "Idempotency-Key": "aud-1"})
    request_id = created.headers["X-Request-ID"]
    audit = (await client.get("/api/v1/audit", headers=analyst_acme)).json()
    match = [row for row in audit if row["action"] == "assessment.create"]
    assert match and match[0]["outcome"] == "accepted"
    assert match[0]["request_id"] == request_id
    assert match[0]["policy_version"]


async def test_audit_is_not_writable_over_api(client, operator_acme):
    for method in ("put", "patch", "delete", "post"):
        response = await client.request(method.upper(), "/api/v1/audit", headers=operator_acme, json={})
        assert response.status_code == 405, method


async def test_fixture_sign_in_disabled_without_fixture_auth(db_url):
    await reset_database(db_url)
    application = create_app(make_settings(db_url, fixture_auth=False))
    async with application.router.lifespan_context(application):
        async with AsyncClient(transport=ASGITransport(app=application), base_url="http://test") as http:
            response = await http.post("/api/v1/fixtures/sessions", json={"identity_id": "analyst-acme"})
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "FIXTURE_AUTH_DISABLED"


async def test_unknown_module_is_refused(client, viewer_acme):
    refused = await client.get("/api/v1/code/..%2Fconfig", headers=viewer_acme)
    assert refused.status_code == 404
    allowed = await client.get("/api/v1/code/config", headers=viewer_acme)
    assert allowed.status_code == 200 and "class Settings" in allowed.json()["source"]
    assert key_for("viewer-acme")


async def test_threat_detail_is_served(client, viewer_acme):
    response = await client.get("/api/v1/threats/T-E-01", headers=viewer_acme)
    assert response.status_code == 200
    body = response.json()
    assert body["category"] == "elevation-of-privilege"
    assert {m["id"] for m in body["mitigations"]} == {"MIT-E-01a", "MIT-E-01b"}
    assert body["flows"] == ["F6", "F7"]
    missing = await client.get("/api/v1/threats/T-X-99", headers=viewer_acme)
    assert missing.status_code == 404


async def test_metrics_endpoint_exposes_counters(client, analyst_acme):
    await client.post(
        "/api/v1/assessments",
        json={"purpose": "metrics", "design_id": "baseline-agent"},
        headers={**analyst_acme, "Idempotency-Key": "metrics-1"},
    )
    body = (await client.get("/metrics")).text
    assert "p31_requests_total" in body
    assert 'p31_assessments_total{verdict="needs_work"}' in body
