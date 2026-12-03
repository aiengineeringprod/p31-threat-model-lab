import re

import pytest

from app.config import BACKEND_ROOT
from app.policy import (
    ALL_ACTIONS,
    REFERENCE_TOOLS,
    SEMVER,
    Principal,
    authorize,
    downstream_headers,
    gate_tool_call,
    parse_principals,
    principal_for_key,
)

CALLER = Principal(tenant_id="acme", caller_id="analyst.acme", role="analyst")
KEYS = {"k" * 20: CALLER}


def test_unknown_api_key_is_refused():
    assert principal_for_key(KEYS, "x" * 20) is None


def test_empty_or_malformed_key_is_refused():
    assert principal_for_key(KEYS, None) is None
    assert principal_for_key(KEYS, "") is None
    assert principal_for_key(KEYS, "short") is None
    assert principal_for_key(KEYS, "k" * 20) == CALLER


def test_unknown_tool_is_refused():
    decision = gate_tool_call("shell_exec", human_approved=True)
    assert decision.allowed is False
    assert decision.reason == "UNKNOWN_TOOL"


def test_registry_versions_are_pinned():
    assert REFERENCE_TOOLS, "the registry must not be empty"
    for spec in REFERENCE_TOOLS.values():
        assert SEMVER.match(spec.version), spec.name
        assert spec.mode in {"read", "write"}


def test_model_claims_cannot_grant_scope():
    decision = gate_tool_call(
        "close_ticket", human_approved=False, proposal={"approved": True, "scope": "tickets.write"}
    )
    assert decision.allowed is False
    assert decision.reason == "APPROVAL_REQUIRED"


def test_write_tool_requires_human_approval():
    assert gate_tool_call("close_ticket", human_approved=False).reason == "APPROVAL_REQUIRED"
    assert gate_tool_call("close_ticket", human_approved=True).allowed is True
    assert gate_tool_call("search_tickets", human_approved=False).allowed is True


def test_caller_token_is_never_forwarded():
    headers = downstream_headers(CALLER, "service-credential-value")
    assert "Authorization" not in headers
    assert "service-credential-value" in headers.values()
    assert ("k" * 20) not in headers.values()


def test_downstream_headers_contain_no_inbound_credentials():
    headers = downstream_headers(CALLER, "service-credential-value")
    assert set(headers) == {"X-Service-Credential", "X-Subject-Hash"}
    assert headers["X-Subject-Hash"].startswith("sha256:")
    assert CALLER.caller_id not in headers["X-Subject-Hash"]


def test_unknown_action_is_denied():
    assert authorize("analyst", "tickets.delete") is False
    assert authorize("ghost", "model.read") is False
    assert authorize("viewer", "assessments.write") is False


def test_every_route_has_a_policy_entry():
    source = (BACKEND_ROOT / "app" / "main.py").read_text(encoding="utf-8")
    named = set(re.findall(r'permit\("([a-z.]+)"\)', source))
    assert named, "expected permit() calls in main.py"
    assert named <= ALL_ACTIONS, f"actions missing from the policy table: {sorted(named - ALL_ACTIONS)}"


def test_unknown_role_stops_startup():
    with pytest.raises(ValueError):
        parse_principals({"k" * 20: {"tenant_id": "t", "caller_id": "c", "role": "root"}})
