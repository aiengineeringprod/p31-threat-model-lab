"""Authorization and the tool policy gate. Deny by default. Model output and request bodies grant nothing."""

import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass

MIN_KEY_LENGTH = 16
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    caller_id: str
    role: str


ROLE_ACTIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset(
        {
            "session.read",
            "model.read",
            "threats.read",
            "validation.read",
            "coverage.read",
            "designs.read",
            "assessments.read",
            "code.read",
            "taxonomy.read",
        }
    ),
    "analyst": frozenset(),  # filled below: viewer plus writes and audit reads
    "operator": frozenset(),  # filled below: viewer plus audit reads
}
ROLE_ACTIONS["analyst"] = ROLE_ACTIONS["viewer"] | {"assessments.write", "drafts.write", "audit.read"}
ROLE_ACTIONS["operator"] = ROLE_ACTIONS["viewer"] | {"audit.read"}


ALL_ACTIONS: frozenset[str] = frozenset().union(*ROLE_ACTIONS.values())


def authorize(role: str, action: str) -> bool:
    """Deny by default: an unknown role or an action not in the table is refused."""
    return action in ROLE_ACTIONS.get(role, frozenset())


def principal_for_key(keys: Mapping[str, Principal], presented: str | None) -> Principal | None:
    """Map an API key to a principal. Empty or short keys are refused before any comparison."""
    if not presented or len(presented) < MIN_KEY_LENGTH:
        return None
    match: Principal | None = None
    for configured, principal in keys.items():
        if hmac.compare_digest(presented, configured):
            match = principal
    return match


def parse_principals(raw: Mapping[str, Mapping[str, str]]) -> dict[str, Principal]:
    """Build the key table. Unknown roles stop startup rather than defaulting to a role."""
    table: dict[str, Principal] = {}
    for key, spec in raw.items():
        role = spec.get("role", "")
        if role not in ROLE_ACTIONS:
            raise ValueError("Each key must name a known role: viewer, analyst or operator")
        table[key] = Principal(tenant_id=spec["tenant_id"], caller_id=spec["caller_id"], role=role)
    return table


@dataclass(frozen=True)
class ToolSpec:
    name: str
    mode: str  # "read" or "write"
    version: str
    description: str


REFERENCE_TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec("search_tickets", "read", "1.2.0", "Search tickets in the caller's tenant."),
        ToolSpec("get_ticket", "read", "1.0.0", "Read one ticket in the caller's tenant."),
        ToolSpec("close_ticket", "write", "1.1.0", "Close a ticket. Changes an external system."),
        ToolSpec("send_email", "write", "1.0.0", "Send an email. Changes an external system."),
    )
}


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str


def gate_tool_call(
    tool_name: str, *, human_approved: bool, proposal: Mapping[str, object] | None = None
) -> GateDecision:
    """Decide one proposed tool call. The proposal is recorded for audit but never consulted for grants."""
    _ = proposal  # Model claims such as approved=true or scope=... are deliberately ignored.
    spec = REFERENCE_TOOLS.get(tool_name)
    if spec is None:
        return GateDecision(False, "UNKNOWN_TOOL")
    if spec.mode == "write" and not human_approved:
        return GateDecision(False, "APPROVAL_REQUIRED")
    return GateDecision(True, "ALLOWED")


def subject_hash(caller_id: str) -> str:
    return "sha256:" + hashlib.sha256(caller_id.encode("utf-8")).hexdigest()[:16]


def downstream_headers(principal: Principal, service_token: str) -> dict[str, str]:
    """Headers for a downstream tool call. The inbound request is never copied, so no caller token passes on."""
    return {"X-Service-Credential": service_token, "X-Subject-Hash": subject_hash(principal.caller_id)}
