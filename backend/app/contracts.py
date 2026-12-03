"""Typed request and response contracts. Requests forbid unknown fields, so tenant and role claims are refused."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_DESCRIPTION = 2000
MAX_PURPOSE = 200
MAX_DESIGN_COMPONENTS = 20
MAX_DESIGN_TOOLS = 10
MAX_DESIGN_CONTROLS = 200
CONTRACT_VERSION = "v1"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolUse(Strict):
    name: str = Field(min_length=1, max_length=64, description="Registry tool name. The mode comes from the registry.")
    human_approval: bool = Field(default=False, description="True when a person approves each call of this tool.")


class DesignIn(Strict):
    name: str = Field(min_length=1, max_length=80, description="Human-readable design name.")
    components: list[str] = Field(default_factory=list, max_length=MAX_DESIGN_COMPONENTS)
    tools: list[ToolUse] = Field(default_factory=list, max_length=MAX_DESIGN_TOOLS)
    implemented_controls: list[str] = Field(
        default_factory=list,
        max_length=MAX_DESIGN_CONTROLS,
        description="Mitigation ids the design claims to implement.",
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "name": "Ticket assistant v2",
                    "components": ["C1", "C2", "C3", "C4", "C5", "C6"],
                    "tools": [{"name": "search_tickets", "human_approval": False}],
                    "implemented_controls": ["MIT-S-01a", "MIT-E-04a"],
                }
            ]
        },
    )


class AssessmentRequest(Strict):
    purpose: str = Field(min_length=1, max_length=MAX_PURPOSE, description="Why this assessment is run.")
    design_id: str | None = Field(default=None, min_length=1, max_length=64, description="A fixture design id.")
    design: DesignIn | None = Field(default=None, description="An inline design. Give this or design_id, not both.")

    @model_validator(mode="after")
    def exactly_one_design(self) -> "AssessmentRequest":
        if (self.design_id is None) == (self.design is None):
            raise ValueError("Give exactly one of design_id or design")
        return self

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"purpose": "Quarterly review of the ticket assistant", "design_id": "reference-hardened"}]
        },
    )


class DraftRequest(Strict):
    description: str = Field(min_length=1, max_length=MAX_DESCRIPTION, description="Free text describing a system.")
    purpose: str = Field(min_length=1, max_length=MAX_PURPOSE)

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"description": "Users upload documents and the assistant emails a summary.", "purpose": "Draft"}
            ]
        },
    )


class ThreatSummary(BaseModel):
    id: str
    title: str
    severity: str
    category: str
    owasp_llm: list[str]
    mitigation_count: int
    components: list[str]
    boundaries: list[str]
    flows: list[str]


class MitigationOut(BaseModel):
    id: str
    control: str
    test_ref: str


class ThreatOut(ThreatSummary):
    assets: list[str]
    flows: list[str]
    scenario: str
    mitigations: list[MitigationOut]


class FindingOut(BaseModel):
    code: str
    severity: Literal["error", "warning"]
    subject: str
    message: str


class ValidationOut(BaseModel):
    model_id: str
    model_version: str
    digest: str
    valid: bool
    error_count: int
    warning_count: int
    test_refs_checked: bool
    findings: list[FindingOut]


class StrideRow(BaseModel):
    id: str
    name: str
    question: str
    threats: int
    mitigations: int
    severities: dict[str, int]


class OwaspRow(BaseModel):
    id: str
    title: str
    threat_ids: list[str]


class CoverageOut(BaseModel):
    total_threats: int
    total_mitigations: int
    stride: list[StrideRow]
    owasp: list[OwaspRow]
    gaps: list[str]


class ModelOut(BaseModel):
    model_id: str
    model_name: str
    model_version: str
    digest: str
    assets: list[dict[str, Any]]
    boundaries: list[dict[str, Any]]
    components: list[dict[str, Any]]
    flows: list[dict[str, Any]]
    residual_risks: list[dict[str, Any]]
    threat_count: int


class DesignSummary(BaseModel):
    id: str
    name: str
    description: str


class AssessmentOut(BaseModel):
    id: str
    design_name: str
    verdict: Literal["ready", "needs_work"]
    threat_status: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    stride_summary: list[dict[str, Any]]
    residual_risk_ids: list[str]
    policy_version: str
    request_id: str
    created_at: str


class DraftOut(BaseModel):
    accepted: list[dict[str, Any]]
    rejected: list[dict[str, Any]]
    drafter: str
    source_excerpt: str
    request_id: str


class AuditOut(BaseModel):
    id: int
    action: str
    resource: str
    outcome: str
    caller_id: str
    policy_version: str
    request_id: str
    created_at: str


class IdentityOut(BaseModel):
    id: str
    label: str
    tenant_id: str
    caller_id: str
    role: str


class SessionOut(BaseModel):
    tenant_id: str
    caller_id: str
    role: str
