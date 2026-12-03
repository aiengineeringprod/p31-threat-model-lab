"""Validator for the threat model and for drafted threat proposals.

Rules are deterministic. An error makes the report invalid. A warning is shown but does not block.
A mitigation's test reference must name an existing test function under the backend folder.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from app.taxonomy import OWASP_IDS, OWASP_LLM, SEVERITIES, STRIDE, STRIDE_IDS
from app.threat_model.schema import Threat, ThreatModel


class Finding(BaseModel):
    code: str
    severity: str  # "error" or "warning"
    subject: str
    message: str


class ValidationReport(BaseModel):
    model_id: str
    model_version: str
    digest: str
    valid: bool
    error_count: int
    warning_count: int
    test_refs_checked: bool
    findings: list[Finding]


@dataclass
class Context:
    assets: set[str]
    boundaries: set[str]
    components: set[str]
    flows: set[str]
    threat_ids: set[str]
    backend_root: Path | None

    @classmethod
    def for_model(cls, model: ThreatModel, backend_root: Path | None) -> "Context":
        return cls(
            assets={item.id for item in model.assets},
            boundaries={item.id for item in model.boundaries},
            components={item.id for item in model.components},
            flows={item.id for item in model.flows},
            threat_ids={item.id for item in model.threats},
            backend_root=backend_root,
        )


@dataclass
class _Collector:
    findings: list[Finding] = field(default_factory=list)

    def error(self, code: str, subject: str, message: str) -> None:
        self.findings.append(Finding(code=code, severity="error", subject=subject, message=message))

    def warn(self, code: str, subject: str, message: str) -> None:
        self.findings.append(Finding(code=code, severity="warning", subject=subject, message=message))


def resolve_test_ref(ref: str, backend_root: Path) -> bool:
    """True when ref is 'relative/path.py::function' and that function is defined in the file."""
    if "::" not in ref:
        return False
    relative, name = ref.split("::", 1)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or ".." in Path(relative).parts:
        return False
    path = backend_root / relative
    if path.suffix != ".py" or not path.is_file():
        return False
    pattern = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(name)}\s*\(", re.MULTILINE)
    return bool(pattern.search(path.read_text(encoding="utf-8")))


def _check_threat(threat: Threat, ctx: Context, out: _Collector) -> None:
    subject = threat.id
    if threat.severity not in SEVERITIES:
        out.error("SEVERITY_UNKNOWN", subject, f"Severity must be one of {', '.join(SEVERITIES)}")
    if threat.category not in STRIDE_IDS:
        out.error("CATEGORY_UNKNOWN", subject, "Category must be a STRIDE category")
    if threat.source_category and threat.category != threat.source_category:
        out.error(
            "CATEGORY_MISMATCH", subject, f"Threat says {threat.category} but its file is {threat.source_category}"
        )
    for owasp in threat.owasp_llm:
        if owasp not in OWASP_IDS:
            out.error("OWASP_UNKNOWN", subject, f"{owasp} is not in the OWASP LLM Top 10")
    for asset in threat.assets:
        if asset not in ctx.assets:
            out.error("ASSET_UNKNOWN", subject, f"Asset {asset} is not defined")
    for boundary in threat.boundaries:
        if boundary not in ctx.boundaries:
            out.error("BOUNDARY_UNKNOWN", subject, f"Boundary {boundary} is not defined")
    for component in threat.components:
        if component not in ctx.components:
            out.error("COMPONENT_UNKNOWN", subject, f"Component {component} is not in the data-flow diagram")
    for flow in threat.flows:
        if flow not in ctx.flows:
            out.error("FLOW_UNKNOWN", subject, f"Flow {flow} is not in the data-flow diagram")
    if not threat.mitigations:
        out.error("THREAT_WITHOUT_MITIGATION", subject, "A threat needs at least one mitigation")
    if threat.severity in {"high", "critical"} and 0 < len(threat.mitigations) < 2:
        out.warn("SINGLE_MITIGATION", subject, "A high or critical threat should have two or more mitigations")
    for mitigation in threat.mitigations:
        if not mitigation.test_ref:
            out.error("MITIGATION_WITHOUT_TEST", mitigation.id, "A mitigation needs a test reference")
        elif ctx.backend_root is None:
            out.warn("TEST_REF_NOT_CHECKED", mitigation.id, "Test references were not checked in this run")
        elif not resolve_test_ref(mitigation.test_ref, ctx.backend_root):
            out.error("TEST_REF_UNRESOLVED", mitigation.id, f"{mitigation.test_ref} does not name an existing test")


def validate_threat(threat: Threat, ctx: Context) -> list[Finding]:
    """Checks one threat, used both for the model and for drafted proposals. Errors reject a proposal."""
    out = _Collector()
    _check_threat(threat, ctx, out)
    return out.findings


def validate_model(model: ThreatModel, backend_root: Path | None) -> ValidationReport:
    out = _Collector()
    ctx = Context.for_model(model, backend_root)

    seen: set[str] = set()
    for threat in model.threats:
        if threat.id in seen:
            out.error("DUPLICATE_ID", threat.id, "Threat ids must be unique")
        seen.add(threat.id)
    mitigation_ids: set[str] = set()
    for threat in model.threats:
        for mitigation in threat.mitigations:
            if mitigation.id in mitigation_ids:
                out.error("DUPLICATE_ID", mitigation.id, "Mitigation ids must be unique")
            mitigation_ids.add(mitigation.id)
    for group, ids in (("asset", [a.id for a in model.assets]), ("component", [c.id for c in model.components])):
        if len(ids) != len(set(ids)):
            out.error("DUPLICATE_ID", group, f"{group.capitalize()} ids must be unique")

    for component in model.components:
        if component.boundary not in ctx.boundaries:
            out.error("BOUNDARY_UNKNOWN", component.id, f"Component is placed in unknown boundary {component.boundary}")
    for flow in model.flows:
        for end in (flow.from_, flow.to):
            if end not in ctx.components:
                out.error("FLOW_UNKNOWN_COMPONENT", flow.id, f"Flow end {end} is not a component")
        for boundary in flow.crosses:
            if boundary not in ctx.boundaries:
                out.error("BOUNDARY_UNKNOWN", flow.id, f"Flow crosses unknown boundary {boundary}")

    for risk in model.risks:
        for threat_id in risk.threat_ids:
            if threat_id not in ctx.threat_ids:
                out.error("RISK_UNKNOWN_THREAT", risk.id, f"Residual risk cites unknown threat {threat_id}")

    for threat in model.threats:
        _check_threat(threat, ctx, out)

    for stride_id, _name, _question in STRIDE:
        if not any(threat.category == stride_id for threat in model.threats):
            out.error("STRIDE_GAP", stride_id, "Every STRIDE category needs at least one threat")
    for owasp_id, title in OWASP_LLM:
        if not any(owasp_id in threat.owasp_llm for threat in model.threats):
            out.warn("OWASP_GAP", owasp_id, f"No threat maps to {owasp_id} {title}. Recorded as a known gap.")

    errors = [f for f in out.findings if f.severity == "error"]
    warnings = [f for f in out.findings if f.severity == "warning"]
    return ValidationReport(
        model_id=model.model_id,
        model_version=model.model_version,
        digest=model.digest,
        valid=not errors,
        error_count=len(errors),
        warning_count=len(warnings),
        test_refs_checked=backend_root is not None,
        findings=out.findings,
    )
