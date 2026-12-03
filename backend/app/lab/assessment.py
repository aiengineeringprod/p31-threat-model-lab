"""Assesses a design against the threat model. Pure and deterministic: no I/O, no model call."""

from app.contracts import DesignIn
from app.errors import DomainError
from app.policy import REFERENCE_TOOLS
from app.threat_model.schema import ThreatModel


def assess(model: ThreatModel, design: DesignIn) -> dict:
    known_controls = {m.id for t in model.threats for m in t.mitigations}
    unknown_controls = sorted(set(design.implemented_controls) - known_controls)
    if unknown_controls:
        raise DomainError(422, "UNKNOWN_CONTROL", f"Unknown control ids: {', '.join(unknown_controls[:5])}")
    unknown_tools = sorted({tool.name for tool in design.tools} - set(REFERENCE_TOOLS))
    if unknown_tools:
        raise DomainError(
            422, "UNKNOWN_TOOL", "A tool is not in the reference registry; the design is denied by default"
        )
    known_components = {c.id for c in model.components}
    unknown_components = sorted(set(design.components) - known_components)
    if unknown_components:
        raise DomainError(422, "UNKNOWN_COMPONENT", f"Unknown component ids: {', '.join(unknown_components[:5])}")

    claimed = set(design.implemented_controls)
    threat_status = []
    for threat in model.threats:
        total = len(threat.mitigations)
        have = sum(1 for m in threat.mitigations if m.id in claimed)
        status = "covered" if total and have == total else ("partial" if have else "open")
        threat_status.append(
            {
                "threat_id": threat.id,
                "title": threat.title,
                "category": threat.category,
                "severity": threat.severity,
                "status": status,
                "mitigations_claimed": have,
                "mitigations_total": total,
            }
        )

    findings: list[dict] = []
    for tool in design.tools:
        spec = REFERENCE_TOOLS[tool.name]
        if spec.mode == "write" and not tool.human_approval:
            findings.append(
                {
                    "code": "EXCESSIVE_AGENCY",
                    "severity": "high",
                    "subject": tool.name,
                    "message": "A write tool runs without a human approval step (LLM06, T-E-01).",
                }
            )
    for row in threat_status:
        if row["status"] != "covered" and row["severity"] in {"high", "critical"}:
            findings.append(
                {
                    "code": "OPEN_HIGH_RISK",
                    "severity": row["severity"],
                    "subject": row["threat_id"],
                    "message": f"{row['severity'].capitalize()} threat is {row['status']} in this design.",
                }
            )

    stride_summary = []
    for category in dict.fromkeys(t.category for t in model.threats):
        rows = [r for r in threat_status if r["category"] == category]
        stride_summary.append(
            {
                "category": category,
                "covered": sum(1 for r in rows if r["status"] == "covered"),
                "partial": sum(1 for r in rows if r["status"] == "partial"),
                "open": sum(1 for r in rows if r["status"] == "open"),
            }
        )

    open_ids = {r["threat_id"] for r in threat_status if r["status"] != "covered"}
    residual = [risk.id for risk in model.risks if open_ids.intersection(risk.threat_ids)]
    return {
        "design_name": design.name,
        "verdict": "ready" if not findings else "needs_work",
        "threat_status": threat_status,
        "findings": findings,
        "stride_summary": stride_summary,
        "residual_risk_ids": residual,
    }
