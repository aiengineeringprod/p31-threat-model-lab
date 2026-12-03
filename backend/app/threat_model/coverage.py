"""Coverage of the model itself: threats and mitigations per STRIDE category and per OWASP LLM id."""

from app.taxonomy import OWASP_LLM, SEVERITIES, STRIDE
from app.threat_model.schema import ThreatModel


def coverage_report(model: ThreatModel) -> dict:
    stride_rows = []
    for stride_id, name, question in STRIDE:
        rows = [t for t in model.threats if t.category == stride_id]
        stride_rows.append(
            {
                "id": stride_id,
                "name": name,
                "question": question,
                "threats": len(rows),
                "mitigations": sum(len(t.mitigations) for t in rows),
                "severities": {level: sum(1 for t in rows if t.severity == level) for level in SEVERITIES},
            }
        )
    owasp_rows = [
        {"id": owasp_id, "title": title, "threat_ids": [t.id for t in model.threats if owasp_id in t.owasp_llm]}
        for owasp_id, title in OWASP_LLM
    ]
    gaps = [f"STRIDE {row['id']} has no threat" for row in stride_rows if row["threats"] == 0]
    gaps += [f"OWASP {row['id']} {row['title']} has no threat" for row in owasp_rows if not row["threat_ids"]]
    return {
        "total_threats": len(model.threats),
        "total_mitigations": sum(len(t.mitigations) for t in model.threats),
        "stride": stride_rows,
        "owasp": owasp_rows,
        "gaps": gaps,
    }
