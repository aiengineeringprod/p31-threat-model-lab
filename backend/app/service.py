"""Use cases: assess a design and draft threats. Owns the deadlines, idempotency and the unknown-outcome rule."""

import asyncio
import hashlib
import json
from typing import Any

from app.config import Settings
from app.contracts import AssessmentRequest, DesignIn, DraftRequest
from app.errors import DomainError, UnknownRemoteOutcome
from app.lab.assessment import assess
from app.lab.drafter import Drafter, excerpt, propose_with_deadline, review_proposals
from app.policy import Principal
from app.redaction import audit_detail
from app.telemetry import ASSESSMENTS, DRAFT_PROPOSALS, TRACER
from app.threat_model.schema import ThreatModel


class LabService:
    def __init__(
        self,
        *,
        settings: Settings,
        model: ThreatModel,
        designs: dict[str, dict[str, Any]],
        drafter: Drafter,
        store: Any,
        backend_root,
    ):
        self.settings = settings
        self.model = model
        self.designs = designs
        self.drafter = drafter
        self.store = store
        self.backend_root = backend_root

    def _resolve_design(self, req: AssessmentRequest) -> DesignIn:
        if req.design is not None:
            return req.design
        entry = self.designs.get(req.design_id or "")
        if entry is None:
            raise DomainError(404, "DESIGN_NOT_FOUND", "No fixture design has that id")
        return DesignIn.model_validate(entry["design"])

    async def create_assessment(
        self, principal: Principal, request_id: str, idem_key: str, raw_body: bytes, req: AssessmentRequest
    ) -> dict[str, Any]:
        request_hash = "sha256:" + hashlib.sha256(json.dumps(req.model_dump(), sort_keys=True).encode()).hexdigest()
        with TRACER.start_as_current_span("assessment.idempotency"):
            existing = await self.store.get_idempotent(principal.tenant_id, idem_key)
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise DomainError(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was used for a different request")
            return {**existing["response"], "idempotent_replay": True}

        design = self._resolve_design(req)
        with TRACER.start_as_current_span("policy.assess"):
            result = assess(self.model, design)
        ASSESSMENTS.labels(result["verdict"]).inc()
        try:
            with TRACER.start_as_current_span("assessment.persist"):
                saved = await asyncio.wait_for(
                    self.store.save_assessment(
                        tenant_id=principal.tenant_id,
                        caller_id=principal.caller_id,
                        request_id=request_id,
                        idem_key=idem_key,
                        request_hash=request_hash,
                        policy_version=self.settings.policy_version,
                        result=result,
                        audit_detail=audit_detail(raw_body, purpose=req.purpose, design_name=design.name),
                    ),
                    timeout=self.settings.persist_deadline_ms / 1000,
                )
        except TimeoutError as exc:
            # The commit may have happened. The caller must read or retry with the same key, never assume a failure.
            raise UnknownRemoteOutcome() from exc
        return {**saved, "idempotent_replay": False}

    async def draft(self, principal: Principal, request_id: str, raw_body: bytes, req: DraftRequest) -> dict[str, Any]:
        with TRACER.start_as_current_span("draft.propose"):
            raw = await propose_with_deadline(self.drafter, req.description, self.settings.draft_deadline_ms)
        with TRACER.start_as_current_span("draft.review"):
            accepted, rejected = review_proposals(raw, self.model, self.backend_root)
        DRAFT_PROPOSALS.labels("accepted").inc(len(accepted))
        DRAFT_PROPOSALS.labels("rejected").inc(len(rejected))
        await self.store.write_audit(
            tenant_id=principal.tenant_id,
            caller_id=principal.caller_id,
            action="draft.create",
            resource="draft",
            outcome="accepted" if accepted else "no-accepted-proposals",
            request_id=request_id,
            policy_version=self.settings.policy_version,
            detail=audit_detail(raw_body, purpose=req.purpose, accepted=len(accepted), rejected=len(rejected)),
        )
        return {
            "accepted": accepted,
            "rejected": rejected,
            "drafter": self.drafter.name,
            "source_excerpt": excerpt(req.description),
            "request_id": request_id,
        }
