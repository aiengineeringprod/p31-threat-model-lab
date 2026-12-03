"""FastAPI application: routes, authentication, role checks, error envelopes and operational endpoints."""

import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from app.config import BACKEND_ROOT, SERVER_NAME, SERVER_VERSION, Settings, parse_auth_keys
from app.contracts import (
    CONTRACT_VERSION,
    AssessmentOut,
    AssessmentRequest,
    AuditOut,
    CoverageOut,
    DesignSummary,
    DraftOut,
    DraftRequest,
    IdentityOut,
    ModelOut,
    SessionOut,
    ThreatOut,
    ThreatSummary,
    ValidationOut,
)
from app.errors import DomainError
from app.lab.drafter import AzureDrafter, FixtureDrafter
from app.policy import Principal, authorize, parse_principals, principal_for_key
from app.service import LabService
from app.store import Store
from app.taxonomy import OWASP_IDS, SEVERITIES, STRIDE_IDS
from app.telemetry import LATENCY, POLICY_DENIALS, REQUESTS, configure_tracing
from app.threat_model.coverage import coverage_report
from app.threat_model.loader import load_threat_model
from app.threat_model.validator import validate_model

logger = logging.getLogger("p31")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
IdempotencyKey = Annotated[
    str,
    Header(
        alias="Idempotency-Key",
        min_length=1,
        max_length=128,
        pattern=r"^[\w.:-]+$",
        description="Required on POST. The same key and body replay the stored result.",
    ),
]

SOURCE_MODULES: dict[str, str] = {
    "config": "config.py",
    "contracts": "contracts.py",
    "policy": "policy.py",
    "redaction": "redaction.py",
    "taxonomy": "taxonomy.py",
    "schema": "threat_model/schema.py",
    "loader": "threat_model/loader.py",
    "validator": "threat_model/validator.py",
    "coverage": "threat_model/coverage.py",
    "assessment": "lab/assessment.py",
    "drafter": "lab/drafter.py",
    "service": "service.py",
    "store": "store.py",
    "main": "main.py",
}


class FixtureSessionRequest(BaseModel):
    identity_id: str = Field(min_length=1, max_length=64, description="A fixture identity id from the identity list.")

    model_config = {"extra": "forbid", "json_schema_extra": {"examples": [{"identity_id": "analyst-acme"}]}}


class FixtureSessionOut(BaseModel):
    api_key: str
    tenant_id: str
    caller_id: str
    role: str


def _load_identities(path: Path) -> list[dict[str, Any]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_designs(directory: Path) -> dict[str, dict[str, Any]]:
    designs: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.json")):
        entry = json.loads(path.read_text(encoding="utf-8"))
        designs[entry["id"]] = entry
    return designs


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configured = settings or Settings.from_env()
        app.state.settings = configured
        model = load_threat_model(configured.threat_model_dir)
        app.state.model = model
        identities = _load_identities(configured.identities_path)
        keys = {}
        if configured.fixture_auth:
            keys.update(parse_principals({i["key"]: i for i in identities}))
        keys.update(parse_principals(parse_auth_keys(configured.auth_keys_json)))
        app.state.keys = keys
        app.state.identities = identities if configured.fixture_auth else []
        app.state.designs = _load_designs(configured.designs_dir)
        if configured.model_provider == "azure":
            drafter = AzureDrafter(
                configured.azure_endpoint,
                configured.azure_deployment,
                configured.azure_api_key,
                configured.azure_api_version,
                max_retries=configured.provider_max_retries,
                backoff_seconds=configured.provider_backoff_seconds,
            )
        else:
            drafter = FixtureDrafter()
        app.state.store = Store(configured.database_url)
        app.state.service = LabService(
            settings=configured,
            model=model,
            designs=app.state.designs,
            drafter=drafter,
            store=app.state.store,
            backend_root=BACKEND_ROOT,
        )
        tracing = configure_tracing(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
        try:
            await app.state.store.initialize()
            yield
        finally:
            await app.state.store.close()
            if tracing:
                tracing.shutdown()

    app = FastAPI(
        title="P31 | Threat Model Lab",
        version=SERVER_VERSION,
        description=(
            "A defensive lab for threat modelling agentic systems. Read the structured threat model, validate it, "
            "see STRIDE and OWASP LLM Top 10 coverage, assess a design against the model, and draft threats through a "
            "model provider whose output is validated before use. Every /api/v1 route needs an X-API-Key. Roles: "
            "viewer reads, analyst also assesses, drafts and reads audit, operator reads audit. Writes require an "
            "Idempotency-Key. Errors use one envelope: error.code, error.message and request_id. Fixture mode is "
            "offline and deterministic; the Azure drafter is not verified live."
        ),
        lifespan=lifespan,
        swagger_ui_parameters={"persistAuthorization": False},
        openapi_tags=[
            {"name": "Model", "description": "The structured threat model, its threats and its validation."},
            {"name": "Coverage", "description": "STRIDE and OWASP LLM Top 10 coverage of the model."},
            {"name": "Assessments", "description": "Assess a design against the model. Writes are recorded."},
            {"name": "Drafts", "description": "Draft threats through a model provider. Proposals are validated first."},
            {"name": "Audit", "description": "Tenant-scoped audit events for decisions and denials."},
            {"name": "Knowledge", "description": "Allowlisted source modules for the Code Explained page."},
            {"name": "Session", "description": "Fixture identities and the current principal."},
            {"name": "Operations", "description": "Health, readiness and metrics."},
        ],
    )

    @app.middleware("http")
    async def correlation(request: Request, call_next):
        request.state.request_id = str(uuid4())
        started = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        route_name = getattr(route, "path", "unmatched")
        LATENCY.labels(route_name).observe(time.perf_counter() - started)
        REQUESTS.labels(route_name, str(response.status_code)).inc()
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    def error_response(request: Request, status: int, code: str, message: str) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content={
                "error": {"code": code, "message": message},
                "request_id": getattr(request.state, "request_id", str(uuid4())),
            },
        )

    @app.exception_handler(DomainError)
    async def domain_error(request: Request, exc: DomainError):
        logger.warning("request_rejected code=%s request_id=%s", exc.code, getattr(request.state, "request_id", ""))
        if exc.status in {401, 403}:
            POLICY_DENIALS.labels(exc.code).inc()
        return error_response(request, exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Never echo request input: descriptions and designs are user content.
        fields = ", ".join(".".join(str(part) for part in error["loc"]) for error in exc.errors())
        return error_response(request, 422, "VALIDATION_FAILED", f"Invalid fields: {fields}")

    @app.exception_handler(SQLAlchemyError)
    async def database_error(request: Request, exc: SQLAlchemyError):
        logger.error("store_failed type=%s request_id=%s", type(exc).__name__, request.state.request_id)
        return error_response(request, 503, "STORE_UNAVAILABLE", "The state store is unavailable")

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        logger.error("request_failed type=%s request_id=%s", type(exc).__name__, request.state.request_id)
        return error_response(request, 500, "INTERNAL_FAILURE", "Unexpected failure")

    async def current_principal(request: Request, key: Annotated[str | None, Depends(api_key_header)]) -> Principal:
        principal = principal_for_key(request.app.state.keys, key)
        if principal is None:
            raise DomainError(401, "AUTHENTICATION_REQUIRED", "Provide a valid X-API-Key")
        return principal

    def permit(action: str):
        async def check(request: Request, principal: Annotated[Principal, Depends(current_principal)]) -> Principal:
            if not authorize(principal.role, action):
                await request.app.state.store.write_audit(
                    tenant_id=principal.tenant_id,
                    caller_id=principal.caller_id,
                    action=action,
                    resource=request.url.path,
                    outcome="denied",
                    request_id=request.state.request_id,
                    policy_version=request.app.state.settings.policy_version,
                    detail={"role": principal.role},
                )
                raise DomainError(403, "FORBIDDEN", "Your role does not permit this action")
            return principal

        return check

    Reader = Annotated[Principal, Depends(permit("threats.read"))]

    # ---- Operations -------------------------------------------------------------------------------
    @app.get(
        "/health/live",
        tags=["Operations"],
        summary="Liveness",
        description="The process is up. Does not touch the database.",
    )
    async def live() -> dict[str, str]:
        return {"status": "ok", "service": SERVER_NAME, "version": SERVER_VERSION}

    @app.get(
        "/health/ready",
        tags=["Operations"],
        summary="Readiness",
        description="Ready when the state store answers. Returns 503 otherwise.",
    )
    async def ready(request: Request) -> dict[str, str]:
        try:
            await request.app.state.store.ready()
        except SQLAlchemyError as exc:
            raise DomainError(503, "NOT_READY", "The state store is not reachable") from exc
        return {"status": "ready", "policy_version": request.app.state.settings.policy_version}

    @app.get(
        "/metrics",
        tags=["Operations"],
        summary="Prometheus metrics",
        description="Request, denial, assessment and draft counters. Internal to Compose; not published.",
    )
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---- Session and fixtures ---------------------------------------------------------------------
    @app.get(
        "/api/v1/session",
        tags=["Session"],
        summary="Current principal",
        response_model=SessionOut,
        description="The tenant, caller and role that the key maps to.",
    )
    async def session(principal: Annotated[Principal, Depends(permit("session.read"))]) -> SessionOut:
        return SessionOut(tenant_id=principal.tenant_id, caller_id=principal.caller_id, role=principal.role)

    @app.get(
        "/api/v1/fixtures/identities",
        tags=["Session"],
        summary="List fixture identities",
        response_model=list[IdentityOut],
        description="Fixture identities without keys. Empty when FIXTURE_AUTH is off.",
    )
    async def identities(request: Request) -> list[IdentityOut]:
        return [IdentityOut(**{k: v for k, v in i.items() if k != "key"}) for i in request.app.state.identities]

    @app.post(
        "/api/v1/fixtures/sessions",
        tags=["Session"],
        summary="Sign in as a fixture identity",
        response_model=FixtureSessionOut,
        description="Returns the fixture key for an identity. Local lab only: returns 404 when FIXTURE_AUTH is off.",
    )
    async def fixture_session(request: Request, body: FixtureSessionRequest) -> FixtureSessionOut:
        if not request.app.state.settings.fixture_auth:
            raise DomainError(404, "FIXTURE_AUTH_DISABLED", "Fixture sign-in is disabled")
        match = next((i for i in request.app.state.identities if i["id"] == body.identity_id), None)
        if match is None:
            raise DomainError(404, "IDENTITY_NOT_FOUND", "No fixture identity has that id")
        return FixtureSessionOut(
            api_key=match["key"], tenant_id=match["tenant_id"], caller_id=match["caller_id"], role=match["role"]
        )

    # ---- Model and coverage -----------------------------------------------------------------------
    @app.get(
        "/api/v1/model",
        tags=["Model"],
        summary="Read the threat model",
        response_model=ModelOut,
        description="Assets, trust boundaries, components, data flows, residual risks and the model digest.",
    )
    async def read_model(request: Request, _: Annotated[Principal, Depends(permit("model.read"))]) -> ModelOut:
        model = request.app.state.model
        return ModelOut(
            model_id=model.model_id,
            model_name=model.model_name,
            model_version=model.model_version,
            digest=model.digest,
            assets=[a.model_dump() for a in model.assets],
            boundaries=[b.model_dump() for b in model.boundaries],
            components=[c.model_dump() for c in model.components],
            flows=[f.model_dump(by_alias=True) for f in model.flows],
            residual_risks=[r.model_dump() for r in model.risks],
            threat_count=len(model.threats),
        )

    def _summary(threat) -> ThreatSummary:
        return ThreatSummary(
            id=threat.id,
            title=threat.title,
            severity=threat.severity,
            category=threat.category,
            owasp_llm=threat.owasp_llm,
            mitigation_count=len(threat.mitigations),
            components=threat.components,
            flows=threat.flows,
            boundaries=threat.boundaries,
        )

    @app.get(
        "/api/v1/threats",
        tags=["Model"],
        summary="List threats",
        response_model=list[ThreatSummary],
        description="Filter by STRIDE category, severity or OWASP LLM id.",
    )
    async def list_threats(
        request: Request,
        _: Reader,
        category: str | None = None,
        severity: str | None = None,
        owasp_llm: str | None = None,
    ) -> list[ThreatSummary]:
        threats = request.app.state.model.threats
        if category:
            threats = [t for t in threats if t.category == category]
        if severity:
            threats = [t for t in threats if t.severity == severity]
        if owasp_llm:
            threats = [t for t in threats if owasp_llm in t.owasp_llm]
        return [_summary(t) for t in threats]

    @app.get(
        "/api/v1/threats/{threat_id}",
        tags=["Model"],
        summary="Read one threat",
        response_model=ThreatOut,
        description="A threat with its scenario, mitigations and test references.",
    )
    async def read_threat(threat_id: str, request: Request, _: Reader) -> ThreatOut:
        threat = request.app.state.model.threat(threat_id)
        if threat is None:
            raise DomainError(404, "THREAT_NOT_FOUND", "No threat has that id")
        base = _summary(threat).model_dump()
        return ThreatOut(
            **base,
            assets=threat.assets,
            scenario=threat.scenario,
            mitigations=[m.model_dump() for m in threat.mitigations],
        )

    @app.get(
        "/api/v1/validation",
        tags=["Model"],
        summary="Validate the model",
        response_model=ValidationOut,
        description="Runs every validator rule now. Errors make the report invalid; warnings are shown.",
    )
    async def validation(
        request: Request, _: Annotated[Principal, Depends(permit("validation.read"))]
    ) -> ValidationOut:
        report = validate_model(request.app.state.model, BACKEND_ROOT)
        return ValidationOut(**report.model_dump())

    @app.get(
        "/api/v1/coverage",
        tags=["Coverage"],
        summary="STRIDE and OWASP LLM coverage",
        response_model=CoverageOut,
        description="Threat and mitigation counts per STRIDE category and per OWASP LLM Top 10 id, with known gaps.",
    )
    async def coverage(request: Request, _: Annotated[Principal, Depends(permit("coverage.read"))]) -> CoverageOut:
        return CoverageOut(**coverage_report(request.app.state.model))

    @app.get(
        "/api/v1/taxonomy",
        tags=["Model"],
        summary="Taxonomy and error codes",
        description="STRIDE ids, OWASP LLM ids, severities and the contract version.",
    )
    async def taxonomy(_: Annotated[Principal, Depends(permit("taxonomy.read"))]) -> dict[str, Any]:
        return {
            "contract_version": CONTRACT_VERSION,
            "stride": list(STRIDE_IDS),
            "owasp_llm": list(OWASP_IDS),
            "severities": list(SEVERITIES),
        }

    # ---- Designs and assessments ------------------------------------------------------------------
    @app.get(
        "/api/v1/designs",
        tags=["Assessments"],
        summary="List fixture designs",
        response_model=list[DesignSummary],
        description="Named example designs that the assessment can run against.",
    )
    async def list_designs(
        request: Request, _: Annotated[Principal, Depends(permit("designs.read"))]
    ) -> list[DesignSummary]:
        return [
            DesignSummary(id=d["id"], name=d["name"], description=d["description"])
            for d in request.app.state.designs.values()
        ]

    @app.post(
        "/api/v1/assessments",
        tags=["Assessments"],
        summary="Assess a design",
        status_code=201,
        response_model=AssessmentOut,
        description="Assess a fixture or inline design against the model. Requires Idempotency-Key. "
        "The same key and body replay the stored result; a different body gets 409.",
    )
    async def create_assessment(
        request: Request,
        response: Response,
        body: AssessmentRequest,
        idempotency_key: IdempotencyKey,
        principal: Annotated[Principal, Depends(permit("assessments.write"))],
    ) -> dict[str, Any]:
        raw = await request.body()
        saved = await request.app.state.service.create_assessment(
            principal, request.state.request_id, idempotency_key, raw, body
        )
        if saved.pop("idempotent_replay"):
            response.status_code = 200
            response.headers["Idempotent-Replayed"] = "true"
        return saved

    @app.get(
        "/api/v1/assessments",
        tags=["Assessments"],
        summary="List this tenant's assessments",
        description="Most recent first. Only the caller's tenant is returned.",
    )
    async def list_assessments(request: Request, principal: Annotated[Principal, Depends(permit("assessments.read"))]):
        return await request.app.state.store.list_assessments(principal.tenant_id)

    @app.get(
        "/api/v1/assessments/{assessment_id}",
        tags=["Assessments"],
        summary="Read one assessment",
        response_model=AssessmentOut,
        description="Another tenant's assessment returns 404, the same as a missing one.",
    )
    async def read_assessment(
        assessment_id: str, request: Request, principal: Annotated[Principal, Depends(permit("assessments.read"))]
    ) -> dict[str, Any]:
        found = await request.app.state.store.get_assessment(principal.tenant_id, assessment_id)
        if found is None:
            raise DomainError(404, "ASSESSMENT_NOT_FOUND", "No assessment has that id")
        return found

    # ---- Drafts -----------------------------------------------------------------------------------
    @app.post(
        "/api/v1/drafts",
        tags=["Drafts"],
        summary="Draft threats for a described system",
        response_model=DraftOut,
        description="Proposals from the drafter are parsed with no extra fields and validated against the model. "
        "Only accepted proposals are returned as usable; rejected ones carry reasons.",
    )
    async def create_draft(
        request: Request, body: DraftRequest, principal: Annotated[Principal, Depends(permit("drafts.write"))]
    ) -> dict[str, Any]:
        raw = await request.body()
        return await request.app.state.service.draft(principal, request.state.request_id, raw, body)

    # ---- Audit and knowledge ----------------------------------------------------------------------
    @app.get(
        "/api/v1/audit",
        tags=["Audit"],
        summary="Tenant audit events",
        response_model=list[AuditOut],
        description="Decisions, denials and drafts for this tenant only. Read-only over the API.",
    )
    async def audit(
        request: Request, principal: Annotated[Principal, Depends(permit("audit.read"))]
    ) -> list[dict[str, Any]]:
        return await request.app.state.store.list_audit(principal.tenant_id)

    @app.get(
        "/api/v1/code/{module}",
        tags=["Knowledge"],
        summary="Read an allowlisted source module",
        description="Returns one module from the allowlist. Any other name returns 404; no path is read from input.",
    )
    async def code(module: str, _: Annotated[Principal, Depends(permit("code.read"))]) -> dict[str, str]:
        relative = SOURCE_MODULES.get(module)
        if relative is None:
            raise DomainError(404, "MODULE_NOT_ALLOWED", "That module is not in the allowlist")
        path = BACKEND_ROOT / "app" / relative
        return {"module": module, "path": f"app/{relative}", "source": path.read_text(encoding="utf-8")}

    return app


app = create_app()
