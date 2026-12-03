# Architecture

## Purpose
The lab turns a threat model into checkable artefacts. It validates the model, shows coverage against STRIDE and the
OWASP LLM Top 10, and assesses a design against the model. Every decision is recorded. The attacks in the model are
scenarios with mitigations, and each mitigation names a test.

## Components
| Component | Role |
|---|---|
| `threat_model/` (YAML) | The model: assets, boundaries, data-flow diagram, one threat file per STRIDE category, residual risks. |
| `threat_model/loader.py` | Reads the files and computes a SHA-256 digest over all of them. |
| `threat_model/validator.py` | Deterministic rules. Errors make the report invalid; warnings are shown. Test references must resolve. |
| `threat_model/coverage.py` | Threat and mitigation counts per STRIDE category and per OWASP LLM id, plus known gaps. |
| `lab/assessment.py` | Pure. Marks each threat covered, partial or open; flags excessive agency and open high-risk threats. |
| `lab/drafter.py` | Fixture drafter (offline, deterministic) and Azure OpenAI drafter (REST). One deadline per call; bounded retries. |
| `policy.py` | Roles, the deny-by-default action table, the tool registry, and the tool gate. |
| `service.py` | Use cases: idempotency, assessment, persistence with the unknown-outcome rule, drafting. |
| `store.py` | Tenant-scoped PostgreSQL. An assessment, its idempotency record and its audit event commit together. |
| `main.py` | Routes, role dependency, error envelope, operations endpoints, code allow-list. |
| `frontend/` | React UI with the inline-SVG trust-boundary diagram, register, coverage, assessment, validator, audit and Knowledge Base. |

## Data-flow diagram of the reference system
Six trust boundaries (TB1 browser, TB2 edge, TB3 trusted core, TB4 external providers, TB5 data plane,
TB6 observability and governance) and ten components. Eleven flows cross boundaries; each names the boundaries it
crosses so that a threat can point at a flow. The UI draws the same geometry from `boundaries.yaml` and
`dataflow.yaml`.

## Request path (assessment)
1. The ingress resolves the `X-API-Key` to a principal. Unknown or short keys are refused with 401 before any comparison.
2. The role dependency checks the action. A denial is written to the audit trail and returns 403.
3. The service checks the `Idempotency-Key`. The same key and body replay the stored result (200); a different body is 409.
4. The assessment runs (pure). Unknown controls, tools or components are 422.
5. The write runs under one persistence deadline. If it does not return in time the response is
   `UNKNOWN_REMOTE_OUTCOME` (502): the commit may have happened, so the caller retries with the same key.
6. The assessment, idempotency record and audit event commit in one transaction; the response carries the request ID.

## Draft path
1. The drafter proposes threats under a single deadline (`DRAFT_DEADLINE_MS`). Expiry is `DEPENDENCY_TIMEOUT` (504).
2. Each proposal is parsed with extra fields forbidden, then checked by the same validator rules as the model.
3. Accepted and rejected proposals are returned with reasons. Only accepted proposals are usable.
4. The drafter is never trusted with authority: nothing it returns changes a role, a tool or the audit trail.

## Error taxonomy
| Code | HTTP | Meaning |
|---|---|---|
| `AUTHENTICATION_REQUIRED` | 401 | Missing or unknown key. |
| `FORBIDDEN` | 403 | Role does not permit the action. Recorded as a denial. |
| `ASSESSMENT_NOT_FOUND` / `THREAT_NOT_FOUND` / `MODULE_NOT_ALLOWED` | 404 | Also used for another tenant's objects. |
| `IDEMPOTENCY_CONFLICT` / `IDEMPOTENCY_IN_PROGRESS` | 409 | Same key, different body, or a concurrent write. |
| `VALIDATION_FAILED`, `UNKNOWN_CONTROL`, `UNKNOWN_TOOL`, `UNKNOWN_COMPONENT` | 422 | Request input refused. |
| `DEPENDENCY_UNAVAILABLE`, `STORE_UNAVAILABLE`, `NOT_READY` | 503 | Dependency or store not reachable. |
| `DEPENDENCY_TIMEOUT` | 504 | A model call exceeded its deadline. |
| `UNKNOWN_REMOTE_OUTCOME` | 502 | A write may or may not have completed. Retry with the same key. |
| `INTERNAL_FAILURE` | 500 | Unexpected; the message is fixed and no input is echoed. |

## Data
- `assessments` (tenant, caller, design, verdict, result JSON, policy version, request ID).
- `idempotency_records` (primary key tenant and key; request hash; stored response).
- `audit_events` (append-only over the API; actor, action, resource, outcome, policy version, request ID, detail with a body digest).

## Observability
- Prometheus counters and a latency histogram at `/metrics` (internal to Compose).
- OpenTelemetry spans for the idempotency check, assessment, persistence, draft proposal and review. Exported
  over OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Without it, tracing is a no-op.
- Telemetry carries outcomes and codes only. Free text is replaced by a digest; secret-named fields are removed.

## Deferred
Rate limiting, a retrieval index (so LLM08 has no threat), a load benchmark, production identity (Entra workload
identity), private networking in Azure, and live Azure OpenAI verification.
