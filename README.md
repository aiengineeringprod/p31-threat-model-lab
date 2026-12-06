# P31 | Threat Model Lab

A defensive lab for threat modelling agentic systems. The lab holds a structured threat model of a reference
agentic research assistant (assets, trust boundaries, a data-flow diagram, 18 threats, 34 mitigations and residual
risks), validates it, shows STRIDE and OWASP LLM Top 10 coverage, and assesses a design against the model.
Attacks appear only as defensive scenarios with mitigations. No exploit tooling is included.

## Run with Docker Compose (primary path)

```bash
cp .env.example .env                       # then set POSTGRES_PASSWORD (openssl rand -hex 24)
docker compose up --build -d
curl -fsS http://127.0.0.1:8231/health/ready
```

Then open:
- UI: http://127.0.0.1:5231 (signs in as the fixture analyst for tenant `acme`)
- API docs (Swagger): http://127.0.0.1:8231/docs and the raw spec at `/openapi.json`
- Traces (Jaeger): http://127.0.0.1:16731

Run the test suites in containers with `docker compose --profile test run --rm tests` (backend) and
`docker compose --profile test run --rm ui-tests` (frontend unit tests).

> **Verification status:** current fixture container evidence and its limits are in
> [docs/verification.md](docs/verification.md). The earlier native run is retained as historical evidence.

## Screenshots

| Trust boundaries | Threat register |
|---|---|
| ![Trust boundary diagram with threat badges](docs/screenshots/trust-boundaries.png) | ![Threat register with test-backed mitigations](docs/screenshots/threat-register.png) |
| ![Node selection lists its threats](docs/screenshots/trust-boundaries-node.png) | ![Coverage by STRIDE and OWASP LLM](docs/screenshots/coverage.png) |
| ![Assessment of a design](docs/screenshots/assess-design.png) | ![Model validator](docs/screenshots/validator.png) |
| ![Audit trail](docs/screenshots/audit.png) | ![About this project](docs/screenshots/about-project.png) |
| ![Code explained](docs/screenshots/code-explained.png) | ![Tools and frameworks](docs/screenshots/tools-frameworks.png) |
| ![Term glossary](docs/screenshots/glossary.png) | ![API explorer](docs/screenshots/api-explorer.png) |
| ![Check my understanding](docs/screenshots/check-my-understanding.png) | ![Mobile trust boundaries](docs/screenshots/mobile-trust-boundaries.png) |

## Architecture

Model files are the source of truth. The loader reads them and computes a SHA-256 digest; the validator checks
every rule; coverage and assessment read the validated model; every decision is written to an audit trail in the
same transaction as its idempotency record. Details: [`docs/architecture.md`](docs/architecture.md).

```text
backend/app/threat_model/   assets.yaml, boundaries.yaml, dataflow.yaml, residual-risks.yaml,
                            threats/<one file per STRIDE category>.yaml
backend/app/lab/            assessment (pure), drafter (fixture or Azure, bounded), proposal review
backend/app/policy.py       roles, deny-by-default action table, tool registry, the gate
backend/app/store.py        tenant-scoped PostgreSQL: idempotency, assessments, append-only audit
frontend/                   React 18 + TypeScript + Vite; inline-SVG trust-boundary diagram
```

## Local run without Docker

Requires Python 3.11+, Node 22+ and PostgreSQL 16 (this build used a native PostgreSQL 17 on port 55455).

```bash
# database
createdb -h 127.0.0.1 -p 55455 p31 ; createdb -h 127.0.0.1 -p 55455 p31_test
# API (from backend/)
python3 -m venv .venv && .venv/bin/pip install -e ".[test]"   # or install the dependency list from pyproject.toml
DATABASE_URL=postgresql+asyncpg://p31@127.0.0.1:55455/p31 .venv/bin/uvicorn app.main:app --port 8231
# UI (from frontend/)
npm ci && npm run build
P31_API_URL=http://127.0.0.1:8231 node node_modules/vite/bin/vite.js preview --port 5231 --strictPort
```

## Tests

| Suite | Command | Result (this build) |
|---|---|---|
| Backend unit, adversarial, integration | `TEST_DATABASE_URL=postgresql+asyncpg://p31@127.0.0.1:55455/p31_test pytest` (from `backend/`) | 65 passed |
| Backend without a database | `pytest -m "not db"` | 51 passed, 14 deselected |
| Frontend typecheck and build | `node node_modules/typescript/bin/tsc --noEmit` and `npm run build` | passed |
| Frontend unit tests | `node node_modules/vitest/vitest.mjs run` | 16 passed |
| End-to-end (Playwright) | `node node_modules/@playwright/test/cli.js test` (UI on 5231) | 7 passed |

Every PRD acceptance criterion maps to a named test in [`docs/verification.md`](docs/verification.md). The threat
model's own validator also checks that each mitigation's test reference names a real function.

## Security

- Defensive only: the attacks are scenarios with mitigations and tests, not tools.
- Deny by default: an action absent from the policy table, or a tool absent from the registry, is refused.
- Tenant from the key only: request bodies that name a tenant or a role are refused (422); tenant headers are ignored.
- Model output and retrieved text are proposals and data. Only typed, validated proposals are used.
- Write tools need a recorded human approval; a design that omits it is flagged as excessive agency.
- Secrets are never logged; audit stores a digest of the request body, not the body.
- `.env` is local and gitignored. `.env.example` holds placeholders only.
- The fixture identities in `backend/fixtures/identities.json` are **local lab values, not secrets**. Set
  `FIXTURE_AUTH=false` and supply `AUTH_KEYS` for any shared run; the fixture sign-in then returns 404.

## Troubleshooting

- `/health/ready` returns 503: the database is not reachable. Check `DATABASE_URL` and that PostgreSQL listens on the port.
- `TEST_DATABASE_URL must name a database containing p31_test`: point the variable at a `p31_test` database. Without it,
  database tests are skipped, not failed.
- A validation error `TEST_REF_UNRESOLVED`: a mitigation names a test that was renamed or removed. Fix the reference in
  `backend/app/threat_model/threats/*.yaml` or restore the test.
- Vitest or Vite tooling fails from a path containing `:`: run the frontend tests from a copy in a path without a colon.
- A `401 AUTHENTICATION_REQUIRED` in the UI: choose a fixture identity in the sidebar.

## Known limitations and deferred controls

- Live Azure OpenAI is **not verified**. The Azure drafter is implemented and covered by mock-transport tests only.
- Fixture Compose evidence is recorded separately from the historical native run in [docs/verification.md](docs/verification.md); clean-checkout and hosted CI remain unverified.
- The Azure Bicep template is **not compiled or deployed**.
- OpenTelemetry spans are created; trace export is verified only as configuration, not against a running Jaeger.
- No rate limiting, no retrieval index (so LLM08 has no threat and is reported as a gap), no load or latency benchmark.
- The threat model describes a reference system; this lab validates the model, not that system's code.
- Not a certification or a production security review.

<!-- COMPOSE_CI:START -->
## Portable Compose CI

The [Compose CI workflow](.github/workflows/compose-ci.yml) runs on pull requests,
pushes to `main`/`master`, and manual dispatch. It builds images, executes backend
and frontend tests, starts a fresh fixture stack, and checks readiness, OpenAPI
and Swagger through the UI proxy.
This project also runs Playwright scenarios; install frontend dependencies and Chromium before running locally.

Run the same checks from this project directory:

```bash
python3 .github/scripts/compose_ci.py --project-id p31 --browser
```

CI generates temporary credentials from `.env.example`; it does not read or
overwrite your `.env`. It removes only its own temporary Compose stack and volumes.
Safe summaries, redacted logs and available browser screenshots are written to
`ci-artifacts/` (git-ignored). No Azure credentials or paid model calls are required.

Workflow presence/configuration validation is not a hosted CI success claim,
live Azure verification or production certification.
<!-- COMPOSE_CI:END -->
