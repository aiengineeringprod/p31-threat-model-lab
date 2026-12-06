# Verification

## Current fixture container release (2026-12-06)

The isolated Compose runner passed configuration, image builds, service readiness,
HTTP/OpenAPI/Swagger smoke checks, **65 backend, 17 frontend and 7 browser tests**,
with no skipped tests and successful owned-stack cleanup. Fourteen working captures
are refreshed in `docs/screenshots/` and linked from the README. The mandatory
screenshot hook checks live source/API content, quiz grading and at most one pixel
of mobile overflow. Browser scenarios exercise threat selection, assessments,
audit records and viewer write refusal.

The assessment form now selects its initial design when the catalogue arrives
after the form mounts, while preserving an explicit user selection. A component
regression covers that loading sequence. The initial failed report and redacted
logs are retained alongside the final evidence.

Evidence: [`results.json`](../../../quality/ci-checks/p31-browser-release/results.json).
Repeat from the project root:

```bash
python3 .github/scripts/compose_ci.py --project-id p31 --browser
```

The runner requires fixture authentication and never reads `.env`. This is
source-fingerprinted, fixture-only worktree evidence, not clean-checkout reproduction,
hosted Actions, live Azure, sustained-load measurement or independent security
acceptance. Existing databases were preserved.

## Historical native verification

Verification was run natively on the build machine. Docker Compose was **not** run (see below).

## Environment and what was run
| Item | Status |
|---|---|
| Docker | `timeout 15 docker info` exited 1 (engine did not respond). Not restarted. **`docker compose up` was not run**, and `docker compose config` was not run either. |
| PostgreSQL | Native PostgreSQL 17.11 (Homebrew) on `127.0.0.1:55455`, databases `p31` and `p31_test`. Local trust auth. |
| API | `uvicorn app.main:app` on `127.0.0.1:8231`, against the native database. |
| UI | `vite preview` of the production build on `127.0.0.1:5231`, proxying `/api`, `/health`, `/openapi.json`, `/docs`, `/metrics` to 8231. |
| Vitest | Run from a colon-free mirror copy under the project scratch folder, because the workspace path contains `:`. |
| tsc, `npm run build`, Playwright | Run in the project folder. |
| Azure | **Not reachable.** Fixture mode only. The Azure drafter is covered by mock-transport tests only. |

## Results (final run)
| Check | Command | Result |
|---|---|---|
| Backend, all tests | `pytest -q` with `TEST_DATABASE_URL=…/p31_test` | **65 passed**, 0 failed |
| Backend, unit | `tests/unit` | 44 passed |
| Backend, adversarial | `tests/adversarial` | 7 passed |
| Backend, integration (database) | `tests/integration` | 14 passed |
| Backend without database | `pytest -m "not db"` | 51 passed, 14 deselected (database tests skip cleanly without the variable) |
| Backend lint | `ruff check app tests` | passed |
| Frontend typecheck | `tsc --noEmit` | passed (exit 0) |
| Frontend unit | `vitest run` (mirror) | **16 passed** in 3 files (quiz 5, logic 8, knowledge data 3) |
| Frontend build | `npm run build` | passed (exit 0) |
| End-to-end | `playwright test` (UI on 5231, API on 8231) | **7 passed**, 0 failed |
| OpenAPI | `GET /openapi.json` saved to `api/openapi.json` | 18 paths, 19 operations, every operation has a summary |
| Screenshots | `node scripts/screenshots.mjs` | **14 captured** into `docs/screenshots/` |
| Threat-model validator | `GET /api/v1/validation` | valid, 0 errors, 2 warnings (documented OWASP gaps LLM04 and LLM08), test references checked |

## Acceptance criteria (PRD section 12)
| Criterion | Evidence | Status |
|---|---|---|
| Setup and execution from a clean checkout with documented commands | README local run; live smoke (health ready, validation, assessment, replay, viewer refusal, draft) against the native stack | Verified natively. Compose path **not verified** (Docker did not respond). |
| API contracts and configuration are versioned | `test_reference_model_is_valid` (model version and digest), `test_model_digest_changes_with_content`, `test_health_ready_and_openapi`, `api/openapi.json` export | Verified |
| At least 10 positive, negative and boundary tests | e.g. `test_design_list_bounds`, `test_description_length_bound`, `test_assessment_requires_exactly_one_design`, `test_empty_or_malformed_key_is_refused`, `test_unknown_api_key_is_refused`, `test_idempotent_replay_and_conflict`, `test_oversized_description_is_rejected`, `test_fixture_drafter_rejects_invalid_template`, `test_threat_without_mitigation_is_an_error`, `test_unresolved_test_ref_is_an_error` | Verified (the 65 backend tests include these negative and boundary cases across the validator, contracts, policy, drafts and API) |
| Authorization and tenant isolation tests pass | `test_cross_tenant_assessment_is_not_found`, `test_idempotency_keys_are_tenant_scoped`, `test_header_tenant_override_is_ignored`, `test_viewer_cannot_create_assessment`, `test_body_tenant_is_rejected`, `test_body_role_claim_is_rejected`, `test_unauthenticated_request_is_refused`, `test_fixture_sign_in_disabled_without_fixture_auth`, `test_every_route_has_a_policy_entry` | Verified |
| Timeout, retry and unknown-outcome behaviour demonstrated | `test_azure_retries_are_bounded` (exactly 1 + 2 attempts), `test_azure_deadline_maps_to_dependency_timeout` (504), `test_slow_persist_reports_unknown_outcome` (502) | Verified in unit tests with injected slow dependencies |
| Traces and operational metrics are queryable | `test_metrics_endpoint_exposes_counters`; live `/metrics` | Metrics verified. **Traces not verified**: no Jaeger was running, so OTLP export was not observed. |
| README covers architecture, local run, test, security, troubleshooting | `README.md` sections | Written; checked by reading. |
| Known limitations and deferred controls documented | README "Known limitations", `docs/architecture.md` "Deferred" | Written. |

## Threat-model checks
- All 34 mitigation test references resolve to real test functions (checked by the validator at runtime and by
  `test_reference_model_is_valid`).
- Every STRIDE category has threats (`STRIDE_GAP` would be an error).
- Known gaps are reported, not hidden: OWASP LLM04 and LLM08 have no threat (warnings).
- Draft proposals were reviewed by the same validator: the fixture template with no test reference is rejected
  (`MITIGATION_WITHOUT_TEST`), and an injected instruction in a description changes no verdict.

## Not verified
1. Docker Compose: `docker compose up --build -d`, `/health/ready` through Compose, the `test` profile and `ui-tests`. Not run.
2. Live Azure OpenAI (drafter against a real deployment), Azure AD or Entra, and any cloud deployment.
3. `deploy/azure/main.bicep`: not compiled with `az bicep build`, not what-if checked.
4. Trace export to Jaeger or Azure Monitor.
5. Load, latency percentiles and cost benchmarks (PRD section 11 load tests): not run.
6. Migrations beyond the idempotent schema in `backend/app/schema.sql`.
7. Dark-mode rendering and the screenshots in a dark colour scheme (tokens are defined; not screenshotted).
