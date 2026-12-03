# ADR 0003: One transaction for a decision, and an explicit unknown-outcome rule

## Status
Accepted.

## Context
A decision that is recorded but not audited, or audited but not recorded, breaks repudiation controls. A write whose
reply times out may have committed, and a client that retries blindly may duplicate it.

## Decision
- The assessment, its idempotency record and its audit event commit in one transaction.
- The same `Idempotency-Key` and body replay the stored result; the same key with another body is a conflict.
- If the persistence call exceeds its deadline, the API returns `UNKNOWN_REMOTE_OUTCOME` (502). It never reports
  success or failure as if known, and it asks the caller to retry with the same key.
- Idempotency keys are scoped per tenant, so one tenant cannot replay another's response.

## Consequences
- A caller that receives 502 can safely retry; the stored result is returned if the first commit landed.
- The deadline is a single configured value (`PERSIST_DEADLINE_MS`).
