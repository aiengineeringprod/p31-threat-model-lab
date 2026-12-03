# ADR 0001: The threat model is versioned files, checked by a validator

## Status
Accepted.

## Context
A threat model that lives in a document or a database cannot be diffed, reviewed or tested. A mitigation can be
removed without anyone noticing, and a report can say "covered" for something no test proves.

## Decision
The model is YAML in the repository: one file per STRIDE category, plus assets, boundaries, the data-flow diagram
and residual risks. The loader computes a SHA-256 digest over all files, and the validator runs on every request.
A threat without a mitigation, or a mitigation whose test reference does not resolve to a real function, is an error.

## Consequences
- Changes are reviewed as code and the digest ties every report to exact content.
- A reviewer can trace each claimed control to a test.
- The validator cannot prove a test is good, only that it exists. That gap is documented.
