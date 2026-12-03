"""Tenant-scoped persistence: idempotency records, assessments and the audit trail (PostgreSQL, SQLAlchemy async)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.errors import DomainError

SCHEMA_PATH = Path(__file__).parent / "schema.sql"


class Store:
    def __init__(self, database_url: str):
        self.engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True)

    async def initialize(self) -> None:
        statements = [s.strip() for s in SCHEMA_PATH.read_text().split(";") if s.strip()]
        async with self.engine.begin() as conn:
            for statement in statements:
                lines = [line for line in statement.splitlines() if not line.strip().startswith("--")]
                await conn.execute(sa.text("\n".join(lines)))

    async def ready(self) -> None:
        async with self.engine.connect() as conn:
            await conn.execute(sa.text("select 1"))

    async def close(self) -> None:
        await self.engine.dispose()

    async def get_idempotent(self, tenant_id: str, idem_key: str) -> dict[str, Any] | None:
        async with self.engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        sa.text(
                            "select request_hash, response from idempotency_records "
                            "where tenant_id = :tenant_id and idem_key = :idem_key"
                        ),
                        {"tenant_id": tenant_id, "idem_key": idem_key},
                    )
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    async def save_assessment(
        self,
        *,
        tenant_id: str,
        caller_id: str,
        request_id: str,
        idem_key: str,
        request_hash: str,
        policy_version: str,
        result: dict[str, Any],
        audit_detail: dict[str, Any],
    ) -> dict[str, Any]:
        """One transaction: the assessment, its idempotency record and its audit event commit together or not at all."""
        assessment_id = uuid4()
        created = datetime.now(UTC).isoformat()
        response = {
            "id": str(assessment_id),
            "created_at": created,
            "policy_version": policy_version,
            "request_id": request_id,
            **result,
        }
        try:
            async with self.engine.begin() as conn:
                await conn.execute(
                    sa.text(
                        "insert into assessments (id, tenant_id, caller_id, design_name, verdict, result, "
                        "policy_version, request_id) values (:id, :tenant_id, :caller_id, :design_name, :verdict, "
                        "cast(:result as jsonb), :policy_version, :request_id)"
                    ),
                    {
                        "id": assessment_id,
                        "tenant_id": tenant_id,
                        "caller_id": caller_id,
                        "design_name": result["design_name"],
                        "verdict": result["verdict"],
                        "result": json.dumps(response),
                        "policy_version": policy_version,
                        "request_id": request_id,
                    },
                )
                await conn.execute(
                    sa.text(
                        "insert into idempotency_records (tenant_id, idem_key, request_hash, response) "
                        "values (:tenant_id, :idem_key, :request_hash, cast(:response as jsonb))"
                    ),
                    {
                        "tenant_id": tenant_id,
                        "idem_key": idem_key,
                        "request_hash": request_hash,
                        "response": json.dumps(response),
                    },
                )
                await conn.execute(
                    sa.text(
                        "insert into audit_events (tenant_id, caller_id, action, resource, outcome, policy_version, "
                        "request_id, detail) values (:tenant_id, :caller_id, 'assessment.create', :resource, "
                        "'accepted', :policy_version, :request_id, cast(:detail as jsonb))"
                    ),
                    {
                        "tenant_id": tenant_id,
                        "caller_id": caller_id,
                        "resource": f"assessment/{assessment_id}",
                        "policy_version": policy_version,
                        "request_id": request_id,
                        "detail": json.dumps({**audit_detail, "verdict": result["verdict"]}),
                    },
                )
        except IntegrityError as exc:
            raise DomainError(
                409, "IDEMPOTENCY_IN_PROGRESS", "A request with this key is being recorded. Retry shortly."
            ) from exc
        return response

    async def write_audit(
        self,
        *,
        tenant_id: str,
        caller_id: str,
        action: str,
        resource: str,
        outcome: str,
        request_id: str,
        policy_version: str,
        detail: dict[str, Any],
    ) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                sa.text(
                    "insert into audit_events (tenant_id, caller_id, action, resource, outcome, policy_version, "
                    "request_id, detail) values (:tenant_id, :caller_id, :action, :resource, :outcome, "
                    ":policy_version, :request_id, cast(:detail as jsonb))"
                ),
                {
                    "tenant_id": tenant_id,
                    "caller_id": caller_id,
                    "action": action,
                    "resource": resource,
                    "outcome": outcome,
                    "policy_version": policy_version,
                    "request_id": request_id,
                    "detail": json.dumps(detail),
                },
            )

    async def list_assessments(self, tenant_id: str) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        sa.text(
                            "select id::text as id, design_name, verdict, created_at from assessments "
                            "where tenant_id = :tenant_id order by created_at desc limit 100"
                        ),
                        {"tenant_id": tenant_id},
                    )
                )
                .mappings()
                .all()
            )
        return [{**dict(row), "created_at": row["created_at"].isoformat()} for row in rows]

    async def get_assessment(self, tenant_id: str, assessment_id: str) -> dict[str, Any] | None:
        async with self.engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        sa.text(
                            "select result from assessments where tenant_id = :tenant_id and id = cast(:id as uuid)"
                        ),
                        {"tenant_id": tenant_id, "id": assessment_id},
                    )
                )
                .mappings()
                .first()
            )
        if row is None:
            return None
        return row["result"]

    async def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        sa.text(
                            "select id, action, resource, outcome, caller_id, policy_version, request_id, created_at "
                            "from audit_events where tenant_id = :tenant_id order by id desc limit :limit"
                        ),
                        {"tenant_id": tenant_id, "limit": limit},
                    )
                )
                .mappings()
                .all()
            )
        return [{**dict(row), "created_at": row["created_at"].isoformat()} for row in rows]
