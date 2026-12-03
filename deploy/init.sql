-- Reference schema. The API creates the same tables on start (app/schema.sql); keep the two in step.
-- P31 state: idempotency records, assessments and an append-only audit trail. Every row is tenant-scoped.
create table if not exists idempotency_records (
  tenant_id text not null,
  idem_key text not null,
  request_hash text not null,
  response jsonb not null,
  created_at timestamptz not null default now(),
  primary key (tenant_id, idem_key)
);
create table if not exists assessments (
  id uuid primary key,
  tenant_id text not null,
  caller_id text not null,
  design_name text not null,
  verdict text not null,
  result jsonb not null,
  policy_version text not null,
  request_id text not null,
  created_at timestamptz not null default now()
);
create index if not exists assessments_tenant_idx on assessments (tenant_id, created_at);
create table if not exists audit_events (
  id bigserial primary key,
  tenant_id text not null,
  caller_id text not null,
  action text not null,
  resource text not null,
  outcome text not null,
  policy_version text not null,
  request_id text not null,
  detail jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_tenant_idx on audit_events (tenant_id, id);
