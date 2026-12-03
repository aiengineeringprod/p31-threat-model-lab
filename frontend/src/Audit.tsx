import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { apiFetch, ApiFailure } from "./api";
import type { AuditRow } from "./types";

export default function Audit({ apiKey, role, version }: { apiKey: string | null; role: string; version: number }) {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [error, setError] = useState("");

  const load = () => {
    setError("");
    apiFetch<AuditRow[]>("/api/v1/audit", apiKey)
      .then(setRows)
      .catch((failure: unknown) => setError(failure instanceof ApiFailure ? `${failure.code}: ${failure.message}` : "Could not load the audit trail"));
  };
  useEffect(() => {
    if (apiKey) load();
  }, [apiKey, version]);

  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / AUDIT</span>
        <h1>Audit trail</h1>
        <p>Decisions, denials and drafts for this tenant only. The trail is read-only: no route can change or delete a row.</p>
      </div>
      {error && <div className="error-banner" role="alert">{error}</div>}
      <div className="filter-row"><button className="secondary" onClick={load}><RefreshCw size={14} /> Refresh</button><span className="muted">Role {role}</span></div>
      <div className="table-wrap">
        <table className="data-table" aria-label="Audit events">
          <thead><tr><th>When</th><th>Action</th><th>Resource</th><th>Outcome</th><th>Caller</th><th>Request</th></tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td>{new Date(row.created_at).toLocaleTimeString()}</td>
                <td><code>{row.action}</code></td>
                <td><code>{row.resource}</code></td>
                <td><span className={`status-pill ${row.outcome === "denied" ? "status-open" : "status-covered"}`}>{row.outcome}</span></td>
                <td>{row.caller_id}</td>
                <td><code>{row.request_id.slice(0, 8)}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <p className="muted">No events yet for this tenant.</p>}
      </div>
    </section>
  );
}
