import { useState } from "react";
import { FlaskConical, Send } from "lucide-react";
import { apiFetch, ApiFailure } from "./api";
import type { AssessmentView, DesignSummary, DraftView, ThreatStatus } from "./types";

const newKey = () => (typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `key-${Date.now()}-${Math.random().toString(16).slice(2)}`);

export default function AssessDesign({ apiKey, role, designs, onRecorded }: {
  apiKey: string | null;
  role: string;
  designs: DesignSummary[];
  onRecorded: () => void;
}) {
  const [selectedDesignId, setDesignId] = useState("");
  const designId = selectedDesignId || designs[0]?.id || "";
  const [result, setResult] = useState<AssessmentView | null>(null);
  const [drafts, setDrafts] = useState<DraftView | null>(null);
  const [description, setDescription] = useState("Users upload documents and the assistant emails a summary.");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const canWrite = role === "analyst";

  const assess = async () => {
    setBusy(true);
    setError("");
    try {
      const body = await apiFetch<AssessmentView>("/api/v1/assessments", apiKey, {
        method: "POST",
        headers: { "Idempotency-Key": newKey() },
        body: JSON.stringify({ purpose: "Lab review of a design against the threat model", design_id: designId }),
      });
      setResult(body);
      onRecorded();
    } catch (failure) {
      setError(failure instanceof ApiFailure ? `${failure.code}: ${failure.message}` : "The assessment could not be recorded");
    } finally {
      setBusy(false);
    }
  };

  const draft = async () => {
    setBusy(true);
    setError("");
    try {
      const body = await apiFetch<DraftView>("/api/v1/drafts", apiKey, {
        method: "POST",
        body: JSON.stringify({ description, purpose: "Lab drafting from a description" }),
      });
      setDrafts(body);
      onRecorded();
    } catch (failure) {
      setError(failure instanceof ApiFailure ? `${failure.code}: ${failure.message}` : "Drafting failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / ASSESS DESIGN</span>
        <h1>Assess a design</h1>
        <p>Pick a fixture design. The assessment marks each threat covered, partial or open, and flags excessive agency. Each run is recorded.</p>
      </div>
      {!canWrite && <div className="notice" role="note">Signed in as a {role}. Assessments and drafts need an analyst identity; the server refuses the write and records the denial.</div>}
      {error && <div className="error-banner" role="alert">{error}<button aria-label="Dismiss error" onClick={() => setError("")}>×</button></div>}
      <div className="grid-2">
        <form className="card" onSubmit={(event) => { event.preventDefault(); void assess(); }}>
          <h2>Design</h2>
          <label htmlFor="design-select">Fixture design
            <select id="design-select" value={designId} onChange={(event) => setDesignId(event.target.value)}>
              {designs.map((design) => <option key={design.id} value={design.id}>{design.name}</option>)}
            </select>
          </label>
          <p className="muted">{designs.find((d) => d.id === designId)?.description}</p>
          <button className="primary" disabled={busy || !designId}><Send size={15} /> {busy ? "Recording…" : "Run assessment"}</button>
        </form>
        <article className="card">
          <h2>Draft threats</h2>
          <label htmlFor="draft-text">Describe the system
            <textarea id="draft-text" rows={4} maxLength={2000} value={description} onChange={(event) => setDescription(event.target.value)} />
          </label>
          <button className="secondary" onClick={() => void draft()} disabled={busy || !description.trim()}><FlaskConical size={15} /> Draft</button>
          <p className="muted">The drafter proposes threats. Each proposal is parsed and validated before it is shown as usable.</p>
        </article>
      </div>
      {drafts && (
        <div className="grid-2">
          <article className="card">
            <h2>Accepted ({drafts.accepted.length})</h2>
            <ul className="plain-list">{drafts.accepted.map((item) => <li key={item.id}><code>{item.id}</code> {item.title} <span className={`sev sev-${item.severity}`}>{item.severity}</span></li>)}</ul>
          </article>
          <article className="card">
            <h2>Rejected ({drafts.rejected.length})</h2>
            <ul className="plain-list">{drafts.rejected.map((item, index) => <li key={`${item.title}-${index}`}>{item.title}<small>{item.reasons.join("; ")}</small></li>)}</ul>
            <small>Drafter {drafts.drafter} · excerpt “{drafts.source_excerpt}”</small>
          </article>
        </div>
      )}
      {result && (
        <div className="result-card card">
          <div className="result-head">
            <span className={`verdict verdict-${result.verdict}`}>{result.verdict === "ready" ? "Ready" : "Needs work"}</span>
            <div><h2>{result.design_name}</h2><small>Recorded {new Date(result.created_at).toLocaleString()} · policy {result.policy_version}</small></div>
          </div>
          {result.findings.length > 0 && (
            <ul className="finding-list" aria-label="Findings">
              {result.findings.map((finding) => <li key={`${finding.code}-${finding.subject}`}><code>{finding.code}</code> {finding.subject}: {finding.message}</li>)}
            </ul>
          )}
          <div className="table-wrap">
            <table className="data-table" aria-label="Threat status">
              <thead><tr><th>Threat</th><th>Severity</th><th>Status</th><th>Mitigations</th></tr></thead>
              <tbody>
                {result.threat_status.map((row: ThreatStatus) => (
                  <tr key={row.threat_id}>
                    <td><code>{row.threat_id}</code> {row.title}</td>
                    <td><span className={`sev sev-${row.severity}`}>{row.severity}</span></td>
                    <td><span className={`status-pill status-${row.status}`}>{row.status}</span></td>
                    <td>{row.mitigations_claimed} / {row.mitigations_total}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted">Residual risks: {result.residual_risk_ids.join(", ") || "none"} · request <code>{result.request_id}</code></p>
        </div>
      )}
    </section>
  );
}
