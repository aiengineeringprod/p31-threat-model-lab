import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { apiFetch, ApiFailure } from "./api";
import { OWASP_OPTIONS, STRIDE_OPTIONS } from "./constants";
import { filterThreats, sortBySeverity } from "./logic";
import type { ThreatDetail, ThreatSummary } from "./types";

export default function ThreatRegister({ threats, apiKey, initialId, onSelected }: {
  threats: ThreatSummary[];
  apiKey: string | null;
  initialId: string | null;
  onSelected: (id: string) => void;
}) {
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [owasp, setOwasp] = useState("");
  const [selected, setSelected] = useState<string | null>(initialId);
  const [detail, setDetail] = useState<ThreatDetail | null>(null);
  const [error, setError] = useState("");
  const rows = sortBySeverity(filterThreats(threats, { category, severity, owasp }));

  useEffect(() => {
    if (initialId) setSelected(initialId);
  }, [initialId]);

  useEffect(() => {
    if (!selected || !apiKey) return;
    setError("");
    apiFetch<ThreatDetail>(`/api/v1/threats/${selected}`, apiKey)
      .then(setDetail)
      .catch((failure: unknown) => setError(failure instanceof ApiFailure ? failure.message : "Could not load the threat"));
  }, [selected, apiKey]);

  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / THREAT REGISTER</span>
        <h1>Threat register</h1>
        <p>{threats.length} threats with STRIDE and OWASP LLM mappings. Each mitigation names the test that verifies it.</p>
      </div>
      <div className="filter-row">
        <label htmlFor="reg-category">STRIDE
          <select id="reg-category" value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All</option>
            {STRIDE_OPTIONS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <label htmlFor="reg-severity">Severity
          <select id="reg-severity" value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All</option>
            {["critical", "high", "medium", "low"].map((level) => <option key={level} value={level}>{level}</option>)}
          </select>
        </label>
        <label htmlFor="reg-owasp">OWASP LLM
          <select id="reg-owasp" value={owasp} onChange={(event) => setOwasp(event.target.value)}>
            <option value="">All</option>
            {OWASP_OPTIONS.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
        </label>
      </div>
      <div className="register-layout">
        <div className="table-wrap">
          <table className="data-table" aria-label="Threats">
            <thead><tr><th>ID</th><th>Threat</th><th>Severity</th><th>STRIDE</th><th>OWASP</th><th>Mitigations</th></tr></thead>
            <tbody>
              {rows.map((threat) => (
                <tr key={threat.id} className={selected === threat.id ? "row-selected" : ""}>
                  <td><button className="text-button" aria-pressed={selected === threat.id}
                    onClick={() => { setSelected(threat.id); onSelected(threat.id); }}><code>{threat.id}</code></button></td>
                  <td>{threat.title}</td>
                  <td><span className={`sev sev-${threat.severity}`}>{threat.severity}</span></td>
                  <td>{threat.category}</td>
                  <td>{threat.owasp_llm.length ? threat.owasp_llm.join(", ") : <span className="muted">none</span>}</td>
                  <td>{threat.mitigation_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="muted">No threat matches these filters.</p>}
        </div>
        <aside className="card detail-panel">
          {error && <div className="error-banner" role="alert">{error}</div>}
          {!detail && !error && <p>Select a threat to see its scenario and the tests behind each mitigation.</p>}
          {detail && (
            <>
              <span className="eyebrow">{detail.id} · {detail.category}</span>
              <h2>{detail.title}</h2>
              <p className="scenario">{detail.scenario}</p>
              <p><strong>Assets</strong> {detail.assets.join(", ") || "none"} · <strong>Flows</strong> {detail.flows.join(", ") || "none"}</p>
              <h3>Mitigations</h3>
              <ul className="mitigation-list">
                {detail.mitigations.map((mitigation) => (
                  <li key={mitigation.id}>
                    <span className="icon-label"><ShieldCheck size={14} /> <code>{mitigation.id}</code></span>
                    <p>{mitigation.control}</p>
                    <code className="test-ref">{mitigation.test_ref}</code>
                  </li>
                ))}
              </ul>
            </>
          )}
        </aside>
      </div>
    </section>
  );
}
