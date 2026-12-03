import type { ValidationView } from "./types";

export default function Validator({ validation }: { validation: ValidationView | null }) {
  if (!validation) return <section className="fade-in"><h1>Validator</h1><p>Loading the validation report…</p></section>;
  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / VALIDATOR</span>
        <h1>Model validator</h1>
        <p>Deterministic rules over the model. A mitigation's test reference must name a real test function.</p>
      </div>
      <div className="stat-grid">
        <article className="stat-card"><span>RESULT</span><strong>{validation.valid ? "Valid" : "Invalid"}</strong><small>{validation.error_count} errors</small></article>
        <article className="stat-card"><span>WARNINGS</span><strong>{validation.warning_count}</strong><small>shown, not blocking</small></article>
        <article className="stat-card"><span>TEST REFS</span><strong>{validation.test_refs_checked ? "Checked" : "Skipped"}</strong><small>resolved to real functions</small></article>
        <article className="stat-card"><span>MODEL</span><strong>{validation.model_version}</strong><small className="digest">sha256 {validation.digest.slice(0, 16)}…</small></article>
      </div>
      <article className="card">
        <h2>Findings</h2>
        {validation.findings.length === 0 ? <p>No findings. Every rule passed.</p> : (
          <div className="table-wrap">
            <table className="data-table" aria-label="Validator findings">
              <thead><tr><th>Severity</th><th>Code</th><th>Subject</th><th>Message</th></tr></thead>
              <tbody>
                {validation.findings.map((finding, index) => (
                  <tr key={`${finding.code}-${finding.subject}-${index}`}>
                    <td><span className={`sev ${finding.severity === "error" ? "sev-critical" : "sev-medium"}`}>{finding.severity}</span></td>
                    <td><code>{finding.code}</code></td>
                    <td><code>{finding.subject}</code></td>
                    <td>{finding.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </section>
  );
}
