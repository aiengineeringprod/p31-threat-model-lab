import type { CoverageView, ValidationView } from "./types";
import { OWASP_OPTIONS } from "./constants";

export default function Coverage({ coverage, validation }: { coverage: CoverageView; validation: ValidationView | null }) {
  const max = Math.max(1, ...coverage.stride.map((row) => row.threats));
  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / COVERAGE</span>
        <h1>Coverage</h1>
        <p>How many threats and mitigations the model holds for each STRIDE category and each OWASP LLM id. Gaps are shown, not hidden.</p>
      </div>
      <div className="stat-grid">
        <article className="stat-card"><span>THREATS</span><strong>{coverage.total_threats}</strong><small>in the model</small></article>
        <article className="stat-card"><span>MITIGATIONS</span><strong>{coverage.total_mitigations}</strong><small>each with a test reference</small></article>
        <article className="stat-card"><span>GAPS</span><strong>{coverage.gaps.length}</strong><small>STRIDE or OWASP ids without a threat</small></article>
        <article className="stat-card"><span>VALIDATOR</span><strong>{validation ? (validation.valid ? "Valid" : "Invalid") : "…"}</strong>
          <small>{validation ? `${validation.error_count} errors, ${validation.warning_count} warnings` : "checking"}</small></article>
      </div>
      <div className="grid-2">
        <article className="card">
          <h2>STRIDE</h2>
          {coverage.stride.map((row) => (
            <div className="bar-row" key={row.id}>
              <div className="bar-label"><strong>{row.name}</strong><small>{row.question}</small></div>
              <div className="bar-track" role="img" aria-label={`${row.name}: ${row.threats} threats, ${row.mitigations} mitigations`}>
                <div className="bar-fill" style={{ width: `${(row.threats / max) * 100}%` }} />
              </div>
              <div className="bar-count">{row.threats} · {row.mitigations}m</div>
            </div>
          ))}
        </article>
        <article className="card">
          <h2>OWASP LLM Top 10</h2>
          <div className="owasp-grid">
            {OWASP_OPTIONS.map((id) => {
              const row = coverage.owasp.find((item) => item.id === id);
              const count = row?.threat_ids.length ?? 0;
              return (
                <div key={id} className={`owasp-cell ${count === 0 ? "gap" : ""}`} aria-label={`${id} ${row?.title ?? ""}: ${count} threats`}>
                  <strong>{id}</strong>
                  <small>{row?.title}</small>
                  <span>{count === 0 ? "gap" : `${count} threat${count === 1 ? "" : "s"}`}</span>
                </div>
              );
            })}
          </div>
          <h3>Known gaps</h3>
          {coverage.gaps.length === 0 ? <p>No gaps.</p> : (
            <ul className="plain-list">{coverage.gaps.map((gap) => <li key={gap}>{gap}</li>)}</ul>
          )}
        </article>
      </div>
    </section>
  );
}
