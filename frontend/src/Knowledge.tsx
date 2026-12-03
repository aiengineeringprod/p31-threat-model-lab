import { useEffect, useState } from "react";
import { ArrowRight, BookOpen, Code2, Layers, Network, ShieldCheck } from "lucide-react";
import { apiFetch, ApiFailure } from "./api";
import { OWASP_OPTIONS, STRIDE_OPTIONS } from "./constants";
import { glossary, tools } from "./knowledge-data";

export const sourceModules = [
  "config", "contracts", "policy", "redaction", "taxonomy", "schema", "loader", "validator", "coverage",
  "assessment", "drafter", "service", "store", "main",
] as const;

const moduleCaptions: Record<string, string> = {
  config: "Settings from the environment. It names env vars and defaults, and never holds a secret value.",
  contracts: "Pydantic request and response models. Requests forbid extra fields, so tenant and role claims are refused.",
  policy: "Roles, the deny-by-default action table, the tool registry and the gate that ignores model claims.",
  redaction: "Removes secret-named fields and replaces free text with a digest before anything is audited or logged.",
  taxonomy: "The STRIDE and OWASP LLM Top 10 identifiers that the model and the coverage view share.",
  schema: "Records loaded from the model files. Lenient on values so the validator can report a bad one.",
  loader: "Reads the versioned YAML files and computes the SHA-256 digest over all of them.",
  validator: "The rules. Errors make the model invalid; test references must resolve to real functions.",
  coverage: "Counts threats and mitigations per STRIDE category and per OWASP LLM id, and lists known gaps.",
  assessment: "Pure and deterministic. Marks each threat covered, partial or open, and flags excessive agency.",
  drafter: "Fixture and Azure drafters, a single deadline per model call, bounded retries, and proposal review.",
  service: "Use cases: idempotency, the assessment, persistence with an unknown-outcome rule, and drafting.",
  store: "Tenant-scoped SQL. An assessment, its idempotency record and its audit event commit in one transaction.",
  main: "Routes, the role dependency, the error envelope and the operations endpoints.",
};

/** Six STRIDE categories as hexagon cells, with the question each one asks. */
export function StrideInfographic() {
  return (
    <figure className="card infographic" aria-label="The six STRIDE categories">
      <div className="stride-grid">
        {STRIDE_OPTIONS.map(([id, name], index) => (
          <div className="stride-cell" key={id} style={{ animationDelay: `${index * 120}ms` }}>
            <span className="stride-letter">{name[0]}</span>
            <strong>{name}</strong>
            <small>one threat file per category</small>
          </div>
        ))}
      </div>
      <figcaption>Each category is a file in the model. A category with no threat is a coverage error.</figcaption>
    </figure>
  );
}

/** The validation pipeline as an animated SVG. Each stage can stop the report. */
export function PipelineInfographic() {
  const stages = ["Model files", "Validator", "Coverage", "Assessment", "Audit"];
  return (
    <figure className="card infographic" aria-label="From model files to an audited verdict">
      <svg viewBox="0 0 940 170" role="img" aria-labelledby="pipeline-title" className="pipeline">
        <title id="pipeline-title">Model files pass the validator, then coverage, then an assessment, which is written to the audit trail.</title>
        <path className="pipeline-track" d="M90 85 H850" />
        <path className="pipeline-pulse" d="M90 85 H850" />
        {stages.map((label, index) => {
          const x = 90 + index * 190;
          return (
            <g key={label}>
              <rect x={x - 66} y={60} width={132} height={50} rx={11} className="pipeline-node" />
              <text x={x} y={90} textAnchor="middle" className="svg-label">{label}</text>
            </g>
          );
        })}
        <text x={470} y={150} textAnchor="middle" className="svg-caption">a validator error stops the report; an open high-risk threat keeps a design at needs work</text>
      </svg>
      <figcaption>The loop runs on every request, so the report always describes the files on disk.</figcaption>
    </figure>
  );
}

export function OwaspStrip() {
  return (
    <div className="owasp-strip" aria-label="OWASP LLM Top 10 identifiers">
      {OWASP_OPTIONS.map((id) => <span key={id} className="owasp-chip">{id}</span>)}
    </div>
  );
}

export default function Knowledge({ page, module, setModule, apiKey }: {
  page: string; module: string; setModule: (module: string) => void; apiKey: string | null;
}) {
  const [source, setSource] = useState("");
  const [sourcePath, setSourcePath] = useState("");
  const [sourceError, setSourceError] = useState("");

  useEffect(() => {
    if (page !== "Code Explained") return;
    setSourceError("");
    apiFetch<{ source: string; path: string }>(`/api/v1/code/${module}`, apiKey)
      .then((body) => { setSource(body.source); setSourcePath(body.path); })
      .catch((failure: unknown) => setSourceError(failure instanceof ApiFailure ? failure.message : "Could not load source"));
  }, [page, module, apiKey]);

  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">KNOWLEDGE BASE / P31</span>
        <h1>{page}</h1>
        <p>How a defensive threat model is built, validated and checked against a design for an agentic system.</p>
      </div>
      {page === "About this Project" && <>
        <article className="hero knowledge-hero">
          <div>
            <span className="pill">CHAPTER 23 / THREAT MODELLING</span>
            <h2>Model first.<br />Validate every claim.<br />Show the gaps.</h2>
            <p>A threat model for an agentic system is a set of files: assets, trust boundaries, data flows, threats, mitigations and residual risks. This lab validates the files, shows coverage against STRIDE and the OWASP LLM Top 10, and assesses a design against the model. It is defensive: the attacks appear as scenarios with mitigations, never as tools.</p>
          </div>
          <ShieldCheck size={100} strokeWidth={1} aria-hidden="true" />
        </article>
        <PipelineInfographic />
        <div className="knowledge-grid">
          <StrideInfographic />
          <figure className="card infographic"><h2>OWASP LLM Top 10 (2025)</h2><OwaspStrip />
            <figcaption>Each threat maps to zero or more ids. Ids with no threat are listed as known gaps on the coverage page.</figcaption></figure>
        </div>
        <div className="knowledge-grid">
          <article className="card"><Network className="teal" /><h2>Trust boundaries</h2><p>Lines where trust changes. Every crossing in the diagram is a place a control must hold.</p></article>
          <article className="card"><Layers className="teal" /><h2>Test-backed mitigations</h2><p>A claimed control needs a named test. The validator confirms the function exists.</p></article>
          <article className="card"><ArrowRight className="teal" /><h2>Assess, do not trust</h2><p>A design is marked ready only when no finding is open. Drafts are proposals until they pass review.</p></article>
          <article className="card"><BookOpen className="teal" /><h2>What is not claimed</h2><p>This is a fixture deployment. Live Azure OpenAI is not verified here, and the model is not a certification.</p></article>
        </div>
      </>}
      {page === "Term Glossary" && <div className="glossary-grid">{glossary.map(([term, definition], index) =>
        <article className="card" key={term}><span className="term-number">{String(index + 1).padStart(2, "0")}</span>
          <h2>{term}</h2><p>{definition}</p></article>)}</div>}
      {page === "Tools & Frameworks" && <div className="tools-grid">{tools.map(([name, description, tag]) =>
        <article className="card tool-card" key={name}><span className="tag">{tag}</span><Layers size={24} className="teal" />
          <h2>{name}</h2><p>{description}</p></article>)}</div>}
      {page === "Code Explained" && <>
        <div className="card code-intro"><Code2 className="teal" /><div><h2>Read the code that is actually running</h2>
          <p>These are allowlisted backend modules, read from the API. Keys and environment values are never exposed.</p></div></div>
        <div className="tabs" role="tablist" aria-label="Source modules">{sourceModules.map((name) =>
          <button key={name} role="tab" aria-selected={module === name} className={module === name ? "selected" : ""} onClick={() => setModule(name)}>{name}.py</button>)}</div>
        <div className="code-caption">{moduleCaptions[module]} <small>{sourcePath}</small></div>
        {sourceError && <div className="error-banner" role="alert">{sourceError}</div>}
        <pre className="source-code"><code>{source || "Loading source..."}</code></pre>
      </>}
    </section>
  );
}
