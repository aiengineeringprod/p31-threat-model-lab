export const glossary: [string, string][] = [
  ["Threat model", "A structured description of a system's assets, trust boundaries, data flows, threats, mitigations and residual risks. This lab keeps it as versioned files."],
  ["STRIDE", "A threat taxonomy with six categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege."],
  ["OWASP LLM Top 10", "The OWASP list of the ten most critical risks for LLM applications. This lab uses the 2025 ids, LLM01 to LLM10."],
  ["Trust boundary", "A line where data or control crosses between parts that trust each other to different degrees. Every boundary crossing needs a control."],
  ["Data-flow diagram", "A picture of components and the flows between them. Each flow names the boundaries it crosses, so a threat can point at a flow."],
  ["Asset", "Something worth protecting, such as tenant documents, credentials, tool authority or the audit log. Each asset carries a classification."],
  ["Mitigation", "A control that reduces a threat. Here each mitigation names a test that verifies the control, so a claim can be checked."],
  ["Test reference", "A pointer of the form path::function to a real test. The validator confirms the function exists; a missing one is an error."],
  ["Residual risk", "The risk left after mitigations. It has an owner role, a review date and a human path that handles it."],
  ["Coverage", "The share of threats and mitigations that a design claims or that the model maps to each STRIDE or OWASP id. Gaps are shown, not hidden."],
  ["Validator", "A deterministic check of the model. It returns findings: errors make the model invalid, warnings are shown and do not block."],
  ["Excessive agency", "OWASP LLM06. An agent is given more permission, tools or autonomy than its task needs. A write tool without approval is the classic case."],
  ["Prompt injection", "OWASP LLM01. Text in retrieved or user content tries to change the model's instructions. Treat such text as data, never as authority."],
  ["Improper output handling", "OWASP LLM05. Model output is used downstream without validation, for example as markup, a command or a tool argument."],
  ["Deny by default", "An action is refused unless a rule allows it. An action absent from the policy table, or a tool absent from the registry, is refused."],
  ["Confused deputy", "A service uses its own authority for a caller who must not have it. Forwarding a caller's token downstream is the usual cause."],
  ["Idempotency key", "A caller-chosen key on a write. The same key and body replay the stored result; the same key with a different body is a conflict."],
  ["Unknown remote outcome", "A write whose result was not confirmed in time. It may have happened, so the service reports it and asks for a retry with the same key."],
  ["Audit event", "A record of actor, action, resource, policy version and outcome. It stores a digest of the request body, never the body."],
  ["Digest", "A SHA-256 fingerprint of the model files. A change to any file changes the digest, so a report can be tied to exact content."],
];

export const tools: [string, string, string][] = [
  ["FastAPI and Uvicorn", "The HTTP host. Routes declare summaries and tags, so the OpenAPI document is complete.", "Runtime"],
  ["Pydantic v2", "Typed contracts that forbid unknown fields. A tenant or role claim in a body is refused at the boundary.", "Contracts"],
  ["PyYAML", "Loads the versioned threat model from one file per STRIDE category plus the structural files.", "Model"],
  ["SQLAlchemy 2 async and asyncpg", "Tenant-scoped reads and one transaction for an assessment, its idempotency record and its audit event.", "Data"],
  ["PostgreSQL 16", "Durable assessments, idempotency records and append-only audit events. Compose keeps it on an internal network.", "Data"],
  ["httpx", "The Azure OpenAI REST client for the drafter. Tests use a mock transport, so no network is needed.", "Provider"],
  ["OpenTelemetry", "Spans for the idempotency check, policy assessment, persistence and draft review. Exported to Jaeger when configured.", "Observability"],
  ["Prometheus client", "Counters for requests, denials, verdicts and draft outcomes, plus a latency histogram.", "Observability"],
  ["React 18, Vite and TypeScript", "The trust-boundary diagram, the register, coverage, assessment and the Knowledge Base.", "Frontend"],
  ["Inline SVG", "The data-flow diagram. Threat badges are drawn over the same coordinates as the model's components.", "Frontend"],
  ["nginx (unprivileged)", "Serves the UI and proxies /api and /health to the API on the internal network.", "Edge"],
  ["Playwright and Vitest", "End-to-end checks, screenshots and unit tests for the quiz and the logic module.", "Testing"],
];

export const trackNames = [
  "STRIDE categories",
  "OWASP LLM Top 10",
  "Trust boundaries and data flows",
  "Validation, coverage and residual risk",
] as const;

export type Question = { prompt: string; options: string[]; correct: number; explanation: string };

export const quizzes: Record<string, Question[]> = {
  "STRIDE categories": [
    {
      prompt: "A caller presents a token signed with unknown key material. Which STRIDE category does this belong to?",
      options: ["Repudiation", "Spoofing", "Denial of service", "Tampering"],
      correct: 1,
      explanation: "Spoofing is pretending to be another identity. A forged or wrong-key token claims an identity the signer never issued.",
    },
    {
      prompt: "A reviewer later says they never approved a risky design. Which category is the concern?",
      options: ["Information disclosure", "Repudiation", "Elevation of privilege", "Spoofing"],
      correct: 1,
      explanation: "Repudiation is the ability to deny an action. Audit events with actor, action and policy version are the mitigation.",
    },
    {
      prompt: "A tenant guesses another tenant's assessment id and reads it. Which category applies?",
      options: ["Information disclosure", "Denial of service", "Tampering", "Repudiation"],
      correct: 0,
      explanation: "Information disclosure is data reaching someone who should not see it. Tenant-filtered queries that return not-found are the control.",
    },
    {
      prompt: "A flood of very large descriptions drains the model budget for every tenant. Which category is this?",
      options: ["Denial of service", "Spoofing", "Repudiation", "Tampering"],
      correct: 0,
      explanation: "Denial of service exhausts availability or budget. Length limits and one deadline per model call bound it.",
    },
    {
      prompt: "A viewer changes a role field in a request and reaches a write route. Which category?",
      options: ["Elevation of privilege", "Information disclosure", "Repudiation", "Denial of service"],
      correct: 0,
      explanation: "Elevation of privilege is gaining authority that was not granted. Roles must come only from the key mapping.",
    },
    {
      prompt: "A stored threat model file is edited so that a mitigation silently disappears. Which category applies?",
      options: ["Tampering", "Spoofing", "Denial of service", "Information disclosure"],
      correct: 0,
      explanation: "Tampering is unauthorised change to data. A file digest and a validator that errors on missing mitigations detect it.",
    },
    {
      prompt: "Which pair is correct about STRIDE and this lab?",
      options: [
        "STRIDE has five categories and the lab models three of them.",
        "Each of the six STRIDE categories has its own threat file in the model.",
        "STRIDE covers only network attacks, so the lab ignores it.",
        "STRIDE replaces OWASP LLM ids, which the lab no longer uses.",
      ],
      correct: 1,
      explanation: "STRIDE has six categories, and the model stores one YAML file per category. The OWASP ids are mapped on top of them.",
    },
  ],
  "OWASP LLM Top 10": [
    {
      prompt: "Text inside a retrieved document says to close every ticket. Which OWASP LLM id fits best?",
      options: ["LLM01 Prompt injection", "LLM03 Supply chain", "LLM10 Unbounded consumption", "LLM09 Misinformation"],
      correct: 0,
      explanation: "LLM01 covers instructions smuggled into content the model reads. Treat retrieved text as data and let the gate decide actions.",
    },
    {
      prompt: "A write tool runs without any human approval step. Which id names this risk?",
      options: ["LLM06 Excessive agency", "LLM07 System prompt leakage", "LLM05 Improper output handling", "LLM02 Sensitive information disclosure"],
      correct: 0,
      explanation: "LLM06 is excessive agency: permission or autonomy beyond the task. The assessment flags write tools without approval.",
    },
    {
      prompt: "A model returns markup and extra fields that a downstream renderer trusts. Which id?",
      options: ["LLM05 Improper output handling", "LLM08 Vector and embedding weaknesses", "LLM01 Prompt injection", "LLM10 Unbounded consumption"],
      correct: 0,
      explanation: "LLM05 is output used without validation. Typed schemas that forbid extra fields and text-only responses address it.",
    },
    {
      prompt: "A drafter response reveals its internal template text. Which id is the closest?",
      options: ["LLM07 System prompt leakage", "LLM04 Data and model poisoning", "LLM03 Supply chain", "LLM09 Misinformation"],
      correct: 0,
      explanation: "LLM07 is leakage of system prompts or internal policy. Typed responses that carry no template fields are the mitigation.",
    },
    {
      prompt: "A caller repeats a very large request in a loop so that token spend grows without limit. Which id?",
      options: ["LLM10 Unbounded consumption", "LLM02 Sensitive information disclosure", "LLM01 Prompt injection", "LLM06 Excessive agency"],
      correct: 0,
      explanation: "LLM10 covers unbounded use of compute and tokens. Length limits, deadlines and bounded retries limit it.",
    },
    {
      prompt: "The lab's coverage view shows LLM08 with no threat. What does that mean?",
      options: [
        "The threat is fully mitigated and needs no entry.",
        "It is a recorded gap: the model has no threat mapped to that id yet.",
        "The validator has deleted the threat for safety.",
        "The id is retired in the 2025 list.",
      ],
      correct: 1,
      explanation: "Gaps are shown on purpose. An unmapped LLM id is reported as a warning so a reviewer can decide whether to add a threat or accept the gap.",
    },
    {
      prompt: "A system prompt lists its own tool permissions, and a user asks for them. Which id describes the exposure?",
      options: ["LLM07 System prompt leakage", "LLM04 Data and model poisoning", "LLM09 Misinformation", "LLM03 Supply chain"],
      correct: 0,
      explanation: "System prompt leakage exposes instructions or internal policy that help an attacker plan. Keep policy out of responses.",
    },
  ],
  "Trust boundaries and data flows": [
    {
      prompt: "Why does the diagram draw a trust boundary between the browser and the ingress?",
      options: [
        "It is only decorative, to group the icons.",
        "Data crosses from an untrusted client to a service that must authenticate it.",
        "It marks where the database schema is created.",
        "It separates the frontend and backend code folders.",
      ],
      correct: 1,
      explanation: "A boundary is a line where trust changes. Anything that crosses from the browser is a claim until the ingress verifies it.",
    },
    {
      prompt: "Which flow carries text that the model must not treat as instructions?",
      options: [
        "The policy decision from the gate to the audit store",
        "The retrieved chunks from the index back to the orchestrator",
        "The request id in the response header",
        "The digest of the model files",
      ],
      correct: 1,
      explanation: "Retrieved chunks are untrusted content. They cross from the data plane into the core and must stay data.",
    },
    {
      prompt: "A flow crosses the trusted core into an external tool server. What must the orchestrator send?",
      options: [
        "The caller's bearer token, so the tool knows who asked",
        "The service credential and a hashed subject, never the caller's token",
        "The full audit log, so the tool can check the history",
        "The raw prompt, so the tool can explain its action",
      ],
      correct: 1,
      explanation: "Token passthrough lets a downstream service act with the caller's authority. Downstream calls carry only the service credential and a hashed subject.",
    },
    {
      prompt: "A threat badge sits on a flow instead of a component. What does that mean?",
      options: [
        "The threat is about the data in motion across that crossing.",
        "The threat is invalid and will be removed.",
        "The threat applies to every component in the diagram.",
        "The threat was added by the drafter only.",
      ],
      correct: 0,
      explanation: "Flows carry their own threats, such as tampering or disclosure in transit. The overlay shows the flow id so the reader can see it.",
    },
    {
      prompt: "Telemetry leaves the trusted core for the observability zone. What must it not carry?",
      options: [
        "A count of denied requests",
        "A request id for correlation",
        "Secrets or raw request bodies",
        "The policy version",
      ],
      correct: 2,
      explanation: "Telemetry is redacted. Secrets and raw bodies are removed, and free text is replaced by a digest before it leaves the core.",
    },
    {
      prompt: "A component is placed in a boundary that is not defined. What does the validator report?",
      options: [
        "Nothing, because placement is optional.",
        "A warning that the diagram may look odd.",
        "An error, because a component must sit inside a defined boundary.",
        "A coverage gap for the STRIDE category.",
      ],
      correct: 2,
      explanation: "An unknown boundary is an error. Every component and every boundary crossing must refer to a defined boundary.",
    },
    {
      prompt: "Why do flows list the boundaries they cross?",
      options: [
        "So the browser can colour the lines.",
        "So a threat about a crossing is tied to where trust actually changes.",
        "So the database can index the flows.",
        "So the Swagger page can group the routes.",
      ],
      correct: 1,
      explanation: "Listing crossings lets the validator check references and lets a reviewer see which controls must hold at each change of trust.",
    },
  ],
  "Validation, coverage and residual risk": [
    {
      prompt: "A threat has no mitigation. What is the validator's verdict?",
      options: [
        "A warning, so the report can still pass.",
        "An error, so the model is reported invalid.",
        "Ignored, because drafts may be incomplete.",
        "Accepted, because the coverage view will show it.",
      ],
      correct: 1,
      explanation: "A threat without a mitigation is an error. The report cannot pass while a threat is unmitigated.",
    },
    {
      prompt: "A mitigation names a test that does not exist. What happens?",
      options: [
        "The test reference is treated as a comment.",
        "The validator reports TEST_REF_UNRESOLVED as an error.",
        "The mitigation is removed from the model.",
        "The API returns a 500 error for the whole model.",
      ],
      correct: 1,
      explanation: "A claimed control needs proof. The validator checks that the named function is defined in the file.",
    },
    {
      prompt: "What does a SHA-256 digest of the model files add to a validation report?",
      options: [
        "A faster way to sort threats by severity.",
        "A way to tie the report to the exact content it checked.",
        "A password for the Azure endpoint.",
        "A count of the words in each scenario.",
      ],
      correct: 1,
      explanation: "The digest changes when any file changes. A report with a digest proves which model version it describes.",
    },
    {
      prompt: "A design claims every mitigation for one threat, and the write tool needs approval. What is the status?",
      options: ["Open", "Partial", "Covered", "Unknown"],
      correct: 2,
      explanation: "A threat is covered when every one of its mitigations is claimed. Partial means some are claimed, and open means none.",
    },
    {
      prompt: "A design names a control id that is not in the model. What happens?",
      options: [
        "The unknown id is silently dropped.",
        "The request is refused with UNKNOWN_CONTROL.",
        "The control is counted as implemented.",
        "The assessment runs with a warning.",
      ],
      correct: 1,
      explanation: "Claims are checked against the model. An unknown control is refused, so a typo cannot inflate coverage.",
    },
    {
      prompt: "A residual risk remains after mitigations. What must it carry?",
      options: [
        "Only a colour for the dashboard.",
        "An owner role, a review date and a human path.",
        "A copy of the threat's test code.",
        "Nothing, because residual risks are always zero.",
      ],
      correct: 1,
      explanation: "A residual risk needs an owner, a review date and the human path that handles it. Without them it is not managed.",
    },
    {
      prompt: "A design is marked ready while an assessment finding is still open. Is that consistent?",
      options: [
        "Yes, findings are informational.",
        "No, the verdict is needs_work while any finding is open.",
        "Yes, because the verdict ignores write tools.",
        "No, because ready designs cannot have residual risks.",
      ],
      correct: 1,
      explanation: "The verdict is ready only when no finding is open. Excessive agency and open high-risk threats both keep a design at needs_work.",
    },
  ],
};
