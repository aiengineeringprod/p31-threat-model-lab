import { useCallback, useEffect, useState } from "react";
import {
  Activity, BookOpen, Braces, CircleHelp, Code2, FileCheck2, FlaskConical, Gauge, Info, Layers, ListChecks, Network, ShieldCheck, Target, X,
} from "lucide-react";
import { apiFetch, ApiFailure } from "./api";
import Audit from "./Audit";
import AssessDesign from "./AssessDesign";
import ApiExplorer from "./ApiExplorer";
import Coverage from "./Coverage";
import Knowledge from "./Knowledge";
import Quiz from "./Quiz";
import BookLink from "./BookLink";
import ThreatRegister from "./ThreatRegister";
import TrustBoundaries from "./TrustBoundaries";
import Validator from "./Validator";
import type { CoverageView, DesignSummary, Identity, ModelView, Session, ThreatSummary, ValidationView } from "./types";

const workspacePages = ["Trust Boundaries", "Threat Register", "Coverage", "Assess Design", "Validator", "Audit"];
const knowledgePages = ["About this Project", "From the Book", "Code Explained", "Tools & Frameworks", "Term Glossary", "API Explorer"];
const pageIcons: Record<string, typeof Info> = {
  "Trust Boundaries": Network, "Threat Register": Target, Coverage: Gauge, "Assess Design": FlaskConical,
  Validator: FileCheck2, Audit: Activity, "About this Project": Info, "Code Explained": Code2,
  "Tools & Frameworks": Layers, "Term Glossary": BookOpen, "API Explorer": Braces, "Check My Understanding": CircleHelp,
};

export default function App() {
  const [page, setPage] = useState("Trust Boundaries");
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [session, setSession] = useState<Session | null>(null);
  const [model, setModel] = useState<ModelView | null>(null);
  const [threats, setThreats] = useState<ThreatSummary[]>([]);
  const [coverage, setCoverage] = useState<CoverageView | null>(null);
  const [validation, setValidation] = useState<ValidationView | null>(null);
  const [designs, setDesigns] = useState<DesignSummary[]>([]);
  const [focusThreat, setFocusThreat] = useState<string | null>(null);
  const [codeModule, setCodeModule] = useState("config");
  const [auditVersion, setAuditVersion] = useState(0);
  const [error, setError] = useState("");

  const signIn = useCallback(async (identityId: string) => {
    setError("");
    try {
      const body = await apiFetch<{ api_key: string; tenant_id: string; caller_id: string; role: string }>(
        "/api/v1/fixtures/sessions", null, { method: "POST", body: JSON.stringify({ identity_id: identityId }) },
      );
      setSession({ apiKey: body.api_key, tenantId: body.tenant_id, callerId: body.caller_id, role: body.role });
    } catch (failure) {
      setError(failure instanceof ApiFailure ? failure.message : "Could not sign in to the lab");
    }
  }, []);

  useEffect(() => {
    apiFetch<Identity[]>("/api/v1/fixtures/identities", null)
      .then((list) => { setIdentities(list); void signIn("analyst-acme"); })
      .catch((failure: unknown) => setError(failure instanceof ApiFailure ? failure.message : "The API is not reachable"));
  }, [signIn]);

  useEffect(() => {
    if (!session) return;
    const key = session.apiKey;
    Promise.all([
      apiFetch<ModelView>("/api/v1/model", key),
      apiFetch<ThreatSummary[]>("/api/v1/threats", key),
      apiFetch<CoverageView>("/api/v1/coverage", key),
      apiFetch<ValidationView>("/api/v1/validation", key),
      apiFetch<DesignSummary[]>("/api/v1/designs", key),
    ])
      .then(([m, t, c, v, d]) => { setModel(m); setThreats(t); setCoverage(c); setValidation(v); setDesigns(d); })
      .catch((failure: unknown) => setError(failure instanceof ApiFailure ? `${failure.code}: ${failure.message}` : "Could not load the model"));
  }, [session]);

  const openThreat = (id: string) => { setFocusThreat(id); setPage("Threat Register"); };

  const nav = (label: string, sub = false) => {
    const Icon = pageIcons[label] ?? Info;
    return (
      <button key={label} className={`nav-item ${page === label ? "active" : ""} ${sub ? "sub" : ""}`}
        aria-current={page === label ? "page" : undefined} onClick={() => setPage(label)}>
        <Icon size={17} /><span>{label}</span>{page === label && <span className="nav-indicator" />}
      </button>
    );
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-icon"><ShieldCheck size={23} /></div><div>AGENT<span>ENGINEERING LABS</span></div></div>
        <div className="project-switch"><span className="project-icon">31</span><div>Threat Model Lab<small>Volume 05 / Project 31</small></div></div>
        <nav aria-label="Main navigation">
          <span className="nav-label">WORKSPACE</span>
          {workspacePages.map((label) => nav(label))}
          <span className="nav-label knowledge-label"><BookOpen size={13} /> KNOWLEDGE BASE</span>
          {knowledgePages.map((label) => nav(label, true))}
        </nav>
        <div className="sidebar-bottom">
          {nav("Check My Understanding")}
          <div className="environment">
            <span className={`connection-dot ${session ? "online" : ""}`} />
            <div className="identity-switch">
              <label htmlFor="identity-select">Fixture identity</label>
              <select id="identity-select" value={session ? identities.find((i) => i.role === session.role && i.tenant_id === session.tenantId)?.id ?? "" : ""}
                onChange={(event) => void signIn(event.target.value)} aria-label="Fixture identity">
                <option value="" disabled>Choose</option>
                {identities.map((identity) => <option key={identity.id} value={identity.id}>{identity.label}</option>)}
              </select>
              <small>{session ? `${session.role} · tenant ${session.tenantId}` : "Not signed in"}</small>
            </div>
            {session && <button className="icon-button" aria-label="Sign out" onClick={() => setSession(null)}><X size={15} /></button>}
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div>Projects / <span>P31</span> / <strong>{page}</strong></div>
          <span className="top-label"><ListChecks size={14} /> Deny by default · fixture mode</span>
        </header>
        <main>
          {error && <div className="error-banner" role="alert">{error}<button aria-label="Dismiss error" onClick={() => setError("")}><X size={16} /></button></div>}
          {page === "Trust Boundaries" && model && <TrustBoundaries model={model} threats={threats} onOpenThreat={openThreat} />}
          {page === "Threat Register" && <ThreatRegister threats={threats} apiKey={session?.apiKey ?? null} initialId={focusThreat}
            onSelected={setFocusThreat} />}
          {page === "Coverage" && coverage && <Coverage coverage={coverage} validation={validation} />}
          {page === "Assess Design" && session && <AssessDesign apiKey={session.apiKey} role={session.role} designs={designs}
            onRecorded={() => setAuditVersion((v) => v + 1)} />}
          {page === "Validator" && <Validator validation={validation} />}
          {page === "Audit" && session && <Audit apiKey={session.apiKey} role={session.role} version={auditVersion} />}
          {["About this Project", "Term Glossary", "Tools & Frameworks", "Code Explained"].includes(page) && (
            <Knowledge page={page} module={codeModule} setModule={setCodeModule} apiKey={session?.apiKey ?? null} />
          )}
          {page === "API Explorer" && <ApiExplorer />}
          {page === "From the Book" && <BookLink />}
        {page === "Check My Understanding" && <Quiz />}
        </main>
      </div>
    </div>
  );
}
