import { useState, type KeyboardEvent } from "react";
import { ShieldAlert } from "lucide-react";
import { STRIDE_OPTIONS } from "./constants";
import { filterThreats, midpoint, threatsFor, worstSeverity } from "./logic";
import { usePrefersReducedMotion } from "./usePrefersReducedMotion";
import type { Boundary, Component, Flow, ModelView, Severity, ThreatSummary } from "./types";

type Selection = { kind: "component" | "flow" | "boundary"; id: string } | null;

const field = { component: "components", flow: "flows", boundary: "boundaries" } as const;

export default function TrustBoundaries({ model, threats, onOpenThreat }: {
  model: ModelView;
  threats: ThreatSummary[];
  onOpenThreat: (threatId: string) => void;
}) {
  const [category, setCategory] = useState("");
  const [selection, setSelection] = useState<Selection>(null);
  const reduced = usePrefersReducedMotion();
  const visible = filterThreats(threats, { category: category || undefined });
  const byId = new Map(model.components.map((component) => [component.id, component]));
  const selected = selection ? threatsFor(visible, selection.id, field[selection.kind]) : [];

  const select = (kind: NonNullable<Selection>["kind"], id: string) => setSelection({ kind, id });
  const keyed = (kind: NonNullable<Selection>["kind"], id: string) => ({
    role: "button" as const,
    tabIndex: 0,
    onClick: () => select(kind, id),
    onKeyDown: (event: KeyboardEvent<SVGGElement>) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        select(kind, id);
      }
    },
  });

  const flowEnds = (flow: Flow) => {
    const from = byId.get(flow.from);
    const to = byId.get(flow.to);
    return from && to ? { from, to } : null;
  };

  return (
    <section className="fade-in">
      <div className="section-heading">
        <span className="eyebrow">WORKSPACE / TRUST BOUNDARIES</span>
        <h1>Trust boundary diagram</h1>
        <p>Components, flows and boundaries from the model, with threats overlaid. Select a node or a flow to list its threats.</p>
      </div>
      <div className="filter-row">
        <label htmlFor="diagram-category">Overlay category
          <select id="diagram-category" value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All categories</option>
            {STRIDE_OPTIONS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <span className="muted">{visible.length} of {threats.length} threats overlaid</span>
      </div>
      <div className="diagram-layout">
        <figure className={`card diagram-card ${reduced ? "" : "animate"}`} aria-label="Data-flow diagram with trust boundaries">
          <svg viewBox="0 0 1000 620" role="img" aria-labelledby="dfd-title" className="dfd">
            <title id="dfd-title">Reference agentic system: components in trust boundaries, with threat counts overlaid</title>
            <defs>
              <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M0 0 L10 5 L0 10 z" className="arrow-head" />
              </marker>
            </defs>
            {model.boundaries.map((boundary: Boundary) => {
              const zone = boundary.zone;
              const count = threatsFor(visible, boundary.id, "boundaries").length;
              const worst = worstSeverity(threatsFor(visible, boundary.id, "boundaries"));
              return (
                <g key={boundary.id} className={`zone zone-${boundary.trust} ${selection?.id === boundary.id ? "is-selected" : ""}`} {...keyed("boundary", boundary.id)} aria-label={`${boundary.id} ${boundary.name}: ${count} threats`}>
                  <rect x={zone.x} y={zone.y} width={zone.w} height={zone.h} rx={14} />
                  <text x={zone.x + 12} y={zone.y + 20} className="zone-label">{boundary.id}</text>
                  <text x={zone.x + 12} y={zone.y + 37} className="zone-name">{boundary.name.length > 26 ? `${boundary.name.slice(0, 25)}…` : boundary.name}</text>
                  {count > 0 && <Badge x={zone.x + zone.w - 18} y={zone.y + zone.h - 18} count={count} severity={worst} />}
                </g>
              );
            })}
            {model.flows.map((flow) => {
              const ends = flowEnds(flow);
              if (!ends) return null;
              const count = threatsFor(visible, flow.id, "flows").length;
              const worst = worstSeverity(threatsFor(visible, flow.id, "flows"));
              const mid = midpoint(ends.from.x, ends.from.y, ends.to.x, ends.to.y);
              return (
                <g key={flow.id} className={`flow ${selection?.id === flow.id ? "is-selected" : ""}`} {...keyed("flow", flow.id)} aria-label={`${flow.id}: ${flow.label}, ${count} threats`}>
                  <line x1={ends.from.x} y1={ends.from.y} x2={ends.to.x} y2={ends.to.y} className="flow-line" markerEnd="url(#arrow)" />
                  <line x1={ends.from.x} y1={ends.from.y} x2={ends.to.x} y2={ends.to.y} className="flow-live" aria-hidden="true" />
                  <rect x={mid.x - 16} y={mid.y - 9} width={32} height={18} rx={9} className="flow-tag" />
                  <text x={mid.x} y={mid.y + 4} textAnchor="middle" className="flow-id">{flow.id}</text>
                  {count > 0 && <Badge x={mid.x + 22} y={mid.y - 12} count={count} severity={worst} />}
                </g>
              );
            })}
            {model.components.map((component: Component) => {
              const list = threatsFor(visible, component.id, "components");
              const worst = worstSeverity(list);
              return (
                <g key={component.id} className={`node node-${component.kind} ${selection?.id === component.id ? "is-selected" : ""}`} {...keyed("component", component.id)} aria-label={`${component.id} ${component.name}: ${list.length} threats`}>
                  <rect x={component.x - 80} y={component.y - 23} width={160} height={46} rx={10} />
                  <text x={component.x} y={component.y - 2} textAnchor="middle" className="node-id">{component.id}</text>
                  <text x={component.x} y={component.y + 13} textAnchor="middle" className="node-name">{component.name.length > 24 ? `${component.name.slice(0, 23)}…` : component.name}</text>
                  {list.length > 0 && <Badge x={component.x + 80} y={component.y - 23} count={list.length} severity={worst} />}
                </g>
              );
            })}
          </svg>
          <figcaption>Badges show the number of threats for each node, coloured by the worst severity. Dashed zones are trust boundaries.</figcaption>
        </figure>
        <aside className="card detail-panel" aria-live="polite">
          {!selection && (<>
            <h2>Select a node</h2>
            <p>Choose a component, a flow or a boundary to list the threats that name it. Each threat opens in the register.</p>
            <p className="muted">{model.threat_count} threats in the model, {model.flows.length} flows, {model.components.length} components.</p>
          </>)}
          {selection && (<>
            <span className="eyebrow">{selection.kind.toUpperCase()} {selection.id}</span>
            <h2>{nameOf(model, selection)}</h2>
            {selected.length === 0 && <p>No threats in the current overlay.</p>}
            <ul className="threat-list">
              {selected.map((threat) => (
                <li key={threat.id}>
                  <button className="text-button" onClick={() => onOpenThreat(threat.id)}>
                    <ShieldAlert size={14} /> {threat.id} {threat.title}
                  </button>
                  <span className={`sev sev-${threat.severity}`}>{threat.severity}</span>
                </li>
              ))}
            </ul>
          </>)}
        </aside>
      </div>
    </section>
  );
}

function nameOf(model: ModelView, selection: NonNullable<Selection>): string {
  if (selection.kind === "component") return model.components.find((c) => c.id === selection.id)?.name ?? selection.id;
  if (selection.kind === "boundary") return model.boundaries.find((b) => b.id === selection.id)?.name ?? selection.id;
  const flow = model.flows.find((f) => f.id === selection.id);
  return flow ? flow.label : selection.id;
}

function Badge({ x, y, count, severity }: { x: number; y: number; count: number; severity: Severity | null }) {
  return (
    <g className={`badge sev-${severity ?? "low"}`} aria-hidden="true">
      <circle cx={x} cy={y} r={13} />
      <text x={x} y={y + 4} textAnchor="middle">{count}</text>
    </g>
  );
}
