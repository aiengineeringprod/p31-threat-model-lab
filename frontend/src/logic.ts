import type { Severity, Status, ThreatSummary } from "./types";

export const severityOrder: Severity[] = ["critical", "high", "medium", "low"];

/** Higher is more severe. Unknown values rank lowest so they never hide a real risk. */
export function severityRank(severity: string): number {
  const index = severityOrder.indexOf(severity as Severity);
  return index === -1 ? 0 : severityOrder.length - index;
}

export function sortBySeverity<T extends { severity: string; id: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.id.localeCompare(b.id));
}

export interface ThreatFilter { category?: string; severity?: string; owasp?: string }

export function filterThreats(threats: ThreatSummary[], filter: ThreatFilter): ThreatSummary[] {
  return threats.filter(
    (threat) =>
      (!filter.category || threat.category === filter.category) &&
      (!filter.severity || threat.severity === filter.severity) &&
      (!filter.owasp || threat.owasp_llm.includes(filter.owasp)),
  );
}

/** Threats that name a diagram node (component, boundary or flow) in the given field. */
export function threatsFor(threats: ThreatSummary[], id: string, field: "components" | "boundaries" | "flows"): ThreatSummary[] {
  return sortBySeverity(threats.filter((threat) => (threat[field] ?? []).includes(id)));
}

/** The worst severity among a set of threats, or null when the set is empty. */
export function worstSeverity(threats: ThreatSummary[]): Severity | null {
  if (threats.length === 0) return null;
  return sortBySeverity(threats)[0].severity;
}

export function coverageRatio(claimed: number, total: number): number {
  if (total <= 0) return 0;
  return Math.min(1, Math.max(0, claimed / total));
}

export function statusTone(status: Status): "ok" | "partial" | "open" {
  return status === "covered" ? "ok" : status === "partial" ? "partial" : "open";
}

/** A short label drawn at the midpoint of a flow. Keeps the SVG readable at the default size. */
export function midpoint(ax: number, ay: number, bx: number, by: number): { x: number; y: number } {
  return { x: Math.round((ax + bx) / 2), y: Math.round((ay + by) / 2) };
}
