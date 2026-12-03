import { describe, expect, test } from "vitest";
import {
  coverageRatio,
  filterThreats,
  midpoint,
  severityRank,
  sortBySeverity,
  statusTone,
  threatsFor,
  worstSeverity,
} from "./logic";
import type { ThreatSummary } from "./types";

const threats: ThreatSummary[] = [
  { id: "T-A", title: "a", severity: "medium", category: "spoofing", owasp_llm: [], mitigation_count: 2, components: ["C2"], boundaries: ["TB2"], flows: [] },
  { id: "T-B", title: "b", severity: "critical", category: "tampering", owasp_llm: ["LLM01"], mitigation_count: 3, components: ["C3", "C2"], boundaries: ["TB3"], flows: [] },
  { id: "T-C", title: "c", severity: "high", category: "tampering", owasp_llm: ["LLM01", "LLM06"], mitigation_count: 2, components: ["C3"], boundaries: ["TB3"], flows: [] },
];

describe("severity ordering", () => {
  test("critical outranks high, medium and low, and unknown ranks lowest", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"));
    expect(severityRank("high")).toBeGreaterThan(severityRank("medium"));
    expect(severityRank("medium")).toBeGreaterThan(severityRank("low"));
    expect(severityRank("unknown")).toBe(0);
  });

  test("sorting puts the most severe first and breaks ties by id", () => {
    expect(sortBySeverity(threats).map((t) => t.id)).toEqual(["T-B", "T-C", "T-A"]);
  });
});

describe("filtering and node lookups", () => {
  test("filters combine category, severity and OWASP id", () => {
    expect(filterThreats(threats, { category: "tampering" }).map((t) => t.id)).toEqual(["T-B", "T-C"]);
    expect(filterThreats(threats, { owasp: "LLM06" }).map((t) => t.id)).toEqual(["T-C"]);
    expect(filterThreats(threats, { category: "tampering", severity: "critical" }).map((t) => t.id)).toEqual(["T-B"]);
    expect(filterThreats(threats, {})).toHaveLength(3);
  });

  test("threats for a component are sorted by severity", () => {
    expect(threatsFor(threats, "C2", "components").map((t) => t.id)).toEqual(["T-B", "T-A"]);
    expect(threatsFor(threats, "TB9", "boundaries")).toEqual([]);
  });

  test("worst severity is null for an empty set", () => {
    expect(worstSeverity([])).toBeNull();
    expect(worstSeverity(threats)).toBe("critical");
  });
});

describe("coverage arithmetic", () => {
  test("ratio is clamped and safe for an empty total", () => {
    expect(coverageRatio(0, 0)).toBe(0);
    expect(coverageRatio(3, 4)).toBe(0.75);
    expect(coverageRatio(9, 4)).toBe(1);
    expect(coverageRatio(-1, 4)).toBe(0);
  });

  test("status maps to a tone the view can colour", () => {
    expect(statusTone("covered")).toBe("ok");
    expect(statusTone("partial")).toBe("partial");
    expect(statusTone("open")).toBe("open");
  });

  test("a flow label sits at the midpoint of its two ends", () => {
    expect(midpoint(100, 200, 300, 400)).toEqual({ x: 200, y: 300 });
  });
});
