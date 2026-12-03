import { expect, test } from "vitest";
import { glossary, quizzes, tools, trackNames } from "./knowledge-data";

test("the glossary and tool list are populated and unique", () => {
  expect(glossary.length).toBeGreaterThanOrEqual(15);
  expect(new Set(glossary.map(([term]) => term)).size).toBe(glossary.length);
  expect(tools.length).toBeGreaterThanOrEqual(8);
});

test("quiz track names are unique and there are at least four tracks", () => {
  expect(new Set(trackNames).size).toBe(trackNames.length);
  expect(trackNames.length).toBeGreaterThanOrEqual(4);
  for (const track of trackNames) expect(quizzes[track]).toBeDefined();
});

test("every track has seven well-formed questions with a single correct answer", () => {
  for (const track of trackNames) {
    expect(quizzes[track]).toHaveLength(7);
    for (const question of quizzes[track]) {
      expect(question.options.length).toBeGreaterThanOrEqual(3);
      expect(question.correct).toBeGreaterThanOrEqual(0);
      expect(question.correct).toBeLessThan(question.options.length);
      expect(new Set(question.options).size).toBe(question.options.length);
      expect(question.explanation.length).toBeGreaterThan(20);
    }
  }
});
