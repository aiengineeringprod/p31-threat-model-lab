// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test } from "vitest";
import AssessDesign from "./AssessDesign";

afterEach(cleanup);

test("late-loaded designs enable assessment and preserve the selected design", async () => {
  const props = { apiKey: null, role: "viewer", onRecorded: () => {} };
  const { rerender } = render(<AssessDesign {...props} designs={[]} />);
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Run assessment" }).disabled).toBe(true);
  const designs = [
    { id: "baseline-agent", name: "Baseline", description: "Baseline design" },
    { id: "partial-gateway", name: "Gateway", description: "Gateway design" },
  ];
  rerender(<AssessDesign {...props} designs={designs} />);
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Run assessment" }).disabled).toBe(false);
  await userEvent.setup().selectOptions(screen.getByLabelText("Fixture design"), "partial-gateway");
  rerender(<AssessDesign {...props} designs={[...designs]} />);
  expect(screen.getByLabelText<HTMLSelectElement>("Fixture design").value).toBe("partial-gateway");
});
