// What a person drops or pastes, and what they are told about it.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { dropProblem, plainName } from "../src/analysis";

describe("the intake", () => {
  it("says so when several files are dropped, instead of reading only the first", () => {
    expect(dropProblem(1)).toBeNull();
    expect(dropProblem(3)).toMatch(/3 files.*none was read/);
  });

  it("writes out characters that turn or hide a name on the screen", () => {
    expect(plainName("invoice\u202Efdp.exe")).toBe("invoice[U+202E]fdp.exe");
    expect(plainName("a\u200Bb\u2066c\nd")).toBe("a[U+200B]b[U+2066]c[U+000A]d");
    expect(plainName("Rechnung März – 請求書.pdf")).toBe("Rechnung März – 請求書.pdf");
  });

  it("never shortens a pasted link by itself: the verdict would be about another address", () => {
    expect(readFileSync(new URL("../src/workbench.tsx", import.meta.url), "utf8")).not.toContain("maxLength");
  });

  it("sends the core the file's own name, not the one shown", () => {
    expect(readFileSync(new URL("../src/workbench.tsx", import.meta.url), "utf8")).toContain("onFile(f.name, bytes)");
  });
});

it("does not promise that nothing leaves the computer: two settings the core does not list can send something", () => {
  for (const f of ["workbench.tsx", "tabs.tsx"]) {
    const text = readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8");
    expect(text, f).not.toMatch(/nothing leaves/i);
    expect(text, f).toContain("OWN_SETTINGS");
  }
});
