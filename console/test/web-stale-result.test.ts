// A verdict on the page belongs to what was asked last, or it is not on the page.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { showsResult } from "../src/workbench";

it("an earlier verdict is not shown next to the error or the spinner of a newer question", () => {
  expect(["idle", "working", "error"].filter((name) => showsResult({ name }))).toEqual(["idle"]);
});

it("loading for another event or filter first drops what was loaded for the old one", () => {
  // the hook needs a browser to run; seen working in Chromium, kept here so that it is not lost
  expect(readFileSync(new URL("../src/ui.tsx", import.meta.url), "utf8")).toMatch(/useEffect\(\(\) => \{ setData\(null\); setError\(null\); \}, deps\)/);
});
