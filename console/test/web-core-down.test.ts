// When the core stops answering, nothing on the page may still look fine.
import { describe, expect, it } from "vitest";
import { overviewTiles } from "../src/pages";
import { coreAnswers } from "../src/ui";

describe("the core stops answering after the page loaded", () => {
  it("the last good health answer does not count any more", () => {
    expect(coreAnswers({ data: { status: "ok" }, error: null })).toBe(true);
    expect(coreAnswers({ data: { status: "ok" }, error: "The core is not reachable." })).toBe(false);
    expect(coreAnswers({ data: null, error: null })).toBe(false);
  });

  it("counts that could not be read are not zeros, and never green", () => {
    const failed = { data: null, error: "The core cannot do that now (is the database configured?)." };
    for (const tile of Object.values(overviewTiles(failed, failed))) expect(tile).toEqual({ tone: "warn", value: "–", note: "could not be read" });
    const stale = { data: [{ state: "UNKNOWN" as const }], error: "The core is not reachable." };
    expect(overviewTiles({ data: [], error: null }, stale).flagged.tone).toBe("warn");
    for (const tile of Object.values(overviewTiles({ data: null, error: null }, { data: null, error: null }))) expect(tile.value).toBe("…");
  });

  it("read counts are shown as before", () => {
    const t = overviewTiles({ data: [{ state: "PENDING" }, { state: "APPLIED" }, { state: "APPLIED" }], error: null }, { data: [{ state: "MALICIOUS" }, { state: "BENIGN" }], error: null });
    expect(t.waiting).toMatchObject({ tone: "warn", value: 1 });
    expect(t.quarantined).toMatchObject({ value: 2 });
    expect(t.flagged).toMatchObject({ tone: "bad", value: 1, note: "of the last 2 events" });
    expect(overviewTiles({ data: [], error: null }, { data: [], error: null }).flagged).toMatchObject({ tone: "ok", value: 0 });
  });
});
