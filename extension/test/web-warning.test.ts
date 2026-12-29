// Any website can open the warning page with an address of its choice: what it says must come from the extension.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { State } from "../src/protocol";
import { keyOf, RuleBook, VerdictCache } from "../src/store";
import { heldWarning, settled } from "../src/warning";
import { memoryKV } from "./helpers";

const PAGE = "https://paypal-login.test/";
const entry = (state: State) => ({ state, score: null, reasons: ["r"], explanation: null });
const params = async (url: string, state: State, key?: string) => ({ url, state, key: key ?? (await keyOf(url)) });

describe("what the warning page may say", () => {
  it("nothing about an address the extension did not judge bad", async () => {
    const kv = memoryKV();
    expect(await heldWarning(await params("https://www.mybank.example/", "MALICIOUS"), kv)).toBeNull();
    for (const state of ["BENIGN", "UNKNOWN", "ERROR"] as const) {
      await new VerdictCache(kv).put(await keyOf(PAGE), entry(state));
      expect(await heldWarning(await params(PAGE, "MALICIOUS"), kv), state).toBeNull();
    }
  });

  it("the state is the stored one, not the one in the address", async () => {
    const kv = memoryKV();
    await new VerdictCache(kv).put(await keyOf(PAGE), entry("MALICIOUS"));
    expect(await heldWarning(await params(PAGE, "SUSPICIOUS"), kv)).toMatchObject({ state: "MALICIOUS", exact: true });
  });

  it("a real key with another address is told apart", async () => {
    const kv = memoryKV();
    await new VerdictCache(kv).put(await keyOf(PAGE), entry("MALICIOUS"));
    expect(await heldWarning(await params("https://www.mybank.example/", "MALICIOUS", await keyOf(PAGE)), kv)).toMatchObject({ exact: false });
  });

  it("a page that still has a rule keeps its warning after the verdict ran out", async () => {
    const kv = memoryKV();
    await new RuleBook(kv).take(await keyOf(PAGE), 10);
    expect(await heldWarning(await params(PAGE, "MALICIOUS"), kv)).toEqual({ state: "MALICIOUS", entry: null, exact: true });
  });

  it("a click in the first moment after the page appears is not a decision", () => {
    expect(settled(1000, 1150)).toBe(false);
    expect(settled(1000, 1800)).toBe(true);
  });

  it("can be shown in a private window: only a split extension may open its own pages there", () => {
    const manifest = JSON.parse(readFileSync(new URL("../manifest.template.json", import.meta.url), "utf8")) as { incognito?: string };
    expect(manifest.incognito).toBe("split");
  });

  it("hidden buttons are really hidden: .actions sets a display of its own", () => {
    expect(readFileSync(new URL("../static/page.css", import.meta.url), "utf8")).toMatch(/\[hidden\]\s*\{\s*display:\s*none\s*!important/);
  });
});
