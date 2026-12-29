// Redirect rules live in the browser, their list in the extension's storage: the two must not drift apart.
import { describe, expect, it, vi } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import type { Reply } from "../src/protocol";
import { BAD_FOR_MS, Overrides, RuleBook, VerdictCache, type KV } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink, type FakeBrowser } from "./helpers";

const said = (state: string): Reply => ({ type: "verdict", id: "1", state: state as "MALICIOUS", score: null, recommended: null, explanation: null, reasons: [] });
const nav = (url: string) => ({ tabId: 1, frameId: 0, url });

function setup(answer: () => Reply, browser: FakeBrowser = fakeBrowser(), kv: KV = memoryKV()) {
  let now = 1_000_000;
  const link = scriptedLink(answer);
  const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv, () => now), new Overrides(kv, () => now), new RuleBook(kv), browser, () => now);
  return { guard, browser, kv, tick: (ms: number) => void (now += ms) };
}
const blocked = (b: FakeBrowser) => b.rules.map((r) => r.condition.urlFilter);

describe("redirect rules", () => {
  it("left over from before the extension was switched off and on go, and do not stop new ones", async () => {
    const first = setup(() => said("MALICIOUS"));
    await first.guard.onNavigation(nav("https://old.test/"));
    expect(blocked(first.browser)).toEqual(["|https://old.test/|"]);
    const again = setup(() => said("MALICIOUS"), first.browser); // the same browser, an empty storage
    await again.guard.onNavigation(nav("https://new.test/"));
    expect(blocked(first.browser)).toEqual(["|https://new.test/|"]);
  });

  it("known ones survive a restart of the worker", async () => {
    const first = setup(() => said("MALICIOUS"));
    await first.guard.onNavigation(nav("https://old.test/"));
    const again = setup(() => said("MALICIOUS"), first.browser, first.kv);
    await again.guard.onNavigation(nav("https://new.test/"));
    expect(blocked(first.browser)).toEqual(["|https://old.test/|", "|https://new.test/|"]);
  });

  it("one the worker noted but never got to install is installed on the next visit", async () => {
    const t = setup(() => said("MALICIOUS"));
    await t.guard.onNavigation(nav("https://a.test/"));
    t.browser.rules = []; // the worker was stopped between the two steps
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(blocked(t.browser)).toEqual(["|https://a.test/|"]);
  });

  it("go when the page is judged again and is not bad any more; stay while the agent cannot say", async () => {
    let answer: Reply = said("MALICIOUS");
    const t = setup(() => answer);
    await t.guard.onNavigation(nav("https://a.test/"));
    t.tick(BAD_FOR_MS + 1);
    answer = { type: "error", id: "1", error: "agent_unavailable" };
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(t.browser.rules).toHaveLength(1);
    answer = said("SUSPICIOUS");
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(t.browser.rules[0]?.action.redirect?.extensionPath).toContain("&s=SUSPICIOUS&");
    t.tick(BAD_FOR_MS + 1);
    answer = said("BENIGN");
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(t.browser.rules).toHaveLength(0);
  });

  it("the oldest is dropped at the limit, whatever order the storage returns the keys in", async () => {
    const data = new Map<string, unknown>();
    const sorting: KV = { // as the browser's storage does
      get: async (k) => structuredClone(data.get(k)),
      set: async (k, v) => void data.set(k, Object.fromEntries(Object.entries(v as object).sort(([a], [b]) => (a < b ? -1 : 1)))),
    };
    const book = new RuleBook(sorting);
    const oldest = await book.take("zz", 2);
    await book.take("aa", 2);
    expect((await book.take("mm", 2)).evicted).toEqual([oldest.id]);
    expect(await book.has("aa")).toBe(true);
  });

  it("a browser that cannot list its rules does not stop the guard", async () => {
    const browser = { ...fakeBrowser(), sessionRuleIds: vi.fn(async () => { throw new Error("no"); }) } as FakeBrowser;
    const t = setup(() => said("MALICIOUS"), browser);
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(browser.tabs).toHaveLength(1);
  });
});
