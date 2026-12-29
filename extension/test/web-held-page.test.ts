// A page that fights to stay in the tab, or to use up the checks of every other tab.
import { describe, expect, it } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import type { Reply } from "../src/protocol";
import { Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink } from "./helpers";

const BAD = "https://account-review.test/login";
const said = (state: string): Reply => ({ type: "verdict", id: "1", state: state as "MALICIOUS", score: null, recommended: null, explanation: null, reasons: [] });

function setup() {
  const kv = memoryKV();
  const link = scriptedLink((r) => (r.type === "override" ? { type: "override_ok", id: "1", expires_at: new Date(Date.now() + 900_000).toISOString() } : said(r.url === BAD ? "MALICIOUS" : "UNKNOWN")));
  const browser = fakeBrowser();
  const timers: Array<{ run: () => Promise<void>; ms: number }> = [];
  let clock = 1_000_000;
  const overrides = new Overrides(kv);
  const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv), overrides, new RuleBook(kv), browser, () => clock, (run, ms) => void timers.push({ run, ms }));
  const nav = (committed: boolean) => (url: string) => guard.onNavigation({ tabId: 1, frameId: 0, url, committed });
  return { guard, browser, link, timers, start: nav(false), commit: nav(true), pass: (ms: number) => void (clock += ms), after: async () => { for (const t of timers.splice(0)) await t.run(); } };
}

describe("the warning page did not make it into the tab", () => {
  it("the page called it off (a loop of navigations, its own 'Leave site?' prompt): the tab itself is replaced, once", async () => {
    const t = setup();
    await t.start(BAD);
    await t.commit(BAD);
    const warning = t.browser.tabs.at(-1)!.url;
    await t.start(warning);
    t.guard.onNavigationFailed({ tabId: 1, frameId: 0, url: warning, error: "net::ERR_ABORTED" });
    await t.start("https://account-review.test/204");
    await t.after();
    expect(t.browser.replaced.map((r) => [r.tabId, new URL(r.url).searchParams.get("u")])).toEqual([[1, BAD]]);
  });

  it("nothing is replaced when the warning is there, or the person has gone elsewhere, closed the tab or chosen to continue", async () => {
    const there = setup();
    await there.start(BAD);
    await there.commit(BAD);
    await there.start(there.browser.tabs.at(-1)!.url);
    await there.commit(there.browser.tabs.at(-1)!.url);
    await there.after();

    const elsewhere = setup();
    await elsewhere.start(BAD);
    await elsewhere.commit(BAD);
    await elsewhere.commit("https://www.example.test/");
    await elsewhere.after();

    const closed = setup();
    await closed.start(BAD);
    await closed.commit(BAD);
    closed.guard.forgetTab(1);
    await closed.after();

    const continued = setup();
    await continued.start(BAD);
    await continued.commit(BAD);
    expect(await continued.guard.override(BAD)).toEqual({ ok: true });
    await continued.after();

    for (const t of [there, elsewhere, closed, continued]) expect(t.browser.replaced).toEqual([]);
  });
});

describe("a page that starts hundreds of navigations that never finish", () => {
  const asked = (t: ReturnType<typeof setup>) => t.link.calls.filter((c) => c.type === "check_url").length;

  it("cannot use up the checks of the other tabs", async () => {
    const t = setup();
    for (let i = 0; i < 500; i++) await t.start(`https://flood.test/204?${i}`);
    expect(asked(t)).toBeLessThanOrEqual(30);
  });

  it("a page that really opens is always asked about, and after a minute early checks are back", async () => {
    const t = setup();
    for (let i = 0; i < 500; i++) await t.start(`https://flood.test/204?${i}`);
    const before = asked(t);
    await t.commit(BAD);
    expect(asked(t)).toBe(before + 1);
    expect(new URL(t.browser.tabs.at(-1)!.url).searchParams.get("u")).toBe(BAD);
    t.pass(60_001);
    await t.start("https://later.test/");
    expect(asked(t)).toBe(before + 2);
  });
});
