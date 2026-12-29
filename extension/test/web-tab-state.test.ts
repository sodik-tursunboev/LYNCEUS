// Which page a verdict is about: the one in the tab, not only the last one that started to open.
import { describe, expect, it, vi } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import type { Reply } from "../src/protocol";
import { Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink } from "./helpers";

const BAD = "https://account-review.test/login";
const EMPTY = "https://www.example.test/generate_204";
const said = (state: string, deeper = false): Reply => ({ type: "verdict", id: "1", state: state as "MALICIOUS", score: null, recommended: null, explanation: null, reasons: [], ...(deeper ? { deeperAfterS: 12 } : {}) });

function setup(answer: (url: string, nth: number) => Reply | Promise<Reply>) {
  const kv = memoryKV();
  const count = new Map<string, number>();
  const link = scriptedLink((r) => {
    const n = (count.get(r.url!) ?? 0) + 1;
    count.set(r.url!, n);
    return answer(r.url!, n);
  });
  const browser = fakeBrowser();
  const timers: Array<() => Promise<void>> = [];
  const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv), new Overrides(kv), new RuleBook(kv), browser, Date.now, (run) => void timers.push(run));
  const start = (url: string) => guard.onNavigation({ tabId: 1, frameId: 0, url, committed: false });
  const commit = (url: string) => guard.onNavigation({ tabId: 1, frameId: 0, url, committed: true });
  return { guard, browser, timers, start, commit, warned: () => browser.tabs.map((t) => new URL(t.url).searchParams.get("u")) };
}

describe("a bad page that starts to open something else", () => {
  it.each([["an address with no content", true], ["a server that never answers", false]])("%s: the verdict still replaces it", async (_what, fails) => {
    const waiting: Array<(r: Reply) => void> = [];
    const t = setup((url) => (url === BAD ? new Promise<Reply>((res) => void waiting.push(res)) : said("BENIGN")));
    const checks = [t.start(BAD), t.commit(BAD)];
    await vi.waitFor(() => expect(waiting).toHaveLength(2));
    await t.start(EMPTY);
    if (fails) t.guard.onNavigationFailed({ tabId: 1, frameId: 0, url: EMPTY, error: "net::ERR_ABORTED" });
    waiting.forEach((answer) => answer(said("MALICIOUS")));
    await Promise.all(checks);
    expect(new Set(t.warned())).toEqual(new Set([BAD]));
  });

  it("the deeper look that arrives later is not shaken off either, not even by a second address with its own", async () => {
    const t = setup((url, n) => (n === 1 ? said("UNKNOWN", true) : said(url === BAD ? "MALICIOUS" : "UNKNOWN")));
    await t.start(BAD);
    await t.commit(BAD);
    await t.start("https://second.test/204");
    for (const run of [...t.timers]) await run();
    expect(t.warned()).toEqual([BAD]);
  });

  it("content of its own in blob: or about:blank is still that page", async () => {
    for (const own of ["blob:https://account-review.test/1f0c", "about:blank"]) {
      const t = setup((_u, n) => (n === 1 ? said("UNKNOWN", true) : said("MALICIOUS")));
      await t.start(BAD);
      await t.commit(BAD);
      await t.start(own);
      await t.commit(own);
      await t.timers[0]!();
      expect(t.warned(), own).toEqual([BAD]);
    }
  });
});

describe("a tab that really left", () => {
  it.each(["https://elsewhere.test/", "chrome://settings/", "file:///C:/notes.txt"])("to %s is not touched by the old page's verdict", async (next) => {
    const t = setup((url, n) => (url === BAD ? (n === 1 ? said("UNKNOWN", true) : said("MALICIOUS")) : said("BENIGN")));
    await t.start(BAD);
    await t.commit(BAD);
    await t.start(next);
    await t.commit(next);
    await t.timers[0]!();
    expect(t.browser.tabs).toEqual([]);
  });

  it("an address that was given up is not the page in the tab", async () => {
    const t = setup((url, n) => (url === BAD ? (n === 1 ? said("UNKNOWN", true) : said("MALICIOUS")) : said("BENIGN")));
    await t.commit("https://news.test/");
    await t.start(BAD);
    t.guard.onNavigationFailed({ tabId: 1, frameId: 0, url: BAD, error: "net::ERR_ABORTED" });
    await t.timers[0]!();
    expect(t.browser.tabs).toEqual([]);
  });

  it("a graver verdict still replaces the first warning", async () => {
    const t = setup((_u, n) => (n === 1 ? said("SUSPICIOUS", true) : said("MALICIOUS")));
    await t.start(BAD);
    await t.commit(t.browser.tabs[0]!.url); // our own warning page is now in the tab
    await t.timers[0]!();
    expect(t.browser.tabs.map((x) => new URL(x.url).searchParams.get("s"))).toEqual(["SUSPICIOUS", "MALICIOUS"]);
  });
});

describe("the way back from the warning page", () => {
  const behind = (url: string) => new URL(url).searchParams.get("b");

  it("skips the bad page when it had already loaded, and is one step when it had not", async () => {
    const early = setup(() => said("MALICIOUS"));
    await early.start(BAD);
    expect(behind(early.browser.tabs[0]!.url)).toBeNull();

    const late = setup(() => said("MALICIOUS"));
    await late.commit(BAD);
    expect(behind(late.browser.tabs[0]!.url)).toBe("1");
    expect(late.browser.rules[0]?.action.redirect?.extensionPath).not.toContain("&b="); // stopped before the request: nothing of it in the history
  });

  it("skips a first warning too when a graver one follows", async () => {
    const t = setup((_u, n) => (n === 1 ? said("SUSPICIOUS", true) : said("MALICIOUS")));
    await t.commit(BAD);
    await t.commit(t.browser.tabs[0]!.url);
    await t.timers[0]!();
    expect(t.browser.tabs.map((x) => behind(x.url))).toEqual(["1", "2"]);
  });
});

it("the second answer about one navigation does not put a second warning in the history", async () => {
  const waiting: Array<(r: Reply) => void> = [];
  const t = setup(() => new Promise<Reply>((res) => void waiting.push(res)));
  const checks = [t.start(BAD), t.commit(BAD)];
  await vi.waitFor(() => expect(waiting).toHaveLength(2));
  waiting[0]!(said("MALICIOUS"));
  await checks[0];
  await t.commit(t.browser.tabs[0]!.url);
  waiting[1]!(said("MALICIOUS"));
  await checks[1];
  expect(t.browser.tabs).toHaveLength(1);
  await t.commit(BAD); // opened again from the history: warned again
  expect(t.browser.tabs).toHaveLength(2);
});
