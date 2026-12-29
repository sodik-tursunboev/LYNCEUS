// The native host answers one question at a time: a verdict can arrive after the time-out, and still counts.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Guard } from "../src/guard";
import { NativeLink } from "../src/native";
import { Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, fakePort, memoryKV, verdict } from "./helpers";

const BAD = "https://paypal-login.test/";
const idOf = (m: unknown): string => (m as { id: string }).id;

function setup() {
  const port = fakePort();
  const kv = memoryKV();
  const browser = fakeBrowser();
  const link = new NativeLink({ connectNative: () => port as unknown as chrome.runtime.Port }, (s) => guard.badge(s === "up" ? "ok" : "down"));
  const guard: Guard = new Guard(link, new VerdictCache(kv), new Overrides(kv), new RuleBook(kv), browser);
  return { port, browser, guard };
}

describe("a verdict that arrives after the time-out", () => {
  beforeEach(() => void vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] }));
  afterEach(() => void vi.useRealTimers());

  it("still replaces the page, and the badge is not green over an unchecked page meanwhile", async () => {
    const t = setup();
    const check = t.guard.onNavigation({ tabId: 1, frameId: 0, url: BAD, committed: true });
    await vi.waitFor(() => expect(t.port.sent).toHaveLength(1));
    await vi.advanceTimersByTimeAsync(6001);
    await check;
    expect(t.browser.badges.at(-1)?.text).toBe("!");
    expect(t.browser.tabs).toHaveLength(0);
    t.port.deliver(verdict(idOf(t.port.sent[0]), "MALICIOUS"));
    await vi.waitFor(() => expect(t.browser.tabs).toHaveLength(1));
    expect(t.browser.badges.at(-1)?.text).toBe("");
    t.port.deliver(verdict(idOf(t.port.sent[0]), "MALICIOUS")); // a repeated answer does nothing more
    await vi.advanceTimersByTimeAsync(50);
    expect(t.browser.tabs).toHaveLength(1);
  });

  it("does not touch a tab that has left in the meantime", async () => {
    const t = setup();
    const check = t.guard.onNavigation({ tabId: 1, frameId: 0, url: BAD, committed: true });
    await vi.waitFor(() => expect(t.port.sent).toHaveLength(1));
    await vi.advanceTimersByTimeAsync(6001);
    await check;
    await t.guard.onNavigation({ tabId: 1, frameId: 0, url: "chrome://newtab/", committed: true });
    t.port.deliver(verdict(idOf(t.port.sent[0]), "MALICIOUS"));
    await vi.waitFor(() => expect(t.browser.rules).toHaveLength(1)); // the next visit is stopped
    expect(t.browser.tabs).toHaveLength(0);
  });
});
