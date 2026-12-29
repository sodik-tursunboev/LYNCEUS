// A URL padded past what the agent accepts is still judged, under the key of the real page.
import { describe, expect, it } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import type { Reply } from "../src/protocol";
import { askedForm, keyOf, MAX_ASKED, MAX_SHOWN, Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink } from "./helpers";

const said = (state: string): Reply => ({ type: "verdict", id: "1", state: state as "MALICIOUS", score: 90, recommended: null, explanation: null, reasons: [] });
function setup(state: string) {
  const kv = memoryKV();
  const link = scriptedLink((r) => (r.type === "override" ? { type: "override_ok", id: "1", expires_at: new Date(Date.now() + 900_000).toISOString() } : said(state)));
  const browser = fakeBrowser();
  const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv), new Overrides(kv), new RuleBook(kv), browser);
  return { guard, link, browser, cache: new VerdictCache(kv) };
}
const nav = (url: string) => ({ tabId: 1, frameId: 0, url });

describe("a URL longer than the agent accepts", () => {
  it.each([
    ["query", "https://paypal-login.test/login?x=" + "a".repeat(9000)],
    ["fragment", "https://paypal-login.test/login#" + "a".repeat(9000)],
    ["name before the host", "https://" + "a".repeat(9000) + "@paypal-login.test/login"],
    ["password before the host", "https://a:" + "%41".repeat(3000) + "@paypal-login.test/login"],
  ])("padded in the %s: the agent is asked about the same host and a bad verdict warns", async (_where, url) => {
    const t = setup("MALICIOUS");
    await t.guard.onNavigation(nav(url));
    const asked = t.link.calls[0]?.url ?? "";
    expect(asked.length).toBeLessThanOrEqual(MAX_ASKED);
    expect(new URL(asked).hostname).toBe("paypal-login.test");
    expect(new URL(asked).pathname).toBe("/login");
    expect(t.browser.tabs[0]?.url).toBe(`chrome-extension://testid/warning.html?k=${await keyOf(url)}&s=MALICIOUS&u=${encodeURIComponent(url)}`);
    expect(t.browser.rules[0]?.condition.urlFilter).toBe(`|${url.split("#")[0]}|`);
    // "continue" is for the real page, not for its shortened form
    expect(await t.guard.override(url)).toEqual({ ok: true });
    const before = t.browser.tabs.length;
    await t.guard.onNavigation(nav(url));
    expect(t.browser.tabs).toHaveLength(before);
    await t.guard.onNavigation(nav(url + "z"));
    expect(t.browser.tabs).toHaveLength(before + 1);
  });

  it("is never remembered as BENIGN: only its start was read", async () => {
    const t = setup("BENIGN");
    const long = "https://www.example.test/url?p=" + "a".repeat(9000) + "&next=https://evil.test/";
    await t.guard.onNavigation(nav(long));
    expect((await t.cache.get(await keyOf(long)))?.state).toBe("UNKNOWN");
    await t.guard.onNavigation(nav("https://www.example.test/"));
    expect((await t.cache.get(await keyOf("https://www.example.test/")))?.state).toBe("BENIGN");
  });

  it("never cuts a percent escape in half, and leaves a short URL as it is", () => {
    for (let n = 8150; n < 8160; n++) expect(askedForm("https://x.test/?" + "a".repeat(n) + "%C3%A9".repeat(20))).not.toMatch(/%[0-9A-F]?$/);
    expect(askedForm("https://u:p@x.test/#f")).toBe("https://u:p@x.test/#f");
  });

  it("an enormous one still warns, with a shortened address and no rule", async () => {
    const t = setup("MALICIOUS");
    await t.guard.onNavigation(nav("https://paypal-login.test/?" + "a".repeat(MAX_SHOWN)));
    expect(t.browser.tabs).toHaveLength(1);
    expect(t.browser.tabs[0]!.url.length).toBeLessThan(10_000);
    expect(t.browser.rules).toHaveLength(0);
  });
});
