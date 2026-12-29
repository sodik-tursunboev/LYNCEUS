// The agent is there but its analysis engine is not: the user must be told so, also in the popup.
import { afterEach, describe, expect, it, vi } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import { parseReply, type Reply } from "../src/protocol";
import { Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink } from "./helpers";

const nav = (url: string) => ({ tabId: 1, frameId: 0, url });

function setup() {
  const state = { core: false };
  const kv = memoryKV();
  const link = scriptedLink((r): Reply => {
    if (r.type === "status") return { type: "status", id: "1", agent: "ok", judged: 0, waiting: 0 };
    return state.core ? { type: "verdict", id: "1", state: "BENIGN", score: null, recommended: null, explanation: null, reasons: [] } : { type: "error", id: "1", error: "core_unavailable" };
  });
  const browser = fakeBrowser();
  return { state, browser, guard: new Guard(link as unknown as NativeLink, new VerdictCache(kv), new Overrides(kv), new RuleBook(kv), browser) };
}

describe("with the analysis engine down", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opening the popup, or any other answer from the agent, does not turn the badge green", async () => {
    const t = setup();
    await t.guard.onNavigation(nav("https://a.test/"));
    expect(await t.guard.status()).toMatchObject({ agent: "up", core: "down" });
    expect(t.browser.badges.at(-1)?.text).toBe("?");
    t.guard.linkChanged("up");
    expect(t.browser.badges.at(-1)?.text).toBe("?");
    t.guard.linkChanged("down");
    expect(t.browser.badges.at(-1)?.text).toBe("!");

    t.state.core = true;
    await t.guard.onNavigation(nav("https://b.test/"));
    expect(await t.guard.status()).toMatchObject({ agent: "up", core: "up" });
    expect(t.browser.badges.at(-1)?.text).toBe("");
  });

  it("the popup says so before any page was checked, when the agent reports it", async () => {
    const reply = parseReply({ v: 1, type: "status", id: "1", agent: "ok", judged: 0, waiting: 0, core: "down" });
    const link = scriptedLink(() => reply as Reply);
    const kv = memoryKV();
    const browser = fakeBrowser();
    const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv), new Overrides(kv), new RuleBook(kv), browser);
    expect(await guard.status()).toMatchObject({ agent: "up", core: "down" });
    expect(browser.badges.at(-1)?.text).toBe("?");
    expect(parseReply({ v: 1, type: "status", id: "1", agent: "ok", judged: 0, waiting: 0, core: "maybe" })).not.toHaveProperty("core");
  });

  it.each([
    [{ agent: "up", core: "down", judged: 3, waiting: 0 }, /not protecting/, /cannot reach its analysis engine/],
    [{ agent: "down", core: "down", judged: 0, waiting: 0 }, /not protecting/, /agent is not running/],
    [{ agent: "up", core: "up", judged: 3, waiting: 0 }, /is protecting/, /Files judged: 3/],
  ])("the popup for %j", async (answer, head, line) => {
    const text: Record<string, { textContent: string }> = { head: { textContent: "" }, line: { textContent: "" } };
    vi.stubGlobal("chrome", { runtime: { sendMessage: async () => answer } });
    vi.stubGlobal("document", { getElementById: (id: string) => text[id] });
    vi.resetModules();
    const { render } = await import("../src/popup");
    await render();
    expect(text.head!.textContent).toMatch(head);
    expect(text.line!.textContent).toMatch(line);
  });
});
