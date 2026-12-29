// ERROR means the analysis failed: it is not an answer to keep, and not a reason to lift a block.
import { expect, it } from "vitest";
import { Guard } from "../src/guard";
import type { NativeLink } from "../src/native";
import type { Reply } from "../src/protocol";
import { BAD_FOR_MS, Overrides, RuleBook, VerdictCache } from "../src/store";
import { fakeBrowser, memoryKV, scriptedLink } from "./helpers";

const said = (state: string): Reply => ({ type: "verdict", id: "1", state: state as "ERROR", score: null, recommended: null, explanation: null, reasons: [] });
const page = { tabId: 1, frameId: 0, url: "https://a.test/" };

it("an ERROR verdict is asked about again on the next visit and leaves the redirect rule alone", async () => {
  const answers = ["ERROR", "MALICIOUS", "ERROR"];
  const kv = memoryKV();
  const browser = fakeBrowser();
  let now = 1_000_000;
  const link = scriptedLink(() => said(answers.shift()!));
  const guard = new Guard(link as unknown as NativeLink, new VerdictCache(kv, () => now), new Overrides(kv), new RuleBook(kv), browser, () => now);
  await guard.onNavigation(page);
  expect(browser.tabs).toHaveLength(0);
  await guard.onNavigation(page); // seconds later: the engine works again
  expect(browser.tabs).toHaveLength(1);
  now += BAD_FOR_MS + 1;
  await guard.onNavigation(page);
  expect(link.calls).toHaveLength(3);
  expect(browser.rules).toHaveLength(1);
});
