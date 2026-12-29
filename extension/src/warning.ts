import { isBad, STATES, type State } from "./protocol";
import { entriesBehind, keyOf, MAX_SHOWN, RuleBook, VerdictCache, sessionKV, type Entry, type KV } from "./store";

/** What the warning page is told by its own address: the verdict key, the state, and the page it stopped. */
export function readParams(search: string): { key: string; state: State; url: string } | null {
  const q = new URLSearchParams(search);
  const key = q.get("k") ?? "";
  const url = q.get("u") ?? "";
  const state = STATES.find((s) => s === q.get("s"));
  if (!/^[0-9a-f]{64}$/.test(key) || state === undefined || url.length === 0 || url.length > MAX_SHOWN) return null;
  return { key, state, url };
}

export interface Held {
  state: State;
  entry: Entry | null;
  /** False when the address is not the one the verdict is about: a cut one, or an invented one. */
  exact: boolean;
}

/**
 * What the extension itself knows about this page. Any website can open the warning page with an address
 * of its choice, so the state comes from the stored verdict, never from the address. A page with a rule but
 * no verdict was judged bad earlier (the verdict ran out). Null: Lynceus holds no warning about it.
 */
export async function heldWarning(p: { key: string; state: State; url: string }, kv: KV): Promise<Held | null> {
  const exact = (await keyOf(p.url)) === p.key;
  const entry = await new VerdictCache(kv).get(p.key);
  if (entry) return isBad(entry.state) ? { state: entry.state, entry, exact } : null;
  return (await new RuleBook(kv).has(p.key)) ? { state: p.state, entry: null, exact } : null;
}

/** The same page is used for both bad verdicts; only the wording and the weight of the buttons differ. */
export function wording(state: State): { title: string; lead: string } {
  return state === "MALICIOUS"
    ? { title: "This page looks like phishing", lead: "Lynceus stopped this page before it loaded. It matched several signs of a phishing attempt." }
    : { title: "This page looks suspicious", lead: "Lynceus stopped this page. It showed some signs of phishing, but not enough to be sure." };
}

const SETTLE_MS = 700;

/**
 * True for a click on a button the user can have read. A website can bring this page up under the pointer
 * between the two clicks of a double click, so a click right after the page appears or gets the focus is not a decision.
 */
export function settled(shownAt: number, now: number): boolean {
  return now - shownAt >= SETTLE_MS;
}

function text(id: string, value: string): void {
  const el = document.getElementById(id);
  if (el) el.textContent = value; // text only: nothing from a URL or a reason is ever parsed as HTML
}

async function main(): Promise<void> {
  if (window.top !== window) {
    // Framed inside another page (any website can do that): show nothing it could be clicked through.
    text("title", "Lynceus warning page");
    text("lead", "This warning is only shown on its own, not inside another page.");
    document.getElementById("actions")?.setAttribute("hidden", "");
    return;
  }
  const params = readParams(location.search);
  if (!params) {
    text("title", "Lynceus warning page");
    text("lead", "This page was opened without the information it needs.");
    document.getElementById("actions")?.setAttribute("hidden", "");
    return;
  }
  const kv = sessionKV(chrome.storage.session);
  const held = await heldWarning(params, kv);
  if (!held?.exact) for (const id of ["continue", "report"]) document.getElementById(id)?.setAttribute("hidden", "");
  document.getElementById("back")?.addEventListener("click", () => {
    // past the bad page itself: one step back would open it again when it had already loaded
    const steps = entriesBehind(new URLSearchParams(location.search)) + 1;
    if (history.length > steps) history.go(-steps);
    else void chrome.tabs.getCurrent().then((tab) => (tab?.id === undefined ? window.close() : chrome.tabs.remove(tab.id)));
  });
  if (!held) {
    text("title", "Lynceus holds no warning about this address");
    text("lead", "The warning ran out, or another website opened this page. That does not mean the address is safe. Lynceus checks it again when you open it.");
    text("url", params.url);
    return;
  }
  const { title, lead } = wording(held.state);
  document.title = title;
  document.body.dataset.state = held.state;
  text("title", title);
  text("lead", lead);
  text("url", held.exact ? params.url : "(too long to show)");
  const entry = held.entry;
  if (entry?.explanation) text("why", entry.explanation);
  const list = document.getElementById("reasons");
  for (const reason of entry?.reasons ?? []) {
    const li = document.createElement("li");
    li.textContent = reason;
    list?.append(li);
  }

  let shownAt = performance.now();
  const shown = (): void => void (shownAt = performance.now());
  window.addEventListener("focus", shown);
  document.addEventListener("visibilitychange", shown);
  const proceed = (mistake: boolean) => (event: Event) => {
    if (!event.isTrusted) return; // only a real click counts
    if (!settled(shownAt, performance.now())) {
      text("status", "This page has only just appeared. Read it, then click again if you still want to continue.");
      return;
    }
    text("status", mistake ? "Recording your report and your decision..." : "Recording your decision...");
    chrome.runtime.sendMessage({ type: "override", url: params.url, ...(mistake ? { mistake: true } : {}) }).then(
      async (answer: { ok?: boolean } | undefined) => {
        // refused because the page was judged again and is not bad any more: then there is nothing to continue past
        if (answer?.ok || !(await heldWarning(params, kv))) location.replace(params.url);
        else text("status", "The decision could not be recorded, so the page stays blocked. Is the Lynceus agent running?");
      },
      () => text("status", "The decision could not be recorded, so the page stays blocked."),
    );
  };
  document.getElementById("continue")?.addEventListener("click", proceed(false));
  // H1 B3: the same recorded continue, plus "this warning was wrong" for the rules that fired
  document.getElementById("report")?.addEventListener("click", proceed(true));
}

if (typeof document !== "undefined" && document.getElementById("title")) void main();
