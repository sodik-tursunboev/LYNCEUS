import type { LinkState, NativeLink } from "./native";
import { AGENT_DOWN, AGENT_SLOW, gravity, isBad, type Reply, type State, type VerdictReply } from "./protocol";
import { askedForm, entriesBehind, isCheckable, keyOf, MAX_SHOWN, Overrides, RuleBook, VerdictCache, type Entry } from "./store";

export const MAX_RULES = 500;

/** The parts of the browser the guard uses; tests give it a fake. */
export interface Browser {
  getURL(path: string): string;
  updateTab(tabId: number, url: string): Promise<unknown>;
  /** Open `url` in a new tab in the place of this one and close this one, whatever its page says. */
  replaceTab(tabId: number, url: string): Promise<unknown>;
  setBadge(text: string, color: string, title: string): void;
  sessionRuleIds(): Promise<number[]>;
  updateSessionRules(change: { addRules?: chrome.declarativeNetRequest.Rule[]; removeRuleIds?: number[] }): Promise<void>;
}

export interface NavigationDetails {
  tabId: number;
  frameId: number;
  url: string;
  /** True when the browser has already put this page in the tab, not only started to open it. */
  committed?: boolean;
}

/** `shown` is the page in the tab, `pending` the one being opened, which may never replace it (a download, an empty answer, a server that hangs). */
interface Tab {
  shown?: string;
  pending?: string;
  /** How many entries of the tab's history the shown page takes up: itself, plus our warnings on top of it. */
  entries?: number;
  /** The state of our warning page, once it is in the tab or on its way and nothing else has started since. */
  warned?: string | null;
  /** True while our warning page is what the tab shows (or a new tab is taking its place). */
  covered?: boolean;
  /** Questions about pages that were only starting to open, counted since `since`. */
  early?: { since: number; count: number };
}

/** Asking before a page is there is a head start; the page is asked about again when it opens. Per tab and minute. */
const EARLY_QUESTIONS = 30;

/** How long the warning page gets to appear. It is a local file, so a second is long. */
const APPEARS_MS = 1000;

/** Runs `run` once after `ms`. Tests give it a fake clock. */
export type Later = (run: () => Promise<void>, ms: number) => void;
const inTime: Later = (run, ms) => void setTimeout(() => void run(), ms);

/**
 * Decides what to do with each top-level navigation. It never holds a navigation: the check
 * runs beside it, and a bad verdict replaces the tab with the warning page. A URL already judged
 * bad also gets a redirect rule, so the next visit is stopped before the request is sent (that
 * only works once the user has granted site access on the options page). When the agent is
 * down the browser carries on as normal and the toolbar says so ("fail open").
 */
export class Guard {
  private readonly tabs = new Map<number, Tab>();
  private readonly tidied: Promise<void>;
  private coreDown = false; // the last check failed because the agent could not reach its analysis engine
  private readonly reasking = new Set<string>(); // "tab address" pairs whose one re-ask is waiting

  constructor(
    private readonly link: NativeLink,
    private readonly cache: VerdictCache,
    private readonly overrides: Overrides,
    private readonly rules: RuleBook,
    private readonly browser: Browser,
    private readonly now: () => number = Date.now,
    private readonly later: Later = inTime,
  ) {
    this.tidied = this.dropStrayRules().catch(() => undefined);
  }

  /**
   * When the extension is switched off and on, the browser keeps its redirect rules but not its
   * storage: rules nobody knows about would block their pages with no way to continue, and hold the
   * ids that new rules need. They go before the first rule is made; their pages are judged again.
   */
  private async dropStrayRules(): Promise<void> {
    const stray = await this.rules.strangers(await this.browser.sessionRuleIds());
    if (stray.length > 0) await this.browser.updateSessionRules({ removeRuleIds: stray });
  }

  /** The warning page for a URL, with the verdict carried by key and state only; `behind` history entries lead back to the bad page. */
  warningUrl(url: string, key: string, state: State, behind = 0): string {
    const shown = url.length <= MAX_SHOWN ? url : askedForm(url);
    return `${this.browser.getURL("warning.html")}?k=${key}&s=${state}&u=${encodeURIComponent(shown)}${behind > 0 ? `&b=${behind}` : ""}`;
  }

  /** Is this page in the tab, or on its way there? A page cannot shake off its verdict by starting to open another one. */
  private isOn(tabId: number, url: string): boolean {
    const tab = this.tabs.get(tabId);
    return tab !== undefined && (tab.shown === url || tab.pending === url);
  }

  private track(d: NavigationDetails): void {
    const tab = this.tabs.get(d.tabId) ?? {};
    this.tabs.set(d.tabId, tab);
    delete tab.warned;
    if (!d.committed) {
      tab.pending = d.url;
      return;
    }
    delete tab.pending;
    // a page can put content of its own in blob: and about:blank, so the tab still counts as being on that
    // page; our warning page stands for the page it replaced (a graver verdict may still follow)
    if (/^(?:blob|about|data|filesystem):/i.test(d.url)) return;
    const warning = d.url.startsWith(`${this.browser.getURL("warning.html")}?`) ? new URL(d.url).searchParams : null;
    tab.shown = warning?.get("u") ?? d.url;
    tab.entries = warning ? entriesBehind(warning) + 1 : 1;
    tab.covered = warning !== null;
    if (warning) tab.warned = warning.get("s");
  }

  /**
   * The core answers a limited number of questions a minute for all tabs together, and a page can start
   * hundreds of navigations a second that never become a page. Past the limit a tab is asked about only
   * when a page has really opened in it.
   */
  private mayAskEarly(tabId: number): boolean {
    const tab = this.tabs.get(tabId);
    if (!tab) return false; // closed meanwhile
    if (!tab.early || this.now() - tab.early.since > 60_000) tab.early = { since: this.now(), count: 0 };
    return ++tab.early.count <= EARLY_QUESTIONS;
  }

  /** A navigation ended without a page. Only when the browser gave it up is the old page still there; otherwise the tab shows an error for the new address. */
  onNavigationFailed(d: { tabId: number; frameId: number; url: string; error: string }): void {
    const tab = this.tabs.get(d.tabId);
    if (d.frameId === 0 && d.error === "net::ERR_ABORTED" && tab?.pending === d.url) delete tab.pending;
  }

  async onNavigation(d: NavigationDetails): Promise<void> {
    if (d.frameId !== 0) return;
    this.track(d);
    if (!isCheckable(askedForm(d.url))) return;
    const key = await keyOf(d.url);
    if (await this.overrides.active(key)) return;

    const entry = await this.cache.get(key);
    if (!entry) {
      if (!d.committed && !this.mayAskEarly(d.tabId)) return;
      const judged = (reply: Reply): Promise<void> => this.judged(d.tabId, d.url, key, reply);
      await judged(await this.link.request({ type: "check_url", url: askedForm(d.url) }, undefined, (reply) => void judged(reply)));
      return;
    }
    if (isBad(entry.state)) await this.warn(d.tabId, d.url, key, entry.state);
  }

  /** The agent's answer about a page, in time or late. */
  private async judged(tabId: number, url: string, key: string, reply: Reply): Promise<void> {
    if (reply.type !== "verdict") {
      this.afterFailure(reply.type === "error" ? reply.error : "unexpected");
      return;
    }
    this.coreDown = false;
    this.badge("ok");
    if (reply.state === "ERROR") return; // the analysis failed: nothing was judged, so ask again on the next visit
    const entry = await this.remember(url, key, reply);
    if (reply.deeperAfterS !== undefined) this.askAgainLater(tabId, url, key, entry.state, reply.deeperAfterS);
    if (isBad(entry.state)) await this.warn(tabId, url, key, entry.state);
    else await this.removeRule(key); // judged bad before, not any more
  }

  /** The verdict goes under the key of the whole URL. BENIGN about only the start of a URL is not kept: the rest was not read. */
  private remember(url: string, key: string, reply: VerdictReply): Promise<Entry> {
    const state = reply.state === "BENIGN" && askedForm(url) !== url ? "UNKNOWN" : reply.state;
    return this.cache.put(key, { state, score: reply.score, reasons: reply.reasons, explanation: reply.explanation });
  }

  /**
   * DA5 1b: the agent is opening this page in its sandbox, which takes longer than the first answer,
   * and a cached UNKNOWN is otherwise not asked about again for minutes. So ask ONCE more when that
   * look is due. The new answer can only make the tab's warning graver (UNKNOWN < SUSPICIOUS <
   * MALICIOUS): an equal, lower or failed answer changes nothing, and nothing is ever asked a third
   * time. A tab that has moved on is left alone. If the browser stops the worker before the timer
   * fires, the re-ask is lost and the verdict arrives with the next check, as before.
   */
  private askAgainLater(tabId: number, url: string, key: string, had: State, seconds: number): void {
    const waiting = `${tabId} ${url}`;
    if (this.reasking.has(waiting)) return; // the same navigation reported twice (before and after commit)
    this.reasking.add(waiting);
    this.later(async () => {
      if (!this.reasking.delete(waiting)) return; // asked already
      if (!this.isOn(tabId, url) || (await this.overrides.active(key))) return; // moved on, or closed
      const answered = async (reply: Reply): Promise<void> => {
        if (reply.type !== "verdict") {
          this.afterFailure(reply.type === "error" ? reply.error : "unexpected");
          return;
        }
        if (gravity(reply.state) <= gravity(had)) return;
        const entry = await this.remember(url, key, reply);
        await this.removeRule(key); // an older rule would still name the lower state
        await this.warn(tabId, url, key, entry.state);
      };
      await answered(await this.link.request({ type: "check_url", url: askedForm(url) }, undefined, (reply) => void answered(reply)));
    }, seconds * 1000);
  }

  /** A redirect rule for the next visit, and the warning page in the tab if it is still on this page and the user has not chosen to continue. */
  private async warn(tabId: number, url: string, key: string, state: State): Promise<void> {
    await this.installRule(url, key, state);
    if (this.isOn(tabId, url) && !(await this.overrides.active(key))) {
      const tab = this.tabs.get(tabId);
      if (tab?.warned === state) return; // the browser reports a navigation twice: warned already
      if (tab) tab.warned = state;
      const behind = tab?.shown === url ? (tab.entries ?? 0) : 0;
      await this.browser.updateTab(tabId, this.warningUrl(url, key, state, behind)).catch(() => void delete tab?.warned);
      this.later(() => this.insist(tabId, url, key, state), APPEARS_MS);
    }
  }

  /**
   * A page can call off the move to the warning page: by starting navigations of its own in a loop, or
   * with a "Leave site?" prompt. If the bad page is still what the tab shows, the whole tab is replaced.
   */
  private async insist(tabId: number, url: string, key: string, state: State): Promise<void> {
    if (await this.overrides.active(key)) return;
    const tab = this.tabs.get(tabId);
    if (!tab || tab.shown !== url || tab.covered) return;
    tab.covered = true;
    await this.browser.replaceTab(tabId, this.warningUrl(url, key, state)).catch(() => void delete tab.covered);
  }

  /**
   * From the warning page: the user clicked "continue anyway". Allowed only for a URL this extension
   * itself judged bad (the cached verdict decides the state, never the caller), and only if the agent
   * recorded it. A page cannot invent an override by sending its own URL and state. With `mistake`
   * the user also says the warning was wrong: the core records the verdict as a false alarm (H1 B3).
   */
  async override(url: string, mistake = false): Promise<{ ok: boolean }> {
    const asked = askedForm(url);
    if (!isCheckable(asked)) return { ok: false };
    const entry = await this.cache.get(await keyOf(url));
    if (!entry || !isBad(entry.state)) return { ok: false };
    const state = entry.state;
    const reply = await this.link.request({ type: "override", url: asked, state, minutes: 15, ...(mistake ? { mistake: true } : {}) });
    if (reply.type !== "override_ok") {
      this.afterFailure(reply.type === "error" ? reply.error : "unexpected");
      return { ok: false };
    }
    const until = Date.parse(reply.expires_at);
    if (!Number.isFinite(until) || until <= this.now()) return { ok: false };
    const key = await keyOf(url);
    await this.overrides.allow(key, until);
    await this.removeRule(key);
    return { ok: true };
  }

  /** The agent answers this one without its engine, so an answer is not yet protection: the agent says whether the engine is there, the last check whether pages are judged. */
  async status(): Promise<{ agent: LinkState; judged: number; waiting: number; core: LinkState }> {
    const reply = await this.link.request({ type: "status" }, 3000);
    if (reply.type === "status") {
      const down = this.coreDown || reply.core === "down";
      this.badge(down ? "core" : "ok");
      return { agent: "up", judged: reply.judged, waiting: reply.waiting, core: down ? "down" : "up" };
    }
    this.afterFailure(reply.type === "error" ? reply.error : "unexpected");
    return { agent: "down", judged: 0, waiting: 0, core: "down" };
  }

  forgetTab(tabId: number): void {
    this.tabs.delete(tabId);
  }

  /** Any answer means the agent is there; whether pages are judged is a different question. */
  linkChanged(state: LinkState): void {
    this.badge(state === "down" ? "down" : this.coreDown ? "core" : "ok");
  }

  badge(state: "ok" | "down" | "core"): void {
    if (state === "ok") this.browser.setBadge("", "#000000", "Lynceus is protecting this browser");
    else if (state === "down") this.browser.setBadge("!", "#c62828", "Lynceus is not protecting this browser: the agent is not running");
    else this.browser.setBadge("?", "#b26a00", "Lynceus agent is running but cannot reach its analysis engine");
  }

  private afterFailure(code: string): void {
    if (code === AGENT_DOWN || code === AGENT_SLOW) this.badge("down");
    else if (code === "core_unavailable") {
      this.coreDown = true;
      this.badge("core");
    }
    // anything else (a refusal of one message) says nothing about protection
  }

  private async installRule(url: string, key: string, state: State): Promise<void> {
    const plain = url.split("#")[0] ?? url;
    if (/[*^|]/.test(plain) || plain.length > MAX_SHOWN) return; // not expressible as an exact URL filter: the tab redirect still applies
    try {
      await this.tidied;
      const slot = await this.rules.take(key, MAX_RULES);
      const target = new URL(this.warningUrl(url, key, state));
      await this.browser.updateSessionRules({
        removeRuleIds: [...slot.evicted, slot.id], // a rule already there is written anew: it may name an older state
        addRules: [
          {
            id: slot.id,
            priority: 1,
            action: { type: "redirect" as chrome.declarativeNetRequest.RuleActionType, redirect: { extensionPath: target.pathname + target.search } },
            condition: { urlFilter: `|${plain}|`, isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType] },
          },
        ],
      });
    } catch {
      await this.rules.release(key); // without site access this can be refused: the tab redirect is the fallback
    }
  }

  private async removeRule(key: string): Promise<void> {
    const id = await this.rules.release(key);
    if (id !== null) await this.browser.updateSessionRules({ removeRuleIds: [id] }).catch(() => undefined);
  }
}

export type { Entry };
