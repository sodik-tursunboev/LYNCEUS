// The toolbar popup: is the agent there?
const set = (id: string, value: string): void => {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
};

export async function render(): Promise<void> {
  try {
    const s = (await chrome.runtime.sendMessage({ type: "status" })) as { agent?: string; core?: string; judged?: number; waiting?: number } | undefined;
    if (s?.agent === "up" && s.core === "down") {
      set("head", "Lynceus is not protecting this browser");
      set("line", "The Lynceus agent is running but cannot reach its analysis engine. Pages open as normal and are not checked.");
    } else if (s?.agent === "up") {
      set("head", "Lynceus is protecting this browser");
      set("line", `Files judged: ${s.judged ?? 0}. Waiting: ${s.waiting ?? 0}.`);
    } else {
      set("head", "Lynceus is not protecting this browser");
      set("line", "The Lynceus agent is not running. Pages open as normal and are not checked.");
    }
  } catch {
    set("head", "Lynceus is not protecting this browser");
    set("line", "The extension could not reach its background worker.");
  }
}

if (typeof document !== "undefined" && document.getElementById("head")) void render();
