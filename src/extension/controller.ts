import { analyzeUrl, type ScanResult } from "../engine/index.ts";

export interface Tab {
  id?: number;
  windowId?: number;
  url?: string;
  status?: string;
  pendingUrl?: string;
}
interface Event<T> {
  addListener(listener: T): void;
  removeListener(listener: T): void;
}
export interface TabsApi {
  query(info: { active: true; currentWindow: true }): Promise<Tab[]>;
  onUpdated: Event<(id: number) => void>;
  onRemoved: Event<(id: number) => void>;
  onActivated: Event<() => void>;
}
export interface WindowApi {
  onFocusChanged: Event<() => void>;
}
export type Output =
  | { result: ScanResult; source: "manual" | "current" }
  | { error: string }
  | null;
const noop = () => {};
export function createScanner(
  tabs: TabsApi,
  windows: WindowApi,
  show: (output: Output) => void,
) {
  let generation = 0;
  let cleanup = noop;
  function clear() {
    generation++;
    cleanup();
    cleanup = noop;
    show(null);
  }
  function manual(value: string) {
    clear();
    try {
      show({ result: analyzeUrl(value), source: "manual" });
    } catch {
      show({ error: "Local analysis could not finish. Clear and try again." });
    }
  }
  async function current() {
    clear();
    const run = generation;
    try {
      const [tab] = await tabs.query({ active: true, currentWindow: true });
      if (run !== generation) return;
      if (!tab || !Number.isInteger(tab.id)) {
        show({
          error:
            "No active tab is available. Select a website tab and reopen PhishGuard.",
        });
        return;
      }
      if (!tab.url) {
        show({
          error:
            "URL access is unavailable on this tab. Open PhishGuard from the toolbar on a regular website. Reload the installed extension after rebuilding.",
        });
        return;
      }
      if (!/^https?:\/\//iu.test(tab.url)) {
        show({
          error:
            "This browser page or protocol is outside URL analysis. You can enter a web URL below.",
        });
        return;
      }
      if (
        tab.status === "loading" ||
        (tab.pendingUrl && tab.pendingUrl !== tab.url)
      ) {
        show({
          error:
            "This tab is loading or navigating. Wait for it to finish and check again.",
        });
        return;
      }
      const invalidate = () => {
        if (run === generation) {
          clear();
          show({ error: "The tab changed. Check this website again." });
        }
      };
      const changed = (id: number) => {
        if (id === tab.id) invalidate();
      };
      tabs.onUpdated.addListener(changed);
      tabs.onRemoved.addListener(changed);
      tabs.onActivated.addListener(invalidate);
      windows.onFocusChanged.addListener(invalidate);
      cleanup = () => {
        tabs.onUpdated.removeListener(changed);
        tabs.onRemoved.removeListener(changed);
        tabs.onActivated.removeListener(invalidate);
        windows.onFocusChanged.removeListener(invalidate);
      };
      const result = analyzeUrl(tab.url);
      const [latest] = await tabs.query({ active: true, currentWindow: true });
      if (run !== generation) return;
      if (
        !latest ||
        latest.id !== tab.id ||
        latest.windowId !== tab.windowId ||
        latest.url !== tab.url ||
        latest.status === "loading" ||
        (latest.pendingUrl && latest.pendingUrl !== latest.url)
      ) {
        invalidate();
        return;
      }
      show({ result, source: "current" });
    } catch {
      if (run === generation) {
        clear();
        show({
          error:
            "The browser could not provide this tab. Reopen PhishGuard from the toolbar on a regular website.",
        });
      }
    }
  }
  return { clear, manual, current };
}
