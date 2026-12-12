import { initTheme } from "../ui/theme.ts";
import {
  evidenceGroups,
  contextualTitle,
  coverageNotice,
  displayedChecks,
  renderHostDomain,
} from "../evidence/presentation.ts";
import { inputMessages } from "../engine/index.ts";
import { advancedEvidence } from "../engine/explanation.ts";
import "./popup.css";
import {
  createScanner,
  type TabsApi,
  type WindowApi,
  type Output,
} from "./controller.ts";
declare const chrome: { tabs: TabsApi; windows: WindowApi };
const result = document.querySelector<HTMLElement>("#result")!;
const input = document.querySelector<HTMLInputElement>("#url")!;
const current = document.querySelector<HTMLButtonElement>("#current")!;
const headings: Record<string, string> = {
  "invalid-input": "Check the address",
  "unsupported-input": "Address outside analysis",
  "high-risk-indicators": "High-risk indicators",
  "suspicious-indicators": "Suspicious indicators",
  "no-indicators": "No suspicious URL indicators detected",
  incomplete: "Analysis incomplete",
  unavailable: "Analysis unavailable",
};
function text(tag: string, value: string, parent: HTMLElement) {
  const element = document.createElement(tag);
  element.textContent = value;
  parent.append(element);
  return element;
}
function render(output: Output) {
  result.removeAttribute("data-verdict");
  result.replaceChildren();
  result.hidden = output === null;
  if (!output) return;
  if ("error" in output) {
    text("p", output.error, result);
    return;
  }
  const r = output.result;
  result.dataset.verdict = r.verdict;
  text(
    "p",
    output.source === "current"
      ? "Current website · URL snapshot"
      : "Manually entered address",
    result,
  );
  text("h2", contextualTitle(r, headings[r.verdict]!), result);
  if (r.host) {
    const domain = text("p", "", result);
    domain.className = "result-domain";
    renderHostDomain(domain, r.host);
  }
  if (r.host && r.host.ascii !== r.host.unicode) {
    const spelling = text("p", "Unicode ", result);
    text("bdi", r.host.unicode, spelling);
    spelling.append(document.createTextNode(" · ASCII "));
    text("bdi", r.host.ascii, spelling);
  }
  if (r.issue) text("p", inputMessages[r.issue], result);
  const details = document.createElement("details");
  text("summary", "Evidence and check status", details);
  if (r.host) text("bdi", r.host.unicode, details);
  const groups = evidenceGroups(r);
  for (const [label, items] of [
    ["Actionable security indicators", groups.actionable],
    ["Informational findings", groups.informational],
  ] as const) {
    if (!items.length) continue;
    const parent =
      label === "Actionable security indicators" ? result : details;
    text("h3", label, parent);
    for (const e of items) {
      text("p", e.explanation, parent);
      for (const line of advancedEvidence(e)) text("p", line, details);
    }
  }
  for (const finding of groups.structural)
    text("p", finding.explanation, result);
  const incomplete = coverageNotice(r);
  if (incomplete) text("p", incomplete, result);
  if (groups.uncorroboratedResemblance && !groups.structural.length)
    text(
      "p",
      "Resemblance exists, but corroboration is insufficient for an actionable warning.",
      details,
    );
  const action = text("p", r.action, result);
  action.className = "next-action";
  result.append(details);
  for (const c of displayedChecks(r))
    text(
      "p",
      c.title + " · " + c.label + (c.detail ? ". " + c.detail : ""),
      details,
    );
  text(
    "p",
    "Detection data · " + Object.values(r.version).join(" / "),
    details,
  );
}
const scanner = createScanner(chrome.tabs, chrome.windows, render);
input.addEventListener("input", scanner.clear);
current.addEventListener("click", () => {
  void scanner.current();
});
document.querySelector("#form")!.addEventListener("submit", (e) => {
  e.preventDefault();
  scanner.manual(input.value);
});
document.querySelector("#clear")!.addEventListener("click", () => {
  input.value = "";
  scanner.clear();
  current.focus();
});
initTheme();
window.addEventListener("pagehide", () => {
  input.value = "";
  scanner.clear();
});
