import {
  evidenceGroups,
  contextualTitle,
  coverageNotice,
  displayedChecks,
  renderHostDomain,
} from "../evidence/presentation.ts";
import { connectComparison } from "./comparison.ts";
import { advancedEvidence } from "../engine/explanation.ts";
import { analyzeUrl, inputMessages, type ScanResult } from "../engine/index.ts";
import type { Evidence, Verdict } from "../engine/types.ts";

const scanner = document.querySelector<HTMLFormElement>("#scanner");
const input = document.querySelector<HTMLInputElement>("#url");
const clear = document.querySelector<HTMLButtonElement>("#clear");
const result = document.querySelector<HTMLElement>("#result");
const verdictTitle = document.querySelector<HTMLElement>("#verdict");
const guidance = document.querySelector<HTMLElement>("#guidance");
const feedback = document.querySelector<HTMLElement>("#input-feedback");
const announcement = document.querySelector<HTMLElement>("#announcement");
const hostDetails = document.querySelector<HTMLDListElement>("#host-details");
const destination = document.querySelector<HTMLElement>("#destination")!;
const hostDomain = document.querySelector<HTMLElement>("#host-domain")!;
const hostnameSpelling =
  document.querySelector<HTMLElement>("#hostname-spelling")!;
const hostnameDetails =
  document.querySelector<HTMLDetailsElement>("#hostname-details")!;
const placement = document.querySelector<HTMLElement>("#placement")!;
const coverageNote = document.querySelector<HTMLElement>("#coverage-note")!;
const evidenceSection =
  document.querySelector<HTMLElement>("#evidence-section");
const evidenceList = document.querySelector<HTMLUListElement>("#evidence");
const emptyEvidence = document.querySelector<HTMLElement>("#empty-evidence");
const checkList = document.querySelector<HTMLUListElement>("#checks");
if (
  !scanner ||
  !input ||
  !clear ||
  !result ||
  !verdictTitle ||
  !guidance ||
  !feedback ||
  !announcement ||
  !hostDetails ||
  !evidenceSection ||
  !evidenceList ||
  !emptyEvidence ||
  !checkList
) {
  throw new Error("The local scanner interface could not be initialized.");
}

const titles: Record<Verdict, string> = {
  "invalid-input": "Invalid input",
  "unsupported-input": "Unsupported input",
  "high-risk-indicators": "High-risk indicators",
  "suspicious-indicators": "Suspicious indicators",
  "no-indicators": "No suspicious indicators detected",
  incomplete: "Analysis incomplete",
  unavailable: "Analysis unavailable",
};
const strengthTitles = {
  context: "Context",
  indicator: "Indicator",
  strong: "Strong indicator",
} as const;

function text(tag: string, value: string) {
  const element = document.createElement(tag);
  element.textContent = value;
  return element;
}

function evidenceItem(signal: Evidence): HTMLLIElement {
  const row = document.createElement("li");
  const strength = text("span", strengthTitles[signal.strength]);
  strength.className = "strength";
  row.dataset.strength = signal.strength;
  row.append(strength, text("p", signal.explanation));
  if (signal.comparison?.length) {
    const comparison = document.createElement("ul");
    comparison.className = "comparison";
    comparison.setAttribute("aria-label", "Confusable character comparison");
    for (const pair of signal.comparison) {
      const item = document.createElement("li");
      item.append(
        text("bdi", pair.observed),
        text("span", " (" + pair.codePoint + ") resembles "),
        text("bdi", pair.resembles),
      );
      comparison.append(item);
    }
    row.append(comparison);
  }
  const advanced = advancedEvidence(signal);
  if (advanced.length) {
    const details = document.createElement("details");
    details.append(text("summary", "Matching technique and character details"));
    for (const line of advanced) details.append(text("p", line));
    row.append(details);
  }
  return row;
}

function display(scan: ScanResult): void {
  if (
    !result ||
    !verdictTitle ||
    !guidance ||
    !feedback ||
    !announcement ||
    !input ||
    !hostDetails ||
    !evidenceSection ||
    !evidenceList ||
    !emptyEvidence ||
    !checkList
  )
    return;
  const title = contextualTitle(scan, titles[scan.verdict]);
  const error = scan.issue ? inputMessages[scan.issue] : "";
  verdictTitle.textContent = title;
  guidance.textContent = scan.action;
  feedback.textContent = error;
  feedback.hidden = !error;
  input.setAttribute("aria-invalid", error ? "true" : "false");
  announcement.textContent = error
    ? title + ". " + error
    : title + ". " + scan.action;
  result.dataset.verdict = scan.verdict;
  hostDetails.replaceChildren();
  hostDetails.hidden = !scan.host;
  hostnameDetails.hidden = !scan.host;
  hostnameDetails.open = false;
  destination.hidden = !scan.host;
  hostDomain.replaceChildren();
  if (scan.host) renderHostDomain(hostDomain, scan.host);
  hostnameSpelling.replaceChildren();
  hostnameSpelling.hidden = !scan.host || scan.host.ascii === scan.host.unicode;
  if (scan.host && !hostnameSpelling.hidden)
    hostnameSpelling.append(
      document.createTextNode("Unicode "),
      text("bdi", scan.host.unicode),
      document.createTextNode(" · ASCII "),
      text("bdi", scan.host.ascii),
    );
  const grouped = evidenceGroups(scan);
  placement.hidden = !grouped.structural.length;
  placement.replaceChildren(
    text("h3", "Domain placement and references"),
    ...grouped.structural.map((finding) => text("p", finding.explanation)),
  );
  coverageNote.textContent = coverageNotice(scan);
  coverageNote.hidden = !coverageNote.textContent;
  if (scan.host) {
    const { ascii, unicode, registrableDomain, publicSuffix } = scan.host;
    const details = [
      ["Registrable domain", registrableDomain ?? "Unavailable"],
      ["Public suffix", publicSuffix ?? "Unavailable"],
      ["ASCII hostname", ascii],
      ...(ascii === unicode ? [] : [["Unicode hostname", unicode]]),
      ...scan.brands
        .filter((brand) => brand.relationship !== "similarity")
        .map(({ brand, relationship }) => [
          "Brand reference",
          brand +
            (relationship === "official"
              ? " official domain"
              : relationship === "authorized"
                ? " documented service"
                : " hosting platform"),
        ]),
    ] as const;
    for (const [label, value] of details) {
      if (label === undefined || value === undefined) continue;
      const definition = document.createElement("dd");
      definition.append(text("bdi", value));
      hostDetails.append(text("dt", label), definition);
    }
  }
  evidenceList.replaceChildren(...grouped.actionable.map(evidenceItem));
  document
    .querySelector("#information")!
    .replaceChildren(...grouped.informational.map(evidenceItem));
  document.querySelector<HTMLElement>("#information-heading")!.hidden =
    !grouped.informational.length;
  (document.querySelector("#resemblance-note") as HTMLElement).hidden =
    !grouped.uncorroboratedResemblance || !!grouped.structural.length;
  document.querySelector<HTMLElement>("#evidence-heading")!.hidden =
    !grouped.actionable.length && !!scan.evidence.length;
  evidenceSection.hidden = scan.input !== "valid";
  emptyEvidence.hidden = scan.evidence.length > 0;
  checkList.replaceChildren(
    ...displayedChecks(scan).map((check) => {
      const item = document.createElement("li");
      const status = text("span", check.label);
      status.dataset.status = check.status;
      item.append(text("span", check.title), status);
      if (check.detail) item.append(text("small", check.detail));
      return item;
    }),
  );
  result.hidden = false;
}

const resetComparison = connectComparison(input);

scanner.addEventListener("submit", (event) => {
  event.preventDefault();
  display(analyzeUrl(input.value));
});
const clearResult = () => {
  input.removeAttribute("aria-invalid");
  feedback.hidden = true;
  feedback.textContent = "";
  result.hidden = true;
  verdictTitle.textContent = "";
  guidance.textContent = "";
  hostDetails.replaceChildren();
  hostDomain.replaceChildren();
  hostnameSpelling.replaceChildren();
  placement.replaceChildren();
  coverageNote.replaceChildren();
  evidenceList.replaceChildren();
  document.querySelector("#information")!.replaceChildren();
  checkList.replaceChildren();
  announcement.textContent = "";
};
input.addEventListener("input", clearResult);
clear.addEventListener("click", () => {
  input.value = "";
  resetComparison();
  clearResult();
  announcement.textContent = "Input and results cleared.";
  input.focus();
});

export function resetScanner() {
  input!.value = "";
  resetComparison();
  input!.dispatchEvent(new Event("input"));
}

export function acceptAddress(value: string, analyze: boolean) {
  input!.value = value;
  input!.dispatchEvent(new Event("input"));
  input!.focus();
  if (analyze) scanner!.requestSubmit();
}
