import type { ScanResult } from "../engine/index.ts";
import type { CheckId, CheckStatus, Verdict } from "../engine/types.ts";

const checkTitles = {
  url: "URL validation",
  lexical: "URL structure",
  unicode: "Unicode hostname",
  brand: "Brand impersonation",
} satisfies Partial<Record<CheckId, string>>;

const checkStatuses: Record<CheckStatus, string> = {
  complete: "Completed",
  unavailable: "Incomplete",
  unsupported: "Unsupported",
  skipped: "Skipped",
};

export function displayedChecks(scan: ScanResult) {
  return scan.checks.flatMap((check) =>
    check.id === "model" || check.id === "reputation"
      ? []
      : [
          {
            ...check,
            title: checkTitles[check.id],
            label: checkStatuses[check.status],
          },
        ],
  );
}

export function renderHostDomain(
  parent: HTMLElement,
  host: NonNullable<ScanResult["host"]>,
) {
  const label = document.createElement("span");
  label.className = "domain-label";
  label.textContent = host.registrableDomain
    ? "Registrable domain"
    : "Hostname";
  const address = document.createElement("bdi");
  address.className = "split-host";
  address.dir = "ltr";
  const domain = host.registrableDomain ?? host.ascii;
  const suffix = "." + domain;
  const hasSubdomain = host.ascii.endsWith(suffix);
  const heading = [label];
  if (hasSubdomain) {
    const value = document.createElement("bdi");
    value.className = "registrable-value";
    value.textContent = domain;
    label.append(document.createTextNode(" "), value);
    const fullLabel = document.createElement("span");
    fullLabel.className = "visually-hidden";
    fullLabel.textContent = "Full hostname";
    heading.push(fullLabel);
  }
  if (hasSubdomain) {
    const subdomain = document.createElement("span");
    subdomain.className = "subdomain";
    subdomain.textContent = host.ascii.slice(0, -domain.length);
    address.append(subdomain, document.createElement("wbr"));
  }
  const owned = document.createElement("strong");
  owned.textContent = domain;
  address.append(owned);
  parent.replaceChildren(...heading, address);
}

function structuralFinding(code: string) {
  return (
    code === "brand-embedded-domain" || code === "brand-reference-components"
  );
}

export function primaryFindings(scan: ScanResult) {
  return scan.evidence.filter(
    (e) => e.strength !== "context" || structuralFinding(e.code),
  );
}

export function coverageNotice(scan: ScanResult) {
  return scan.input === "valid" && scan.coverage !== "local"
    ? "Some local checks did not complete or do not apply to this address."
    : "";
}

const titles: Record<Verdict, string> = {
  "invalid-input": "Invalid URL",
  "unsupported-input": "Unsupported URL",
  "high-risk-indicators": "High-risk URL indicators",
  "suspicious-indicators": "Suspicious URL indicators",
  "no-indicators": "No suspicious URL indicators detected",
  incomplete: "URL analysis incomplete",
  unavailable: "URL analysis unavailable",
};

export function urlFinding(scan: ScanResult) {
  return contextualTitle(scan, titles[scan.verdict]);
}
export function evidenceGroups(scan: ScanResult) {
  return {
    actionable: scan.evidence.filter((e) => e.strength !== "context"),
    structural: scan.evidence.filter(
      (e) => e.strength === "context" && structuralFinding(e.code),
    ),
    informational: scan.evidence.filter(
      (e) => e.strength === "context" && !structuralFinding(e.code),
    ),
    uncorroboratedResemblance: scan.evidence.some(
      (e) =>
        e.strength === "context" &&
        (structuralFinding(e.code) || (e.match && !e.match.corroborated)),
    ),
  };
}
export function contextualTitle(scan: ScanResult, fallback: string) {
  return scan.verdict === "no-indicators" &&
    evidenceGroups(scan).uncorroboratedResemblance
    ? "No actionable URL indicators detected"
    : fallback;
}
