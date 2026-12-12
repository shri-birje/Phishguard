import { renderLinkResult } from "./link-result.ts";
import { analyzeJob } from "../recruitment/index.ts";
import { claimedBrand } from "../recruitment/identity.ts";
import { guidance } from "../recruitment/guidance.ts";
const form = document.querySelector<HTMLFormElement>("#job-form")!;
const input = document.querySelector<HTMLTextAreaElement>("#job-text")!;
const employer = document.querySelector<HTMLInputElement>("#job-employer")!;
const email = document.querySelector<HTMLInputElement>("#job-email")!;
const application = document.querySelector<HTMLInputElement>("#job-url")!;
const result = document.querySelector<HTMLElement>("#job-result")!;
function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  value: string,
  parent: HTMLElement,
) {
  const node = document.createElement(tag);
  node.textContent = value;
  parent.append(node);
  return node;
}
export function clearJob() {
  for (const field of [input, employer, email, application]) field.value = "";
  result.replaceChildren();
  document.querySelector("#job-count")!.textContent = "0 of 24,000 characters.";
}
form.addEventListener("submit", (event) => {
  event.preventDefault();
  const scan = analyzeJob({
    text: input.value,
    employer: employer.value,
    email: email.value,
    application: application.value,
  });
  result.replaceChildren();
  const summary = element("div", "", result);
  summary.className = "panel recruitment-summary";
  summary.dataset.risk = scan.assessment.startsWith("High-risk")
    ? "high"
    : scan.assessment.startsWith("Suspicious")
      ? "warning"
      : "neutral";
  element("h2", scan.assessment, summary);
  element(
    "p",
    "This assessment describes supported indicators. It cannot establish whether a job, recruiter or employer is genuine.",
    summary,
  );
  if (scan.status === "invalid") {
    for (const issue of scan.issues) element("p", issue, summary);
    return;
  }
  for (const [strength, title] of [
    ["actionable", "Actionable security indicators"],
    ["informational", "Informational findings"],
  ] as const) {
    const found = scan.findings.filter((f) => f.strength === strength);
    if (strength === "informational" && !found.length) continue;
    const section = element("section", "", result);
    section.className = "panel";
    element("h3", title, section);
    if (!found.length)
      element(
        "p",
        "No actionable indicator was identified by these bounded checks.",
        section,
      );
    const list = element("ul", "", section);
    list.className = "finding-list";
    for (const finding of found) {
      const row = element("li", "", list);
      element("p", finding.explanation, row);
      if (finding.excerpt) element("blockquote", finding.excerpt, row);
      if (finding.context && finding.context !== "request")
        element(
          "small",
          "Context: " +
            finding.context +
            ". Quoted or negated wording does not clear other findings.",
          row,
        );
    }
  }
  const identities = element("section", "", result);
  identities.className = "panel";
  element("h3", "Employer and domain relationships", identities);
  for (const relation of scan.relationships) {
    element(
      "h4",
      relation.field === "email"
        ? "Recruiter email domain"
        : "Job or application URL",
      identities,
    );
    const labels = {
      "verified-domain-relationship": "Verified domain relationship",
      "unverified-relationship": "Unverified relationship",
      "potential-domain-impersonation": "Potential domain impersonation",
      "recognised-third-party-platform": "Recognised third-party platform",
      "insufficient-information": "Insufficient information",
      invalid: "Invalid or unsupported field",
    };
    element("p", labels[relation.status], identities);
    if (relation.domain) element("bdi", relation.domain, identities);
    element("p", relation.detail, identities);
    if (relation.field === "application" && relation.scan) {
      const link = element("section", "", identities);
      link.className = "link-result";
      renderLinkResult(link, relation.scan);
    }
  }
  if (scan.links.length) {
    element("h4", "Embedded link checks", identities);
    for (const link of scan.links) {
      const row = element("section", "", identities);
      row.className = "link-result";
      renderLinkResult(row, link);
    }
    element(
      "p",
      "Links are displayed as inert text and were not opened. Query strings, fragments and email local parts are not shown.",
      identities,
    );
  }
  const steps = element("section", "", result);
  steps.className = "panel";
  element("h3", "Verify before acting", steps);
  const list = element("ul", "", steps);
  for (const step of [
    "Find the role through an independently obtained official careers page. Confirm the job reference and recruiter through that channel.",
    "Do not share OTPs, passwords or account access. Confirm document necessity and a secure official onboarding route.",
    "Check any fee, deposit or equipment purchase directly with the employer. A refund promise or professional-looking offer letter does not verify it.",
    "Check a staffing agency's authority independently. A personal email address, mismatch, job-platform listing or matching domain alone cannot establish fraud or legitimacy.",
  ])
    element("li", step, list);
  const brand = claimedBrand(employer.value),
    official = guidance.find((g) => g.brand === brand?.brand);
  if (official) {
    element("p", official.note, steps);
    for (const [label, url] of [
      ["Official careers", official.careers],
      ["Official recruitment-fraud guidance", official.fraud],
    ]) {
      const a = element("a", official.brand + " · " + label, steps);
      a.href = url!;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "verified-link";
    }
  }
  const coverage = element("details", "", result);
  coverage.className = "panel";
  element("summary", "Coverage and limitations", coverage);
  element(
    "p",
    scan.characters.toLocaleString() + " characters checked.",
    coverage,
  );
  element(
    "p",
    "English with selected Hindi and Hinglish request forms. Context, quotations, indirect language, unfamiliar employers and distant clauses can be misunderstood. No job existence, sender authentication, employer intent or ghost-job verification is performed.",
    coverage,
  );
  for (const issue of scan.issues) element("p", issue, coverage);
  element(
    "p",
    "Local rules check the text and links for supported warning signs.",
    coverage,
  );
  element(
    "p",
    "Text and recruiter details stay in this page's memory. Clear, switching tools and closing the page discard application state. No destination, mailbox or DNS lookup was performed.",
    coverage,
  );
});
document.querySelector("#job-clear")!.addEventListener("click", () => {
  clearJob();
  input.focus();
});
for (const field of [input, employer, email, application])
  field.addEventListener("input", () => result.replaceChildren());

input.addEventListener("input", () => {
  document.querySelector("#job-count")!.textContent =
    input.value.length.toLocaleString() +
    " of 24,000 characters." +
    (input.value.length > 24000
      ? " Input exceeds the limit; shorten it before analysis."
      : "");
});
input.addEventListener("paste", (event) => {
  const pasted = event.clipboardData?.getData("text");
  if (
    pasted &&
    input.value.length -
      (input.selectionEnd - input.selectionStart) +
      pasted.length >
      24000
  ) {
    event.preventDefault();
    result.replaceChildren();
    document.querySelector("#job-count")!.textContent =
      "Paste exceeds 24,000 characters. Shorten or split the description; nothing was silently truncated.";
  }
});
