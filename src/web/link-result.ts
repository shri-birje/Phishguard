import { inputMessages, type ScanResult } from "../engine/index.ts";
import {
  coverageNotice,
  primaryFindings,
  renderHostDomain,
  urlFinding,
} from "../evidence/presentation.ts";

export function renderLinkResult(parent: HTMLElement, scan: ScanResult) {
  const paragraph = (value: string) => {
    const element = document.createElement("p");
    element.textContent = value;
    parent.append(element);
    return element;
  };
  parent.dataset.verdict = scan.verdict;
  const title = document.createElement("h3");
  title.textContent = urlFinding(scan);
  parent.append(title);
  if (scan.host) {
    const domain = paragraph("");
    domain.className = "link-domain";
    renderHostDomain(domain, scan.host);
    if (scan.host.ascii !== scan.host.unicode) {
      const unicode = document.createElement("bdi");
      unicode.textContent = scan.host.unicode;
      paragraph("Unicode hostname ").append(unicode);
    }
  }
  if (scan.issue) paragraph(inputMessages[scan.issue]);
  for (const finding of primaryFindings(scan)) paragraph(finding.explanation);
  const incomplete = coverageNotice(scan);
  if (incomplete) paragraph(incomplete);
  paragraph(scan.action);
}
