import { analyzeParsedUrl } from "./index.ts";
import {
  compareCharacters,
  confusableSkeleton,
  visibleHostname,
} from "./unicode.ts";
import { parseUrl } from "./url.ts";
import type { ParsedUrl } from "./types.ts";

function inspectAddress(parsed: ParsedUrl) {
  const url = new URL(parsed.canonical);
  const scan = analyzeParsedUrl({ status: "valid", url: parsed });
  return {
    hostname: url.hostname,
    unicode:
      visibleHostname(parsed.unicodeHost) + (parsed.trailingDot ? "." : ""),
    subdomain: visibleHostname(parsed.subdomainLabels.join(".")),
    domain: parsed.registrableDomain,
    origin: url.origin,
    scheme: parsed.scheme,
    port: url.port || (parsed.scheme === "https" ? "443" : "80"),
    brands: scan.brands,
    brandFindings: scan.evidence.filter(
      (finding) => finding.source === "brand",
    ),
  };
}

function looksAlike(a: string, b: string) {
  return a !== b && confusableSkeleton(a) === confusableSkeleton(b);
}

export function compareAddresses(address: string, reference: string) {
  const left = parseUrl(address);
  const right = parseUrl(reference);
  if (left.status !== "valid" || right.status !== "valid")
    return {
      status: "invalid" as const,
      addressIssue: left.status === "valid" ? null : left.issue,
      referenceIssue: right.status === "valid" ? null : right.issue,
    };

  const observed = inspectAddress(left.url);
  const expected = inspectAddress(right.url);
  const leftLabel = left.url.unicodeLabels.join(".");
  const rightLabel = right.url.unicodeLabels.join(".");
  const leftDomain = left.url.registrableLabel;
  const rightDomain = right.url.registrableLabel;
  const hostResemblance = looksAlike(leftLabel, rightLabel);
  const domainResemblance =
    leftDomain !== null &&
    rightDomain !== null &&
    looksAlike(leftDomain, rightDomain);
  const confusables = domainResemblance
    ? compareCharacters(leftDomain, rightDomain).slice(0, 6)
    : hostResemblance
      ? compareCharacters(leftLabel, rightLabel).slice(0, 6)
      : [];
  return {
    status: "valid" as const,
    observed,
    expected,
    sameDomain:
      observed.domain && expected.domain
        ? observed.domain === expected.domain
        : null,
    sameHostname: observed.hostname === expected.hostname,
    sameOrigin: observed.origin === expected.origin,
    hostResemblance,
    domainResemblance,
    confusables,
  };
}
