import type { BrandMatch, Evidence, EvidenceCode, ParsedUrl } from "./types.ts";
import {
  analyzeScripts,
  compareCharacters,
  confusableSkeleton,
} from "./unicode.ts";
import { lexicalFeatures } from "./lexical.ts";
import { oneEditKind } from "./fuzzy.ts";
import { parseUrl } from "./url.ts";
import data from "./data/brands-2.json" with { type: "json" };

export const BRAND_VERSION = data.version;
export const brandRegistry = data.entries;
const prepared = brandRegistry.map((entry) => ({
  ...entry,
  skeletons: entry.tokens.map((token) => confusableSkeleton(token)),
}));
const hadBrandToken = (labels: readonly string[], token: string) =>
  labels.some((label) => label.toLowerCase().split("-").includes(token));
const affixes = new Set([
  "login",
  "signin",
  "secure",
  "verify",
  "account",
  "support",
  "payment",
  "update",
]);
function attachedToken(label: string, token: string): boolean {
  if (token.length < 5) return false;
  return (
    (label.startsWith(token) && affixes.has(label.slice(token.length))) ||
    (label.endsWith(token) && affixes.has(label.slice(0, -token.length)))
  );
}

export function brandEvidence(
  url: ParsedUrl,
  embeddedDomainWarning = false,
  corroborated = lexicalFeatures(url).signInContext === 1,
): {
  evidence: Evidence[];
  matches: BrandMatch[];
} {
  const label = url.registrableLabel?.toLowerCase();
  const evidence: Evidence[] = [],
    matches: BrandMatch[] = [];
  if (!label) return { evidence, matches };
  const nonAscii = /\P{ASCII}/u.test(label);
  const skeleton = confusableSkeleton(label);
  const script = nonAscii ? analyzeScripts(label).single : null;
  const leading =
    url.registrableDomain && url.subdomainLabels.length
      ? url.asciiHost.slice(0, -url.registrableDomain.length - 1)
      : "";

  // Only complete path segments and complete query values can name a verified
  // domain here. Never render those user-supplied components.
  const pathNames = new Set(url.path.toLowerCase().split("/"));
  const queryNames = new Set<string>();
  for (const value of new URLSearchParams(url.query).values()) {
    if (/^https?:\/\//iu.test(value)) {
      const nested = parseUrl(value);
      if (nested.status === "valid" && nested.url.registrableDomain)
        queryNames.add(nested.url.registrableDomain);
    } else if (/^[a-z\d.-]+$/iu.test(value))
      queryNames.add(value.toLowerCase());
  }

  for (const entry of prepared) {
    const { brand } = entry;
    if (entry.official.some((domain) => url.registrableDomain === domain)) {
      matches.push({ brand, relationship: "official" });
      continue;
    }
    if (entry.authorized.some((host) => host === url.asciiHost)) {
      matches.push({ brand, relationship: "authorized" });
      evidence.push({
        code: "authorized-service",
        source: "brand",
        strength: "context",
        severity: "info",
        brand,
        explanation:
          brand +
          " documents this exact service hostname. This relationship does not establish the safety of its content.",
      });
      continue;
    }
    if (
      entry.related.some(
        (host) => url.asciiHost === host || url.asciiHost.endsWith("." + host),
      )
    ) {
      matches.push({ brand, relationship: "related" });
      evidence.push({
        code: "related-user-hosting",
        source: "brand",
        strength: "context",
        severity: "info",
        brand,
        explanation:
          brand +
          " operates this hosting platform. Individual sites can be published by third parties.",
      });
    }
    const signals: Evidence[] = [];
    // Keep the registrable domain and private suffix outside this exact label
    // match. The historical warning experiment still promotes only a prefix.
    const embedded = entry.official.find(
      (domain) => leading && ("." + leading + ".").includes("." + domain + "."),
    );
    if (embedded) {
      const prefix = leading === embedded || leading.startsWith(embedded + ".");
      const warned = embeddedDomainWarning && prefix;
      signals.push({
        code: "brand-embedded-domain",
        source: "brand",
        strength: warned ? "indicator" : "context",
        severity: warned ? "warning" : "info",
        brand,
        explanation:
          embedded +
          (prefix
            ? " appears at the start of the hostname"
            : " appears inside the subdomain") +
          ", but the registrable domain is " +
          url.registrableDomain +
          ". Verify the destination through " +
          brand +
          "'s official website.",
      });
    }
    const inPath = entry.official.find((domain) => pathNames.has(domain));
    const inQuery = entry.official.find((domain) => queryNames.has(domain));
    if (inPath || inQuery)
      evidence.push({
        code: "brand-reference-components",
        source: "brand",
        strength: "context",
        severity: "info",
        brand,
        explanation:
          [
            inPath && inPath + " appears in the path",
            inQuery && inQuery + " is referenced in the query",
          ]
            .filter(Boolean)
            .join(". ") +
          ". The current address is on " +
          url.registrableDomain +
          ". Check the hostname before opening the link or sharing information.",
      });
    for (const [index, token] of entry.tokens.entries()) {
      const add = (
        code: EvidenceCode,
        technique: NonNullable<Evidence["match"]>["technique"],
        explanation: string,
        strong = false,
        edit?: string,
      ) => {
        signals.push({
          code,
          source: "brand",
          strength: strong ? "strong" : corroborated ? "indicator" : "context",
          severity: strong || corroborated ? "warning" : "info",
          brand,
          explanation:
            explanation +
            (strong
              ? ""
              : corroborated
                ? " Sign-in or verification wording corroborates the name resemblance. The relationship is unverified."
                : " Name resemblance alone does not establish impersonation. The relationship is unverified."),
          match: { technique, token, corroborated, ...(edit ? { edit } : {}) },
          ...(technique.endsWith("skeleton")
            ? { comparison: compareCharacters(label, token) }
            : {}),
        });
      };
      if (label !== token && skeleton === entry.skeletons[index]) {
        const code: EvidenceCode = nonAscii
          ? script && script !== "Latn"
            ? "whole-script-brand"
            : "brand-homograph"
          : "brand-ascii-skeleton";
        add(
          code,
          nonAscii ? "unicode-skeleton" : "ascii-skeleton",
          "The registrable label visually resembles " +
            brand +
            " under the pinned Unicode confusable mapping, outside its verified domains.",
          nonAscii,
        );
      } else if (label === token || hadBrandToken([label], token)) {
        add(
          "brand-domain-token",
          "exact-token",
          "The registrable label contains the verified " + brand + " name.",
        );
      } else if (attachedToken(label, token)) {
        add(
          "brand-attached-token",
          "bounded-affix",
          "The registrable label attaches a service-action word to " +
            brand +
            ".",
        );
      } else if (token.length >= 5 && /^[a-z0-9]+$/u.test(label)) {
        const edit = oneEditKind(label, token);
        if (edit)
          add(
            "brand-typo",
            "one-edit-with-adjacent-swap",
            "The registrable label differs from " +
              brand +
              " by one " +
              edit +
              ".",
            false,
            edit,
          );
      }
      if (hadBrandToken(url.subdomainLabels, token))
        add(
          "brand-in-subdomain",
          "subdomain-token",
          brand + " appears to the left of the actual registrable domain.",
        );
    }
    if (signals.length) {
      matches.push({ brand, relationship: "similarity" });
      evidence.push(...signals);
    }
  }
  return { evidence, matches };
}
