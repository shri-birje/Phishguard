import { unicodeContext } from "./unicode-context.ts";
import { brandEvidence, BRAND_VERSION } from "./brand.ts";
import {
  lexicalEvidence,
  lexicalFeatures,
  FEATURE_VERSION,
  type LexicalFeatures,
} from "./lexical.ts";
import { decide, POLICY_VERSION, type Decision } from "./policy.ts";
import type {
  BrandMatch,
  CheckId,
  CheckResult,
  Evidence,
  InputIssue,
  ParseResult,
} from "./types.ts";
import {
  unicodeEvidence,
  UNICODE_VERSION,
  visibleHostname,
  hasUnknownCharacters,
} from "./unicode.ts";
import { parseUrl } from "./url.ts";

export { MAX_URL_LENGTH } from "./url.ts";
export const DETECTION_VERSION = {
  policy: POLICY_VERSION,
  unicodeSecurity: "uts39-16-subset-3",
  unicode: UNICODE_VERSION,
  brands: BRAND_VERSION,
  features: FEATURE_VERSION,
  publicSuffix: "tldts-7.6.4",
} as const;

export interface ScanResult extends Decision {
  input: "valid" | "invalid" | "unsupported";
  issue: InputIssue | null;
  host: {
    ascii: string;
    unicode: string;
    registrableDomain: string | null;
    publicSuffix: string | null;
  } | null;
  checks: readonly CheckResult[];
  features: LexicalFeatures | null;
  brands: readonly BrandMatch[];
  version: typeof DETECTION_VERSION;
  model: { version: string; calibratedProbability: number } | null;
}

export const inputMessages: Record<InputIssue, string> = {
  empty: "Enter a URL to analyze.",
  "too-long": "This URL exceeds the 2,048 character limit.",
  "unsafe-character":
    "This URL contains whitespace, a control character, or an ambiguous separator.",
  "scheme-required":
    "Enter the full address beginning with https:// or http://.",
  "unsupported-scheme": "Only HTTP and HTTPS addresses are supported.",
  malformed: "This URL is malformed. Check the scheme and hostname.",
  credentials:
    "This address contains embedded credentials. Use a trusted address for the service and keep login details out of the URL.",
  "unsafe-host":
    "The hostname or port is malformed or uses an ambiguous representation.",
  "ambiguous-path":
    "The path, query, or fragment has invalid encoding or would be rewritten by the browser.",
  "local-name":
    "Single-label and local-only hostnames are outside this scanner’s scope.",
};

const futureChecks: readonly CheckResult[] = [
  {
    id: "model",
    status: "unavailable",
    detail: "No ML model is active in this release.",
  },
  {
    id: "reputation",
    status: "unavailable",
    detail: "External reputation was not checked during local analysis.",
  },
];

export function analyzeUrl(
  input: unknown,
  options?: { embeddedDomainWarning: true },
): ScanResult {
  return analyzeParsedUrl(parseUrl(input), options);
}

export function analyzeParsedUrl(
  parsed: ParseResult,
  options?: { embeddedDomainWarning: true },
): ScanResult {
  const version = DETECTION_VERSION;
  if (parsed.status !== "valid") {
    const checks: readonly CheckResult[] = [
      { id: "url", status: "complete" },
      { id: "lexical", status: "skipped" },
      { id: "unicode", status: "skipped" },
      { id: "brand", status: "skipped" },
      ...futureChecks,
    ];
    return {
      ...decide(parsed.status, [], checks),
      input: parsed.status,
      issue: parsed.issue,
      host: null,
      checks,
      features: null,
      brands: [],
      version,
      model: null,
    };
  }

  const { url } = parsed;
  const evidence: Evidence[] = [];
  const checks: CheckResult[] = [{ id: "url", status: "complete" }];
  let features: LexicalFeatures | null = null;
  let brands: readonly BrandMatch[] = [];
  function run(id: CheckId, evaluate: () => readonly Evidence[]): void {
    try {
      evidence.push(...evaluate());
      checks.push({ id, status: "complete" });
    } catch {
      checks.push({
        id,
        status: "unavailable",
        detail: "The local check could not finish.",
      });
    }
  }
  run("lexical", () => {
    const values = lexicalFeatures(url);
    const signals = lexicalEvidence(url, values);
    features = values;
    return signals;
  });
  if (url.addressType === "domain") {
    run("unicode", () => [...unicodeEvidence(url), ...unicodeContext(url)]);
    if (hasUnknownCharacters(url.unicodeHost)) {
      const check = checks.find((item) => item.id === "unicode");
      if (check && check.status === "complete") {
        check.status = "unsupported";
        check.detail =
          "Some hostname characters are outside the pinned Unicode 16 script data.";
      }
    }
  } else
    checks.push({
      id: "unicode",
      status: "unsupported",
      detail: "A numeric address has no hostname labels.",
    });
  if (url.registrableLabel) {
    run("brand", () => {
      const result = brandEvidence(
        url,
        options?.embeddedDomainWarning,
        features ? features.signInContext === 1 : undefined,
      );
      brands = result.matches;
      return result.evidence;
    });
  } else
    checks.push({
      id: "brand",
      status: "unsupported",
      detail: "No registrable domain is available.",
    });
  checks.push(...futureChecks);

  return {
    ...decide("valid", evidence, checks),
    input: "valid",
    issue: null,
    host: {
      ascii: url.asciiHost,
      unicode: visibleHostname(url.unicodeHost),
      registrableDomain: url.registrableDomain,
      publicSuffix: url.publicSuffix,
    },
    checks,
    features,
    brands,
    version,
    model: null,
  };
}
