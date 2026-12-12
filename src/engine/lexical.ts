import type { Evidence, ParsedUrl } from "./types.ts";

export const FEATURE_VERSION = "lexical-1";
export const FEATURE_IDS = [
  "inputLength",
  "hostnameLength",
  "subdomainDepth",
  "asciiHostDigits",
  "asciiHostLetters",
  "asciiHostHyphens",
  "pathLength",
  "pathSegments",
  "queryLength",
  "queryParameters",
  "fragmentLength",
  "encodedOctets",
  "encodedPercentCount",
  "unusualSeparators",
  "literalIp",
  "explicitPort",
  "trailingDot",
  "signInContext",
] as const;
export type LexicalFeatures = Readonly<
  Record<(typeof FEATURE_IDS)[number], number>
>;

const signInPattern =
  /(?:^|[/_.-])(?:log-?in|sign-?in|verify|credentials|password|authenticate)(?=$|[/_.-])/iu;

const count = (pattern: RegExp, value: string) =>
  value.match(pattern)?.length ?? 0;

export function lexicalFeatures(url: ParsedUrl): LexicalFeatures {
  const payload = url.path + url.query + url.fragment;
  const parameters = url.query.slice(1).split("&").filter(Boolean);
  const parameterKeys = parameters.map((pair) => pair.split("=", 1)[0] ?? "");
  return {
    inputLength: url.input.length,
    hostnameLength: url.asciiHost.length,
    subdomainDepth: url.subdomainLabels.length,
    asciiHostDigits: count(/[0-9]/g, url.asciiHost),
    asciiHostLetters: count(/[a-z]/g, url.asciiHost),
    asciiHostHyphens: count(/-/g, url.asciiHost),
    pathLength: url.path.length,
    pathSegments: url.path.split("/").filter(Boolean).length,
    queryLength: url.query ? url.query.length - 1 : 0,
    queryParameters: parameters.length,
    fragmentLength: url.fragment ? url.fragment.length - 1 : 0,
    encodedOctets: count(/%[0-9a-f]{2}/gi, payload),
    encodedPercentCount: count(/%25/gi, payload),
    unusualSeparators: count(/[~|!$*;]/g, payload),
    literalIp: Number(url.addressType !== "domain"),
    explicitPort: Number(url.explicitPort !== null),
    trailingDot: Number(url.trailingDot),
    signInContext: Number(
      signInPattern.test(url.path) ||
        parameterKeys.some((key) => signInPattern.test(key)),
    ),
  };
}

export function lexicalEvidence(
  url: ParsedUrl,
  features: LexicalFeatures,
): Evidence[] {
  const result: Evidence[] = [];
  if (features.literalIp) {
    result.push({
      code:
        url.addressScope === "public" ? "numeric-host" : "non-public-address",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        url.addressScope === "public"
          ? "The URL uses a numeric address. There is no registrable domain to compare with a brand."
          : "The URL uses a private, local, or special-use numeric address. No network connection was attempted.",
    });
  }
  if (
    url.explicitPort !== null &&
    url.explicitPort !== (url.scheme === "https" ? 443 : 80)
  ) {
    result.push({
      code: "non-default-port",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        "This address specifies a port other than the scheme default.",
    });
  }
  if (url.trailingDot) {
    result.push({
      code: "trailing-dot",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        "The hostname ends in a dot. Browsers distinguish this spelling when comparing origins.",
    });
  }
  if (url.privateSuffix && url.registrableDomain) {
    result.push({
      code: "private-hosting-boundary",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        "The Public Suffix List treats this service as a private suffix. Compare the registrable tenant domain to distinguish separate sites on the same service.",
    });
  }
  if (features.encodedPercentCount >= 2) {
    result.push({
      code: "encoded-obfuscation",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        "The address contains repeated encoded percent signs. Encoded data was left intact.",
    });
  }
  if (features.signInContext) {
    result.push({
      code: "sign-in-context",
      source: "lexical",
      severity: "info",
      strength: "context",
      explanation:
        "The address has sign-in or verification wording. This can occur in legitimate URLs.",
    });
  }
  return result;
}
