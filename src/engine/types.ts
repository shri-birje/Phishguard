export type InputIssue =
  | "empty"
  | "too-long"
  | "unsafe-character"
  | "scheme-required"
  | "unsupported-scheme"
  | "malformed"
  | "credentials"
  | "unsafe-host"
  | "ambiguous-path"
  | "local-name";

export type AddressType = "domain" | "ipv4" | "ipv6";
export type AddressScope =
  "public" | "private" | "loopback" | "link-local" | "special";
export interface ParsedUrl {
  input: string;
  canonical: string;
  scheme: "http" | "https";
  rawHost: string;
  asciiHost: string;
  unicodeHost: string;
  explicitPort: number | null;
  trailingDot: boolean;
  addressType: AddressType;
  addressScope: AddressScope;
  registrableDomain: string | null;
  publicSuffix: string | null;
  privateSuffix: boolean;
  registrableLabel: string | null;
  unicodeLabels: readonly string[];
  subdomainLabels: readonly string[];
  path: string;
  query: string;
  fragment: string;
}

export type ParseResult =
  | { status: "valid"; url: ParsedUrl }
  | { status: "invalid" | "unsupported"; issue: InputIssue };

export type CheckId =
  "url" | "lexical" | "unicode" | "brand" | "model" | "reputation";
export type CheckStatus =
  "complete" | "unavailable" | "unsupported" | "skipped";
export interface CheckResult {
  id: CheckId;
  status: CheckStatus;
  detail?: string;
}

export type Strength = "context" | "indicator" | "strong";
export type Severity = "info" | "warning" | "high";
export type EvidenceCode =
  | "numeric-host"
  | "non-public-address"
  | "non-default-port"
  | "trailing-dot"
  | "private-hosting-boundary"
  | "encoded-obfuscation"
  | "sign-in-context"
  | "idn"
  | "mixed-script"
  | "mixed-decimal-systems"
  | "repeated-combining-mark"
  | "hostname-compatibility"
  | "component-separator-resemblance"
  | "component-formatting"
  | "invisible-unicode"
  | "unusual-unicode"
  | "whole-script-brand"
  | "brand-homograph"
  | "brand-typo"
  | "brand-domain-token"
  | "brand-embedded-domain"
  | "brand-reference-components"
  | "brand-in-subdomain"
  | "related-user-hosting"
  | "authorized-service"
  | "brand-ascii-skeleton"
  | "brand-attached-token";

export interface Evidence {
  code: EvidenceCode;
  source: "lexical" | "unicode" | "brand";
  severity: Severity;
  strength: Strength;
  explanation: string;
  brand?: string;
  basis?: "canonical-host" | "original-input";
  match?: {
    technique:
      | "unicode-skeleton"
      | "ascii-skeleton"
      | "one-edit-with-adjacent-swap"
      | "exact-token"
      | "bounded-affix"
      | "subdomain-token";
    token: string;
    corroborated: boolean;
    edit?: string;
  };
  comparison?: readonly {
    observed: string;
    codePoint: string;
    name: string;
    resembles: string;
  }[];
}

export type Verdict =
  | "invalid-input"
  | "unsupported-input"
  | "high-risk-indicators"
  | "suspicious-indicators"
  | "no-indicators"
  | "incomplete"
  | "unavailable";

export type Coverage = "none" | "local" | "partial";
export type BrandRelationship =
  "official" | "related" | "authorized" | "similarity";
export interface BrandMatch {
  brand: string;
  relationship: BrandRelationship;
}
