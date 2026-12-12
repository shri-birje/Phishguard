import type { Evidence } from "./types.ts";
const techniques = {
  "unicode-skeleton": "Unicode 16 confusable skeleton",
  "ascii-skeleton": "ASCII sequence through Unicode 16 confusable skeleton",
  "one-edit-with-adjacent-swap": "Exactly one edit or adjacent transposition",
  "exact-token": "Exact token at a label or hyphen boundary",
  "bounded-affix": "Verified token with a bounded service-action affix",
  "subdomain-token": "Exact token in a subdomain label",
} as const;
/** Safe advanced explanations shared by both clients. No input URLs or model text. */
export function advancedEvidence(evidence: Evidence): string[] {
  return [
    ...(evidence.match
      ? [
          "Technique · " + techniques[evidence.match.technique],
          "Compared token · " + evidence.match.token,
          evidence.match.corroborated
            ? "Corroboration · sign-in or verification wording"
            : "Corroboration · not established",
        ]
      : []),
    ...(evidence.basis ? ["Evidence basis · " + evidence.basis] : []),
    ...(evidence.comparison ?? []).map(
      (pair) => pair.codePoint + " · " + pair.name,
    ),
  ];
}
