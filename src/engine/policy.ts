import type { CheckResult, Coverage, Evidence, Verdict } from "./types.ts";

export const POLICY_VERSION = "rules-2";
const strengthOrder = { context: 0, indicator: 1, strong: 2 };
const severityOrder = { info: 0, warning: 1, high: 2 };
const comparePriority = (first: Evidence, second: Evidence) =>
  strengthOrder[second.strength] - strengthOrder[first.strength] ||
  severityOrder[second.severity] - severityOrder[first.severity];

export function uniqueEvidence(items: readonly Evidence[]): Evidence[] {
  const strongest = new Map<string, Evidence>();
  for (const item of items) {
    const key = JSON.stringify([item.source, item.code, item.brand ?? ""]);
    const previous = strongest.get(key);
    if (!previous || comparePriority(item, previous) < 0)
      strongest.set(key, item);
  }
  return [...strongest.values()].toSorted(comparePriority);
}

const actions: Record<Verdict, string> = {
  "invalid-input": "Correct the input and try again.",
  "unsupported-input": "Use a complete web address that this scanner supports.",
  "high-risk-indicators":
    "Avoid opening this address. Reach the service through a bookmark or a trusted source.",
  "suspicious-indicators":
    "Verify the registrable domain independently before opening the link or sharing sensitive information.",
  "no-indicators":
    "If you weren’t expecting this link, confirm it with the sender or use a trusted bookmark.",
  incomplete:
    "Some checks could not run. Verify the address independently before trusting it.",
  unavailable: "Try again or verify the address independently.",
};

export type Decision = {
  verdict: Verdict;
  coverage: Coverage;
  action: string;
  evidence: readonly Evidence[];
};

export function decide(
  input: "valid" | "invalid" | "unsupported",
  items: readonly Evidence[],
  checks: readonly CheckResult[],
): Decision {
  const evidence = uniqueEvidence(items);
  if (input !== "valid") {
    const verdict = input === "invalid" ? "invalid-input" : "unsupported-input";
    return {
      verdict,
      coverage: "none",
      action: actions[verdict],
      evidence: [],
    };
  }

  const local = (["lexical", "unicode", "brand"] as const).map((id) =>
    checks.find((check) => check.id === id),
  );
  const completed = local.filter(
    (check) => check?.status === "complete",
  ).length;
  const coverage =
    completed === local.length ? "local" : completed ? "partial" : "none";
  const hasSignIn = evidence.some((item) => item.code === "sign-in-context");
  const strong = evidence.some(
    (item) =>
      item.strength === "strong" &&
      (item.code === "brand-homograph" || item.code === "whole-script-brand") &&
      (hasSignIn ||
        evidence.some(
          (second) =>
            second.code === "brand-in-subdomain" && second.brand === item.brand,
        )),
  );
  let verdict: Verdict;
  if (strong) verdict = "high-risk-indicators";
  else if (evidence.some((item) => item.strength !== "context"))
    verdict = "suspicious-indicators";
  else if (coverage === "none") verdict = "unavailable";
  else if (coverage === "partial") verdict = "incomplete";
  else verdict = "no-indicators";
  return { verdict, coverage, action: actions[verdict], evidence };
}
