import { requestContext, type QuoteRange, type Segment } from "./clauses.ts";

// These are disclosure verbs. Entering a secret in your own sign-in form is a different action.
const disclosure =
  /\b(?:send|share|give|tell|reply|provide|submit|read(?=.{0,68}\bback\b)|request(?=\s+(?:your|the)\s)|disclose|forward)\b|\b(?:bhej(?:o|e|na)?|bata(?:o|na)?|share kar(?:o|na)?)\b|भेजें|भेजो|भेजना|बताएं|बताओ|साझा\s+करें|दें/giu;
const secret =
  /\b(?:otp|one[ -]time (?:password|code)|verification code|password|pin|cvv|bank login|netbanking)\b|ओटीपी|पासवर्ड|पिन|सीवीवी/iu;
const financialDetails = /\b(?:bank details|account number|card number)\b/iu;

export function disclosures(
  part: Segment,
  source: string,
  quotes: readonly QuoteRange[],
  includeFinancialDetails = false,
) {
  const findings = [];
  const verbs = [...part.text.matchAll(disclosure)];
  for (const [index, verb] of verbs.entries()) {
    const before = part.text.slice(Math.max(0, verb.index - 70), verb.index);
    const after = part.text.slice(
      verb.index + verb[0].length,
      Math.min(
        verb.index + verb[0].length + 70,
        verbs[index + 1]?.index ?? part.text.length,
      ),
    );
    // Asking to be told whether or when a code arrived is a status request.
    if (
      (/^tell$/iu.test(verb[0]) &&
        /^\s*(?:(?:us|me|them)\s+)?(?:when|whether|if)\b/iu.test(after)) ||
      (/^reply$/iu.test(verb[0]) &&
        /^\s*(?:when|once|after)\s+you\s+(?:(?:have\s+)?received|receive|get)\s+(?:your|the|an?)\s+(?:otp|verification code|one[ -]time (?:code|password))[\s,]*$/iu.test(
          after,
        ))
    )
      continue;
    const object =
      /[^\p{Script=Latin}\s\d]/u.test(verb[0]) ||
      /^(?:bhej|bata|share kar)/iu.test(verb[0])
        ? before + " " + after
        : after;
    if (
      !secret.test(object) &&
      !(includeFinancialDetails && financialDetails.test(object))
    )
      continue;
    findings.push({
      index: verb.index,
      context: requestContext(part, verb.index, source, quotes),
    });
  }
  return findings;
}
