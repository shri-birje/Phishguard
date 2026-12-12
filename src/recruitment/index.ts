import { analyzeUrl } from "../engine/index.ts";
import { extractUrls, maskMessageUrls } from "../message/index.ts";
import { identity } from "./identity.ts";
import { segments, quoteRanges, requestContext } from "../context/clauses.ts";
import { disclosures } from "../context/requests.ts";
import { excerpt, MAX_JOB_TEXT } from "./context.ts";
import { paymentBeforeLetter } from "./payment.ts";
export { MAX_JOB_TEXT } from "./context.ts";
export const JOB_RULES_VERSION = "recruitment-rules-4";
export interface JobInput {
  text: string;
  employer?: string;
  email?: string;
  application?: string;
}
export interface JobFinding {
  code: string;
  strength: "actionable" | "informational";
  severity: "high" | "warning" | "info";
  explanation: string;
  excerpt?: string;
  context?: string;
}
const actions =
  /\b(?:pay|transfer|deposit|send|share|provide|submit|give|tell|reply|purchase|buy|remit|required|mandatory|bhejo|bheje|bhejna|bhejne|dene|karo|karen|jama|bharo|dena|chahiye)\b|भेजें|भेजो|भेजना|भेजने|देने|जमा|भुगतान|खरीदें|खरीदो|बताएं|बताओ|साझा|देना|दें|अनिवार्य|ज़रूरी|जरूरी/giu;
const fee =
  /\b(?:(?:registration|joining|interview|training|application|processing|recruitment|placement|security|refundable|equipment|laptop|kit)\s+(?:\w+\s+){0,2}(?:fee|fees|deposit|payment|charge|cost)|security deposit|advance payment|upfront|before (?:joining|starting|we release|you (?:start|join))|to (?:confirm|secure|reserve|release) (?:your |the )?(?:job|offer|joining|position))\b|(?:registration|joining|interview|training|security)\s*(?:ke liye|ki|ka|ke)?\s*(?:fees?|deposit|paisa|paise)|(?:रजिस्ट्रेशन|पंजीकरण|जॉइनिंग|साक्षात्कार|प्रशिक्षण|सिक्योरिटी|सुरक्षा)\s*(?:के लिए|की|का)?\s*(?:फीस|शुल्क|राशि|जमा)|(?:नौकरी|नियुक्ति).{0,30}(?:पहले|पुष्टि).{0,30}(?:राशि|पैसे|भुगतान)/iu;
const equipment =
  /\b(?:buy|purchase)\b.{0,60}\b(?:laptop|equipment|starter kit|work kit)\b.{0,80}\b(?:our|designated|specified|approved)\b|\b(?:laptop|equipment|starter kit)\b.{0,60}\b(?:our|designated|specified) (?:vendor|supplier)\b/iu;
const personal =
  /\b(?:upi|personal (?:bank )?account|gift cards?|crypto(?:currency)?|bitcoin)\b/iu;
const docs =
  /\b(?:aadhaar|aadhar|pan card|passport|identity documents?|id documents?|bank details|account number)\b|आधार|पैन कार्ड|पासपोर्ट|बैंक विवरण/iu;
const urgency =
  /\b(?:immediately|urgent|within \d+ (?:minutes?|hours?)|lose (?:your |the )?(?:job|offer)|offer (?:will be )?cancelled|last chance)\b|तुरंत|अभी|jaldi|abhi/iu;
export function analyzeJob(input: JobInput) {
  const started = performance.now();
  const findings: JobFinding[] = [];
  const issues: string[] = [];
  const optional = [
    input?.employer ?? "",
    input?.email ?? "",
    input?.application ?? "",
  ];
  if (
    !input ||
    typeof input.text !== "string" ||
    !input.text.trim() ||
    input.text.length > MAX_JOB_TEXT ||
    optional.some((v) => typeof v !== "string") ||
    optional[0]!.length > 120 ||
    optional[1]!.length > 254 ||
    optional[2]!.length > 2048
  ) {
    return {
      status: "invalid" as const,
      assessment: "Insufficient information or incomplete analysis",
      findings,
      relationships: [],
      links: [],
      issues: [
        "Enter 1–24,000 characters; employer up to 120, email 254 and URL 2,048.",
      ],
      coverage: "none",
      segments: 0,
      characters: 0,
      ms: performance.now() - started,
      version: JOB_RULES_VERSION,
      ai: "unavailable" as const,
    };
  }
  const normalized = input.text.normalize("NFC");
  const source = maskMessageUrls(normalized);
  const parts = segments(source),
    quotes = quoteRanges(source);
  let observed = 0;
  let anyActionable = false,
    anyHigh = false;
  function add(finding: JobFinding) {
    observed++;
    if (finding.strength === "actionable") {
      anyActionable = true;
      if (finding.severity === "high") anyHigh = true;
    }
    if (
      findings.some(
        (f) =>
          f.code === finding.code &&
          f.excerpt === finding.excerpt &&
          f.strength === finding.strength,
      )
    )
      return;
    if (findings.length < 40) findings.push(finding);
    else if (finding.strength === "actionable") {
      const replace = findings.findLastIndex(
        (f) =>
          f.strength === "informational" ||
          (finding.severity === "high" && f.severity !== "high"),
      );
      if (replace >= 0) findings[replace] = finding;
    }
  }
  for (const part of parts) {
    const value = part.text,
      lower = value.toLowerCase();
    for (const disclosure of disclosures(part, source, quotes)) {
      const direct = disclosure.context === "request";
      add({
        code: "credential-request",
        strength: direct ? "actionable" : "informational",
        severity: direct ? "high" : "info",
        explanation: direct
          ? "A request to disclose an OTP, password or other authentication secret appears. Do not send authentication secrets to a recruiter."
          : "Authentication secrets are mentioned in advice, a quoted statement or a negated request.",
        excerpt: excerpt(value, disclosure.index),
        context: disclosure.context,
      });
    }
    for (const match of value.matchAll(actions)) {
      const at = match.index,
        window = value.slice(Math.max(0, at - 100), at + 170);
      let context = requestContext(part, at, source, quotes);
      const requestVerb =
        /^(?:send|share|provide|submit|give|tell|reply|bhej|dena|बत|भेज|साझा|दें)/iu.test(
          match[0],
        );
      const letterPayment = paymentBeforeLetter(window, match[0]);
      const paymentVerb =
        letterPayment ||
        /^(?:pay|transfer|deposit|purchase|buy|remit|required|mandatory|jama|bharo|karo|karen|dena|chahiye|do\b|जमा|भुगतान|खरीद|देना|दें|अनिवार्य|ज़रूरी|जरूरी)/iu.test(
          match[0],
        );
      const feeMention =
        letterPayment || fee.test(window) || equipment.test(window);
      // A negated obligation must describe this action, not another transfer in the clause.
      const beforeAction = value.slice(Math.max(0, at - 100), at);
      if (
        /^(?:required|mandatory)$/iu.test(match[0]) &&
        /(?:\bno\s+(?:\w+\s+){0,3}(?:fees?|payment|deposit)\s+(?:(?:is|are)\s+)?|\b(?:is|are)\s+not\s+)$/iu.test(
          beforeAction,
        )
      )
        context = "negated";
      const info = context !== "request";
      const emit = (
        code: string,
        explanation: string,
        high = false,
        informational = false,
      ) =>
        add({
          code,
          strength: info || informational ? "informational" : "actionable",
          severity: info || informational ? "info" : high ? "high" : "warning",
          explanation: info
            ? "Mention retained without an actionable warning: " + explanation
            : explanation,
          excerpt: excerpt(value, at),
          context,
        });
      if (paymentVerb && feeMention) {
        const exam =
          /\b(?:government|public service|civil service|official)\b.{0,60}\b(?:exam|examination)\b|\b(?:exam|examination)\b.{0,60}\b(?:government|official portal)\b/iu.test(
            lower,
          );
        const reimbursement =
          /\b(?:reimburse|reimbursement)\b.{0,70}\b(?:approved|expenses|receipts)\b|\bapproved expenses\b/iu.test(
            lower,
          );
        if (exam && !personal.test(window))
          emit(
            "application-fee-context",
            "This may describe an official examination/application fee. Verify the notice and payment route independently; the analyser has not authorised the fee.",
            false,
            true,
          );
        else if (
          reimbursement &&
          !/\b(?:deposit|registration|joining|interview|training)\b/iu.test(
            window,
          )
        )
          emit(
            "expense-context",
            "Approved-expense reimbursement language is present. Confirm policy and avoid paying an unverified supplier.",
            false,
            true,
          );
        else
          emit(
            "recruitment-payment",
            "An applicant payment tied to recruitment, joining, training, a deposit or designated equipment appears. Confirm independently before paying.",
          );
      }
      if (
        paymentVerb &&
        personal.test(window) &&
        (feeMention ||
          /\b(?:job|offer|recruit|joining|position|internship)\b|नौकरी|job confirm/iu.test(
            value,
          ))
      )
        emit(
          "personal-payment-route",
          "Recruitment-related payment through a personal account, UPI, gift card or cryptocurrency is requested. Payment method alone does not prove fraud.",
        );
      if (requestVerb && docs.test(window)) {
        const early =
          /\b(?:before (?:the )?(?:interview|assessment|offer)|whatsapp|telegram|personal email)\b|पहले|pehle/iu.test(
            window,
          );
        emit(
          "identity-document-request",
          early
            ? "Sensitive identity or bank details are requested before assessment or through an informal channel. Verify necessity, recipient and secure handling first."
            : "Identity/bank information is mentioned in a request. Legitimate onboarding may require it; verify the recipient and secure official process.",
          false,
          !early,
        );
      }
    }
    if (
      /\b(?:guaranteed (?:job|employment|selection)|(?:job|employment|selection) (?:is )?guaranteed|selection guaranteed)\b.{0,100}\b(?:without|no) (?:an? )?(?:interview|assessment|test)\b|\b(?:no interview|without assessment)\b.{0,100}\bguaranteed\b|बिना (?:इंटरव्यू|परीक्षा).{0,60}(?:पक्की नौकरी|गारंटी)|bina interview.{0,60}(?:guarantee|pakki job)/iu.test(
        value,
      )
    ) {
      const at = Math.max(0, lower.indexOf("guaranteed"));
      const context = requestContext(part, at, source, quotes);
      add({
        code: "guaranteed-without-assessment",
        strength: context === "request" ? "actionable" : "informational",
        severity: context === "request" ? "warning" : "info",
        explanation:
          "Guaranteed selection without normal assessment is claimed. This does not establish that a job exists.",
        excerpt: excerpt(value, at),
        context,
      });
    }
    if (urgency.test(value))
      add({
        code: "pressure",
        strength: "informational",
        severity: "info",
        explanation:
          "Time pressure appears. Genuine interview scheduling can also be urgent; urgency alone does not raise the assessment.",
        excerpt: excerpt(value, value.search(urgency)),
      });
  }
  const relationships = identity(optional[0]!, optional[1]!, optional[2]!);
  for (const relation of relationships) {
    if (relation.status === "invalid")
      issues.push(
        "The " + relation.field + " field could not be fully analysed.",
      );
    if (relation.status === "potential-domain-impersonation")
      add({
        code: "employer-domain-resemblance",
        strength: "actionable",
        severity: "warning",
        explanation: relation.field + ": " + relation.detail,
      });
    if (relation.scan)
      for (const signal of relation.scan.evidence.filter(
        (e) => e.strength !== "context",
      ))
        add({
          code: "domain-" + signal.code,
          strength: "actionable",
          severity: signal.severity === "high" ? "high" : "warning",
          explanation: relation.field + ": " + signal.explanation,
        });
  }
  const extracted = extractUrls(normalized),
    links = extracted.values.map((candidate) => analyzeUrl(candidate));
  for (const scan of links)
    for (const signal of scan.evidence.filter((e) => e.strength !== "context"))
      add({
        code: "link-" + signal.code,
        strength: "actionable",
        severity: signal.severity === "high" ? "high" : "warning",
        explanation: "Embedded application link: " + signal.explanation,
      });
  if (extracted.truncated)
    issues.push(
      "Link coverage is incomplete: at most eight supported links are checked.",
    );
  if (parts.some((p) => p.continued))
    issues.push(
      "Long clauses were checked in overlapping 800-character segments. Relationships across distant clauses may be missed.",
    );
  const unsupported =
    /[^\p{Script=Latin}\p{Script=Devanagari}\p{Script=Common}\p{Script=Inherited}]/u.test(
      source,
    );
  const hindi = /\p{Script=Devanagari}/u.test(source);
  if (unsupported)
    issues.push(
      "Some scripts are outside the English/Hindi/Hinglish rule scope.",
    );
  if (hindi)
    issues.push(
      "Hindi and code-mixed rules cover selected request forms only; language understanding is incomplete.",
    );
  if (observed > 40)
    issues.push(
      "Repeated findings are grouped; at most 40 excerpts are displayed. The whole bounded text was checked.",
    );
  const enough = source.trim().length >= 30;
  const assessment = anyHigh
    ? "High-risk indicators detected"
    : anyActionable
      ? "Suspicious recruitment indicators"
      : issues.length || !enough
        ? "Insufficient information or incomplete analysis"
        : "No actionable indicators detected";
  return {
    status: "complete" as const,
    assessment,
    findings,
    relationships,
    links,
    issues,
    coverage: issues.length ? "partial" : "bounded-rules",
    segments: parts.length,
    characters: input.text.length,
    ms: performance.now() - started,
    version: JOB_RULES_VERSION,
    ai: "unavailable" as const,
  };
}
