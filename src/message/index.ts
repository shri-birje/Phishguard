import { segments, quoteRanges, requestContext } from "../context/clauses.ts";
import { disclosures } from "../context/requests.ts";
import { analyzeUrl, type ScanResult } from "../engine/index.ts";
export const MESSAGE_VERSION = "message-rules-6";
export const MAX_MESSAGE = 8000;
const patterns = [
  [
    "account-threat",
    /\b(?:account|bank|wallet|service)\b.{0,60}\b(?:suspend|suspended|block|blocked|closed|terminate|disabled)\b/iu,
    "Account restriction or suspension language appears.",
  ],
  [
    "urgency",
    /\b(?:urgent|immediately|within \d+ (?:hours?|minutes?)|final warning|last chance|arrest|legal action)\b/iu,
    "Urgency or intimidation language appears.",
  ],
  [
    "payment",
    /\b(?:pay|transfer|deposit|send money|payment|fee|gift card|crypto|upi)\b/iu,
    "Payment or money-transfer language appears.",
  ],
  [
    "reward",
    /\b(?:won|winner|lottery|cash prize|reward|claim your prize)\b/iu,
    "Prize or reward language appears.",
  ],
  [
    "recruitment",
    /\b(?:job offer|recruiter|hiring|work from home|daily earnings|application fee)\b/iu,
    "Recruitment or earnings language appears.",
  ],
  [
    "delivery",
    /\b(?:parcel|courier|delivery|customs|package)\b/iu,
    "Delivery or parcel language appears.",
  ],
  [
    "identity-claim",
    /\b(?:bank support|customer support|security team|government|tax department|technical support)\b/iu,
    "An institutional identity or support role is claimed.",
  ],
] as const;
export interface MessageResult {
  status: "complete" | "invalid";
  language: "english-cues" | "unsupported-or-mixed";
  indicators: { code: string; explanation: string }[];
  urls: { candidate: string; scan: ScanResult }[];
  truncatedLinks: boolean;
  summary: string;
  ml: "unavailable";
  version: string;
}
/* eslint-disable no-control-regex -- The extractor excludes control bytes from URL candidates. */
const webAddress = /\b(?:https?:\/\/|www\.)[^\s<>"'\u0000-\u001f]+/giu;

function linkValue(raw: string) {
  let value = raw.replace(/[.,!?;]+$/u, "");
  while (
    /[)\]]$/u.test(value) &&
    (value.match(/[(\x5b]/gu)?.length ?? 0) <
      (value.match(/[)\]]/gu)?.length ?? 0)
  )
    value = value.slice(0, -1);
  return value;
}

// Preserve offsets and sentence punctuation, including links beyond the scan limit.
export function maskMessageUrls(text: string) {
  return text.replaceAll(webAddress, (raw) => {
    const length = linkValue(raw).length;
    return " ".repeat(length) + raw.slice(length);
  });
}

const paymentRequest =
  /(?:^|[,:—]\s*|\byou\s+(?:must|need to|have to)\s+)(?:please\s+)?(pay|transfer|send)\s+(?:the\s+|your\s+)?(?:registration\s+fee|(?:outstanding\s+)?(?:payment|balance)|money|(?:USD|INR|Rs\.?)\s*\d+|[$₹]\s*\d+)\b/diu;
const paymentDeadline =
  /\b(?:immediately|right now|within \d+ (?:minutes?|hours?)|before (?:we|your account)|or (?:lose|we will|your account))\b/iu;

export function extractUrls(text: string) {
  const found = new Set<string>();
  let count = 0;
  for (const m of text.matchAll(webAddress)) {
    const value = linkValue(m[0]);
    if (value.length > 2048) {
      count++;
      continue;
    }
    if (!found.has(value)) {
      count++;
      if (found.size < 8) found.add(value);
    }
  }
  return { values: [...found], truncated: count > found.size };
}
export function analyzeMessage(input: unknown): MessageResult {
  if (typeof input !== "string" || !input.trim() || input.length > MAX_MESSAGE)
    return {
      status: "invalid",
      language: "unsupported-or-mixed",
      indicators: [],
      urls: [],
      truncatedLinks: false,
      summary: "Enter 1–8,000 characters of message text.",
      ml: "unavailable",
      version: MESSAGE_VERSION,
    };
  const links = extractUrls(input);
  const urls = links.values.map((candidate) => ({
    candidate,
    scan: analyzeUrl(candidate),
  }));
  const source = maskMessageUrls(input).normalize("NFC");
  const cues: MessageResult["indicators"] = patterns
    .filter(([, pattern]) => pattern.test(source))
    .map(([code, , explanation]) => ({ code, explanation }));
  const quotes = quoteRanges(source);
  const parts = segments(source);
  const urgentPayment = parts.some((part) => {
    const match = paymentRequest.exec(part.text);
    const action = match?.indices?.[1]?.[0];
    if (
      action === undefined ||
      !match ||
      !paymentDeadline.test(part.text.slice(match.index + match[0].length))
    )
      return false;
    return requestContext(part, action, source, quotes) === "request";
  });
  if (urgentPayment)
    cues.unshift({
      code: "urgent-payment-request",
      explanation:
        "The message asks for payment under a short deadline or pressure. Check the request using a contact you already trust.",
    });
  const requests = parts.flatMap((part) =>
    disclosures(part, source, quotes, true),
  );
  const directRequest = requests.some((match) => match.context === "request");
  if (directRequest)
    cues.unshift({
      code: "secret-request",
      explanation:
        "A request for confidential information appears in the text.",
    });
  else if (
    requests.some((match) =>
      ["negated", "quoted", "advice-or-report"].includes(match.context),
    )
  )
    cues.unshift({
      code: "secret-context",
      explanation:
        "Confidential information is mentioned in a quotation, report or advice. No direct request to share it was identified.",
    });
  const urlWarning = urls.some((u) =>
    ["high-risk-indicators", "suspicious-indicators"].includes(u.scan.verdict),
  );
  return {
    status: "complete",
    language: /[^\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}]/u.test(
      source,
    )
      ? "unsupported-or-mixed"
      : "english-cues",
    indicators: cues,
    urls,
    truncatedLinks: links.truncated,
    summary:
      directRequest || urgentPayment || urlWarning
        ? "Review the request carefully before sharing information or acting."
        : cues.length
          ? "Contextual mentions found. Check unexpected requests through a trusted channel."
          : "No supported message cues found. This limited analysis cannot establish legitimacy.",
    ml: "unavailable",
    version: MESSAGE_VERSION,
  };
}
