export interface Segment {
  text: string;
  start: number;
  end: number;
  continued: boolean;
}
export function segments(text: string): Segment[] {
  const result: Segment[] = [];
  let start = 0;
  const boundary =
    /[.!?।;](?=\s|$)|\n+|\b(?:but|however|yet|lekin|magar)\b|लेकिन|परंतु|\band(?=\s+(?:please\s+)?(?:pay|send|share|transfer|deposit|buy|provide)\b)/giu;
  const append = (end: number) => {
    for (let at = start; at < end; at += 640) {
      const stop = Math.min(end, at + 800);
      const raw = text.slice(at, stop),
        left = raw.length - raw.trimStart().length;
      if (raw.trim())
        result.push({
          text: raw.trim(),
          start: at + left,
          end: stop,
          continued: at > start || stop < end,
        });
      if (stop === end) break;
    }
  };
  for (const match of text.matchAll(boundary)) {
    append(match.index);
    start = match.index + match[0].length;
  }
  append(text.length);
  return result;
}
export type QuoteRange = [number, number];
export function quoteRanges(text: string): QuoteRange[] {
  return [
    ...text.matchAll(
      /"[^"\n]{1,1600}"|“[^”\n]{1,1600}”|‘[^’\n]{1,1600}’|(?<![\p{L}\p{N}])'[^'\n]{1,1600}'(?![\p{L}\p{N}])/gu,
    ),
  ].map((m) => [m.index, m.index + m[0].length]);
}
export type Context =
  "request" | "negated" | "advice-or-report" | "quoted" | "employer-action";
export function requestContext(
  segment: Segment,
  actionIndex: number,
  source: string,
  quotes: readonly QuoteRange[],
): Context {
  const text = segment.text.toLowerCase(),
    before = text
      .slice(Math.max(0, actionIndex - 110), actionIndex)
      .replace(/\b(?:do not|don['\u2019]t|never)\s+hesitate\s+to\s*$/iu, "");
  const after = text.slice(actionIndex, actionIndex + 140);
  // Scope negation to the requested action/clause. "Not only" is not a prohibition.
  if (
    /\b(?:do not|don't|never|must not|will not|won't|not required to|not asked to|not obliged to|no need to|under no circumstances(?: should you)?|never ask(?: you)? to|do not ask(?: you)? to)\s+(?:ever\s+)?(?:\w+\s+){0,2}$/iu.test(
      before,
    ) ||
    /(?:मत|नहीं|नही|(?:^|\s)न)\s*$/u.test(before) ||
    /^(?:\S+\s+){0,4}(?:न\s+करें|नहीं\s+(?:भेज|दे|कर|है)|mat\b|nahi\b|nahin\b)/iu.test(
      after,
    ) ||
    /\b(?:nahi|nahin|mat)\s+(?:\w+\s+){0,2}$/iu.test(before)
  )
    return "negated";
  if (
    /\b(?:we|company|employer)\s+(?:will\s+|shall\s+|can\s+)?$/iu.test(
      before,
    ) &&
    /^(?:pay|send|provide|reimburse|buy|purchase)\b/iu.test(after)
  )
    return "employer-action";
  const prefix = text.slice(0, actionIndex);
  if (
    /\b(?:never|do not|don't|won't|will not)\s+(?:ask|request|tell)\b[^,;]{0,48}\bto\s*$/iu.test(
      before,
    )
  )
    return "negated";
  if (
    /\b(?:scam (?:warning|example|awareness)|fraud awareness|example (?:of|request)|example(?=:)|reported (?:a|the) scam|(?:i|we) (?:was|were) (?:asked|told) to|beware|avoid|warning(?=:)|warned|scammers? (?:may|often|will|ask|demand)|(?:caller|sender|recruiter|they) (?:had )?(?:asked|told) (?:me|us) to|if (?:someone|anyone|a recruiter) asks|they asked me to)\b/iu.test(
      prefix,
    ) ||
    /(?:सावधान|धोखाधड़ी का उदाहरण|scam se bacho)/iu.test(prefix)
  )
    return "advice-or-report";
  const absolute = segment.start + actionIndex;
  if (quotes.some(([a, b]) => absolute > a && absolute < b)) {
    const outer = source
      .slice(Math.max(0, absolute - 180), absolute)
      .toLowerCase();
    if (/\b(?:warning|example|scam|reported|avoid)\b/iu.test(outer))
      return "advice-or-report";
    return "quoted";
  }
  return "request";
}
