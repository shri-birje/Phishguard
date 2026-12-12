export const MAX_JOB_TEXT = 24000;
export function excerpt(text: string, index: number): string {
  // Never echo actual tokens, addresses, payment handles or document numbers in findings.
  return (
    text
      .slice(Math.max(0, index - 60), index + 140)
      .replace(/https?:\/\/[^\s<>"']+/giu, "[link]")
      .replace(/[^\s@]+@[^\s@]+/gu, "[address]")
      .replace(/\+?\d[\d -]{3,}\d/gu, "[number]")
      .replace(
        /\b(?:otp|password|pin|code)\s*(?::|=|is)\s*\S+/giu,
        "[confidential value]",
      )
      // eslint-disable-next-line no-control-regex -- Excerpts remove controls before inert display.
      .replace(/[<>\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/gu, " ")
      .slice(0, 220)
  );
}
