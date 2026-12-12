import table from "./data/unicode-16.0.0.json" with { type: "json" };
import names from "./data/character-names-16.json" with { type: "json" };
import type { Evidence, ParsedUrl } from "./types.ts";

export const UNICODE_VERSION = "16.0.0";
type Range<T> = readonly [number, number, T];
const scripts = table.scripts as unknown as readonly Range<string>[];
const scriptExtensions = table.scriptExtensions as unknown as readonly Range<
  readonly string[]
>[];
const ignorables = table.ignorables as unknown as readonly (readonly [
  number,
  number,
])[];
const confusables: Readonly<Record<number, string>> = table.confusables;

function findRange<T extends readonly [number, number, ...unknown[]]>(
  ranges: readonly T[],
  point: number,
): T | undefined {
  let start = 0;
  let end = ranges.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    const range = ranges[middle];
    if (!range) return undefined;
    if (point < range[0]) end = middle;
    else if (point > range[1]) start = middle + 1;
    else return range;
  }
  return undefined;
}

function codePoint(character: string): number {
  return character.codePointAt(0) ?? 0;
}
export function isInvisible(character: string): boolean {
  return findRange(ignorables, codePoint(character)) !== undefined;
}

export function visibleHostname(hostname: string): string {
  return Array.from(hostname, (char) =>
    isInvisible(char)
      ? "[U+" +
        codePoint(char).toString(16).toUpperCase().padStart(4, "0") +
        "]"
      : char,
  ).join("");
}

export function confusableSkeleton(label: string): string {
  return Array.from(label.normalize("NFD"))
    .filter((character) => !isInvisible(character))
    .map((character) => confusables[codePoint(character)] ?? character)
    .join("")
    .normalize("NFD");
}

function scriptChoices(character: string): readonly string[] {
  const point = codePoint(character);
  const extensions = findRange(scriptExtensions, point)?.[2];
  if (extensions)
    return extensions.includes("Zyyy") || extensions.includes("Zinh")
      ? []
      : extensions;
  const script = findRange(scripts, point)?.[2];
  return script && script !== "Zyyy" && script !== "Zinh" ? [script] : [];
}

const multilingualGroups: readonly (readonly string[])[] = [
  ["Hani", "Hira", "Kana"],
  ["Hani", "Hang"],
  ["Hani", "Bopo"],
];

export function analyzeScripts(label: string): {
  mixed: boolean;
  single: string | null;
} {
  const choices = Array.from(label, scriptChoices).filter(
    (options) => options.length > 0,
  );
  const first = choices[0];
  if (!first) return { mixed: false, single: null };
  const common = first.filter((script) =>
    choices.every((options) => options.includes(script)),
  );
  if (common.length)
    return {
      mixed: false,
      single: common.length === 1 ? (common[0] ?? null) : null,
    };
  const mixed = !multilingualGroups.some((group) =>
    choices.every((options) =>
      options.some((script) => group.includes(script)),
    ),
  );
  return { mixed, single: null };
}

const skeleton = (value: string) => confusableSkeleton(value.toLowerCase());

export function characterName(character: string): string {
  return (
    (names as Readonly<Record<number, string>>)[codePoint(character)] ??
    "Name unavailable in the bundled Unicode 16 subset"
  );
}

export function hasUnknownCharacters(label: string): boolean {
  return Array.from(label).some(
    (character) =>
      !findRange(scripts, codePoint(character)) && !isInvisible(character),
  );
}

export function compareCharacters(
  label: string,
  brand: string,
): NonNullable<Evidence["comparison"]> {
  const pairs: NonNullable<Evidence["comparison"]>[number][] = [];
  const chars = Array.from(label);
  const seen = new Set<string>();
  for (const letter of new Set(brand)) {
    for (let i = 0; i < chars.length; i++) {
      for (let width = 1; width <= 3 && i + width <= chars.length; width++) {
        const observed = chars.slice(i, i + width).join("");
        if (
          observed === letter ||
          Array.from(observed).some(isInvisible) ||
          skeleton(observed) !== skeleton(letter)
        )
          continue;
        const key = observed + "=" + letter;
        if (seen.has(key)) continue;
        seen.add(key);
        pairs.push({
          observed,
          codePoint: Array.from(
            observed,
            (ch) =>
              "U+" + codePoint(ch).toString(16).toUpperCase().padStart(4, "0"),
          ).join(" "),
          name: Array.from(observed, characterName).join(" + "),
          resembles: letter,
        });
        if (pairs.length === 8) return pairs;
      }
    }
  }
  return pairs;
}

export function unicodeEvidence(url: ParsedUrl): Evidence[] {
  const result: Evidence[] = [];
  if (url.unicodeHost !== url.asciiHost) {
    result.push({
      code: "idn",
      source: "unicode",
      severity: "info",
      strength: "context",
      explanation:
        "This address uses an internationalized hostname with a separate ASCII representation.",
    });
  }
  if (url.unicodeLabels.some((label) => analyzeScripts(label).mixed)) {
    result.push({
      code: "mixed-script",
      source: "unicode",
      severity: "info",
      strength: "context",
      explanation:
        "A hostname label combines writing systems. This can be legitimate and is considered alongside other evidence.",
    });
  }
  if (Array.from(url.rawHost + url.unicodeHost).some(isInvisible)) {
    result.push({
      code: "invisible-unicode",
      source: "unicode",
      severity: "warning",
      strength: "indicator",
      basis: "original-input",
      explanation:
        "The original input hostname contains invisible or formatting characters: " +
        [
          ...new Set(
            Array.from(url.rawHost + url.unicodeHost).filter(isInvisible),
          ),
        ]
          .slice(0, 8)
          .map(
            (ch) =>
              characterName(ch) +
              " (U+" +
              codePoint(ch).toString(16).toUpperCase().padStart(4, "0") +
              ")",
          )
          .join(", ") +
        ". Canonical IDNA mapping may remove them.",
    });
  }
  if (/\p{M}{3,}/u.test(url.unicodeHost.normalize("NFD"))) {
    result.push({
      code: "unusual-unicode",
      source: "unicode",
      severity: "info",
      strength: "context",
      explanation:
        "A hostname label has a long combining-character sequence. Some writing systems use these legitimately.",
    });
  }
  return result;
}
