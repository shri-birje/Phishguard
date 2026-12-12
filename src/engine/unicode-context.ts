import type { Evidence, ParsedUrl } from "./types.ts";
import { isInvisible } from "./unicode.ts";
import zeros from "./data/decimal-zero-16.json" with { type: "json" };

function decimalSystem(point: number) {
  let low = 0;
  let high = zeros.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    const zero = zeros[mid]!;
    if (point < zero) high = mid;
    else if (point > zero + 9) low = mid + 1;
    else return zero;
  }
  return undefined;
}

export function mixedDecimalSystems(label: string): boolean {
  let first: number | undefined;
  for (const ch of label) {
    const system = decimalSystem(ch.codePointAt(0)!);
    if (system === undefined) continue;
    if (first !== undefined && first !== system) return true;
    first = system;
  }
  return false;
}

function decodeForComparison(component: string) {
  // Inspect successful UTF-8 escape runs once. Other bytes remain opaque.
  return component.replace(/(?:%[0-9a-f]{2})+/giu, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

const delimiterResemblance =
  /[\u2044\u2215\u29f8\u3002\ufe13\ufe16\ufe55\ufe56\ufe6b\uff03\uff0e\uff0f\uff1a\uff1f\uff20\uff3c\uff61]/u;
const directionControl = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;

export function unicodeContext(url: ParsedUrl): Evidence[] {
  const evidence: Evidence[] = [];
  function context(
    code: Evidence["code"],
    explanation: string,
    basis: NonNullable<Evidence["basis"]>,
  ) {
    evidence.push({
      code,
      explanation,
      basis,
      source: "unicode",
      severity: "info",
      strength: "context",
    });
  }
  if (url.unicodeLabels.some(mixedDecimalSystems)) {
    context(
      "mixed-decimal-systems",
      "A hostname label uses digits from more than one decimal numeral system.",
      "canonical-host",
    );
  }
  if (
    url.unicodeLabels.some((label) => /(\p{M})\1/u.test(label.normalize("NFD")))
  ) {
    context(
      "repeated-combining-mark",
      "A hostname label contains a repeated adjacent combining mark.",
      "canonical-host",
    );
  }
  if (url.rawHost.normalize("NFC") !== url.rawHost.normalize("NFKC")) {
    context(
      "hostname-compatibility",
      "The original hostname contains characters with compatibility mappings. Use the ASCII hostname to compare the destination.",
      "original-input",
    );
  }
  if (url.path === "/" && !url.query && !url.fragment) return evidence;
  const components = [url.path, url.query, url.fragment].map(
    decodeForComparison,
  );
  if (components.some((value) => delimiterResemblance.test(value))) {
    context(
      "component-separator-resemblance",
      "A path, query or fragment contains a character that resembles a URL separator. The scanner treated it as data.",
      "original-input",
    );
  }
  if (
    components.some((value) =>
      Array.from(value).some(
        (ch) => directionControl.test(ch) || isInvisible(ch),
      ),
    )
  ) {
    context(
      "component-formatting",
      "A path, query or fragment contains invisible or directional formatting. The scanner did not display the component.",
      "original-input",
    );
  }
  return evidence;
}
