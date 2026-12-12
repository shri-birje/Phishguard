export type EditKind =
  "substitution" | "insertion" | "omission" | "transposition";

/** Exactly one ASCII edit or adjacent swap. Linear time, not a general distance. */
export function oneEditKind(label: string, token: string): EditKind | null {
  if (
    label.length > 63 ||
    token.length > 63 ||
    !/^[a-z0-9]+$/u.test(label) ||
    !/^[a-z0-9]+$/u.test(token)
  )
    return null;
  if (Math.abs(label.length - token.length) > 1 || label === token) return null;
  if (label.length === token.length) {
    const changes = Array.from(label).flatMap((character, index) =>
      character === token[index] ? [] : [index],
    );
    if (changes.length === 1) return "substitution";
    const [a, b] = changes;
    return changes.length === 2 &&
      a !== undefined &&
      b === a + 1 &&
      label[a] === token[b] &&
      label[b] === token[a]
      ? "transposition"
      : null;
  }
  const [short, long] =
    label.length < token.length ? [label, token] : [token, label];
  const change = Array.from(short).findIndex(
    (character, index) => character !== long[index],
  );
  const at = change < 0 ? short.length : change;
  return short === long.slice(0, at) + long.slice(at + 1)
    ? label.length < token.length
      ? "omission"
      : "insertion"
    : null;
}
