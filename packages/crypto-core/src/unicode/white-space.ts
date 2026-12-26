// The characters with the Unicode `White_Space` property: the white space a
// parser of pasted text tolerates. The set has not changed since Unicode 4.1
// and is the same in every language's standard tables, unlike the classes the
// languages offer by default: JavaScript's `\s` and `trim()` also take U+FEFF
// (the byte order mark) and leave U+0085, Python's `str.split()` also takes the
// separators U+001C to U+001F. Parsers that must agree across languages name
// the set instead of borrowing one of those.

const WHITE_SPACE =
  '\\t-\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const EVERY_WHITE_SPACE = new RegExp(`[${WHITE_SPACE}]+`, 'g');
const ONE_WHITE_SPACE = new RegExp(`[${WHITE_SPACE}]`);

/** `text` without any `White_Space` character. */
export function removeWhiteSpace(text: string): string {
  return text.replace(EVERY_WHITE_SPACE, '');
}

/**
 * `text` without its leading and trailing `White_Space` characters.
 *
 * Walks in from both ends. A pattern anchored to the end would be tried again
 * from every position of a long run inside the text, which takes quadratic
 * time on a string that a stranger supplies.
 */
export function trimWhiteSpace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && ONE_WHITE_SPACE.test(text[start]!)) start++;
  while (end > start && ONE_WHITE_SPACE.test(text[end - 1]!)) end--;
  return text.slice(start, end);
}
