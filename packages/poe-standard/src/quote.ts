// Text that came from a record, a certificate or the network, made safe to
// show inside a message.
//
// A message is read in terminals, logs and web pages. Text this package did
// not write could move the cursor, reorder the line or hide in it, so it is
// quoted, its control and invisible characters are written as escapes, and it
// is cut to a length that cannot bury the rest of the message.

const MAX_QUOTED_CODE_POINTS = 200;

function isEscaped(codePoint: number): boolean {
  return (
    codePoint <= 0x1f ||
    (codePoint >= 0x7f && codePoint <= 0x9f) ||
    codePoint === 0x61c ||
    (codePoint >= 0x200b && codePoint <= 0x200f) ||
    (codePoint >= 0x2028 && codePoint <= 0x202e) ||
    (codePoint >= 0x2060 && codePoint <= 0x206f) ||
    codePoint === 0xfeff ||
    (codePoint >= 0xe0000 && codePoint <= 0xe007f)
  );
}

/**
 * `text` in double quotes: `"` and `\` behind a backslash, control, bidi and
 * invisible characters as `\u{hex}`, at most 200 code points of the text,
 * with `...` after the closing quote when it was cut.
 */
export function quoteForMessage(text: string): string {
  let out = '"';
  let count = 0;
  let cut = false;
  for (const character of text) {
    if (count === MAX_QUOTED_CODE_POINTS) {
      cut = true;
      break;
    }
    count += 1;
    const codePoint = character.codePointAt(0)!;
    if (character === '"' || character === '\\') out += `\\${character}`;
    else if (isEscaped(codePoint)) out += `\\u{${codePoint.toString(16)}}`;
    else out += character;
  }
  return cut ? `${out}"...` : `${out}"`;
}
