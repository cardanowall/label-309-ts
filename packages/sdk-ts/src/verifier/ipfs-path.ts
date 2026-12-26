// The path of an `ipfs://<cid>/<path>` URI as it is sent to a gateway.
//
// The CID commits to the whole DAG, so a path only chooses among bytes that
// are already committed. That holds as long as the gateway reads the path the
// way the URI means it: a segment a server could take for "one level up", a
// query, or another separator would make it answer for a resource the CID
// does not name. Such a path is declined; every other segment is
// percent-encoded on its own.

const HEX_PAIR = /^[0-9A-Fa-f]{2}$/;
// Characters a path segment may carry as they are (RFC 3986 pchar).
const KEPT = /^[A-Za-z0-9\-._~!$&'()*+,;=:@]$/;
const UTF8 = new TextEncoder();

function encodeSegment(segment: string): string | null {
  let out = '';
  // The segment with its valid escapes resolved, to see what a server would.
  let decoded = '';
  for (let i = 0; i < segment.length;) {
    const character = String.fromCodePoint(segment.codePointAt(i)!);
    const codePoint = character.codePointAt(0)!;
    if (character === '%' && HEX_PAIR.test(segment.slice(i + 1, i + 3))) {
      const escape = segment.slice(i, i + 3);
      const byte = parseInt(escape.slice(1), 16);
      // An escaped slash or backslash is a separator in disguise, an escaped
      // control character never belongs in a name.
      if (byte === 0x2f || byte === 0x5c || byte <= 0x1f || byte === 0x7f) return null;
      out += escape;
      decoded += String.fromCharCode(byte);
      i += 3;
      continue;
    }
    if (character === '\\' || character === '?' || character === '#') return null;
    if (codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f)) return null;
    if (KEPT.test(character)) {
      out += character;
    } else {
      for (const byte of UTF8.encode(character)) {
        out += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
      }
    }
    decoded += character;
    i += character.length;
  }
  return decoded === '.' || decoded === '..' ? null : out;
}

/**
 * The request path for the path component of an `ipfs://` URI (`''` when the
 * URI has none, otherwise beginning with `/`), or `null` when the path is
 * declined.
 */
export function ipfsRequestPath(path: string): string | null {
  if (path === '') return '';
  const segments: string[] = [];
  for (const segment of path.slice(1).split('/')) {
    const encoded = encodeSegment(segment);
    if (encoded === null) return null;
    segments.push(encoded);
  }
  return `/${segments.join('/')}`;
}
