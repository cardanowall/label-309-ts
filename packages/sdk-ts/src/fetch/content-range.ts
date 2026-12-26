// The Content-Range of an answer to a request for a range.

export interface ContentRange {
  /** The offset of the first byte of the body. */
  readonly start: number;
  /** The offset of its last byte. */
  readonly end: number;
  /** The size of the whole content, when the answer names it. */
  readonly total: number | null;
}

const CONTENT_RANGE = /^bytes ([0-9]{1,15})-([0-9]{1,15})\/([0-9]{1,15}|\*)$/i;

/**
 * Reads `bytes <start>-<end>/<total>`, where the total may be `*`. Anything
 * else is `null`: another unit, a range that ends before it starts or beyond
 * the total, the form an unsatisfied range is answered with.
 */
export function parseContentRange(header: string | undefined): ContentRange | null {
  // Spaces and tabs around a header value are not part of it.
  const match = CONTENT_RANGE.exec(header?.replace(/^[ \t]+|[ \t]+$/g, '') ?? '');
  if (match === null) return null;
  const start = Number(match[1]);
  const end = Number(match[2]);
  const total = match[3] === '*' ? null : Number(match[3]);
  if (end < start || (total !== null && end >= total)) return null;
  return { start, end, total };
}

const UNSATISFIED_RANGE = /^bytes \*\/([0-9]{1,15})$/i;

/**
 * Reads `bytes *\/<size>`, which an answer of 416 carries: the size of the
 * whole content, when no byte of it was asked for. Anything else is `null`.
 */
export function parseUnsatisfiedRange(header: string | undefined): number | null {
  const match = UNSATISFIED_RANGE.exec(header?.replace(/^[ \t]+|[ \t]+$/g, '') ?? '');
  return match === null ? null : Number(match[1]);
}
