// The deterministic-encoding rules a general-purpose CBOR library does not
// enforce, checked over the raw bytes before anything is decoded.
//
// A decoder that quietly normalises its input (a longer-than-needed integer, a
// semantic tag, bytes after the item) reads two different byte strings as one
// record, and a signature made over one of them then appears to cover the other.

import { CanonicalCborError } from './errors';

/**
 * The deepest nesting of arrays and maps the canonical codec encodes or decodes.
 *
 * The top-level container is level 1. The bound is this implementation's, not the
 * wire format's: the fields Label 309 defines nest fewer than ten levels, and only
 * an extension value could go deeper. The Python and Rust SDKs apply the same
 * number, so all three give one answer for the same bytes.
 */
export const MAX_CBOR_NESTING_DEPTH = 64;

function malformed(detail: string): CanonicalCborError {
  return new CanonicalCborError('MALFORMED_CBOR', `cbor decode failed: ${detail}`);
}

function nestingTooDeep(): CanonicalCborError {
  return new CanonicalCborError(
    'MALFORMED_CBOR',
    `arrays and maps nest deeper than ${MAX_CBOR_NESTING_DEPTH} levels`,
  );
}

// The smallest argument each multi-byte form may carry; anything below it has a
// shorter encoding.
const SHORTEST_FORM_FLOOR: Readonly<Record<number, { size: number; floor: bigint }>> = {
  24: { size: 1, floor: 24n },
  25: { size: 2, floor: 0x100n },
  26: { size: 4, floor: 0x1_0000n },
  27: { size: 8, floor: 0x1_0000_0000n },
};

// U+FEFF is a byte-order mark only as the first character of a string; anywhere
// else it is an ordinary character.
function startsWithByteOrderMark(bytes: Uint8Array, pos: number, length: bigint): boolean {
  return length >= 3n && bytes[pos] === 0xef && bytes[pos + 1] === 0xbb && bytes[pos + 2] === 0xbf;
}

/**
 * Throw `CanonicalCborError` unless `bytes` is exactly one CBOR item built only
 * from shortest-form integers, definite-length strings, arrays and maps, and
 * `false` / `true` / `null`, nested no deeper than `MAX_CBOR_NESTING_DEPTH`, with
 * no text string that starts with a byte-order mark.
 *
 * `maxItems` bounds how many items the arrays and maps hold in all. A decoded item
 * takes far more memory than the one byte it may take in the input, so a reader of
 * large documents says how many a document of that size can need.
 *
 * Map-key order, duplicate keys, and UTF-8 validity are the decoder's to check.
 */
export function assertDeterministicStructure(
  bytes: Uint8Array,
  maxItems = Number.POSITIVE_INFINITY,
): void {
  // Items still owed to each open array or map, outermost first.
  const owed: number[] = [];
  let pos = 0;
  let items = 0;

  do {
    if (pos >= bytes.length) throw malformed('unexpected end of input');
    const initial = bytes[pos]!;
    const major = initial >> 5;
    const additional = initial & 0x1f;
    pos += 1;

    if (additional === 31) {
      throw malformed('indefinite-length items are not permitted in canonical CBOR');
    }
    if (major === 7) {
      if (additional < 20 || additional > 22) {
        throw malformed(
          'floats, undefined, and simple values other than false, true, and null are not permitted',
        );
      }
    } else if (major === 6) {
      throw malformed('semantic tags are not permitted in canonical CBOR');
    } else {
      let argument = BigInt(additional);
      if (additional >= 24) {
        const form = SHORTEST_FORM_FLOOR[additional];
        if (form === undefined) throw malformed('reserved additional-information value');
        if (pos + form.size > bytes.length) throw malformed('unexpected end of input');
        argument = 0n;
        for (let i = 0; i < form.size; i++) argument = (argument << 8n) | BigInt(bytes[pos + i]!);
        pos += form.size;
        if (argument < form.floor) {
          throw malformed('an integer or length is not in its shortest form');
        }
      }
      if (major >= 2) {
        // A string of n bytes takes n more bytes; an array of n items or a map of
        // n entries takes at least n or 2n. A count the input cannot hold is
        // refused here, before it is trusted as a number.
        const needed = major === 5 ? argument * 2n : argument;
        if (needed > BigInt(bytes.length - pos)) throw malformed('truncated item');
        if (major <= 3) {
          if (major === 3 && startsWithByteOrderMark(bytes, pos, needed)) {
            throw malformed('a text string starts with a byte-order mark');
          }
          pos += Number(needed);
        } else {
          if (owed.length === MAX_CBOR_NESTING_DEPTH) throw nestingTooDeep();
          if (needed > 0n) {
            items += Number(needed);
            if (items > maxItems) {
              throw malformed(`the arrays and maps hold more than ${maxItems} items`);
            }
            owed.push(Number(needed));
            continue;
          }
        }
      }
    }

    // An item ended here: credit it to its container, which may complete that
    // container and so on outwards.
    while (owed.length > 0 && --owed[owed.length - 1]! === 0) owed.pop();
  } while (owed.length > 0);

  if (pos !== bytes.length) throw malformed('trailing bytes after the top-level item');
}
