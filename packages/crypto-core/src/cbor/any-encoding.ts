// A reader for CBOR that Label 309 accepts in any encoding: a COSE protected
// header is signed as the bytes the signer produced, and wallets and hardware
// signers do not all produce canonical ones.

import { decodeCanonicalCbor } from './canonical';
import { encodeCborArray, encodeCborHead, encodeCborMap, encodeCborString } from './encode';
import { CanonicalCborError } from './errors';
import { MAX_CBOR_NESTING_DEPTH } from './structure';
import {
  assertSingleCborItem,
  cborItemSpans,
  cborStringPayload,
  readCborHead,
  type CborSpan,
} from './walk';

/**
 * Decode one CBOR item written in any encoding: longer-than-needed integers and
 * lengths, indefinite lengths, and map keys in any order.
 *
 * Only the encoding is free. The values are held to what `decodeCanonicalCbor`
 * admits, so there are no tags, no floats, and no duplicate map keys at any depth;
 * two keys are the same when their canonical encodings are.
 */
export function decodeCborAnyEncoding(bytes: Uint8Array): unknown {
  let canonical: Uint8Array;
  try {
    assertSingleCborItem(bytes);
    canonical = canonicalItem(bytes, 0, 0);
  } catch (cause) {
    if (cause instanceof CanonicalCborError) throw cause;
    throw malformed(cause instanceof Error ? cause.message : String(cause), cause);
  }
  return decodeCanonicalCbor(canonical);
}

function malformed(detail: string, cause?: unknown): CanonicalCborError {
  return new CanonicalCborError('MALFORMED_CBOR', `cbor decode failed: ${detail}`, { cause });
}

/** The canonical encoding of the well-formed item at `pos`. */
function canonicalItem(bytes: Uint8Array, pos: number, depth: number): Uint8Array {
  const head = readCborHead(bytes, pos);
  switch (head.mt) {
    case 0:
    case 1:
      return encodeCborHead(head.mt, head.argument);
    case 2:
    case 3:
      return encodeCborString(head.mt, cborStringPayload(bytes, pos));
    case 4:
    case 5: {
      if (depth === MAX_CBOR_NESTING_DEPTH) {
        throw malformed(`arrays and maps nest deeper than ${MAX_CBOR_NESTING_DEPTH} levels`);
      }
      const items = cborItemSpans(bytes, head).map(({ start }: CborSpan) =>
        canonicalItem(bytes, start, depth + 1),
      );
      if (head.mt === 4) return encodeCborArray(items);
      const entries: Array<[Uint8Array, Uint8Array]> = [];
      for (let i = 0; i < items.length; i += 2) entries.push([items[i]!, items[i + 1]!]);
      return encodeCborMap(entries);
    }
    case 6:
      throw malformed('semantic tags are not permitted');
    default:
      // false, true, and null are one byte each and have no other encoding.
      if (bytes[pos]! < 0xf4 || bytes[pos]! > 0xf6) {
        throw malformed(
          'floats, undefined, and simple values other than false, true, and null are not permitted',
        );
      }
      return bytes.slice(pos, pos + 1);
  }
}
