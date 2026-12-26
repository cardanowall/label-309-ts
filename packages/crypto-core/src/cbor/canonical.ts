import { cdeDecodeOptions, decode } from 'cbor2';

import { encodeItem } from './encode';
import { CanonicalCborError } from './errors';
import { assertDeterministicStructure } from './structure';

/**
 * A value the canonical codec reads and writes. An integer beyond 2^53 - 1 is a
 * `bigint`. The decoder returns a plain object for a map whose keys are all text
 * strings and a `Map` for any other; the encoder takes either.
 */
export type CanonicalCborValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | readonly CanonicalCborValue[]
  | { readonly [key: string]: CanonicalCborValue }
  | ReadonlyMap<CanonicalCborValue, CanonicalCborValue>;

/**
 * Encode `value` to canonical bytes. Throws `CanonicalCborError` for anything
 * `decodeCanonicalCbor` would not read back as the same value.
 *
 * CBOR has no counterpart for `undefined`, so an object property holding it is an
 * error too, unless `omitUndefined` says that such a property is merely absent.
 */
export function encodeCanonicalCbor(
  value: CanonicalCborValue,
  options: { readonly omitUndefined?: boolean } = {},
): Uint8Array {
  return encodeItem(value, 0, options.omitUndefined ?? false);
}

export function decodeCanonicalCbor(bytes: Uint8Array): unknown {
  assertDeterministicStructure(bytes);
  try {
    return decode(bytes, {
      ...cdeDecodeOptions,
      rejectStreaming: true,
      rejectDuplicateKeys: true,
      // The structure check above has already refused every one of these. They stay
      // set so that the decoder on its own never reads a float holding an integral
      // value (1.0) as the integer 1, which would let two different byte strings
      // canonicalise to the same record.
      rejectFloats: true,
      rejectNegativeZero: true,
      rejectUndefined: true,
      rejectSimple: true,
    });
  } catch (cause) {
    throw mapDecodeError(cause);
  }
}

function mapDecodeError(cause: unknown): CanonicalCborError {
  // What reaches the library has passed the structure check, so what is left is
  // unsorted or duplicate keys and invalid UTF-8. cbor2 raises the SAME "Duplicate
  // or out of order key" message for both key violations, and the Label 309
  // taxonomy puts all three under MALFORMED_CBOR anyway; the specific cause
  // survives in the human-readable message.
  const message = cause instanceof Error ? cause.message : String(cause);
  return new CanonicalCborError('MALFORMED_CBOR', `cbor decode failed: ${message}`, { cause });
}
