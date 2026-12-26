import { describe, expect, it } from 'vitest';

import { type CanonicalCborValue, decodeCanonicalCbor, encodeCanonicalCbor } from './canonical';
import { CanonicalCborError } from './errors';
import { MAX_CBOR_NESTING_DEPTH } from './structure';

// Written out, not read from the constant: the three SDKs must agree on it.
const LIMIT = 64;

/** `levels` one-item containers, closed over a zero. */
function nested(head: readonly number[], levels: number): Uint8Array {
  const bytes = new Uint8Array(head.length * levels + 1);
  for (let i = 0; i < levels; i++) bytes.set(head, i * head.length);
  return bytes;
}

const CONTAINERS = [
  { name: 'arrays', head: [0x81] },
  { name: 'maps', head: [0xa1, 0x00] },
] as const;

describe('canonical CBOR nesting depth', () => {
  it('publishes the limit', () => {
    expect(MAX_CBOR_NESTING_DEPTH).toBe(LIMIT);
  });

  for (const { name, head } of CONTAINERS) {
    it(`round-trips ${name} nested to the limit and refuses one level more`, () => {
      const atLimit = nested(head, LIMIT);
      const value = decodeCanonicalCbor(atLimit) as CanonicalCborValue;
      expect(encodeCanonicalCbor(value)).toEqual(atLimit);

      expect(() => decodeCanonicalCbor(nested(head, LIMIT + 1))).toThrow(CanonicalCborError);
      // The encoder refuses what the decoder would not read back.
      expect(() => encodeCanonicalCbor([value])).toThrow(CanonicalCborError);
    });

    it(`answers a million nested ${name} with MALFORMED_CBOR`, () => {
      expect(() => decodeCanonicalCbor(nested(head, 1_000_000))).toThrow(
        expect.objectContaining({ code: 'MALFORMED_CBOR' }),
      );
    });
  }

  it('does not count siblings as nesting', () => {
    const siblings = Array.from({ length: 1000 }, () => []);
    expect(decodeCanonicalCbor(encodeCanonicalCbor(siblings))).toEqual(siblings);
  });
});
