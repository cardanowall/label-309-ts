// Resource bounds a recipient enforces before any KEM or AEAD primitive runs:
// the slot-count cap (MAX_SLOTS) and the size cap (MAX_DECODED_ENVELOPE_BYTES)
// on the canonical CBOR encoding of the whole `enc` map. The size is the one a
// validator measures on the wire, so a record a validator accepts is never
// refused here for its size, and the other way round.

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor } from '../cbor/canonical';

import type { ItemHashes } from './content-hashes';
import { EciesSealedPoeError } from './errors';
import { MAX_DECODED_ENVELOPE_BYTES, MAX_SLOTS } from './transcript';
import { eciesSealedPoeUnwrap } from './unwrap';
import { SEALED_POE_AEAD, type SealedEnvelope, type SealedKem } from './wrap';

const HASHES: ItemHashes = { 'sha2-256': new Uint8Array(32) };

// A structurally well-formed envelope with `count` distinct slots. The bytes
// need not be real wraps: the bounds are checked before any key work.
function envelopeWithSlots(kem: SealedKem, count: number): SealedEnvelope {
  const material = (i: number): Uint8Array => {
    const bytes = new Uint8Array(kem === 'x25519' ? 32 : 1120);
    bytes[0] = i & 0xff;
    bytes[1] = (i >> 8) & 0xff;
    return bytes;
  };
  const wrap = new Uint8Array(48);
  const common = {
    scheme: 1 as const,
    aead: SEALED_POE_AEAD,
    nonce: new Uint8Array(24),
    slots_mac: new Uint8Array(32),
  };
  return kem === 'x25519'
    ? {
        ...common,
        kem,
        slots: Array.from({ length: count }, (_, i) => ({ epk: material(i), wrap })),
      }
    : {
        ...common,
        kem,
        slots: Array.from({ length: count }, (_, i) => ({ kem_ct: material(i), wrap })),
      };
}

function encodedLength(envelope: SealedEnvelope): number {
  return encodeCanonicalCbor({ ...envelope, slots: envelope.slots.map((slot) => ({ ...slot })) })
    .length;
}

// The code the open throws, or null when it gets past the bounds (and then
// reports that the key opens no slot).
function openErrorCode(envelope: SealedEnvelope): string | null {
  try {
    const result = eciesSealedPoeUnwrap({
      envelope,
      ciphertext: new Uint8Array(16),
      hashes: HASHES,
      recipientKeyBundle: {
        x25519PrivateKeys: [new Uint8Array(32).fill(0x11)],
        mlkem768x25519SecretSeeds: [new Uint8Array(32).fill(0x11)],
      },
    });
    expect(result).toEqual({ matched: false, reason: 'WRONG_RECIPIENT_KEY' });
    return null;
  } catch (e) {
    if (e instanceof EciesSealedPoeError) return e.code;
    throw e;
  }
}

describe('sealed-poe resource bounds on opening', () => {
  it('pins the bound constants', () => {
    expect(MAX_SLOTS).toBe(1024);
    expect(MAX_DECODED_ENVELOPE_BYTES).toBe(65536);
  });

  it('refuses more than MAX_SLOTS slots, and names the slot count before the size', () => {
    // 1025 classical slots are also over the size cap: the count is judged first.
    expect(openErrorCode(envelopeWithSlots('x25519', MAX_SLOTS + 1))).toBe('ENC_SLOTS_TOO_MANY');
  });

  // The last slot count that fits and the first that does not, per KEM.
  it.each([
    { kem: 'x25519' as const, fits: 695, fitsBytes: 65_469 },
    { kem: 'mlkem768x25519' as const, fits: 55, fitsBytes: 65_376 },
  ])('$kem: $fits slots fit the size cap, one more does not', ({ kem, fits, fitsBytes }) => {
    const within = envelopeWithSlots(kem, fits);
    const over = envelopeWithSlots(kem, fits + 1);
    expect(encodedLength(within)).toBe(fitsBytes);
    expect(encodedLength(over)).toBeGreaterThan(MAX_DECODED_ENVELOPE_BYTES);
    expect(openErrorCode(within)).toBeNull();
    expect(openErrorCode(over)).toBe('ENC_ENVELOPE_TOO_LARGE');
  });
});
