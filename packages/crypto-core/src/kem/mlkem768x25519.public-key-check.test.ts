// The stand-alone public-key check decides, before any encapsulation, the same
// thing encapsulation decides: sealing judges every recipient key with it, in
// list order, so the two must never disagree.

import { describe, expect, it } from 'vitest';

import {
  mlkem768x25519Encapsulate,
  mlkem768x25519Keygen,
  MLKEM768X25519_PUBLIC_KEY_LENGTH,
  mlkem768x25519PublicKeyIsValid,
} from './mlkem768x25519';

function encapsulationAccepts(publicKey: Uint8Array): boolean {
  try {
    mlkem768x25519Encapsulate({ publicKey, eseed: new Uint8Array(64).fill(7) });
    return true;
  } catch {
    return false;
  }
}

// Writes the 12-bit coefficient `index` (0..767) of the ML-KEM half.
function withCoefficient(publicKey: Uint8Array, index: number, value: number): Uint8Array {
  const out = Uint8Array.from(publicKey);
  const at = Math.floor(index / 2) * 3;
  if (index % 2 === 0) {
    out[at] = value & 0xff;
    out[at + 1] = (out[at + 1]! & 0xf0) | (value >> 8);
  } else {
    out[at + 1] = (out[at + 1]! & 0x0f) | ((value & 0x0f) << 4);
    out[at + 2] = value >> 4;
  }
  return out;
}

describe('mlkem768x25519PublicKeyIsValid', () => {
  const { publicKey } = mlkem768x25519Keygen(new Uint8Array(32).fill(0x31));

  it('accepts generated keys', () => {
    for (const seedByte of [0x00, 0x31, 0xff]) {
      const key = mlkem768x25519Keygen(new Uint8Array(32).fill(seedByte)).publicKey;
      expect(mlkem768x25519PublicKeyIsValid(key)).toBe(true);
    }
  });

  it('refuses any other length', () => {
    expect(mlkem768x25519PublicKeyIsValid(publicKey.subarray(1))).toBe(false);
    expect(
      mlkem768x25519PublicKeyIsValid(new Uint8Array(MLKEM768X25519_PUBLIC_KEY_LENGTH + 1)),
    ).toBe(false);
  });

  // 3328 is the largest coefficient, 3329 the modulus, 4095 the largest value
  // 12 bits can hold; first, an odd, and the last coefficient cover both
  // packing positions and both ends of the key.
  it.each([0, 1, 383, 766, 767])('agrees with encapsulation on coefficient %i', (index) => {
    for (const value of [0, 3328, 3329, 4095]) {
      const key = withCoefficient(publicKey, index, value);
      expect(mlkem768x25519PublicKeyIsValid(key)).toBe(value < 3329);
      expect(encapsulationAccepts(key)).toBe(value < 3329);
    }
  });

  it('does not judge the seed or the X25519 half', () => {
    const key = Uint8Array.from(publicKey);
    key.fill(0xff, 1152); // the 32-byte matrix seed and the X25519 point
    expect(mlkem768x25519PublicKeyIsValid(key)).toBe(true);
    expect(encapsulationAccepts(key)).toBe(true);
  });
});
