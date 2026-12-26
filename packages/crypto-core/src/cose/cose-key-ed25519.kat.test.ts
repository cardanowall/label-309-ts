// Which inline COSE_Key yields an Ed25519 signer key.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { parseCoseKeyEd25519 } from './cose-key';

interface CoseKeyVector {
  name: string;
  cose_key_hex: string;
  expected_public_key_hex: string | null;
}

const { vectors } = JSON.parse(
  fs.readFileSync(
    path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../tests/fixtures/cose/cose-key-ed25519.json',
    ),
    'utf8',
  ),
) as { vectors: CoseKeyVector[] };

const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const toHex = (value: Uint8Array): string =>
  Array.from(value, (b) => b.toString(16).padStart(2, '0')).join('');

describe('cose-key-ed25519.json', () => {
  it.each(vectors)('$name', (vector) => {
    const key = parseCoseKeyEd25519(bytes(vector.cose_key_hex));
    expect(key === null ? null : toHex(key)).toBe(vector.expected_public_key_hex);
  });
});
