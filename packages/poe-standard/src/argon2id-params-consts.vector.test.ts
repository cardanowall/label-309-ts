// The Argon2id cost the conformance corpus pins is the lowest a passphrase
// envelope may carry. A record at exactly those parameters passes structural
// validation; one step below any of them is refused.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { describe, expect, it } from 'vitest';

import type { PoeRecord } from './schema';
import { validatePoeRecord } from './validator';

const fixturePath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../crypto-core/tests/fixtures/kdf/argon2id-params-consts.json',
);

interface Argon2idParamsFixture {
  // The corpus keeps the parameter set under this historical key.
  readonly discovery: {
    readonly mem_size_kb: number;
    readonly iterations: number;
    readonly parallelism: number;
  };
}

const pinned = (JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as Argon2idParamsFixture)
  .discovery;
const floor = { m: pinned.mem_size_kb, t: pinned.iterations, p: pinned.parallelism };

function errorCodes(params: { m: number; t: number; p: number }): string[] {
  const record: PoeRecord = {
    v: 1,
    items: [
      {
        hashes: { 'sha2-256': new Uint8Array(32).fill(0x11) },
        enc: {
          scheme: 1,
          aead: 'chacha20-poly1305-stream64k',
          nonce: new Uint8Array(24),
          passphrase: { alg: 'argon2id', salt: new Uint8Array(16), params },
        },
      },
    ],
  };
  // A record below the floor is exactly what the record encoder refuses to
  // write, so the bytes come from the CBOR encoder.
  const result = validatePoeRecord(encodeCanonicalCbor(record as unknown as CanonicalCborValue));
  if (result.valid) return [];
  return result.issues.filter((issue) => issue.severity === 'error').map((issue) => issue.code);
}

describe('argon2id-params-consts (pinned Argon2id floor)', () => {
  it('accepts a passphrase envelope at exactly the pinned parameters', () => {
    expect(errorCodes(floor)).toEqual([]);
  });

  it.each(['m', 't', 'p'] as const)('refuses %s one step below the pinned value', (name) => {
    expect(errorCodes({ ...floor, [name]: floor[name] - 1 })).toEqual([
      'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW',
    ]);
  });
});
