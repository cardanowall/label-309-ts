// The shared sealed-PoE vectors, at the level of a verification run:
//
//   * passphrase-n1.json: the pinned blob opens with the pinned passphrase
//     and the plaintext has the pinned digests;
//   * construction-negative.json (cross_path_vectors): an item of one key
//     path is not opened with a credential of the other.
//
// The vectors are read from the corpus of the primitives, so that a change
// there fails here rather than passing against a private copy.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { carry } from '../../tests/_support/records';
import type { DecryptionCredential } from './types';
import { verifyResolved } from './verify';

const fixtures = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../crypto-core/tests/fixtures/sealed-poe',
);
const load = <T>(name: string): T =>
  JSON.parse(fs.readFileSync(path.join(fixtures, name), 'utf8')) as T;

function unhex(text: string): Uint8Array {
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

function open(
  item: Record<string, unknown>,
  decryption: ReadonlyArray<DecryptionCredential>,
  blob: Uint8Array,
) {
  const carried = carry({ items: [item] });
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    decryption,
    ciphertextBytes: { 0: blob },
    fetchContent: false,
  });
}

interface PassphraseVector {
  readonly passphrase: string;
  readonly salt_hex: string;
  readonly params: { readonly m: number; readonly t: number; readonly p: number };
  readonly nonce_hex: string;
  readonly hashes: Readonly<Record<string, string>>;
  readonly expected_ciphertext_hex: string;
}

interface CrossPathVector {
  readonly name: string;
  readonly slots_envelope: {
    readonly scheme: number;
    readonly aead: string;
    readonly kem: string;
    readonly nonce_hex: string;
    readonly slots: ReadonlyArray<{ readonly epk_hex: string; readonly wrap_hex: string }>;
    readonly slots_mac_hex: string;
  };
  readonly passphrase_envelope: {
    readonly scheme: number;
    readonly aead: string;
    readonly nonce_hex: string;
    readonly passphrase: {
      readonly alg: string;
      readonly salt_hex: string;
      readonly params: { readonly m: number; readonly t: number; readonly p: number };
    };
  };
}

describe('the pinned passphrase vector', { timeout: 60_000 }, () => {
  it('opens in a verification run', async () => {
    const { vector } = load<{ vector: PassphraseVector }>('passphrase-n1.json');
    const report = await open(
      {
        hashes: Object.fromEntries(
          Object.entries(vector.hashes).map(([alg, digest]) => [alg, unhex(digest)]),
        ),
        enc: {
          scheme: 1,
          aead: 'chacha20-poly1305-stream64k',
          nonce: unhex(vector.nonce_hex),
          passphrase: { alg: 'argon2id', salt: unhex(vector.salt_hex), params: vector.params },
        },
      },
      [{ passphrase: vector.passphrase }],
      unhex(vector.expected_ciphertext_hex),
    );
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([
      { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
    ]);
  });
});

describe('a credential of the other key path', () => {
  const { cross_path_vectors: vectors } = load<{ cross_path_vectors: CrossPathVector[] }>(
    'construction-negative.json',
  );
  const refused = [
    {
      contentCheck: 'not_checked',
      decryption: { decrypted: false, code: 'WRONG_DECRYPTION_INPUT_SHAPE' },
    },
  ];

  it.each(vectors.map((v) => [v.name, v] as const))(
    'does not open an item sealed to recipient keys: %s',
    async (_name, v) => {
      const env = v.slots_envelope;
      const report = await open(
        {
          hashes: { 'sha2-256': new Uint8Array(32) },
          enc: {
            scheme: env.scheme,
            aead: env.aead,
            kem: env.kem,
            nonce: unhex(env.nonce_hex),
            slots: env.slots.map((s) => ({ epk: unhex(s.epk_hex), wrap: unhex(s.wrap_hex) })),
            slots_mac: unhex(env.slots_mac_hex),
          },
        },
        [{ passphrase: 'anything' }],
        new Uint8Array(16),
      );
      expect(report.verdict).toBe('unverifiable');
      expect(report.items).toEqual(refused);
    },
  );

  it.each(vectors.map((v) => [v.name, v] as const))(
    'does not open an item sealed to a passphrase: %s',
    async (_name, v) => {
      const env = v.passphrase_envelope;
      const report = await open(
        {
          hashes: { 'sha2-256': new Uint8Array(32) },
          enc: {
            scheme: env.scheme,
            aead: env.aead,
            nonce: unhex(env.nonce_hex),
            passphrase: {
              alg: env.passphrase.alg,
              salt: unhex(env.passphrase.salt_hex),
              params: env.passphrase.params,
            },
          },
        },
        [{ recipientSecretKey: new Uint8Array(32).fill(0x11) }],
        new Uint8Array(16),
      );
      expect(report.verdict).toBe('unverifiable');
      expect(report.items).toEqual(refused);
    },
  );
});
