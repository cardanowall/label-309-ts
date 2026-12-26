// A COSE_Sign1 whose signature a cofactored Ed25519 check accepts and a strict
// one must refuse (`cose/sign1-strict-ed25519.json`): the key in its protected
// header is a small-order point. The message is read the way a verifier reads
// one: decode it, rebuild Sig_structure from the published protected bytes,
// verify under the key the message names. The signature vectors of
// `cose/sign1-verify.json` go through the same steps first, so a refusal of
// the strict vector is a verdict on its signature and not on how it was read.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { verifyEd25519 } from '../sig/ed25519';

import { buildSigStructure, decodeCoseSign1 } from './sign1';

interface SignatureVector {
  name: string;
  message_hex: string;
  external_aad_hex: string;
  expected_signer_key_hex?: string;
  expected_result: { ok: boolean; error_code?: string };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const here = path.dirname(fileURLToPath(import.meta.url));
const load = (file: string): { vectors: SignatureVector[] } =>
  JSON.parse(fs.readFileSync(path.resolve(here, '../../tests/fixtures/cose', file), 'utf8')) as {
    vectors: SignatureVector[];
  };

// Whether the signature of a COSE_Sign1 that carries its payload holds, under
// the key the vector gives or else the 32-byte kid of the protected header.
function signatureHolds(vector: SignatureVector): boolean {
  const decoded = decodeCoseSign1(hexToBytes(vector.message_hex));
  if (decoded.payload === null) throw new Error(`${vector.name}: the vector carries no payload`);
  const key =
    vector.expected_signer_key_hex !== undefined
      ? hexToBytes(vector.expected_signer_key_hex)
      : decoded.protectedHeader.get(4);
  if (!(key instanceof Uint8Array)) throw new Error(`${vector.name}: the vector names no key`);
  return verifyEd25519({
    publicKey: key,
    signature: decoded.signature,
    message: buildSigStructure({
      context: 'Signature1',
      bodyProtectedBytes: decoded.protectedBytes,
      externalAad: hexToBytes(vector.external_aad_hex),
      payload: decoded.payload,
    }),
  });
}

describe('COSE_Sign1 signatures under strict Ed25519', () => {
  // The vectors whose verdict is decided by the signature alone.
  const decidedBySignature = load('sign1-verify.json').vectors.filter(
    ({ expected_result }) =>
      expected_result.ok || expected_result.error_code === 'SIGNATURE_INVALID',
  );

  it('the verify corpus holds a signature that verifies and one that does not', () => {
    const verdicts = decidedBySignature.map(({ expected_result }) => expected_result.ok);
    expect(verdicts).toContain(true);
    expect(verdicts).toContain(false);
  });

  it.each(decidedBySignature)('sign1-verify.json: $name', (vector) => {
    expect(signatureHolds(vector)).toBe(vector.expected_result.ok);
  });

  it.each(load('sign1-strict-ed25519.json').vectors)(
    'sign1-strict-ed25519.json: $name is refused',
    (vector) => {
      expect(vector.expected_result).toEqual({ ok: false, error_code: 'SIGNATURE_INVALID' });
      expect(signatureHolds(vector)).toBe(false);
    },
  );
});
