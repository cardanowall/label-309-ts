// Record signatures in both forms of the signed structure, against the shared
// vector: what the build helper signs is what the verify helper checks, with
// and without `"hashed": true` in the unprotected header.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '../cbor/canonical';

import {
  buildLabel309SigStructure,
  coseSign1Label309Build,
  coseSign1Label309Verify,
  decodeCoseSign1,
  type CoseHeader,
} from './sign1';

interface BuildVector {
  name: string;
  signer_secret_key_hex: string;
  protected_header_int_int_pairs: Array<[number, number]>;
  protected_header_int_bytes_pairs: Array<[number, string]>;
  unprotected_header_text_bool_pairs: Array<[string, boolean]>;
  record_body_cbor_hex: string;
  expected_sig_structure_hex: string;
  expected_signature_hex: string;
  expected_cose_sign1_hex: string;
}

interface VerifyVector {
  name: string;
  message_hex: string;
  detached_record_body_cbor_hex: string;
  expected_result:
    { ok: true; signer_key_hex: string; alg: number } | { ok: false; error_code: string };
}

const here = path.dirname(fileURLToPath(import.meta.url));
const corpus = JSON.parse(
  fs.readFileSync(
    path.resolve(here, '../../tests/fixtures/cose/sign1-label309-modes.json'),
    'utf8',
  ),
) as { build_vectors: BuildVector[]; verify_vectors: VerifyVector[] };

const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const hex = (value: Uint8Array): string =>
  Array.from(value, (b) => b.toString(16).padStart(2, '0')).join('');

function headers(vector: BuildVector): {
  protectedHeader: CoseHeader;
  unprotectedHeader: CoseHeader;
} {
  return {
    protectedHeader: new Map<number | string, unknown>([
      ...vector.protected_header_int_int_pairs,
      ...vector.protected_header_int_bytes_pairs.map(
        ([k, v]) => [k, bytes(v)] as [number, unknown],
      ),
    ]),
    unprotectedHeader: new Map<number | string, unknown>(vector.unprotected_header_text_bool_pairs),
  };
}

describe('Label 309 record signatures, plain and hashed form', () => {
  it.each(corpus.build_vectors)('signs the pinned structure: $name', (vector) => {
    const { protectedHeader, unprotectedHeader } = headers(vector);
    const recordBodyCbor = bytes(vector.record_body_cbor_hex);

    const structure = buildLabel309SigStructure({
      bodyProtectedBytes: encodeCanonicalCbor(protectedHeader as CanonicalCborValue),
      recordBodyCbor,
      hashed: unprotectedHeader.get('hashed') === true,
    });
    expect(hex(structure)).toBe(vector.expected_sig_structure_hex);

    const cose = coseSign1Label309Build({
      protectedHeader,
      unprotectedHeader,
      recordBodyCbor,
      signerSecretKey: bytes(vector.signer_secret_key_hex),
    });
    expect(hex(cose)).toBe(vector.expected_cose_sign1_hex);
    expect(hex(decodeCoseSign1(cose).signature)).toBe(vector.expected_signature_hex);

    // What the helper signs, the helper verifies.
    expect(
      coseSign1Label309Verify({ message: cose, detachedRecordBodyCbor: recordBodyCbor }).ok,
    ).toBe(true);
  });

  it.each(corpus.build_vectors)(
    'hands an injected signer the structure of the same form: $name',
    (vector) => {
      const { protectedHeader, unprotectedHeader } = headers(vector);
      let seen: Uint8Array | undefined;
      coseSign1Label309Build({
        protectedHeader,
        unprotectedHeader,
        recordBodyCbor: bytes(vector.record_body_cbor_hex),
        signer: (structure) => {
          seen = structure;
          return bytes(vector.expected_signature_hex);
        },
      });
      expect(hex(seen ?? new Uint8Array(0))).toBe(vector.expected_sig_structure_hex);
    },
  );

  it.each(corpus.verify_vectors)('verifies as pinned: $name', (vector) => {
    const result = coseSign1Label309Verify({
      message: bytes(vector.message_hex),
      detachedRecordBodyCbor: bytes(vector.detached_record_body_cbor_hex),
    });
    expect(
      result.ok
        ? { ok: true, signer_key_hex: hex(result.signerKey), alg: result.alg }
        : { ok: false, error_code: result.error.code },
    ).toEqual(vector.expected_result);
  });
});
