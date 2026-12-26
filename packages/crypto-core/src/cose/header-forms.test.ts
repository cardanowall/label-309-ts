import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hexToBytes } from '../util/hex';

import {
  buildLabel309SigStructure,
  coseSign1Label309Build,
  coseSign1Label309Verify,
  decodeCoseSign1,
  detachCoseSign1,
  encodeCoseSign1,
  type CoseHeader,
} from './sign1';

const bytesToHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

interface SignatureVector {
  readonly name: string;
  readonly record_body_cbor_hex: string;
  readonly cose_sign1_hex: string;
  readonly expected_result:
    | { readonly ok: true; readonly signer_key_hex: string; readonly alg: number }
    | { readonly ok: false; readonly error_code: string };
}

interface VerbatimVector extends SignatureVector {
  readonly published_protected_bytes_hex: string;
  readonly expected_sig_structure_hex: string;
}

const here = path.dirname(fileURLToPath(import.meta.url));

function load<V>(file: string): ReadonlyArray<V> {
  const corpus = fs.readFileSync(path.resolve(here, '../../tests/fixtures/cose', file), 'utf8');
  return (JSON.parse(corpus) as { readonly vectors: ReadonlyArray<V> }).vectors;
}

function verify(vector: SignatureVector): unknown {
  const result = coseSign1Label309Verify({
    message: hexToBytes(vector.cose_sign1_hex),
    detachedRecordBodyCbor: hexToBytes(vector.record_body_cbor_hex),
  });
  return result.ok
    ? { ok: true, signer_key_hex: bytesToHex(result.signerKey), alg: result.alg }
    : { ok: false, error_code: result.error.code };
}

describe('COSE header maps — which encodings and labels are read', () => {
  it.each(load<SignatureVector>('header-forms.json'))('$name', (vector) => {
    expect(verify(vector)).toEqual(vector.expected_result);
  });
});

describe('COSE protected header — the published bytes are what was signed', () => {
  it.each(load<VerbatimVector>('to-sign-verbatim.json'))('$name', (vector) => {
    const { protectedBytes } = decodeCoseSign1(hexToBytes(vector.cose_sign1_hex));
    expect(bytesToHex(protectedBytes)).toBe(vector.published_protected_bytes_hex);
    expect(
      bytesToHex(
        buildLabel309SigStructure({
          bodyProtectedBytes: protectedBytes,
          recordBodyCbor: hexToBytes(vector.record_body_cbor_hex),
        }),
      ),
    ).toBe(vector.expected_sig_structure_hex);
    expect(verify(vector)).toEqual(vector.expected_result);
  });
});

describe('detachCoseSign1 — a wallet result becomes a record signature', () => {
  const vector = JSON.parse(
    fs.readFileSync(
      path.resolve(here, '../../tests/fixtures/cose/attached-detached-transform.json'),
      'utf8',
    ),
  ) as Record<
    'attached_cose_sign1_hex' | 'detached_cose_sign1_hex' | 'record_body_cbor_hex',
    string
  >;

  it('gives the pinned detached form, and that form unchanged', () => {
    const detached = hexToBytes(vector.detached_cose_sign1_hex);
    expect(detachCoseSign1(hexToBytes(vector.attached_cose_sign1_hex))).toEqual(detached);
    expect(detachCoseSign1(detached)).toEqual(detached);
    const verdict = coseSign1Label309Verify({
      message: detached,
      detachedRecordBodyCbor: hexToBytes(vector.record_body_cbor_hex),
    });
    expect(verdict.ok).toBe(true);
  });

  it('keeps a protected header a canonical encoder would write differently', () => {
    // { 1: -8 } with the label in two bytes, which the signature covers as it is.
    const attached = hexToBytes(`8444a1180127a041ff5840${'00'.repeat(64)}`);
    const detached = decodeCoseSign1(detachCoseSign1(attached));
    expect(bytesToHex(detached.protectedBytes)).toBe('a1180127');
    expect(detached.payload).toBeNull();
  });
});

describe('coseSign1Label309Build with headers written as plain objects', () => {
  it('signs and writes the same bytes as with maps', () => {
    const build = (protectedHeader: unknown, unprotectedHeader: unknown): string =>
      bytesToHex(
        coseSign1Label309Build({
          protectedHeader: protectedHeader as CoseHeader,
          unprotectedHeader: unprotectedHeader as CoseHeader,
          recordBodyCbor: new Uint8Array([0xa0]),
          signerSecretKey: new Uint8Array(32).fill(7),
        }),
      );
    expect(build({}, {})).toBe(build(new Map(), new Map()));
    expect(build({}, { hashed: true })).toBe(build(new Map(), new Map([['hashed', true]])));
  });
});

describe('COSE header labels — what is written is what can be read', () => {
  const badHeader = new Map([[true, 0]]) as unknown as CoseHeader;
  const empty: CoseHeader = new Map();

  it.each([
    ['protected', badHeader, empty],
    ['unprotected', empty, badHeader],
  ])('refuses a label in the %s header before the signer runs', (_, protectedHeader, other) => {
    let asked = 0;
    expect(() =>
      coseSign1Label309Build({
        protectedHeader,
        unprotectedHeader: other,
        recordBodyCbor: new Uint8Array([0xa0]),
        signer: () => {
          asked += 1;
          return new Uint8Array(64);
        },
      }),
    ).toThrow(/label/);
    expect(asked).toBe(0);
    expect(() =>
      encodeCoseSign1({
        protectedHeader,
        unprotectedHeader: other,
        payload: null,
        signature: new Uint8Array(64),
      }),
    ).toThrow(/label/);
  });
});
