// The record encoders write only what the structural validator accepts.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { decodeCanonicalCbor } from '@cardanowall/crypto-core/cbor';
import { describe, expect, it } from 'vitest';

import {
  encodePoeRecord,
  encodeRecordBodyForSigning,
  encodeSignedRecordBody,
  InvalidRecordError,
  type EncodeRecordOptions,
} from './encoder';
import type { PoeRecord } from './schema';

interface EncoderCheckVector {
  name: string;
  record_cbor_hex: string;
  supported_critical_extensions?: string[];
  expected_cbor_hex: string | null;
  expected_error_codes: string[];
  expected_body_cbor_hex: string | null;
  expected_body_error_codes: string[];
}

const { vectors } = JSON.parse(
  fs.readFileSync(
    path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../crypto-core/tests/fixtures/poe-record/encoder-check.json',
    ),
    'utf8',
  ),
) as { vectors: EncoderCheckVector[] };

const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const toHex = (value: Uint8Array): string =>
  Array.from(value, (b) => b.toString(16).padStart(2, '0')).join('');

// What an encoder answered: the bytes, or the error codes of its refusal.
function answer(encode: () => Uint8Array): { cbor: string | null; errors: string[] } {
  try {
    return { cbor: toHex(encode()), errors: [] };
  } catch (e) {
    if (!(e instanceof InvalidRecordError)) throw e;
    return {
      cbor: null,
      errors: e.issues
        .filter((issue) => issue.severity === 'error')
        .map((issue) => issue.code)
        .sort(),
    };
  }
}

describe('encoder-check.json', () => {
  it.each(vectors)('$name', (vector) => {
    const record = decodeCanonicalCbor(bytes(vector.record_cbor_hex)) as PoeRecord;
    const options: EncodeRecordOptions =
      vector.supported_critical_extensions === undefined
        ? {}
        : { supportedCriticalExtensions: new Set(vector.supported_critical_extensions) };

    expect(answer(() => encodePoeRecord(record, options))).toEqual({
      cbor: vector.expected_cbor_hex,
      errors: vector.expected_error_codes,
    });
    expect(answer(() => encodeRecordBodyForSigning(record, options))).toEqual({
      cbor: vector.expected_body_cbor_hex,
      errors: vector.expected_body_error_codes,
    });
    // A verifier reads the signed body of a record it has judged already: the
    // same bytes, whatever the record is.
    if (vector.expected_body_cbor_hex !== null) {
      expect(toHex(encodeSignedRecordBody(record))).toBe(vector.expected_body_cbor_hex);
    }
  });

  it('refuses a record that canonical CBOR cannot carry like any other invalid one', () => {
    // A text string may not begin with a byte order mark.
    const record = {
      v: 1,
      items: [{ hashes: { 'sha2-256': new Uint8Array(32) } }],
      'x-note': '\u{feff}note',
    } as unknown as PoeRecord;
    const refused = { cbor: null, errors: ['MALFORMED_CBOR'] };
    expect(answer(() => encodePoeRecord(record))).toEqual(refused);
    expect(answer(() => encodeRecordBodyForSigning(record))).toEqual(refused);
  });

  it('a refusal lists every issue, with its path', () => {
    const vector = vectors.find((v) => v.name === 'maximal-without-declaration')!;
    const record = decodeCanonicalCbor(bytes(vector.record_cbor_hex)) as PoeRecord;
    let thrown: unknown;
    try {
      encodePoeRecord(record);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(InvalidRecordError);
    expect(
      (thrown as InvalidRecordError).issues.map(({ code, path: at, severity }) => ({
        code,
        path: [...at],
        severity,
      })),
    ).toEqual([{ code: 'EXTENSION_UNSUPPORTED_CRITICAL', path: ['crit', 0], severity: 'error' }]);
  });
});
