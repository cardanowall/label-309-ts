// What the structural validator says about one `sigs` entry: private key
// material by key type, the algorithm, the shape of an inline key, and the
// order of those checks when an entry has two faults.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { validatePoeRecord } from './validator';

interface SignatureEntryVector {
  name: string;
  cbor_hex: string;
  expected_valid: boolean;
  expected_issues: Array<{ path: Array<string | number>; code: string; severity: string }>;
}

const { vectors } = JSON.parse(
  fs.readFileSync(
    path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../crypto-core/tests/fixtures/validator/signature-entries.json',
    ),
    'utf8',
  ),
) as { vectors: SignatureEntryVector[] };

const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

describe('signature entries', () => {
  it.each(vectors)('$name', (vector) => {
    const result = validatePoeRecord(bytes(vector.cbor_hex));
    const issues = result.valid ? (result.info ?? []) : result.issues;
    expect(result.valid).toBe(vector.expected_valid);
    expect(
      issues.map(({ path: at, code, severity }) => ({ path: [...at], code, severity })),
    ).toEqual(vector.expected_issues);
  });
});
