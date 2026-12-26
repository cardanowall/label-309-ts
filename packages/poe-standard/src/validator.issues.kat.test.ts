import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { validatePoeRecord, type ValidatorRole } from './validator';

interface IssueListVector {
  name: string;
  cbor_hex: string;
  validator_options?: { role?: ValidatorRole };
  expected_valid: boolean;
  expected_issues: Array<{ path: Array<string | number>; code: string; severity: string }>;
}

const { vectors } = JSON.parse(
  fs.readFileSync(
    path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../crypto-core/tests/fixtures/validator/issue-lists.json',
    ),
    'utf8',
  ),
) as { vectors: IssueListVector[] };

describe('validator issue lists', () => {
  it.each(vectors)('lists every issue in order: $name', (v) => {
    const result = validatePoeRecord(Buffer.from(v.cbor_hex, 'hex'), v.validator_options);
    const issues = result.valid ? (result.info ?? []) : result.issues;
    expect(result.valid).toBe(v.expected_valid);
    expect(
      issues.map(({ path: at, code, severity }) => ({ path: [...at], code, severity })),
    ).toEqual(v.expected_issues);
  });
});
