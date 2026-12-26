// One record body signed twice: once with the signer key in the protected
// header (`kid`), once with a wallet key carried inline (`cose_key`). The
// vector holds the record in both entry orders. Each must pass structural
// validation and verify both signatures, each resolved by its own path.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hexToBytes } from '@cardanowall/crypto-core/util';
import { validatePoeRecord } from '@cardanowall/poe-standard';
import { IssueSink, verifyRecordSignatures } from '@cardanowall/sdk-ts/verifier';

const fixturePath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../crypto-core/tests/fixtures/poe-record/mixed-signature-record.json',
);

interface MixedSignatureFixture {
  readonly cardano_network: 'mainnet';
  readonly vectors: ReadonlyArray<{
    readonly name: string;
    readonly cbor_hex: string;
    readonly expected_error_codes: readonly string[];
    readonly expected_signer_verdicts: ReadonlyArray<{
      readonly index: number;
      readonly signer_type: string;
      readonly signer_pub_hex: string;
      readonly ok: boolean;
    }>;
  }>;
}

const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as MixedSignatureFixture;

describe('mixed-signature-record (both signer paths in one record)', () => {
  it.each(fixture.vectors)('$name validates and verifies every signature', (vector) => {
    const validated = validatePoeRecord(hexToBytes(vector.cbor_hex));
    if (!validated.valid) {
      throw new Error(`rejected: ${validated.issues.map((issue) => issue.code).join(', ')}`);
    }
    expect(vector.expected_error_codes).toEqual([]);

    const issues = new IssueSink();
    const checks = verifyRecordSignatures({
      record: validated.record,
      cardanoNetwork: fixture.cardano_network,
      issues,
    });
    expect(
      checks.map((check) => ({
        index: check.index,
        signer_type: check.signerType,
        signer_pub_hex: check.signerPub,
        ok: check.verdict === 'valid',
      })),
    ).toEqual(vector.expected_signer_verdicts);
  });
});
