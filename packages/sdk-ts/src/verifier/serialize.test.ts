// The JSON form of a report: what is left out, what stays null, and how the
// values of a record are written. The projection of record values is pinned
// by vectors shared with the other implementations.

import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { decodeCanonicalCbor } from '@cardanowall/crypto-core/cbor';
import type { PoeRecord } from '@cardanowall/poe-standard';

import { verifyReportToDict } from './serialize';
import type { VerifyReport } from './types';

function mkReport(over: Partial<VerifyReport> = {}): VerifyReport {
  return {
    verdict: 'valid',
    exitCode: 0,
    issues: [],
    items: [],
    merkle: [],
    auditTrail: [],
    network: 'cardano:mainnet',
    txHash: '00'.repeat(32),
    profile: 'recipient-sealed',
    confirmationThreshold: 15,
    ...over,
  };
}

const recordOf = (value: unknown): string =>
  JSON.stringify(verifyReportToDict(mkReport({ record: value as PoeRecord }))['record']);

function unhex(text: string): Uint8Array {
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

describe('the values of a record', () => {
  const { vectors } = JSON.parse(
    fs.readFileSync(
      nodePath.resolve(
        nodePath.dirname(fileURLToPath(import.meta.url)),
        '../../tests/fixtures/verifier/record-projection.json',
      ),
      'utf8',
    ),
  ) as { vectors: Array<{ name: string; cbor: string; expected: unknown }> };

  it.each(vectors)('$name', ({ cbor, expected }) => {
    // Compared as text: the order of members and a member named __proto__
    // are part of what is pinned.
    expect(recordOf(decodeCanonicalCbor(unhex(cbor)))).toBe(JSON.stringify(expected));
  });

  it('a map of text keys is an object, whatever holds it', () => {
    expect(recordOf(new Map([['a', new Map([['b', 1n]])]]))).toBe('{"a":{"b":1}}');
  });

  it('nothing makes serialising fail', () => {
    const odd = {
      notANumber: NaN,
      infinite: -Infinity,
      fraction: 1.5,
      unsafe: 2 ** 60,
      missing: undefined,
      inList: [undefined, null],
      callable: () => 1,
      set: new Set([1]),
    };
    expect(JSON.parse(recordOf(odd))).toEqual({
      notANumber: 'NaN',
      infinite: '-Infinity',
      fraction: 1.5,
      unsafe: '1152921504606846976',
      inList: [null, null],
      callable: '() => 1',
      set: {},
    });
  });
});

describe('the members of a report', () => {
  it('leaves out what is absent, and never writes null for it', () => {
    const d = verifyReportToDict(
      mkReport({
        confirmationDepth: 20,
        block_time: 1700000000,
        chainFactSources: [{ source: 'caller', confirmationDepth: 20, block_time: 1700000000 }],
        signatures: [{ index: 0, verdict: 'unsupported', reason: 'SIGNATURE_UNSUPPORTED' }],
        txSummary: { fee: null, ttl: undefined } as unknown as NonNullable<
          VerifyReport['txSummary']
        >,
      }),
    );
    expect('block_slot' in d).toBe(false);
    expect('record' in d).toBe(false);
    expect(d['txSummary']).toEqual({});
    expect(d['chainFactSources']).toEqual([
      { source: 'caller', confirmationDepth: 20, block_time: 1700000000 },
    ]);
    expect(JSON.stringify(d)).not.toContain('null');
  });

  it('keeps the null status of a request that got no answer', () => {
    const d = verifyReportToDict(
      mkReport({
        auditTrail: [
          {
            url: 'https://example.com',
            method: 'GET',
            status: null,
            bytes: 0,
            durationMs: 0,
            purpose: 'cardano',
          },
        ],
      }),
    );
    expect(d['auditTrail']).toEqual([
      {
        url: 'https://example.com',
        method: 'GET',
        status: null,
        bytes: 0,
        durationMs: 0,
        purpose: 'cardano',
      },
    ]);
  });

  it('keeps the members in the order of the report', () => {
    const report = mkReport({ confirmationDepth: 20 });
    expect(Object.keys(verifyReportToDict(report))).toEqual(Object.keys(report));
  });
});
