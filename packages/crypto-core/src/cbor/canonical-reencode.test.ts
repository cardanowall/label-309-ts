import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hexToBytes } from '../util/hex';

import { decodeCanonicalCbor, encodeCanonicalCbor, type CanonicalCborValue } from './canonical';
import { CanonicalCborError } from './errors';

interface ReencodeVector {
  readonly name: string;
  readonly cbor_hex: string;
}

const bytesToHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const here = path.dirname(fileURLToPath(import.meta.url));
const { vectors } = JSON.parse(
  fs.readFileSync(path.resolve(here, '../../tests/fixtures/cbor/canonical-reencode.json'), 'utf8'),
) as { readonly vectors: ReadonlyArray<ReencodeVector> };

describe('canonical CBOR — decoding and encoding give the same bytes', () => {
  it.each(vectors)('$name', ({ cbor_hex }) => {
    const decoded = decodeCanonicalCbor(hexToBytes(cbor_hex)) as CanonicalCborValue;
    expect(bytesToHex(encodeCanonicalCbor(decoded))).toBe(cbor_hex);
  });
});

describe('encodeCanonicalCbor — refuses what the decoder would not read back', () => {
  const lone = '\ud83d';
  it.each<[string, unknown]>([
    ['a fraction', 1.5],
    ['NaN', Number.NaN],
    ['infinity', Number.POSITIVE_INFINITY],
    ['negative zero', -0],
    ['a number too large to be exact', 2 ** 53],
    ['an integer past 64 bits', 2n ** 64n],
    ['a negative integer past 64 bits', -(2n ** 64n) - 1n],
    ['undefined', undefined],
    ['an undefined property', { a: undefined }],
    ['a hole in an array', Array(1)],
    ['a function', { toCBOR: () => [1] }],
    ['a symbol', Symbol('s')],
    ['a symbol key', { [Symbol('s')]: 1, a: 1 }],
    ['an undefined Map entry', new Map([['a', undefined]])],
    ['a Date', new Date(0)],
    ['a Set', new Set([1])],
    ['a typed array other than Uint8Array', new Uint16Array(1)],
    ['a lone surrogate', lone],
    ['a lone surrogate in a key', { [lone]: 1 }],
    ['a leading byte-order mark', '\ufeffa'],
    [
      'two keys with one encoding',
      new Map<unknown, unknown>([
        [1, 0],
        [1n, 0],
      ]),
    ],
  ])('%s', (_name, value) => {
    expect(() => encodeCanonicalCbor(value as CanonicalCborValue)).toThrow(CanonicalCborError);
  });

  it('counts an undefined entry as absent on request, in an object and in a Map', () => {
    const entries = [
      ['a', 1],
      ['b', undefined],
    ] as const;
    for (const value of [Object.fromEntries(entries), new Map(entries)]) {
      const encoded = encodeCanonicalCbor(value as CanonicalCborValue, { omitUndefined: true });
      expect(bytesToHex(encoded)).toBe('a1616101');
    }
  });
});
