// Behaviour of the inclusion-certificate module: reading and recomputing a
// file (driven by the shared reading vectors), building one, and the CBOR
// proof whose bytes every implementation must reproduce.

import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { decodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { hexToBytes } from '@cardanowall/crypto-core/util';
import { merkleSha2256Root, sha256 } from '@cardanowall/crypto-core/hash';

import { bytesToHex } from '../hex';

import {
  buildInclusionCertificate,
  encodeCoseInclusionProof,
  encodeIetfInclusionProof,
  readInclusionCertificate,
  verifyInclusionCertificate,
} from './index';
import type {
  CertificateAnchor,
  CertificateMerkle,
  InclusionCertificateRejection,
  InclusionCertificateItemVerdict,
  InclusionCertificateV1,
} from './types';

function fixture<T>(name: string): T {
  const dir = nodePath.dirname(fileURLToPath(import.meta.url));
  return JSON.parse(
    fs.readFileSync(nodePath.resolve(dir, '../../tests/fixtures/certificate', name), 'utf8'),
  ) as T;
}

// Deterministic leaf: sha256 of a single byte, as in the shared vectors.
function makeLeaves(n: number): Uint8Array[] {
  return Array.from({ length: n }, (_, i) => sha256(new Uint8Array([i])));
}

const TX_HASH = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

function anchorFor(overrides: Partial<CertificateAnchor> = {}): CertificateAnchor {
  return {
    chain: 'cardano',
    network: 'mainnet',
    txHash: TX_HASH,
    metadataLabel: 309,
    blockTime: 1_718_539_200,
    ...overrides,
  };
}

function merkleFor(leaves: ReadonlyArray<Uint8Array>): CertificateMerkle {
  return { treeAlg: 'rfc9162-sha256', root: merkleSha2256Root(leaves), treeSize: leaves.length };
}

// -----------------------------------------------------------------------------
// Shared reading vectors
// -----------------------------------------------------------------------------

type PatchStep =
  | { readonly op: 'set'; readonly path: ReadonlyArray<string | number>; readonly value: unknown }
  | { readonly op: 'remove'; readonly path: ReadonlyArray<string | number> };

interface ReadingVector {
  readonly name: string;
  readonly patch?: ReadonlyArray<PatchStep>;
  readonly certificate?: unknown;
  readonly expected: {
    readonly ok: boolean;
    readonly items?: ReadonlyArray<InclusionCertificateItemVerdict>;
    readonly rejection?: InclusionCertificateRejection;
  };
}

interface ReadingCorpus {
  readonly base: unknown;
  readonly vectors: ReadonlyArray<ReadingVector>;
}

type Container = Record<string | number, unknown>;

function patched(base: unknown, steps: ReadonlyArray<PatchStep>): unknown {
  const copy = structuredClone(base);
  for (const step of steps) {
    let parent = copy as Container;
    for (const segment of step.path.slice(0, -1)) parent = parent[segment] as Container;
    const last = step.path.at(-1) as string | number;
    if (step.op === 'set') parent[last] = step.value;
    else delete parent[last];
  }
  return copy;
}

const reading = fixture<ReadingCorpus>('inclusion-certificate-reading.json');

function inputOf(vector: ReadingVector): unknown {
  return 'certificate' in vector ? vector.certificate : patched(reading.base, vector.patch ?? []);
}

describe('shared reading vectors', () => {
  it.each(reading.vectors.map((vector, i) => [`${i} ${vector.name}`, vector] as const))(
    '%s',
    (_name, vector) => {
      const result = verifyInclusionCertificate(inputOf(vector));
      expect({ ok: result.ok, items: result.items, rejection: result.rejection }).toEqual({
        ok: vector.expected.ok,
        items: vector.expected.items ?? [],
        rejection: vector.expected.rejection,
      });
      // The anchor is echoed exactly when the file could be read.
      expect(result.anchorClaim === null).toBe(vector.expected.rejection !== undefined);
    },
  );

  it('echoes the anchor of a readable file, field for field', () => {
    expect(verifyInclusionCertificate(reading.base).anchorClaim).toEqual({
      chain: 'cardano',
      network: 'mainnet',
      txHash: TX_HASH,
      metadataLabel: 309,
      blockTime: 1_718_539_200,
      blockHeight: 10_452_000,
      slot: 126_972_909,
      confirmationsAtGeneration: 40,
      explorerUrls: ['https://explorer.example/tx/1'],
    });
  });
});

// -----------------------------------------------------------------------------
// The reader, beyond what the vectors can express
// -----------------------------------------------------------------------------

describe('readInclusionCertificate', () => {
  const rejectionOf = (steps: ReadonlyArray<PatchStep>): unknown => {
    const outcome = readInclusionCertificate(patched(reading.base, steps));
    return outcome.ok ? null : outcome.rejection;
  };

  it('hands back only the known members, with null and unknown ones left out', () => {
    const clean = readInclusionCertificate(reading.base);
    const noisy = readInclusionCertificate(
      patched(reading.base, [
        { op: 'set', path: ['x'], value: 1 },
        { op: 'set', path: ['anchor', 'x'], value: {} },
        { op: 'set', path: ['items', 1, 'label'], value: null },
        { op: 'set', path: ['merkle', 'leaves_list_url'], value: null },
      ]),
    );
    expect(clean).toEqual({ ok: true, certificate: reading.base });
    expect(noisy).toEqual(clean);
    expect(noisy.ok && 'label' in noisy.certificate.items[1]!).toBe(false);
  });

  it('finds the first defect in the order the fields are written', () => {
    // Inside the anchor: the rendering comes before the slot.
    expect(
      rejectionOf([
        { op: 'set', path: ['anchor', 'slot'], value: '1' },
        { op: 'set', path: ['anchor', 'block_time_iso'], value: '2024-06-16T12:00:01.000Z' },
      ]),
    ).toEqual({ reason: 'INVALID_FIELD', path: ['anchor', 'block_time_iso'] });
    // The first item is read whole before the second one.
    expect(
      rejectionOf([
        { op: 'remove', path: ['items', 1, 'leaf'] },
        { op: 'set', path: ['items', 0, 'error'], value: 1 },
      ]),
    ).toEqual({ reason: 'INVALID_FIELD', path: ['items', 0, 'error'] });
    // `generated_at` sits between `format` and `anchor`.
    expect(
      rejectionOf([
        { op: 'remove', path: ['anchor'] },
        { op: 'set', path: ['generated_at'], value: 1 },
      ]),
    ).toEqual({ reason: 'INVALID_FIELD', path: ['generated_at'] });
  });

  it.each([
    ['a number that is not finite', ['merkle', 'tree_size'], Number.POSITIVE_INFINITY],
    ['a number that is not a number', ['anchor', 'block_time'], Number.NaN],
    ['an index past what a JSON number carries exactly', ['items', 0, 'index'], 2 ** 53],
    ['a fractional metadata label', ['anchor', 'metadata_label'], 309.5],
    ['a negative slot', ['anchor', 'slot'], -1],
    ['a null list element', ['items', 0, 'proof'], [null]],
  ])('rejects %s as an invalid field', (_name, path, value) => {
    const rejection = rejectionOf([{ op: 'set', path, value }]) as InclusionCertificateRejection;
    expect(rejection.reason).toBe('INVALID_FIELD');
    expect(rejection.path.slice(0, path.length)).toEqual(path);
  });

  it('reads own members only, and answers values that JSON cannot carry', () => {
    const inherited = Object.create(reading.base as object) as unknown;
    expect(readInclusionCertificate(inherited)).toEqual({
      ok: false,
      rejection: { reason: 'MISSING_FIELD', path: ['format'] },
    });
    for (const value of [undefined, () => 1, Symbol('x'), 1n]) {
      expect(readInclusionCertificate(value)).toEqual({
        ok: false,
        rejection: { reason: 'NOT_AN_OBJECT', path: [] },
      });
    }
  });

  it('reads the index -0 as the integer 0', () => {
    const result = verifyInclusionCertificate(
      patched(reading.base, [{ op: 'set', path: ['items', 1, 'index'], value: -0 }]),
    );
    expect(Object.is(result.items[1]!.index, 0)).toBe(true);
    expect(result.ok).toBe(true);
  });
});

// -----------------------------------------------------------------------------
// Building
// -----------------------------------------------------------------------------

describe('buildInclusionCertificate', () => {
  const leaves = makeLeaves(8);
  const merkle = merkleFor(leaves);

  it('emits a file its own reader accepts unchanged and that verifies', () => {
    const cert = buildInclusionCertificate({
      anchor: anchorFor({ blockHeight: 12_345_678, slot: 123_456_789, explorerUrls: ['x'] }),
      merkle: { ...merkle, leavesListUri: 'ar://x' },
      leaves,
      targets: [
        { leaf: leaves[0]!, label: 'first' },
        { leaf: leaves[3]!, leafAlg: 'sha2-256' },
        { leaf: leaves[7]! },
      ],
      generatedAt: '2026-06-16T12:00:00.000Z',
    });

    const viaJson: unknown = JSON.parse(JSON.stringify(cert));
    expect(readInclusionCertificate(viaJson)).toEqual({ ok: true, certificate: cert });
    expect(cert.anchor.block_time_iso).toBe('2024-06-16T12:00:00.000Z');
    expect(Object.keys(cert.items[0]!)).toEqual(['leaf', 'index', 'proof', 'verified', 'label']);
    expect(Object.keys(cert.items[1]!)).toEqual(['leaf', 'leaf_alg', 'index', 'proof', 'verified']);

    const result = verifyInclusionCertificate(viaJson);
    expect(result.ok).toBe(true);
    expect(result.items).toEqual(
      [0, 3, 7].map((index) => ({ index, leaf: bytesToHex(leaves[index]!), verified: true })),
    );
  });

  it('records a target that is not in the tree, and the verifier says so', () => {
    const stranger = sha256(new Uint8Array([0xaa, 0xbb]));
    const cert = buildInclusionCertificate({
      anchor: anchorFor(),
      merkle,
      leaves,
      targets: [{ leaf: leaves[1]! }, { leaf: stranger, label: 'missing.pdf' }],
    });
    expect(cert.items[1]).toMatchObject({ verified: false, proof: [], label: 'missing.pdf' });
    expect(typeof cert.items[1]!.error).toBe('string');

    const result = verifyInclusionCertificate(cert);
    expect(result.ok).toBe(false);
    expect(result.items).toEqual([
      { index: 1, leaf: bytesToHex(leaves[1]!), verified: true },
      { index: -1, leaf: bytesToHex(stranger), verified: false, reason: 'NOT_IN_TREE' },
    ]);
  });

  it('certifies the leaf the target points at when equal leaves stand in the list', () => {
    const twin = leaves[2]!;
    const withTwins = [twin, leaves[0]!, twin, twin];
    const certified = (index?: number) =>
      buildInclusionCertificate({
        anchor: anchorFor(),
        merkle: merkleFor(withTwins),
        leaves: withTwins,
        targets: [{ leaf: twin, ...(index !== undefined ? { index } : {}) }],
      });

    // Without an index it is the first of them, as it always was.
    expect(certified().items[0]!.index).toBe(0);
    for (const index of [0, 2, 3]) {
      const cert = certified(index);
      expect(cert.items[0]!.index).toBe(index);
      expect(verifyInclusionCertificate(cert).ok).toBe(true);
    }
    // Another leaf stands there, or none.
    for (const index of [1, 4, -1, 0.5]) {
      expect(certified(index).items[0]).toMatchObject({ index: -1, proof: [], verified: false });
    }
  });

  it('proves the only leaf of a one-leaf tree with an empty proof', () => {
    const one = makeLeaves(1);
    const cert = buildInclusionCertificate({
      anchor: anchorFor(),
      merkle: merkleFor(one),
      leaves: one,
      targets: [{ leaf: one[0]! }],
    });
    expect(cert.items[0]!.proof).toEqual([]);
    expect(verifyInclusionCertificate(cert).ok).toBe(true);
  });

  it.each([
    ['an empty target list', { targets: [] }],
    ['a root that is not 32 bytes', { merkle: { ...merkle, root: new Uint8Array(31) } }],
    ['a tree size other than the leaf count', { merkle: { ...merkle, treeSize: 9 } }],
    ['another tree algorithm', { merkle: { ...merkle, treeAlg: 'blake2b-merkle' } }],
    ['a negative slot', { anchor: anchorFor({ slot: -1 }) }],
    ['a fraction of a block height', { anchor: anchorFor({ blockHeight: 1.5 }) }],
    [
      'a number of confirmations above 2^53 - 1',
      { anchor: anchorFor({ confirmationsAtGeneration: 2 ** 53 }) },
    ],
    ['a root of other leaves', { merkle: { ...merkle, root: merkleSha2256Root(makeLeaves(4)) } }],
    ['an upper-case transaction hash', { anchor: anchorFor({ txHash: TX_HASH.toUpperCase() }) }],
    ['a short transaction hash', { anchor: anchorFor({ txHash: 'ab' }) }],
    ['a negative block time', { anchor: anchorFor({ blockTime: -1 }) }],
    ['a block time in the year 10000', { anchor: anchorFor({ blockTime: 253_402_300_800 }) }],
    ['a fractional block time', { anchor: anchorFor({ blockTime: 1.5 }) }],
  ])('refuses %s', (_name, overrides) => {
    expect(() =>
      buildInclusionCertificate({
        anchor: anchorFor(),
        merkle,
        leaves,
        targets: [{ leaf: leaves[0]! }],
        ...overrides,
      }),
    ).toThrow();
  });
});

// -----------------------------------------------------------------------------
// The CBOR proof
// -----------------------------------------------------------------------------

describe('encodeCoseInclusionProof / encodeIetfInclusionProof', () => {
  const leaves = makeLeaves(8);
  const merkle = merkleFor(leaves);
  const anchor = anchorFor();
  const cert = buildInclusionCertificate({
    anchor,
    merkle,
    leaves,
    targets: [{ leaf: leaves[6]!, leafAlg: 'sha2-256' }, { leaf: sha256(new Uint8Array([9, 9])) }],
  });
  const proven = cert.items[0]!;
  const miss = cert.items[1]!;

  it('encodes a decodable IETF inclusion proof inside the anchored map', () => {
    const bstr = encodeIetfInclusionProof(proven, merkle);
    const arrayBytes = decodeCanonicalCbor(bstr) as Uint8Array;
    const inner = decodeCanonicalCbor(arrayBytes) as CanonicalCborValue[];
    expect(inner[0]).toBe(8);
    expect(inner[1]).toBe(6);
    expect((inner[2] as Uint8Array[]).map(bytesToHex)).toEqual(proven.proof);

    const coseBytes = encodeCoseInclusionProof(proven, merkle, anchor);
    const cose = decodeCanonicalCbor(coseBytes) as Record<string, CanonicalCborValue>;
    expect(cose['vds']).toBe(1);
    expect(bytesToHex(cose['root'] as Uint8Array)).toBe(cert.merkle.root);
    expect(bytesToHex(cose['leaf'] as Uint8Array)).toBe(proven.leaf);
    expect(cose['leaf_alg']).toBe('sha2-256');
    expect(bytesToHex(cose['inclusion_proof'] as Uint8Array)).toBe(bytesToHex(arrayBytes));
    expect(bytesToHex(coseBytes)).toContain(bytesToHex(bstr));
    const a = cose['anchor'] as Record<string, CanonicalCborValue>;
    expect({ ...a, tx_hash: bytesToHex(a['tx_hash'] as Uint8Array) }).toEqual({
      chain: 'cardano',
      network: 'mainnet',
      tx_hash: TX_HASH,
      metadata_label: 309,
    });
  });

  it('decides by recomputing, never by the stored verdict', () => {
    const reference = bytesToHex(encodeCoseInclusionProof(proven, merkle, anchor));
    // A sound proof marked as failed, or spelled in upper case, is the same proof.
    const relabelled = { ...proven, verified: false, error: 'x' };
    const upper = {
      ...proven,
      leaf: proven.leaf.toUpperCase(),
      proof: proven.proof.map((hex) => hex.toUpperCase()),
    };
    expect(bytesToHex(encodeCoseInclusionProof(relabelled, merkle, anchor))).toBe(reference);
    expect(bytesToHex(encodeCoseInclusionProof(upper, merkle, anchor))).toBe(reference);

    // A proof that does not fold is refused, however the file labels it.
    const forged = { ...proven, verified: true, proof: [...proven.proof].reverse() };
    for (const item of [miss, forged, { ...proven, index: 8 }, { ...proven, leaf: 'zz' }]) {
      expect(() => encodeCoseInclusionProof(item, merkle, anchor)).toThrow(TypeError);
      expect(() => encodeIetfInclusionProof(item, merkle)).toThrow(TypeError);
    }
  });

  it.each([
    ['an upper-case transaction hash', merkle, anchorFor({ txHash: TX_HASH.toUpperCase() })],
    ['an empty transaction hash', merkle, anchorFor({ txHash: '' })],
    ['another tree algorithm', { ...merkle, treeAlg: 'rfc9162-sha512' }, anchor],
    ['a root that is not 32 bytes', { ...merkle, root: new Uint8Array(31) }, anchor],
  ])('refuses %s', (_name, badMerkle, badAnchor) => {
    expect(() => encodeCoseInclusionProof(proven, badMerkle, badAnchor)).toThrow(TypeError);
  });

  it('reproduces the shared known-answer bytes', () => {
    interface Kat {
      readonly vectors: ReadonlyArray<{
        readonly input: {
          readonly leaves: ReadonlyArray<string>;
          readonly anchor: {
            readonly network: string;
            readonly tx_hash: string;
            readonly block_time: number;
          };
          readonly target: { readonly index: number; readonly leaf_alg?: string };
        };
        readonly expected: {
          readonly root: string;
          readonly ietf_inclusion_proof_cbor_hex: string;
          readonly cose_inclusion_proof_cbor_hex: string;
        };
      }>;
    }
    const vector = fixture<Kat>('inclusion-certificate-kat.json').vectors[0]!;
    const katLeaves = vector.input.leaves.map((hex) => hexToBytes(hex));
    const katMerkle = merkleFor(katLeaves);
    const katAnchor = anchorFor({
      network: vector.input.anchor.network,
      txHash: vector.input.anchor.tx_hash,
      blockTime: vector.input.anchor.block_time,
    });
    const leafAlg = vector.input.target.leaf_alg;
    const katCert: InclusionCertificateV1 = buildInclusionCertificate({
      anchor: katAnchor,
      merkle: katMerkle,
      leaves: katLeaves,
      targets: [
        {
          leaf: katLeaves[vector.input.target.index]!,
          ...(leafAlg !== undefined ? { leafAlg } : {}),
        },
      ],
    });
    expect(katCert.merkle.root).toBe(vector.expected.root);
    expect(bytesToHex(encodeIetfInclusionProof(katCert.items[0]!, katMerkle))).toBe(
      vector.expected.ietf_inclusion_proof_cbor_hex,
    );
    expect(bytesToHex(encodeCoseInclusionProof(katCert.items[0]!, katMerkle, katAnchor))).toBe(
      vector.expected.cose_inclusion_proof_cbor_hex,
    );
  });
});
