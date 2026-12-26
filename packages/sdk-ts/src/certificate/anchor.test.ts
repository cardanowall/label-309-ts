// The comparison of a certificate with its anchor transaction, over facts a
// run has already read: which state and reason each disagreement gives, and
// which one speaks first when several hold.

import { describe, expect, it } from 'vitest';

import { merkleSha2256Root, sha256 } from '@cardanowall/crypto-core/hash';

import { buildInclusionCertificate } from './build';
import { compareCertificateWithChain, type AnchorTransaction } from './anchor';

const leaves = [0, 1, 2, 3].map((i) => sha256(new Uint8Array([i])));
const root = merkleSha2256Root(leaves);
const BLOCK_TIME = 1_718_539_200;
const THRESHOLD = 15;

const certificate = buildInclusionCertificate({
  anchor: {
    chain: 'cardano',
    network: 'mainnet',
    txHash: 'ab'.repeat(32),
    metadataLabel: 309,
    blockTime: BLOCK_TIME,
  },
  merkle: { treeAlg: 'rfc9162-sha256', root, treeSize: 4 },
  leaves,
  targets: [{ leaf: leaves[2]! }],
});

const commit = { alg: 'rfc9162-sha256', root, leaf_count: 4 };
const otherRoot = { ...commit, root: sha256(new Uint8Array([9])) };

function onChain(overrides: Partial<AnchorTransaction> = {}): AnchorTransaction {
  return {
    network: 'mainnet',
    record: { status: 'valid', merkle: [commit] },
    blockTime: BLOCK_TIME,
    confirmationDepth: THRESHOLD,
    ...overrides,
  };
}

const compare = (transaction: AnchorTransaction, threshold = THRESHOLD) =>
  compareCertificateWithChain(certificate, transaction, threshold);

describe('compareCertificateWithChain', () => {
  it('confirms a file the chain agrees with, at the commitment it proves against', () => {
    expect(compare(onChain())).toEqual({ state: 'confirmed', merkleIndex: 0 });
    expect(compare(onChain({ record: { status: 'valid', merkle: [otherRoot, commit] } }))).toEqual({
      state: 'confirmed',
      merkleIndex: 1,
    });
    // A leaf count the decoder surfaced as a bigint is the same number.
    expect(
      compare(onChain({ record: { status: 'valid', merkle: [{ ...commit, leaf_count: 4n }] } })),
    ).toEqual({ state: 'confirmed', merkleIndex: 0 });
    expect(compare(onChain({ confirmationDepth: 1 }), 0)).toEqual({
      state: 'confirmed',
      merkleIndex: 0,
    });
  });

  it.each([
    ['NETWORK_MISMATCH', onChain({ network: 'preprod' })],
    ['METADATA_NOT_FOUND', onChain({ record: { status: 'absent' } })],
    ['RECORD_INVALID', onChain({ record: { status: 'invalid' } })],
    ['ROOT_NOT_IN_RECORD', onChain({ record: { status: 'valid', merkle: [] } })],
    ['ROOT_NOT_IN_RECORD', onChain({ record: { status: 'valid', merkle: [otherRoot] } })],
    [
      'ROOT_NOT_IN_RECORD',
      onChain({ record: { status: 'valid', merkle: [{ ...commit, alg: 'other-tree' }] } }),
    ],
    [
      'TREE_SIZE_MISMATCH',
      onChain({ record: { status: 'valid', merkle: [{ ...commit, leaf_count: 5 }] } }),
    ],
    [
      'TREE_SIZE_MISMATCH',
      onChain({ record: { status: 'valid', merkle: [{ ...commit, leaf_count: 2n ** 64n }] } }),
    ],
  ] as const)('rejects with %s, at any depth', (reason, transaction) => {
    expect(compare(transaction)).toEqual({ state: 'rejected', reason });
    expect(compare({ ...transaction, confirmationDepth: 1 })).toEqual({
      state: 'rejected',
      reason,
    });
  });

  it('prefers the commitment of the right size when the root is committed twice', () => {
    const merkle = [{ ...commit, leaf_count: 5 }, commit];
    expect(compare(onChain({ record: { status: 'valid', merkle } }))).toEqual({
      state: 'confirmed',
      merkleIndex: 1,
    });
  });

  it('rejects another block time only once the block is deep enough to be final', () => {
    const moved = onChain({ blockTime: BLOCK_TIME + 20 });
    expect(compare(moved)).toEqual({
      state: 'rejected',
      reason: 'BLOCK_TIME_MISMATCH',
      merkleIndex: 0,
    });
    expect(compare({ ...moved, confirmationDepth: THRESHOLD - 1 })).toEqual({
      state: 'unconfirmed',
      reason: 'INSUFFICIENT_CONFIRMATIONS',
      merkleIndex: 0,
    });
    expect(compare(onChain({ confirmationDepth: THRESHOLD - 1 }))).toEqual({
      state: 'unconfirmed',
      reason: 'INSUFFICIENT_CONFIRMATIONS',
      merkleIndex: 0,
    });
  });
});
