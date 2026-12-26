// A certificate held against its anchor transaction: does the chain carry
// what the file says?
//
// The file's math proves that a leaf belongs to a tree with a certain root.
// That the root was published, in which transaction and when, is only the
// file's word until the transaction has been read from the chain. This module
// holds the comparison itself, as a pure function over what a run already
// read; `confirmInclusionCertificate` does the reading.

import { compareCt, hexToBytes } from '@cardanowall/crypto-core/util';

import type { InclusionCertificateV1 } from './types';

/** The members of a record's `merkle[i]` the comparison reads. */
export interface AnchorMerkleCommit {
  readonly alg: string;
  readonly root: Uint8Array;
  /** A count above 2^53 - 1 arrives from the decoder as a bigint. */
  readonly leaf_count: number | bigint;
}

/**
 * The label 309 record of the anchor transaction, as far as it could be read
 * from the transaction's own bytes: no label 309 metadata at all, metadata
 * that is not a valid record, or a valid record's list commitments (an empty
 * list for a record without `merkle`).
 */
export type AnchorRecord =
  | { readonly status: 'absent' }
  | { readonly status: 'invalid' }
  | {
      readonly status: 'valid';
      readonly merkle: ReadonlyArray<AnchorMerkleCommit>;
    };

/** What a run established about the transaction a certificate names. */
export interface AnchorTransaction {
  /** The network the transaction was found on. */
  readonly network: 'mainnet' | 'preprod';
  readonly record: AnchorRecord;
  /** POSIX seconds UTC, as the chain has it. */
  readonly blockTime: number;
  /** Depth in blocks; a transaction in the tip block has depth 1. */
  readonly confirmationDepth: number;
}

/**
 * The outcome of holding a certificate against its anchor transaction.
 * `merkleIndex` is there once the commitment the file proves against was
 * found: the position in the record's `merkle[]` whose algorithm, root and
 * leaf count are the file's.
 */
export type AnchorComparison =
  | { readonly state: 'confirmed'; readonly merkleIndex: number }
  | {
      readonly state: 'unconfirmed';
      readonly reason: 'INSUFFICIENT_CONFIRMATIONS';
      readonly merkleIndex: number;
    }
  | {
      readonly state: 'rejected';
      readonly reason: 'BLOCK_TIME_MISMATCH';
      readonly merkleIndex: number;
    }
  | {
      readonly state: 'rejected';
      readonly reason:
        | 'NETWORK_MISMATCH'
        | 'METADATA_NOT_FOUND'
        | 'RECORD_INVALID'
        | 'ROOT_NOT_IN_RECORD'
        | 'TREE_SIZE_MISMATCH';
    };

/**
 * Hold a certificate the reader accepted against its anchor transaction.
 *
 * The checks run from what the transaction's bytes fix forever to what still
 * depends on the chain settling:
 *
 *   1. the network, the record and its commitment (root, then tree size) are
 *      bound by the transaction hash, so a contradiction there is final at
 *      any depth and rejects the file;
 *   2. below `confirmationDepthThreshold` the block, and with it the block
 *      time, can still be replaced, so nothing more is said: unconfirmed;
 *   3. at depth, a block time other than the file's rejects the file.
 */
export function compareCertificateWithChain(
  certificate: InclusionCertificateV1,
  transaction: AnchorTransaction,
  confirmationDepthThreshold: number,
): AnchorComparison {
  if (certificate.anchor.network !== transaction.network) {
    return { state: 'rejected', reason: 'NETWORK_MISMATCH' };
  }
  if (transaction.record.status === 'absent') {
    return { state: 'rejected', reason: 'METADATA_NOT_FOUND' };
  }
  if (transaction.record.status === 'invalid') {
    return { state: 'rejected', reason: 'RECORD_INVALID' };
  }

  // The reader accepts a root only as 64 hex characters, in either case.
  const root = hexToBytes(certificate.merkle.root.toLowerCase());
  const sameTree = (commit: AnchorMerkleCommit): boolean =>
    commit.alg === certificate.merkle.tree_alg && compareCt(commit.root, root);
  const sameSize = (commit: AnchorMerkleCommit): boolean =>
    BigInt(commit.leaf_count) === BigInt(certificate.merkle.tree_size);

  const commits = transaction.record.merkle;
  const merkleIndex = commits.findIndex((commit) => sameTree(commit) && sameSize(commit));
  if (merkleIndex < 0) {
    return {
      state: 'rejected',
      reason: commits.some(sameTree) ? 'TREE_SIZE_MISMATCH' : 'ROOT_NOT_IN_RECORD',
    };
  }

  if (transaction.confirmationDepth < confirmationDepthThreshold) {
    return { state: 'unconfirmed', reason: 'INSUFFICIENT_CONFIRMATIONS', merkleIndex };
  }
  if (transaction.blockTime !== certificate.anchor.block_time) {
    return { state: 'rejected', reason: 'BLOCK_TIME_MISMATCH', merkleIndex };
  }
  return { state: 'confirmed', merkleIndex };
}
