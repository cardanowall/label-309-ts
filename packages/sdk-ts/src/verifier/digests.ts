// The two ways a claim takes a copy of its bytes.
//
// Content of any size is never held: both registered digests are computed in
// one pass while the bytes arrive (also when they arrive over several
// requests, as a download does it), and they answer both questions a copy is
// asked: does it have the digests the record commits to, and is it what its
// address names. A leaves list and a ciphertext are documents that must be
// parsed or opened whole, so those are collected in memory, where the byte
// ceiling of the fetch bounds them.

import { createDualHasher } from '@cardanowall/crypto-core/hash';
import { compareCt } from '@cardanowall/crypto-core/util';

import { bodyOfBytes, collectBody } from '../fetch/body';
import { bytesAreAt, type ContentAddress } from './cid';

/** Every registered content digest of one copy. */
export interface ContentDigests {
  readonly 'sha2-256': Uint8Array;
  readonly 'blake2b-256': Uint8Array;
}

/** The length of every registered content digest. */
export const CONTENT_DIGEST_LENGTH = 32;

/** Whether `alg` names a content digest this verifier computes. */
export function isContentDigestName(alg: string): alg is keyof ContentDigests {
  return alg === 'sha2-256' || alg === 'blake2b-256';
}

/** The digests of bytes that are fed piece by piece. */
export interface DigestsInProgress {
  update(piece: Uint8Array): void;
  /** The digests of everything fed. Call once, after the last piece. */
  finish(): ContentDigests;
}

export async function startDigests(): Promise<DigestsInProgress> {
  const hasher = await createDualHasher();
  return {
    update: (piece) => hasher.update(piece),
    finish() {
      const { sha256, blake2b256 } = hasher.digest();
      return { 'sha2-256': sha256, 'blake2b-256': blake2b256 };
    },
  };
}

/** The digests of a body, computed while it is read. The body is not kept. */
export async function digestsOf(body: AsyncIterable<Uint8Array>): Promise<ContentDigests> {
  const digests = await startDigests();
  for await (const piece of body) digests.update(piece);
  return digests.finish();
}

function digestNamed(digests: ContentDigests, alg: string): Uint8Array | undefined {
  return isContentDigestName(alg) ? digests[alg] : undefined;
}

/**
 * Whether a copy has every digest of an item's `hashes`. The structural
 * validator admits registered algorithms only, so an unknown name here
 * certifies nothing rather than passing, and neither does an empty map.
 */
export function digestsMatchHashes(
  digests: ContentDigests,
  hashes: Readonly<Record<string, Uint8Array>>,
): boolean {
  const entries = Object.entries(hashes);
  if (entries.length === 0) return false;
  return entries.every(([alg, expected]) => {
    const computed = digestNamed(digests, alg);
    return computed !== undefined && compareCt(computed, expected);
  });
}

/** Whether a copy with these digests is the content `address` names. */
export function digestsAreAt(digests: ContentDigests, address: ContentAddress): boolean {
  return compareCt(digests[address.alg], address.digest);
}

/** How a claim takes one copy of its bytes, and how that copy is checked against an address. */
export interface Taking<T> {
  /** Reads the copy to its end and keeps what the claim needs of it. */
  readonly take: (body: AsyncIterable<Uint8Array>) => Promise<T>;
  /** The same for a copy the caller already holds whole. */
  readonly takeHeld: (bytes: Uint8Array) => Promise<T>;
  /** Whether the copy is the content `address` names. */
  readonly isAt: (taken: T, address: ContentAddress) => boolean;
}

/** Content of any size: only its digests are kept. */
export const asDigests: Taking<ContentDigests> = {
  take: digestsOf,
  takeHeld: (bytes) => digestsOf(bodyOfBytes(bytes)),
  isAt: digestsAreAt,
};

/** A document that is needed whole. */
export const inMemory: Taking<Uint8Array> = {
  take: collectBody,
  takeHeld: async (bytes) => bytes,
  isAt: bytesAreAt,
};
