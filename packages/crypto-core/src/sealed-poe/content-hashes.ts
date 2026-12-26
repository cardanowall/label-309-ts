// The content-hash registry as the sealed-PoE construction needs it: which
// names an item's `hashes` may carry, how long each digest is, and whether a
// plaintext is the one those digests name.
//
// A sealed item commits to its plaintext only through `hashes`. So the map is
// judged before any key is touched, on both sides: a name outside the registry
// or a digest of the wrong length is an error of the call, never something to
// seal over or to open past. And a plaintext counts as opened only when it
// matches every digest the map carries.

import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { compareCt } from '../util/compare-ct';

import { EciesSealedPoeError } from './errors';

// The item's plaintext-hash claim: registered algorithm identifier → digest
// bytes, exactly as carried in the record body. Both key paths bind this map
// (via `hashes_hash`) into their commitment, so an envelope spliced onto an
// item with a different hash claim is rejected before any ciphertext work.
export type ItemHashes = Readonly<Record<string, Uint8Array>>;

interface IncrementalHash {
  update(chunk: Uint8Array): unknown;
  digest(): Uint8Array;
}

interface ContentHashAlgorithm {
  readonly digestLength: number;
  readonly start: () => IncrementalHash;
}

// A `Map`, not an object: the names come from a record, and an object would
// also answer to "constructor" or "toString".
const CONTENT_HASH_ALGORITHMS: ReadonlyMap<string, ContentHashAlgorithm> = new Map([
  ['sha2-256', { digestLength: 32, start: () => sha256.create() }],
  ['blake2b-256', { digestLength: 32, start: () => blake2b.create({ dkLen: 32 }) }],
]);

/**
 * Refuse a `hashes` map a sealed item cannot stand on. Every name is judged
 * before any digest length, and both before the empty map, so one map always
 * gives the same code whatever order its keys come in:
 *
 *   1. a name outside the registry     UNSUPPORTED_HASH_ALG
 *   2. a digest of the wrong length    HASH_DIGEST_LENGTH_MISMATCH
 *   3. no entry at all                 ENC_REQUIRES_CONTENT_HASH
 */
export function assertItemHashes(hashes: ItemHashes): void {
  const entries = Object.entries(hashes);
  for (const [name] of entries) {
    if (!CONTENT_HASH_ALGORITHMS.has(name)) {
      throw new EciesSealedPoeError(
        'UNSUPPORTED_HASH_ALG',
        `hashes names "${name}", which is not a registered content-hash algorithm`,
      );
    }
  }
  for (const [name, digest] of entries) {
    const expected = CONTENT_HASH_ALGORITHMS.get(name)!.digestLength;
    if (!(digest instanceof Uint8Array) || digest.length !== expected) {
      throw new EciesSealedPoeError(
        'HASH_DIGEST_LENGTH_MISMATCH',
        `hashes["${name}"] MUST be exactly ${expected} bytes`,
      );
    }
  }
  if (entries.length === 0) {
    throw new EciesSealedPoeError(
      'ENC_REQUIRES_CONTENT_HASH',
      'hashes MUST carry at least one content-hash entry',
    );
  }
}

/**
 * Hashes a plaintext as it passes by, under every algorithm of a judged
 * `hashes` map, and says at the end whether it is the plaintext the map names.
 */
export class ContentHashCheck {
  private readonly expected: ReadonlyArray<readonly [hash: IncrementalHash, digest: Uint8Array]>;

  constructor(hashes: ItemHashes) {
    assertItemHashes(hashes);
    this.expected = Object.entries(hashes).map(
      ([name, digest]) => [CONTENT_HASH_ALGORITHMS.get(name)!.start(), digest] as const,
    );
  }

  update(chunk: Uint8Array): void {
    for (const [hash] of this.expected) hash.update(chunk);
  }

  /** Call once, after the last chunk. Every digest is compared, with no early exit. */
  matches(): boolean {
    let ok = 1;
    for (const [hash, digest] of this.expected) {
      ok &= Number(compareCt(hash.digest(), digest));
    }
    return ok === 1;
  }
}

/**
 * Whether `content` is the plaintext `hashes` names: it must match the digest
 * of every algorithm the map carries. Throws the typed error of
 * `assertItemHashes` for a map no content can be checked against.
 */
export function contentMatchesHashes(hashes: ItemHashes, content: Uint8Array): boolean {
  const check = new ContentHashCheck(hashes);
  check.update(content);
  return check.matches();
}
