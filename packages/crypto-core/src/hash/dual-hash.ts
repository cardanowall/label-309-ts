import { createSHA256, createBLAKE2b } from 'hash-wasm';

import { sha256 } from './sha-256';
import { blake2b256 } from './blake2b-256';

export interface DualHashOutput {
  sha256: Uint8Array;
  blake2b256: Uint8Array;
}

export function dualHash(input: Uint8Array): DualHashOutput {
  return {
    sha256: sha256(input),
    blake2b256: blake2b256(input),
  };
}

/**
 * Both digests of bytes that arrive piece by piece, in whatever way they
 * arrive: over several requests, with pauses, read back from storage first.
 */
export interface DualHasher {
  update(chunk: Uint8Array): void;
  /** The digests of everything fed so far. Call once, after the last piece. */
  digest(): DualHashOutput;
}

export async function createDualHasher(): Promise<DualHasher> {
  const [sha, blake] = await Promise.all([createSHA256(), createBLAKE2b(256)]);
  sha.init();
  blake.init();
  return {
    update(chunk) {
      sha.update(chunk);
      blake.update(chunk);
    },
    digest: () => ({
      sha256: sha.digest('binary') as Uint8Array,
      blake2b256: blake.digest('binary') as Uint8Array,
    }),
  };
}

export async function dualHashStream(source: AsyncIterable<Uint8Array>): Promise<DualHashOutput> {
  const hasher = await createDualHasher();
  for await (const chunk of source) hasher.update(chunk);
  return hasher.digest();
}
