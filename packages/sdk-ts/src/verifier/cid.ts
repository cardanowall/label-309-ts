// The digest an `ipfs://` address names over the bytes themselves.
//
// Both fetch schemes are content addressed, so fetched bytes can in principle
// be checked against the URI, whichever gateway served them. Whether they can
// decides what a mismatch means: bytes that are provably the ones the address
// names and fail a commitment of the record condemn the record
// (URI_INTEGRITY_MISMATCH); bytes that cannot be attributed speak against the
// gateway only (URI_PROVIDER_INTEGRITY_MISMATCH).
//
// A plain hash of the bytes proves the address in one case: a CIDv1 with the
// raw codec and no path, whose multihash is taken over the content directly.
// Every other form commits to something a path gateway does not return: a DAG
// CID (every CIDv0 included) to encoded blocks, a path to a walk through a
// DAG, and `ar://` to the chunk tree of an Arweave transaction. Bytes fetched
// for those stay unattributed.

import { blake2b256, sha256 } from '@cardanowall/crypto-core/hash';
import { compareCt } from '@cardanowall/crypto-core/util';
import { parseCid } from '@cardanowall/poe-standard';

const CODEC_RAW = 0x55;
const MULTIHASH_SHA2_256 = 0x12;

/** A digest that an address names over the content itself. */
export interface ContentAddress {
  readonly alg: 'sha2-256' | 'blake2b-256';
  readonly digest: Uint8Array;
}

/**
 * What `ipfs://<cid><path>` names over the bytes themselves, or `null` when
 * bytes cannot be checked against the address by hashing them. A CID outside
 * the Label 309 profile is `null` too: the structural validator has already
 * refused the record that carries one.
 */
export function contentAddressOf(cid: string, path: string): ContentAddress | null {
  if (path !== '') return null;
  const parsed = parseCid(cid);
  if (parsed === null || parsed.version !== 1 || parsed.codec !== CODEC_RAW) return null;
  return {
    alg: parsed.multihashCode === MULTIHASH_SHA2_256 ? 'sha2-256' : 'blake2b-256',
    digest: parsed.digest,
  };
}

/** Whether `bytes` are the content `address` names. */
export function bytesAreAt(bytes: Uint8Array, address: ContentAddress): boolean {
  return compareCt(address.alg === 'sha2-256' ? sha256(bytes) : blake2b256(bytes), address.digest);
}

export type CidBindingOutcome = 'verified' | 'failed' | 'unsupported';

/**
 * Check fetched bytes against the address they were fetched for. `unsupported`
 * means the address cannot be checked by hashing the bytes: they stay
 * unattributed, and a mismatch speaks against the gateway, never the record.
 */
export function verifyIpfsCidBinding(args: {
  readonly cid: string;
  /** Empty when the URI carries no path. */
  readonly path: string;
  readonly bytes: Uint8Array;
}): CidBindingOutcome {
  const address = contentAddressOf(args.cid, args.path);
  if (address === null) return 'unsupported';
  return bytesAreAt(args.bytes, address) ? 'verified' : 'failed';
}
