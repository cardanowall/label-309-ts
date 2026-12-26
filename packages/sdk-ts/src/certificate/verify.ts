// Recomputing a Label 309 inclusion certificate from the file alone.
//
// `verifyInclusionCertificate` reads the file and folds every item's proof to
// the root, with no network call. That settles the *inclusion* claim: each
// leaf sits at its stated index of a tree with the embedded root. It does not
// and cannot settle the *anchoring* claim, that `merkle.root` is in the Label
// 309 record of `anchor.tx_hash` on chain: the anchor comes back as
// `anchorClaim`, the file's word, and `confirmInclusionCertificate` is the
// step that checks it.

import { merkleSha2256VerifyInclusion } from '@cardanowall/crypto-core/hash';
import { hexToBytes } from '@cardanowall/crypto-core/util';

import { digestFromHex } from './field-rules';
import { readInclusionCertificate } from './read';
import type {
  CertificateAnchor,
  InclusionCertificateAnchor,
  InclusionCertificateItem,
  InclusionCertificateItemReason,
  InclusionCertificateItemVerdict,
  InclusionCertificateV1,
  InclusionCertificateVerifyResult,
} from './types';

/**
 * Verify the inclusion math of a certificate.
 *
 * `input` is the parsed JSON of a certificate file, or anything else: reading
 * is part of verifying, every value gets an answer, and nothing is thrown.
 *
 * A value that is not a readable certificate is answered with `rejection`
 * (the first defect and where it is). A readable certificate gets one verdict
 * per item; the `verified` and `error` members stored in the file never decide
 * one. `ok` is true only when every item's proof folds to `merkle.root`.
 */
export function verifyInclusionCertificate(input: unknown): InclusionCertificateVerifyResult {
  const reading = readInclusionCertificate(input);
  return reading.ok
    ? verifyCertificateMath(reading.certificate)
    : { ok: false, items: [], anchorClaim: null, rejection: reading.rejection };
}

/** The math of a certificate the reader has already accepted. */
export function verifyCertificateMath(
  certificate: InclusionCertificateV1,
): InclusionCertificateVerifyResult {
  // The reader accepts a root only as 64 hex characters, in either case.
  const root = hexToBytes(certificate.merkle.root.toLowerCase());
  const items = certificate.items.map((item) =>
    itemVerdict(item, recomputeItem(item, certificate.merkle.tree_size, root)),
  );
  return {
    ok: items.every((verdict) => verdict.verified),
    items,
    anchorClaim: anchorClaimOf(certificate.anchor),
  };
}

/** One item folded to the root: its decoded proof when it holds, the reason when it does not. */
export type RecomputedItem =
  | {
      readonly verified: true;
      readonly leaf: Uint8Array;
      readonly proof: ReadonlyArray<Uint8Array>;
    }
  | { readonly verified: false; readonly reason: InclusionCertificateItemReason };

/**
 * Recompute one item against a root, from its `index`, `leaf` and `proof`
 * alone. The first thing that stands in the way is the reason, in that order.
 */
export function recomputeItem(
  item: InclusionCertificateItem,
  treeSize: number,
  root: Uint8Array,
): RecomputedItem {
  const failed = (reason: InclusionCertificateItemReason): RecomputedItem => ({
    verified: false,
    reason: isRecordedMiss(item) ? 'NOT_IN_TREE' : reason,
  });

  if (!Number.isInteger(item.index) || item.index < 0 || item.index >= treeSize) {
    return failed('INDEX_OUT_OF_RANGE');
  }
  const leaf = digestFromHex(item.leaf);
  if (leaf === null) return failed('INVALID_LEAF');
  const proof: Uint8Array[] = [];
  for (const hex of item.proof) {
    const sibling = digestFromHex(hex);
    if (sibling === null) return failed('INVALID_PROOF');
    proof.push(sibling);
  }
  return merkleSha2256VerifyInclusion(leaf, item.index, treeSize, proof, root)
    ? { verified: true, leaf, proof }
    : failed('ROOT_MISMATCH');
}

// A producer that could not find a target writes the item down anyway, as
// `verified: false` with an `error` and no proof. When the recomputation
// agrees that nothing is proven, the verdict says what happened: the leaf is
// not in the tree. The stored members only choose the wording of a failure;
// an item of this shape that does fold to the root is verified like any other.
function isRecordedMiss(item: InclusionCertificateItem): boolean {
  return !item.verified && item.error !== undefined && item.proof.length === 0;
}

function itemVerdict(
  item: InclusionCertificateItem,
  recomputed: RecomputedItem,
): InclusionCertificateItemVerdict {
  return recomputed.verified
    ? { index: item.index, leaf: item.leaf, verified: true }
    : { index: item.index, leaf: item.leaf, verified: false, reason: recomputed.reason };
}

function anchorClaimOf(anchor: InclusionCertificateAnchor): CertificateAnchor {
  return {
    chain: anchor.chain,
    network: anchor.network,
    txHash: anchor.tx_hash,
    metadataLabel: anchor.metadata_label,
    blockTime: anchor.block_time,
    ...(anchor.block_height !== undefined ? { blockHeight: anchor.block_height } : {}),
    ...(anchor.slot !== undefined ? { slot: anchor.slot } : {}),
    ...(anchor.confirmations_at_generation !== undefined
      ? { confirmationsAtGeneration: anchor.confirmations_at_generation }
      : {}),
    ...(anchor.explorer_urls !== undefined ? { explorerUrls: [...anchor.explorer_urls] } : {}),
  };
}
