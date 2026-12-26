// Builder for the Label 309 inclusion certificate (artifact 1, JSON form).
//
// `buildInclusionCertificate` takes the decoded Merkle leaves and a set of
// targets, locates each target leaf, computes and self-verifies its inclusion
// proof, and emits the typed JSON object. The output serialises directly to the
// on-disk certificate; the parity twins reproduce the same value byte-for-byte.

import { compareCt } from '@cardanowall/crypto-core/util';
import {
  merkleSha2256InclusionProof,
  merkleSha2256Root,
  merkleSha2256VerifyInclusion,
} from '@cardanowall/crypto-core/hash';

import { bytesToHex } from '../hex';
import {
  CERTIFICATE_CLAIM,
  CERTIFICATE_INDEPENDENT_TOOLS,
  CERTIFICATE_TIME_ASSERTED_BY,
  CERTIFICATE_TREE_ALG,
  CERTIFICATE_VERIFICATION_METHOD,
  INCLUSION_CERTIFICATE_FORMAT_V1,
  METADATA_LABEL_309,
} from './constants';
import {
  MAX_BLOCK_TIME,
  blockTimeIso,
  isBlockTime,
  isCount,
  isTransactionHash,
} from './field-rules';
import type {
  CertificateAnchor,
  CertificateMerkle,
  CertificateTarget,
  InclusionCertificateAnchor,
  InclusionCertificateItem,
  InclusionCertificateMerkle,
  InclusionCertificateV1,
} from './types';

const DIGEST_LENGTH = 32;

export interface BuildInclusionCertificateArgs {
  readonly anchor: CertificateAnchor;
  readonly merkle: CertificateMerkle;
  /** The full leaf set, e.g. from `decodeLeavesList(...).leaves`. */
  readonly leaves: ReadonlyArray<Uint8Array>;
  readonly targets: ReadonlyArray<CertificateTarget>;
  /**
   * Generation timestamp written verbatim to `generated_at`. Supply a fixed
   * value to make the emitted JSON reproducible (cross-language parity vectors
   * pin it); when omitted, the current time is used. `generated_at` is purely
   * informational and never trusted by a verifier.
   */
  readonly generatedAt?: string;
}

/**
 * Build an inclusion certificate over the given leaves for the given targets.
 *
 * For each target this finds the leaf's index in `leaves` (or takes the one the
 * target names), computes its sibling path, re-verifies the path against
 * `merkle.root`, and records the verdict. A target not present in `leaves` is
 * still emitted as an item with `verified: false` and an `error` string — the
 * certificate stays honest about misses rather than dropping them.
 *
 * Throws only on structural misuse of the inputs:
 *   - `targets` is empty (a certificate proves at least one leaf),
 *   - `merkle.treeAlg` is not `"rfc9162-sha256"`,
 *   - `merkle.root` is not exactly 32 bytes,
 *   - `merkle.treeSize` does not equal `leaves.length`,
 *   - `merkle.root` does not match the root recomputed from `leaves`,
 *   - `anchor.txHash` is not 64 lowercase hex characters,
 *   - `anchor.blockTime` is outside the years 1970 to 9999, or
 *   - `anchor.blockHeight`, `anchor.slot` or `anchor.confirmationsAtGeneration`
 *     is given and is not an integer in 0 .. 2^53 - 1.
 */
export function buildInclusionCertificate(
  args: BuildInclusionCertificateArgs,
): InclusionCertificateV1 {
  const { anchor, merkle, leaves, targets, generatedAt } = args;

  // A file without items is not a certificate: every reader refuses it.
  if (targets.length === 0) {
    throw new Error('buildInclusionCertificate: targets is empty, there is nothing to certify');
  }
  if (merkle.treeAlg !== CERTIFICATE_TREE_ALG) {
    throw new Error(
      `buildInclusionCertificate: unsupported merkle.treeAlg (only '${CERTIFICATE_TREE_ALG}' is supported)`,
    );
  }
  if (!(merkle.root instanceof Uint8Array) || merkle.root.length !== DIGEST_LENGTH) {
    throw new Error(
      `buildInclusionCertificate: merkle.root must be a ${DIGEST_LENGTH}-byte Uint8Array`,
    );
  }
  if (merkle.treeSize !== leaves.length) {
    throw new Error(
      `buildInclusionCertificate: merkle.treeSize (${merkle.treeSize}) ` +
        `!= leaves.length (${leaves.length})`,
    );
  }
  // The declared root must be the root the given leaves actually produce.
  // Building proofs against a root the leaves do not hash to would emit a
  // certificate every item of which fails verification — a structural misuse,
  // not an honest miss, so we refuse it up front. (Recomputing also validates
  // every leaf is a 32-byte digest, which findLeafIndex would otherwise skip.)
  const recomputedRoot = merkleSha2256Root(leaves);
  if (!compareCt(recomputedRoot, merkle.root)) {
    throw new Error(
      'buildInclusionCertificate: merkle.root does not match the root recomputed from leaves',
    );
  }
  if (typeof anchor.txHash !== 'string' || !isTransactionHash(anchor.txHash)) {
    throw new Error('buildInclusionCertificate: anchor.txHash must be 64 lowercase hex characters');
  }
  if (!isBlockTime(anchor.blockTime)) {
    throw new Error(
      `buildInclusionCertificate: anchor.blockTime must be an integer in 0 .. ${MAX_BLOCK_TIME} ` +
        '(POSIX seconds of the years 1970 to 9999)',
    );
  }

  for (const field of ['blockHeight', 'slot', 'confirmationsAtGeneration'] as const) {
    const count = anchor[field];
    if (count !== undefined && !isCount(count)) {
      throw new Error(
        `buildInclusionCertificate: anchor.${field} must be an integer in 0 .. 2^53 - 1`,
      );
    }
  }

  const items: InclusionCertificateItem[] = targets.map((target) =>
    buildItem(target, leaves, merkle.root),
  );

  return {
    format: INCLUSION_CERTIFICATE_FORMAT_V1,
    generated_at: generatedAt ?? new Date().toISOString(),
    anchor: buildAnchor(anchor),
    merkle: buildMerkle(merkle),
    items,
    claim: CERTIFICATE_CLAIM,
    verification: {
      method: CERTIFICATE_VERIFICATION_METHOD,
      independent_tools: [...CERTIFICATE_INDEPENDENT_TOOLS],
      requires_issuer_trust: false,
      time_asserted_by: CERTIFICATE_TIME_ASSERTED_BY,
    },
  };
}

function buildItem(
  target: CertificateTarget,
  leaves: ReadonlyArray<Uint8Array>,
  root: Uint8Array,
): InclusionCertificateItem {
  const isWellFormed = target.leaf instanceof Uint8Array && target.leaf.length === DIGEST_LENGTH;
  const index = isWellFormed ? findLeafIndex(leaves, target) : -1;

  let proof: string[] = [];
  let verified = false;
  let error: string | undefined;

  if (!isWellFormed) {
    error = `leaf must be a ${DIGEST_LENGTH}-byte Uint8Array`;
  } else if (index < 0) {
    error =
      target.index === undefined
        ? 'leaf not found in the committed leaf set'
        : 'leaf not found at the given index of the committed leaf set';
  } else {
    const sibling = merkleSha2256InclusionProof(leaves, index);
    proof = sibling.map(bytesToHex);
    verified = merkleSha2256VerifyInclusion(target.leaf, index, leaves.length, sibling, root);
  }

  // Construct the item in the normative key order so the serialised JSON is
  // stable across the parity twins:
  //   { leaf, leaf_alg?, index, proof, verified, label?, error? }
  return makeItem({
    leaf: bytesToHex(target.leaf),
    leafAlg: target.leafAlg,
    index,
    proof,
    verified,
    label: target.label,
    error,
  });
}

function makeItem(parts: {
  leaf: string;
  leafAlg: string | undefined;
  index: number;
  proof: string[];
  verified: boolean;
  label: string | undefined;
  error: string | undefined;
}): InclusionCertificateItem {
  // Insert keys in the normative order; object property order follows insertion
  // order for string keys, so the serialised JSON is stable across the parity
  // twins: { leaf, leaf_alg?, index, proof, verified, label?, error? }.
  const item: Record<string, string | number | boolean | string[]> = {
    leaf: parts.leaf,
  };
  if (parts.leafAlg !== undefined) item['leaf_alg'] = parts.leafAlg;
  item['index'] = parts.index;
  item['proof'] = parts.proof;
  item['verified'] = parts.verified;
  if (parts.label !== undefined) item['label'] = parts.label;
  if (parts.error !== undefined) item['error'] = parts.error;
  return item as unknown as InclusionCertificateItem;
}

/**
 * Index of the leaf the target names: the one at `target.index` when it gives
 * one, else the first byte-equal leaf. -1 when there is no such leaf. Equality
 * is checked with the constant-time digest comparator; the leaves are digests
 * by now, the root was computed from them.
 */
function findLeafIndex(leaves: ReadonlyArray<Uint8Array>, target: CertificateTarget): number {
  const { leaf, index } = target;
  if (index === undefined) return leaves.findIndex((candidate) => compareCt(candidate, leaf));
  const named = Number.isSafeInteger(index) ? leaves[index] : undefined;
  return named !== undefined && compareCt(named, leaf) ? index : -1;
}

function buildAnchor(anchor: CertificateAnchor): InclusionCertificateAnchor {
  return {
    chain: anchor.chain,
    network: anchor.network,
    tx_hash: anchor.txHash,
    metadata_label: METADATA_LABEL_309,
    block_time: anchor.blockTime,
    block_time_iso: blockTimeIso(anchor.blockTime),
    ...(anchor.blockHeight !== undefined ? { block_height: anchor.blockHeight } : {}),
    ...(anchor.slot !== undefined ? { slot: anchor.slot } : {}),
    ...(anchor.confirmationsAtGeneration !== undefined
      ? { confirmations_at_generation: anchor.confirmationsAtGeneration }
      : {}),
    ...(anchor.explorerUrls !== undefined ? { explorer_urls: [...anchor.explorerUrls] } : {}),
  };
}

function buildMerkle(merkle: CertificateMerkle): InclusionCertificateMerkle {
  return {
    tree_alg: CERTIFICATE_TREE_ALG,
    root: bytesToHex(merkle.root),
    tree_size: merkle.treeSize,
    ...(merkle.leavesListUri !== undefined ? { leaves_list_uri: merkle.leavesListUri } : {}),
    ...(merkle.leavesListUrl !== undefined ? { leaves_list_url: merkle.leavesListUrl } : {}),
  };
}
