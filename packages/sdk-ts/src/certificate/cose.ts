// The per-item COSE / RFC 9162 aligned CBOR inclusion proof.
//
// The inner `inclusion-proof` structure is byte-identical to the IETF COSE
// Merkle-tree-proofs encoding, so third-party COSE / SCITT verifiers read the
// proof math directly:
//
//   inclusion-proof = bstr .cbor [ tree_size: uint, leaf_index: uint, [ + bstr ] ]
//
// Note the `bstr .cbor` wrapper: the standalone IETF value is a CBOR *byte
// string* whose contents are the canonical-CBOR encoding of the
// `[tree_size, leaf_index, inclusion-path]` array. The path of a single-leaf
// tree is the empty array.
//
// That bstr is wrapped in a map that carries the blockchain anchor in place of
// the COSE_Sign1 signature an IETF Receipt would hold. The proof is
// deliberately unsigned and blockchain-anchored: the timestamp authority is
// the Cardano transaction, not a key anyone holds.
//
//   inclusion-certificate-proof = {
//     "vds":             1,                 ; RFC9162_SHA256 (IANA value 1)
//     "inclusion_proof": inclusion-proof,   ; the IETF bstr.cbor array
//     "root":            bytes .size 32,
//     "anchor": { "chain", "network", "tx_hash": bytes, "metadata_label": 309 },
//     "leaf":            bytes .size 32,
//     ? "leaf_alg":      tstr
//   }
//
// The artifact exists only for a *proven* inclusion, and "proven" is decided
// here, by folding the item to the root. The `verified` member an item carries
// is its producer's word and is not consulted: an encoder that believed it
// would turn an unchecked claim into the interoperable form.
//
// All encoding goes through the shared canonical-CBOR codec (RFC 8949 §4.2.1).

import { encodeCanonicalCbor } from '@cardanowall/crypto-core/cbor';
import type { CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { hexToBytes } from '@cardanowall/crypto-core/util';

import { CERTIFICATE_TREE_ALG, METADATA_LABEL_309, VDS_RFC9162_SHA256 } from './constants';
import { isTransactionHash } from './field-rules';
import type { CertificateAnchor, CertificateMerkle, InclusionCertificateItem } from './types';
import { recomputeItem } from './verify';

const DIGEST_LENGTH = 32;

interface ProvenItem {
  readonly leaf: Uint8Array;
  /** Canonical CBOR of `[tree_size, leaf_index, inclusion_path]`. */
  readonly inclusionPath: Uint8Array;
}

/**
 * Fold the item to `merkle.root` and hand back its decoded parts. Throws
 * `TypeError` for anything but a proven inclusion in an RFC 9162 SHA-256 tree.
 */
function proveItem(item: InclusionCertificateItem, merkle: CertificateMerkle): ProvenItem {
  if (merkle.treeAlg !== CERTIFICATE_TREE_ALG) {
    throw new TypeError(
      `inclusion proof: the tree algorithm must be '${CERTIFICATE_TREE_ALG}', the one "vds": ${VDS_RFC9162_SHA256} names`,
    );
  }
  if (!(merkle.root instanceof Uint8Array) || merkle.root.length !== DIGEST_LENGTH) {
    throw new TypeError(`inclusion proof: merkle.root must be ${DIGEST_LENGTH} bytes`);
  }
  const recomputed = recomputeItem(item, merkle.treeSize, merkle.root);
  if (!recomputed.verified) {
    throw new TypeError(
      `inclusion proof: the item does not prove inclusion (${recomputed.reason}), so there is nothing to encode`,
    );
  }
  const array: CanonicalCborValue = [merkle.treeSize, item.index, [...recomputed.proof]];
  return { leaf: recomputed.leaf, inclusionPath: encodeCanonicalCbor(array) };
}

/**
 * Encode the bare IETF `inclusion-proof` value for one item: a CBOR byte string
 * whose contents are the canonical CBOR of `[tree_size, leaf_index,
 * [ ...siblings ]]` (the `bstr .cbor [...]` form). This is exactly the value a
 * pure COSE / RFC 9162 verifier consumes: decode it as a byte string, then
 * decode those bytes as the array.
 *
 * The item is recomputed first; one that does not fold to `merkle.root` is
 * refused with a `TypeError`, whatever its `verified` member says.
 */
export function encodeIetfInclusionProof(
  item: InclusionCertificateItem,
  merkle: CertificateMerkle,
): Uint8Array {
  // A Uint8Array encodes as a bstr: this is the `bstr .cbor` envelope.
  return encodeCanonicalCbor(proveItem(item, merkle).inclusionPath);
}

/**
 * Encode the full inclusion-certificate-proof CBOR map for one item: the IETF
 * inclusion-proof bstr plus the root, the blockchain anchor, the committed
 * leaf, and the optional leaf algorithm. Canonical CBOR, so the same inputs
 * give the same bytes in every implementation.
 *
 * Refused with a `TypeError`: an item that does not fold to `merkle.root`
 * (whatever its `verified` member says), and an `anchor.txHash` that is not
 * 64 lowercase hex characters.
 */
export function encodeCoseInclusionProof(
  item: InclusionCertificateItem,
  merkle: CertificateMerkle,
  anchor: CertificateAnchor,
): Uint8Array {
  const proven = proveItem(item, merkle);
  if (typeof anchor.txHash !== 'string' || !isTransactionHash(anchor.txHash)) {
    throw new TypeError('inclusion proof: anchor.txHash must be 64 lowercase hex characters');
  }

  const map: Record<string, CanonicalCborValue> = {
    vds: VDS_RFC9162_SHA256,
    // The array bytes as a Uint8Array encode as a bstr, so this member is
    // byte-identical to what encodeIetfInclusionProof returns.
    inclusion_proof: proven.inclusionPath,
    root: merkle.root,
    anchor: {
      chain: anchor.chain,
      network: anchor.network,
      tx_hash: hexToBytes(anchor.txHash),
      metadata_label: METADATA_LABEL_309,
    },
    leaf: proven.leaf,
    ...(item.leaf_alg !== undefined ? { leaf_alg: item.leaf_alg } : {}),
  };

  return encodeCanonicalCbor(map);
}
