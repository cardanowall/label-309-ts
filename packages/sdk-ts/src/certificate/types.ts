// Type surface for the Label 309 Inclusion Certificate.
//
// An inclusion certificate is a downloadable, self-contained, standalone-
// verifiable proof that one or more content hashes were committed as leaves of
// an RFC 9162 (Certificate Transparency) SHA-256 Merkle tree whose root was
// published on Cardano under metadata label 309. Each item embeds its full
// sibling path, so the inclusion math re-verifies forever from the file alone.
//
// Three kinds of value live here:
//   - the *input* shapes (`CertificateAnchor`, `CertificateMerkle`,
//     `CertificateTarget`) the builder consumes, with raw `Uint8Array` byte
//     values and camelCase field names;
//   - the certificate *file* (`InclusionCertificateV1` and friends), with
//     hex string values and snake_case keys, exactly as it sits on disk: what
//     the builder emits and what the reader hands back; and
//   - the *answers*: the result of recomputing a file's math, and the result
//     of confirming its anchor on chain.

import type { HttpCallRecord } from '../fetch/egress';
import type { ExplorerChainFacts } from '../verifier/types';

import type { CERTIFICATE_TREE_ALG, INCLUSION_CERTIFICATE_FORMAT_V1 } from './constants';

/**
 * The blockchain anchor: the Cardano transaction whose Label 309 record carries
 * the Merkle root. Every time/height/slot value here is asserted by the public
 * blockchain (via explorers), never cryptographically bound by the certificate.
 */
export interface CertificateAnchor {
  readonly chain: 'cardano';
  /** Cardano network name, e.g. `"mainnet"` or `"preprod"`. */
  readonly network: string;
  /** Transaction hash, 64 lowercase hex characters. */
  readonly txHash: string;
  readonly metadataLabel: 309;
  /** Block time in POSIX seconds, as asserted by the explorer. */
  readonly blockTime: number;
  readonly blockHeight?: number;
  readonly slot?: number;
  /** Confirmation count snapshot at generation; informational, not a claim. */
  readonly confirmationsAtGeneration?: number;
  /**
   * Links the producer chose. They are the producer's word, so they are never
   * the place to confirm the anchor: that is an explorer the verifier picks.
   */
  readonly explorerUrls?: ReadonlyArray<string>;
}

/**
 * The Merkle commitment the certificate proves inclusion against. `root` is the
 * raw 32-byte tree head; `treeSize` is the on-chain `leaf_count`.
 */
export interface CertificateMerkle {
  /** Tree algorithm identifier; only `"rfc9162-sha256"` is supported. */
  readonly treeAlg: string;
  readonly root: Uint8Array;
  /** Number of leaves in the tree (the on-chain `leaf_count`). */
  readonly treeSize: number;
  readonly leavesListUri?: string;
  readonly leavesListUrl?: string;
}

/**
 * One target the caller wants proven: a committed content hash (a leaf) plus an
 * optional human label and the algorithm used to hash a file into the leaf.
 */
export interface CertificateTarget {
  /** The 32-byte content hash that was committed as a leaf. */
  readonly leaf: Uint8Array;
  /**
   * Which leaf of the list is meant, counted from 0. Two files with the same
   * content are two leaves with one hash; without an index the first of them is
   * certified. A target whose `leaf` is not what the list holds there is
   * reported as not found.
   */
  readonly index?: number;
  /** How a file is hashed to reproduce `leaf` (default `"sha2-256"`). */
  readonly leafAlg?: string;
  /** Optional user note / filename. */
  readonly label?: string;
}

/** The anchor block of the certificate file (snake_case, hex strings). */
export interface InclusionCertificateAnchor {
  readonly chain: 'cardano';
  readonly network: string;
  /** 64 lowercase hex characters. */
  readonly tx_hash: string;
  readonly metadata_label: 309;
  /** POSIX seconds, `0 .. 253402300799` (the years 1970 to 9999). */
  readonly block_time: number;
  /** The `YYYY-MM-DDTHH:MM:SS.000Z` rendering of `block_time`. */
  readonly block_time_iso: string;
  readonly block_height?: number;
  readonly slot?: number;
  readonly confirmations_at_generation?: number;
  readonly explorer_urls?: ReadonlyArray<string>;
}

/** The Merkle block of the certificate file. */
export interface InclusionCertificateMerkle {
  readonly tree_alg: typeof CERTIFICATE_TREE_ALG;
  /** Hex of the raw 32-byte root; the builder emits lowercase. */
  readonly root: string;
  /** `1 .. 2^32 - 1`. */
  readonly tree_size: number;
  readonly leaves_list_uri?: string;
  readonly leaves_list_url?: string;
}

/**
 * One certificate item: a leaf, its position, and the sibling path that
 * recomputes the root. `verified` and `error` are the producer's own account
 * of the item; a verifier never reads them as a verdict and recomputes the
 * proof instead. A target absent from the tree is still emitted, with
 * `verified: false`, an empty `proof` and an explanatory `error`.
 */
export interface InclusionCertificateItem {
  /** Hex of the committed content hash; the builder emits lowercase. */
  readonly leaf: string;
  readonly leaf_alg?: string;
  readonly index: number;
  /** Sibling hashes, leaf to root, as hex; `[]` for a single-leaf tree. */
  readonly proof: ReadonlyArray<string>;
  readonly verified: boolean;
  readonly label?: string;
  readonly error?: string;
}

/** Human/machine-readable statement of how to check the certificate. */
export interface InclusionCertificateVerification {
  readonly method?: string;
  readonly independent_tools?: ReadonlyArray<string>;
  readonly requires_issuer_trust?: boolean;
  readonly time_asserted_by?: string;
}

/**
 * The Label 309 inclusion certificate, JSON form. Optional members are absent
 * when the file does not carry them (a `null` in the file reads as absent).
 */
export interface InclusionCertificateV1 {
  readonly format: typeof INCLUSION_CERTIFICATE_FORMAT_V1;
  /** Informational; never trusted. */
  readonly generated_at?: string;
  readonly anchor: InclusionCertificateAnchor;
  readonly merkle: InclusionCertificateMerkle;
  /** At least one item. */
  readonly items: ReadonlyArray<InclusionCertificateItem>;
  readonly claim: string;
  readonly verification: InclusionCertificateVerification;
}

/** Why a value is not a certificate this version reads. */
export type InclusionCertificateRejectionReason =
  | 'NOT_AN_OBJECT'
  | 'MISSING_FIELD'
  | 'INVALID_FIELD'
  | 'UNSUPPORTED_FORMAT'
  | 'UNSUPPORTED_TREE_ALG'
  | 'UNSUPPORTED_ANCHOR'
  | 'NO_ITEMS';

/**
 * The first defect of a value that is not a readable certificate. `path` leads
 * from the certificate to the field: text segments are member names, integer
 * segments are array positions, and the empty path is the certificate itself.
 */
export interface InclusionCertificateRejection {
  readonly reason: InclusionCertificateRejectionReason;
  readonly path: ReadonlyArray<string | number>;
}

/**
 * Why an item does not prove inclusion.
 *
 * - `INDEX_OUT_OF_RANGE`: `index` is not a position of a tree of `tree_size` leaves.
 * - `INVALID_LEAF`: `leaf` is not 32 bytes of hex.
 * - `INVALID_PROOF`: a `proof` entry is not 32 bytes of hex.
 * - `ROOT_MISMATCH`: the proof folds to another root than `merkle.root`.
 * - `NOT_IN_TREE`: the producer itself recorded the target as absent
 *   (`verified: false`, an `error`, an empty `proof`) and the recomputation
 *   agrees that nothing is proven.
 */
export type InclusionCertificateItemReason =
  'INDEX_OUT_OF_RANGE' | 'INVALID_LEAF' | 'INVALID_PROOF' | 'ROOT_MISMATCH' | 'NOT_IN_TREE';

/** The recomputed verdict of one item. */
export interface InclusionCertificateItemVerdict {
  readonly index: number;
  /** The item's `leaf` text exactly as the certificate carries it. */
  readonly leaf: string;
  readonly verified: boolean;
  /** Present exactly when `verified` is false. */
  readonly reason?: InclusionCertificateItemReason;
}

/**
 * Result of `verifyInclusionCertificate`.
 *
 * A value that is not a readable certificate has `rejection`, no items and no
 * anchor. A readable one has a verdict per item, in file order, and `ok` is
 * true only when every item recomputes to `merkle.root`.
 *
 * `ok` speaks about the file's arithmetic alone. Whether `merkle.root` is on
 * chain in the transaction the file names, and when, is `anchorClaim`: the
 * file's own word until `confirmInclusionCertificate` has checked it.
 */
export interface InclusionCertificateVerifyResult {
  readonly ok: boolean;
  readonly items: ReadonlyArray<InclusionCertificateItemVerdict>;
  readonly anchorClaim: CertificateAnchor | null;
  readonly rejection?: InclusionCertificateRejection;
}

/**
 * - `rejected`: the file is wrong. Its math fails, or the chain contradicts it.
 * - `unconfirmed`: the file may be right, but this run could not establish it.
 * - `confirmed`: the math holds and the chain carries the root the file names,
 *   in the transaction, tree size, block time and network the file names.
 */
export type InclusionCertificateConfirmState = 'rejected' | 'unconfirmed' | 'confirmed';

/**
 * Why a certificate with sound math is not `confirmed`.
 *
 * Rejected, the chain contradicts the file:
 * - `NETWORK_MISMATCH`: the transaction is on another network than `anchor.network`.
 * - `METADATA_NOT_FOUND`: the transaction carries no label 309 metadata.
 * - `RECORD_INVALID`: its label 309 metadata is not a valid record.
 * - `ROOT_NOT_IN_RECORD`: no `merkle[]` commitment of the record has this root.
 * - `TREE_SIZE_MISMATCH`: the root is committed, with another `leaf_count`.
 * - `BLOCK_TIME_MISMATCH`: the block time is not `anchor.block_time`.
 *
 * Unconfirmed, nothing was established either way:
 * - `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`: the
 *   transaction could not be read from the configured explorers.
 * - `INSUFFICIENT_CONFIRMATIONS`: the transaction is not deep enough yet.
 */
export type InclusionCertificateConfirmReason =
  | 'NETWORK_MISMATCH'
  | 'METADATA_NOT_FOUND'
  | 'RECORD_INVALID'
  | 'ROOT_NOT_IN_RECORD'
  | 'TREE_SIZE_MISMATCH'
  | 'BLOCK_TIME_MISMATCH'
  | 'TX_NOT_FOUND'
  | 'PROVIDER_UNAVAILABLE'
  | 'TX_INTEGRITY_MISMATCH'
  | 'INSUFFICIENT_CONFIRMATIONS';

/**
 * What the chain says about the anchor. Every value is read from the chain in
 * this run; none is copied from the file.
 */
export interface InclusionCertificateChain {
  readonly txHash: string;
  readonly network: 'mainnet' | 'preprod';
  /** Position in the record's `merkle[]` of the commitment the file proves against. */
  readonly merkleIndex: number;
  /** POSIX seconds UTC: the time T in "existed on or before T". */
  readonly blockTime: number;
  readonly blockSlot: number;
  /**
   * Depth in blocks, the smallest that the explorers which agree on the block
   * state; the tip block has depth 1.
   */
  readonly confirmationDepth: number;
  /** Every explorer that served these facts, in the order asked, and what each said. */
  readonly sources: ReadonlyArray<ExplorerChainFacts>;
}

/** Result of `confirmInclusionCertificate`. */
export interface InclusionCertificateConfirmResult {
  readonly state: InclusionCertificateConfirmState;
  /** The file's own arithmetic, as `verifyInclusionCertificate` reports it. */
  readonly math: InclusionCertificateVerifyResult;
  /** Absent when `confirmed`, and when the math alone rejected the file. */
  readonly reason?: InclusionCertificateConfirmReason;
  /** Present once the commitment the file proves against was found in the record. */
  readonly chain?: InclusionCertificateChain;
  /** Every network call of the run. */
  readonly auditTrail: ReadonlyArray<HttpCallRecord>;
}
