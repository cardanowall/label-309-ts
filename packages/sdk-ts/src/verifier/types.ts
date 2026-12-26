// Public types for the Label 309 standalone verifier.
//
// The verifier is service-independent: it depends only on the caller-supplied
// Cardano / Arweave / IPFS gateway chains and a `denyHosts` policy. Every
// outbound network call goes through the recording egress and lands in
// `VerifyReport.auditTrail`.
//
// `VerifyReport` implements the normative report contract: the required key
// set, the verdict / exit-code enums, the per-claim `contentCheck` states,
// and the audit-trail entry shape are all pinned by the published
// verify-report JSON Schema. The schema is a minimum: this implementation
// adds informational fields (`record`, `signatures`, `chainFactSources`, the
// transaction description) on top of it.

import type { PoeRecord, ValidationIssue } from '@cardanowall/poe-standard';

import type { HttpCallRecord } from '../fetch/egress';
import type { VerifyLimits } from '../fetch/limits';
import type { FetchOutbound } from '../fetch/transport';

// -----------------------------------------------------------------------------
// Verdict / exit code
// -----------------------------------------------------------------------------
//
// `failed` is reserved for record-attributable outcomes — integrity,
// structural, signature, Merkle-mismatch, and service-independence-violation
// classes, including METADATA_NOT_FOUND (the absence is proven by the
// integrity-bound transaction itself). Provider misbehaviour can never
// manufacture it. `unverifiable` means no record-attributable error is
// present but a required check could not run — or could not be attributed —
// for network, policy, or provider-integrity reasons. `pending` is the
// below-confirmation-threshold outcome; no result from a pending record may
// be presented as final.

export type Verdict = 'valid' | 'pending' | 'unverifiable' | 'failed';

// valid → 0, failed → 1, unverifiable → 2, pending → 3. Exit codes 4+ denote
// verifier-host runtime failures and never correspond to a verdict.
export type ExitCode = 0 | 1 | 2 | 3;

export const EXIT_CODE_FOR_VERDICT: Readonly<Record<Verdict, ExitCode>> = Object.freeze({
  valid: 0,
  failed: 1,
  unverifiable: 2,
  pending: 3,
});

// -----------------------------------------------------------------------------
// Conformance profile
// -----------------------------------------------------------------------------
//
// Strict-superset order: each higher profile reads everything below it plus
// one additional surface. A verifier of a LOWER profile that sees a field
// belonging to a HIGHER profile MUST emit `OUT_OF_PROFILE_SKIPPED`
// (info severity) and continue — it MUST NOT report the record as invalid.

export type Profile = 'core' | 'signed' | 'sealed' | 'recipient-sealed';

export const PROFILE_RANK: Readonly<Record<Profile, number>> = Object.freeze({
  core: 0,
  signed: 1,
  sealed: 2,
  'recipient-sealed': 3,
});

// -----------------------------------------------------------------------------
// Network layer (re-exported so one import serves a caller of the verifier)
// -----------------------------------------------------------------------------

export type { HttpCallRecord } from '../fetch/egress';
export type { VerifyLimits } from '../fetch/limits';
export type { FetchOutbound, FetchOutboundOptions, FetchOutboundResult } from '../fetch/transport';

// -----------------------------------------------------------------------------
// Verifier issue surface — re-exports the validator's `ValidationIssue` so
// downstream consumers dispatch on a single union (`ErrorCode` covers both
// Part A and Part B per `@cardanowall/poe-standard`).
// -----------------------------------------------------------------------------

export type { ValidationIssue } from '@cardanowall/poe-standard';

// -----------------------------------------------------------------------------
// Decryption keyring
// -----------------------------------------------------------------------------
//
// The verification run's keyring: a set of decryption credentials GLOBAL to
// the run, not positionally paired with encrypted items. For each
// `enc`-bearing item the verifier attempts every applicable credential
// independently — `recipientSecretKey` entries against the `enc.slots` path
// (a 32-byte X25519 scalar or a 32-byte X-Wing decapsulation seed; the KEM is
// dispatched from the envelope), `passphrase` entries against the
// `enc.passphrase` path. One credential may open several items; different
// credentials may succeed on different items. An `enc`-bearing item for which
// the keyring holds no credential of the applicable shape is reported with
// WRONG_DECRYPTION_INPUT_SHAPE.

export type DecryptionCredential =
  { readonly recipientSecretKey: Uint8Array } | { readonly passphrase: string };

// -----------------------------------------------------------------------------
// Inputs
// -----------------------------------------------------------------------------
//
// Both entry points check their whole input before anything else happens and
// throw `VerifierInputError` for a value they cannot work with, so a bad
// argument is never reported as a statement about a record.

export type CardanoNetwork = 'mainnet' | 'preprod';

/**
 * Called with the plaintext of a sealed item once it was decrypted AND its
 * hashes matched the record, before the run goes on to the next item. The run
 * waits for it; when it throws or rejects, the run ends with that error. It
 * is never called for any other outcome, and the report never carries
 * plaintext.
 */
export type OnPlaintext = (itemIndex: number, plaintext: Uint8Array) => void | Promise<void>;

/** How far a run is with the bytes of one claim. */
export interface VerifyProgress {
  /** The claim the bytes belong to: `items[index]`, its ciphertext included, or `merkle[index]`. */
  readonly claim: 'items' | 'merkle';
  readonly index: number;
  /** The bytes received from the source that is being read. It starts again at another source. */
  readonly received: number;
  /** The size that source announced, when it announced one. */
  readonly total?: number;
  /** The gateway that is being read. */
  readonly gateway: string;
}

/**
 * Called after each piece of a content body the run reads: never for an
 * explorer answer, a redirect or supplied bytes, and never after the run
 * ended. When it throws, the run ends with that error. It changes nothing in
 * the report.
 */
export type OnProgress = (progress: VerifyProgress) => void;

/** What the two entry points have in common. */
export interface VerifyOptions {
  /** The conformance profile to verify under. Default `recipient-sealed`. */
  readonly profile?: Profile;
  /**
   * The network the run verifies. A transaction of another network is not
   * found on this one. It also fixes the network byte recomputed for
   * wallet-path signature addresses. Default `mainnet`.
   */
  readonly cardanoNetwork?: CardanoNetwork;
  /** Blocks a transaction must be deep before its record is final. Default 15. */
  readonly confirmationDepthThreshold?: number;
  /** Arweave gateway base addresses, asked in order. */
  readonly arweaveGatewayChain?: ReadonlyArray<string>;
  /**
   * IPFS gateway base addresses, asked in order. There is no default: a run
   * without one declines every `ipfs://` URI.
   */
  readonly ipfsGatewayChain?: ReadonlyArray<string>;
  /**
   * Hosts the run must not contact (see `matchesDenyList`). A filter on names
   * and IP literals: it does not resolve names. Nothing is sent to a listed
   * host, and a run that is set up to use one is `failed` with
   * `SERVICE_INDEPENDENCE_VIOLATION`. A listed explorer ends the run before
   * any explorer is asked. A listed storage gateway does not: it is reported
   * at each URI it would have served, and the other gateways and claims are
   * checked all the same.
   */
  readonly denyHosts?: ReadonlyArray<string>;
  /**
   * Whether content may be fetched (default true). When false, no item
   * content, leaves-list or ciphertext is fetched and those claims are
   * reported `not_checked`; bytes supplied through `ciphertextBytes` and
   * `merkleLeaves` are still verified.
   */
  readonly fetchContent?: boolean;
  /** How long the run waits and how much it reads. */
  readonly limits?: VerifyLimits;
  /**
   * Aborting it ends the run: the run rejects with the signal's reason and
   * never with a report, every request in flight is closed, and no further
   * one is made. A run whose signal is already aborted makes none at all.
   */
  readonly signal?: AbortSignal;
  /**
   * The decryption keyring (see DecryptionCredential). With a keyring, and
   * under the `recipient-sealed` profile, the run is a recipient verifier.
   */
  readonly decryption?: ReadonlyArray<DecryptionCredential>;
  /**
   * Ciphertext of sealed items, by item index. Supplied bytes are used instead
   * of the item's URIs and count as attributable.
   */
  readonly ciphertextBytes?: Readonly<Record<number, Uint8Array>>;
  /** Leaves-list documents, by `merkle[]` index. Used instead of the URIs; attributable. */
  readonly merkleLeaves?: Readonly<Record<number, Uint8Array>>;
  readonly onPlaintext?: OnPlaintext;
  readonly onProgress?: OnProgress;
  /** A transport to use instead of the platform's `fetch`. */
  readonly fetchOutbound?: FetchOutbound;
}

/** The explorers a run reads a transaction from. */
export interface ExplorerOptions {
  /**
   * Koios-compatible base addresses, asked in order. Default: the public
   * Koios endpoint of the network.
   */
  readonly cardanoGatewayChain?: ReadonlyArray<string>;
  /** Adds the Blockfrost endpoint of the network after the Koios chain. */
  readonly blockfrostProjectId?: string;
  /**
   * How many explorers must serve the transaction and agree on its block
   * time and slot. Default 1.
   */
  readonly minExplorers?: number;
}

export interface VerifyTxInput extends VerifyOptions, ExplorerOptions {
  /** 64 hex characters, in either case. */
  readonly txHash: string;
}

// -----------------------------------------------------------------------------
// Sibling entry point: caller-supplied record bytes and chain facts
// -----------------------------------------------------------------------------
//
// Runs the same pipeline from the structural-validator step onward: the path
// a server-rendered viewer uses to display on-chain data without a
// render-time chain fetch. The chain facts are the caller's word and are
// reported as such (`chainFactSources[0].source` is `caller`).

export interface VerifyResolvedInput extends VerifyOptions {
  readonly txHash: string;
  /** The reassembled record body: the label 309 chunk array already concatenated. */
  readonly metadataCbor: Uint8Array;
  /** Depth in blocks, at least 1: a transaction in the tip block has depth 1. */
  readonly confirmationDepth: number;
  /** POSIX seconds UTC of the slot of the including block. */
  readonly blockTime: number;
  readonly blockSlot?: number;
  /**
   * The raw transaction. When given, it is bound to `txHash` and must carry
   * `metadataCbor` under label 309, and the report describes the transaction
   * (witnesses, summary, metadata labels). Without it nothing binds the
   * record body to the transaction.
   */
  readonly txCbor?: Uint8Array;
}

// -----------------------------------------------------------------------------
// Per-claim report entries
// -----------------------------------------------------------------------------

// Three-state per-claim status, so an unchecked claim can never masquerade as
// a verified one. `checked` — bytes were obtained and every committed digest
// matched; `mismatched` — attributable fetched (or decrypted) bytes failed a
// commitment (record-attributable); `not_checked` — the claim was not checked
// (`fetchContent` off, availability failure, unattributable fetched bytes, or
// the per-URI fetch ceiling).
export type ContentCheck = 'checked' | 'mismatched' | 'not_checked';

// The recipient-verifier outcome for one `enc`-bearing item after every
// applicable keyring credential was attempted independently.
export interface DecryptionOutcome {
  readonly decrypted: boolean;
  // The post-decryption recheck: every digest in the item's `hashes` map
  // recomputed over the recovered plaintext. A concrete boolean whenever
  // decryption ran to completion; `false` raises URI_INTEGRITY_MISMATCH and
  // forces the record's verdict to `failed`.
  readonly plaintextHashOk?: boolean;
  // The typed code describing why decryption did not succeed; the same code
  // also appears in the issue list when it affects the verdict.
  readonly code?: string;
}

export interface ItemReportEntry {
  readonly contentCheck: ContentCheck;
  readonly decryption?: DecryptionOutcome;
}

export interface MerkleReportEntry {
  readonly contentCheck: ContentCheck;
}

// -----------------------------------------------------------------------------
// Record-signature results (informational extra; failures also raise issues)
// -----------------------------------------------------------------------------

export type SignatureVerdict = 'valid' | 'invalid' | 'unsupported' | 'unresolved';
export type SignatureFailureReason =
  | 'SIG_PRIVATE_KEY_LEAKED'
  | 'MALFORMED_SIG_COSE_SIGN1'
  | 'SIGNATURE_UNSUPPORTED'
  | 'SIGNER_KEY_UNRESOLVED'
  | 'SIGNATURE_INVALID'
  | 'WALLET_ADDRESS_MISMATCH';

export type SignerType = 'in-signature-kid' | 'wallet-inline-key';

export interface VerifyRecordSignature {
  readonly index: number;
  readonly verdict: SignatureVerdict;
  readonly signerPub?: string; // lowercase hex of the resolved 32-byte Ed25519 pubkey
  readonly signerType?: SignerType;
  readonly reason?: SignatureFailureReason;
}

// -----------------------------------------------------------------------------
// Transaction-level description — DISTINCT from record-level authorship.
// -----------------------------------------------------------------------------
//
// These surfaces describe the Cardano transaction that carried the PoE: which
// wallet vkey(s) authorised/paid for it, the fee, and the outputs. This is
// the "who submitted and paid for this anchoring" view — orthogonal to
// `signatures`, the optional record-level authorship claim. A failed
// `signature_valid` here is INFORMATIONAL: it never changes the verdict (the
// content claim does not depend on who paid the fee).

export interface VerifyTxWitness {
  readonly type: 'vkey';
  readonly vkey: string; // hex 32B Ed25519 pubkey
  readonly key_hash: string; // hex 28B Blake2b-224(vkey)
  readonly signature_valid: boolean; // Ed25519.verify(sig, blake2b256(tx_body), vkey)
}

export interface VerifyTxOutput {
  readonly address: string; // bech32
  readonly lovelace: string; // decimal string
}

export interface VerifyTxSummary {
  readonly fee_lovelace: string; // decimal string
  readonly input_count: number;
  readonly output_count: number;
  readonly outputs: ReadonlyArray<VerifyTxOutput>;
  readonly total_output_lovelace: string; // decimal string
  readonly script_witness_count: number;
  // Slots. One above 2^53 - 1 is a decimal string.
  readonly invalid_before?: number | string;
  readonly invalid_hereafter?: number | string;
  readonly required_signer_key_hashes?: ReadonlyArray<string>;
  readonly network_id?: number;
}

// -----------------------------------------------------------------------------
// Chain facts
// -----------------------------------------------------------------------------
//
// Depth, block time and slot are not bound by the transaction hash: somebody
// states them. The report names who.

export interface ExplorerChainFacts {
  readonly source: 'explorer';
  readonly provider: 'koios' | 'blockfrost';
  /** The base address the explorer was asked at. */
  readonly url: string;
  readonly confirmationDepth: number;
  readonly block_time: number;
  readonly block_slot: number;
}

export interface CallerChainFacts {
  readonly source: 'caller';
  readonly confirmationDepth: number;
  readonly block_time: number;
  readonly block_slot?: number;
}

export type ChainFactSource = ExplorerChainFacts | CallerChainFacts;

// -----------------------------------------------------------------------------
// VerifyReport
// -----------------------------------------------------------------------------

export interface VerifyReport {
  // ── Normative minimum (the published report schema) ──────────────────────
  readonly verdict: Verdict;
  readonly exitCode: ExitCode;
  // The structural-validation issue list plus every verifier-layer code
  // raised by the run, sorted segment-wise by path (integer segments
  // numerically, text segments by bytewise UTF-8 order, integer before text
  // where kinds differ, prefix before extension); identical paths tie-break
  // by error-code-registry order. Run-level codes carry an empty path.
  readonly issues: ReadonlyArray<ValidationIssue>;
  // One entry per record `items[]` element, positionally aligned. Empty
  // exactly when the record carries no `items` array (including every
  // outcome where no record was parsed).
  readonly items: ReadonlyArray<ItemReportEntry>;
  // One entry per record `merkle[]` element, positionally aligned.
  readonly merkle: ReadonlyArray<MerkleReportEntry>;
  // Every outbound network call of the run — success, failure, retry —
  // captured by the single recording egress wrapper.
  readonly auditTrail: ReadonlyArray<HttpCallRecord>;
  // Network of the resolved transaction (e.g. `cardano:mainnet`), as
  // established by the explorer chain the verifier is configured against.
  readonly network: string;
  // Explorer-asserted depth in blocks; present whenever the transaction
  // resolved (always, for valid/pending).
  readonly confirmationDepth?: number;
  readonly confirmationThreshold?: number;
  // POSIX seconds UTC of the slot of the including block — the time T in
  // "this content existed on or before T".
  readonly block_time?: number;
  readonly block_slot?: number;
  // Who stated the chain facts above: every explorer that served them, in the
  // order asked, or the caller of `verifyResolved`. Absent when nothing
  // resolved.
  readonly chainFactSources?: ReadonlyArray<ChainFactSource>;

  // ── Implementation extras (the schema is an open map) ────────────────────
  readonly txHash: string;
  readonly profile: Profile;
  readonly record?: PoeRecord;
  readonly signatures?: ReadonlyArray<VerifyRecordSignature>;
  // Present only when raw tx CBOR is available to the pipeline (the live
  // `verifyTx` path always has it; `verifyResolved` only when `txCbor` is
  // passed).
  readonly txWitnesses?: ReadonlyArray<VerifyTxWitness>;
  readonly txSummary?: VerifyTxSummary;
  // Ascending; every metadata label of the transaction. One above 2^53 - 1 is a
  // decimal string.
  readonly metadataLabels?: ReadonlyArray<number | string>;
}
