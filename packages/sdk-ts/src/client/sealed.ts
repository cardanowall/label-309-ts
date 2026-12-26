// Two-phase sealed-PoE publishing.
//
// Sealing is randomized by design (a fresh content key, nonce, and per-slot
// KEM material on every wrap), so any helper that couples encryption to the
// network round-trips makes a failed publish expensive to retry: the retry
// re-encrypts, pays for a second ciphertext upload, and produces different
// record bytes that can never deduplicate gateway-side. This module splits
// the flow at that seam:
//
//   - `sealPrepare` — phase 1, pure and offline: hash and encrypt every item
//     to a shared recipient set under one KEM, returning a `PreparedSeal`.
//     The artifact serializes to the versioned portable
//     `prepared_seal_json_v1` format (`preparedSealToJson` /
//     `preparedSealFromJson`), so a caller can persist it and retry a publish
//     without ever re-encrypting.
//   - `quotePreparedSeal` — a price preview for a prepared seal. Nothing is
//     uploaded; UIs surface the price before committing to storage.
//   - `sealedRecord` / `encodeSealedRecord` — pure assembly seams: prepared
//     material + one uploaded URI per item → the Label 309 record (object
//     form or canonical bytes). Air-gapped flows sign and archive these bytes
//     without a network connection.
//   - `submitSealed` — phase 2, the online orchestrator: exact-size quote
//     (Arweave transaction ids are fixed-width, so the record size is known
//     before any upload) → price-cap check → per-item ciphertext upload →
//     quote refresh when a slow upload outlived the price lock → encode
//     (optionally sign) → publish. Storage is paid work, so a failure hands
//     back everything a retry needs to skip what was already done: the
//     prepared seal, the receipts of the finished uploads, the session of an
//     upload that was cut short, and the record bytes once they exist (see
//     `SubmitSealedError`).
//   - `publishSealed` — the one-shot convenience wrapper: `sealPrepare`
//     followed by `submitSealed` in a single call. Its error carries the same
//     material, prepared seal included, and the retry is the same call with
//     that error added (`retry`), so it never encrypts twice.
//
// # Retrying a failed submit
//
// A retry must not turn one publish into two. Two rules keep it from doing so,
// and the inputs are shaped so that following them takes no thought:
//
//   - Once the record bytes exist (`SubmitSealedError.recordBytes`), the retry
//     publishes exactly those bytes. A gateway recognises record bytes it has
//     accepted before, so a publish that did get through the first time, with
//     only its answer lost, is not made or paid for again. Assembling the
//     record a second time is not the same thing: a signer may sign
//     differently each time, and then the bytes differ.
//   - Until they exist, the retry runs with the same signer, `supersedes` and
//     price cap as the first call, or it would publish another record.
//
// `submitSealed` takes the three things the error holds as `uploaded`,
// `uploadSession` and `recordBytes`, next to the unchanged rest of its input.
// The one-shot calls take the error itself, as `retry`, next to their
// unchanged input.
//
// The passphrase path (`passphraseSealPrepare`, `submitPassphraseSealed`, …)
// has the same two phases and goes through the same submit code; only what is
// sealed and how the record is assembled differ.
//
// # The portable artifact: `prepared_seal_json_v1`
//
// The serialized form is deliberately rigid so every SDK produces identical
// bytes for identical prepared material:
//
//   - snake_case keys; byte fields are base64url WITHOUT padding; integers
//     are JSON numbers; no floats, no timestamps.
//   - The canonical form is compact UTF-8 JSON (no insignificant whitespace)
//     with object keys sorted lexicographically by byte order at every
//     nesting level.
//   - `prepared_sha256` is the lowercase-hex SHA-256 of the canonical form
//     with the `prepared_sha256` member itself omitted. `preparedSealFromJson`
//     recomputes and verifies it, rejecting a corrupted artifact.
//   - Each `item_id` is the lowercase-hex SHA-256 of that item's ciphertext.
//
// A passphrase seal has its own document, `prepared_passphrase_seal_json_v1`
// (`preparedPassphraseSealToJson` / `preparedPassphraseSealFromJson`), built by
// the same rules. It has no `kem` member, and each item's envelope carries a
// `passphrase` block (`alg`, `params`, `salt`) in place of the recipient slots.
// Neither document holds a secret: no passphrase, no content key, no plaintext.

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { sha256 } from '@cardanowall/crypto-core/hash';
import {
  eciesSealedPoeWrap,
  MAX_DECODED_ENVELOPE_BYTES,
  MAX_SLOTS,
  passphraseSealedPoeSeal,
  PASSPHRASE_ARGON2_CEILING,
  PASSPHRASE_ARGON2_M_MIN,
  PASSPHRASE_ARGON2_P_MIN,
  PASSPHRASE_ARGON2_T_MIN,
  SEALED_POE_AEAD,
  sealedEnvelopeEncodedLength,
  TAG_SIZE,
  type PassphraseParams,
  type PassphraseSealedPoeOutput,
  type SealedEnvelope,
  type SealedKem,
} from '@cardanowall/crypto-core/sealed-poe';
import {
  eciesSealedPoeWrapDeterministic,
  passphraseSealedPoeSealDeterministic,
} from '@cardanowall/crypto-core/testing';
import {
  isArweaveTxUri,
  isFetchSetUri,
  type EncryptionEnvelope,
  type PoeRecord,
} from '@cardanowall/poe-standard';

import { COSE_SIGN1_PATH1_BYTES, estimateRecordBytes, type RecordShape } from '../estimate/index';
import { bytesToHex } from '../hex';
import { InvalidUploadReceiptError } from './invalid-upload-receipt-error';
import { requestQuote, submitRecord } from './poe-wire';
import {
  arweaveUriPlaceholder,
  assertSigner,
  encodeRecord,
  enforceMaxUsdMicros,
  hashContent,
  normalizeMaxUsdMicros,
  quoteIsFresh,
  quotedUsdMicros,
  quoteToPublishWith,
  resolveHashAlgs,
  toBytes,
} from './publish';
import { isCharge, ResumableUploadError, sessionLeftBy, uploadResumable } from './resumable-upload';
import type { GatewayTransport } from './transport';
import type {
  PublishResponse,
  QuoteInput,
  QuoteResponse,
  Signer,
  SupportedHashAlg,
  UploadResumableResult,
} from './types';

/** The Label 309 passphrase-KDF identifier carried in the on-chain `enc` block. */
const PASSPHRASE_KDF_ARGON2ID = 'argon2id';

/** The version literal of the portable prepared-seal serialization. */
export const PREPARED_SEAL_JSON_VERSION = 'prepared_seal_json_v1';

/** The version literal of the portable prepared passphrase-seal serialization. */
export const PREPARED_PASSPHRASE_SEAL_JSON_VERSION = 'prepared_passphrase_seal_json_v1';

const X25519_PUBLIC_KEY_LENGTH = 32;
const MLKEM768X25519_PUBLIC_KEY_LENGTH = 1216;
const ENVELOPE_NONCE_LENGTH = 24;
const SLOTS_MAC_LENGTH = 32;
const SLOT_WRAP_LENGTH = 48;
const SLOT_EPK_LENGTH = 32;
const SLOT_KEM_CT_LENGTH = 1120;
const DIGEST_LENGTH = 32;
const SUPERSEDES_HEX_LENGTH = 64;
const CEK_LENGTH = 32;
const X25519_EPHEMERAL_SECRET_LENGTH = 32;
const MLKEM768X25519_ESEED_LENGTH = 64;
const CIPHERTEXT_SHA256_LENGTH = 32;

// =============================================================================
// Errors
// =============================================================================

/**
 * A failure of the pure sealed phases: `sealPrepare` or the `sealedRecord`
 * assembly seam.
 */
export class SealPrepareError extends Error {
  readonly code:
    | 'NO_ITEMS'
    | 'INVALID_RECIPIENT'
    | 'URI_COUNT_MISMATCH'
    | 'INVALID_SUPERSEDES'
    | 'INVALID_URI'
    | 'CRYPTO_FAILURE';

  constructor(code: SealPrepareError['code'], message: string) {
    super(message);
    this.name = 'SealPrepareError';
    this.code = code;
  }
}

/**
 * A failure to parse or verify a portable prepared-seal document, of either
 * kind (`prepared_seal_json_v1` or `prepared_passphrase_seal_json_v1`).
 */
export class PreparedSealJsonError extends Error {
  /**
   * What failed:
   *
   *   - `PARSE` — not valid JSON for the schema (including unknown members
   *     and wrong member types).
   *   - `UNSUPPORTED_VERSION` — the document declares a version this SDK
   *     does not implement.
   *   - `INVALID` — a field violates the format's structural rules (bad
   *     base64url, a wrong-length component, an `item_id` that does not hash
   *     its ciphertext, an inconsistent KEM, …).
   *   - `FINGERPRINT_MISMATCH` — the stored `prepared_sha256` does not match
   *     the recomputed fingerprint of the canonical form: the artifact was
   *     corrupted in transit (`stored` / `computed` carry both values).
   */
  readonly code: 'PARSE' | 'UNSUPPORTED_VERSION' | 'INVALID' | 'FINGERPRINT_MISMATCH';
  /** The fingerprint the document carries (`FINGERPRINT_MISMATCH` only). */
  readonly stored?: string;
  /** The fingerprint recomputed from the document (`FINGERPRINT_MISMATCH` only). */
  readonly computed?: string;

  constructor(
    code: PreparedSealJsonError['code'],
    message: string,
    fingerprints?: { stored: string; computed: string },
  ) {
    super(message);
    this.name = 'PreparedSealJsonError';
    this.code = code;
    if (fingerprints !== undefined) {
      this.stored = fingerprints.stored;
      this.computed = fingerprints.computed;
    }
  }
}

/**
 * A chunked ciphertext upload that stopped before its end and is still on the
 * gateway. Passed back through `uploadSession` on the retry, the item it
 * names is continued from the chunks already stored instead of sent again.
 */
export interface SealedUploadSession {
  /** The prepared item the session uploads (`PreparedSealItem.itemId`). */
  readonly itemId: string;
  /** The gateway's id of the upload session. */
  readonly sessionId: string;
}

/**
 * The terminal error of the sealed submit and publish calls, for both the
 * recipient and the passphrase path.
 *
 * Sealing is randomized and storage is paid, so the error carries everything
 * that already exists and a retry can reuse. A two-phase caller repeats its
 * call with `uploads`, `uploadSession` and `recordBytes` added (as `uploaded`,
 * `uploadSession` and `recordBytes`); a one-shot caller repeats its call with
 * the error added (as `retry`). Nothing is encrypted again, finished uploads
 * are skipped, an interrupted one continues, and a record that was already
 * assembled is published as it is. The underlying failure rides on the
 * standard `cause` property.
 *
 * ```ts
 * try {
 *   await client.poe.submitSealed(input);
 * } catch (error) {
 *   if (!(error instanceof SubmitSealedError)) throw error;
 *   await client.poe.submitSealed({
 *     ...input,
 *     uploaded: error.uploads,
 *     uploadSession: error.uploadSession,
 *     recordBytes: error.recordBytes,
 *   });
 * }
 * ```
 */
export class SubmitSealedError extends Error {
  /**
   * The prepared seal the call worked on. Absent only when preparing itself
   * failed (a one-shot call whose input could not be sealed), in which case
   * nothing was sent anywhere.
   */
  readonly prepared: PreparedSeal | PreparedPassphraseSeal | undefined;
  /**
   * Receipts for every ciphertext stored before the failure: the caller-passed
   * receipts that validated plus those completed during this call, in item
   * order.
   */
  readonly uploads: ReadonlyArray<UploadReceipt>;
  /**
   * The chunked upload that is still unfinished on the gateway, when there is
   * one: the session this call left, or the one it was given and did not get
   * to (a call that fails before its uploads hands the session back as it
   * came).
   */
  readonly uploadSession: SealedUploadSession | undefined;
  /**
   * The exact record bytes the call was about to publish, once they existed
   * (every item uploaded, the record assembled and, if asked, signed), or
   * the bytes it was given to publish. A retry publishes these and assembles
   * nothing.
   */
  readonly recordBytes: Uint8Array | undefined;

  constructor(details: {
    readonly prepared?: PreparedSeal | PreparedPassphraseSeal | undefined;
    readonly uploads: ReadonlyArray<UploadReceipt>;
    readonly uploadSession?: SealedUploadSession | undefined;
    readonly recordBytes?: Uint8Array | undefined;
    readonly cause: unknown;
  }) {
    // The message lists only what this error actually holds, so a log line
    // never suggests a receipt or a session that is not there.
    const held: string[] = [];
    if (details.prepared !== undefined) held.push('the prepared seal');
    if (details.uploads.length > 0) held.push(`${details.uploads.length} upload receipt(s)`);
    if (details.uploadSession !== undefined) held.push('one unfinished upload session');
    if (details.recordBytes !== undefined) held.push('the record bytes');
    const reason = details.cause instanceof Error ? `: ${details.cause.message}` : '';
    const carried = held.length === 0 ? 'nothing to resume from' : `carries ${held.join(', ')}`;
    super(`sealed submit failed${reason} (${carried})`, { cause: details.cause });
    this.name = 'SubmitSealedError';
    this.prepared = details.prepared;
    this.uploads = details.uploads;
    this.uploadSession = details.uploadSession;
    this.recordBytes = details.recordBytes;
  }
}

// =============================================================================
// Inputs
// =============================================================================

/** One plaintext item of a `SealPrepareInput`. */
export interface SealPrepareItem {
  /**
   * The plaintext to seal. Hashed for the on-chain claim and encrypted for
   * storage; never uploaded in the clear. Strings are UTF-8 encoded first.
   */
  readonly content: Uint8Array | string;
}

/** Input to `sealPrepare`. */
export interface SealPrepareInput {
  /**
   * The plaintext items to seal (1..=N). Every item is sealed to the same
   * recipient set under the same KEM.
   */
  readonly items: ReadonlyArray<SealPrepareItem>;
  /**
   * The shared recipient public keys (32 bytes for `x25519`, 1216 bytes for
   * the X-Wing hybrid).
   */
  readonly recipients: ReadonlyArray<Uint8Array>;
  /**
   * The KEM every item's envelope is built under (one KEM for the whole
   * prepared set — mixing is forbidden). Defaults to the X-Wing hybrid
   * `mlkem768x25519`.
   */
  readonly kem?: 'x25519' | 'mlkem768x25519';
  /**
   * The plaintext-bind hash algorithms. Empty (or omitted) defaults to a
   * single `sha2-256` entry; several algorithms co-hash each item into a
   * multi-entry `hashes` map, every digest bound into the envelope's slots MAC.
   */
  readonly hashAlgs?: readonly SupportedHashAlg[];
}

/** Input to `quotePreparedSeal`. */
export interface QuotePreparedSealInput {
  /** The prepared seal to price. */
  readonly prepared: PreparedSeal;
  /**
   * The record-level signer the eventual submit will use, when any. Only its
   * presence affects the price (a signed record is larger); the signer is
   * not invoked.
   */
  readonly signer?: Signer;
  /**
   * The 64-hex transaction hash the eventual record will supersede, when
   * any. Only its presence affects the price.
   */
  readonly supersedes?: string;
}

/**
 * What a sealed submit takes besides the prepared seal itself. Shared by the
 * recipient and the passphrase path.
 */
export interface SealedSubmitOptions {
  /** The optional record-level signer. */
  readonly signer?: Signer;
  /**
   * Refuse to publish when the price exceeds this many USD micro-cents
   * (1 USD = 1,000,000), given as a `bigint` or a decimal string. The cap is
   * a promise about what gets spent, and it is checked before each step that
   * spends. Before each ciphertext, against what storage was charged so far,
   * plus a forecast for the ciphertexts still to come (their share, by size,
   * of the storage part of the quote), plus what the publish will charge (the
   * network and service parts of the quote it consumes): see
   * {@link priceWhileStoring}. And before the publish, against what storing
   * every item was charged plus what the publish charges: see
   * {@link priceAfterStoring}. One upload can still cost more than was
   * forecast for it: the gateway names its charge only afterwards, and nothing
   * further is spent.
   */
  readonly maxUsdMicros?: bigint | string;
  /**
   * An optional prior price preview (from the matching quote call). While it
   * is still fresh it is consumed as the price lock. It is also the price the
   * caller agreed to: unless `maxUsdMicros` says otherwise, its `amount` is
   * the cap, so when the preview has to be replaced by a new quote and the new
   * price is higher, the submit stops with `MaxUsdExceededError` instead of
   * spending more than was shown.
   */
  readonly quote?: QuoteResponse;
  /** The 64-hex transaction hash of the record this one supersedes. */
  readonly supersedes?: string;
  /**
   * The intended chunk size in bytes for the ciphertext uploads. Omitted
   * uses the upload helper's default; the server's `max_chunk_bytes` always
   * clamps it down when tighter.
   */
  readonly chunkBytes?: number;
  /**
   * Receipts of uploads a previous attempt completed
   * (`SubmitSealedError.uploads`). Each is validated against the prepared
   * material (its `itemId` must belong to the prepared set, its
   * `ciphertextSha256` and `bytes` must match the prepared ciphertext); a
   * validated receipt's item skips the upload.
   */
  readonly uploaded?: ReadonlyArray<UploadReceipt>;
  /**
   * The record bytes a previous attempt had assembled and could not publish
   * (`SubmitSealedError.recordBytes`). When given, exactly these bytes are
   * published: nothing is uploaded, assembled or signed, and `signer` and
   * `supersedes` are not consulted. Every item needs its receipt in
   * `uploaded`, since the record already names where each ciphertext is. A
   * new quote is taken for the bytes and held to the same cap. Passing them
   * is what keeps a retry from publishing a second, different record when
   * the first publish got through and only its answer was lost.
   */
  readonly recordBytes?: Uint8Array | undefined;
  /**
   * The chunked upload a previous attempt left unfinished
   * (`SubmitSealedError.uploadSession`). Its item continues from the chunks
   * the gateway already holds. An `itemId` that is not in the prepared set is
   * refused, like a receipt for a foreign item. A session the gateway no
   * longer has (unknown, failed or expired) is not an error: the item is
   * simply uploaded afresh. A session that turns out to have been opened for
   * other bytes is an error, and nothing is sent to it.
   */
  readonly uploadSession?: SealedUploadSession | undefined;
  /**
   * Called with the receipt of each item this call uploads, as soon as that
   * upload is final and before the next upload or the publish begins, in item
   * order. Not called for the receipts passed in as `uploaded`.
   *
   * This is where a caller stores paid work as it happens: the submit waits
   * for a returned promise, so a receipt can be made durable before anything
   * else is spent, and a process that dies afterwards has lost nothing. If the
   * callback throws or rejects, nothing more is uploaded and nothing is
   * published; the submit rejects with a `SubmitSealedError` whose `uploads`
   * include that receipt and whose `cause` is what the callback raised.
   */
  readonly onUploaded?: (receipt: UploadReceipt) => void | Promise<void>;
  /**
   * Called when a ciphertext large enough to travel in chunks has its upload
   * session on the gateway, before the first chunk is sent. A returned promise
   * is awaited.
   *
   * This is where a caller stores the session, so that a process killed in the
   * middle of a long upload can continue it: pass it back as `uploadSession`.
   * It has served its purpose once `onUploaded` reports the same `itemId`. Not
   * called for a ciphertext sent in one request, nor for the session passed in
   * as `uploadSession`. If the callback throws or rejects, nothing more is sent
   * and the submit rejects with a `SubmitSealedError` that names the session.
   */
  readonly onUploadSession?: (session: SealedUploadSession) => void | Promise<void>;
}

/** Input to `submitSealed`. */
export interface SubmitSealedInput extends SealedSubmitOptions {
  /** The prepared seal to submit. */
  readonly prepared: PreparedSeal;
}

/**
 * Input to `publishSealed` — the one-shot sealed publish (`sealPrepare` +
 * `submitSealed` in one call).
 *
 * The helper quotes internally from the exact-width record-size estimate;
 * there is no caller-supplied quote id. A failure still hands back the
 * prepared seal and whatever was uploaded (`SubmitSealedError`), and the
 * retry is this same input with that error as `retry`. Flows that must
 * survive a crash of the process itself persist the prepared artifact first
 * and use the two-phase surface.
 */
export interface PublishSealedInput {
  /**
   * The plaintext items to seal (1..=N). Every item is sealed to the same
   * recipient set under the same KEM; the published record carries one
   * content item per input item.
   */
  readonly items: ReadonlyArray<SealPrepareItem>;
  /**
   * The recipient public keys (32 bytes for `x25519`, 1216 bytes for the
   * hybrid KEM). At least one recipient is required; the sender SHOULD
   * include themselves as a recipient to retain decrypt access.
   */
  readonly recipients: ReadonlyArray<Uint8Array>;
  /**
   * The plaintext-bind hash algorithms. Empty (or omitted) defaults to a
   * single `sha2-256` entry; several algorithms co-hash each item.
   */
  readonly hashAlgs?: readonly SupportedHashAlg[];
  /**
   * The KEM the envelopes are built under. Defaults to `mlkem768x25519`
   * (X-Wing hybrid, ML-KEM-768 + X25519) — the post-quantum-safe choice.
   * Pass `x25519` only for the classical, higher-capacity path.
   */
  readonly kem?: 'x25519' | 'mlkem768x25519';
  /** The optional record-level signer. */
  readonly signer?: Signer;
  /**
   * Refuse to publish when the quoted price exceeds this many USD
   * micro-cents (1 USD = 1,000,000), given as a `bigint` or a decimal string.
   */
  readonly maxUsdMicros?: bigint | string;
  /** The 64-hex transaction hash of the record this one supersedes. */
  readonly supersedes?: string;
  /**
   * The intended chunk size in bytes for the ciphertext uploads. A
   * ciphertext over the chunking threshold uploads in chunks; one at or under
   * it goes up in a single request. The server's `max_chunk_bytes` always
   * clamps this down when it is tighter.
   */
  readonly chunkBytes?: number;
  /**
   * The error an earlier call with this same input rejected with. The call
   * then goes on from where that one stopped instead of starting over: it
   * does not seal again, skips the uploads that finished, continues the one
   * that was cut short, and publishes the record as it was assembled if it
   * got that far. Everything else in the input must be what it was, which is
   * why the retry is written as `{ ...input, retry: error }`.
   */
  readonly retry?: SubmitSealedError;
}

// =============================================================================
// Receipts and results
// =============================================================================

/**
 * A validated resume token for one completed ciphertext upload — never a
 * bare URI.
 *
 * Plainly constructible: a caller persists the fields (e.g. as JSON of its
 * own shape) and rebuilds the receipt on retry. The submit validates every
 * field against the prepared material before honouring it.
 */
export interface UploadReceipt {
  /** The prepared item this receipt covers (`PreparedSealItem.itemId`). */
  readonly itemId: string;
  /** The storage URI the upload committed (e.g. `ar://<tx>`). */
  readonly uri: string;
  /** The 32-byte SHA-256 of the uploaded ciphertext. */
  readonly ciphertextSha256: Uint8Array;
  /** The uploaded byte count. */
  readonly bytes: number;
  /**
   * What the gateway charged for storing the ciphertext, in USD micro-cents,
   * when it said. A retry counts it against the price cap; without it the
   * storage part of the retry's quote stands in.
   */
  readonly chargedUsdMicros?: number;
}

/** The result of a successful sealed submit or publish. */
export interface SealedSubmission {
  /** The gateway's publish response. */
  readonly response: PublishResponse;
  /**
   * The exact canonical-CBOR record bytes that were published — archive them
   * (e.g. as `record_hex` in a receipt).
   */
  readonly recordBytes: Uint8Array;
  /** The storage URI of each item's ciphertext, in item order. */
  readonly uris: ReadonlyArray<string>;
  /** The upload receipts, in item order. */
  readonly uploads: ReadonlyArray<UploadReceipt>;
  /** The price lock the publish consumed. */
  readonly quote: QuoteResponse;
}

// =============================================================================
// The prepared artifact
// =============================================================================

// Facade internals live in module-private WeakMaps, keyed by the facade
// instance: the artifact's fields are unreachable from outside this module,
// so an in-memory `PreparedSeal` can never drift from its fingerprint. The
// accessors below hand out defensive copies only.
interface PreparedItemData {
  readonly itemId: string;
  readonly ciphertext: Uint8Array;
  /** Algorithm identifier → digest bytes, keys in byte order. */
  readonly hashes: ReadonlyMap<string, Uint8Array>;
  readonly envelope: SealedEnvelope;
}

interface PreparedSealData {
  readonly kem: SealedKem;
  readonly itemsData: ReadonlyArray<PreparedItemData>;
  readonly items: ReadonlyArray<PreparedSealItem>;
  readonly preparedSha256: string;
}

const CONSTRUCT_GUARD: unique symbol = Symbol('cardanowall.prepared-seal.construct');
const ITEM_DATA = new WeakMap<PreparedSealItem, PreparedItemData>();
const SEAL_DATA = new WeakMap<PreparedSeal, PreparedSealData>();

function cloneBytes(src: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(src.length));
  out.set(src);
  return out;
}

/**
 * One prepared item: the sealed form of one plaintext. Read-only; every
 * byte-valued accessor returns a defensive copy.
 */
export class PreparedSealItem {
  constructor(guard: symbol) {
    if (guard !== CONSTRUCT_GUARD) {
      throw new TypeError(
        'PreparedSealItem cannot be constructed directly; it is produced by sealPrepare() / preparedSealFromJson()',
      );
    }
  }

  private get data(): PreparedItemData {
    const data = ITEM_DATA.get(this);
    if (data === undefined) throw new TypeError('detached PreparedSealItem');
    return data;
  }

  /**
   * The item's stable identity across persistence and resume: lowercase-hex
   * SHA-256 of its ciphertext.
   */
  get itemId(): string {
    return this.data.itemId;
  }

  /** The segmented-STREAM ciphertext destined for off-chain storage (a copy). */
  ciphertext(): Uint8Array {
    return cloneBytes(this.data.ciphertext);
  }

  /**
   * The item's content-hash map (algorithm identifier → digest bytes, keys
   * in byte order), bound into the envelope's slots MAC. Digests are copies.
   */
  hashes(): Record<string, Uint8Array> {
    const out: Record<string, Uint8Array> = {};
    for (const [alg, digest] of this.data.hashes) out[alg] = cloneBytes(digest);
    return out;
  }

  /** The sealed envelope (the on-chain header material), as a deep copy. */
  envelope(): SealedEnvelope {
    return cloneEnvelope(this.data.envelope);
  }
}

/**
 * The phase-1 artifact: every item sealed, nothing uploaded.
 *
 * Serializable via the versioned portable `prepared_seal_json_v1` format
 * (`preparedSealToJson` / `preparedSealFromJson`); see the module docs for
 * the format's rules. The internals are module-private and every accessor
 * hands out copies, so an in-memory artifact can never drift from its
 * fingerprint.
 */
export class PreparedSeal {
  constructor(guard: symbol) {
    if (guard !== CONSTRUCT_GUARD) {
      throw new TypeError(
        'PreparedSeal cannot be constructed directly; use sealPrepare() or preparedSealFromJson()',
      );
    }
  }

  /** The KEM every item is sealed under. */
  get kem(): 'x25519' | 'mlkem768x25519' {
    return sealDataOf(this).kem;
  }

  /** The prepared items, in input order. */
  get items(): ReadonlyArray<PreparedSealItem> {
    return sealDataOf(this).items;
  }

  /**
   * The lowercase-hex SHA-256 fingerprint of the canonical serialized form
   * (with the fingerprint member itself omitted).
   */
  get preparedSha256(): string {
    return sealDataOf(this).preparedSha256;
  }
}

function sealDataOf(prepared: PreparedSeal): PreparedSealData {
  const data = SEAL_DATA.get(prepared);
  if (data === undefined) {
    throw new TypeError('PreparedSeal must come from sealPrepare() or preparedSealFromJson()');
  }
  return data;
}

/** Build the facade pair over validated item data. */
function newPreparedSeal(
  kem: SealedKem,
  itemsData: ReadonlyArray<PreparedItemData>,
  preparedSha256: string,
): PreparedSeal {
  const items = Object.freeze(
    itemsData.map((data) => {
      const item = new PreparedSealItem(CONSTRUCT_GUARD);
      ITEM_DATA.set(item, data);
      return item;
    }),
  );
  const prepared = new PreparedSeal(CONSTRUCT_GUARD);
  SEAL_DATA.set(prepared, { kem, itemsData, items, preparedSha256 });
  return prepared;
}

function cloneEnvelope(env: SealedEnvelope): SealedEnvelope {
  if (env.kem === 'x25519') {
    return {
      scheme: 1,
      aead: env.aead,
      kem: 'x25519',
      nonce: cloneBytes(env.nonce),
      slots: env.slots.map((slot) => ({
        epk: cloneBytes(slot.epk),
        wrap: cloneBytes(slot.wrap),
      })),
      slots_mac: cloneBytes(env.slots_mac),
    };
  }
  return {
    scheme: 1,
    aead: env.aead,
    kem: 'mlkem768x25519',
    nonce: cloneBytes(env.nonce),
    slots: env.slots.map((slot) => ({
      kem_ct: cloneBytes(slot.kem_ct),
      wrap: cloneBytes(slot.wrap),
    })),
    slots_mac: cloneBytes(env.slots_mac),
  };
}

// =============================================================================
// prepared_seal_json_v1 serialization
// =============================================================================

interface PreparedSlotDocument {
  epk?: string;
  kem_ct?: string;
  wrap: string;
}

interface PreparedEnvelopeDocument {
  scheme: number;
  aead: string;
  kem: string;
  nonce: string;
  slots: PreparedSlotDocument[];
  slots_mac: string;
}

interface PreparedItemDocument {
  item_id: string;
  ciphertext: string;
  hashes: Record<string, string>;
  envelope: PreparedEnvelopeDocument;
}

interface PreparedSealDocument {
  version: string;
  kem: string;
  items: PreparedItemDocument[];
  prepared_sha256?: string;
}

interface PreparedPassphraseEnvelopeDocument {
  scheme: number;
  aead: string;
  nonce: string;
  passphrase: {
    alg: string;
    params: { m: number; t: number; p: number };
    salt: string;
  };
}

interface PreparedPassphraseItemDocument {
  item_id: string;
  ciphertext: string;
  hashes: Record<string, string>;
  envelope: PreparedPassphraseEnvelopeDocument;
}

interface PreparedPassphraseSealDocument {
  version: string;
  items: PreparedPassphraseItemDocument[];
  prepared_sha256?: string;
}

const utf8Encoder = new TextEncoder();

/** Bytewise UTF-8 order — the sort the canonical form pins for object keys. */
function compareUtf8(a: string, b: string): number {
  const aBytes = utf8Encoder.encode(a);
  const bBytes = utf8Encoder.encode(b);
  const length = Math.min(aBytes.length, bBytes.length);
  for (let i = 0; i < length; i++) {
    const delta = aBytes[i]! - bBytes[i]!;
    if (delta !== 0) return delta;
  }
  return aBytes.length - bBytes.length;
}

/**
 * The canonical serialization: compact JSON with object keys sorted by byte
 * order at every nesting level. `JSON.stringify` alone preserves insertion
 * order, so the sort is explicit.
 */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => compareUtf8(a, b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

/**
 * Lowercase-hex SHA-256 of the canonical form without the fingerprint
 * member. The caller must pass a document whose `prepared_sha256` is absent.
 */
function fingerprintOf(document: PreparedSealDocument | PreparedPassphraseSealDocument): string {
  return bytesToHex(sha256(utf8Encoder.encode(canonicalJson(document))));
}

/** Whether two strings encode to identical UTF-8 bytes. */
function utf8BytesEqual(a: string, b: string): boolean {
  const aBytes = utf8Encoder.encode(a);
  const bBytes = utf8Encoder.encode(b);
  if (aBytes.length !== bBytes.length) return false;
  for (let i = 0; i < aBytes.length; i++) {
    if (aBytes[i] !== bBytes[i]) return false;
  }
  return true;
}

/** Lower validated item data to the serialization document (no fingerprint). */
function toDocument(
  kem: SealedKem,
  itemsData: ReadonlyArray<PreparedItemData>,
): PreparedSealDocument {
  return {
    version: PREPARED_SEAL_JSON_VERSION,
    kem,
    items: itemsData.map((item) => {
      const hashes: Record<string, string> = {};
      for (const [alg, digest] of item.hashes) hashes[alg] = base64urlEncode(digest);
      const env = item.envelope;
      const slots: PreparedSlotDocument[] =
        env.kem === 'x25519'
          ? env.slots.map((slot) => ({
              epk: base64urlEncode(slot.epk),
              wrap: base64urlEncode(slot.wrap),
            }))
          : env.slots.map((slot) => ({
              kem_ct: base64urlEncode(slot.kem_ct),
              wrap: base64urlEncode(slot.wrap),
            }));
      return {
        item_id: item.itemId,
        ciphertext: base64urlEncode(item.ciphertext),
        hashes,
        envelope: {
          scheme: 1,
          aead: env.aead,
          kem: env.kem,
          nonce: base64urlEncode(env.nonce),
          slots,
          slots_mac: base64urlEncode(env.slots_mac),
        },
      };
    }),
  };
}

/**
 * Serialize a prepared seal to the portable `prepared_seal_json_v1` form
 * (canonical: compact, byte-order-sorted keys, `prepared_sha256` included).
 */
export function preparedSealToJson(prepared: PreparedSeal): string {
  const data = sealDataOf(prepared);
  const document = toDocument(data.kem, data.itemsData);
  document.prepared_sha256 = data.preparedSha256;
  return canonicalJson(document);
}

// --- strict document walk ----------------------------------------------------

function parseError(message: string): PreparedSealJsonError {
  return new PreparedSealJsonError('PARSE', message);
}

function invalidError(message: string): PreparedSealJsonError {
  return new PreparedSealJsonError('INVALID', message);
}

function asStrictObject(
  value: unknown,
  context: string,
  allowedKeys: ReadonlyArray<string>,
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw parseError(`${context} must be a JSON object`);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!allowedKeys.includes(key)) {
      throw parseError(`${context} carries an unknown member ${JSON.stringify(key)}`);
    }
  }
  return record;
}

function requireString(record: Record<string, unknown>, key: string, context: string): string {
  const value = record[key];
  if (typeof value !== 'string') {
    throw parseError(`${context}.${key} must be a string`);
  }
  return value;
}

function requireArray(record: Record<string, unknown>, key: string, context: string): unknown[] {
  const value = record[key];
  if (!Array.isArray(value)) {
    throw parseError(`${context}.${key} must be an array`);
  }
  return value;
}

function requireInteger(record: Record<string, unknown>, key: string, context: string): number {
  const value = record[key];
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw parseError(`${context}.${key} must be a non-negative integer`);
  }
  return value;
}

/** An item's `hashes` member: an object whose every value is a string. */
function requireHashes(item: Record<string, unknown>, context: string): Record<string, string> {
  const rawHashes = item['hashes'];
  if (rawHashes === null || typeof rawHashes !== 'object' || Array.isArray(rawHashes)) {
    throw parseError(`${context}.hashes must be a JSON object`);
  }
  const hashes: Record<string, string> = {};
  for (const [alg, digest] of Object.entries(rawHashes as Record<string, unknown>)) {
    if (typeof digest !== 'string') {
      throw parseError(`${context}.hashes[${JSON.stringify(alg)}] must be a string`);
    }
    hashes[alg] = digest;
  }
  return hashes;
}

/** Parse the text of a document; anything that is not JSON is a `PARSE` failure. */
function parseDocumentText(json: string): unknown {
  try {
    return JSON.parse(json) as unknown;
  } catch (error) {
    throw parseError(error instanceof Error ? error.message : 'invalid JSON');
  }
}

/**
 * Take the stored fingerprint off a walked document and check it against the
 * fingerprint of what remains. Returns the verified value.
 */
function verifyFingerprint(
  document: PreparedSealDocument | PreparedPassphraseSealDocument,
): string {
  const stored = document.prepared_sha256;
  if (stored === undefined) {
    throw invalidError('prepared_sha256 is required');
  }
  if (!isLowercaseHex(stored, 64)) {
    throw invalidError('prepared_sha256 must be 64 lowercase-hex characters');
  }
  delete document.prepared_sha256;
  const computed = fingerprintOf(document);
  if (computed !== stored) {
    throw new PreparedSealJsonError(
      'FINGERPRINT_MISMATCH',
      `stored ${stored} != computed ${computed}`,
      { stored, computed },
    );
  }
  return stored;
}

/**
 * Decode the members every prepared item has, whatever seals it: the
 * ciphertext, the `item_id` that must be its SHA-256, and the hash map.
 */
function decodeItemCommon(
  item: {
    readonly item_id: string;
    readonly ciphertext: string;
    readonly hashes: Record<string, string>;
  },
  invalid: (detail: string) => PreparedSealJsonError,
): { readonly ciphertext: Uint8Array; readonly hashes: Map<string, Uint8Array> } {
  const ciphertext = base64urlDecode(item.ciphertext);
  if (ciphertext === undefined) {
    throw invalid('ciphertext is not unpadded base64url');
  }
  if (!isLowercaseHex(item.item_id, 64)) {
    throw invalid('item_id must be 64 lowercase-hex characters');
  }
  if (item.item_id !== bytesToHex(sha256(ciphertext))) {
    throw invalid('item_id is not the SHA-256 of the ciphertext');
  }

  const hashEntries = Object.entries(item.hashes);
  if (hashEntries.length === 0) {
    throw invalid('hashes must be non-empty');
  }
  const hashes = new Map<string, Uint8Array>();
  for (const [alg, digest] of hashEntries.sort(([a], [b]) => compareUtf8(a, b))) {
    const bytes = base64urlDecode(digest);
    if (bytes === undefined) {
      throw invalid(`hashes[${JSON.stringify(alg)}] is not unpadded base64url`);
    }
    if (bytes.length !== DIGEST_LENGTH) {
      throw invalid(`hashes[${JSON.stringify(alg)}] must be ${DIGEST_LENGTH} bytes`);
    }
    hashes.set(alg, bytes);
  }
  return { ciphertext, hashes };
}

/** Walk the raw parse into the typed document, rejecting unknown members. */
function walkDocument(raw: unknown): PreparedSealDocument {
  const top = asStrictObject(raw, 'document', ['version', 'kem', 'items', 'prepared_sha256']);
  const version = requireString(top, 'version', 'document');
  const kem = requireString(top, 'kem', 'document');
  const rawItems = requireArray(top, 'items', 'document');
  let preparedSha256: string | undefined;
  if (top['prepared_sha256'] !== undefined) {
    preparedSha256 = requireString(top, 'prepared_sha256', 'document');
  }

  const items = rawItems.map((rawItem, index) => {
    const context = `items[${index}]`;
    const item = asStrictObject(rawItem, context, ['item_id', 'ciphertext', 'hashes', 'envelope']);
    const itemId = requireString(item, 'item_id', context);
    const ciphertext = requireString(item, 'ciphertext', context);
    const hashes = requireHashes(item, context);

    const rawEnvelope = asStrictObject(item['envelope'], `${context}.envelope`, [
      'scheme',
      'aead',
      'kem',
      'nonce',
      'slots',
      'slots_mac',
    ]);
    const scheme = requireInteger(rawEnvelope, 'scheme', `${context}.envelope`);
    const slots = requireArray(rawEnvelope, 'slots', `${context}.envelope`).map(
      (rawSlot, slotIndex) => {
        const slotContext = `${context}.envelope.slots[${slotIndex}]`;
        const slot = asStrictObject(rawSlot, slotContext, ['epk', 'kem_ct', 'wrap']);
        const out: PreparedSlotDocument = {
          wrap: requireString(slot, 'wrap', slotContext),
        };
        if (slot['epk'] !== undefined) out.epk = requireString(slot, 'epk', slotContext);
        if (slot['kem_ct'] !== undefined) out.kem_ct = requireString(slot, 'kem_ct', slotContext);
        return out;
      },
    );

    const envelope: PreparedEnvelopeDocument = {
      scheme,
      aead: requireString(rawEnvelope, 'aead', `${context}.envelope`),
      kem: requireString(rawEnvelope, 'kem', `${context}.envelope`),
      nonce: requireString(rawEnvelope, 'nonce', `${context}.envelope`),
      slots,
      slots_mac: requireString(rawEnvelope, 'slots_mac', `${context}.envelope`),
    };
    return { item_id: itemId, ciphertext, hashes, envelope } satisfies PreparedItemDocument;
  });

  const document: PreparedSealDocument = { version, kem, items };
  if (preparedSha256 !== undefined) document.prepared_sha256 = preparedSha256;
  return document;
}

/** Decode and structurally validate one serialized item. */
function decodeItem(index: number, item: PreparedItemDocument, kem: SealedKem): PreparedItemData {
  const invalid = (detail: string): PreparedSealJsonError =>
    invalidError(`items[${index}]: ${detail}`);
  const { ciphertext, hashes } = decodeItemCommon(item, invalid);

  const envelope = item.envelope;
  if (envelope.scheme !== 1) {
    throw invalid(`envelope.scheme must be 1, got ${envelope.scheme}`);
  }
  if (envelope.aead !== SEALED_POE_AEAD) {
    throw invalid(`envelope.aead must be ${JSON.stringify(SEALED_POE_AEAD)}`);
  }
  if (envelope.kem !== kem) {
    throw invalid("envelope.kem must match the document's kem");
  }
  const nonce = base64urlDecode(envelope.nonce);
  if (nonce === undefined || nonce.length !== ENVELOPE_NONCE_LENGTH) {
    throw invalid(`envelope.nonce must be ${ENVELOPE_NONCE_LENGTH} bytes of unpadded base64url`);
  }
  const slotsMac = base64urlDecode(envelope.slots_mac);
  if (slotsMac === undefined || slotsMac.length !== SLOTS_MAC_LENGTH) {
    throw invalid(`envelope.slots_mac must be ${SLOTS_MAC_LENGTH} bytes of unpadded base64url`);
  }
  if (envelope.slots.length === 0) {
    throw invalid('envelope.slots must be non-empty');
  }
  if (envelope.slots.length > MAX_SLOTS) {
    throw invalid(`envelope.slots must hold at most ${MAX_SLOTS} slots`);
  }

  const wrapOf = (slot: PreparedSlotDocument, slotIndex: number): Uint8Array => {
    const wrap = base64urlDecode(slot.wrap);
    if (wrap === undefined || wrap.length !== SLOT_WRAP_LENGTH) {
      throw invalid(
        `envelope.slots[${slotIndex}].wrap must be ${SLOT_WRAP_LENGTH} bytes of unpadded base64url`,
      );
    }
    return wrap;
  };

  let sealed: SealedEnvelope;
  if (kem === 'x25519') {
    const slots = envelope.slots.map((slot, slotIndex) => {
      if (slot.kem_ct !== undefined) {
        throw invalid(`envelope.slots[${slotIndex}] carries kem_ct on an x25519 envelope`);
      }
      const epk = slot.epk === undefined ? undefined : base64urlDecode(slot.epk);
      if (epk === undefined || epk.length !== SLOT_EPK_LENGTH) {
        throw invalid(
          `envelope.slots[${slotIndex}].epk must be ${SLOT_EPK_LENGTH} bytes of unpadded base64url`,
        );
      }
      return { epk, wrap: wrapOf(slot, slotIndex) };
    });
    sealed = {
      scheme: 1,
      aead: SEALED_POE_AEAD,
      kem: 'x25519',
      nonce,
      slots,
      slots_mac: slotsMac,
    };
  } else {
    const slots = envelope.slots.map((slot, slotIndex) => {
      if (slot.epk !== undefined) {
        throw invalid(`envelope.slots[${slotIndex}] carries epk on an mlkem768x25519 envelope`);
      }
      const kemCt = slot.kem_ct === undefined ? undefined : base64urlDecode(slot.kem_ct);
      if (kemCt === undefined || kemCt.length !== SLOT_KEM_CT_LENGTH) {
        throw invalid(
          `envelope.slots[${slotIndex}].kem_ct must be ${SLOT_KEM_CT_LENGTH} bytes of unpadded base64url`,
        );
      }
      return { kem_ct: kemCt, wrap: wrapOf(slot, slotIndex) };
    });
    sealed = {
      scheme: 1,
      aead: SEALED_POE_AEAD,
      kem: 'mlkem768x25519',
      nonce,
      slots,
      slots_mac: slotsMac,
    };
  }

  // Sealing keeps to this bound and every recipient refuses an envelope above
  // it, so such an item must not get as far as paying for storage.
  if (sealedEnvelopeEncodedLength(sealed) > MAX_DECODED_ENVELOPE_BYTES) {
    throw invalid(`envelope must be at most ${MAX_DECODED_ENVELOPE_BYTES} bytes of canonical CBOR`);
  }

  return { itemId: item.item_id, ciphertext, hashes, envelope: sealed };
}

/**
 * Parse and verify a portable `prepared_seal_json_v1` document.
 *
 * The stored `prepared_sha256` is recomputed over the canonical form and
 * must match; every structural rule of the format (component lengths,
 * `item_id` = SHA-256 of the ciphertext, one consistent KEM) is
 * re-validated, so a document that parses is safe to submit.
 *
 * Throws `PreparedSealJsonError` on malformed JSON, an unsupported version,
 * a structural violation, or a fingerprint mismatch.
 */
export function preparedSealFromJson(json: string): PreparedSeal {
  const document = walkDocument(parseDocumentText(json));

  if (document.version !== PREPARED_SEAL_JSON_VERSION) {
    throw new PreparedSealJsonError(
      'UNSUPPORTED_VERSION',
      `${JSON.stringify(document.version)} (expected ${JSON.stringify(PREPARED_SEAL_JSON_VERSION)})`,
    );
  }
  const stored = verifyFingerprint(document);

  if (document.kem !== 'x25519' && document.kem !== 'mlkem768x25519') {
    throw invalidError(`unknown kem ${JSON.stringify(document.kem)}`);
  }
  const kem: SealedKem = document.kem;
  if (document.items.length === 0) {
    throw invalidError('items must be non-empty');
  }
  const itemsData = document.items.map((item, index) => decodeItem(index, item, kem));
  const prepared = newPreparedSeal(kem, itemsData, stored);

  // Final gate: the only accepted form is the canonical serialization. The
  // structural walk above tolerates lexical variants that parse to the same
  // value — a float-typed `scheme` (`1.0`, `1e0`), an explicit `null` for an
  // absent optional slot member, a duplicate object key (last one wins),
  // reordered keys, base64url padding, or insignificant whitespace — but for a
  // single shared artifact every SDK must reach the identical accept/reject
  // verdict. Re-serializing the reconstructed seal and requiring the input to
  // equal it byte-for-byte collapses the whole class: `preparedSealToJson`
  // only ever emits the canonical form, so any non-canonical input differs
  // here and is refused, by construction, in every language.
  if (!utf8BytesEqual(json, preparedSealToJson(prepared))) {
    throw invalidError('input is not the canonical serialization');
  }
  return prepared;
}

// =============================================================================
// Phase 1 — sealPrepare
// =============================================================================

/**
 * A caller-supplied byte source for `sealPrepareWithRng`: fill the given
 * buffer with the next bytes of the stream.
 */
export type DeterministicRng = (out: Uint8Array) => void;

/**
 * Seal every item to the shared recipient set, drawing every secret from the
 * platform CSPRNG. Pure and offline: no I/O, no network.
 *
 * One KEM covers the whole prepared set (mixing KEMs across slots is
 * forbidden by the standard, and mixing them across the items of one record
 * would silently weaken the strongest envelope to the weakest).
 *
 * Throws `SealPrepareError` when the input carries no items, the recipient
 * set is empty or a key is the wrong length for the chosen KEM, or the
 * cryptographic wrap fails.
 */
export function sealPrepare(input: SealPrepareInput): PreparedSeal {
  return prepare(input, undefined);
}

/**
 * Deterministic twin of `sealPrepare` for known-answer tests and
 * reproducible vectors: every secret (content keys, nonces, per-slot KEM
 * material, shuffle draws) is drawn from the caller-supplied `rng`, in item
 * order.
 *
 * SECURITY: `rng` carries the entire confidentiality guarantee — a weak
 * source yields predictable content keys with no error. Production code
 * calls `sealPrepare`, which pins the platform CSPRNG.
 */
export function sealPrepareWithRng(input: SealPrepareInput, rng: DeterministicRng): PreparedSeal {
  return prepare(input, rng);
}

/**
 * Draw an unbiased index in `[0, m)` from the rng via rejection sampling:
 * four little-endian bytes per draw, rejecting any value at or above the
 * largest multiple of `m` below 2^32 (so the residues map uniformly).
 */
function uniformIndexBelow(rng: DeterministicRng, m: number): number {
  const limit = 0x1_0000_0000 - (0x1_0000_0000 % m);
  const buf = new Uint8Array(4);
  for (;;) {
    rng(buf);
    const x = (buf[0]! | (buf[1]! << 8) | (buf[2]! << 16) | (buf[3]! << 24)) >>> 0;
    if (x < limit) return x % m;
  }
}

/**
 * The final slot order a Fisher-Yates shuffle keyed by `rng` would produce
 * over `n` slots: `order[position] = input index`. Computing the permutation
 * (instead of shuffling wrapped slots) lets the deterministic prepare hand
 * the crypto layer recipients already in wire order, with the shuffle's rng
 * draws consumed at exactly the same point of the stream as the secure path.
 */
function shuffledOrder(n: number, rng: DeterministicRng): number[] {
  const order = Array.from({ length: n }, (_, i) => i);
  if (n < 2) return order;
  for (let i = n - 1; i >= 1; i--) {
    const j = uniformIndexBelow(rng, i + 1);
    const tmp = order[i]!;
    order[i] = order[j]!;
    order[j] = tmp;
  }
  return order;
}

/** The shared prepare path: no `rng` sources secrets from the platform CSPRNG. */
function prepare(input: SealPrepareInput, rng: DeterministicRng | undefined): PreparedSeal {
  if (input.items.length === 0) {
    throw new SealPrepareError('NO_ITEMS', 'at least one item is required');
  }
  if (input.recipients.length === 0) {
    throw new SealPrepareError(
      'INVALID_RECIPIENT',
      'at least one recipient public key is required',
    );
  }
  const kem: SealedKem = input.kem ?? 'mlkem768x25519';
  const expectedLength =
    kem === 'x25519' ? X25519_PUBLIC_KEY_LENGTH : MLKEM768X25519_PUBLIC_KEY_LENGTH;
  for (let i = 0; i < input.recipients.length; i++) {
    const recipient = input.recipients[i]!;
    if (!(recipient instanceof Uint8Array) || recipient.length !== expectedLength) {
      throw new SealPrepareError(
        'INVALID_RECIPIENT',
        `recipients[${i}] must be a ${expectedLength}-byte public key for kem='${kem}'`,
      );
    }
  }
  const hashAlgs = resolveHashAlgs(undefined, input.hashAlgs);

  const itemsData: PreparedItemData[] = [];
  for (const item of input.items) {
    const plaintext = toBytes(item.content);
    // The item's hash claim is an input to the wrap: every digest is bound
    // into the slot-set MAC, so the envelope commits to exactly the `hashes`
    // map this record will carry. Canonical CBOR sorts the map, so the
    // ciphertext is independent of the algorithm order.
    const hashes: Record<string, Uint8Array> = {};
    const hashesMap = new Map<string, Uint8Array>();
    for (const alg of hashAlgs) {
      const digest = hashContent(plaintext, alg);
      hashes[alg] = digest;
      hashesMap.set(alg, digest);
    }
    let sealed: { envelope: SealedEnvelope; ciphertext: Uint8Array };
    try {
      if (rng === undefined) {
        sealed = eciesSealedPoeWrap({
          plaintext,
          hashes,
          recipientPublicKeys: input.recipients.map((r) => r),
          kem,
        });
      } else {
        // The deterministic stream is consumed exactly as the secure wrap
        // draws randomness: content key, nonce, one per-slot secret per
        // recipient in input order, then the shuffle's index draws. The wire
        // slot order is applied by pre-permuting the (recipient, secret)
        // pairs, which commutes with wrapping because a slot depends only on
        // its own pair plus the shared key material.
        const cek = new Uint8Array(CEK_LENGTH);
        rng(cek);
        const nonce = new Uint8Array(ENVELOPE_NONCE_LENGTH);
        rng(nonce);
        const secretLength =
          kem === 'x25519' ? X25519_EPHEMERAL_SECRET_LENGTH : MLKEM768X25519_ESEED_LENGTH;
        const secrets = input.recipients.map(() => {
          const secret = new Uint8Array(secretLength);
          rng(secret);
          return secret;
        });
        const order = shuffledOrder(input.recipients.length, rng);
        const orderedRecipients = order.map((index) => input.recipients[index]!);
        const orderedSecrets = order.map((index) => secrets[index]!);
        sealed = eciesSealedPoeWrapDeterministic({
          plaintext,
          hashes,
          recipientPublicKeys: orderedRecipients,
          kem,
          cek,
          nonce,
          ephemeralSecrets: orderedSecrets,
        });
      }
    } catch (error) {
      throw new SealPrepareError(
        'CRYPTO_FAILURE',
        error instanceof Error ? error.message : String(error),
      );
    }
    itemsData.push({
      itemId: bytesToHex(sha256(sealed.ciphertext)),
      ciphertext: sealed.ciphertext,
      hashes: hashesMap,
      envelope: sealed.envelope,
    });
  }

  return newPreparedSeal(kem, itemsData, fingerprintOf(toDocument(kem, itemsData)));
}

// =============================================================================
// Pure assembly seams
// =============================================================================

/**
 * Parse a supersedes value into the 32-byte transaction hash the record
 * carries.
 */
function parseSupersedesHex(value: string): Uint8Array<ArrayBuffer> {
  if (value.length !== SUPERSEDES_HEX_LENGTH || !/^[0-9a-fA-F]+$/.test(value)) {
    throw new SealPrepareError(
      'INVALID_SUPERSEDES',
      'supersedes must be the 64-hex transaction hash',
    );
  }
  const out = new Uint8Array(new ArrayBuffer(SUPERSEDES_HEX_LENGTH / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Lower an in-memory sealed envelope to the record `enc` shape. */
function buildRecordEnvelope(env: SealedEnvelope): EncryptionEnvelope {
  const slots =
    env.kem === 'x25519'
      ? env.slots.map((slot) => ({
          epk: cloneBytes(slot.epk),
          wrap: cloneBytes(slot.wrap),
        }))
      : env.slots.map((slot) => ({
          // The record carries `kem_ct` as the single 1120-byte X-Wing
          // encapsulation, exactly as the crypto layer holds it.
          kem_ct: cloneBytes(slot.kem_ct),
          wrap: cloneBytes(slot.wrap),
        }));
  return {
    scheme: 1,
    aead: env.aead,
    kem: env.kem,
    nonce: cloneBytes(env.nonce),
    slots,
    slots_mac: cloneBytes(env.slots_mac),
  };
}

/**
 * Reject any storage URI that is not a well-formed fetch-set member before it
 * is embedded as a record URI. This is the one seam every sealed URI — a fresh
 * gateway upload, a resumed receipt, or an air-gapped caller's out-of-band URI —
 * flows through on its way into the record, and it enforces the exact grammar
 * the canonical validator uses (via the single-sourced `isFetchSetUri`), so no
 * assembled record can carry a URI a downstream verifier would reject.
 */
function validateAssembledUris(uris: ReadonlyArray<string>): void {
  for (const uri of uris) {
    if (!isFetchSetUri(uri)) {
      throw new SealPrepareError(
        'INVALID_URI',
        `${uri} is not a valid ar:// or ipfs:// fetch-set uri`,
      );
    }
  }
}

/**
 * Assemble the Label 309 record from prepared material and the uploaded
 * storage URIs — the pure seam air-gapped flows build on.
 *
 * `uris` must carry exactly one storage URI per prepared item, in item
 * order. `supersedes` is the 64-hex hash of the transaction this record
 * replaces, when any.
 *
 * Throws `SealPrepareError` with code `URI_COUNT_MISMATCH` on a wrong URI
 * count, `INVALID_URI` on a malformed storage URI, and `INVALID_SUPERSEDES`
 * on a malformed supersedes hash.
 */
export function sealedRecord(
  prepared: PreparedSeal,
  uris: ReadonlyArray<string>,
  supersedes?: string,
): PoeRecord {
  const data = sealDataOf(prepared);
  if (uris.length !== data.itemsData.length) {
    throw new SealPrepareError(
      'URI_COUNT_MISMATCH',
      `expected ${data.itemsData.length} storage uri(s), one per item, got ${uris.length}`,
    );
  }
  validateAssembledUris(uris);
  const supersedesBytes = supersedes === undefined ? undefined : parseSupersedesHex(supersedes);
  const items = data.itemsData.map((item, index) => {
    const hashes: Record<string, Uint8Array<ArrayBuffer>> = {};
    for (const [alg, digest] of item.hashes) hashes[alg] = cloneBytes(digest);
    return {
      hashes,
      uris: [uris[index]!],
      enc: buildRecordEnvelope(item.envelope),
    };
  });
  return {
    v: 1,
    items,
    ...(supersedesBytes !== undefined ? { supersedes: supersedesBytes } : {}),
  };
}

/**
 * Canonical-bytes twin of `sealedRecord`: assemble the record and encode it,
 * attaching a path-1 COSE_Sign1 first when a signer is supplied. Air-gapped
 * flows archive these exact bytes.
 */
export async function encodeSealedRecord(
  prepared: PreparedSeal,
  uris: ReadonlyArray<string>,
  supersedes?: string,
  signer?: Signer,
): Promise<Uint8Array> {
  if (signer !== undefined) assertSigner(signer);
  const record = sealedRecord(prepared, uris, supersedes);
  return encodeRecord(record, signer);
}

// =============================================================================
// Quoting
// =============================================================================

/**
 * The byte counts a prepared seal is priced against.
 *
 * The record side is the exact-width upper-bound estimate over the prepared
 * shape with a fixed-width Arweave URI placeholder per item (a real `ar://`
 * URI is always 5 + 43 characters, so the estimate is exact before any
 * upload); the storage side is the exact ciphertext total.
 */
function preparedQuoteInput(
  data: PreparedSealData,
  signed: boolean,
  supersedes: boolean,
): QuoteInput {
  const shape: RecordShape = {
    items: data.itemsData.map((item) => ({
      hashAlgs: [...item.hashes.keys()],
      uris: [arweaveUriPlaceholder()],
      enc: { kind: 'kem', kem: data.kem, recipientCount: item.envelope.slots.length },
    })),
    signed,
    supersedes,
  };
  let recipientCount = 0;
  for (const item of data.itemsData) recipientCount += item.envelope.slots.length;
  return {
    recordBytes: estimateRecordBytes(shape),
    recipientCount,
    fileSizes: data.itemsData.map((item) => item.ciphertext.length),
  };
}

/**
 * What the submit path needs to know about a prepared seal, whichever way it
 * was sealed: the ciphertexts to store, how the publish is priced, and how the
 * record is assembled once every ciphertext has a storage URI.
 */
interface SubmitTarget {
  readonly prepared: PreparedSeal | PreparedPassphraseSeal;
  readonly items: ReadonlyArray<{ readonly itemId: string; readonly ciphertext: Uint8Array }>;
  quoteInput(signed: boolean, supersedes: string | undefined): QuoteInput;
  encode(
    uris: ReadonlyArray<string>,
    supersedes: string | undefined,
    signer: Signer | undefined,
  ): Promise<Uint8Array>;
}

function recipientTarget(prepared: PreparedSeal): SubmitTarget {
  const data = sealDataOf(prepared);
  return {
    prepared,
    items: data.itemsData,
    quoteInput: (signed, supersedes) => preparedQuoteInput(data, signed, supersedes !== undefined),
    encode: (uris, supersedes, signer) => encodeSealedRecord(prepared, uris, supersedes, signer),
  };
}

async function quoteTarget(
  transport: GatewayTransport,
  target: SubmitTarget,
  input: { readonly signer?: Signer; readonly supersedes?: string },
): Promise<QuoteResponse> {
  if (input.signer !== undefined) assertSigner(input.signer);
  return requestQuote(transport, target.quoteInput(input.signer !== undefined, input.supersedes));
}

/**
 * Price a prepared seal without uploading anything — the preview UIs show
 * before the user commits to storage. The returned quote may later be passed
 * to `submitSealed` via `SubmitSealedInput.quote`.
 */
export async function quotePreparedSeal(
  transport: GatewayTransport,
  input: QuotePreparedSealInput,
): Promise<QuoteResponse> {
  return quoteTarget(transport, recipientTarget(input.prepared), input);
}

// =============================================================================
// Phase 2 — the submit path shared by both kinds of seal
// =============================================================================

/**
 * Validate resume receipts against the prepared material, keyed by item
 * index. Every field must match — an unknown `itemId`, a digest or byte count
 * that differs from the prepared ciphertext, a URI that is not a valid Arweave
 * `ar://<43-char txid>` (a sealed ciphertext is always stored on Arweave, so
 * the receipt URI is fixed-width — this both rejects a hand-crafted URI that
 * would fail canonical validation and keeps the pre-upload exact-size quote
 * exact), or a duplicate receipt is rejected outright rather than skipped.
 */
function validateReceipts(
  itemsData: SubmitTarget['items'],
  uploaded: ReadonlyArray<UploadReceipt>,
): Map<number, UploadReceipt> {
  const byIndex = new Map<number, UploadReceipt>();
  for (const receipt of uploaded) {
    const index = itemsData.findIndex((item) => item.itemId === receipt.itemId);
    if (index < 0) {
      throw new InvalidUploadReceiptError(
        `item_id ${receipt.itemId} does not belong to the prepared seal`,
      );
    }
    const item = itemsData[index]!;
    const digest = receipt.ciphertextSha256;
    if (
      !(digest instanceof Uint8Array) ||
      digest.length !== CIPHERTEXT_SHA256_LENGTH ||
      bytesToHex(digest) !== bytesToHex(sha256(item.ciphertext))
    ) {
      throw new InvalidUploadReceiptError(
        `receipt for ${receipt.itemId} has a ciphertext_sha256 that does not match the prepared ciphertext`,
      );
    }
    if (receipt.bytes !== item.ciphertext.length) {
      throw new InvalidUploadReceiptError(
        `receipt for ${receipt.itemId} declares ${receipt.bytes} byte(s), prepared ciphertext is ${item.ciphertext.length}`,
      );
    }
    if (!isArweaveTxUri(receipt.uri)) {
      throw new InvalidUploadReceiptError(
        `receipt for ${receipt.itemId} carries ${JSON.stringify(
          receipt.uri,
        )}, not a valid Arweave ar://<43-char txid> uri`,
      );
    }
    if (byIndex.has(index)) {
      throw new InvalidUploadReceiptError(`duplicate receipt for ${receipt.itemId}`);
    }
    const charged = receipt.chargedUsdMicros;
    if (charged !== undefined && !isCharge(charged)) {
      throw new InvalidUploadReceiptError(
        `receipt for ${receipt.itemId} carries a charge that is not a whole number of micro-USD`,
      );
    }
    byIndex.set(index, {
      itemId: receipt.itemId,
      uri: receipt.uri,
      ciphertextSha256: cloneBytes(digest),
      bytes: receipt.bytes,
      ...(charged !== undefined ? { chargedUsdMicros: charged } : {}),
    });
  }
  return byIndex;
}

/** The map's receipts in ascending item order (for error carry). */
function receiptsInIndexOrder(byIndex: Map<number, UploadReceipt>): UploadReceipt[] {
  return [...byIndex.entries()].sort(([a], [b]) => a - b).map(([, receipt]) => receipt);
}

/**
 * Find the item an unfinished upload session belongs to. A session for an
 * item the prepared seal does not contain is refused for the same reason a
 * foreign receipt is: continuing it would store bytes this record never
 * references.
 */
function locateUploadSession(
  itemsData: SubmitTarget['items'],
  session: SealedUploadSession | undefined,
): { readonly index: number; readonly sessionId: string } | undefined {
  if (session === undefined) return undefined;
  const index = itemsData.findIndex((item) => item.itemId === session.itemId);
  if (index < 0) {
    throw new InvalidUploadReceiptError(
      `upload session names item_id ${session.itemId}, which does not belong to the prepared seal`,
    );
  }
  if (typeof session.sessionId !== 'string' || session.sessionId === '') {
    throw new InvalidUploadReceiptError(
      `upload session for ${session.itemId} carries no session id`,
    );
  }
  return { index, sessionId: session.sessionId };
}

/**
 * The most the submit may spend. An explicit `maxUsdMicros` decides; without
 * one, a quote the caller passed in is the price it was shown, so that amount
 * is the cap. The quote is read either way, so one whose amount is not a price
 * fails the submit before any request is made.
 */
function resolvePriceCap(options: SealedSubmitOptions): bigint | undefined {
  const explicit = normalizeMaxUsdMicros(options.maxUsdMicros);
  const shown = options.quote === undefined ? undefined : quotedUsdMicros(options.quote);
  return explicit ?? shown;
}

/**
 * The session a failed upload left on the gateway for this item, if it left
 * one that belongs to it. A source mismatch means the session passed in was
 * created for another file, so it is not handed back as something to continue.
 */
function unfinishedSession(itemId: string, error: unknown): SealedUploadSession | undefined {
  if (error instanceof ResumableUploadError && error.code === 'SOURCE_MISMATCH') return undefined;
  const sessionId = sessionLeftBy(error);
  return sessionId === undefined ? undefined : { itemId, sessionId };
}

/**
 * Submit a prepared seal: quote → per item a price-cap check and the upload
 * of its ciphertext (skipping items covered by validated receipts, continuing
 * an unfinished session, handing each new receipt to `onUploaded`) → quote
 * refresh if an upload outlived the price lock → price-cap check against
 * what was charged → encode (optionally sign), or take the record bytes the
 * caller passed → publish.
 *
 * Every failure is a `SubmitSealedError` holding the prepared seal and the
 * work done so far, so nothing already paid for is lost with the error.
 */
async function submitPrepared(
  transport: GatewayTransport,
  target: SubmitTarget,
  options: SealedSubmitOptions,
): Promise<SealedSubmission> {
  // The session the caller passed in, for as long as it is still the way to
  // finish its item: until that item is stored, or the gateway says the
  // session is gone. Every failure before that hands it back, also one that
  // happens long before the first upload.
  let passedSession: SealedUploadSession | undefined;
  // Copied once: what is priced, published and handed back stays the same
  // whatever the caller does with its array while the call runs.
  const givenRecord =
    options.recordBytes !== undefined ? cloneBytes(options.recordBytes) : undefined;
  const failed = (
    cause: unknown,
    progress: {
      readonly uploads: ReadonlyArray<UploadReceipt>;
      readonly uploadSession?: SealedUploadSession | undefined;
      readonly recordBytes?: Uint8Array | undefined;
    },
  ): SubmitSealedError =>
    new SubmitSealedError({
      prepared: target.prepared,
      uploads: progress.uploads,
      uploadSession: passedSession ?? progress.uploadSession,
      recordBytes: progress.recordBytes ?? givenRecord,
      cause,
    });

  // Everything that can be checked without the network fails before a quote
  // is requested: the session and the receipts first, so that a fault in the
  // rest still hands them back, then the signer shape, the supersedes format
  // and the price cap.
  let priceCap: bigint | undefined;
  let resumed = new Map<number, UploadReceipt>();
  let session: { readonly index: number; readonly sessionId: string } | undefined;
  try {
    session = locateUploadSession(target.items, options.uploadSession);
    if (session !== undefined) {
      passedSession = {
        itemId: target.items[session.index]!.itemId,
        sessionId: session.sessionId,
      };
    }
    resumed = validateReceipts(target.items, options.uploaded ?? []);
    // An item that has its receipt is stored: its session has nothing left to do.
    if (session !== undefined && resumed.has(session.index)) passedSession = undefined;
    if (options.signer !== undefined) assertSigner(options.signer);
    if (options.supersedes !== undefined) parseSupersedesHex(options.supersedes);
    priceCap = resolvePriceCap(options);
    if (givenRecord !== undefined && resumed.size < target.items.length) {
      throw new InvalidUploadReceiptError(
        'record bytes are published as they are, which takes a receipt for every item',
      );
    }
  } catch (error) {
    throw failed(error, { uploads: receiptsInIndexOrder(resumed) });
  }

  // Record bytes that already exist are priced by their own length.
  const quoteInput: QuoteInput =
    givenRecord === undefined
      ? target.quoteInput(options.signer !== undefined, options.supersedes)
      : { ...target.quoteInput(false, undefined), recordBytes: givenRecord.length };

  // A caller-passed preview is consumed only while it is still comfortably
  // inside its TTL; anything else re-quotes so the publish never races the
  // gateway's expiry check. The cap applies to whichever quote is used: before
  // each upload, together with what the uploads so far were charged, and once
  // more before the publish.
  let quote: QuoteResponse;
  try {
    quote =
      options.quote !== undefined && quoteIsFresh(options.quote)
        ? options.quote
        : await requestQuote(transport, quoteInput);
  } catch (error) {
    throw failed(error, { uploads: receiptsInIndexOrder(resumed) });
  }

  const uploads: UploadReceipt[] = [];
  for (let index = 0; index < target.items.length; index++) {
    const item = target.items[index]!;
    const earlier = resumed.get(index);
    if (earlier !== undefined) {
      resumed.delete(index);
      uploads.push(earlier);
      continue;
    }
    // What the uploads before this one were charged may leave no room for the
    // files still to come and the publish. Nothing further is stored for one
    // that cannot happen.
    try {
      const files = target.items.map(({ ciphertext }, at) => ({
        bytes: ciphertext.length,
        chargedUsdMicros: (uploads[at] ?? resumed.get(at))?.chargedUsdMicros,
      }));
      enforceMaxUsdMicros(priceCap, { quote, files });
    } catch (error) {
      uploads.push(...receiptsInIndexOrder(resumed));
      throw failed(error, { uploads });
    }
    const continued = session?.index === index ? session.sessionId : undefined;
    let stored: UploadResumableResult;
    try {
      stored = await uploadResumable(
        transport,
        {
          source: item.ciphertext,
          // An item's id is the digest of its ciphertext, so a session that
          // was created for other bytes is refused before it is touched.
          expectedSha256: item.itemId,
          ...(options.chunkBytes !== undefined ? { chunkBytes: options.chunkBytes } : {}),
          ...(continued !== undefined ? { sessionId: continued } : {}),
          onSessionCreated: (sessionId) =>
            options.onUploadSession?.({ itemId: item.itemId, sessionId }),
        },
        // The goal is the stored ciphertext, not that particular session.
        'restart',
      );
    } catch (error) {
      // What became of the passed-in session is now what its upload says.
      if (continued !== undefined) passedSession = undefined;
      // Receipts for later items were validated but not yet folded into the
      // ordered list; hand back every completed upload.
      uploads.push(...receiptsInIndexOrder(resumed));
      throw failed(error, { uploads, uploadSession: unfinishedSession(item.itemId, error) });
    }
    if (continued !== undefined) passedSession = undefined;
    const receipt: UploadReceipt = {
      itemId: item.itemId,
      uri: stored.uri,
      ciphertextSha256: cloneBytes(sha256(item.ciphertext)),
      bytes: item.ciphertext.length,
      ...(stored.chargedUsdMicros !== undefined
        ? { chargedUsdMicros: stored.chargedUsdMicros }
        : {}),
    };
    uploads.push(receipt);
    try {
      // Awaited before anything else is spent, so the caller can make the
      // receipt durable first.
      await options.onUploaded?.(receipt);
    } catch (error) {
      // The upload itself is done and paid for: its receipt goes back with the
      // rest, and the caller's failure is the reason nothing further happens.
      uploads.push(...receiptsInIndexOrder(resumed));
      throw failed(error, { uploads });
    }
  }

  let recordBytes: Uint8Array | undefined;
  try {
    // A large upload can outlive the price lock; publish only against a live
    // one, and only when storage plus the publish stay under the cap.
    quote = await quoteToPublishWith(transport, {
      uploadedUnder: quote,
      input: quoteInput,
      maxUsdMicros: priceCap,
      charges: uploads.map((receipt) => receipt.chargedUsdMicros),
    });

    const uris = uploads.map((receipt) => receipt.uri);
    // Bytes that were assembled before are published as they are. Assembling
    // them again could give other bytes (a signer need not sign the same way
    // twice), and with them a second record.
    recordBytes = givenRecord ?? (await target.encode(uris, options.supersedes, options.signer));
    const response = await submitRecord(transport, {
      record: recordBytes,
      quoteId: quote.quote_id,
    });
    return { response, recordBytes, uris, uploads, quote };
  } catch (error) {
    throw failed(error, { uploads, recordBytes });
  }
}

/**
 * What a one-shot call takes over from the failed call it retries: nothing
 * when it is the first try, or when the earlier one failed before it had
 * sealed. A seal of the other kind cannot be this call's, and is refused with
 * everything the error held still attached.
 */
function resumeFrom<P extends PreparedSeal | PreparedPassphraseSeal>(
  retry: SubmitSealedError | undefined,
  isOwn: (prepared: PreparedSeal | PreparedPassphraseSeal) => prepared is P,
): { readonly prepared: P; readonly progress: SealedSubmitOptions } | undefined {
  if (retry?.prepared === undefined) return undefined;
  if (!isOwn(retry.prepared)) {
    throw new SubmitSealedError({
      prepared: retry.prepared,
      uploads: retry.uploads,
      uploadSession: retry.uploadSession,
      recordBytes: retry.recordBytes,
      cause: new TypeError('retry holds a prepared seal of the other kind'),
    });
  }
  return {
    prepared: retry.prepared,
    progress: {
      uploaded: retry.uploads,
      ...(retry.uploadSession !== undefined ? { uploadSession: retry.uploadSession } : {}),
      ...(retry.recordBytes !== undefined ? { recordBytes: retry.recordBytes } : {}),
    },
  };
}

/**
 * Phase 2 of the recipient path: submit a `PreparedSeal`. Rejects with
 * `SubmitSealedError`, whose fields are what the retry passes back in.
 */
export async function submitSealed(
  transport: GatewayTransport,
  input: SubmitSealedInput,
): Promise<SealedSubmission> {
  return submitPrepared(transport, recipientTarget(input.prepared), input);
}

// =============================================================================
// One-shot wrapper
// =============================================================================

/**
 * One-shot sealed publish: `sealPrepare` followed by `submitSealed`.
 *
 * Rejects with `SubmitSealedError`. Because the prepared seal exists only
 * inside this call, the error is where it comes back out, and the retry is
 * the same call with the error added:
 *
 * ```ts
 * try {
 *   await client.poe.publishSealed(input);
 * } catch (error) {
 *   if (!(error instanceof SubmitSealedError)) throw error;
 *   await client.poe.publishSealed({ ...input, retry: error });
 * }
 * ```
 *
 * Calling it again without `retry` would seal anew and pay for the storage
 * of a second ciphertext.
 */
export async function publishSealed(
  transport: GatewayTransport,
  input: PublishSealedInput,
): Promise<SealedSubmission> {
  const earlier = resumeFrom(
    input.retry,
    (prepared): prepared is PreparedSeal => prepared instanceof PreparedSeal,
  );
  let prepared: PreparedSeal;
  if (earlier !== undefined) {
    prepared = earlier.prepared;
  } else {
    try {
      prepared = sealPrepare({
        items: input.items,
        recipients: input.recipients,
        ...(input.kem !== undefined ? { kem: input.kem } : {}),
        ...(input.hashAlgs !== undefined ? { hashAlgs: input.hashAlgs } : {}),
      });
    } catch (error) {
      throw new SubmitSealedError({ uploads: [], cause: error });
    }
  }
  return submitSealed(transport, {
    prepared,
    ...earlier?.progress,
    ...(input.signer !== undefined ? { signer: input.signer } : {}),
    ...(input.maxUsdMicros !== undefined ? { maxUsdMicros: input.maxUsdMicros } : {}),
    ...(input.supersedes !== undefined ? { supersedes: input.supersedes } : {}),
    ...(input.chunkBytes !== undefined ? { chunkBytes: input.chunkBytes } : {}),
  });
}

// =============================================================================
// Passphrase sealed publishing (the shared-secret key path)
// =============================================================================
//
// A passphrase seal delivers the content key through an Argon2id-stretched
// passphrase instead of per-recipient KEM slots, so its envelope carries a
// `passphrase` block (`{alg, salt, params}`) and no `slots` / `slots_mac` /
// `kem`; the key commitment lives inside the ciphertext blob. The two-phase
// shape mirrors the recipient path exactly — a pure offline
// `passphraseSealPrepare`, a portable document, a `quotePreparedPassphraseSeal`
// price preview, and an online `submitPassphraseSealed` — so a caller prepares
// and publishes a passphrase-sealed record the same way it does a
// recipient-sealed one.

// The 16-byte Argon2id salt and 24-byte content nonce drawn per envelope.
const PASSPHRASE_SALT_BYTES = 16;
const PASSPHRASE_NONCE_BYTES = 24;
// The smallest blob a passphrase seal can produce: the 32-byte key commitment
// followed by the authentication tag of one (possibly empty) segment.
const PASSPHRASE_COMMITMENT_BYTES = 32;
const PASSPHRASE_MIN_CIPHERTEXT_BYTES = PASSPHRASE_COMMITMENT_BYTES + TAG_SIZE;

/**
 * The Argon2id cost parameters a passphrase seal is built under. The default is
 * the product's producer default: the registry floors for memory (`m = 65536`
 * KiB) and iterations (`t = 3`) plus the RFC 9106 §4 recommended parallelism
 * (`p = 4`). Every SDK uses the same default so a CLI-sealed passphrase record
 * and a web-sealed one share work factors.
 */
export type PassphraseKdfParams = PassphraseParams;

/** The producer-default Argon2id cost parameters (`m = 65536`, `t = 3`, `p = 4`). */
export const DEFAULT_PASSPHRASE_KDF_PARAMS: PassphraseKdfParams = { m: 65536, t: 3, p: 4 };

// =============================================================================
// Passphrase inputs
// =============================================================================

/** Input to `passphraseSealPrepare`. */
export interface PassphraseSealPrepareInput {
  /**
   * The plaintext items to seal (1..=N). Every item is sealed under the same
   * passphrase; the published record carries one content item per input item.
   */
  readonly items: ReadonlyArray<SealPrepareItem>;
  /** The shared passphrase. Normalized under the pinned profile before the KDF. */
  readonly passphrase: string;
  /**
   * The plaintext-bind hash algorithms. Empty (or omitted) defaults to a single
   * `sha2-256` entry; several algorithms co-hash each item into a multi-entry
   * `hashes` map, bound into the in-ciphertext key commitment.
   */
  readonly hashAlgs?: readonly SupportedHashAlg[];
  /** The Argon2id cost parameters (defaults to `DEFAULT_PASSPHRASE_KDF_PARAMS`). */
  readonly params?: PassphraseKdfParams;
}

/** Input to `quotePreparedPassphraseSeal`. */
export interface QuotePreparedPassphraseSealInput {
  /** The prepared passphrase seal to price. */
  readonly prepared: PreparedPassphraseSeal;
  /**
   * The record-level signer the eventual submit will use, when any. Only its
   * presence affects the price (a signed record is larger); the signer is not
   * invoked.
   */
  readonly signer?: Signer;
  /**
   * The 64-hex transaction hash the eventual record will supersede, when any.
   * Only its presence affects the price.
   */
  readonly supersedes?: string;
}

/** Input to `submitPassphraseSealed`. */
export interface SubmitPassphraseSealedInput extends SealedSubmitOptions {
  /** The prepared passphrase seal to submit. */
  readonly prepared: PreparedPassphraseSeal;
}

/**
 * Input to `publishPassphraseSealed` — the one-shot passphrase publish
 * (`passphraseSealPrepare` + `submitPassphraseSealed` in one call).
 */
export interface PublishPassphraseSealedInput {
  /** The plaintext items to seal (1..=N). */
  readonly items: ReadonlyArray<SealPrepareItem>;
  /** The shared passphrase. */
  readonly passphrase: string;
  /** The plaintext-bind hash algorithms (empty/omitted defaults to a single `sha2-256`). */
  readonly hashAlgs?: readonly SupportedHashAlg[];
  /** The Argon2id cost parameters (defaults to `DEFAULT_PASSPHRASE_KDF_PARAMS`). */
  readonly params?: PassphraseKdfParams;
  /** The optional record-level signer. */
  readonly signer?: Signer;
  /**
   * Refuse to publish when the quoted price exceeds this many USD micro-cents,
   * given as a `bigint` or a decimal string.
   */
  readonly maxUsdMicros?: bigint | string;
  /** The 64-hex transaction hash of the record this one supersedes. */
  readonly supersedes?: string;
  /** The intended chunk size in bytes for the ciphertext uploads. */
  readonly chunkBytes?: number;
  /**
   * The error an earlier call with this same input rejected with; see
   * `PublishSealedInput.retry`.
   */
  readonly retry?: SubmitSealedError;
}

// =============================================================================
// The prepared passphrase artifact
// =============================================================================

// Facade internals live in module-private WeakMaps (as with `PreparedSeal`),
// so an in-memory artifact carries no own enumerable state: it can never drift
// from its fingerprint, and — critically — it never stores the passphrase, the
// content key, or any plaintext, so logging or serializing a prepared seal
// cannot leak a secret. The accessors hand out defensive copies only.
interface PreparedPassphraseItemData {
  readonly itemId: string;
  readonly ciphertext: Uint8Array;
  readonly hashes: ReadonlyMap<string, Uint8Array>;
  readonly salt: Uint8Array;
  readonly nonce: Uint8Array;
  readonly params: PassphraseKdfParams;
}

interface PreparedPassphraseSealData {
  readonly itemsData: ReadonlyArray<PreparedPassphraseItemData>;
  readonly items: ReadonlyArray<PreparedPassphraseItem>;
  readonly preparedSha256: string;
}

const PASSPHRASE_ITEM_DATA = new WeakMap<PreparedPassphraseItem, PreparedPassphraseItemData>();
const PASSPHRASE_SEAL_DATA = new WeakMap<PreparedPassphraseSeal, PreparedPassphraseSealData>();

/**
 * One prepared passphrase item: the sealed form of one plaintext. Read-only;
 * every byte-valued accessor returns a defensive copy.
 */
export class PreparedPassphraseItem {
  constructor(guard: symbol) {
    if (guard !== CONSTRUCT_GUARD) {
      throw new TypeError(
        'PreparedPassphraseItem cannot be constructed directly; it is produced by passphraseSealPrepare() / preparedPassphraseSealFromJson()',
      );
    }
  }

  private get data(): PreparedPassphraseItemData {
    const data = PASSPHRASE_ITEM_DATA.get(this);
    if (data === undefined) throw new TypeError('detached PreparedPassphraseItem');
    return data;
  }

  /** The item's stable identity: lowercase-hex SHA-256 of its ciphertext blob. */
  get itemId(): string {
    return this.data.itemId;
  }

  /** The `commitment(32) || STREAM` ciphertext blob destined for storage (a copy). */
  ciphertext(): Uint8Array {
    return cloneBytes(this.data.ciphertext);
  }

  /**
   * The item's content-hash map (algorithm identifier → digest bytes, keys in
   * byte order). Digests are copies.
   */
  hashes(): Record<string, Uint8Array> {
    const out: Record<string, Uint8Array> = {};
    for (const [alg, digest] of this.data.hashes) out[alg] = cloneBytes(digest);
    return out;
  }
}

/**
 * The phase-1 artifact of a passphrase seal: every item sealed, nothing
 * uploaded.
 *
 * Serializable via the versioned portable `prepared_passphrase_seal_json_v1`
 * format (`preparedPassphraseSealToJson` / `preparedPassphraseSealFromJson`),
 * so a caller can persist it and retry a publish without sealing again. It
 * holds no secret: not the passphrase, not the content key, not the plaintext.
 */
export class PreparedPassphraseSeal {
  constructor(guard: symbol) {
    if (guard !== CONSTRUCT_GUARD) {
      throw new TypeError(
        'PreparedPassphraseSeal cannot be constructed directly; use passphraseSealPrepare() or preparedPassphraseSealFromJson()',
      );
    }
  }

  /** The prepared items, in input order. */
  get items(): ReadonlyArray<PreparedPassphraseItem> {
    return passphraseSealDataOf(this).items;
  }

  /**
   * The lowercase-hex SHA-256 fingerprint of the canonical serialized form
   * (with the fingerprint member itself omitted).
   */
  get preparedSha256(): string {
    return passphraseSealDataOf(this).preparedSha256;
  }
}

function passphraseSealDataOf(prepared: PreparedPassphraseSeal): PreparedPassphraseSealData {
  const data = PASSPHRASE_SEAL_DATA.get(prepared);
  if (data === undefined) {
    throw new TypeError(
      'PreparedPassphraseSeal must come from passphraseSealPrepare() or preparedPassphraseSealFromJson()',
    );
  }
  return data;
}

/** Build the facade pair over validated item data. */
function newPreparedPassphraseSeal(
  itemsData: ReadonlyArray<PreparedPassphraseItemData>,
  preparedSha256: string,
): PreparedPassphraseSeal {
  const items = Object.freeze(
    itemsData.map((data) => {
      const item = new PreparedPassphraseItem(CONSTRUCT_GUARD);
      PASSPHRASE_ITEM_DATA.set(item, data);
      return item;
    }),
  );
  const prepared = new PreparedPassphraseSeal(CONSTRUCT_GUARD);
  PASSPHRASE_SEAL_DATA.set(prepared, { itemsData, items, preparedSha256 });
  return prepared;
}

// =============================================================================
// prepared_passphrase_seal_json_v1 serialization
// =============================================================================

/** Lower validated item data to the serialization document (no fingerprint). */
function toPassphraseDocument(
  itemsData: ReadonlyArray<PreparedPassphraseItemData>,
): PreparedPassphraseSealDocument {
  return {
    version: PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
    items: itemsData.map((item) => {
      const hashes: Record<string, string> = {};
      for (const [alg, digest] of item.hashes) hashes[alg] = base64urlEncode(digest);
      return {
        item_id: item.itemId,
        ciphertext: base64urlEncode(item.ciphertext),
        hashes,
        envelope: {
          scheme: 1,
          aead: SEALED_POE_AEAD,
          nonce: base64urlEncode(item.nonce),
          passphrase: {
            alg: PASSPHRASE_KDF_ARGON2ID,
            params: { m: item.params.m, t: item.params.t, p: item.params.p },
            salt: base64urlEncode(item.salt),
          },
        },
      };
    }),
  };
}

/**
 * Serialize a prepared passphrase seal to the portable
 * `prepared_passphrase_seal_json_v1` form (canonical: compact,
 * byte-order-sorted keys, `prepared_sha256` included).
 */
export function preparedPassphraseSealToJson(prepared: PreparedPassphraseSeal): string {
  const data = passphraseSealDataOf(prepared);
  const document = toPassphraseDocument(data.itemsData);
  document.prepared_sha256 = data.preparedSha256;
  return canonicalJson(document);
}

/** Walk the raw parse into the typed document, rejecting unknown members. */
function walkPassphraseDocument(raw: unknown): PreparedPassphraseSealDocument {
  const top = asStrictObject(raw, 'document', ['version', 'items', 'prepared_sha256']);
  const version = requireString(top, 'version', 'document');
  const rawItems = requireArray(top, 'items', 'document');
  let preparedSha256: string | undefined;
  if (top['prepared_sha256'] !== undefined) {
    preparedSha256 = requireString(top, 'prepared_sha256', 'document');
  }

  const items = rawItems.map((rawItem, index) => {
    const context = `items[${index}]`;
    const item = asStrictObject(rawItem, context, ['item_id', 'ciphertext', 'hashes', 'envelope']);
    const envelopeContext = `${context}.envelope`;
    const rawEnvelope = asStrictObject(item['envelope'], envelopeContext, [
      'scheme',
      'aead',
      'nonce',
      'passphrase',
    ]);
    const passphraseContext = `${envelopeContext}.passphrase`;
    const rawPassphrase = asStrictObject(rawEnvelope['passphrase'], passphraseContext, [
      'alg',
      'params',
      'salt',
    ]);
    const paramsContext = `${passphraseContext}.params`;
    const rawParams = asStrictObject(rawPassphrase['params'], paramsContext, ['m', 't', 'p']);
    return {
      item_id: requireString(item, 'item_id', context),
      ciphertext: requireString(item, 'ciphertext', context),
      hashes: requireHashes(item, context),
      envelope: {
        scheme: requireInteger(rawEnvelope, 'scheme', envelopeContext),
        aead: requireString(rawEnvelope, 'aead', envelopeContext),
        nonce: requireString(rawEnvelope, 'nonce', envelopeContext),
        passphrase: {
          alg: requireString(rawPassphrase, 'alg', passphraseContext),
          params: {
            m: requireInteger(rawParams, 'm', paramsContext),
            t: requireInteger(rawParams, 't', paramsContext),
            p: requireInteger(rawParams, 'p', paramsContext),
          },
          salt: requireString(rawPassphrase, 'salt', passphraseContext),
        },
      },
    } satisfies PreparedPassphraseItemDocument;
  });

  const document: PreparedPassphraseSealDocument = { version, items };
  if (preparedSha256 !== undefined) document.prepared_sha256 = preparedSha256;
  return document;
}

/** Decode and structurally validate one serialized passphrase item. */
function decodePassphraseItem(
  index: number,
  item: PreparedPassphraseItemDocument,
): PreparedPassphraseItemData {
  const invalid = (detail: string): PreparedSealJsonError =>
    invalidError(`items[${index}]: ${detail}`);
  const { ciphertext, hashes } = decodeItemCommon(item, invalid);
  if (ciphertext.length < PASSPHRASE_MIN_CIPHERTEXT_BYTES) {
    throw invalid(
      `ciphertext must be at least ${PASSPHRASE_MIN_CIPHERTEXT_BYTES} bytes (a key commitment and one authentication tag)`,
    );
  }

  const envelope = item.envelope;
  if (envelope.scheme !== 1) {
    throw invalid(`envelope.scheme must be 1, got ${envelope.scheme}`);
  }
  if (envelope.aead !== SEALED_POE_AEAD) {
    throw invalid(`envelope.aead must be ${JSON.stringify(SEALED_POE_AEAD)}`);
  }
  const nonce = base64urlDecode(envelope.nonce);
  if (nonce === undefined || nonce.length !== PASSPHRASE_NONCE_BYTES) {
    throw invalid(`envelope.nonce must be ${PASSPHRASE_NONCE_BYTES} bytes of unpadded base64url`);
  }
  if (envelope.passphrase.alg !== PASSPHRASE_KDF_ARGON2ID) {
    throw invalid(`envelope.passphrase.alg must be ${JSON.stringify(PASSPHRASE_KDF_ARGON2ID)}`);
  }
  const salt = base64urlDecode(envelope.passphrase.salt);
  if (salt === undefined || salt.length !== PASSPHRASE_SALT_BYTES) {
    throw invalid(
      `envelope.passphrase.salt must be ${PASSPHRASE_SALT_BYTES} bytes of unpadded base64url`,
    );
  }
  // The same bounds the seal itself is built under, so a document that parses
  // describes an envelope a recipient's open will not refuse on its cost, and
  // a record that is not refused once its ciphertexts are stored and paid for.
  const { m, t, p } = envelope.passphrase.params;
  if (
    m < PASSPHRASE_ARGON2_M_MIN ||
    t < PASSPHRASE_ARGON2_T_MIN ||
    p < PASSPHRASE_ARGON2_P_MIN ||
    m > PASSPHRASE_ARGON2_CEILING.m ||
    t > PASSPHRASE_ARGON2_CEILING.t ||
    p > PASSPHRASE_ARGON2_CEILING.p
  ) {
    throw invalid(
      `envelope.passphrase.params must satisfy ${PASSPHRASE_ARGON2_M_MIN} <= m <= ${PASSPHRASE_ARGON2_CEILING.m}, ${PASSPHRASE_ARGON2_T_MIN} <= t <= ${PASSPHRASE_ARGON2_CEILING.t}, ${PASSPHRASE_ARGON2_P_MIN} <= p <= ${PASSPHRASE_ARGON2_CEILING.p}`,
    );
  }
  return { itemId: item.item_id, ciphertext, hashes, salt, nonce, params: { m, t, p } };
}

/**
 * Parse and verify a portable `prepared_passphrase_seal_json_v1` document.
 *
 * As strict as `preparedSealFromJson`, with the same error codes: unknown
 * members are refused, the stored `prepared_sha256` is recomputed and must
 * match, every structural rule is re-validated (component lengths, `item_id` =
 * SHA-256 of the ciphertext, the seal's AEAD and KDF, cost parameters within
 * the sealing limits, a ciphertext long enough to hold a key commitment and
 * one tag), and only the canonical serialization is accepted.
 */
export function preparedPassphraseSealFromJson(json: string): PreparedPassphraseSeal {
  const document = walkPassphraseDocument(parseDocumentText(json));

  if (document.version !== PREPARED_PASSPHRASE_SEAL_JSON_VERSION) {
    throw new PreparedSealJsonError(
      'UNSUPPORTED_VERSION',
      `${JSON.stringify(document.version)} (expected ${JSON.stringify(
        PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
      )})`,
    );
  }
  const stored = verifyFingerprint(document);

  if (document.items.length === 0) {
    throw invalidError('items must be non-empty');
  }
  const itemsData = document.items.map((item, index) => decodePassphraseItem(index, item));
  const prepared = newPreparedPassphraseSeal(itemsData, stored);

  // Only the canonical serialization is accepted, for the reason given in
  // `preparedSealFromJson`: one artifact, one verdict in every SDK.
  if (!utf8BytesEqual(json, preparedPassphraseSealToJson(prepared))) {
    throw invalidError('input is not the canonical serialization');
  }
  return prepared;
}

// =============================================================================
// Phase 1 — passphraseSealPrepare
// =============================================================================

/**
 * Seal every item under the shared passphrase, drawing every salt and nonce
 * from the platform CSPRNG. Pure and offline: no I/O, no network.
 *
 * Rejects with `SealPrepareError` when the input carries no items or the
 * cryptographic seal fails (a passphrase that normalizes to the empty string,
 * below-floor Argon2id parameters, or an unavailable platform CSPRNG).
 */
export async function passphraseSealPrepare(
  input: PassphraseSealPrepareInput,
): Promise<PreparedPassphraseSeal> {
  return preparePassphrase(input, undefined);
}

/**
 * Deterministic twin of `passphraseSealPrepare` for known-answer tests: every
 * salt and nonce is drawn from the caller-supplied `rng`, in item order (salt
 * before nonce per item).
 *
 * SECURITY: `rng` carries the salt/nonce separation guarantee — a weak source
 * yields predictable salts with no error. Production code calls
 * `passphraseSealPrepare`, which pins the platform CSPRNG.
 */
export async function passphraseSealPrepareWithRng(
  input: PassphraseSealPrepareInput,
  rng: DeterministicRng,
): Promise<PreparedPassphraseSeal> {
  return preparePassphrase(input, rng);
}

/** The shared passphrase-prepare path: no `rng` sources secrets from the CSPRNG. */
async function preparePassphrase(
  input: PassphraseSealPrepareInput,
  rng: DeterministicRng | undefined,
): Promise<PreparedPassphraseSeal> {
  if (input.items.length === 0) {
    throw new SealPrepareError('NO_ITEMS', 'at least one item is required');
  }
  const hashAlgs = resolveHashAlgs(undefined, input.hashAlgs);
  const params = input.params ?? DEFAULT_PASSPHRASE_KDF_PARAMS;

  const itemsData: PreparedPassphraseItemData[] = [];
  for (const item of input.items) {
    const plaintext = toBytes(item.content);
    // Every digest is bound into the in-ciphertext key commitment, so the
    // envelope commits to exactly the `hashes` map this record will carry.
    const hashes: Record<string, Uint8Array> = {};
    const hashesMap = new Map<string, Uint8Array>();
    for (const alg of hashAlgs) {
      const digest = hashContent(plaintext, alg);
      hashes[alg] = digest;
      hashesMap.set(alg, digest);
    }
    // The deterministic path draws salt (16 bytes) then nonce (24 bytes) from
    // the caller's rng and passes them; the secure path lets the crypto layer
    // draw them and reads them back off the returned envelope.
    const sealArgs = { plaintext, hashes, passphrase: input.passphrase, params };
    let sealed: PassphraseSealedPoeOutput;
    try {
      if (rng === undefined) {
        sealed = await passphraseSealedPoeSeal(sealArgs);
      } else {
        const salt = new Uint8Array(PASSPHRASE_SALT_BYTES);
        rng(salt);
        const nonce = new Uint8Array(PASSPHRASE_NONCE_BYTES);
        rng(nonce);
        sealed = await passphraseSealedPoeSealDeterministic({ ...sealArgs, salt, nonce });
      }
    } catch (error) {
      throw new SealPrepareError(
        'CRYPTO_FAILURE',
        error instanceof Error ? error.message : String(error),
      );
    }
    itemsData.push({
      itemId: bytesToHex(sha256(sealed.blob)),
      ciphertext: sealed.blob,
      hashes: hashesMap,
      salt: sealed.envelope.passphrase.salt,
      nonce: sealed.envelope.nonce,
      params: sealed.envelope.passphrase.params,
    });
  }

  return newPreparedPassphraseSeal(itemsData, fingerprintOf(toPassphraseDocument(itemsData)));
}

// =============================================================================
// Pure assembly seams
// =============================================================================

/** Lower one prepared passphrase item to the record `enc` shape. */
function buildPassphraseEnvelope(item: PreparedPassphraseItemData): EncryptionEnvelope {
  return {
    scheme: 1,
    aead: SEALED_POE_AEAD,
    nonce: cloneBytes(item.nonce),
    passphrase: {
      alg: PASSPHRASE_KDF_ARGON2ID,
      salt: cloneBytes(item.salt),
      params: { m: item.params.m, t: item.params.t, p: item.params.p },
    },
  };
}

/**
 * Assemble the Label 309 record from prepared passphrase material and the
 * uploaded storage URIs.
 *
 * `uris` must carry exactly one storage URI per prepared item, in item order.
 * `supersedes` is the 64-hex hash of the transaction this record replaces.
 *
 * Throws `SealPrepareError` with code `URI_COUNT_MISMATCH` on a wrong URI
 * count, `INVALID_URI` on a malformed storage URI, and `INVALID_SUPERSEDES`
 * on a malformed supersedes hash.
 */
export function passphraseSealedRecord(
  prepared: PreparedPassphraseSeal,
  uris: ReadonlyArray<string>,
  supersedes?: string,
): PoeRecord {
  const data = passphraseSealDataOf(prepared);
  if (uris.length !== data.itemsData.length) {
    throw new SealPrepareError(
      'URI_COUNT_MISMATCH',
      `expected ${data.itemsData.length} storage uri(s), one per item, got ${uris.length}`,
    );
  }
  validateAssembledUris(uris);
  const supersedesBytes = supersedes === undefined ? undefined : parseSupersedesHex(supersedes);
  const items = data.itemsData.map((item, index) => {
    const hashes: Record<string, Uint8Array<ArrayBuffer>> = {};
    for (const [alg, digest] of item.hashes) hashes[alg] = cloneBytes(digest);
    return {
      hashes,
      uris: [uris[index]!],
      enc: buildPassphraseEnvelope(item),
    };
  });
  return {
    v: 1,
    items,
    ...(supersedesBytes !== undefined ? { supersedes: supersedesBytes } : {}),
  };
}

/**
 * Canonical-bytes twin of `passphraseSealedRecord`: assemble and encode the
 * record, attaching a path-1 COSE_Sign1 first when a signer is supplied.
 */
export async function encodePassphraseSealedRecord(
  prepared: PreparedPassphraseSeal,
  uris: ReadonlyArray<string>,
  supersedes?: string,
  signer?: Signer,
): Promise<Uint8Array> {
  if (signer !== undefined) assertSigner(signer);
  const record = passphraseSealedRecord(prepared, uris, supersedes);
  return encodeRecord(record, signer);
}

// =============================================================================
// Quoting
// =============================================================================

/**
 * The byte counts a prepared passphrase seal is priced against.
 *
 * Unlike the recipient path (whose slot count feeds a size estimate), a
 * passphrase envelope is fixed-shape, so the record side is measured exactly:
 * assemble the record over fixed-width `ar://` URI placeholders — plus a
 * fixed-width path-1 signature placeholder when signed — and canonically encode
 * it. A real `ar://` URI and a real path-1 COSE_Sign1 are both fixed-width, so
 * the measured length is the exact published `record_bytes`. The canonical CBOR
 * encoder measures it, not the record encoder, which would refuse a record
 * whose signature is a placeholder.
 */
function passphraseQuoteInput(
  prepared: PreparedPassphraseSeal,
  signed: boolean,
  supersedes: string | undefined,
): QuoteInput {
  const data = passphraseSealDataOf(prepared);
  const placeholders = data.itemsData.map(() => arweaveUriPlaceholder());
  const base = passphraseSealedRecord(prepared, placeholders, supersedes);
  const record: PoeRecord = signed
    ? { ...base, sigs: [{ cose_sign1: new Uint8Array(COSE_SIGN1_PATH1_BYTES) }] }
    : base;
  return {
    recordBytes: encodeCanonicalCbor(record as unknown as CanonicalCborValue, {
      omitUndefined: true,
    }).length,
    recipientCount: 0,
    fileSizes: data.itemsData.map((item) => item.ciphertext.length),
  };
}

function passphraseTarget(prepared: PreparedPassphraseSeal): SubmitTarget {
  return {
    prepared,
    items: passphraseSealDataOf(prepared).itemsData,
    quoteInput: (signed, supersedes) => passphraseQuoteInput(prepared, signed, supersedes),
    encode: (uris, supersedes, signer) =>
      encodePassphraseSealedRecord(prepared, uris, supersedes, signer),
  };
}

/**
 * Price a prepared passphrase seal without uploading anything — the preview UIs
 * show before the user commits to storage. The returned quote may later be
 * passed to `submitPassphraseSealed` via `SubmitPassphraseSealedInput.quote`.
 */
export async function quotePreparedPassphraseSeal(
  transport: GatewayTransport,
  input: QuotePreparedPassphraseSealInput,
): Promise<QuoteResponse> {
  return quoteTarget(transport, passphraseTarget(input.prepared), input);
}

/**
 * Phase 2 of the passphrase path: submit a `PreparedPassphraseSeal`. Rejects
 * with `SubmitSealedError`, whose fields are what the retry passes back in.
 */
export async function submitPassphraseSealed(
  transport: GatewayTransport,
  input: SubmitPassphraseSealedInput,
): Promise<SealedSubmission> {
  return submitPrepared(transport, passphraseTarget(input.prepared), input);
}

/**
 * One-shot passphrase publish: `passphraseSealPrepare` followed by
 * `submitPassphraseSealed`.
 *
 * Rejects with `SubmitSealedError`; retry with the same input and the error
 * added, `publishPassphraseSealed({ ...input, retry: error })`, so nothing is
 * sealed, stored or published twice.
 */
export async function publishPassphraseSealed(
  transport: GatewayTransport,
  input: PublishPassphraseSealedInput,
): Promise<SealedSubmission> {
  const earlier = resumeFrom(
    input.retry,
    (prepared): prepared is PreparedPassphraseSeal => prepared instanceof PreparedPassphraseSeal,
  );
  let prepared: PreparedPassphraseSeal;
  if (earlier !== undefined) {
    prepared = earlier.prepared;
  } else {
    try {
      prepared = await passphraseSealPrepare({
        items: input.items,
        passphrase: input.passphrase,
        ...(input.hashAlgs !== undefined ? { hashAlgs: input.hashAlgs } : {}),
        ...(input.params !== undefined ? { params: input.params } : {}),
      });
    } catch (error) {
      throw new SubmitSealedError({ uploads: [], cause: error });
    }
  }
  return submitPassphraseSealed(transport, {
    prepared,
    ...earlier?.progress,
    ...(input.signer !== undefined ? { signer: input.signer } : {}),
    ...(input.maxUsdMicros !== undefined ? { maxUsdMicros: input.maxUsdMicros } : {}),
    ...(input.supersedes !== undefined ? { supersedes: input.supersedes } : {}),
    ...(input.chunkBytes !== undefined ? { chunkBytes: input.chunkBytes } : {}),
  });
}

// =============================================================================
// base64url (RFC 4648 §5, unpadded)
// =============================================================================

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const BASE64URL_CODES = new TextEncoder().encode(BASE64URL_ALPHABET);
const asciiDecoder = new TextDecoder();

/**
 * Unpadded base64url of a byte array.
 *
 * Runs over whole ciphertexts (a prepared item embeds its ciphertext in the
 * document that is fingerprinted and serialized), so it must cost O(1) heap
 * objects per input byte: the digits are written into one byte buffer and
 * turned into a string in a single step. Appending one character at a time
 * to a string builds a rope of one node per digit, which for a ciphertext of
 * tens of megabytes is gigabytes of heap and an out-of-memory abort before
 * the string is ever flattened.
 */
function base64urlEncode(bytes: Uint8Array): string {
  const fullTriples = Math.floor(bytes.length / 3);
  const rest = bytes.length - fullTriples * 3;
  const out = new Uint8Array(fullTriples * 4 + (rest === 0 ? 0 : rest + 1));
  let o = 0;
  let i = 0;
  for (; i < fullTriples * 3; i += 3) {
    const triple = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out[o++] = BASE64URL_CODES[(triple >> 18) & 0x3f]!;
    out[o++] = BASE64URL_CODES[(triple >> 12) & 0x3f]!;
    out[o++] = BASE64URL_CODES[(triple >> 6) & 0x3f]!;
    out[o++] = BASE64URL_CODES[triple & 0x3f]!;
  }
  if (rest === 1) {
    const triple = bytes[i]! << 16;
    out[o] = BASE64URL_CODES[(triple >> 18) & 0x3f]!;
    out[o + 1] = BASE64URL_CODES[(triple >> 12) & 0x3f]!;
  } else if (rest === 2) {
    const triple = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out[o] = BASE64URL_CODES[(triple >> 18) & 0x3f]!;
    out[o + 1] = BASE64URL_CODES[(triple >> 12) & 0x3f]!;
    out[o + 2] = BASE64URL_CODES[(triple >> 6) & 0x3f]!;
  }
  return asciiDecoder.decode(out);
}

function base64urlValue(code: number): number | undefined {
  if (code >= 65 && code <= 90) return code - 65; // A-Z
  if (code >= 97 && code <= 122) return code - 97 + 26; // a-z
  if (code >= 48 && code <= 57) return code - 48 + 52; // 0-9
  if (code === 45) return 62; // '-'
  if (code === 95) return 63; // '_'
  return undefined;
}

/**
 * Strict unpadded-base64url decode: rejects padding, characters outside the
 * alphabet, an impossible remainder length, and non-zero trailing bits (so
 * every byte string has exactly one accepted encoding).
 */
function base64urlDecode(text: string): Uint8Array | undefined {
  if (text.length % 4 === 1) return undefined;
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let outIndex = 0;
  for (let i = 0; i < text.length; i += 4) {
    const chunkLength = Math.min(4, text.length - i);
    let acc = 0;
    for (let j = 0; j < chunkLength; j++) {
      const value = base64urlValue(text.charCodeAt(i + j));
      if (value === undefined) return undefined;
      acc = (acc << 6) | value;
    }
    if (chunkLength === 4) {
      out[outIndex++] = (acc >> 16) & 0xff;
      out[outIndex++] = (acc >> 8) & 0xff;
      out[outIndex++] = acc & 0xff;
    } else if (chunkLength === 3) {
      // 18 significant bits carry 2 bytes; the low 2 bits must be 0.
      if ((acc & 0b11) !== 0) return undefined;
      out[outIndex++] = (acc >> 10) & 0xff;
      out[outIndex++] = (acc >> 2) & 0xff;
    } else {
      // 12 significant bits carry 1 byte; the low 4 bits must be 0.
      if ((acc & 0b1111) !== 0) return undefined;
      out[outIndex++] = (acc >> 4) & 0xff;
    }
  }
  return out.subarray(0, outIndex);
}

/** Whether `text` is exactly `length` lowercase-hex characters. */
function isLowercaseHex(text: string, length: number): boolean {
  if (text.length !== length) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const isDigit = code >= 48 && code <= 57;
    const isLowerHex = code >= 97 && code <= 102;
    if (!isDigit && !isLowerHex) return false;
  }
  return true;
}
