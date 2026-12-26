// The mutating `/poe/*` surface. The configured `baseUrl` carries the gateway
// version segment, so these methods append only the bare resource suffix:
//
//   POST /poe/quote           — lock a USD price for a publish
//   POST /poe/uploads         — multipart binary upload to a backend
//   POST /poe/publish         — single finalised record (JSON)
//   POST /poe/publish-batch   — 1..50 finalised records (JSON)
//
// Plus high-level helpers that compose the above into common flows:
//
//   uploadResumable({source})                      — one file of any size
//   publishContent({content, quoteId, signer?})    — hash-only
//   publishPrehashed({hashes, quoteId, signer?})   — caller already holds digest
//   publishMerkle({leaves, signer?})               — internal quote + uploads + publish
//   quotePreparedSeal / submitSealed / publishSealed — the sealed flow (`./sealed`)
//
// Which calls the client repeats on its own: `quote`, `uploads`, `publish` and
// `publishBatch` send exactly one request, because each of them spends or
// reserves something and only the caller can say whether doing it twice is
// safe (that is what `idempotencyKey` is for; the client never makes one up).
// The helpers repeat only the steps that cannot charge twice: a chunk, a
// status read, a session completion, and a single-file upload whose failure
// the gateway itself marked as passing.

import { postUploads, requestQuote, submitRecord, submitRecordBatch } from './poe-wire';
import { waitForPoe } from './poe-events';
import {
  publishContent as publishContentImpl,
  publishMerkle as publishMerkleImpl,
  publishPrehashed as publishPrehashedImpl,
} from './publish';
import {
  publishSealed as publishSealedImpl,
  publishPassphraseSealed as publishPassphraseSealedImpl,
  quotePreparedSeal as quotePreparedSealImpl,
  quotePreparedPassphraseSeal as quotePreparedPassphraseSealImpl,
  submitSealed as submitSealedImpl,
  submitPassphraseSealed as submitPassphraseSealedImpl,
  type PublishSealedInput,
  type PublishPassphraseSealedInput,
  type QuotePreparedSealInput,
  type QuotePreparedPassphraseSealInput,
  type SealedSubmission,
  type SubmitSealedInput,
  type SubmitPassphraseSealedInput,
} from './sealed';
import {
  abandonUploadSession as abandonUploadSessionImpl,
  uploadResumable as uploadResumableImpl,
} from './resumable-upload';
import type { GatewayTransport } from './transport';
import type {
  PoeStatusSnapshot,
  PoeWaitOptions,
  PublishBatchInput,
  PublishBatchResponse,
  PublishContentInput,
  PublishInput,
  PublishMerkleInput,
  PublishMerkleResponse,
  PublishPrehashedInput,
  PublishResponse,
  QuoteInput,
  QuoteResponse,
  UploadResumableInput,
  UploadResumableResult,
  UploadsInput,
  UploadsResponse,
} from './types';

export class PoeNamespace {
  readonly #transport: GatewayTransport;

  constructor(transport: GatewayTransport) {
    this.#transport = transport;
  }

  /**
   * Request an opaque price lock for an upcoming /publish call. The gateway
   * prices the described publish from the supplied byte counts, records the
   * lock, and returns a sealed price token: `quote_id`, the total `amount` in
   * `currency`, and an `expires_at`. The gateway's pricing internals are
   * deliberately NOT part of the response.
   *
   * `amount` is a decimal string; promote it to `BigInt` (or a decimal type)
   * at the application boundary if you need exact arithmetic.
   *
   * Pass the returned `quote_id` to `publish()` (or the high-level
   * `publishContent` / `publishPrehashed` helpers). The priced helpers —
   * `publishMerkle`, `submitSealed`, `publishSealed` — quote internally from
   * an exact record-size estimate instead of taking a `quote_id`.
   *
   * An answer without a usable `quote_id`, `amount`, `currency` or
   * `expires_at` rejects with `MalformedResponseError`.
   */
  async quote(input: QuoteInput): Promise<QuoteResponse> {
    return requestQuote(this.#transport, input);
  }

  /**
   * Upload 1..32 binary files to a storage backend and return the gateway's
   * answer as it is: one entry per file, each of one of three kinds.
   *
   * - `ok: true`: stored; the entry carries the `ar://` URI and content hash.
   * - `ok: false`: refused; the entry carries an error code and detail, so
   *   the caller can retry just the failed indices.
   * - `accepted: true`: taken, still being stored; the entry carries an
   *   `attempt_id` to follow until the attempt commits or is released.
   *
   * Billing: an upload is not free. Storage is charged when the bytes are
   * stored; the publish that references them charges the rest.
   *
   * On HTTP-level failure (auth, rate limit, malformed request) this throws
   * a typed `Label309HttpError` subclass; an answer that is not a list of
   * well-formed entries throws `MalformedResponseError`. Per-file outcomes
   * inside a 200 response are NOT thrown and nothing is repeated or followed
   * here: this is the raw call. `uploadResumable`, the sealed helpers and
   * `publishMerkle` are the ones that follow an accepted attempt to its end
   * and raise a refused file as `PartialUploadError`.
   */
  async uploads(input: UploadsInput): Promise<UploadsResponse> {
    return postUploads(this.#transport, input);
  }

  /**
   * Upload a single file of any size, choosing the ingress path by size, and
   * resolve its `ar://` URI.
   *
   * A file at or below `threshold` (default ~48 MiB) goes up in one multipart
   * request. A larger file is uploaded as a chunked, content-addressed
   * session: the helper streams the whole-file SHA-256 once (never buffering
   * a multi-GB file), creates a session, PUTs each chunk (several in
   * parallel), then completes. Either way an upload the gateway accepted but
   * has not finished storing is followed to its end.
   *
   * The chunk size is the server's authoritative `chunk_bytes` from the create
   * response, clamped to its `max_chunk_bytes` ceiling; the client's `chunkBytes`
   * is only a request. A create-time dedup hit returns the existing URI without
   * uploading.
   *
   * Failures that are expected to pass (a broken connection, a timeout, HTTP
   * 408, 429 and 5xx) are retried up to `maxRetries` times per step. When they
   * do not pass, a chunked upload rejects with a `ResumableUploadError` that
   * names the session, which stays on the gateway with every chunk it
   * received: call again with that `sessionId` and only the missing chunks
   * are sent. The session is discarded only when the caller cancels or the
   * gateway says that the session itself is over (it expired, it is unknown,
   * or its bytes did not match the digest it was created for).
   *
   * A request the gateway refuses for another reason (the key, its scope, the
   * balance, a reused idempotency key) is raised at once as its typed HTTP
   * error, e.g. `InsufficientFundsError`, and is no verdict on the session,
   * which stays as well. `sessionLeftBy(error)` names it for either kind of
   * error; after a top-up, call again with it and nothing is uploaded twice,
   * or hand it to `abandonUploadSession` when the upload will not be
   * continued.
   *
   * A caller that knows the SHA-256 of the source passes it as
   * `expectedSha256`: a source that changed since, or a session that was
   * created for other content, is then refused before anything is sent,
   * instead of being stored and charged.
   *
   * The `source` works in both runtimes: a `Blob`/`File` in the browser, a
   * `Uint8Array`, a filesystem path string, or a pre-adapted `ResumableSource`
   * on the server.
   */
  async uploadResumable(input: UploadResumableInput): Promise<UploadResumableResult> {
    return uploadResumableImpl(this.#transport, input);
  }

  /**
   * Abandon a chunked upload session (`DELETE /poe/uploads/sessions/{sid}`),
   * discarding the session and any not-yet-adopted staged bytes server-side.
   * Use it to discard an upload that will not be continued. Idempotent — a
   * session that was never created, already abandoned, or expired resolves
   * successfully (the gateway's 404/410 is treated as already-gone).
   */
  async abandonUploadSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    return abandonUploadSessionImpl(this.#transport, sessionId, signal);
  }

  /**
   * Submit a single finalised canonical-CBOR record to Cardano. Caller is
   * responsible for constructing the record bytes (use `publishContent` /
   * `submitSealed` / `publishMerkle` for the assisted flows) and for
   * acquiring a `quote_id` via `quote()` first.
   *
   * Returns 202 (`dedup_hit: false`) on freshly enqueued records, or 200
   * (`dedup_hit: true`) when the same record bytes were previously submitted
   * by this account. Dedup hits debit nothing.
   *
   * The request is sent once. If the answer is lost (a timeout, a dropped
   * connection) the record may or may not have been accepted; sending the
   * same record again is safe, because the gateway recognises the bytes.
   * A record the gateway reports as already failed for good rejects with
   * `PoeFailedError`; an answer without an `id` and a `status` rejects with
   * `MalformedResponseError`.
   */
  async publish(input: PublishInput): Promise<PublishResponse> {
    return submitRecord(this.#transport, input);
  }

  /**
   * Submit 1..50 finalised records as independent Cardano transactions.
   * Each entry carries its own `quote_id` — request quotes ahead of time
   * with one `quote()` call per record. Returns 200 with `results[]` —
   * successful entries land alongside failed ones; per-record errors do NOT
   * roll back the batch.
   */
  async publishBatch(input: PublishBatchInput): Promise<PublishBatchResponse> {
    return submitRecordBatch(this.#transport, input);
  }

  /**
   * Wait for a published record to reach a lifecycle milestone by following
   * the gateway's live status stream (`GET /poe/events/{poe_id}`,
   * Server-Sent Events). Pass the `id` a publish call returned.
   *
   * Resolves with the record's snapshot once `options.target` is reached:
   * `'submitted'` resolves as soon as the transaction is on the wire
   * (status `confirming`, or `confirmed` which implies it); `'confirmed'`
   * resolves at the confirmed status. A record that reaches the terminal
   * `failed` status rejects with `PoeFailedError` (the snapshot rides on the
   * error); an elapsed `timeoutMs` (30 minutes unless given) rejects with
   * `PoeWaitTimeoutError` carrying the last snapshot seen.
   *
   * The stream is followed resiliently: a dropped connection, or one that has
   * delivered nothing for 90 seconds, is replaced with backoff and resumes
   * from the last event id, so no status change is missed across a reconnect.
   * A failure that waiting cannot cure (a wrong URL, a certificate the
   * platform rejects) is raised at once where the platform lets the client
   * tell it apart. Statuses are normalized to the wire lifecycle (the raw
   * engine statuses `submitted` / `permanent_failure` surface as
   * `confirming` / `failed`).
   */
  async wait(poeId: string, options: PoeWaitOptions): Promise<PoeStatusSnapshot> {
    return waitForPoe(this.#transport, poeId, options);
  }

  /**
   * High-level hash-only publish: hash the supplied content, build a
   * single-item Label 309 record, optionally sign it with the caller-supplied
   * signer, and submit. No Arweave, no storage round-trip — anchors the
   * digest only.
   */
  async publishContent(input: PublishContentInput): Promise<PublishResponse> {
    return publishContentImpl(this.#transport, input);
  }

  /**
   * Hash-already-computed publish: caller already holds the digest(s) — e.g.
   * the CLI `--hash <hex>` mode, an air-gapped offline hashing flow, or any
   * pipeline that proxies digests from another tool. No client-side hashing.
   */
  async publishPrehashed(input: PublishPrehashedInput): Promise<PublishResponse> {
    return publishPrehashedImpl(this.#transport, input);
  }

  /**
   * Price a prepared seal without uploading anything — the preview a UI
   * shows before the user commits to storage. The returned quote may later
   * be passed to `submitSealed`, which then treats its amount as the most it
   * may spend.
   */
  async quotePreparedSeal(input: QuotePreparedSealInput): Promise<QuoteResponse> {
    return quotePreparedSealImpl(this.#transport, input);
  }

  /**
   * Phase 2 of the sealed flow: submit a `PreparedSeal` produced by
   * `sealPrepare` — internal exact-size quote, price-cap check, per-item
   * ciphertext uploads, quote refresh when an upload outlived the price
   * lock, price-cap check against what was charged, encode (optionally sign),
   * and publish.
   *
   * Rejects with `SubmitSealedError`, which holds what the failed call had
   * already produced: the prepared seal, the receipts of the finished
   * uploads, the session of an upload that was cut short, and the record
   * bytes once they existed. The retry is the same call with `uploads` (as
   * `uploaded`), `uploadSession` and `recordBytes` of the error added: nothing
   * is stored twice, and a record that was already assembled is published as
   * it is, so a publish that only lost its answer is not paid for twice.
   *
   * The error only helps a process that is still alive. `onUploaded` hands
   * out each receipt the moment its upload is final, so a caller can store
   * it before anything else happens and lose nothing if the process dies.
   * `onUploadSession` does the same for the session of an upload that travels
   * in chunks, so that a long one goes on from the chunks already stored.
   */
  async submitSealed(input: SubmitSealedInput): Promise<SealedSubmission> {
    return submitSealedImpl(this.#transport, input);
  }

  /**
   * One-shot sealed publish: encrypt every item to the recipient public keys
   * (age-style sealed envelope), then run the full `submitSealed` flow —
   * internal quote, uploads, publish.
   *
   * Sealing is randomized, so calling this again after a failure would seal
   * and store a second, different ciphertext. The retry is the same call with
   * the error added: `publishSealed({ ...input, retry: error })`. A flow that
   * must also survive a crash of the process persists the prepared seal first
   * (`sealPrepare` + `preparedSealToJson`) and then calls `submitSealed`.
   *
   * The sender SHOULD include their own public key in `recipients` to
   * retain decrypt access — the SDK does NOT inject the sender silently.
   */
  async publishSealed(input: PublishSealedInput): Promise<SealedSubmission> {
    return publishSealedImpl(this.#transport, input);
  }

  /**
   * Price a prepared passphrase seal without uploading anything — the
   * passphrase-path twin of `quotePreparedSeal`. The returned quote may later
   * be passed to `submitPassphraseSealed`, which then treats its amount as
   * the most it may spend.
   */
  async quotePreparedPassphraseSeal(
    input: QuotePreparedPassphraseSealInput,
  ): Promise<QuoteResponse> {
    return quotePreparedPassphraseSealImpl(this.#transport, input);
  }

  /**
   * Phase 2 of the passphrase-sealed flow: submit a `PreparedPassphraseSeal`
   * produced by `passphraseSealPrepare`. Same steps, same error and same
   * retry as `submitSealed`.
   */
  async submitPassphraseSealed(input: SubmitPassphraseSealedInput): Promise<SealedSubmission> {
    return submitPassphraseSealedImpl(this.#transport, input);
  }

  /**
   * One-shot passphrase-sealed publish: seal every item under the shared
   * passphrase (Argon2id-stretched content key, no per-recipient KEM slots),
   * then run the full `submitPassphraseSealed` flow — internal quote,
   * uploads, publish. Retry a failure as with `publishSealed`:
   * `publishPassphraseSealed({ ...input, retry: error })`.
   */
  async publishPassphraseSealed(input: PublishPassphraseSealedInput): Promise<SealedSubmission> {
    return publishPassphraseSealedImpl(this.#transport, input);
  }

  /**
   * Merkle batch publish: compute the RFC 9162 §2.1.1 root over N
   * caller-supplied 32-byte leaf hashes, upload the canonical leaves-list
   * CBOR to Arweave, bind the root + leaf_count into `merkle[0]` of an
   * on-chain record, optionally sign, and submit.
   *
   * Returns the on-chain id + tx hash + root + leaf count + the canonical
   * `ar://<tx>` URI of the leaves-list. Anyone with that URI can later
   * fetch the leaves-list, recompute the root, and prove inclusion of any
   * leaf via `merkleSha2256VerifyInclusion`.
   */
  async publishMerkle(input: PublishMerkleInput): Promise<PublishMerkleResponse> {
    return publishMerkleImpl(this.#transport, input);
  }
}
