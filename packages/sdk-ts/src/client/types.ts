// Wire-format fields stay snake_case so JSON round-trips without translation;
// SDK-introduced helper fields (Label309ClientConfig, etc.) use camelCase.
//
// Money on the wire: bigint USD micro-cents serialised as decimal strings
// (1 USD = 1,000,000 micros). The SDK accepts and returns strings — callers
// promote to `bigint` at the application boundary where they need arithmetic.

import type { ResumableSourceInput } from './resumable-source';

export type FetchImpl = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface Label309ClientConfig {
  /**
   * Bearer credential, forwarded verbatim as `Authorization: Bearer <apiKey>`.
   *
   * Treated as an OPAQUE token: the SDK never parses it or infers anything
   * from it, since each Label 309 gateway issues keys in its own format. The
   * one thing it must be is a value a request header can carry: visible ASCII
   * only. A key with a space, a line break or any other character throws
   * `InvalidClientConfigError` from the constructor, in a message that does
   * not contain the key. Omit for anonymous read-only usage.
   */
  readonly apiKey?: string;
  /**
   * Base URL of the Label 309 gateway, INCLUDING the API version segment —
   * e.g. `https://gateway.example.com/api/v1` (a proxied deployment may carry a
   * path prefix, e.g. `https://host/gw/api/v1`). REQUIRED — the client is
   * gateway-agnostic and has no default deployment. The SDK appends only the
   * bare resource suffix (`/records`, `/poe/quote`, …) to this value, so the
   * version lives entirely in your configuration: a future `/api/v2` gateway is
   * reached by configuring `…/api/v2`, with no SDK change. Used VERBATIM (a
   * single trailing slash is stripped). A missing or empty value throws
   * `InvalidClientConfigError` from the constructor.
   */
  readonly baseUrl: string;
  /** Optional custom fetch (defaults to `globalThis.fetch`). */
  readonly fetch?: FetchImpl;
  /**
   * Time limits, in milliseconds. Each request must finish, body included,
   * within its limit or it fails with `RequestTimeoutError`; the client keeps
   * the time itself, so the limits hold for any `fetch` passed above. Omitted
   * members keep their defaults. A value that is not a positive whole number
   * throws `InvalidClientConfigError` from the constructor.
   */
  readonly timeouts?: Partial<ClientTimeouts>;
}

/**
 * The two base time limits every request limit is derived from.
 *
 * | request                         | limit                                          |
 * | ------------------------------- | ---------------------------------------------- |
 * | any call not listed below       | `requestMs`                                    |
 * | one chunk of a chunked upload   | `requestMs` + 1 s per 64 KiB of the chunk      |
 * | a single-shot upload            | `uploadMs` + 1 s per 64 KiB of the files       |
 * | completing a chunked upload     | `uploadMs` + 1 s per 32 MiB of the whole file  |
 *
 * The status stream behind `poe.wait()` has no total limit; it is bounded by
 * the wait's own deadline and reconnects after 90 seconds of silence.
 */
export interface ClientTimeouts {
  /** Limit of an ordinary request. Default 60 000. */
  readonly requestMs: number;
  /**
   * Base limit of a request during which the gateway stores bytes before it
   * answers. Default 330 000.
   */
  readonly uploadMs: number;
}

// =============================================================================
// POST /poe/uploads — multipart binary upload to a storage backend
// =============================================================================
//
// The SDK presents the wire shape directly: caller passes a `target` enum and
// a list of byte blobs; the SDK assembles the multipart form. Up to 32 files
// per call. The response carries one outcome entry per file, of three kinds:
// stored (`{ok: true, uri, sha256, bytes}`), refused (`{ok: false, error}`),
// or accepted (`{accepted: true, attempt_id}`: the gateway took the bytes and
// is still storing them; `GET /poe/uploads/attempts/{attempt_id}` tells how it
// ended).
//
// A 200 can mix the kinds. `uploads()` returns them as they are; the helpers
// that need a URI follow an accepted attempt to its end and raise
// `PartialUploadError` for a refused file, so callers can retry only the
// refused indices without re-uploading the stored ones.
//
// Billing: an upload is not free. Storage is charged when the bytes are
// stored; the publish that references them charges the rest.

export type StorageTarget = 'arweave';

export interface UploadsInput {
  readonly target: StorageTarget;
  /** 1..32 file blobs. Position `i` lands on the response as `uploads[i]`. */
  readonly data: ReadonlyArray<Uint8Array>;
  readonly idempotencyKey?: string;
}

/** A file the gateway stored. */
export interface UploadSuccessEntry {
  readonly idx: number;
  readonly ok: true;
  readonly accepted?: never;
  readonly uri: string;
  readonly sha256: string;
  readonly bytes: number;
  /**
   * What storing the file cost, in micro-USD: `0` when it cost nothing.
   * Absent when the file matched bytes that were already stored.
   */
  readonly charged_usd_micros?: number;
}

/** A file the gateway refused; nothing was stored or charged for it. */
export interface UploadFailureEntry {
  readonly idx: number;
  readonly ok: false;
  readonly accepted?: never;
  readonly error: { readonly code: string; readonly detail: string };
}

/**
 * A file the gateway took and is still storing. Its outcome is read from
 * `GET /poe/uploads/attempts/{attempt_id}` (see {@link UploadAttemptStatus}).
 */
export interface UploadAcceptedEntry {
  readonly idx: number;
  readonly ok?: never;
  readonly accepted: true;
  readonly attempt_id: string;
}

export type UploadEntry = UploadSuccessEntry | UploadFailureEntry | UploadAcceptedEntry;

export interface UploadsResponse {
  readonly uploads: ReadonlyArray<UploadEntry>;
}

// =============================================================================
// Resumable / chunked upload session — /poe/uploads/sessions/*
// =============================================================================
//
// A file larger than a client threshold is uploaded as a content-addressed
// session: declare the whole-file SHA-256 and total size up front, PUT each
// fixed-size chunk (out of order / in parallel is allowed), then complete. The
// gateway assembles the chunks server-side and runs the SAME storage pipeline
// the single-shot multipart upload runs, so both paths converge on one `ar://`
// URI and one charge per logical file. `uploadResumable()` chooses between the
// two by file size.
//
// Chunk size is the SERVER's decision: the create response returns the
// authoritative `chunk_bytes` (the value it will accept) and a `max_chunk_bytes`
// ceiling, both of which the client honours.

/**
 * Body of `POST /poe/uploads/sessions`. `sha256` is the lowercase-hex
 * digest of the WHOLE file; `chunk_bytes` is the client's requested chunk size,
 * which the server clamps to `max_chunk_bytes` and echoes back authoritatively.
 */
export interface UploadSessionCreateRequest {
  readonly target: StorageTarget;
  readonly sha256: string;
  readonly total_bytes: number;
  readonly chunk_bytes: number;
  readonly content_type?: string;
}

/**
 * `201 Created` from session create. `chunk_bytes` is AUTHORITATIVE — the
 * client recomputes its chunk grid from this value, not from what it requested.
 */
export interface UploadSessionCreateResponse {
  readonly session_id: string;
  readonly chunk_bytes: number;
  readonly chunk_count: number;
  readonly received: ReadonlyArray<number>;
  readonly expires_at: string;
  readonly max_chunk_bytes: number;
}

/**
 * `200 OK` short-circuit returned by session create when the declared
 * `(account, backend, sha256)` already has a committed receipt: the existing
 * URI is returned and no bytes are uploaded.
 *
 * `charged_usd_micros` is a JSON number and is always `0` on this path (the
 * bytes were already stored, so nothing is charged).
 */
export interface UploadSessionDeduplicatedResponse {
  readonly deduplicated: true;
  readonly uri: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly charged_usd_micros: number;
}

/** `200 OK` from a chunk PUT — the running received-set after this chunk. */
export interface UploadSessionChunkResponse {
  readonly index: number;
  readonly received: ReadonlyArray<number>;
  readonly remaining: number;
  readonly complete: boolean;
}

export type UploadSessionState = 'open' | 'assembling' | 'completed' | 'failed' | 'expired';

/**
 * `GET /poe/uploads/sessions/{sid}` — the resume contract. A
 * reconnecting client reads `missing` and re-PUTs only those indices.
 */
export interface UploadSessionStatus {
  readonly session_id: string;
  readonly state: UploadSessionState;
  readonly sha256: string;
  readonly total_bytes: number;
  readonly chunk_bytes: number;
  readonly chunk_count: number;
  readonly received: ReadonlyArray<number>;
  readonly missing: ReadonlyArray<number>;
  readonly expires_at: string;
  readonly attempt_id: string | null;
  readonly uri: string | null;
}

/**
 * `POST /poe/uploads/sessions/{sid}/complete`. Either the terminal
 * committed/dedup outcome (`ok`), or `accepted` with an `attempt_id` to poll via
 * `GET /poe/uploads/attempts/{attempt_id}`.
 */
export interface UploadSessionCompletedResponse {
  readonly ok: true;
  readonly uri: string;
  readonly sha256: string;
  readonly bytes: number;
  /**
   * Storage USD (micro-USD) applied at completion, a JSON number: the number
   * `0` on a free-window or deduped-on-commit completion, the charge otherwise.
   */
  readonly charged_usd_micros: number;
}

export interface UploadSessionAcceptedResponse {
  readonly accepted: true;
  readonly attempt_id: string;
}

export type UploadSessionCompleteResponse =
  UploadSessionCompletedResponse | UploadSessionAcceptedResponse;

/**
 * `GET /poe/uploads/attempts/{attempt_id}` — the terminal poll target
 * shared with the single-shot path.
 *
 *   - `reserved`  — still in flight; keep polling.
 *   - `committed` — terminal success; carries `uri` and `charged_usd_micros`.
 *   - `released`  — terminal failure; carries `reason`.
 *
 * `attempt_id`, `sha256`, `bytes`, and `backend` are present in every state;
 * `uri` / `charged_usd_micros` appear only on `committed`, `reason` only on
 * `released`. `bytes` and `charged_usd_micros` are JSON numbers. Modelled as a
 * discriminated union on `state` so a consumer that narrows on `state` sees
 * exactly the fields that state carries.
 */
export type UploadAttemptState = 'reserved' | 'committed' | 'released';

export type UploadAttemptReleaseReason =
  | 'provider_rejected'
  | 'unrecoverable_staged_content_lost'
  | 'sends_exhausted'
  | 'closed_by_operator';

interface UploadAttemptCommon {
  readonly attempt_id: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly backend: string;
}

export interface UploadAttemptReserved extends UploadAttemptCommon {
  readonly state: 'reserved';
}

export interface UploadAttemptCommitted extends UploadAttemptCommon {
  readonly state: 'committed';
  readonly uri: string;
  readonly charged_usd_micros: number;
}

export interface UploadAttemptReleased extends UploadAttemptCommon {
  readonly state: 'released';
  /**
   * Why the attempt failed. Nothing was charged, whatever the reason:
   *
   *   - `provider_rejected`: the storage provider refused the upload;
   *   - `unrecoverable_staged_content_lost`: the gateway lost the bytes before
   *     the provider received them;
   *   - `sends_exhausted`: no send to the provider went through in all the
   *     tries an upload gets;
   *   - `closed_by_operator`: the operator of the gateway ended it.
   *
   * A gateway may name others, so treat the value as an open set.
   */
  readonly reason: UploadAttemptReleaseReason | (string & {});
}

export type UploadAttemptStatus =
  UploadAttemptReserved | UploadAttemptCommitted | UploadAttemptReleased;

// -----------------------------------------------------------------------------
// uploadResumable() — high-level threshold-gated single-file upload
// -----------------------------------------------------------------------------

/**
 * Per-chunk upload progress, passed to `UploadResumableInput.onProgress` after
 * each chunk is durably accepted by the gateway. `bytesSent` and `chunkIndex`
 * count only chunks uploaded in THIS invocation; on a resume that adopts already
 * stored chunks they advance from the missing set, not from zero, so a UI should
 * treat `bytesSent / totalBytes` as the fraction of the work this call performs.
 * The single-shot path reports one terminal 100% callback.
 */
export interface UploadProgress {
  /** Bytes durably accepted so far in this invocation. */
  readonly bytesSent: number;
  /** Declared total byte count of the file. */
  readonly totalBytes: number;
  /** Index of the chunk just accepted (0-based); `0` for the single-shot path. */
  readonly chunkIndex: number;
  /** Total number of chunks in the grid; `1` for the single-shot path. */
  readonly chunksTotal: number;
}

/**
 * Input to `uploadResumable()`. The `source` works in both runtimes: a
 * `Blob`/`File` in the browser, a `Uint8Array`, a filesystem path string, or a
 * pre-adapted `ResumableSource` on the server. The helper uploads at most one
 * file and returns its `ar://` URI.
 */
export interface UploadResumableInput {
  readonly target?: StorageTarget;
  /**
   * Bytes to upload: a browser `Blob`/`File` (sliced + streamed from disk), a
   * `Uint8Array`, a server filesystem path, or a `ResumableSource`.
   */
  readonly source: ResumableSourceInput;
  /**
   * Files at or below this size go up in one `POST /poe/uploads` request;
   * larger files use the session flow. Defaults to ~48 MiB so an upload clears
   * common CDN/proxy single-request body caps below 100 MB.
   */
  readonly threshold?: number;
  /**
   * Requested chunk size for the session. The server clamps it to its
   * `max_chunk_bytes` and the helper honours the returned authoritative value.
   * Defaults to ~48 MiB.
   */
  readonly chunkBytes?: number;
  /** Number of chunk PUTs in flight at once (default 4). */
  readonly parallelism?: number;
  /**
   * How many times a request of this upload is repeated after a transient
   * failure (a dropped connection, a timeout, HTTP 408/429/5xx, a storage
   * backend that reports itself momentarily unavailable). Default 4, with
   * pauses of 250 ms, 500 ms, 1 s and 2 s, never shorter than a `Retry-After`
   * the gateway sent. Applies to each chunk PUT, the session status read, the
   * completion, the attempt poll and the single-shot upload alike; creating a
   * session is never repeated.
   */
  readonly maxRetries?: number;
  /**
   * Sent as `Idempotency-Key` on the request that makes the gateway store the
   * bytes: the single-shot upload, or the session completion. The helper never
   * invents one: without it no such header is sent. Like every idempotency
   * key the client takes, it may contain visible ASCII characters only; any
   * other value is a `TypeError` before anything is sent.
   */
  readonly idempotencyKey?: string;
  /** MIME type recorded for the assembled data item. */
  readonly contentType?: string;
  /**
   * Resume an interrupted upload: pass the `sessionId` a failed call reported
   * (`ResumableUploadError.sessionId`, or `onSessionCreated`) and the helper
   * reads the session's status and uploads only the missing chunks. A request
   * the gateway refused without ending the session (a wrong key, an empty
   * balance, a reused idempotency key) leaves the session in place too and is
   * continued the same way. The source must be the one the session was created
   * for: a source of another size is refused with `SOURCE_MISMATCH` before
   * anything is sent.
   */
  readonly sessionId?: string;
  /**
   * The SHA-256 of the source as hex, for a caller that already knows it. A
   * mismatch is refused with `SOURCE_MISMATCH` before anything is sent.
   *
   * A new upload compares it with the bytes it is about to send, so a file
   * that changed since the caller hashed it is not stored and charged. A
   * resume compares it with the digest the session was created for, without
   * reading the source again. Left out, a new upload stores whatever the
   * source holds, and a resume can only compare sizes: a session of another
   * file of the same size is completed and charged.
   */
  readonly expectedSha256?: string;
  /** Abort signal forwarded to every underlying request. */
  readonly signal?: AbortSignal;
  /**
   * Invoked once the chunked session is created, BEFORE any chunk PUT, with the
   * server-issued `session_id`. Persist it immediately so a crash after create
   * but before this helper returns can still resume the upload with `sessionId`.
   * Not fired on the single-shot path (there is no session) or on a create-time
   * dedup hit. A returned promise is awaited first, so the id can be made
   * durable before a byte is sent. A throw or a rejection from here stops the
   * upload with `INTERRUPTED`; the session stays on the gateway and can be
   * resumed.
   */
  readonly onSessionCreated?: (sessionId: string) => void | Promise<void>;
  /**
   * Invoked after each chunk is durably accepted (and once at 100% on the
   * single-shot path), with cumulative progress for THIS invocation. A throw
   * from here stops the upload with `INTERRUPTED`; the session stays on the
   * gateway and can be resumed. Progress reflects only work done in this call:
   * a resume starts its count from the missing set, not from zero.
   */
  readonly onProgress?: (progress: UploadProgress) => void;
}

/** Result of `uploadResumable()` — the committed storage location. */
export interface UploadResumableResult {
  /** Canonical `ar://<tx>` URI of the stored content. */
  readonly uri: string;
  /** Whole-file SHA-256, lowercase hex. */
  readonly sha256: string;
  /** Stored byte count. */
  readonly bytes: number;
  /** `true` when the bytes were already stored (create-time or commit-time dedup). */
  readonly deduplicated: boolean;
  /**
   * What the gateway charged for storing the bytes, in micro-USD, when its
   * answer says: `0` for bytes that cost nothing this time. Absent when the
   * answer names no charge (an upload that matched stored bytes before it was
   * sent, a resumed session that had already finished).
   */
  readonly chargedUsdMicros?: number;
  /** Which ingress path carried the bytes. */
  readonly mode: 'single-shot' | 'chunked';
}

// =============================================================================
// POST /poe/quote — lock the price for an upcoming /publish call
// =============================================================================
//
// The gateway prices the described publish (from the supplied byte counts),
// records the price lock, and returns an OPAQUE quote: an id, the total
// `amount` in the gateway's `currency`, and an expiry. The quote is a sealed
// price token — the gateway's pricing internals are deliberately NOT part of
// the public response. `/publish` consumes the quote atomically by id and
// rejects expired / already-consumed quotes with `quote-expired` /
// `quote-already-consumed`.
//
// `amount` is a decimal string so callers can promote it to an exact bigint /
// decimal at the application boundary without floating-point loss.

export interface QuoteInput {
  /** Canonical-CBOR record length in bytes (header + items). */
  readonly recordBytes: number;
  /** Number of sealed-PoE recipients (each adds an envelope slot). */
  readonly recipientCount: number;
  /**
   * The size in bytes of each file the publish stores (empty for a hash-only
   * record). Storage is charged per file, and a gateway can store small files
   * free of charge, so several files need their own sizes for an exact price.
   */
  readonly fileSizes: ReadonlyArray<number>;
}

/**
 * The per-component cost split a gateway MAY attach to a quote. Each field is a
 * USD micro-cents decimal STRING (1 USD = 1,000,000 micros), parallel to
 * `QuoteResponse.usd_micros`. Present only when the gateway opts to surface its
 * breakdown; a gateway that keeps the quote fully opaque omits it.
 */
export interface QuoteBreakdown {
  /** Cardano transaction fee component, USD micro-cents (decimal string). */
  readonly network_usd_micros: string;
  /** Storage of the files, the operator's margin on it included, USD micro-cents (decimal string). */
  readonly storage_usd_micros: string;
  /** The operator's margin on the network component, USD micro-cents (decimal string). */
  readonly service_usd_micros: string;
}

/**
 * The price lock returned by `POST /poe/quote`. The core token is `quote_id`
 * (pass to `/publish`) plus `amount` / `currency` / `expires_at` to surface to
 * the user.
 *
 * The remaining fields are an OPTIONAL pricing breakdown a gateway MAY attach
 * (the CardanoWall dashboard reads them); a gateway that keeps the quote fully
 * opaque omits every one and the response still parses. They are additive and
 * MUST NOT be relied on as present.
 */
export interface QuoteResponse {
  /** Opaque id of the persisted price lock; pass to /publish. */
  readonly quote_id: string;
  /** Total locked price, as a decimal string (promote to bigint/decimal as needed). */
  readonly amount: string;
  /** Currency the `amount` is denominated in (e.g. ISO 4217 `USD`). */
  readonly currency: string;
  /** ISO8601 expiry timestamp after which the gateway rejects the quote. */
  readonly expires_at: string;
  /**
   * Total price as USD micro-cents (decimal string) — the same value `amount`
   * carries when the gateway prices in USD, exposed in the canonical micro-cents
   * unit. Optional.
   */
  readonly usd_micros?: string;
  /** Optional per-component cost split (see {@link QuoteBreakdown}). */
  readonly breakdown?: QuoteBreakdown;
  /** Markup fraction the gateway applied, as a JSON number (e.g. 0.15). Optional. */
  readonly margin_pct?: number;
  /**
   * How the margin was attributed (e.g. `account-override` vs an operator
   * default). Opaque string; optional.
   */
  readonly margin_source?: string;
  /** Age of the FX snapshot used to price the quote, in seconds. Optional. */
  readonly fx_age_seconds?: number;
}

// =============================================================================
// POST /poe/publish — finalised single-record submission (JSON only)
// =============================================================================
//
// `record` carries the canonical-CBOR record bytes — either as raw `Uint8Array`
// or as a lowercase hex string. The SDK hex-encodes `Uint8Array` for the wire.
// All `ar://` URIs in the record MUST be real Arweave tx-ids — placeholders
// are rejected by the server. Storage uploads happen separately via /uploads.
//
// `quoteId` is required: pass the `quote_id` returned by /poe/quote. The
// server consumes it atomically with the poe_record insert; expired or
// already-consumed quotes raise `quote-expired` / `quote-already-consumed`.

export interface PublishInput {
  readonly record: Uint8Array | string;
  /** UUID returned by POST /poe/quote. */
  readonly quoteId: string;
  readonly idempotencyKey?: string;
}

/**
 * Publish lifecycle status as carried by the publish responses and
 * `GET /poe/events/<id>`. The named members are the values the gateway emits
 * today; the `(string & {})` arm keeps the union forward-tolerant so a status a
 * newer gateway introduces still parses (and still autocompletes the known
 * members) instead of failing the type.
 */
export type PoeStatus =
  | 'submitting'
  | 'submitted'
  | 'confirming'
  | 'confirmed'
  | 'permanent_failure'
  | 'failed'
  | (string & {});

// =============================================================================
// GET /poe/events/{poe_id} — live status stream (poe.wait)
// =============================================================================
//
// The gateway streams a record's lifecycle over Server-Sent Events: an initial
// `state` event with the full projected snapshot, then one event per change
// carrying the same snapshot shape. `poe.wait()` follows the stream (with
// resume-on-reconnect) until a requested target or a terminal state is
// reached.

/**
 * Lifecycle milestone `poe.wait()` resolves at. `'submitted'` is satisfied
 * once the transaction is on the wire (status `confirming` — or `confirmed`,
 * which implies it); `'confirmed'` requires the confirmed status itself.
 */
export type PoeWaitTarget = 'submitted' | 'confirmed';

/**
 * A record's projected status snapshot as carried by the event stream. The
 * `status` is normalized to the wire lifecycle: the raw engine statuses
 * `submitted` / `permanent_failure` surface as `confirming` / `failed`.
 */
export interface PoeStatusSnapshot {
  /** Wire-format prefixed id (`poe_<26-char-crockford-base32>`). */
  readonly id: string;
  readonly status: PoeStatus;
  readonly tx_hash: string | null;
  readonly block_height: number | null;
  readonly block_time: string | null;
  readonly num_confirmations: number;
  readonly request_id: string | null;
}

export interface PoeWaitOptions {
  /** Milestone to resolve at (see {@link PoeWaitTarget}). */
  readonly target: PoeWaitTarget;
  /**
   * Overall deadline in milliseconds; 30 minutes when omitted. When it elapses
   * first the wait rejects with `PoeWaitTimeoutError` carrying the last
   * snapshot seen.
   */
  readonly timeoutMs?: number;
  /** Abort signal; aborting rejects the wait and closes the stream. */
  readonly signal?: AbortSignal;
}
export type ConformanceProfile = 'core' | 'signed' | 'sealed' | 'recipient-sealed';

export interface PoeItemResponse {
  readonly item_idx: number;
  readonly hashes: Record<string, string>;
  readonly uris?: ReadonlyArray<string>;
  readonly enc?: Record<string, unknown>;
}

export interface PublishResponse {
  /** Wire-format prefixed id (`poe_<26-char-crockford-base32>`) of the
   *  freshly-inserted `poe_record` row. Stable across the submit→confirm
   *  lifecycle; use it to subscribe to live status frames via
   *  `GET /poe/events/<id>`. */
  readonly id: string;
  readonly tx_hash: string | null;
  readonly status: PoeStatus;
  readonly items_count: number;
  readonly signed: boolean;
  readonly sealed: boolean;
  readonly items: ReadonlyArray<PoeItemResponse>;
  readonly conformance_profile: ConformanceProfile;
  /** Account balance after the debit, USD micro-cents (decimal string). */
  readonly balance_after_usd_micros: string;
  /**
   * `true` when the server returned 200 (dedup hit on the prior submission
   * of an identical record by this account) rather than 202 (freshly
   * enqueued).
   */
  readonly dedup_hit: boolean;
}

// =============================================================================
// POST /poe/publish-batch — 1..50 finalised records as independent txs
// =============================================================================
//
// Partial-success: per-record errors land in `results[]` without rolling back
// the batch — successful records still publish. The aggregate
// `balance_after_usd_micros` reflects only the entries that actually queued.

export interface PublishBatchEntry {
  readonly record: Uint8Array | string;
  /** UUID returned by POST /poe/quote, scoped to this record. */
  readonly quoteId: string;
}

export interface PublishBatchInput {
  readonly records: ReadonlyArray<PublishBatchEntry>;
  readonly idempotencyKey?: string;
}

export interface PublishBatchSuccessEntry {
  readonly record_idx: number;
  readonly id: string;
  readonly tx_hash: string | null;
  readonly status: PoeStatus;
  readonly items_count: number;
  readonly signed: boolean;
  readonly sealed: boolean;
  readonly items: ReadonlyArray<PoeItemResponse>;
  readonly conformance_profile: ConformanceProfile;
}

// A per-record failure entry inside the 200 `results[]` payload. Same
// lowercase-kebab `code` + `detail` shape as the top-level RFC 7807 envelope —
// but only the body-level fields, since the entry is already nested inside a
// 200 response (no per-row `type`/`status`/`trace_id`).
export interface PublishBatchFailureError {
  readonly code: string;
  readonly detail: string;
  readonly errors?: ReadonlyArray<{
    readonly field: string;
    readonly code: string;
    readonly detail: string;
  }>;
  readonly extensions?: Record<string, unknown>;
}

export interface PublishBatchFailureEntry {
  readonly record_idx: number;
  readonly error: PublishBatchFailureError;
}

export type PublishBatchResultEntry = PublishBatchSuccessEntry | PublishBatchFailureEntry;

export interface PublishBatchResponse {
  readonly results: ReadonlyArray<PublishBatchResultEntry>;
  /** Aggregate balance after every successful debit in the batch. */
  readonly balance_after_usd_micros: string;
}

// =============================================================================
// GET /records/{tx_hash} — single record resource (Stripe-style)
// =============================================================================
//
// `RecordResource` is also the per-row shape projected into `data[]` of
// `GET /records`. snake_case wire field names, owner-only `account_id`
// omitted for anonymous + cross-account callers.
//
// `status` carries the chain-derived lifecycle ('confirming' / 'confirmed')
// on anchored rows for all viewers; owner-only un-anchored rows surface
// 'submitting' / 'failed'. The field is `null` only as defense-in-depth for
// the impossible un-anchored-leaked-to-non-owner case.
//
// A record its owner published through this gateway is listed from the moment
// it is accepted, before a transaction carries it: until then `tx_hash` is
// `null` and the row is told apart by its `id`.

export type RecordStatus = 'submitting' | 'confirming' | 'confirmed' | 'failed';

export type RecordScheme = 0 | 1 | 2;

export interface RecordResource {
  /** The anchoring transaction; `null` while the record has not been submitted in one. */
  readonly tx_hash: string | null;
  readonly status: RecordStatus | null;
  readonly block_height: number | null;
  readonly block_time: string | null;
  readonly num_confirmations: number;
  readonly scheme: RecordScheme;
  readonly item_count: number;
  readonly signer_ed25519: string | null;
  readonly metadata_cbor_base64: string;
  /** Owner-only — present iff the caller authenticated as the row's owner. */
  readonly account_id?: string;
  /**
   * Owner-only: the gateway's id of the publish (`poe_…`), the same id
   * `poe.publish` returned and `poe.wait` follows.
   */
  readonly id?: string;
  /** The conformance profile the gateway classified the record under, when it reports one. */
  readonly conformance_profile?: ConformanceProfile;
}

// =============================================================================
// GET /records — paginated record list (client.records.list)
// =============================================================================
//
// The feed is the same for every caller: the gateway does not know who a
// sealed record is addressed to. The optional filters narrow the page by what
// is public about a record (its scheme, its signer, where it sits on chain);
// finding the sealed records one can open is done on the client, by trying
// one's own keys on each. Each page entry is the same `RecordResource`
// projection `records.get` returns.

/**
 * Filters shared by `records.list` and `records.count`. All are optional here;
 * `records.count` additionally requires `signer`.
 */
export interface RecordsFilter {
  /** 64 lowercase-hex characters (a 32-byte Ed25519 publisher key). */
  readonly signer?: string;
  /** Narrow to a single record scheme: 0 (open), 1 (sealed), or 2 (passphrase). */
  readonly scheme?: RecordScheme;
  /**
   * When `true`, narrow to sealed records (scheme != 0), whoever they are
   * addressed to.
   */
  readonly sealed?: boolean;
  /** Inclusive lower bound on block height. */
  readonly fromBlock?: number;
  /** Inclusive upper bound on block height. */
  readonly toBlock?: number;
  /** Inclusive lower bound on block time (ISO8601). */
  readonly fromTime?: string;
  /** Inclusive upper bound on block time (ISO8601). */
  readonly toTime?: string;
}

export interface RecordsListInput extends RecordsFilter {
  /** Opaque pagination cursor — pass back the `next_cursor` from a prior page. */
  readonly cursor?: string | null;
  /** Page size (the gateway may clamp). */
  readonly limit?: number;
}

export interface RecordsListResponse {
  readonly object: 'list';
  readonly data: ReadonlyArray<RecordResource>;
  readonly has_more: boolean;
  readonly next_cursor: string | null;
  readonly url: string;
  /**
   * The chain tip block height observed when this page was served, used to
   * compute confirmation depth during a sealed-record sync.
   *
   * Optional: a gateway that reports it (JSON key `tip_block_height`) populates
   * confirmation data directly; otherwise the SDK derives it from the page rows
   * as `max(block_height + num_confirmations - 1)`, falling back to `null` for
   * an empty page or rows without a block height.
   */
  readonly tip_block_height?: number | null;
}

// =============================================================================
// GET /records/count — exact count of records matching a filter
// =============================================================================
//
// The counting counterpart to `GET /records`: the paginated feed never carries
// a total, so a caller that needs the cardinality of a filter (a profile's proof
// count, an explorer facet) asks here. It accepts the same narrowing grammar as
// `list`, but `signer` is REQUIRED — a count's cost is the size of the matching
// set, which only a signer scope bounds, so the gateway rejects a signer-less
// count with 422. The count is over the public anchored set only and carries no
// owner-only projection.

export interface RecordsCountInput extends RecordsFilter {
  /**
   * 64 lowercase-hex characters (a 32-byte Ed25519 publisher key). REQUIRED:
   * the gateway 422s a count without a signer, since a signer is the only filter
   * that bounds the count's cost.
   */
  readonly signer: string;
}

export interface RecordsCountResponse {
  readonly object: 'count';
  /** The exact number of records matching the filter. */
  readonly count: number;
  /** The canonical resource path the count was served from. */
  readonly url: string;
}

// =============================================================================
// GET /account/balance
// =============================================================================

/**
 * The caller's current prepaid USD balance.
 *
 * `balanceUsdMicros` is the gateway's `balance_usd_micros` wire field — the
 * balance in USD micro-cents, carried as a decimal STRING (never a JS number)
 * so the bigint value survives JSON without precision loss. An account with no
 * ledger activity yet reads `"0"`.
 */
export interface AccountBalance {
  readonly balanceUsdMicros: string;
}

// =============================================================================
// High-level publish helpers (publishContent / publishPrehashed / publishMerkle)
// =============================================================================
//
// The low-level uploads / publish methods are honest but verbose. The helpers
// below collapse the common flows into a single call:
//
//   - publishContent({content, quoteId, signer?})    — hash-only
//   - publishPrehashed({hashes, quoteId, signer?})   — caller already holds digest
//   - publishMerkle({leaves, signer?})               — Merkle batch root
//
// The hash-only helpers take a `quoteId` obtained from a prior call to POST
// /poe/quote. `publishMerkle` quotes internally (its record size is knowable
// only after the leaves-list is encoded); the sealed flow lives in `./sealed`.
//
// Signer architecture (see `off-host-sign.ts` privacy contract): the SDK does
// NOT carry identity keys. Callers pass a `Signer` that owns the Ed25519
// private key (in-memory, KMS, HSM, air-gapped, …). The SDK only ever touches
// the 32-byte public key and the 64-byte signature — both public data.

/**
 * Pluggable Ed25519 signer for the high-level publish helpers. The SDK does
 * NOT hold identity keys (see the privacy contract in `off-host-sign.ts`); the
 * caller owns the key material and decides how to expose signing — in-memory
 * `@noble/ed25519`,
 * AWS KMS, GCP HSM, YubiHSM, an air-gapped offline signer, or a CIP-30
 * wallet wrapper.
 *
 * `signerPubkey` MUST be the 32-byte raw Ed25519 public key.
 *
 * `sign(sigStructureBytes)` receives the canonical-CBOR
 * `[ "Signature1", protected_bytes, h'' /* empty external_aad *\/, to_sign ]`
 * bytes and MUST return a 64-byte raw Ed25519 signature (NOT a DER-encoded
 * one). This is byte-identical to the input accepted by AWS KMS `Sign` for
 * Ed25519 keys.
 */
export interface Signer {
  readonly signerPubkey: Uint8Array;
  sign(sigStructureBytes: Uint8Array): Promise<Uint8Array>;
}

export type SupportedHashAlg = 'sha2-256' | 'blake2b-256';

export interface PublishContentInput {
  /** Content bytes to anchor. Strings are UTF-8 encoded before hashing. */
  readonly content: Uint8Array | string;
  /** UUID returned by POST /poe/quote. */
  readonly quoteId: string;
  /**
   * Primary hash algorithm registered in the Label 309 hash registry. Unioned
   * with `hashAlgs` (dedup, first-seen order); defaults to `sha2-256`.
   */
  readonly hashAlg?: SupportedHashAlg;
  /**
   * Additional co-hash algorithms bound alongside `hashAlg`. Each contributes
   * one more `hashes` entry over the same content, so a verifier can check the
   * claim under any supported digest. Unioned with `hashAlg` (dedup); an empty
   * list plus no `hashAlg` defaults to a single `sha2-256` entry.
   */
  readonly hashAlgs?: readonly SupportedHashAlg[];
  /**
   * Off-chain content-discovery URIs to attach to the item (the public
   * `{ar://, ipfs://}` fetch set). Validated against the same strict grammar
   * the canonical record validator enforces.
   */
  readonly uris?: readonly string[];
  /** The 64-hex transaction hash of the record this one supersedes. */
  readonly supersedes?: string;
  /** Optional signer — when omitted the record publishes unsigned (profile=core). */
  readonly signer?: Signer;
  readonly idempotencyKey?: string;
}

/**
 * Hash-already-computed variant. Use when the caller already holds the
 * content digest (`sha2-256` and/or `blake2b-256`) — e.g. the CLI's `--hash`
 * mode, an air-gapped offline hashing flow, or a system that proxies digests
 * from another tool. The SDK does not re-hash; it constructs a single-item
 * record with the supplied digests in `items[0].hashes` and (optionally)
 * signs.
 */
export interface PublishPrehashedInput {
  readonly hashes: Partial<Record<SupportedHashAlg, string>>;
  /** UUID returned by POST /poe/quote. */
  readonly quoteId: string;
  /**
   * Off-chain content-discovery URIs to attach to the item (the public
   * `{ar://, ipfs://}` fetch set). Validated against the same strict grammar
   * the canonical record validator enforces.
   */
  readonly uris?: readonly string[];
  /** The 64-hex transaction hash of the record this one supersedes. */
  readonly supersedes?: string;
  readonly signer?: Signer;
  readonly idempotencyKey?: string;
}

export interface PublishMerkleInput {
  /**
   * Leaf hashes — either raw 32-byte Uint8Array digests or hex-encoded
   * strings (64 chars, case-insensitive). Tree size is `leaves.length`.
   */
  readonly leaves: ReadonlyArray<Uint8Array | string>;
  /**
   * Leaf-hash algorithm. Only `'sha2-256'` is supported in v1 because the
   * single registered tree algorithm is `rfc9162-sha256` (SHA-256 underlying).
   */
  readonly hashAlg?: 'sha2-256';
  /**
   * The advisory `leaf_alg` written into the uploaded leaves-list, naming how
   * the leaves were computed (e.g. `sha2-256`). Omit when the leaves carry no
   * such claim (pass-through digests computed elsewhere).
   */
  readonly leafAlg?: string;
  /** The 64-hex transaction hash of the record this batch supersedes. */
  readonly supersedes?: string;
  readonly signer?: Signer;
  /**
   * Refuse to publish when the quoted price exceeds this many USD micro-cents
   * (1 USD = 1,000,000), given as a `bigint` or a decimal string. Enforced
   * against the internal quote and again against any refreshed quote.
   */
  readonly maxUsdMicros?: bigint | string;
  /**
   * Requested chunk size for the resumable-session path taken when the
   * leaves-list blob exceeds the single-shot threshold. The server clamps the
   * value to its `max_chunk_bytes` ceiling and its echo is authoritative;
   * smaller blobs upload single-shot and ignore this.
   */
  readonly chunkBytes?: number;
}

export interface PublishMerkleResponse {
  readonly id: string;
  readonly tx_hash: string | null;
  readonly status: PoeStatus;
  readonly root: string;
  readonly leaf_count: number;
  readonly ar_uri: string;
  /**
   * The exact canonical-CBOR record bytes that were published — archive them
   * (e.g. as `record_hex` in a receipt).
   */
  readonly recordBytes: Uint8Array;
  /** Account balance after the debit, USD micro-cents (decimal string). */
  readonly balance_after_usd_micros: string;
}
