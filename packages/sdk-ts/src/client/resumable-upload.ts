// Upload driver: one file in, one `ar://` URI out.
//
// A file at or below `threshold` goes up in a single multipart request. A
// larger file is uploaded as a content-addressed session: the driver hashes the
// whole file once (streaming, so a multi-GB file is never buffered), creates a
// session, PUTs each fixed-size chunk (several in parallel), then completes it.
// Either path can end with the gateway still storing the bytes (`accepted`), in
// which case the same poll of the attempt endpoint resolves the outcome.
//
// The chunk size is the server's call: the create response returns the
// authoritative `chunk_bytes` and a `max_chunk_bytes` ceiling, and the driver
// recomputes its grid from those rather than from what it requested. So a
// deployment behind a stricter proxy cap is honoured without an SDK release.
//
// Failure handling follows one rule: a session is deleted only when it cannot
// be useful any more (the caller cancelled, or the gateway said that the
// session itself is over). Any other failure leaves the session where it is, so
// the bytes already stored are not sent a second time. That includes a request
// the gateway refused for a reason of its own (a wrong key, an empty balance, a
// reused idempotency key): once that is put right, the same session finishes
// the job.

import { sha256, sha256Stream } from '@cardanowall/crypto-core/hash';
import { isArweaveTxUri } from '@cardanowall/poe-standard';

import { bytesToHex } from '../hex';
import { Label309HttpError } from './http-error';
import { PartialUploadError } from './partial-upload-error';
import { filePart, postSingleUpload } from './poe-wire';
import { toResumableSource, type ResumableSource } from './resumable-source';
import {
  DEFAULT_MAX_RETRIES,
  assertIdempotencyKey,
  chunkPutTimeoutMs,
  completeTimeoutMs,
  isTransient,
  sleep,
  withRetries,
  type GatewayReply,
  type GatewayTransport,
} from './transport';
import type {
  StorageTarget,
  UploadAttemptCommitted,
  UploadAttemptStatus,
  UploadResumableInput,
  UploadResumableResult,
  UploadSessionCompleteResponse,
  UploadSessionDeduplicatedResponse,
} from './types';

// ~48 MiB. Sits comfortably under a 100 MB CDN body cap AND under stricter
// nginx/proxy defaults below it, so a single chunk PUT clears the smallest
// common single-request ceiling. Both the switch-to-chunked threshold and the
// requested chunk size default here; the server's max_chunk_bytes always wins.
export const DEFAULT_RESUMABLE_THRESHOLD_BYTES = 50_331_648;
export const DEFAULT_RESUMABLE_CHUNK_BYTES = 50_331_648;
const DEFAULT_PARALLELISM = 4;
const DEFAULT_CONTENT_TYPE = 'application/octet-stream';
const DEFAULT_TARGET: StorageTarget = 'arweave';
const ATTEMPT_POLL_INTERVAL_MS = 1000;
const ATTEMPT_POLL_MAX_ATTEMPTS = 600;

const SESSIONS_PATH = '/poe/uploads/sessions';

function sessionPath(sessionId: string): string {
  return `${SESSIONS_PATH}/${encodeURIComponent(sessionId)}`;
}

/**
 * Why an upload stopped.
 *
 *   - `INTERRUPTED`: stopped before the end for a reason that says nothing
 *     against the session (retries ran out on a chunk, a status read, a
 *     completion or an attempt poll, the source could not be read, a caller
 *     callback threw). The `cause` says which. Resume with `sessionId`.
 *   - `INVALID_RECEIPT`: the gateway says the file is stored, but names other
 *     content, another length or no address of the storage it was sent to.
 *     The file may be stored and charged; what the answer names is not it.
 *   - `SOURCE_MISMATCH`: the source is not the file the caller named with
 *     `expectedSha256`, or the session of a resume was created for another file
 *     (another size, or another digest than `expectedSha256`). Nothing was sent.
 *   - `SESSION_FAILED`: the session a resume named has failed or expired on
 *     the gateway.
 *   - `ATTEMPT_FAILED`: the gateway took the bytes but could not store them.
 *   - `ATTEMPT_POLL_TIMEOUT`: the gateway was still storing the bytes when the
 *     driver stopped asking.
 *   - `ABORTED`: the caller's signal fired without an `Error` as its reason.
 */
export type ResumableUploadErrorCode =
  | 'INTERRUPTED'
  | 'INVALID_RECEIPT'
  | 'SOURCE_MISMATCH'
  | 'SESSION_FAILED'
  | 'ATTEMPT_FAILED'
  | 'ATTEMPT_POLL_TIMEOUT'
  | 'ABORTED';

export class ResumableUploadError extends Error {
  readonly code: ResumableUploadErrorCode;
  /**
   * The upload session this failure left on the gateway. When set, calling
   * `uploadResumable` again with it sends only what is still missing.
   */
  readonly sessionId: string | undefined;
  /** The storage attempt the gateway opened for the bytes, when it got that far. */
  readonly attemptId: string | undefined;

  constructor(
    code: ResumableUploadErrorCode,
    message: string,
    details: {
      readonly sessionId?: string | undefined;
      readonly attemptId?: string | undefined;
      readonly cause?: unknown;
    } = {},
  ) {
    super(message, 'cause' in details ? { cause: details.cause } : undefined);
    this.name = 'ResumableUploadError';
    this.code = code;
    this.sessionId = details.sessionId;
    this.attemptId = details.attemptId;
  }
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** What a cancelled upload rejects with: the caller's own reason when it is an error. */
function cancellation(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  return reason instanceof Error ? reason : new ResumableUploadError('ABORTED', 'upload aborted');
}

/** An HTTP verdict the gateway will repeat however often the same request is sent. */
function isDefinitiveRefusal(error: unknown): error is Label309HttpError {
  return error instanceof Label309HttpError && !isTransient(error);
}

// The problem codes with which a gateway says that a session is over: its
// bytes did not match the digest it was created for, the storage provider will
// not have them, it expired, or it is not there. Any other refusal is about the request that was sent (the key, the
// balance, a reused idempotency key, a malformed chunk) and leaves the session
// as it was. The HTTP status cannot tell the two apart: a 409 is a reused
// idempotency key as well as a chunk that conflicts.
const SESSION_OVER_CODES: ReadonlySet<string> = new Set([
  'sha256-mismatch',
  'storage-rejected',
  'session-expired',
  'not-found',
]);

function saysSessionIsOver(error: Label309HttpError): boolean {
  return SESSION_OVER_CODES.has(error.code);
}

// A refusal that leaves the session reaches the caller as the typed HTTP error
// the gateway's answer maps to, untouched, so the session it leaves behind is
// remembered beside the error instead of on it.
const sessionsLeftByRefusals = new WeakMap<object, string>();

/**
 * The upload session a failed `uploadResumable` left on the gateway, if it left
 * one. Pass it back as `sessionId` to send only what is still missing, or to
 * `abandonUploadSession` when the upload will not be continued.
 *
 * A `ResumableUploadError` names the session itself; a typed HTTP error (the
 * gateway refused a request but not the session) is answered from here.
 */
export function sessionLeftBy(error: unknown): string | undefined {
  if (error instanceof ResumableUploadError) return error.sessionId;
  return typeof error === 'object' && error !== null
    ? sessionsLeftByRefusals.get(error)
    : undefined;
}

interface RetryPolicy {
  readonly maxRetries: number;
  readonly signal: AbortSignal | undefined;
}

// Standards-only base64 (RFC 4648) over raw bytes, used for the per-chunk
// `Digest: sha-256=<base64>` header. A hand-rolled encoder keeps the driver free
// of any runtime-specific path (`btoa` is DOM-only, `Buffer` is Node-only).
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function bytesToBase64(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64_ALPHABET[(n >> 18) & 63]! +
      B64_ALPHABET[(n >> 12) & 63]! +
      B64_ALPHABET[(n >> 6) & 63]! +
      B64_ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += B64_ALPHABET[(n >> 18) & 63]! + B64_ALPHABET[(n >> 12) & 63]! + '==';
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      B64_ALPHABET[(n >> 18) & 63]! +
      B64_ALPHABET[(n >> 12) & 63]! +
      B64_ALPHABET[(n >> 6) & 63]! +
      '=';
  }
  return out;
}

// ---------------------------------------------------------------------------
// Wire calls of the session and attempt endpoints. Each checks the members the
// driver goes on to read, so a body that is not a real answer stops the upload
// here instead of steering it with `undefined`.
// ---------------------------------------------------------------------------

// A chunk is read into memory before it is sent, and the chunks still missing
// are listed before the first one is. What the gateway answers decides both, so
// both have a ceiling far above any real session.
const MAX_CHUNK_BYTES = 1_073_741_824;
const MAX_CHUNK_COUNT = 1_000_000;

/** The chunks the gateway cut the file into. */
interface ChunkGrid {
  readonly chunkBytes: number;
  readonly chunkCount: number;
  readonly totalBytes: number;
}

function isSameGrid(a: ChunkGrid, b: ChunkGrid): boolean {
  const { chunkBytes: chunk, totalBytes: total } = a;
  const { chunkBytes: otherChunk, totalBytes: otherTotal } = b;
  return chunk === otherChunk && total === otherTotal;
}

/** The chunks of a session: how the file is cut, and which are still to be sent. */
interface SessionChunks {
  readonly grid: ChunkGrid;
  readonly missing: ReadonlyArray<number>;
}

/** The chunk indices in an answer: each inside the grid, and none twice. */
function chunkIndices(reply: GatewayReply, values: unknown[], chunkCount: number): Set<number> {
  const indices = new Set<number>();
  for (const value of values) {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
      throw reply.malformed();
    }
    if (value >= chunkCount || indices.has(value)) throw reply.malformed();
    indices.add(value);
  }
  return indices;
}

/**
 * The chunks an answer describes, refused as malformed when they cannot be
 * those of a file of `totalBytes`: chunks read off an impossible grid would
 * carry bytes from the wrong offsets, or none.
 *
 * The server's `missing` list is the source of truth for what is still to be
 * sent, `received` only a progress signal. An answer that leaves `missing` out
 * (a new session, or a gateway that does not report it) falls back to the gap
 * derived from `received`.
 *
 * `as` is the grid the session had before: a session keeps the one it was
 * created with, so an answer with another is not about this session.
 */
function sessionChunks(
  reply: GatewayReply,
  answer: Record<string, unknown>,
  totalBytes: number,
  as?: ChunkGrid,
): SessionChunks {
  const chunkBytes = reply.count(answer, 'chunk_bytes');
  const chunkCount = reply.count(answer, 'chunk_count');
  if (
    chunkBytes === 0 ||
    chunkBytes > MAX_CHUNK_BYTES ||
    chunkCount > MAX_CHUNK_COUNT ||
    Math.ceil(totalBytes / chunkBytes) !== chunkCount
  ) {
    throw reply.malformed();
  }
  const grid: ChunkGrid = { chunkBytes, chunkCount, totalBytes };
  if (as !== undefined && !isSameGrid(as, grid)) throw reply.malformed();
  const received = chunkIndices(reply, reply.array(answer, 'received'), chunkCount);
  let missing: number[];
  if (answer['missing'] !== undefined) {
    missing = [...chunkIndices(reply, reply.array(answer, 'missing'), chunkCount)];
  } else {
    missing = [];
    for (let i = 0; i < chunkCount; i++) if (!received.has(i)) missing.push(i);
  }
  return { grid, missing };
}

/** What the driver sent, or a session was created for. */
interface Sent {
  readonly sha256: string;
  readonly bytes: number;
}

/** Whether two hex digests are the same one, in whatever letter case. */
function isSameDigest(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** What a request for a new session came to. */
type Created =
  /** The gateway holds these bytes already: this is their receipt. */
  | { readonly stored: UploadSessionDeduplicatedResponse }
  /** A session is open. Its chunks are read once the caller knows its id. */
  | { readonly sessionId: string; readonly chunks: () => SessionChunks };

/** A session as its status describes it. */
interface SessionState {
  readonly state: string;
  readonly sha256: string;
  readonly totalBytes: number;
  /** Where the file is stored, once the session is completed. */
  readonly uri: string | undefined;
  /** `as` is what the driver knows of the session already; see `sessionChunks`. */
  readonly chunks: (as?: { readonly sent: Sent; readonly grid: ChunkGrid }) => SessionChunks;
}

async function createSession(
  transport: GatewayTransport,
  body: {
    target: StorageTarget;
    sha256: string;
    total_bytes: number;
    chunk_bytes: number;
    content_type: string;
  },
  signal: AbortSignal | undefined,
): Promise<Created> {
  // Never repeated: a second create could open a second session for the same
  // bytes, and nothing has been sent yet that a retry would save.
  const reply = await transport.request({
    method: 'POST',
    path: SESSIONS_PATH,
    json: body,
    signal,
  });
  const answer = reply.object();
  // The bytes are already stored for this account: the answer is the receipt.
  if (answer['deduplicated'] === true) {
    reply.string(answer, 'uri');
    reply.string(answer, 'sha256');
    reply.count(answer, 'bytes');
    return { stored: answer as unknown as UploadSessionDeduplicatedResponse };
  }
  return {
    sessionId: reply.string(answer, 'session_id'),
    chunks: () => sessionChunks(reply, answer, body.total_bytes),
  };
}

async function getSessionStatus(
  transport: GatewayTransport,
  sessionId: string,
  policy: RetryPolicy,
): Promise<SessionState> {
  return withRetries(async () => {
    const reply = await transport.request({
      method: 'GET',
      path: sessionPath(sessionId),
      signal: policy.signal,
    });
    const answer = reply.object();
    // The answer has to be about the session that was asked for: what is sent
    // next, and what is returned, is read off it.
    if (reply.string(answer, 'session_id') !== sessionId) throw reply.malformed();
    const totalBytes = reply.count(answer, 'total_bytes');
    const digest = reply.string(answer, 'sha256');
    return {
      state: reply.string(answer, 'state'),
      sha256: digest,
      totalBytes,
      uri: answer['uri'] == null ? undefined : reply.string(answer, 'uri'),
      chunks: (as) => {
        if (as !== undefined && !isSameDigest(as.sent.sha256, digest)) throw reply.malformed();
        return sessionChunks(reply, answer, totalBytes, as?.grid);
      },
    };
  }, policy);
}

/**
 * `DELETE /poe/uploads/sessions/{sid}`. The gateway deletes the session row and
 * any staged bytes no attempt has adopted. A `404`/`410` (never created,
 * already deleted, expired) counts as success, since the goal — the session no
 * longer exists — already holds. Any other non-2xx throws the typed HTTP error.
 */
export async function abandonUploadSession(
  transport: GatewayTransport,
  sessionId: string,
  signal: AbortSignal | undefined,
): Promise<void> {
  try {
    await transport.request({ method: 'DELETE', path: sessionPath(sessionId), signal });
  } catch (error) {
    if (
      error instanceof Label309HttpError &&
      (error.httpStatus === 404 || error.httpStatus === 410)
    ) {
      return;
    }
    throw error;
  }
}

async function putChunk(
  transport: GatewayTransport,
  sessionId: string,
  index: number,
  bytes: Uint8Array,
  policy: RetryPolicy,
): Promise<void> {
  // The digest and the body are taken from the bytes in one step, before the
  // first attempt: `bytes` may be a view of a buffer the caller still owns, and
  // a repeat must send what the digest was computed over.
  const digest = bytesToBase64(sha256(bytes));
  const body = filePart(bytes);
  // A re-PUT of a chunk with the same digest is answered 200 without a second
  // write, so repeating this request is always safe.
  await withRetries(async () => {
    const reply = await transport.request({
      method: 'PUT',
      path: `${sessionPath(sessionId)}/chunks/${index}`,
      body,
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(bytes.byteLength),
        digest: `sha-256=${digest}`,
      },
      timeoutMs: chunkPutTimeoutMs(transport.timeouts, bytes.byteLength),
      signal: policy.signal,
    });
    // Nothing is read from the answer, but it must be the gateway's own: a 200
    // from something in between would otherwise pass for a stored chunk.
    reply.object();
  }, policy);
}

async function completeSession(
  transport: GatewayTransport,
  sessionId: string,
  sessionBytes: number,
  idempotencyKey: string | undefined,
  policy: RetryPolicy,
): Promise<UploadSessionCompleteResponse> {
  // Completing a completed session replays its outcome and completing one that
  // is being assembled joins the running attempt, so repeating this is safe.
  return withRetries(async () => {
    const reply = await transport.request({
      method: 'POST',
      path: `${sessionPath(sessionId)}/complete`,
      idempotencyKey,
      timeoutMs: completeTimeoutMs(transport.timeouts, sessionBytes),
      signal: policy.signal,
    });
    const answer = reply.object();
    if (answer['ok'] === true) {
      reply.string(answer, 'uri');
      reply.string(answer, 'sha256');
      reply.count(answer, 'bytes');
    } else if (answer['accepted'] === true) {
      reply.string(answer, 'attempt_id');
    } else {
      throw reply.malformed();
    }
    return answer as unknown as UploadSessionCompleteResponse;
  }, policy);
}

async function getAttempt(
  transport: GatewayTransport,
  attemptId: string,
  policy: RetryPolicy,
): Promise<UploadAttemptStatus> {
  return withRetries(async () => {
    const reply = await transport.request({
      method: 'GET',
      path: `/poe/uploads/attempts/${encodeURIComponent(attemptId)}`,
      signal: policy.signal,
    });
    const answer = reply.object();
    const state = answer['state'];
    if (state === 'committed') {
      reply.string(answer, 'uri');
      reply.string(answer, 'sha256');
      reply.count(answer, 'bytes');
    } else if (state === 'released') {
      reply.string(answer, 'reason');
    } else if (state !== 'reserved') {
      throw reply.malformed();
    }
    return answer as unknown as UploadAttemptStatus;
  }, policy);
}

/** Whether a value is a charge for stored bytes: a whole, non-negative number of micro-USD. */
export function isCharge(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/**
 * The charge an answer names. Only a whole number of micro-USD counts; the
 * member is reported, never relied on, so anything else reads as not named
 * instead of failing an upload that is already stored.
 */
function chargeNamed(value: unknown): { readonly chargedUsdMicros?: number } {
  return isCharge(value) ? { chargedUsdMicros: value } : {};
}

/**
 * Follow a storage attempt the gateway accepted until it ends, and return its
 * receipt. `reserved` is the only state still in flight; `released` rejects
 * with `ATTEMPT_FAILED`. Shared by the single-shot and the session path, which
 * can both be told "accepted, ask later". A poll that cannot go on is reported
 * as `INTERRUPTED` naming the attempt (and the session it belongs to, if any).
 */
async function followAttempt(
  transport: GatewayTransport,
  attemptId: string,
  policy: RetryPolicy,
  sessionId: string | undefined,
): Promise<Omit<UploadResumableResult, 'mode'>> {
  let committed: UploadAttemptCommitted | undefined;
  for (let poll = 0; poll < ATTEMPT_POLL_MAX_ATTEMPTS && committed === undefined; poll++) {
    let status: UploadAttemptStatus;
    try {
      status = await getAttempt(transport, attemptId, policy);
    } catch (error) {
      if (policy.signal?.aborted) throw error;
      if (isDefinitiveRefusal(error)) {
        // The refusal is about the attempt; the session it belongs to stays.
        if (sessionId !== undefined) sessionsLeftByRefusals.set(error, sessionId);
        throw error;
      }
      throw new ResumableUploadError(
        'INTERRUPTED',
        `could not learn the outcome of upload attempt ${attemptId}: ${describe(error)}`,
        { attemptId, sessionId, cause: error },
      );
    }
    if (status.state === 'released') {
      throw new ResumableUploadError(
        'ATTEMPT_FAILED',
        `upload attempt ${attemptId} was released: ${status.reason}`,
        { attemptId },
      );
    }
    if (status.state === 'committed') committed = status;
    else await sleep(ATTEMPT_POLL_INTERVAL_MS, policy.signal);
  }
  if (committed === undefined) {
    throw new ResumableUploadError(
      'ATTEMPT_POLL_TIMEOUT',
      `upload attempt ${attemptId} did not reach a terminal state in time`,
      { attemptId, sessionId },
    );
  }
  return {
    uri: committed.uri,
    sha256: committed.sha256,
    bytes: committed.bytes,
    // A committed attempt that charged nothing matched bytes already stored
    // for this account on this backend.
    deduplicated: committed.charged_usd_micros === 0,
    ...chargeNamed(committed.charged_usd_micros),
  };
}

// ---------------------------------------------------------------------------
// Single-shot path
// ---------------------------------------------------------------------------

async function uploadSingleShot(
  transport: GatewayTransport,
  bytes: Uint8Array,
  target: StorageTarget,
  input: UploadResumableInput,
  policy: RetryPolicy,
): Promise<UploadResumableResult> {
  // Taken from the bytes once, before the first attempt: `bytes` may be a view
  // of a buffer the caller still owns, and a repeat that read it again could
  // send, and pay to store, a second file.
  const file = filePart(bytes);
  const sent: Sent = { sha256: bytesToHex(sha256(bytes)), bytes: bytes.length };
  if (input.expectedSha256 !== undefined) {
    assertExpectedSource(sent.sha256, input.expectedSha256);
  }
  try {
    const entry = await withRetries(async () => {
      const { entry: outcome, response } = await postSingleUpload(transport, {
        target,
        file,
        idempotencyKey: input.idempotencyKey,
        signal: policy.signal,
      });
      // A refused file is raised so the retry policy can tell a storage backend
      // that is momentarily unavailable (worth repeating) from a real refusal.
      if (outcome.ok === false) throw new PartialUploadError(response);
      return outcome;
    }, policy);

    if (entry.ok === true) {
      return assertReceiptOf(sent, target, {
        uri: entry.uri,
        sha256: entry.sha256,
        bytes: entry.bytes,
        deduplicated: false,
        ...chargeNamed(entry.charged_usd_micros),
        mode: 'single-shot',
      });
    }
    const stored = await followAttempt(transport, entry.attempt_id, policy, undefined);
    return assertReceiptOf(sent, target, { ...stored, mode: 'single-shot' });
  } catch (error) {
    if (policy.signal?.aborted) throw cancellation(policy.signal);
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Session path
// ---------------------------------------------------------------------------

function chunkRange(index: number, grid: ChunkGrid): [number, number] {
  const start = index * grid.chunkBytes;
  return [start, Math.min(start + grid.chunkBytes, grid.totalBytes)];
}

/**
 * Refuse a source that is not the content the caller named. A file can change
 * between the caller's own hashing and the upload; the bytes would then be
 * stored and charged under a digest they do not have.
 */
function assertExpectedSource(actualSha256: string, expectedSha256: string): void {
  if (actualSha256 === expectedSha256.toLowerCase()) return;
  throw new ResumableUploadError(
    'SOURCE_MISMATCH',
    `the source has the SHA-256 ${actualSha256}, not the expected ${expectedSha256}; nothing was sent`,
  );
}

/**
 * Refuse an answer that is not the receipt of the file that was sent: it names
 * other content, another length, or no address of the storage it was meant
 * for. Published, such an address would make a paid record that leads to
 * something else.
 */
function assertReceiptOf(
  sent: Sent,
  target: StorageTarget,
  stored: UploadResumableResult,
): UploadResumableResult {
  const refuse = (why: string): never => {
    throw new ResumableUploadError(
      'INVALID_RECEIPT',
      `the gateway answered the upload of ${sent.sha256} (${sent.bytes} bytes) ${why}`,
    );
  };
  if (!isSameDigest(stored.sha256, sent.sha256)) {
    refuse(`with the digest ${JSON.stringify(stored.sha256)}`);
  }
  if (stored.bytes !== sent.bytes) refuse(`with a length of ${stored.bytes}`);
  if (target === 'arweave' && !isArweaveTxUri(stored.uri)) {
    refuse(`with ${JSON.stringify(stored.uri)}, not a valid Arweave ar://<43-char txid> uri`);
  }
  return stored;
}

/** Whole-file SHA-256 (hex) over the source, streamed so a large file is never buffered. */
async function hashWholeFile(source: ResumableSource): Promise<string> {
  return bytesToHex(await sha256Stream(source.stream()));
}

/** Everything the session steps share once a session exists. */
interface SessionRun {
  readonly transport: GatewayTransport;
  readonly sessionId: string;
  readonly source: ResumableSource;
  readonly input: UploadResumableInput;
  readonly policy: RetryPolicy;
  /** The bytes the gateway took from this call so far. */
  readonly progress: { bytesSent: number };
}

/**
 * Send the `missing` chunks over a few parallel lanes.
 *
 * The first lane to fail for good stops the others: their requests in flight
 * are cancelled, no further chunk is started and no further progress is
 * reported, so the failure the caller sees is the one that happened and the
 * progress it saw is never ahead of what it can act on.
 */
async function uploadChunks(
  run: SessionRun,
  grid: ChunkGrid,
  missing: ReadonlyArray<number>,
): Promise<void> {
  const { signal } = run.policy;
  const lanesControl = new AbortController();
  const onCallerAbort = (): void => lanesControl.abort(signal?.reason);
  if (signal?.aborted) onCallerAbort();
  signal?.addEventListener('abort', onCallerAbort, { once: true });
  const lanePolicy: RetryPolicy = {
    maxRetries: run.policy.maxRetries,
    signal: lanesControl.signal,
  };

  let failure: { readonly error: unknown } | undefined;
  let cursor = 0;
  const lane = async (): Promise<void> => {
    while (failure === undefined && !lanesControl.signal.aborted) {
      const next = cursor++;
      if (next >= missing.length) return;
      const index = missing[next]!;
      try {
        const [start, end] = chunkRange(index, grid);
        const bytes = await run.source.slice(start, end);
        await putChunk(run.transport, run.sessionId, index, bytes, lanePolicy);
        // A sibling may have failed while this chunk was in flight.
        if (failure !== undefined) return;
        // Chunks land out of order under parallelism, so the byte count adds
        // up their lengths; the index is that of the chunk that just landed.
        run.progress.bytesSent += bytes.byteLength;
        run.input.onProgress?.({
          bytesSent: run.progress.bytesSent,
          totalBytes: grid.totalBytes,
          chunkIndex: index,
          chunksTotal: grid.chunkCount,
        });
      } catch (error) {
        if (failure === undefined) {
          failure = { error };
          lanesControl.abort();
        }
        return;
      }
    }
  };

  try {
    const laneCount = Math.max(
      1,
      Math.min(run.input.parallelism ?? DEFAULT_PARALLELISM, missing.length),
    );
    await Promise.all(Array.from({ length: laneCount }, () => lane()));
  } finally {
    signal?.removeEventListener('abort', onCallerAbort);
  }
  if (signal?.aborted) throw cancellation(signal);
  if (failure !== undefined) throw failure.error;
}

// A 409 `incomplete-upload` on completion means the gateway is missing chunks
// the driver believes it sent.
function isIncompleteUpload(error: unknown): boolean {
  return error instanceof Label309HttpError && error.code === 'incomplete-upload';
}

/** How often a completion refused as incomplete is answered by sending the gap again. */
const RESEND_ROUNDS = 2;

/**
 * Drive `/complete` to a stored result. When the gateway reports the upload
 * incomplete, its status is read again and the chunks it lists as missing are
 * sent. They are cut as before: a session keeps the size, the digest and the
 * grid it was created with, so a status that names others is not an answer
 * about this one.
 */
async function finishSession(
  run: SessionRun,
  sent: Sent,
  grid: ChunkGrid,
): Promise<UploadResumableResult> {
  const { transport, sessionId, policy } = run;
  for (let round = 0; ; round++) {
    try {
      const completion = await completeSession(
        transport,
        sessionId,
        run.source.size,
        run.input.idempotencyKey,
        policy,
      );
      if ('ok' in completion) {
        return {
          uri: completion.uri,
          sha256: completion.sha256,
          bytes: completion.bytes,
          // The gateway reports a charge of 0 when the bytes were already stored.
          deduplicated: completion.charged_usd_micros === 0,
          ...chargeNamed(completion.charged_usd_micros),
          mode: 'chunked',
        };
      }
      const stored = await followAttempt(transport, completion.attempt_id, policy, sessionId);
      return { ...stored, mode: 'chunked' };
    } catch (error) {
      if (!isIncompleteUpload(error) || round >= RESEND_ROUNDS) throw error;
      const status = await getSessionStatus(transport, sessionId, policy);
      const now = status.chunks({ sent, grid });
      // Nothing missing means assembly is racing the request: ask again.
      if (now.missing.length > 0) await uploadChunks(run, grid, now.missing);
    }
  }
}

/**
 * Decide what a failure inside a live session means for the session, and
 * return the error the caller should see.
 *
 * Cancelled by the caller, or declared over by the gateway: the session can
 * serve no later call, so it is deleted and the original error stands (a
 * failing delete is ignored for that reason). Any other refusal is about the
 * request, not the session: it stands as the typed HTTP error it is and the
 * session stays, remembered beside it. Anything else leaves the session in
 * place too and is reported as a `ResumableUploadError` that names it.
 */
async function concludeFailure(run: SessionRun, error: unknown): Promise<unknown> {
  const { signal } = run.policy;
  // Sent without the caller's signal, which may be the very thing that fired.
  const discard = (): Promise<void> =>
    abandonUploadSession(run.transport, run.sessionId, undefined).catch(() => undefined);

  if (signal?.aborted) {
    await discard();
    return cancellation(signal);
  }
  // A failure that already names the session it leaves has been decided.
  if (sessionLeftBy(error) !== undefined) return error;
  if (isDefinitiveRefusal(error)) {
    if (saysSessionIsOver(error)) await discard();
    else sessionsLeftByRefusals.set(error, run.sessionId);
    return error;
  }
  if (error instanceof ResumableUploadError) {
    // The gateway gave up on the bytes it took: nothing is left to resume.
    if (error.code === 'ATTEMPT_FAILED') await discard();
    return error;
  }
  return new ResumableUploadError(
    'INTERRUPTED',
    `upload stopped before the end; resume it with session ${run.sessionId}: ${describe(error)}`,
    { sessionId: run.sessionId, cause: error },
  );
}

/** Tell the caller the id of a new session, and stop when it cannot be kept. */
async function announceSession(sessionId: string, input: UploadResumableInput): Promise<void> {
  try {
    await input.onSessionCreated?.(sessionId);
  } catch (error) {
    // Whatever the caller threw is about the caller. An error of this client
    // from a call of its own must not be read as a verdict on this session.
    throw new ResumableUploadError(
      'INTERRUPTED',
      `onSessionCreated failed, so nothing was sent; resume with session ${sessionId}: ${describe(error)}`,
      { sessionId, cause: error },
    );
  }
}

async function runFreshSession(
  transport: GatewayTransport,
  source: ResumableSource,
  target: StorageTarget,
  input: UploadResumableInput,
  policy: RetryPolicy,
): Promise<UploadResumableResult> {
  let opened: Created;
  let declaredSha256: string;
  try {
    // The only path that reads the whole source: the session is addressed by
    // the digest declared here.
    declaredSha256 = await hashWholeFile(source);
    if (input.expectedSha256 !== undefined) {
      assertExpectedSource(declaredSha256, input.expectedSha256);
    }
    opened = await createSession(
      transport,
      {
        target,
        sha256: declaredSha256,
        total_bytes: source.size,
        chunk_bytes: input.chunkBytes ?? DEFAULT_RESUMABLE_CHUNK_BYTES,
        content_type: input.contentType ?? DEFAULT_CONTENT_TYPE,
      },
      policy.signal,
    );
  } catch (error) {
    if (policy.signal?.aborted) throw cancellation(policy.signal);
    throw error;
  }
  const sent: Sent = { sha256: declaredSha256, bytes: source.size };
  // The bytes already exist; nothing is uploaded.
  if ('stored' in opened) {
    const { uri, sha256: digest, bytes, charged_usd_micros } = opened.stored;
    return assertReceiptOf(sent, target, {
      uri,
      sha256: digest,
      bytes,
      deduplicated: true,
      ...chargeNamed(charged_usd_micros),
      mode: 'chunked',
    });
  }

  const { sessionId, chunks } = opened;
  const run: SessionRun = {
    transport,
    sessionId,
    source,
    input,
    policy,
    progress: { bytesSent: 0 },
  };
  let stored: UploadResumableResult;
  try {
    // Told before any chunk is sent, so the caller can persist the id and
    // resume after a crash that happens before this call returns.
    await announceSession(sessionId, input);
    // The server's chunk size is authoritative (it may clamp the request).
    const { grid, missing } = chunks();
    if (missing.length > 0) await uploadChunks(run, grid, missing);
    stored = await finishSession(run, sent, grid);
  } catch (error) {
    throw await concludeFailure(run, error);
  }
  return assertReceiptOf(sent, target, stored);
}

/** The session a resume named is no longer on the gateway in a usable state. */
const SESSION_GONE = Symbol('session gone');

async function resumeSession(
  transport: GatewayTransport,
  source: ResumableSource,
  sessionId: string,
  target: StorageTarget,
  input: UploadResumableInput,
  policy: RetryPolicy,
  whenGone: 'fail' | 'restart',
): Promise<UploadResumableResult | typeof SESSION_GONE> {
  // A session is content-addressed: its digest, total and chunk grid live on
  // the gateway. They are adopted from its status and the local source is never
  // hashed again, so resuming a multi-GB upload costs one request, not a full
  // read of the file.
  let status: SessionState;
  try {
    status = await getSessionStatus(transport, sessionId, policy);
  } catch (error) {
    if (policy.signal?.aborted) throw cancellation(policy.signal);
    if (isDefinitiveRefusal(error)) {
      if (saysSessionIsOver(error)) {
        if (whenGone === 'restart') return SESSION_GONE;
      } else {
        // The request was refused, not the session: it is still the one to
        // continue.
        sessionsLeftByRefusals.set(error, sessionId);
      }
      throw error;
    }
    throw new ResumableUploadError(
      'INTERRUPTED',
      `could not read the status of session ${sessionId}: ${describe(error)}`,
      { sessionId, cause: error },
    );
  }

  if (status.state === 'failed' || status.state === 'expired') {
    if (whenGone === 'restart') return SESSION_GONE;
    throw new ResumableUploadError(
      'SESSION_FAILED',
      `cannot resume session ${sessionId} in state '${status.state}'`,
    );
  }
  // The session fixed the total, the digest and the chunk grid together when
  // it was created. A source of another size, or of another digest when the
  // caller knows it, cannot be the file it was created for: slicing it against
  // that grid would send bytes the digest does not cover, completing it would
  // store and charge the other file, and the URI of a finished session would be
  // that of other content. So it is refused before anything is sent or
  // returned, whatever the caller wants done about a session that is gone: this
  // one is there, and it belongs to something else.
  const sessionSize = status.totalBytes;
  if (source.size !== sessionSize) {
    throw new ResumableUploadError(
      'SOURCE_MISMATCH',
      `session ${sessionId} was created for ${sessionSize} bytes, but the source is ${source.size} bytes`,
      { sessionId },
    );
  }
  if (input.expectedSha256 !== undefined && !isSameDigest(input.expectedSha256, status.sha256)) {
    throw new ResumableUploadError(
      'SOURCE_MISMATCH',
      `session ${sessionId} was created for content with another SHA-256 than the source's`,
      { sessionId },
    );
  }

  const sent: Sent = { sha256: status.sha256, bytes: sessionSize };
  const run: SessionRun = {
    transport,
    sessionId,
    source,
    input,
    policy,
    progress: { bytesSent: 0 },
  };
  let stored: UploadResumableResult;
  try {
    const { grid, missing } = status.chunks();
    // Only an open session takes chunks. One that is being assembled or is
    // completed just needs its completion asked for again: the answer names
    // the charge, which the status does not.
    if (status.state === 'open' && missing.length > 0) await uploadChunks(run, grid, missing);
    stored = await finishSession(run, sent, grid);
  } catch (error) {
    // A gateway that does not answer for a completed session again has still
    // said where the file is. What storing it cost stays unsaid.
    if (status.state !== 'completed' || status.uri === undefined || !isDefinitiveRefusal(error)) {
      throw await concludeFailure(run, error);
    }
    stored = {
      uri: status.uri,
      sha256: status.sha256,
      bytes: sessionSize,
      deduplicated: false,
      mode: 'chunked',
    };
  }
  return assertReceiptOf(sent, target, stored);
}

/**
 * Upload one file, choosing the single-shot or the session path by size. See
 * {@link UploadResumableInput} for the options.
 *
 * `whenSessionGone` decides what a resume does when the gateway no longer has
 * the session in a usable state (unknown, failed or expired): `'fail'` reports
 * it, `'restart'` uploads the source afresh, for a caller that only cares that
 * the bytes end up stored.
 */
export async function uploadResumable(
  transport: GatewayTransport,
  input: UploadResumableInput,
  whenSessionGone: 'fail' | 'restart' = 'fail',
): Promise<UploadResumableResult> {
  // The key rides the last request of a chunked upload. One that can never be
  // sent is turned down before the first, not once every chunk is stored.
  assertIdempotencyKey(input.idempotencyKey);
  const source = await toResumableSource(input.source);
  const target = input.target ?? DEFAULT_TARGET;
  const policy: RetryPolicy = {
    maxRetries: input.maxRetries ?? DEFAULT_MAX_RETRIES,
    signal: input.signal,
  };

  if (input.sessionId !== undefined) {
    const resumed = await resumeSession(
      transport,
      source,
      input.sessionId,
      target,
      input,
      policy,
      whenSessionGone,
    );
    if (resumed !== SESSION_GONE) return resumed;
  }

  // A session that is gone leaves the source to be uploaded like any other.
  if (source.size <= (input.threshold ?? DEFAULT_RESUMABLE_THRESHOLD_BYTES)) {
    // Small enough to read once into memory for the multipart body.
    const bytes = await source.slice(0, source.size);
    const result = await uploadSingleShot(transport, bytes, target, input, policy);
    // There is no chunk grid here: one report at 100% lets a progress handler
    // still see the end.
    input.onProgress?.({
      bytesSent: result.bytes,
      totalBytes: result.bytes,
      chunkIndex: 0,
      chunksTotal: 1,
    });
    return result;
  }

  return runFreshSession(transport, source, target, input, policy);
}
