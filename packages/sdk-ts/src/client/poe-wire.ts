// The four wire calls of the publish surface, each sending exactly one request
// and checking that the answer is one the client can rely on:
//
//   POST /poe/quote           — requestQuote
//   POST /poe/uploads         — postUploads / postSingleUpload
//   POST /poe/publish         — submitRecord
//   POST /poe/publish-batch   — submitRecordBatch
//
// None of them repeats a request. A quote, a publish and a raw upload each
// spend or reserve something on the gateway, so whether to send one again is
// the caller's decision; the upload helpers that are allowed to repeat a
// single-shot upload wrap `postSingleUpload` in the retry policy themselves.

import { bytesToHex } from '../hex';
import { PoeFailedError } from './poe-failed-error';
import { singleShotTimeoutMs, type GatewayReply, type GatewayTransport } from './transport';
import type {
  PublishBatchInput,
  PublishBatchResponse,
  PublishInput,
  PublishResponse,
  QuoteInput,
  QuoteResponse,
  StorageTarget,
  UploadEntry,
  UploadsInput,
  UploadsResponse,
} from './types';

function toHex(record: Uint8Array | string): string {
  return typeof record === 'string' ? record : bytesToHex(record);
}

/** The most files a quote request may list one by one. */
const MAX_LISTED_FILES = 500;

/**
 * The storage side of a quote request. The sizes are listed when there are
 * several files: a gateway takes a bare total for one file, so for one file the
 * list says nothing new. Past the limit only the total is sent, which prices
 * the files as one and never below what storing them costs.
 */
function storageMembers(fileSizes: ReadonlyArray<number>): Record<string, unknown> {
  const listed = fileSizes.length > 1 && fileSizes.length <= MAX_LISTED_FILES;
  return {
    file_bytes_total: fileSizes.reduce((total, size) => total + size, 0),
    ...(listed ? { file_sizes: fileSizes } : {}),
  };
}

/** Lock a price for the described publish. */
export async function requestQuote(
  transport: GatewayTransport,
  input: QuoteInput,
  signal?: AbortSignal,
): Promise<QuoteResponse> {
  const reply = await transport.request({
    method: 'POST',
    path: '/poe/quote',
    json: {
      record_bytes: input.recordBytes,
      recipient_count: input.recipientCount,
      ...storageMembers(input.fileSizes),
    },
    signal,
  });
  const body = reply.object();
  for (const member of ['quote_id', 'amount', 'currency', 'expires_at']) {
    reply.string(body, member);
  }
  return body as unknown as QuoteResponse;
}

/**
 * Submit one finalised record.
 *
 * A gateway can answer 2xx for a record that has already failed for good (a
 * repeat of a submission that ended that way). Returning that as a publish
 * result would look like success to a caller that only checks for an id, so it
 * is raised as `PoeFailedError` instead, with a snapshot built from the answer.
 */
export async function submitRecord(
  transport: GatewayTransport,
  input: PublishInput,
  signal?: AbortSignal,
): Promise<PublishResponse> {
  const reply = await transport.request({
    method: 'POST',
    path: '/poe/publish',
    json: { record: toHex(input.record), quote_id: input.quoteId },
    idempotencyKey: input.idempotencyKey,
    signal,
  });
  const body = reply.object();
  const id = reply.string(body, 'id');
  const status = reply.string(body, 'status');
  if (status === 'failed' || status === 'permanent_failure') {
    const txHash = body['tx_hash'];
    throw new PoeFailedError({
      id,
      status: 'failed',
      tx_hash: typeof txHash === 'string' ? txHash : null,
      block_height: null,
      block_time: null,
      num_confirmations: 0,
      request_id: null,
    });
  }
  return {
    ...(body as unknown as Omit<PublishResponse, 'dedup_hit'>),
    dedup_hit: reply.status === 200,
  };
}

/** Submit 1..50 finalised records; each result keeps its own status or error. */
export async function submitRecordBatch(
  transport: GatewayTransport,
  input: PublishBatchInput,
): Promise<PublishBatchResponse> {
  const reply = await transport.request({
    method: 'POST',
    path: '/poe/publish-batch',
    json: {
      records: input.records.map((entry) => ({
        record: toHex(entry.record),
        quote_id: entry.quoteId,
      })),
    },
    idempotencyKey: input.idempotencyKey,
  });
  const body = reply.object();
  reply.array(body, 'results');
  return body as unknown as PublishBatchResponse;
}

const UPLOADS_PATH = '/poe/uploads';

// An entry is one of three kinds, told apart by `ok` and `accepted`; each kind
// must carry what a caller needs to act on it.
function checkUploadEntry(reply: GatewayReply, value: unknown): UploadEntry {
  const entry = reply.asObject(value);
  if (entry['ok'] === true) {
    reply.string(entry, 'uri');
  } else if (entry['ok'] === false) {
    const error = reply.asObject(entry['error']);
    reply.string(error, 'code');
  } else if (entry['accepted'] === true) {
    reply.string(entry, 'attempt_id');
  } else {
    throw reply.malformed();
  }
  return entry as unknown as UploadEntry;
}

/**
 * The bytes as a request body part: a copy taken now, which no later change to
 * the caller's buffer reaches. A request that may be sent more than once builds
 * its part once and sends the same one every time.
 */
export function filePart(bytes: Uint8Array): Blob {
  // A Uint8Array is a valid Blob part in every runtime that ships Blob; the
  // cast keeps strict TypeScript from demanding an ArrayBuffer-backed view.
  return new Blob([bytes as unknown as ArrayBuffer], { type: 'application/octet-stream' });
}

async function sendUploads(
  transport: GatewayTransport,
  target: StorageTarget,
  files: ReadonlyArray<Blob>,
  idempotencyKey: string | undefined,
  signal: AbortSignal | undefined,
): Promise<{ readonly reply: GatewayReply; readonly response: UploadsResponse }> {
  const form = new FormData();
  form.append('target', target);
  let totalBytes = 0;
  files.forEach((file, idx) => {
    totalBytes += file.size;
    form.append(`file_${idx}`, file, `file_${idx}.bin`);
  });
  const reply = await transport.request({
    method: 'POST',
    path: UPLOADS_PATH,
    body: form,
    idempotencyKey,
    // The gateway stores the bytes before it answers, so the limit grows with
    // what is being sent.
    timeoutMs: singleShotTimeoutMs(transport.timeouts, totalBytes),
    signal,
  });
  const body = reply.object();
  const uploads = reply.array(body, 'uploads').map((entry) => checkUploadEntry(reply, entry));
  return { reply, response: { ...body, uploads } as UploadsResponse };
}

/**
 * Upload 1..32 files in one multipart request and return the per-file
 * outcomes exactly as the gateway reported them.
 */
export async function postUploads(
  transport: GatewayTransport,
  input: UploadsInput,
  signal?: AbortSignal,
): Promise<UploadsResponse> {
  const { response } = await sendUploads(
    transport,
    input.target,
    input.data.map(filePart),
    input.idempotencyKey,
    signal,
  );
  return response;
}

/**
 * Upload one file and return its outcome entry together with the whole
 * response (which a `PartialUploadError` is built from when the file is
 * refused). An answer without an entry for the file is malformed.
 */
export async function postSingleUpload(
  transport: GatewayTransport,
  args: {
    readonly target: StorageTarget;
    /** Built once by the caller, so every repeat sends the same bytes. */
    readonly file: Blob;
    readonly idempotencyKey?: string | undefined;
    readonly signal?: AbortSignal | undefined;
  },
): Promise<{ readonly entry: UploadEntry; readonly response: UploadsResponse }> {
  const { reply, response } = await sendUploads(
    transport,
    args.target,
    [args.file],
    args.idempotencyKey,
    args.signal,
  );
  const entry = response.uploads[0];
  if (entry === undefined) throw reply.malformed();
  return { entry, response };
}
