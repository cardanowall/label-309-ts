// Behaviour tests for the threshold-gated resumable upload helper
// (client.poe.uploadResumable). The HTTP layer is mocked the way the other
// client tests mock it — a stateful fetch that emulates the session protocol
// server-side (assembles chunks at their declared offsets, verifies the
// per-chunk Digest, and returns the create/chunk/status/complete/attempt
// shapes) so the assertions check real end-state (assembled bytes -> URI,
// resume gap, dedup short-circuit, accepted -> poll, which requests a failure
// leads to) rather than request copy.

import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it, vi } from 'vitest';

import { Label309HttpError } from './http-error';
import { InsufficientFundsError } from './insufficient-funds-error';
import { Label309Client } from './label-309-client';
import { PartialUploadError } from './partial-upload-error';
import { RequestTimeoutError } from './request-timeout-error';
import { ResumableUploadError, sessionLeftBy } from './resumable-upload';
import type { ClientTimeouts } from './types';

const JSON_CT = 'application/json';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': JSON_CT } });
}

function problemResponse(code: string, status: number, detail = code): Response {
  return new Response(
    JSON.stringify({
      type: 'about:blank',
      title: code,
      status,
      detail,
      code,
      trace_id: '01977c00-0000-7000-8000-000000000000',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } },
  );
}

function makeClient(
  fetchMock: ReturnType<typeof vi.fn>,
  timeouts?: Partial<ClientTimeouts>,
): Label309Client {
  return new Label309Client({
    baseUrl: 'https://cardanowall.com/api/v1',
    apiKey: 'opaque-bearer-token',
    fetch: fetchMock as unknown as typeof globalThis.fetch,
    ...(timeouts !== undefined ? { timeouts } : {}),
  });
}

/** The error a call rejects with; fails the test if it resolves instead. */
async function rejection(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error('expected the call to reject');
    },
    (error: unknown) => error,
  );
}

function requestPath(url: string | URL): string {
  return new URL(typeof url === 'string' ? url : url.toString()).pathname;
}

function requestMethod(init: RequestInit | undefined): string {
  return (init?.method ?? 'GET').toUpperCase();
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The digest and the length of the file in a single-request upload. */
async function uploadedFile(init: RequestInit | undefined) {
  const file = (init!.body as FormData).get('file_0') as Blob;
  const bytes = new Uint8Array(await file.arrayBuffer());
  return { sha256: bytesToHex(nobleSha256(bytes)), bytes: bytes.length };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

async function bodyBytes(body: unknown): Promise<Uint8Array> {
  if (body instanceof Blob) return new Uint8Array(await body.arrayBuffer());
  if (body instanceof Uint8Array) return body;
  throw new Error('unexpected chunk body type');
}

// A configurable in-memory gateway for the session protocol. Drop options to
// simulate dedup-at-create, an accepted+poll completion, or a missing chunk on
// the first status read (to exercise resume).
interface FakeGatewayOptions {
  readonly chunkBytes: number;
  readonly maxChunkBytes?: number;
  readonly dedupOnCreate?: { uri: string };
  readonly acceptedComplete?: { attemptId: string; finalUri: string; charged?: number };
  /** ar:// URI returned on a synchronous committed completion. */
  readonly uri?: string;
  /**
   * Charge (USD micro-cents, a JSON number) on a synchronous committed
   * completion. `0` simulates a dedup-on-commit. Defaults to a non-zero charge.
   */
  readonly completeCharged?: number;
}

function makeFakeGateway(opts: FakeGatewayOptions) {
  const SESSION_ID = 'sess-0001';
  const maxChunkBytes = opts.maxChunkBytes ?? 94_371_840;
  let totalBytes = 0;
  let chunkCount = 0;
  const stored = new Map<number, Uint8Array>();
  let attemptPolls = 0;
  let declaredSha = '';
  // Track whether each handler has been hit, for assertions.
  const calls = {
    create: 0,
    put: 0,
    status: 0,
    complete: 0,
    attempt: 0,
    singleShot: 0,
    abandon: 0,
  };

  const received = (): number[] => [...stored.keys()].sort((a, b) => a - b);
  const missing = (): number[] => {
    const have = new Set(stored.keys());
    const out: number[] = [];
    for (let i = 0; i < chunkCount; i++) if (!have.has(i)) out.push(i);
    return out;
  };
  const assembled = (): Uint8Array => {
    const out = new Uint8Array(totalBytes);
    for (const [idx, bytes] of stored) out.set(bytes, idx * opts.chunkBytes);
    return out;
  };

  const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
    const u = typeof url === 'string' ? url : url.toString();
    const method = (init?.method ?? 'GET').toUpperCase();
    const path = new URL(u).pathname;

    // Single-shot multipart (below-threshold path). The client carries the
    // version segment in its base URL and appends the bare `/poe/uploads`
    // suffix, so the in-memory gateway matches on the suffix it serves.
    if (path.endsWith('/poe/uploads') && method === 'POST') {
      calls.singleShot++;
      return jsonResponse({
        uploads: [
          {
            idx: 0,
            ok: true,
            uri: opts.uri ?? `ar://${'S'.repeat(43)}`,
            ...(await uploadedFile(init)),
          },
        ],
      });
    }

    // Create session.
    if (path.endsWith('/poe/uploads/sessions') && method === 'POST') {
      calls.create++;
      const body = JSON.parse(init!.body as string) as {
        total_bytes: number;
        chunk_bytes: number;
        sha256: string;
      };
      if (opts.dedupOnCreate) {
        // Dedup-on-create: charged_usd_micros is the JSON number 0, never a
        // string (matches the gateway's session-create dedup short-circuit).
        return jsonResponse({
          deduplicated: true,
          uri: opts.dedupOnCreate.uri,
          sha256: body.sha256,
          bytes: body.total_bytes,
          charged_usd_micros: 0,
        });
      }
      totalBytes = body.total_bytes;
      declaredSha = body.sha256;
      // Server clamps the requested chunk size to its ceiling, then echoes it.
      const effectiveChunk = Math.min(opts.chunkBytes, maxChunkBytes);
      chunkCount = Math.ceil(totalBytes / effectiveChunk);
      return jsonResponse(
        {
          session_id: SESSION_ID,
          chunk_bytes: effectiveChunk,
          chunk_count: chunkCount,
          received: [],
          expires_at: '2026-06-09T00:00:00Z',
          max_chunk_bytes: maxChunkBytes,
        },
        201,
      );
    }

    // Chunk PUT.
    const putMatch = path.match(/\/sessions\/[^/]+\/chunks\/(\d+)$/);
    if (putMatch && method === 'PUT') {
      calls.put++;
      const index = Number(putMatch[1]);
      const bytes = await bodyBytes(init?.body);
      // Verify the per-chunk Digest header (RFC 9530 style sha-256=<base64>).
      const headers = init!.headers as Headers;
      const digestHeader = headers.get('digest');
      const expected = `sha-256=${bytesToBase64(nobleSha256(bytes))}`;
      if (digestHeader !== expected) {
        return problemResponse('chunk-digest-mismatch', 400);
      }
      if (headers.get('content-length') !== String(bytes.byteLength)) {
        return problemResponse('chunk-size-mismatch', 400);
      }
      stored.set(index, bytes);
      return jsonResponse({
        index,
        received: received(),
        remaining: missing().length,
        complete: missing().length === 0,
      });
    }

    // Abandon (DELETE the session). The gateway replies 204 No Content.
    if (path.match(/\/sessions\/([^/]+)$/) && method === 'DELETE') {
      calls.abandon++;
      return new Response(null, { status: 204 });
    }

    // Status (resume).
    const statusMatch = path.match(/\/sessions\/([^/]+)$/);
    if (statusMatch && method === 'GET') {
      calls.status++;
      return jsonResponse({
        session_id: SESSION_ID,
        state: 'open',
        sha256: declaredSha,
        total_bytes: totalBytes,
        chunk_bytes: opts.chunkBytes,
        chunk_count: chunkCount,
        received: received(),
        missing: missing(),
        expires_at: '2026-06-09T00:00:00Z',
        attempt_id: null,
        uri: null,
      });
    }

    // Complete.
    if (path.match(/\/sessions\/[^/]+\/complete$/) && method === 'POST') {
      calls.complete++;
      if (missing().length > 0) {
        return problemResponse('incomplete-upload', 409);
      }
      // Integrity gate: the assembled bytes must match the declared digest.
      if (bytesToHex(nobleSha256(assembled())) !== declaredSha) {
        return problemResponse('sha256-mismatch', 400);
      }
      if (opts.acceptedComplete) {
        return jsonResponse({ accepted: true, attempt_id: opts.acceptedComplete.attemptId });
      }
      // A synchronous committed completion: charged_usd_micros is a JSON
      // number (0 on a dedup-on-commit), never a string.
      return jsonResponse({
        ok: true,
        uri: opts.uri ?? `ar://${'C'.repeat(43)}`,
        sha256: declaredSha,
        bytes: totalBytes,
        charged_usd_micros: opts.completeCharged ?? 123,
      });
    }

    // Attempt poll. The shared attempt endpoint reaches exactly one of
    // {reserved, committed, released}: reserved is in flight (poll again);
    // committed carries uri + numeric charged_usd_micros; released carries a
    // reason. sha256/bytes/backend are present in EVERY state; uri and
    // charged_usd_micros appear ONLY on committed.
    const attemptMatch = path.match(/\/uploads\/attempts\/([^/]+)$/);
    if (attemptMatch && method === 'GET') {
      calls.attempt++;
      attemptPolls++;
      // First poll is still reserved, second resolves committed (exercises the
      // poll loop, which polls while state === 'reserved').
      if (attemptPolls < 2) {
        return jsonResponse({
          attempt_id: opts.acceptedComplete!.attemptId,
          state: 'reserved',
          sha256: declaredSha,
          bytes: totalBytes,
          backend: 'arweave',
        });
      }
      return jsonResponse({
        attempt_id: opts.acceptedComplete!.attemptId,
        state: 'committed',
        sha256: declaredSha,
        bytes: totalBytes,
        backend: 'arweave',
        uri: opts.acceptedComplete!.finalUri,
        charged_usd_micros: opts.acceptedComplete!.charged ?? 123,
      });
    }

    throw new Error(`unexpected request ${method} ${path}`);
  });

  return {
    fetchMock,
    calls,
    assembled,
    get declaredSha() {
      return declaredSha;
    },
  };
}

describe('uploadResumable — threshold gate', () => {
  it('routes a file at/below the threshold through the single-shot path', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'S'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    const small = new Uint8Array(8).fill(0xab);
    const result = await client.poe.uploadResumable({ source: small, threshold: 64 });

    expect(result.mode).toBe('single-shot');
    expect(result.uri).toBe(`ar://${'S'.repeat(43)}`);
    // Single-shot only: no session was created.
    expect(gw.calls.singleShot).toBe(1);
    expect(gw.calls.create).toBe(0);
  });

  it('routes a file above the threshold through the session flow', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const client = makeClient(gw.fetchMock);

    const big = new Uint8Array(40);
    for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
    const result = await client.poe.uploadResumable({ source: big, threshold: 32, chunkBytes: 16 });

    expect(result.mode).toBe('chunked');
    expect(gw.calls.singleShot).toBe(0);
    expect(gw.calls.create).toBe(1);
  });
});

describe('uploadResumable — multi-chunk session', () => {
  it('uploads >=3 chunks that reassemble to the declared file and complete', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'C'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    // 40 bytes / 16-byte chunks => 3 chunks (16, 16, 8).
    const file = new Uint8Array(40);
    for (let i = 0; i < file.length; i++) file[i] = (i * 7) & 0xff;

    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 32,
      chunkBytes: 16,
      parallelism: 2,
    });

    expect(result.uri).toBe(`ar://${'C'.repeat(43)}`);
    expect(gw.calls.put).toBe(3);
    // The assembled server-side bytes equal the original file.
    expect(bytesToHex(gw.assembled())).toBe(bytesToHex(file));
    // The declared whole-file digest matches the real hash of the file.
    expect(gw.declaredSha).toBe(bytesToHex(nobleSha256(file)));
  });

  it('honours the server-clamped chunk size from the create response', async () => {
    // Client asks for 32-byte chunks; server caps at 16.
    const gw = makeFakeGateway({ chunkBytes: 16, maxChunkBytes: 16 });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x5a);
    await client.poe.uploadResumable({ source: file, threshold: 16, chunkBytes: 32 });

    // 40 / 16 = 3 chunks because the server's clamp won, not the client's 32.
    expect(gw.calls.put).toBe(3);
    expect(bytesToHex(gw.assembled())).toBe(bytesToHex(file));
  });
});

describe('uploadResumable — resume', () => {
  it('on resume, GETs status and PUTs only the missing indices', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'R'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40);
    for (let i = 0; i < file.length; i++) file[i] = (i + 1) & 0xff;

    // First pass: chunks 0 and 1 land, then the gateway answers 503 for chunk 2
    // until the retries run out.
    const original = gw.fetchMock.getMockImplementation()!;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/chunks/2')) {
        return problemResponse('service-unavailable', 503);
      }
      return original(url, init);
    });

    const stopped = await rejection(
      client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        maxRetries: 0,
      }),
    );
    expect(stopped).toBeInstanceOf(ResumableUploadError);
    const sessionId = (stopped as ResumableUploadError).sessionId;
    expect(sessionId).toBe('sess-0001');

    const putsAfterFirstPass = gw.calls.put;
    expect(putsAfterFirstPass).toBe(2); // only chunks 0 and 1 landed

    // The gateway recovers; resume with the session the error named.
    gw.fetchMock.mockImplementation(original);
    const statusBefore = gw.calls.status;

    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      sessionId: sessionId!,
    });

    expect(result.uri).toBe(`ar://${'R'.repeat(43)}`);
    // Resume GETs the session status at least once.
    expect(gw.calls.status).toBeGreaterThan(statusBefore);
    // Only the single missing chunk (index 2) was re-PUT.
    expect(gw.calls.put).toBe(putsAfterFirstPass + 1);
    expect(bytesToHex(gw.assembled())).toBe(bytesToHex(file));
  });

  it('re-PUTs exactly the server-reported missing set, not a set derived from received', async () => {
    // The server is authoritative for which indices to resend. Here `received`
    // and `missing` deliberately disagree with what a naive recompute from
    // `received` would produce: the server reports index 1 as the ONLY missing
    // chunk even though `received` lists [0, 2] (so a recompute over a 3-chunk
    // grid would also yield [1], but we make the grid 4 chunks and have the
    // server claim only [1] is missing — proving the helper trusts `missing`).
    const putIndices: number[] = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
      const method = (init?.method ?? 'GET').toUpperCase();
      // Resume: GET status with a server-chosen missing set that is NARROWER
      // than the gap a recompute from `received` would yield.
      if (path.match(/\/sessions\/([^/]+)$/) && method === 'GET') {
        return jsonResponse({
          session_id: 'sess-auth',
          state: 'open',
          sha256: '00'.repeat(32),
          total_bytes: 64,
          chunk_bytes: 16,
          chunk_count: 4,
          // received omits indices 1 AND 3, but the server says only 1 is missing
          // (index 3 is, say, mid-assembly server-side and must NOT be re-sent).
          received: [0, 2],
          missing: [1],
          expires_at: '2026-06-09T00:00:00Z',
          attempt_id: null,
          uri: null,
        });
      }
      if (path.match(/\/sessions\/[^/]+\/chunks\/(\d+)$/) && method === 'PUT') {
        putIndices.push(Number(path.match(/\/chunks\/(\d+)$/)![1]));
        const idx = Number(path.match(/\/chunks\/(\d+)$/)![1]);
        return jsonResponse({ index: idx, received: [0, 1, 2, 3], remaining: 0, complete: true });
      }
      if (path.match(/\/sessions\/[^/]+\/complete$/) && method === 'POST') {
        return jsonResponse({
          ok: true,
          uri: `ar://${'M'.repeat(43)}`,
          sha256: '00'.repeat(32),
          bytes: 64,
          charged_usd_micros: 50,
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const client = makeClient(fetchMock);

    const file = new Uint8Array(64).fill(0x77);
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      sessionId: 'sess-auth',
    });

    expect(result.uri).toBe(`ar://${'M'.repeat(43)}`);
    // The helper sent exactly the server's missing set [1], NOT the [1, 3] gap a
    // recompute from received=[0,2] over a 4-chunk grid would have produced.
    expect(putIndices).toEqual([1]);
  });
});

describe('uploadResumable — resume refuses a source of another size', () => {
  // A session fixes the total, the digest and the chunk grid when it is
  // created. A local source of another size is not the file it was created
  // for, so nothing of it may be sent into the session.
  it.each([
    ['larger', 64],
    ['smaller', 24],
  ])('a %s source sends no chunk and leaves the session in place', async (_label, localSize) => {
    const requests: string[] = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = requestPath(url);
      const method = requestMethod(init);
      requests.push(`${method} ${path}`);
      if (path.match(/\/sessions\/([^/]+)$/) && method === 'GET') {
        return jsonResponse({
          session_id: 'sess-size',
          state: 'open',
          sha256: '00'.repeat(32),
          total_bytes: 40,
          chunk_bytes: 16,
          chunk_count: 3,
          received: [0, 1],
          missing: [2],
          expires_at: '2026-06-09T00:00:00Z',
          attempt_id: null,
          uri: null,
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const client = makeClient(fetchMock);

    const error = await rejection(
      client.poe.uploadResumable({
        source: new Uint8Array(localSize).fill(0x11),
        threshold: 16,
        chunkBytes: 16,
        sessionId: 'sess-size',
      }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'SOURCE_MISMATCH', sessionId: 'sess-size' });
    // The status read is the only request: no chunk, no completion, no delete.
    expect(requests).toEqual(['GET /api/v1/poe/uploads/sessions/sess-size']);
  });

  it('refuses even a session that already completed, instead of handing back its uri', async () => {
    const fetchMock = vi.fn(async (): Promise<Response> =>
      jsonResponse({
        session_id: 'sess-other',
        state: 'completed',
        sha256: 'cd'.repeat(32),
        total_bytes: 40,
        chunk_bytes: 16,
        chunk_count: 3,
        received: [0, 1, 2],
        missing: [],
        expires_at: '2026-06-09T00:00:00Z',
        attempt_id: null,
        uri: `ar://${'Q'.repeat(43)}`,
      }),
    );

    const error = await rejection(
      makeClient(fetchMock).poe.uploadResumable({
        source: new Uint8Array(64),
        threshold: 16,
        sessionId: 'sess-other',
      }),
    );

    expect(error).toMatchObject({ code: 'SOURCE_MISMATCH', sessionId: 'sess-other' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('uploadResumable — resume adopts the server digest, never re-hashing the source', () => {
  it('does NOT stream the whole source on resume, reads only the missing ranges, and returns the server status sha256', async () => {
    // A session content-addressed by the digest declared at CREATE time. A
    // resume must (a) never re-read the whole local source to recompute a
    // digest (the point of resumable upload), and (b) return the
    // server-declared digest, not one computed locally.
    const SERVER_TOTAL = 40;
    const SERVER_CHUNK = 16;
    const SERVER_SHA = 'ab'.repeat(32); // the digest declared at create time
    const sliceRanges: Array<[number, number]> = [];
    let streamCalls = 0;

    // A ResumableSource whose stream() (the whole-file hash pass) and slice()
    // (per-chunk reads) are counting spies.
    const localBytes = new Uint8Array(SERVER_TOTAL);
    for (let i = 0; i < localBytes.length; i++) localBytes[i] = (i + 1) & 0xff;
    const spySource = {
      size: localBytes.byteLength,
      slice(start: number, end: number): Uint8Array {
        sliceRanges.push([start, end]);
        return localBytes.subarray(start, end);
      },
      stream(): AsyncIterable<Uint8Array> {
        streamCalls++;
        return (async function* () {
          yield localBytes;
        })();
      },
    };

    const putBodies: Array<{ index: number; bytes: Uint8Array }> = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (path.match(/\/sessions\/([^/]+)$/) && method === 'GET') {
        return jsonResponse({
          session_id: 'sess-spy',
          state: 'open',
          sha256: SERVER_SHA,
          total_bytes: SERVER_TOTAL,
          chunk_bytes: SERVER_CHUNK,
          chunk_count: 3,
          received: [0, 1],
          missing: [2],
          expires_at: '2026-06-09T00:00:00Z',
          attempt_id: null,
          uri: null,
        });
      }
      if (path.match(/\/sessions\/[^/]+\/chunks\/(\d+)$/) && method === 'PUT') {
        const index = Number(path.match(/\/chunks\/(\d+)$/)![1]);
        putBodies.push({ index, bytes: await bodyBytes(init?.body) });
        return jsonResponse({ index, received: [0, 1, 2], remaining: 0, complete: true });
      }
      if (path.match(/\/sessions\/[^/]+\/complete$/) && method === 'POST') {
        return jsonResponse({
          ok: true,
          uri: `ar://${'Z'.repeat(43)}`,
          sha256: SERVER_SHA,
          bytes: SERVER_TOTAL,
          charged_usd_micros: 7,
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const client = makeClient(fetchMock);

    const result = await client.poe.uploadResumable({
      source: spySource,
      threshold: 16,
      chunkBytes: 16,
      sessionId: 'sess-spy',
    });

    // The whole-file hash pass (stream()) was NEVER invoked on resume — the
    // helper adopts the server digest instead of re-reading the source.
    expect(streamCalls).toBe(0);
    // The source was read ONLY for the single missing chunk range (the 8-byte
    // remainder [32, 40)).
    expect(sliceRanges).toEqual([[32, 40]]);
    expect(putBodies).toHaveLength(1);
    expect(putBodies[0]!.index).toBe(2);
    expect(putBodies[0]!.bytes.byteLength).toBe(SERVER_TOTAL - 2 * SERVER_CHUNK);
    // The returned digest is the SERVER-declared one, NOT a hash recomputed over
    // the local source.
    expect(result.sha256).toBe(SERVER_SHA);
    expect(result.sha256).not.toBe(bytesToHex(nobleSha256(localBytes)));
    expect(result.bytes).toBe(SERVER_TOTAL);
    expect(result.uri).toBe(`ar://${'Z'.repeat(43)}`);
  });

  // The gateway has the file already. What storing it cost stands in the answer
  // to the completion only, so that is asked for again; the source is not read.
  it.each([
    {
      name: 'names the charge of a session that was completed before',
      complete: { charged_usd_micros: 35 },
      charge: 35,
    },
    {
      name: 'still returns the stored file when the gateway does not complete a session twice',
      complete: undefined,
      charge: undefined,
    },
  ])('$name', async ({ complete, charge }) => {
    const SERVER_SHA = 'cd'.repeat(32);
    let streamCalls = 0;
    let sliceCalls = 0;
    const localBytes = new Uint8Array(40).fill(0x9e);
    const spySource = {
      size: localBytes.byteLength,
      slice(start: number, end: number): Uint8Array {
        sliceCalls++;
        return localBytes.subarray(start, end);
      },
      stream(): AsyncIterable<Uint8Array> {
        streamCalls++;
        return (async function* () {
          yield localBytes;
        })();
      },
    };

    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (path.match(/\/sessions\/([^/]+)$/) && method === 'GET') {
        return jsonResponse({
          session_id: 'sess-done',
          state: 'completed',
          sha256: SERVER_SHA,
          total_bytes: 40,
          chunk_bytes: 16,
          chunk_count: 3,
          received: [0, 1, 2],
          missing: [],
          expires_at: '2026-06-09T00:00:00Z',
          attempt_id: null,
          uri: `ar://${'Q'.repeat(43)}`,
        });
      }
      if (path.endsWith('/sessions/sess-done/complete') && method === 'POST') {
        if (complete === undefined) return problemResponse('conflict', 409);
        return jsonResponse({
          ok: true,
          uri: `ar://${'Q'.repeat(43)}`,
          sha256: SERVER_SHA,
          bytes: 40,
          ...complete,
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const client = makeClient(fetchMock);

    const result = await client.poe.uploadResumable({
      source: spySource,
      threshold: 16,
      chunkBytes: 16,
      sessionId: 'sess-done',
    });

    expect(result.uri).toBe(`ar://${'Q'.repeat(43)}`);
    expect(result.sha256).toBe(SERVER_SHA);
    expect(result.bytes).toBe(40);
    expect(result.chargedUsdMicros).toBe(charge);
    // Neither the whole-file hash pass nor any chunk read touched the local source.
    expect(streamCalls).toBe(0);
    expect(sliceCalls).toBe(0);
  });
});

describe('uploadResumable — create-time dedup', () => {
  it('short-circuits with the existing uri and uploads nothing', async () => {
    const gw = makeFakeGateway({
      chunkBytes: 16,
      dedupOnCreate: { uri: `ar://${'D'.repeat(43)}` },
    });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x11);
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
    });

    expect(result.deduplicated).toBe(true);
    expect(result.chargedUsdMicros).toBe(0);
    expect(result.uri).toBe(`ar://${'D'.repeat(43)}`);
    expect(gw.calls.create).toBe(1);
    expect(gw.calls.put).toBe(0);
    expect(gw.calls.complete).toBe(0);
  });
});

describe('uploadResumable — accepted completion', () => {
  it('polls the attempt endpoint to the terminal committed result', async () => {
    const gw = makeFakeGateway({
      chunkBytes: 16,
      acceptedComplete: { attemptId: 'att-77', finalUri: `ar://${'A'.repeat(43)}` },
    });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x22);
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
    });

    expect(result.uri).toBe(`ar://${'A'.repeat(43)}`);
    // The committed attempt's numeric bytes/sha256 flow through verbatim, and a
    // non-zero charge is not a dedup hit.
    expect(result.bytes).toBe(file.byteLength);
    expect(result.sha256).toBe(bytesToHex(nobleSha256(file)));
    expect(result.deduplicated).toBe(false);
    // Completed asynchronously: at least two attempt polls (reserved then committed).
    expect(gw.calls.attempt).toBeGreaterThanOrEqual(2);
  });

  it('treats a committed attempt with charged_usd_micros === 0 as a dedup hit', async () => {
    const gw = makeFakeGateway({
      chunkBytes: 16,
      acceptedComplete: { attemptId: 'att-dd', finalUri: `ar://${'E'.repeat(43)}`, charged: 0 },
    });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x44);
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
    });

    // A committed attempt that charged the number 0 deduped against stored bytes.
    expect(result.uri).toBe(`ar://${'E'.repeat(43)}`);
    expect(result.deduplicated).toBe(true);
    expect(result.chargedUsdMicros).toBe(0);
  });

  it('fails with the released reason when the polled attempt is released', async () => {
    // The attempt endpoint reaches 'released' (terminal failure) instead of
    // 'committed'; the helper surfaces the server's reason and does not return a uri.
    let polls = 0;
    let deletes = 0;
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (path.endsWith('/poe/uploads/sessions') && method === 'POST') {
        const body = JSON.parse(init!.body as string) as { total_bytes: number };
        return jsonResponse(
          {
            session_id: 'sess-rel',
            chunk_bytes: 16,
            chunk_count: Math.ceil(body.total_bytes / 16),
            received: [],
            expires_at: '2026-06-09T00:00:00Z',
            max_chunk_bytes: 94_371_840,
          },
          201,
        );
      }
      if (path.match(/\/sessions\/[^/]+\/chunks\/(\d+)$/) && method === 'PUT') {
        const idx = Number(path.match(/\/chunks\/(\d+)$/)![1]);
        return jsonResponse({ index: idx, received: [idx], remaining: 0, complete: true });
      }
      if (path.match(/\/sessions\/[^/]+\/complete$/) && method === 'POST') {
        return jsonResponse({ accepted: true, attempt_id: 'att-rel' });
      }
      // A released attempt is the gateway's verdict on the session, so the
      // driver deletes it.
      if (path.match(/\/sessions\/([^/]+)$/) && method === 'DELETE') {
        deletes++;
        return new Response(null, { status: 204 });
      }
      if (path.match(/\/uploads\/attempts\/([^/]+)$/) && method === 'GET') {
        polls++;
        if (polls < 2) {
          return jsonResponse({
            attempt_id: 'att-rel',
            state: 'reserved',
            sha256: '00'.repeat(32),
            bytes: 16,
            backend: 'arweave',
          });
        }
        return jsonResponse({
          attempt_id: 'att-rel',
          state: 'released',
          sha256: '00'.repeat(32),
          bytes: 16,
          backend: 'arweave',
          reason: 'provider_rejected',
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const client = makeClient(fetchMock);

    const file = new Uint8Array(16).fill(0x55);
    await expect(
      client.poe.uploadResumable({ source: file, threshold: 8, chunkBytes: 16 }),
    ).rejects.toMatchObject({
      code: 'ATTEMPT_FAILED',
      attemptId: 'att-rel',
      message: expect.stringContaining('provider_rejected'),
    });
    expect(deletes).toBe(1);
  });
});

describe('uploadResumable — funding error at create', () => {
  // All three 402 funding codes the gateway emits are one condition to the
  // caller: the account cannot fund the operation. Each MUST surface as the same
  // typed funding error (InsufficientFundsError), matching the Rust SDK.
  it.each(['insufficient-funds', 'insufficient-storage-credit', 'no-funding-grant'])(
    'surfaces the 402 %s code as InsufficientFundsError before any bytes flow',
    async (code) => {
      const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
        const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
        if (
          path.endsWith('/poe/uploads/sessions') &&
          (init?.method ?? '').toUpperCase() === 'POST'
        ) {
          return problemResponse(code, 402, 'the account cannot fund this upload');
        }
        throw new Error(`unexpected ${path}`);
      });
      const client = makeClient(fetchMock);

      const file = new Uint8Array(40).fill(0x33);
      const err = await client.poe
        .uploadResumable({ source: file, threshold: 16, chunkBytes: 16 })
        .then(
          () => {
            throw new Error('expected the funding error to reject');
          },
          (e: unknown) => e,
        );
      expect(err).toBeInstanceOf(InsufficientFundsError);
      expect((err as InsufficientFundsError).httpStatus).toBe(402);
      expect((err as InsufficientFundsError).code).toBe(code);
      // No chunk PUT was attempted.
      expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/chunks/'))).toBe(false);
    },
  );
});

describe('uploadResumable — a refusal is not retried', () => {
  // A deterministic 4xx on a chunk PUT (400 chunk-size-mismatch, 400
  // chunk-digest-mismatch, 409 chunk-conflict) cannot be fixed by resending the
  // same bytes: the helper must FAIL FAST with the real problem code and NOT
  // retry. Only passing failures (5xx/429/408/network/timeout) are retried.
  // The refusal is about that one request: the session and the chunks it
  // already holds stay.
  it.each([
    ['chunk-size-mismatch', 400],
    ['chunk-digest-mismatch', 400],
    ['chunk-conflict', 409],
  ])(
    'sends a %s (%d) chunk PUT once, raises the typed error and keeps the session',
    async (code, status) => {
      let putCount = 0;
      let deletes = 0;
      const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
        const path = requestPath(url);
        const method = requestMethod(init);
        if (path.endsWith('/poe/uploads/sessions') && method === 'POST') {
          const body = JSON.parse(init!.body as string) as { total_bytes: number };
          return jsonResponse(
            {
              session_id: 'sess-term',
              chunk_bytes: 16,
              chunk_count: Math.ceil(body.total_bytes / 16),
              received: [],
              expires_at: '2026-06-09T00:00:00Z',
              max_chunk_bytes: 94_371_840,
            },
            201,
          );
        }
        if (path.match(/\/sessions\/[^/]+\/chunks\/(\d+)$/) && method === 'PUT') {
          putCount++;
          return problemResponse(code, status);
        }
        if (path.match(/\/sessions\/([^/]+)$/) && method === 'DELETE') {
          deletes++;
          return new Response(null, { status: 204 });
        }
        throw new Error(`unexpected ${method} ${path}`);
      });
      const client = makeClient(fetchMock);

      const file = new Uint8Array(40).fill(0x66);
      const error = await rejection(
        client.poe.uploadResumable({
          source: file,
          threshold: 16,
          chunkBytes: 16,
          parallelism: 1,
          // A generous retry budget; a refusal must short-circuit it.
          maxRetries: 5,
        }),
      );
      expect(error).toBeInstanceOf(Label309HttpError);
      expect(error).toMatchObject({ code, httpStatus: status });
      // Exactly one PUT for the first chunk: the refusal was not retried.
      expect(putCount).toBe(1);
      expect(deletes).toBe(0);
      expect(sessionLeftBy(error)).toBe('sess-term');
    },
  );
});

describe('uploadResumable — a passing failure is retried', () => {
  it('sends a chunk again after a network error, a timeout and a 429 with Retry-After', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'T'.repeat(43)}` });
    const original = gw.fetchMock.getMockImplementation()!;
    const firstChunkAttempts: number[] = [];
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/chunks/0')) {
        firstChunkAttempts.push(performance.now());
        switch (firstChunkAttempts.length) {
          case 1:
            // The connection breaks before any answer.
            throw new TypeError('fetch failed');
          case 2:
            // No answer at all: only the client's own time limit ends this.
            return new Promise<Response>(() => undefined);
          case 3:
            return new Response(null, { status: 429, headers: { 'retry-after': '1' } });
          default:
        }
      }
      return original(url, init);
    });
    // A 16-byte chunk adds nothing to the base limit, so each request gets 40 ms.
    const client = makeClient(gw.fetchMock, { requestMs: 40 });

    const file = new Uint8Array(40);
    for (let i = 0; i < file.length; i++) file[i] = (i * 3) & 0xff;
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      parallelism: 1,
    });

    expect(result.uri).toBe(`ar://${'T'.repeat(43)}`);
    expect(firstChunkAttempts).toHaveLength(4);
    expect(bytesToHex(gw.assembled())).toBe(bytesToHex(file));
    // The gateway asked for a second of patience; the chunk was not sent again
    // any sooner (a little slack for timer granularity).
    expect(firstChunkAttempts[3]! - firstChunkAttempts[2]!).toBeGreaterThanOrEqual(990);
    // Nothing was given up on: the session was never deleted.
    expect(gw.calls.abandon).toBe(0);
  });

  it('asks for completion again after a 502 and returns the stored result', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'B'.repeat(43)}` });
    const original = gw.fetchMock.getMockImplementation()!;
    let completes = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/complete')) {
        completes++;
        if (completes === 1) return problemResponse('bad-gateway', 502);
      }
      return original(url, init);
    });
    const client = makeClient(gw.fetchMock);

    const result = await client.poe.uploadResumable({
      source: new Uint8Array(40).fill(0x31),
      threshold: 16,
      chunkBytes: 16,
    });

    expect(result.uri).toBe(`ar://${'B'.repeat(43)}`);
    expect(completes).toBe(2);
    // The completion carries no idempotency key the caller did not give.
    const completeCalls = gw.fetchMock.mock.calls.filter(([url]) =>
      requestPath(url as string).endsWith('/complete'),
    );
    for (const [, init] of completeCalls) {
      expect(((init as RequestInit).headers as Headers).has('idempotency-key')).toBe(false);
    }
    expect(gw.calls.abandon).toBe(0);
  });

  it('forwards the caller idempotency key on the completion, on every try', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    const keys: Array<string | null> = [];
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/complete')) {
        keys.push((init!.headers as Headers).get('idempotency-key'));
        if (keys.length === 1) return problemResponse('service-unavailable', 503);
      }
      return original(url, init);
    });

    await makeClient(gw.fetchMock).poe.uploadResumable({
      source: new Uint8Array(40).fill(0x32),
      threshold: 16,
      chunkBytes: 16,
      idempotencyKey: 'caller-key-1',
    });

    expect(keys).toEqual(['caller-key-1', 'caller-key-1']);
  });
});

describe('uploadResumable — retries used up keep the session', () => {
  it('a chunk that keeps failing leaves the session on the gateway and names it', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    let failingPuts = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/chunks/1')) {
        failingPuts++;
        return problemResponse('service-unavailable', 503);
      }
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x41),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        maxRetries: 1,
      }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    // The failure that used up the retries rides along as the cause.
    expect((error as Error).cause).toMatchObject({ httpStatus: 503 });
    // One try plus one retry, then the driver stopped: no later chunk, no delete.
    expect(failingPuts).toBe(2);
    expect(gw.calls.put).toBe(1);
    expect(gw.calls.complete).toBe(0);
    expect(gw.calls.abandon).toBe(0);
  });

  it('a completion that keeps failing leaves the fully uploaded session in place', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    let completes = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/complete')) {
        completes++;
        return problemResponse('bad-gateway', 502);
      }
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x42),
        threshold: 16,
        chunkBytes: 16,
        maxRetries: 1,
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toMatchObject({ httpStatus: 502 });
    expect(completes).toBe(2);
    // Every chunk is stored and stays stored.
    expect(gw.calls.put).toBe(3);
    expect(gw.calls.abandon).toBe(0);
  });

  it('a time limit reached on every try is reported as the cause', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).includes('/chunks/')) return new Promise<Response>(() => undefined);
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock, { requestMs: 30 }).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x43),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        maxRetries: 0,
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toBeInstanceOf(RequestTimeoutError);
    expect(gw.calls.abandon).toBe(0);
  });

  it('a source that cannot be read leaves the session in place', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const bytes = new Uint8Array(40).fill(0x44);
    const readError = new Error('disk went away');
    const source = {
      size: bytes.byteLength,
      slice(start: number, end: number): Uint8Array {
        if (start >= 16) throw readError;
        return bytes.subarray(start, end);
      },
      stream(): AsyncIterable<Uint8Array> {
        return (async function* () {
          yield bytes;
        })();
      },
    };

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source,
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toBe(readError);
    expect(gw.calls.put).toBe(1);
    expect(gw.calls.abandon).toBe(0);
  });
});

describe('uploadResumable — one failing lane stops the others', () => {
  it('sends no further chunk and reports no further progress after a refusal', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    const putIndices: number[] = [];
    let releaseSlowChunk: (() => void) | undefined;
    gw.fetchMock.mockImplementation(async (url, init) => {
      const match = requestPath(url).match(/\/chunks\/(\d+)$/);
      if (match) {
        const index = Number(match[1]);
        putIndices.push(index);
        // Chunk 0 is in flight (and would succeed) while chunk 1 is refused.
        if (index === 0) {
          await new Promise<void>((resolve) => {
            releaseSlowChunk = resolve;
          });
        }
        if (index === 1) return problemResponse('chunk-digest-mismatch', 400);
      }
      return original(url, init);
    });

    let progressCalls = 0;
    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        // Six chunks across two lanes.
        source: new Uint8Array(96).fill(0x51),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 2,
        onProgress: () => {
          progressCalls++;
        },
      }),
    );
    expect(error).toMatchObject({ code: 'chunk-digest-mismatch', httpStatus: 400 });

    // Let the chunk that was in flight finish on the gateway side, and give
    // any lane that was still running time to show itself.
    releaseSlowChunk?.();
    await new Promise((resolve) => setTimeout(resolve, 30));

    expect([...putIndices].sort()).toEqual([0, 1]);
    expect(progressCalls).toBe(0);
  });
});

describe('uploadResumable — progress reporting', () => {
  it('fires onProgress once per chunk with a monotonically growing byte count', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'P'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    // 40 bytes / 16-byte chunks => 3 chunks (16, 16, 8).
    const file = new Uint8Array(40).fill(0x5a);
    const progress: Array<{ bytesSent: number; totalBytes: number; chunksTotal: number }> = [];
    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      parallelism: 1, // deterministic order for the assertion
      onProgress: (p) => progress.push({ ...p }),
    });

    expect(result.uri).toBe(`ar://${'P'.repeat(43)}`);
    // One callback per chunk; bytesSent reaches the full file size.
    expect(progress).toHaveLength(3);
    expect(progress.map((p) => p.bytesSent)).toEqual([16, 32, 40]);
    expect(progress.every((p) => p.totalBytes === 40 && p.chunksTotal === 3)).toBe(true);
  });

  it('accumulates progress across all parallel chunks regardless of order', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'Q'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x5b);
    let maxBytes = 0;
    let count = 0;
    await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      parallelism: 4,
      onProgress: (p) => {
        count++;
        maxBytes = Math.max(maxBytes, p.bytesSent);
      },
    });
    // 3 chunks => 3 callbacks; the final cumulative byte count is the whole file.
    expect(count).toBe(3);
    expect(maxBytes).toBe(40);
  });

  it('the single-shot path reports a single terminal 100% progress', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'S'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    const small = new Uint8Array(8).fill(0xab);
    const progress: Array<{ bytesSent: number; totalBytes: number; chunksTotal: number }> = [];
    const result = await client.poe.uploadResumable({
      source: small,
      threshold: 64,
      onProgress: (p) => progress.push({ ...p }),
    });

    expect(result.mode).toBe('single-shot');
    // Exactly one callback, at 100%, with a single-chunk grid.
    expect(progress).toHaveLength(1);
    expect(progress[0]).toEqual({
      bytesSent: result.bytes,
      totalBytes: result.bytes,
      chunkIndex: 0,
      chunksTotal: 1,
    });
  });
});

describe('uploadResumable — early session id', () => {
  it('fires onSessionCreated with the session id before any chunk PUT', async () => {
    let sessionIdAtCallback: string | null = null;
    let putsAtCallback = -1;
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'I'.repeat(43)}` });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x5c);
    await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      onSessionCreated: (sid) => {
        sessionIdAtCallback = sid;
        putsAtCallback = gw.calls.put;
      },
    });

    // The callback fired with the server-issued id, and BEFORE any chunk PUT.
    expect(sessionIdAtCallback).toBe('sess-0001');
    expect(putsAtCallback).toBe(0);
  });

  it('does NOT fire onSessionCreated on the single-shot path or a create-time dedup', async () => {
    // Single-shot: no session exists.
    const gwSmall = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'S'.repeat(43)}` });
    let smallFired = false;
    await makeClient(gwSmall.fetchMock).poe.uploadResumable({
      source: new Uint8Array(8).fill(1),
      threshold: 64,
      onSessionCreated: () => {
        smallFired = true;
      },
    });
    expect(smallFired).toBe(false);

    // Create-time dedup: the create short-circuits before a session id is issued.
    const gwDedup = makeFakeGateway({
      chunkBytes: 16,
      dedupOnCreate: { uri: `ar://${'D'.repeat(43)}` },
    });
    let dedupFired = false;
    const result = await makeClient(gwDedup.fetchMock).poe.uploadResumable({
      source: new Uint8Array(40).fill(2),
      threshold: 16,
      chunkBytes: 16,
      onSessionCreated: () => {
        dedupFired = true;
      },
    });
    expect(result.deduplicated).toBe(true);
    expect(dedupFired).toBe(false);
  });
});

describe('uploadResumable — a session is deleted only when it is of no further use', () => {
  it('on cancel during chunk upload, DELETEs the session and rejects with the abort reason', async () => {
    const ac = new AbortController();
    const reason = new Error('the user closed the tab');
    const gw = makeFakeGateway({ chunkBytes: 16, uri: `ar://${'A'.repeat(43)}` });
    const original = gw.fetchMock.getMockImplementation()!;
    // Cancel once the first chunk PUT is in flight.
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).includes('/chunks/')) {
        ac.abort(reason);
        return new Promise<Response>(() => undefined);
      }
      return original(url, init);
    });
    const client = makeClient(gw.fetchMock);

    const file = new Uint8Array(40).fill(0x77);
    await expect(
      client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        signal: ac.signal,
      }),
    ).rejects.toBe(reason);

    // The session was created, then deleted exactly once on cancel.
    expect(gw.calls.create).toBe(1);
    expect(gw.calls.abandon).toBe(1);
  });

  it('a cancel without a reason of its own rejects with the ABORTED code', async () => {
    const ac = new AbortController();
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).includes('/chunks/')) {
        ac.abort('stop');
        return new Promise<Response>(() => undefined);
      }
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x78),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        signal: ac.signal,
      }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'ABORTED' });
    expect(gw.calls.abandon).toBe(1);
  });

  it('a DELETE that fails does not replace the cancel', async () => {
    const ac = new AbortController();
    const reason = new Error('cancelled by the caller');
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    let deletes = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      const path = requestPath(url);
      if (path.match(/\/sessions\/([^/]+)$/) && requestMethod(init) === 'DELETE') {
        deletes++;
        return problemResponse('internal-error', 500);
      }
      if (path.includes('/chunks/')) {
        ac.abort(reason);
        return new Promise<Response>(() => undefined);
      }
      return original(url, init);
    });

    await expect(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x88),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        signal: ac.signal,
      }),
    ).rejects.toBe(reason);
    expect(deletes).toBe(1);
  });

  it('a DELETE that fails does not replace the refusal that caused it', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    let deletes = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      const path = requestPath(url);
      if (path.match(/\/sessions\/([^/]+)$/) && requestMethod(init) === 'DELETE') {
        deletes++;
        throw new TypeError('fetch failed');
      }
      // The assembled bytes do not hash to what the session declared.
      if (path.endsWith('/complete')) return problemResponse('sha256-mismatch', 400);
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x89),
        threshold: 16,
        chunkBytes: 16,
      }),
    );

    expect(error).toBeInstanceOf(Label309HttpError);
    expect(error).toMatchObject({ code: 'sha256-mismatch', httpStatus: 400 });
    expect(deletes).toBe(1);
  });

  it('keeps the session when onSessionCreated throws, and names it', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const client = makeClient(gw.fetchMock);

    const callbackError = new Error('caller persistence failed');
    const file = new Uint8Array(40).fill(0x99);
    const error = await rejection(
      client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        onSessionCreated: () => {
          throw callbackError;
        },
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toBe(callbackError);
    // The session exists and nothing was sent into it; it is not deleted, so
    // the caller can still continue it.
    expect(gw.calls.create).toBe(1);
    expect(gw.calls.put).toBe(0);
    expect(gw.calls.abandon).toBe(0);
  });

  it('keeps the session when onSessionCreated passes on a refusal of another request', async () => {
    // A caller may save the id through this very client. What the gateway says
    // about that request says nothing about the upload.
    const elsewhere = await rejection(
      makeClient(vi.fn(async () => problemResponse('not-found', 404))).poe.uploadResumable({
        source: new Uint8Array(40),
        threshold: 16,
      }),
    );
    const gw = makeFakeGateway({ chunkBytes: 16 });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x97),
        threshold: 16,
        chunkBytes: 16,
        onSessionCreated: () => Promise.reject(elsewhere),
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001', cause: elsewhere });
    expect(gw.calls.put).toBe(0);
    expect(gw.calls.abandon).toBe(0);
  });

  it('waits for onSessionCreated before it sends a byte, and stops when it rejects', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const client = makeClient(gw.fetchMock);
    const file = new Uint8Array(40).fill(0x98);
    const upload = (onSessionCreated: () => Promise<void>) =>
      client.poe.uploadResumable({ source: file, threshold: 16, chunkBytes: 16, onSessionCreated });

    let sentWhileSaving = -1;
    await upload(async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
      sentWhileSaving = gw.calls.put;
    });
    expect(sentWhileSaving).toBe(0);

    const notSaved = new Error('the disk is full');
    const putsBefore = gw.calls.put;
    const error = await rejection(upload(() => Promise.reject(notSaved)));
    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toBe(notSaved);
    expect(gw.calls.put).toBe(putsBefore);
  });

  it('keeps the session when onProgress throws, and stops sending', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const client = makeClient(gw.fetchMock);

    const callbackError = new Error('progress sink failed');
    const file = new Uint8Array(40).fill(0xaa);
    const error = await rejection(
      client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        onProgress: () => {
          throw callbackError;
        },
      }),
    );

    expect(error).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-0001' });
    expect((error as Error).cause).toBe(callbackError);
    // The first stored chunk fired the callback; nothing followed it.
    expect(gw.calls.put).toBe(1);
    expect(gw.calls.abandon).toBe(0);
  });
});

describe('uploadResumable: a refusal that is not about the session keeps it', () => {
  // A wrong key, an empty balance, a missing scope or an idempotency key that
  // was used before say something about the request, nothing about the bytes
  // the session holds. The session must outlive them, so that putting the
  // request right is all it takes to finish.
  const ACCOUNT_REFUSALS: ReadonlyArray<[number, string]> = [
    [401, 'unauthorized'],
    [402, 'insufficient-funds'],
    [403, 'insufficient-scope'],
    [409, 'idempotency-key-conflict'],
  ];

  /** A gateway that answers the matching requests with a refusal until `account.ok` is set. */
  function gatewayRefusing(
    matches: (path: string, method: string) => boolean,
    status: number,
    code: string,
  ) {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    const account = { ok: false };
    let refused = 0;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (!account.ok && matches(requestPath(url), requestMethod(init))) {
        refused++;
        return problemResponse(code, status);
      }
      return original(url, init);
    });
    return { gw, account, refusals: (): number => refused };
  }

  it.each(ACCOUNT_REFUSALS)(
    'a %i on a chunk is raised once as the typed error, and the session finishes after the account is put right',
    async (status, code) => {
      const { gw, account, refusals } = gatewayRefusing(
        (path) => path.endsWith('/chunks/1'),
        status,
        code,
      );
      const client = makeClient(gw.fetchMock);
      const file = new Uint8Array(40).fill(0x71);
      let sessionId: string | undefined;

      const error = await rejection(
        client.poe.uploadResumable({
          source: file,
          threshold: 16,
          chunkBytes: 16,
          parallelism: 1,
          maxRetries: 3,
          onSessionCreated: (id) => {
            sessionId = id;
          },
        }),
      );

      // The gateway's own verdict, unwrapped and not asked for twice.
      expect(error).toBeInstanceOf(Label309HttpError);
      expect(error).toMatchObject({ httpStatus: status, code });
      expect(refusals()).toBe(1);
      // Chunk 0 is stored and stays stored: nothing was deleted.
      expect(gw.calls.put).toBe(1);
      expect(gw.calls.abandon).toBe(0);
      expect(gw.calls.complete).toBe(0);
      expect(sessionLeftBy(error)).toBe(sessionId);

      account.ok = true;
      const result = await client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        sessionId: sessionId!,
      });

      // Only the two chunks that were still missing went up; no second session.
      expect(gw.calls.put).toBe(3);
      expect(gw.calls.create).toBe(1);
      expect(result.uri).toBe(`ar://${'C'.repeat(43)}`);
    },
  );

  it.each(ACCOUNT_REFUSALS)(
    'a %i on completion leaves the fully uploaded session, which then completes without a chunk',
    async (status, code) => {
      const { gw, account, refusals } = gatewayRefusing(
        (path) => path.endsWith('/complete'),
        status,
        code,
      );
      const client = makeClient(gw.fetchMock);
      const file = new Uint8Array(40).fill(0x72);
      let sessionId: string | undefined;

      const error = await rejection(
        client.poe.uploadResumable({
          source: file,
          threshold: 16,
          chunkBytes: 16,
          maxRetries: 3,
          onSessionCreated: (id) => {
            sessionId = id;
          },
        }),
      );

      expect(error).toBeInstanceOf(Label309HttpError);
      expect(error).toMatchObject({ httpStatus: status, code });
      if (status === 402) expect(error).toBeInstanceOf(InsufficientFundsError);
      expect(refusals()).toBe(1);
      expect(gw.calls.put).toBe(3);
      expect(gw.calls.abandon).toBe(0);
      expect(sessionLeftBy(error)).toBe(sessionId);

      account.ok = true;
      const result = await client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        sessionId: sessionId!,
      });

      // Nothing is uploaded again: one status read, one completion.
      expect(gw.calls.put).toBe(3);
      expect(gw.calls.create).toBe(1);
      expect(result.uri).toBe(`ar://${'C'.repeat(43)}`);
    },
  );

  it.each(ACCOUNT_REFUSALS)(
    'a %i while following the stored attempt leaves the session',
    async (status, code) => {
      const gw = makeFakeGateway({
        chunkBytes: 16,
        acceptedComplete: { attemptId: 'att-acct', finalUri: `ar://${'F'.repeat(43)}` },
      });
      const original = gw.fetchMock.getMockImplementation()!;
      gw.fetchMock.mockImplementation(async (url, init) => {
        if (requestPath(url).includes('/uploads/attempts/')) return problemResponse(code, status);
        return original(url, init);
      });

      const error = await rejection(
        makeClient(gw.fetchMock).poe.uploadResumable({
          source: new Uint8Array(40).fill(0x73),
          threshold: 16,
          chunkBytes: 16,
        }),
      );

      expect(error).toMatchObject({ httpStatus: status, code });
      expect(gw.calls.abandon).toBe(0);
      expect(sessionLeftBy(error)).toBe('sess-0001');
    },
  );

  it.each(ACCOUNT_REFUSALS)(
    'a %i on the status read of a resume sends nothing and deletes nothing',
    async (status, code) => {
      const { gw, refusals } = gatewayRefusing(
        (path, method) => /\/sessions\/[^/]+$/.test(path) && method === 'GET',
        status,
        code,
      );

      const error = await rejection(
        makeClient(gw.fetchMock).poe.uploadResumable({
          source: new Uint8Array(40).fill(0x74),
          threshold: 16,
          chunkBytes: 16,
          sessionId: 'sess-0001',
          maxRetries: 3,
        }),
      );

      expect(error).toMatchObject({ httpStatus: status, code });
      expect(refusals()).toBe(1);
      expect(gw.fetchMock).toHaveBeenCalledTimes(1);
      expect(gw.calls.abandon).toBe(0);
      expect(sessionLeftBy(error)).toBe('sess-0001');
    },
  );

  it('an attempt the gateway does not know says nothing against the session', async () => {
    const gw = makeFakeGateway({
      chunkBytes: 16,
      acceptedComplete: { attemptId: 'att-lost', finalUri: `ar://${'F'.repeat(43)}` },
    });
    const original = gw.fetchMock.getMockImplementation()!;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).includes('/uploads/attempts/')) return problemResponse('not-found', 404);
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x76),
        threshold: 16,
        chunkBytes: 16,
      }),
    );

    expect(error).toMatchObject({ httpStatus: 404, code: 'not-found' });
    expect(gw.calls.abandon).toBe(0);
    expect(sessionLeftBy(error)).toBe('sess-0001');
  });

  it('a 404 that is not the gateway speaking is not taken for the end of the session', async () => {
    const { gw } = gatewayRefusing((path) => path.endsWith('/chunks/1'), 404, 'not-found');
    const original = gw.fetchMock.getMockImplementation()!;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (requestPath(url).endsWith('/chunks/1')) {
        return new Response('<html>no such page</html>', { status: 404 });
      }
      return original(url, init);
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x77),
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
      }),
    );

    expect(error).toMatchObject({ httpStatus: 404 });
    expect(gw.calls.abandon).toBe(0);
    expect(sessionLeftBy(error)).toBe('sess-0001');
  });

  // The answers with which the gateway says the session itself is over.
  it.each([
    [400, 'sha256-mismatch'],
    [422, 'storage-rejected'],
    [410, 'session-expired'],
    [404, 'not-found'],
  ])('a %i %s deletes the session and leaves none to continue', async (status, code) => {
    const { gw } = gatewayRefusing((path) => path.endsWith('/complete'), status, code);

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: new Uint8Array(40).fill(0x75),
        threshold: 16,
        chunkBytes: 16,
      }),
    );

    expect(error).toMatchObject({ httpStatus: status, code });
    expect(gw.calls.abandon).toBe(1);
    expect(sessionLeftBy(error)).toBeUndefined();
  });
});

describe('uploadResumable: a resume checks the digest the caller knows', () => {
  const file = new Uint8Array(40).fill(0x5a);
  const fileSha256 = bytesToHex(nobleSha256(file));

  /** Open a session for `file` with one chunk stored, as an interrupted upload leaves it. */
  async function interruptedSession() {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const original = gw.fetchMock.getMockImplementation()!;
    let broken = true;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (broken && requestPath(url).endsWith('/chunks/1')) throw new TypeError('fetch failed');
      return original(url, init);
    });
    const client = makeClient(gw.fetchMock);
    const error = await rejection(
      client.poe.uploadResumable({
        source: file,
        threshold: 16,
        chunkBytes: 16,
        parallelism: 1,
        maxRetries: 0,
      }),
    );
    broken = false;
    return { gw, client, sessionId: sessionLeftBy(error)! };
  }

  it('refuses a session of other content of the same size before anything is sent', async () => {
    const { gw, client, sessionId } = await interruptedSession();
    const before = { ...gw.calls };
    const other = new Uint8Array(40).fill(0x5b);

    const error = await rejection(
      client.poe.uploadResumable({
        source: other,
        threshold: 16,
        chunkBytes: 16,
        sessionId,
        expectedSha256: bytesToHex(nobleSha256(other)),
      }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'SOURCE_MISMATCH', sessionId });
    // One status read; no chunk, no completion, no delete.
    expect(gw.calls).toEqual({ ...before, status: before.status + 1 });
  });

  it('continues the session when the digest is the one it was created for', async () => {
    const { gw, client, sessionId } = await interruptedSession();

    const result = await client.poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      sessionId,
      expectedSha256: fileSha256.toUpperCase(),
    });

    expect(result.sha256).toBe(fileSha256);
    expect(gw.calls.create).toBe(1);
    expect(gw.assembled()).toEqual(file);
  });
});

describe('uploadResumable: a new upload checks the digest the caller knows', () => {
  const file = new Uint8Array(40).fill(0x5a);
  const edited = new Uint8Array(40).fill(0x5b);
  const fileSha256 = bytesToHex(nobleSha256(file));

  it.each([
    { path: 'one request', threshold: 64 },
    { path: 'a session', threshold: 16 },
  ])('refuses a file that changed since, before any request ($path)', async ({ threshold }) => {
    const gw = makeFakeGateway({ chunkBytes: 16 });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({
        source: edited,
        threshold,
        chunkBytes: 16,
        expectedSha256: fileSha256,
      }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'SOURCE_MISMATCH' });
    expect(sessionLeftBy(error)).toBeUndefined();
    expect(gw.fetchMock).not.toHaveBeenCalled();
  });

  it('uploads the file the digest names, in either letter case', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });

    const result = await makeClient(gw.fetchMock).poe.uploadResumable({
      source: file,
      threshold: 16,
      chunkBytes: 16,
      expectedSha256: fileSha256.toUpperCase(),
    });

    expect(result.sha256).toBe(fileSha256);
    expect(gw.assembled()).toEqual(file);
  });
});

describe('uploadResumable: a repeated request sends the bytes of the first attempt', () => {
  it('a single-request upload repeated after a 503 carries the original bytes', async () => {
    const buffer = new Uint8Array(8).fill(0xa1);
    const original = buffer.slice();
    const sent: Uint8Array[] = [];
    const fetchMock = vi.fn(async (_url: string | URL, init?: RequestInit): Promise<Response> => {
      const part = (init!.body as FormData).get('file_0') as Blob;
      sent.push(new Uint8Array(await part.arrayBuffer()));
      if (sent.length === 1) {
        // The caller reuses its buffer while the first attempt is failing.
        buffer.fill(0xb2);
        return problemResponse('service-unavailable', 503);
      }
      return jsonResponse({
        uploads: [
          { idx: 0, ok: true, uri: `ar://${'S'.repeat(43)}`, ...(await uploadedFile(init)) },
        ],
      });
    });

    await makeClient(fetchMock).poe.uploadResumable({ source: buffer, threshold: 64 });

    expect(sent).toEqual([original, original]);
  });

  it('a chunk repeated after a 503 carries the bytes its digest was computed over', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16 });
    const inner = gw.fetchMock.getMockImplementation()!;
    const buffer = new Uint8Array(40).fill(0xc3);
    const original = buffer.slice();
    let failed = false;
    gw.fetchMock.mockImplementation(async (url, init) => {
      if (!failed && requestPath(url).endsWith('/chunks/2')) {
        failed = true;
        buffer.fill(0xd4, 32);
        return problemResponse('service-unavailable', 503);
      }
      return inner(url, init);
    });

    const result = await makeClient(gw.fetchMock).poe.uploadResumable({
      source: buffer,
      threshold: 16,
      chunkBytes: 16,
      parallelism: 1,
    });

    // The gateway checked every chunk against its digest header and the whole
    // file against the declared digest: both passed with the original bytes.
    expect(gw.assembled()).toEqual(original);
    expect(result.sha256).toBe(bytesToHex(nobleSha256(original)));
  });
});

describe('uploadResumable: the charge the gateway names', () => {
  const stored = (extra: Record<string, unknown>) =>
    vi.fn(async (_url: string | URL, init?: RequestInit): Promise<Response> =>
      jsonResponse({
        uploads: [
          {
            idx: 0,
            ok: true,
            uri: `ar://${'S'.repeat(43)}`,
            ...(await uploadedFile(init)),
            ...extra,
          },
        ],
      }),
    );
  const small = { source: new Uint8Array(8), threshold: 64 };

  it('is carried in the result of a single-request upload', async () => {
    const result = await makeClient(stored({ charged_usd_micros: 77 })).poe.uploadResumable(small);
    expect(result.chargedUsdMicros).toBe(77);
  });

  it('is absent when the answer names none, or not as a whole number', async () => {
    const unnamed = await makeClient(stored({})).poe.uploadResumable(small);
    const text = await makeClient(stored({ charged_usd_micros: '77' })).poe.uploadResumable(small);
    expect('chargedUsdMicros' in unnamed).toBe(false);
    expect('chargedUsdMicros' in text).toBe(false);
  });

  it('is carried from a session completion', async () => {
    const gw = makeFakeGateway({ chunkBytes: 16, completeCharged: 4100 });

    const result = await makeClient(gw.fetchMock).poe.uploadResumable({
      source: new Uint8Array(40).fill(1),
      threshold: 16,
      chunkBytes: 16,
    });

    expect(result.chargedUsdMicros).toBe(4100);
  });
});

describe('uploadResumable — a small file in one request', () => {
  const small = new Uint8Array(8).fill(0xab);
  const STORED = {
    idx: 0,
    ok: true,
    uri: `ar://${'S'.repeat(43)}`,
    sha256: bytesToHex(nobleSha256(small)),
    bytes: 8,
  };

  /** A gateway whose `/poe/uploads` answers come from the given list, in order. */
  function scriptedUploads(answers: ReadonlyArray<() => Response | Promise<Response>>) {
    const uploadHeaders: Headers[] = [];
    const attemptPolls: string[] = [];
    const attemptStates: unknown[] = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = requestPath(url);
      const method = requestMethod(init);
      if (path.endsWith('/poe/uploads') && method === 'POST') {
        const answer = answers[uploadHeaders.length];
        uploadHeaders.push(init!.headers as Headers);
        if (answer === undefined) throw new Error('more uploads than scripted');
        return answer();
      }
      const attempt = path.match(/\/uploads\/attempts\/([^/]+)$/);
      if (attempt && method === 'GET') {
        attemptPolls.push(attempt[1]!);
        const state = attemptStates.shift();
        if (state === undefined) throw new Error('more attempt polls than scripted');
        return jsonResponse(state);
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    return { fetchMock, uploadHeaders, attemptPolls, attemptStates };
  }

  const refused = (code: string) => (): Response =>
    jsonResponse({ uploads: [{ idx: 0, ok: false, error: { code, detail: code } }] });

  it('repeats the upload when the storage backend was momentarily unavailable', async () => {
    const gw = scriptedUploads([
      refused('service-unavailable'),
      () => jsonResponse({ uploads: [STORED] }),
    ]);

    const result = await makeClient(gw.fetchMock).poe.uploadResumable({
      source: small,
      threshold: 64,
    });

    expect(result).toMatchObject({ uri: STORED.uri, sha256: STORED.sha256, mode: 'single-shot' });
    // Two requests, and neither carries an idempotency key the caller never gave.
    expect(gw.uploadHeaders).toHaveLength(2);
    for (const headers of gw.uploadHeaders) expect(headers.has('idempotency-key')).toBe(false);
  });

  it('does not repeat an upload the gateway refused for a lasting reason', async () => {
    const gw = scriptedUploads([refused('content-rejected')]);

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({ source: small, threshold: 64 }),
    );

    expect(error).toBeInstanceOf(PartialUploadError);
    expect((error as PartialUploadError).failed).toEqual([
      { idx: 0, ok: false, error: { code: 'content-rejected', detail: 'content-rejected' } },
    ]);
    expect(gw.uploadHeaders).toHaveLength(1);
  });

  it('gives up after the retries are used and reports the refusal', async () => {
    const gw = scriptedUploads([refused('service-unavailable'), refused('service-unavailable')]);

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({ source: small, threshold: 64, maxRetries: 1 }),
    );

    expect(error).toBeInstanceOf(PartialUploadError);
    expect(gw.uploadHeaders).toHaveLength(2);
  });

  it('forwards a caller idempotency key unchanged', async () => {
    const gw = scriptedUploads([() => jsonResponse({ uploads: [STORED] })]);

    await makeClient(gw.fetchMock).poe.uploadResumable({
      source: small,
      threshold: 64,
      idempotencyKey: 'caller-key-7',
    });

    expect(gw.uploadHeaders[0]!.get('idempotency-key')).toBe('caller-key-7');
  });

  it('follows an accepted upload through reserved to committed', async () => {
    const gw = scriptedUploads([
      () => jsonResponse({ uploads: [{ idx: 0, accepted: true, attempt_id: 'att-small' }] }),
    ]);
    const attempt = {
      attempt_id: 'att-small',
      sha256: STORED.sha256,
      bytes: 8,
      backend: 'arweave',
    };
    gw.attemptStates.push(
      { ...attempt, state: 'reserved' },
      { ...attempt, state: 'committed', uri: `ar://${'K'.repeat(43)}`, charged_usd_micros: 5 },
    );

    const result = await makeClient(gw.fetchMock).poe.uploadResumable({
      source: small,
      threshold: 64,
    });

    expect(result).toEqual({
      uri: `ar://${'K'.repeat(43)}`,
      sha256: STORED.sha256,
      bytes: 8,
      deduplicated: false,
      chargedUsdMicros: 5,
      mode: 'single-shot',
    });
    expect(gw.attemptPolls).toEqual(['att-small', 'att-small']);
    // The upload itself was sent once; following it is a read.
    expect(gw.uploadHeaders).toHaveLength(1);
  });

  it('fails with the attempt id when an accepted upload is released', async () => {
    const gw = scriptedUploads([
      () => jsonResponse({ uploads: [{ idx: 0, accepted: true, attempt_id: 'att-gone' }] }),
    ]);
    gw.attemptStates.push({
      attempt_id: 'att-gone',
      state: 'released',
      sha256: '22'.repeat(32),
      bytes: 8,
      backend: 'arweave',
      reason: 'provider_rejected',
    });

    const error = await rejection(
      makeClient(gw.fetchMock).poe.uploadResumable({ source: small, threshold: 64 }),
    );

    expect(error).toBeInstanceOf(ResumableUploadError);
    expect(error).toMatchObject({ code: 'ATTEMPT_FAILED', attemptId: 'att-gone' });
    // There never was a session to continue.
    expect((error as ResumableUploadError).sessionId).toBeUndefined();
  });
});

describe('poe.abandonUploadSession', () => {
  it('DELETEs the session and resolves on 204', async () => {
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(typeof url === 'string' ? url : url.toString()).pathname;
      const method = (init?.method ?? 'GET').toUpperCase();
      expect(method).toBe('DELETE');
      expect(path).toBe('/api/v1/poe/uploads/sessions/sess-xyz');
      return new Response(null, { status: 204 });
    });
    await expect(
      makeClient(fetchMock).poe.abandonUploadSession('sess-xyz'),
    ).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('treats a 404/410 as already-gone (idempotent), not an error', async () => {
    for (const status of [404, 410]) {
      const fetchMock = vi
        .fn()
        .mockResolvedValue(problemResponse('not-found', status, 'no such upload session'));
      await expect(
        makeClient(fetchMock).poe.abandonUploadSession('sess-gone'),
      ).resolves.toBeUndefined();
    }
  });

  it('throws the typed error on a non-idempotent failure (e.g. 403)', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(problemResponse('forbidden', 403, 'not your session'));
    await expect(makeClient(fetchMock).poe.abandonUploadSession('sess-403')).rejects.toMatchObject({
      httpStatus: 403,
    });
  });
});
