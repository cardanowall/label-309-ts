// What a failed sealed publish leaves behind, and how the retry uses it.
//
// Sealing is randomized and storage is paid, so a failure must hand back the
// prepared seal, the receipts of the finished uploads, the session of an
// upload that was cut short and the record bytes once they exist. The tests
// drive a fake gateway and assert on the requests the retry does and does not
// make, and on the bytes it publishes.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';

import { describe, expect, it, vi } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';
import { getPublicKeyEd25519, signEd25519 } from '@cardanowall/crypto-core/sig';
import { deriveX25519KeypairFromSeed } from '@cardanowall/crypto-core/seed-derive';
import { validatePoeRecord } from '@cardanowall/poe-standard';

import { bytesToHex } from '../hex';
import { InsufficientFundsError } from './insufficient-funds-error';
import { InvalidUploadReceiptError } from './invalid-upload-receipt-error';
import { Label309Client } from './label-309-client';
import { MalformedResponseError } from './malformed-response-error';
import { MaxUsdExceededError } from './max-usd-exceeded-error';
import { PartialUploadError } from './partial-upload-error';
import { PublishError, priceAfterStoring, priceWhileStoring } from './publish';
import { DEFAULT_RESUMABLE_THRESHOLD_BYTES, ResumableUploadError } from './resumable-upload';
import {
  PreparedPassphraseSeal,
  PreparedSeal,
  SubmitSealedError,
  passphraseSealPrepare,
  preparedPassphraseSealFromJson,
  preparedPassphraseSealToJson,
  sealPrepare,
  type UploadReceipt,
} from './sealed';
import { ServiceUnavailableError } from './service-unavailable-error';
import type { QuoteResponse, Signer } from './types';
import { UnauthorizedError } from './unauthorized-error';

const QUOTE = {
  quote_id: '01956b41-7c00-7000-8000-000000000001',
  amount: '42',
  currency: 'USD',
  expires_at: '2100-01-01T00:00:00Z',
};

const PUBLISHED = {
  id: 'poe_06bqrjg0csvqfanaqexvqexvqc',
  tx_hash: null,
  status: 'submitting',
  items_count: 1,
  signed: false,
  sealed: true,
  items: [],
  conformance_profile: 'sealed',
  balance_after_usd_micros: '4500000',
};

const arUri = (fill: string): string => `ar://${fill.repeat(43)}`;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function unavailable(): Response {
  return new Response(
    JSON.stringify({ type: 'about:blank', title: 'x', status: 503, code: 'service-unavailable' }),
    { status: 503, headers: { 'content-type': 'application/problem+json' } },
  );
}

/** Answers a single-shot upload the way a gateway does: with the digest of the bytes it was sent. */
async function storedUpload(init: RequestInit | undefined, uri: string): Promise<Response> {
  const file = (init!.body as FormData).get('file_0') as Blob;
  const bytes = new Uint8Array(await file.arrayBuffer());
  return json({
    uploads: [{ idx: 0, ok: true, uri, sha256: bytesToHex(sha256(bytes)), bytes: bytes.length }],
  });
}

interface SeenRequest {
  readonly method: string;
  /** The path below the API base, e.g. `/poe/publish`. */
  readonly path: string;
  readonly init: RequestInit | undefined;
}

/**
 * A gateway driven by one routing function. Every request is recorded, so a
 * test can state exactly which calls a flow made.
 */
function gateway(route: (request: SeenRequest) => Response | Promise<Response>) {
  const seen: SeenRequest[] = [];
  const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit): Promise<Response> => {
    const pathname = new URL(typeof url === 'string' ? url : url.toString()).pathname;
    const request: SeenRequest = {
      method: (init?.method ?? 'GET').toUpperCase(),
      path: pathname.replace('/api/v1', ''),
      init,
    };
    seen.push(request);
    return route(request);
  });
  const client = new Label309Client({
    baseUrl: 'https://gateway.example/api/v1',
    apiKey: 'opaque-bearer-token',
    fetch: fetchMock as unknown as typeof globalThis.fetch,
  });
  return {
    client,
    seen,
    calls: (): string[] => seen.map((request) => `${request.method} ${request.path}`),
  };
}

function publishedRecordHex(request: SeenRequest): string {
  return (JSON.parse(request.init!.body as string) as { record: string }).record;
}

function recipients(count: number): Uint8Array[] {
  return Array.from(
    { length: count },
    (_, i) => deriveX25519KeypairFromSeed(new Uint8Array(32).fill(i + 1)).publicKey,
  );
}

function signer(): Signer {
  const seed = new Uint8Array(32).fill(0x42);
  return {
    signerPubkey: getPublicKeyEd25519({ seed }),
    sign: async (bytes) => signEd25519({ seed, message: bytes }),
  };
}

async function failure(promise: Promise<unknown>): Promise<SubmitSealedError> {
  const error = await promise.then(
    () => {
      throw new Error('expected the call to reject');
    },
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(SubmitSealedError);
  return error as SubmitSealedError;
}

describe('a publish that fails after the upload', () => {
  it('hands back the seal, the receipt and the record; the retry uploads nothing and publishes the same bytes', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'paid for once' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uri = arUri('P');
    let publishes = 0;
    const gw = gateway(({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        return storedUpload(init, uri);
      }
      if (path === '/poe/publish') {
        publishes++;
        return publishes === 1 ? unavailable() : json(PUBLISHED, 202);
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, signer: signer() }));

    // The publish was sent once: whether to send it again is the caller's call.
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads', 'POST /poe/publish']);
    expect(error.cause).toBeInstanceOf(ServiceUnavailableError);
    expect(error.prepared).toBe(prepared);
    expect(error.uploads.map((receipt) => receipt.uri)).toEqual([uri]);
    expect(error.uploadSession).toBeUndefined();
    expect(error.recordBytes).toBeInstanceOf(Uint8Array);
    expect(bytesToHex(error.recordBytes!)).toBe(publishedRecordHex(gw.seen[2]!));

    gw.seen.length = 0;
    const submission = await gw.client.poe.submitSealed({
      prepared: error.prepared as PreparedSeal,
      uploaded: error.uploads,
      signer: signer(),
    });

    // No upload this time, and the record is byte-for-byte the one that failed.
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(bytesToHex(error.recordBytes!));
    expect(bytesToHex(submission.recordBytes)).toBe(bytesToHex(error.recordBytes!));
    expect(submission.uris).toEqual([uri]);
  });

  it('the one-shot call hands back the seal it made, so the retry does not seal again', async () => {
    const uri = arUri('O');
    let publishes = 0;
    const uploadedBodies: Uint8Array[] = [];
    const gw = gateway(async ({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        const file = (init!.body as FormData).get('file_0') as Blob;
        uploadedBodies.push(new Uint8Array(await file.arrayBuffer()));
        return storedUpload(init, uri);
      }
      if (path === '/poe/publish') {
        publishes++;
        return publishes === 1 ? unavailable() : json(PUBLISHED, 202);
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(
      gw.client.poe.publishSealed({
        items: [{ content: 'sealed once' }],
        recipients: recipients(2),
        kem: 'x25519',
      }),
    );

    expect(error.prepared).toBeInstanceOf(PreparedSeal);
    const prepared = error.prepared as PreparedSeal;
    // The seal that comes back is the one whose ciphertext was stored.
    expect(bytesToHex(prepared.items[0]!.ciphertext())).toBe(bytesToHex(uploadedBodies[0]!));

    gw.seen.length = 0;
    await gw.client.poe.submitSealed({ prepared, uploaded: error.uploads });

    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(bytesToHex(error.recordBytes!));
    expect(uploadedBodies).toHaveLength(1);
  });

  it('the passphrase path retries through the portable document', async () => {
    const passphrase = 'correct horse battery staple';
    const uri = arUri('W');
    let publishes = 0;
    const gw = gateway(({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        return storedUpload(init, uri);
      }
      if (path === '/poe/publish') {
        publishes++;
        return publishes === 1 ? unavailable() : json(PUBLISHED, 202);
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(
      gw.client.poe.publishPassphraseSealed({ items: [{ content: 'shared secret' }], passphrase }),
    );
    expect(error.prepared).toBeInstanceOf(PreparedPassphraseSeal);
    expect(error.uploads.map((receipt) => receipt.uri)).toEqual([uri]);

    // Persist what the error holds, as a process that is about to exit would,
    // and rebuild it without the passphrase.
    const document = preparedPassphraseSealToJson(error.prepared as PreparedPassphraseSeal);
    expect(document).not.toContain(passphrase);
    const restored = preparedPassphraseSealFromJson(document);

    gw.seen.length = 0;
    const submission = await gw.client.poe.submitPassphraseSealed({
      prepared: restored,
      uploaded: error.uploads,
    });

    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(bytesToHex(error.recordBytes!));
    const validated = validatePoeRecord(submission.recordBytes);
    if (!validated.valid) throw new Error('published record does not validate');
    expect(validated.record.items![0]!.uris).toEqual([uri]);
    expect(validated.record.items![0]!.enc).toHaveProperty('passphrase');
  });

  it('shows the passphrase nowhere on the error', async () => {
    const passphrase = 'do-not-print-this-passphrase';
    const gw = gateway(({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        return storedUpload(init, arUri('N'));
      }
      return unavailable();
    });

    const error = await failure(
      gw.client.poe.publishPassphraseSealed({ items: [{ content: 'x' }], passphrase }),
    );

    const shown = [
      error.message,
      String(error.stack),
      inspect(error, { depth: 10, showHidden: true }),
      JSON.stringify(error),
    ].join('\n');
    expect(shown).not.toContain(passphrase);
  });
});

describe('an upload that fails', () => {
  it('reports only what exists: the seal and the earlier receipts, no session, no record', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'first' }, { content: 'second' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uri = arUri('A');
    let uploads = 0;
    const gw = gateway(({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        uploads++;
        return uploads === 1
          ? storedUpload(init, uri)
          : json({
              uploads: [{ idx: 0, ok: false, error: { code: 'content-rejected', detail: 'no' } }],
            });
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared }));

    expect(error.cause).toBeInstanceOf(PartialUploadError);
    expect(error.prepared).toBe(prepared);
    expect(error.uploads.map((receipt) => receipt.itemId)).toEqual([prepared.items[0]!.itemId]);
    expect(error.uploadSession).toBeUndefined();
    expect(error.recordBytes).toBeUndefined();
  });
});

describe('an unfinished upload session', () => {
  const CHUNK = 16;

  /** A session status for content of that size and digest, with every chunk but the last stored. */
  function openSession(sessionId: string, totalBytes: number, digest = 'ab'.repeat(32)) {
    const chunkCount = Math.ceil(totalBytes / CHUNK);
    return {
      session_id: sessionId,
      state: 'open',
      sha256: digest,
      total_bytes: totalBytes,
      chunk_bytes: CHUNK,
      chunk_count: chunkCount,
      received: Array.from({ length: chunkCount - 1 }, (_, i) => i),
      missing: [chunkCount - 1],
      expires_at: '2100-01-01T00:00:00Z',
      attempt_id: null,
      uri: null,
    };
  }

  it('is continued by the retry: only the missing chunk is sent, and nothing is uploaded anew', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'a ciphertext spanning several small chunks' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const ciphertext = prepared.items[0]!.ciphertext();
    const uri = arUri('S');
    const status = openSession('sess-left', ciphertext.length, prepared.items[0]!.itemId);
    const lastIndex = status.chunk_count - 1;
    const sentChunks: Array<{ index: number; bytes: Uint8Array }> = [];
    const gw = gateway(async ({ method, path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-left' && method === 'GET') return json(status);
      const chunk = path.match(/^\/poe\/uploads\/sessions\/sess-left\/chunks\/(\d+)$/);
      if (chunk && method === 'PUT') {
        const index = Number(chunk[1]);
        sentChunks.push({
          index,
          bytes: new Uint8Array(await (init!.body as Blob).arrayBuffer()),
        });
        return json({ index, received: [], remaining: 0, complete: true });
      }
      if (path === '/poe/uploads/sessions/sess-left/complete') {
        return json({
          ok: true,
          uri,
          sha256: status.sha256,
          bytes: status.total_bytes,
          charged_usd_micros: 9,
        });
      }
      if (path === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${method} ${path}`);
    });

    const submission = await gw.client.poe.submitSealed({
      prepared,
      uploadSession: { itemId: prepared.items[0]!.itemId, sessionId: 'sess-left' },
    });

    expect(gw.calls()).toEqual([
      'POST /poe/quote',
      'GET /poe/uploads/sessions/sess-left',
      `PUT /poe/uploads/sessions/sess-left/chunks/${lastIndex}`,
      'POST /poe/uploads/sessions/sess-left/complete',
      'POST /poe/publish',
    ]);
    expect(sentChunks).toHaveLength(1);
    expect(bytesToHex(sentChunks[0]!.bytes)).toBe(
      bytesToHex(ciphertext.subarray(lastIndex * CHUNK)),
    );
    expect(submission.uris).toEqual([uri]);
    expect(submission.uploads[0]).toMatchObject({
      itemId: prepared.items[0]!.itemId,
      uri,
      bytes: ciphertext.length,
    });
  });

  it.each([
    ['the gateway answers 404', (): Response => refusal(404, 'not-found')],
    ['the gateway answers 410', (): Response => refusal(410, 'session-expired')],
    [
      'the session has failed',
      (): Response => json({ ...openSession('sess-gone', 1), state: 'failed' }),
    ],
    [
      'the session has expired',
      (): Response => json({ ...openSession('sess-gone', 1), state: 'expired' }),
    ],
  ])('is replaced by a fresh upload when %s', async (_label, statusAnswer) => {
    const prepared = sealPrepare({
      items: [{ content: 'still needs storing' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uri = arUri('F');
    const gw = gateway(({ method, path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-gone' && method === 'GET') return statusAnswer();
      if (path === '/poe/uploads') {
        return storedUpload(init, uri);
      }
      if (path === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${method} ${path}`);
    });

    const submission = await gw.client.poe.submitSealed({
      prepared,
      uploadSession: { itemId: prepared.items[0]!.itemId, sessionId: 'sess-gone' },
    });

    expect(gw.calls()).toEqual([
      'POST /poe/quote',
      'GET /poe/uploads/sessions/sess-gone',
      'POST /poe/uploads',
      'POST /poe/publish',
    ]);
    expect(submission.uris).toEqual([uri]);
  });

  it('is refused before any request when it names an item the seal does not contain', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'mine' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = gateway(() => {
      throw new Error('no request expected');
    });

    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploadSession: { itemId: 'ee'.repeat(32), sessionId: 'sess-foreign' },
      }),
    );

    expect(error.cause).toBeInstanceOf(InvalidUploadReceiptError);
    expect(gw.seen).toHaveLength(0);
  });

  it('is not handed back when the session turns out to belong to other bytes', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'mine' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const ciphertextLength = prepared.items[0]!.ciphertext().length;
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-other' && method === 'GET') {
        return json(openSession('sess-other', ciphertextLength + 1));
      }
      throw new Error(`unexpected ${method} ${path}`);
    });

    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploadSession: { itemId: prepared.items[0]!.itemId, sessionId: 'sess-other' },
      }),
    );

    expect(error.cause).toMatchObject({ code: 'SOURCE_MISMATCH' });
    // Offering it again would only repeat the refusal.
    expect(error.uploadSession).toBeUndefined();
    expect(gw.calls()).toEqual(['POST /poe/quote', 'GET /poe/uploads/sessions/sess-other']);
  });

  it('of another file of the same size is left alone: no chunk is sent into it and it is not completed', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'mine' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const ciphertextLength = prepared.items[0]!.ciphertext().length;
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-twin' && method === 'GET') {
        return json(openSession('sess-twin', ciphertextLength, 'cd'.repeat(32)));
      }
      throw new Error(`unexpected ${method} ${path}`);
    });

    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploadSession: { itemId: prepared.items[0]!.itemId, sessionId: 'sess-twin' },
      }),
    );

    expect(error.cause).toMatchObject({ code: 'SOURCE_MISMATCH' });
    expect(error.uploads).toHaveLength(0);
    expect(error.uploadSession).toBeUndefined();
    expect(gw.calls()).toEqual(['POST /poe/quote', 'GET /poe/uploads/sessions/sess-twin']);
  });

  it('is named by the error when the status read of a retry is refused without ending the session, so it is not lost', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'still mine after a bad key' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uploadSession = { itemId: prepared.items[0]!.itemId, sessionId: 'sess-kept' };
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-kept' && method === 'GET') {
        return refusal(401, 'unauthorized');
      }
      throw new Error(`unexpected ${method} ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, uploadSession }));

    expect(error.cause).toBeInstanceOf(UnauthorizedError);
    expect(error.uploadSession).toEqual(uploadSession);
    expect(gw.calls()).toEqual(['POST /poe/quote', 'GET /poe/uploads/sessions/sess-kept']);
  });
});

describe('a ciphertext large enough to go up as a session', () => {
  const CHUNK_BYTES = 16 * 1024 * 1024;
  const SESSION = '/poe/uploads/sessions/sess-big';

  /**
   * A gateway for one such upload. Chunks are stored and the session
   * completes, unless `faults` answers a chunk PUT or the completion itself.
   */
  function sessionGateway(
    item: PreparedSeal['items'][number],
    uri: string,
    faults: { chunk?: (() => Response) | undefined; complete?: (() => Response) | undefined },
  ) {
    const total = item.ciphertext().length;
    const chunkCount = Math.ceil(total / CHUNK_BYTES);
    const all = Array.from({ length: chunkCount }, (_, i) => i);
    const stored = new Set<number>();
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions' && method === 'POST') {
        return json(
          {
            session_id: 'sess-big',
            chunk_bytes: CHUNK_BYTES,
            chunk_count: chunkCount,
            received: [],
            expires_at: '2100-01-01T00:00:00Z',
            max_chunk_bytes: 94_371_840,
          },
          201,
        );
      }
      const chunk = path.match(/^\/poe\/uploads\/sessions\/sess-big\/chunks\/(\d+)$/);
      if (chunk && method === 'PUT') {
        if (faults.chunk !== undefined) return faults.chunk();
        const index = Number(chunk[1]);
        stored.add(index);
        return json({ index, received: [...stored], remaining: 0, complete: true });
      }
      if (path === SESSION && method === 'GET') {
        return json({
          session_id: 'sess-big',
          state: 'open',
          sha256: item.itemId,
          total_bytes: total,
          chunk_bytes: CHUNK_BYTES,
          chunk_count: chunkCount,
          received: [...stored],
          missing: all.filter((index) => !stored.has(index)),
          expires_at: '2100-01-01T00:00:00Z',
          attempt_id: null,
          uri: null,
        });
      }
      if (path === `${SESSION}/complete`) {
        if (faults.complete !== undefined) return faults.complete();
        return json({
          ok: true,
          uri,
          sha256: item.itemId,
          bytes: total,
          charged_usd_micros: 7,
        });
      }
      if (path === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${method} ${path}`);
    });
    return { ...gw, stored, all };
  }

  // One byte over the chunking threshold.
  function largeSeal(): PreparedSeal {
    return sealPrepare({
      items: [{ content: new Uint8Array(DEFAULT_RESUMABLE_THRESHOLD_BYTES + 1) }],
      recipients: recipients(1),
      kem: 'x25519',
    });
  }

  it(
    'cut short: the error names the session, and the retry finishes it',
    { timeout: 60_000 },
    async () => {
      const prepared = largeSeal();
      const uri = arUri('B');
      // A proxy in the way answers every chunk with a page of its own.
      const faults: { chunk?: () => Response } = {
        chunk: () => new Response('<html>ok</html>', { status: 200 }),
      };
      const gw = sessionGateway(prepared.items[0]!, uri, faults);

      const error = await failure(gw.client.poe.submitSealed({ prepared }));

      expect(error.cause).toBeInstanceOf(ResumableUploadError);
      expect(error.cause).toMatchObject({ code: 'INTERRUPTED' });
      expect((error.cause as Error).cause).toBeInstanceOf(MalformedResponseError);
      expect(error.uploadSession).toEqual({
        itemId: prepared.items[0]!.itemId,
        sessionId: 'sess-big',
      });
      expect(error.uploads).toHaveLength(0);
      // The session was left where it is.
      expect(gw.seen.some((request) => request.method === 'DELETE')).toBe(false);

      delete faults.chunk;
      gw.seen.length = 0;
      const submission = await gw.client.poe.submitSealed({
        prepared: error.prepared as PreparedSeal,
        uploaded: error.uploads,
        uploadSession: error.uploadSession!,
      });

      // The same session was continued: no second one was created.
      expect(gw.calls()).not.toContain('POST /poe/uploads/sessions');
      expect(gw.calls()[1]).toBe(`GET ${SESSION}`);
      expect([...gw.stored].sort()).toEqual(gw.all);
      expect(submission.uris).toEqual([uri]);
    },
  );

  it(
    'refused for lack of funds at completion: the error names the session, and after a top-up nothing is uploaded again',
    { timeout: 60_000 },
    async () => {
      const prepared = largeSeal();
      const uri = arUri('T');
      const faults: { complete?: () => Response } = {
        complete: () => refusal(402, 'insufficient-funds'),
      };
      const gw = sessionGateway(prepared.items[0]!, uri, faults);

      const error = await failure(gw.client.poe.submitSealed({ prepared }));

      // The gateway's verdict is the cause, as it is; it was asked once.
      expect(error.cause).toBeInstanceOf(InsufficientFundsError);
      expect(gw.calls().filter((call) => call === `POST ${SESSION}/complete`)).toHaveLength(1);
      // Every chunk is stored, and the session holding them is still there.
      expect([...gw.stored].sort()).toEqual(gw.all);
      expect(gw.seen.some((request) => request.method === 'DELETE')).toBe(false);
      expect(error.uploadSession).toEqual({
        itemId: prepared.items[0]!.itemId,
        sessionId: 'sess-big',
      });
      expect(error.uploads).toHaveLength(0);

      // The balance is topped up.
      delete faults.complete;
      gw.seen.length = 0;
      const submission = await gw.client.poe.submitSealed({
        prepared: error.prepared as PreparedSeal,
        uploaded: error.uploads,
        uploadSession: error.uploadSession!,
      });

      expect(gw.calls()).toEqual([
        'POST /poe/quote',
        `GET ${SESSION}`,
        `POST ${SESSION}/complete`,
        'POST /poe/publish',
      ]);
      expect(submission.uris).toEqual([uri]);
    },
  );

  it(
    'hands its session out before the first chunk, so a process killed in the middle can go on',
    { timeout: 60_000 },
    async () => {
      const prepared = largeSeal();
      const { itemId } = prepared.items[0]!;
      const gw = sessionGateway(prepared.items[0]!, arUri('K'), {});
      const events: string[] = [];

      await gw.client.poe.submitSealed({
        prepared,
        onUploadSession: async (session) => {
          await new Promise((resolve) => setTimeout(resolve, 5));
          expect(session).toEqual({ itemId, sessionId: 'sess-big' });
          events.push(`session, ${gw.stored.size} chunks`);
        },
        onUploaded: () => {
          events.push(`receipt, ${gw.stored.size} chunks`);
        },
      });

      expect(events).toEqual(['session, 0 chunks', `receipt, ${gw.all.length} chunks`]);
    },
  );

  it(
    'a session the caller could not record stops the submit, and the error names it',
    { timeout: 60_000 },
    async () => {
      const prepared = largeSeal();
      const gw = sessionGateway(prepared.items[0]!, arUri('K'), {});
      const notSaved = new Error('the disk is full');

      const error = await failure(
        gw.client.poe.submitSealed({ prepared, onUploadSession: () => Promise.reject(notSaved) }),
      );

      expect((error.cause as Error).cause).toBe(notSaved);
      expect(error.uploadSession).toEqual({
        itemId: prepared.items[0]!.itemId,
        sessionId: 'sess-big',
      });
      expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads/sessions']);
    },
  );
});

describe('an upload answered with something that is no receipt', () => {
  it.each([
    { name: 'a place that is not on Arweave', answer: { uri: 'https://files.example/abc' } },
    { name: 'an identifier that is too short', answer: { uri: 'ar://abc' } },
    { name: 'another length', answer: { bytes: 1 } },
  ])('$name: nothing more is stored and nothing is published', async ({ answer }) => {
    const prepared = sealPrepare({
      items: [{ content: 'first' }, { content: 'second' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = gateway(async ({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path !== '/poe/uploads') throw new Error(`unexpected ${path}`);
      const stored = (await (await storedUpload(init, arUri('N'))).json()) as {
        uploads: [Record<string, unknown>];
      };
      return json({ uploads: [{ ...stored.uploads[0], ...answer }] });
    });
    const onUploaded = vi.fn();

    const error = await failure(gw.client.poe.submitSealed({ prepared, onUploaded }));

    expect(error.cause).toBeInstanceOf(ResumableUploadError);
    expect(error.cause).toMatchObject({ code: 'INVALID_RECEIPT' });
    expect(error.uploads).toHaveLength(0);
    expect(onUploaded).not.toHaveBeenCalled();
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
  });
});

describe('an upload the gateway answers with the digest of other content', () => {
  const FOREIGN_DIGEST = 'ee'.repeat(32);

  function oneItem(): PreparedSeal {
    return sealPrepare({
      items: [{ content: 'only this may be published' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
  }

  it('a finished session of the same size that holds other bytes is refused, and its URI is not published', async () => {
    const prepared = oneItem();
    const item = prepared.items[0]!;
    const onUploaded = vi.fn();
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-foreign' && method === 'GET') {
        return json({
          session_id: 'sess-foreign',
          state: 'completed',
          sha256: FOREIGN_DIGEST,
          total_bytes: item.ciphertext().length,
          chunk_bytes: 16,
          chunk_count: Math.ceil(item.ciphertext().length / 16),
          received: [],
          missing: [],
          expires_at: '2100-01-01T00:00:00Z',
          attempt_id: null,
          uri: arUri('X'),
        });
      }
      throw new Error(`unexpected ${method} ${path}`);
    });

    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploadSession: { itemId: item.itemId, sessionId: 'sess-foreign' },
        onUploaded,
      }),
    );

    expect(error.cause).toMatchObject({ code: 'SOURCE_MISMATCH' });
    // Nothing of that session survives: no receipt, and no session to pass back.
    expect(error.uploads).toHaveLength(0);
    expect(error.uploadSession).toBeUndefined();
    expect(error.recordBytes).toBeUndefined();
    expect(onUploaded).not.toHaveBeenCalled();
    expect(gw.calls()).toEqual(['POST /poe/quote', 'GET /poe/uploads/sessions/sess-foreign']);
  });

  it('a fresh upload answered with another digest is refused before the publish', async () => {
    const prepared = oneItem();
    const onUploaded = vi.fn();
    const gw = gateway(({ path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        return json({
          uploads: [{ idx: 0, ok: true, uri: arUri('Y'), sha256: FOREIGN_DIGEST, bytes: 1 }],
        });
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, onUploaded }));

    expect(error.cause).toBeInstanceOf(ResumableUploadError);
    expect(error.cause).toMatchObject({ code: 'INVALID_RECEIPT' });
    expect(error.uploads).toHaveLength(0);
    expect(error.uploadSession).toBeUndefined();
    expect(onUploaded).not.toHaveBeenCalled();
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
  });
});

describe('a receipt handed out as soon as its upload is final', () => {
  const uris = [arUri('1'), arUri('2')];

  /** Stores every upload under the next of `uris`, and keeps the bytes it was sent. */
  function storingGateway() {
    const bodies: Uint8Array[] = [];
    const gw = gateway(async ({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        const file = (init!.body as FormData).get('file_0') as Blob;
        bodies.push(new Uint8Array(await file.arrayBuffer()));
        return storedUpload(init, uris[bodies.length - 1]!);
      }
      if (path === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${path}`);
    });
    return { ...gw, bodies };
  }

  function twoItems(): PreparedSeal {
    return sealPrepare({
      items: [{ content: 'first' }, { content: 'second' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
  }

  it('the callback sees each receipt before the next upload and before the publish, and is waited for', async () => {
    const prepared = twoItems();
    const gw = storingGateway();
    const seen: Array<{ receipt: UploadReceipt; requestsSoFar: string[] }> = [];

    const submission = await gw.client.poe.submitSealed({
      prepared,
      onUploaded: async (receipt) => {
        // A submit that did not wait would have sent its next request by now.
        await new Promise((resolve) => setTimeout(resolve, 25));
        seen.push({ receipt, requestsSoFar: gw.calls() });
      },
    });

    expect(seen.map((entry) => entry.receipt.itemId)).toEqual(
      prepared.items.map((item) => item.itemId),
    );
    expect(seen.map((entry) => entry.receipt.uri)).toEqual(uris);
    expect(seen[0]!.requestsSoFar).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
    expect(seen[1]!.requestsSoFar).toEqual([
      'POST /poe/quote',
      'POST /poe/uploads',
      'POST /poe/uploads',
    ]);
    expect(gw.calls()).toEqual([
      'POST /poe/quote',
      'POST /poe/uploads',
      'POST /poe/uploads',
      'POST /poe/publish',
    ]);
    // What the callback was given is what the call returns in the end.
    expect(submission.uploads).toEqual(seen.map((entry) => entry.receipt));
  });

  it.each([
    [
      'throws',
      (error: Error) => (): void => {
        throw error;
      },
    ],
    [
      'returns a promise that rejects',
      (error: Error) => (): Promise<void> => Promise.reject(error),
    ],
  ])(
    'a callback that %s after the first item stops the submit; the retry uploads only the second',
    async (_label, failingWith) => {
      const prepared = twoItems();
      const gw = storingGateway();
      const storeFailed = new Error('could not write the receipt to disk');

      const error = await failure(
        gw.client.poe.submitSealed({ prepared, onUploaded: failingWith(storeFailed) }),
      );

      // One upload, then nothing: no second upload, no publish.
      expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
      expect(error.cause).toBe(storeFailed);
      expect(error.prepared).toBe(prepared);
      // The receipt the callback could not keep is not lost with it.
      expect(error.uploads).toHaveLength(1);
      expect(error.uploads[0]).toMatchObject({ itemId: prepared.items[0]!.itemId, uri: uris[0] });
      expect(error.uploadSession).toBeUndefined();
      expect(error.recordBytes).toBeUndefined();

      gw.seen.length = 0;
      const handedOut: UploadReceipt[] = [];
      const submission = await gw.client.poe.submitSealed({
        prepared,
        uploaded: error.uploads,
        onUploaded: (receipt) => {
          handedOut.push(receipt);
        },
      });

      expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads', 'POST /poe/publish']);
      expect(bytesToHex(gw.bodies[1]!)).toBe(bytesToHex(prepared.items[1]!.ciphertext()));
      expect(gw.bodies).toHaveLength(2);
      // A receipt passed in is not handed out again.
      expect(handedOut.map((receipt) => receipt.itemId)).toEqual([prepared.items[1]!.itemId]);
      expect(submission.uris).toEqual(uris);
    },
  );

  it('the passphrase path hands its receipts out the same way', async () => {
    const prepared = await passphraseSealPrepare({
      items: [{ content: 'shared secret' }],
      passphrase: 'correct horse battery staple',
    });
    const gw = storingGateway();
    const seen: Array<{ receipt: UploadReceipt; requestsSoFar: string[] }> = [];

    const submission = await gw.client.poe.submitPassphraseSealed({
      prepared,
      onUploaded: (receipt) => {
        seen.push({ receipt, requestsSoFar: gw.calls() });
      },
    });

    expect(seen).toHaveLength(1);
    expect(seen[0]!.receipt).toMatchObject({ itemId: prepared.items[0]!.itemId, uri: uris[0] });
    expect(seen[0]!.requestsSoFar).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
    expect(submission.uploads).toEqual([seen[0]!.receipt]);
  });
});

function refusal(status: number, code: string): Response {
  return new Response(JSON.stringify({ type: 'about:blank', title: 'x', status, code }), {
    status,
    headers: { 'content-type': 'application/problem+json' },
  });
}

describe('a retry publishes the record that already exists', () => {
  /** A signer that counts what it is asked to sign, like a key that wants a touch each time. */
  function countingSigner(): Signer & { readonly signed: () => number } {
    const seed = new Uint8Array(32).fill(0x42);
    let signed = 0;
    return {
      signerPubkey: getPublicKeyEd25519({ seed }),
      sign: async (bytes) => {
        signed++;
        return signEd25519({ seed, message: bytes });
      },
      signed: () => signed,
    };
  }

  /** A gateway whose first publish fails after it stored every upload. */
  function failingOnce() {
    let publishes = 0;
    let uploads = 0;
    return gateway(({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') return storedUpload(init, arUri('ABCDEFGH'[uploads++]!));
      if (path === '/poe/publish') return ++publishes === 1 ? unavailable() : json(PUBLISHED, 202);
      throw new Error(`unexpected ${path}`);
    });
  }

  const SUPERSEDES = 'cd'.repeat(32);

  it('two-phase: the same input plus what the error holds sends the same bytes and signs nothing', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'signed once' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const signing = countingSigner();
    const input = { prepared, signer: signing, supersedes: SUPERSEDES, maxUsdMicros: 42n };
    const gw = failingOnce();

    const error = await failure(gw.client.poe.submitSealed(input));
    const firstRecord = publishedRecordHex(gw.seen[2]!);

    gw.seen.length = 0;
    const submission = await gw.client.poe.submitSealed({
      ...input,
      uploaded: error.uploads,
      uploadSession: error.uploadSession,
      recordBytes: error.recordBytes,
    });

    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(firstRecord);
    expect(bytesToHex(submission.recordBytes)).toBe(firstRecord);
    expect(signing.signed()).toBe(1);
    // The quote is for the bytes that exist, not for an estimate of them.
    const quoted = JSON.parse(gw.seen[0]!.init!.body as string) as { record_bytes: number };
    expect(quoted.record_bytes).toBe(error.recordBytes!.length);
  });

  it('the record bytes are published as they were when passed, whatever happens to the array meanwhile', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'copied once' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = failingOnce();
    const error = await failure(gw.client.poe.submitSealed({ prepared }));
    const array = Uint8Array.from(error.recordBytes!);

    gw.seen.length = 0;
    const submitting = gw.client.poe.submitSealed({
      prepared,
      uploaded: error.uploads,
      recordBytes: array,
    });
    // The caller reuses its array while the call is on its way.
    array.fill(0);
    const submission = await submitting;

    expect(publishedRecordHex(gw.seen[1]!)).toBe(bytesToHex(error.recordBytes!));
    expect(submission.recordBytes).toEqual(error.recordBytes);
  });

  it('one-shot: the same input plus the error seals nothing, stores nothing and sends the same bytes', async () => {
    const signing = countingSigner();
    const input = {
      items: [{ content: 'sealed once, signed once' }],
      recipients: recipients(1),
      kem: 'x25519' as const,
      signer: signing,
      supersedes: SUPERSEDES,
      maxUsdMicros: 42n,
    };
    const gw = failingOnce();

    const error = await failure(gw.client.poe.publishSealed(input));
    const firstRecord = publishedRecordHex(gw.seen[2]!);

    gw.seen.length = 0;
    const submission = await gw.client.poe.publishSealed({ ...input, retry: error });

    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(firstRecord);
    expect(submission.uploads).toEqual(error.uploads);
    expect(signing.signed()).toBe(1);
  });

  it('one-shot: before a record exists the retry goes on with the same seal, signer and supersedes', async () => {
    const signing = countingSigner();
    const input = {
      items: [{ content: 'first' }, { content: 'second' }],
      recipients: recipients(1),
      kem: 'x25519' as const,
      signer: signing,
      supersedes: SUPERSEDES,
    };
    const stored: string[] = [];
    let uploads = 0;
    const gw = gateway(async ({ path, init }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        // The second upload of the first call is refused for good.
        if (++uploads === 2) {
          return json({
            uploads: [{ idx: 0, ok: false, error: { code: 'content-rejected', detail: 'no' } }],
          });
        }
        const file = (init!.body as FormData).get('file_0') as Blob;
        stored.push(bytesToHex(sha256(new Uint8Array(await file.arrayBuffer()))));
        return storedUpload(init, arUri('ABCDEFGH'[uploads]!));
      }
      if (path === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(gw.client.poe.publishSealed(input));
    expect(error.recordBytes).toBeUndefined();
    const sealed = error.prepared as PreparedSeal;

    gw.seen.length = 0;
    const submission = await gw.client.poe.publishSealed({ ...input, retry: error });

    // Only the item that was not stored goes up, and it is the ciphertext of
    // the first call's seal, not of a new one.
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads', 'POST /poe/publish']);
    expect(stored).toEqual(sealed.items.map((item) => item.itemId));
    const validated = validatePoeRecord(submission.recordBytes);
    if (!validated.valid) throw new Error('published record does not validate');
    expect(bytesToHex(validated.record.supersedes!)).toBe(SUPERSEDES);
    expect(validated.record.sigs).toHaveLength(1);
    expect(signing.signed()).toBe(1);
  });

  it('the passphrase one-shot retries the same way', async () => {
    const input = { items: [{ content: 'shared secret' }], passphrase: 'correct horse battery' };
    const gw = failingOnce();

    const error = await failure(gw.client.poe.publishPassphraseSealed(input));

    gw.seen.length = 0;
    await gw.client.poe.publishPassphraseSealed({ ...input, retry: error });

    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);
    expect(publishedRecordHex(gw.seen[1]!)).toBe(bytesToHex(error.recordBytes!));
  });

  it('record bytes without a receipt for every item are not published', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'first' }, { content: 'second' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = failingOnce();
    const first = await failure(gw.client.poe.submitSealed({ prepared }));

    gw.seen.length = 0;
    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploaded: first.uploads.slice(0, 1),
        recordBytes: first.recordBytes,
      }),
    );

    expect(error.cause).toBeInstanceOf(InvalidUploadReceiptError);
    expect(gw.calls()).toEqual([]);
    // Nothing the caller passed in is lost with the refusal.
    expect(error.uploads).toHaveLength(1);
    expect(bytesToHex(error.recordBytes!)).toBe(bytesToHex(first.recordBytes!));
  });

  it('an error of the other kind of seal is refused with everything it held', async () => {
    const gw = failingOnce();
    const passphraseError = await failure(
      gw.client.poe.publishPassphraseSealed({ items: [{ content: 'x' }], passphrase: 'a b c d' }),
    );

    gw.seen.length = 0;
    const error = await failure(
      gw.client.poe.publishSealed({
        items: [{ content: 'x' }],
        recipients: recipients(1),
        retry: passphraseError,
      }),
    );

    expect(gw.calls()).toEqual([]);
    expect(error.prepared).toBe(passphraseError.prepared);
    expect(error.uploads).toEqual(passphraseError.uploads);
    expect(error.recordBytes).toBe(passphraseError.recordBytes);
  });
});

describe('a session passed in survives a failure that comes before its upload', () => {
  function sessionInput() {
    const prepared = sealPrepare({
      items: [{ content: 'chunks already on the gateway' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uploadSession = { itemId: prepared.items[0]!.itemId, sessionId: 'sess-waiting' };
    return { prepared, uploadSession };
  }

  it.each([
    ['a malformed supersedes', { supersedes: 'not-hex' }],
    ['a malformed price cap', { maxUsdMicros: '1.5' }],
    ['a signer of the wrong shape', { signer: { signerPubkey: new Uint8Array(3) } as Signer }],
    [
      'a receipt of another seal',
      {
        uploaded: [
          {
            itemId: 'ff'.repeat(32),
            uri: arUri('X'),
            ciphertextSha256: new Uint8Array(32),
            bytes: 1,
          },
        ],
      },
    ],
  ])('%s', async (_name, fault) => {
    const { prepared, uploadSession } = sessionInput();
    const gw = gateway(() => {
      throw new Error('no request expected');
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, uploadSession, ...fault }));

    expect(error.uploadSession).toEqual(uploadSession);
    expect(gw.calls()).toEqual([]);
  });

  it.each([
    ['a quote that cannot be had', () => unavailable(), undefined],
    ['a price over the cap', () => json(QUOTE), 41n],
  ])('%s', async (_name, quote, maxUsdMicros) => {
    const { prepared, uploadSession } = sessionInput();
    const gw = gateway(({ path }) => {
      if (path === '/poe/quote') return quote();
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(
      gw.client.poe.submitSealed({
        prepared,
        uploadSession,
        ...(maxUsdMicros !== undefined ? { maxUsdMicros } : {}),
      }),
    );

    expect(error.uploadSession).toEqual(uploadSession);
    expect(gw.calls()).toEqual(['POST /poe/quote']);
  });

  it('the upload of an earlier item', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'first' }, { content: 'second, half uploaded' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const uploadSession = { itemId: prepared.items[1]!.itemId, sessionId: 'sess-waiting' };
    const gw = gateway(({ path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads') {
        return json({
          uploads: [{ idx: 0, ok: false, error: { code: 'content-rejected', detail: 'no' } }],
        });
      }
      throw new Error(`unexpected ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, uploadSession }));

    expect(error.cause).toBeInstanceOf(PartialUploadError);
    expect(error.uploadSession).toEqual(uploadSession);
  });

  it('but not once its item is stored', async () => {
    const { prepared, uploadSession } = sessionInput();
    const item = prepared.items[0]!;
    const gw = gateway(({ method, path }) => {
      if (path === '/poe/quote') return json(QUOTE);
      if (path === '/poe/uploads/sessions/sess-waiting' && method === 'GET') {
        return json({
          session_id: 'sess-waiting',
          state: 'completed',
          sha256: item.itemId,
          total_bytes: item.ciphertext().length,
          chunk_bytes: 16,
          chunk_count: Math.ceil(item.ciphertext().length / 16),
          received: [],
          missing: [],
          uri: arUri('Z'),
        });
      }
      if (path === '/poe/uploads/sessions/sess-waiting/complete') {
        return json({
          ok: true,
          uri: arUri('Z'),
          sha256: item.itemId,
          bytes: item.ciphertext().length,
          charged_usd_micros: 35,
        });
      }
      if (path === '/poe/publish') return unavailable();
      throw new Error(`unexpected ${method} ${path}`);
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, uploadSession }));

    expect(error.uploads).toMatchObject([{ uri: arUri('Z'), chargedUsdMicros: 35 }]);
    expect(error.uploadSession).toBeUndefined();
  });
});

describe('the price cap once the files are stored', () => {
  type QuoteVector = Pick<QuoteResponse, 'amount' | 'breakdown'>;
  interface PriceCapVector {
    readonly name: string;
    readonly max_usd_micros: string;
    readonly quote_before: QuoteVector;
    readonly charged: ReadonlyArray<number | null>;
    readonly quote_to_consume: QuoteVector | null;
    readonly price: string;
    readonly publishes: boolean;
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  interface WhileStoringVector {
    readonly name: string;
    readonly max_usd_micros: string;
    readonly quote: QuoteVector;
    readonly files: ReadonlyArray<{ readonly bytes: number; readonly charged?: number | null }>;
    readonly price: string;
    readonly goes_on: boolean;
  }
  const { vectors, while_storing: whileStoring } = JSON.parse(
    fs.readFileSync(path.resolve(here, '../../tests/fixtures/client/price-cap.json'), 'utf8'),
  ) as {
    vectors: ReadonlyArray<PriceCapVector>;
    while_storing: ReadonlyArray<WhileStoringVector>;
  };

  /**
   * A gateway that plays one vector: the first quote, an upload answer per
   * file with the charge the vector names, and a second quote when the first
   * is to be found expired after the uploads.
   */
  function playing(vector: Pick<PriceCapVector, 'quote_before' | 'quote_to_consume' | 'charged'>) {
    let quotes = 0;
    let uploads = 0;
    return gateway(async ({ path: route, init }) => {
      if (route === '/poe/quote') {
        const first = quotes++ === 0;
        const quote = first ? vector.quote_before : vector.quote_to_consume!;
        const live = !first || vector.quote_to_consume === null;
        return json({
          quote_id: QUOTE.quote_id,
          currency: 'USD',
          expires_at: live ? '2100-01-01T00:00:00Z' : '2000-01-01T00:00:00Z',
          ...quote,
        });
      }
      if (route === '/poe/uploads') {
        const charged = vector.charged[uploads++];
        const file = (init!.body as FormData).get('file_0') as Blob;
        const bytes = new Uint8Array(await file.arrayBuffer());
        return json({
          uploads: [
            {
              idx: 0,
              ok: true,
              uri: arUri('ABCDEFGH'[uploads]!),
              sha256: bytesToHex(sha256(bytes)),
              bytes: bytes.length,
              ...(charged === null ? {} : { charged_usd_micros: charged }),
            },
          ],
        });
      }
      if (route === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${route}`);
    });
  }

  it.each(vectors)('$name', async (vector) => {
    const prepared = sealPrepare({
      items: vector.charged.map((_, index) => ({ content: `file ${index}` })),
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = playing(vector);
    const submit = gw.client.poe.submitSealed({ prepared, maxUsdMicros: vector.max_usd_micros });
    const beforePublish = [
      'POST /poe/quote',
      ...vector.charged.map(() => 'POST /poe/uploads'),
      ...(vector.quote_to_consume === null ? [] : ['POST /poe/quote']),
    ];

    if (vector.publishes) {
      await submit;
      expect(gw.calls()).toEqual([...beforePublish, 'POST /poe/publish']);
      return;
    }
    const error = await failure(submit);
    expect(error.cause).toBeInstanceOf(MaxUsdExceededError);
    expect((error.cause as MaxUsdExceededError).quotedUsdMicros).toBe(vector.price);
    expect(gw.calls()).toEqual(beforePublish);
    // What was stored is paid for, so its receipts come back with the refusal.
    expect(error.uploads).toHaveLength(vector.charged.length);
  });

  it.each(whileStoring)('before the next upload: $name', async (vector) => {
    // Files that are sealed to exactly the sizes the vector names.
    const seal = (sizes: ReadonlyArray<number>) =>
      sealPrepare({
        items: sizes.map((size, index) => ({ content: new Uint8Array(size).fill(index + 1) })),
        recipients: recipients(1),
        kem: 'x25519',
      });
    const overhead = seal([1]).items[0]!.ciphertext().length - 1;
    const prepared = seal(vector.files.map((file) => file.bytes - overhead));
    const uploaded = vector.files.flatMap(({ bytes, charged }, index) => {
      if (charged === undefined) return [];
      const item = prepared.items[index]!;
      return {
        itemId: item.itemId,
        uri: arUri('ABCDEFGH'[index]!),
        ciphertextSha256: sha256(item.ciphertext()),
        bytes,
        ...(charged === null ? {} : { chargedUsdMicros: charged }),
      };
    });
    const gw = playing({ quote_before: vector.quote, quote_to_consume: null, charged: [] });

    const outcome = await gw.client.poe
      .submitSealed({ prepared, uploaded, maxUsdMicros: vector.max_usd_micros })
      .catch((error: unknown) => error);

    if (vector.goes_on) {
      expect(gw.calls().slice(0, 2)).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
    } else {
      const error = outcome as SubmitSealedError;
      expect(error.cause).toBeInstanceOf(MaxUsdExceededError);
      expect((error.cause as MaxUsdExceededError).quotedUsdMicros).toBe(vector.price);
      expect(gw.calls()).toEqual(['POST /poe/quote']);
      expect(error.uploads).toEqual(uploaded);
    }
    expect(
      priceWhileStoring({
        quote: { ...QUOTE, ...vector.quote },
        files: vector.files.map(({ bytes, charged }) => ({
          bytes,
          chargedUsdMicros: charged ?? undefined,
        })),
      }),
    ).toBe(BigInt(vector.price));
  });

  it('a first file that cost more than forecast leaves no room for the second', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'file 0' }, { content: 'file 1' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    // 80 for storing both and 20 for the publish. The first alone costs 70, so
    // 40 for the second and 20 for the publish do not fit under 100 any more.
    const gw = playing({
      quote_before: {
        amount: '100',
        breakdown: {
          network_usd_micros: '10',
          storage_usd_micros: '80',
          service_usd_micros: '10',
        },
      },
      quote_to_consume: null,
      charged: [70],
    });

    const error = await failure(gw.client.poe.submitSealed({ prepared, maxUsdMicros: 100n }));

    expect((error.cause as MaxUsdExceededError).quotedUsdMicros).toBe('130');
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/uploads']);
    expect(error.uploads).toMatchObject([{ chargedUsdMicros: 70 }]);
  });

  it.each(vectors)(
    'priceAfterStoring says the same to a caller who stores content himself: $name',
    (vector) => {
      const quote = (from: QuoteVector): QuoteResponse => ({ ...QUOTE, ...from });
      const uploadedUnder = quote(vector.quote_before);
      const price = priceAfterStoring({
        uploadedUnder,
        toConsume:
          vector.quote_to_consume === null ? uploadedUnder : quote(vector.quote_to_consume),
        charges: vector.charged.map((charge) => charge ?? undefined),
      });
      expect(price).toBe(BigInt(vector.price));
    },
  );

  // The parts of a quote are named in micro-USD whatever its currency says, so
  // a check of the total alone would let the second quote through.
  const IN_EUR = {
    amount: '42',
    currency: 'EUR',
    breakdown: { storage_usd_micros: '30', network_usd_micros: '10', service_usd_micros: '2' },
  };
  const IN_USD = { ...IN_EUR, currency: 'USD' };

  it.each([
    { name: 'the first quote', quote_before: IN_EUR, quote_to_consume: null, stored: 0 },
    { name: 'a replacement quote', quote_before: IN_USD, quote_to_consume: IN_EUR, stored: 1 },
  ])('cannot be compared with $name in another currency', async (quotes) => {
    const prepared = sealPrepare({
      items: [{ content: 'one file' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = playing({ charged: [30], ...quotes });

    const error = await failure(gw.client.poe.submitSealed({ prepared, maxUsdMicros: 1_000_000n }));

    expect(error.cause).toBeInstanceOf(PublishError);
    expect((error.cause as PublishError).code).toBe('INVALID_QUOTE_AMOUNT');
    expect(error.uploads).toHaveLength(quotes.stored);
    expect(gw.calls()).not.toContain('POST /poe/publish');
    expect(() =>
      priceAfterStoring({
        uploadedUnder: { ...QUOTE, ...quotes.quote_before },
        toConsume: { ...QUOTE, ...(quotes.quote_to_consume ?? quotes.quote_before) },
        charges: [30],
      }),
    ).toThrow(PublishError);
  });

  it('a quote in another currency that was shown is no cap, and nothing is asked', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'one file' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const gw = gateway(({ path: route }) => {
      throw new Error(`unexpected ${route}`);
    });

    const error = await failure(
      gw.client.poe.submitSealed({ prepared, quote: { ...QUOTE, ...IN_EUR } }),
    );

    expect((error.cause as PublishError).code).toBe('INVALID_QUOTE_AMOUNT');
    expect(gw.calls()).toEqual([]);
  });

  it.each([-1, 1.5, Number.NaN])(
    'priceAfterStoring refuses the charge %s, which would falsify the price',
    (charge) => {
      expect(() =>
        priceAfterStoring({ uploadedUnder: QUOTE, toConsume: QUOTE, charges: [charge] }),
      ).toThrow(RangeError);
    },
  );

  it('counts what the receipts of an earlier attempt say was charged', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'stored by the first attempt' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const first = playing({
      quote_before: {
        amount: '150',
        breakdown: {
          network_usd_micros: '30',
          storage_usd_micros: '100',
          service_usd_micros: '20',
        },
      },
      charged: [90],
      quote_to_consume: null,
    });
    const stored = await first.client.poe.submitSealed({ prepared, maxUsdMicros: 150n });
    expect(stored.uploads[0]!.chargedUsdMicros).toBe(90);

    // Storage got dearer since. The retry has nothing left to store, so the
    // total of its quote is not what it will spend: 90 was charged, and the
    // publish adds 55.
    const later = {
      ...QUOTE,
      amount: '175',
      breakdown: {
        network_usd_micros: '35',
        storage_usd_micros: '120',
        service_usd_micros: '20',
      },
    };
    const gw = gateway(({ path: route }) => {
      if (route === '/poe/quote') return json(later);
      if (route === '/poe/publish') return json(PUBLISHED, 202);
      throw new Error(`unexpected ${route}`);
    });

    await gw.client.poe.submitSealed({ prepared, uploaded: stored.uploads, maxUsdMicros: 145n });
    expect(gw.calls()).toEqual(['POST /poe/quote', 'POST /poe/publish']);

    const refused = await failure(
      gw.client.poe.submitSealed({ prepared, uploaded: stored.uploads, maxUsdMicros: 144n }),
    );
    expect(refused.cause).toMatchObject({ quotedUsdMicros: '145' });
  });

  it('stores no more once the earlier charges and the publish are above the cap', async () => {
    const prepared = sealPrepare({
      items: [{ content: 'stored by the first attempt' }, { content: 'not stored yet' }],
      recipients: recipients(1),
      kem: 'x25519',
    });
    const item = prepared.items[0]!;
    const uploaded = [
      {
        itemId: item.itemId,
        uri: arUri('A'),
        ciphertextSha256: sha256(item.ciphertext()),
        bytes: item.ciphertext().length,
        chargedUsdMicros: 90,
      },
    ];
    // The new quote is within the cap, but 90 is spent and the publish adds 80.
    const gw = gateway(({ path: route }) => {
      if (route !== '/poe/quote') throw new Error(`unexpected ${route}`);
      return json({
        ...QUOTE,
        amount: '150',
        breakdown: {
          network_usd_micros: '60',
          storage_usd_micros: '70',
          service_usd_micros: '20',
        },
      });
    });

    const refused = await failure(
      gw.client.poe.submitSealed({ prepared, uploaded, maxUsdMicros: 150n }),
    );
    expect(refused.cause).toBeInstanceOf(MaxUsdExceededError);
    // 90 was charged, the second file is forecast at a little less than half of
    // the 70 for both, and the publish costs 80.
    const second = prepared.items[1]!.ciphertext().length;
    const forecast = Math.floor((70 * second) / (item.ciphertext().length + second));
    expect(refused.cause).toMatchObject({ quotedUsdMicros: String(90 + forecast + 80) });
    expect(refused.uploads).toHaveLength(1);
    expect(gw.calls()).toEqual(['POST /poe/quote']);
  });
});
