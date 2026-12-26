// The shared response vectors (tests/fixtures/client/responses.json): raw 2xx
// bodies of a gateway and what a client makes of each. A 2xx status alone
// proves nothing about the body, so every call checks that the answer holds
// what the caller is about to rely on, and the three SDKs agree, body by body,
// on which answers count.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';

import { bytesToHex } from '../hex';

import { Label309Client } from './label-309-client';
import { MalformedResponseError } from './malformed-response-error';
import { PartialUploadError } from './partial-upload-error';
import { PoeFailedError } from './poe-failed-error';

interface Case {
  readonly name: string;
  readonly body: string;
  readonly expect: 'ok' | 'failure' | 'accepted' | 'failed' | 'malformed';
}
interface UploadCase extends Case {
  readonly helper?: 'invalid_receipt';
}
interface PublishCase extends Case {
  readonly http_status: number;
  readonly dedup_hit?: boolean;
}
interface RecordsListCase extends Case {
  readonly tx_hashes?: ReadonlyArray<string | null>;
  readonly tip_block_height?: number | null;
}
interface GridCase {
  readonly name: string;
  readonly total_bytes: number;
  readonly chunk_bytes: number;
  readonly chunk_count: number;
  readonly expect: 'ok' | 'malformed';
}
interface StatusCase {
  readonly name: string;
  readonly received: ReadonlyArray<number>;
  readonly missing?: ReadonlyArray<number>;
  readonly expect: 'ok' | 'malformed';
  readonly sends: ReadonlyArray<number>;
}
interface RepairCase {
  readonly name: string;
  readonly status: Readonly<Record<string, unknown>>;
  readonly expect: 'ok' | 'malformed';
  readonly sends: ReadonlyArray<number>;
}
interface Vectors {
  readonly uploads: ReadonlyArray<UploadCase>;
  readonly publish: ReadonlyArray<PublishCase>;
  readonly quote: ReadonlyArray<Case>;
  readonly session_grid: ReadonlyArray<GridCase>;
  readonly session_status: ReadonlyArray<StatusCase>;
  readonly session_repair: ReadonlyArray<RepairCase>;
  readonly records_list: ReadonlyArray<RecordsListCase>;
  readonly records_count: ReadonlyArray<Case>;
  readonly balance: ReadonlyArray<Case>;
}

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  fs.readFileSync(path.resolve(here, '../../tests/fixtures/client/responses.json'), 'utf8'),
) as Vectors;

const BASE_URL = 'https://gateway.example/api/v1';

/** A client whose gateway answers every request with the given raw body. */
function clientAnswering(body: string, status = 200) {
  const fetchMock = vi.fn(async (_url: string | URL, _init?: RequestInit) => {
    return new Response(body, { status, headers: { 'content-type': 'application/json' } });
  });
  const client = new Label309Client({
    baseUrl: BASE_URL,
    apiKey: 'opaque-bearer-token',
    fetch: fetchMock as unknown as typeof globalThis.fetch,
  });
  return { client, fetchMock };
}

async function outcomeOf<T>(promise: Promise<T>): Promise<T | Error> {
  return promise.catch((error: unknown) => error as Error);
}

function expectMalformed(outcome: unknown, endpoint: string, status = 200): void {
  expect(outcome).toBeInstanceOf(MalformedResponseError);
  expect(outcome).toMatchObject({ httpStatus: status, endpoint });
}

describe('POST /poe/uploads answers', () => {
  it.each(vectors.uploads)('$name: the raw call returns the entry as $expect', async (vector) => {
    const { client } = clientAnswering(vector.body);

    const outcome = await outcomeOf(
      client.poe.uploads({ target: 'arweave', data: [new Uint8Array([1, 2, 3])] }),
    );

    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/poe/uploads');
      return;
    }
    expect(outcome).not.toBeInstanceOf(Error);
    const entry = (outcome as Awaited<ReturnType<typeof client.poe.uploads>>).uploads[0]!;
    if (vector.expect === 'ok') {
      expect(entry).toMatchObject({ ok: true });
      // The raw call hands the answer over as it came.
      const [sent] = (JSON.parse(vector.body) as { uploads: [{ uri: string }] }).uploads;
      expect((entry as { uri: string }).uri).toBe(sent.uri);
    } else if (vector.expect === 'failure') {
      expect(entry).toMatchObject({ ok: false });
      expect(typeof (entry as { error: { code: string } }).error.code).toBe('string');
    } else {
      expect(entry).toMatchObject({ accepted: true });
      expect(typeof (entry as { attempt_id: string }).attempt_id).toBe('string');
    }
  });

  it.each(vectors.uploads)('$name: the upload helper acts on it', async (vector) => {
    const file = new Uint8Array([1, 2, 3]);
    const attemptPolls: string[] = [];
    const fetchMock = vi.fn(async (url: string | URL, _init?: RequestInit) => {
      const pathname = new URL(String(url)).pathname;
      if (pathname.endsWith('/poe/uploads')) {
        return new Response(vector.body, { status: 200 });
      }
      // The only other request the helper may make: following an accepted upload.
      attemptPolls.push(pathname);
      return new Response(
        JSON.stringify({
          attempt_id: pathname.split('/').pop(),
          state: 'committed',
          sha256: bytesToHex(sha256(file)),
          bytes: file.length,
          uri: `ar://${'Q'.repeat(43)}`,
          charged_usd_micros: 1,
        }),
        { status: 200 },
      );
    });
    const client = new Label309Client({
      baseUrl: BASE_URL,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });

    const outcome = await outcomeOf(client.poe.uploadResumable({ source: file }));

    switch (vector.helper ?? vector.expect) {
      case 'invalid_receipt':
        // The file may be stored and paid for, so it is not sent again.
        expect(outcome).toMatchObject({ code: 'INVALID_RECEIPT', sessionId: undefined });
        expect(fetchMock).toHaveBeenCalledTimes(1);
        break;
      case 'ok':
        expect(outcome).toMatchObject({ uri: expect.stringMatching(/^ar:\/\//) });
        expect(fetchMock).toHaveBeenCalledTimes(1);
        break;
      case 'failure':
        // A lasting refusal: reported once, not asked again.
        expect(outcome).toBeInstanceOf(PartialUploadError);
        expect(fetchMock).toHaveBeenCalledTimes(1);
        break;
      case 'accepted':
        // Not a result yet: the helper follows the attempt to its end.
        expect(attemptPolls).toHaveLength(1);
        expect(attemptPolls[0]).toMatch(/\/poe\/uploads\/attempts\/[^/]+$/);
        expect(outcome).toMatchObject({ uri: `ar://${'Q'.repeat(43)}` });
        break;
      default:
        // Asking again would get the same body, so it is not repeated.
        expectMalformed(outcome, '/poe/uploads');
        expect(fetchMock).toHaveBeenCalledTimes(1);
    }
  });
});

describe('POST /poe/publish answers', () => {
  it.each(vectors.publish)('$name ($http_status) is $expect', async (vector) => {
    const { client, fetchMock } = clientAnswering(vector.body, vector.http_status);

    const outcome = await outcomeOf(
      client.poe.publish({ record: new Uint8Array([0xa1, 0x01, 0x02]), quoteId: 'q-1' }),
    );

    expect(fetchMock).toHaveBeenCalledTimes(1);
    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/poe/publish', vector.http_status);
    } else if (vector.expect === 'failed') {
      // An id on a record that failed for good is not a publish.
      expect(outcome).toBeInstanceOf(PoeFailedError);
      expect((outcome as PoeFailedError).snapshot).toMatchObject({
        id: (JSON.parse(vector.body) as { id: string }).id,
        status: 'failed',
      });
    } else {
      const sent = JSON.parse(vector.body) as { id: string; status: string };
      expect(outcome).toMatchObject({
        id: sent.id,
        // A status this client does not know is passed through, not refused.
        status: sent.status,
        dedup_hit: vector.dedup_hit,
      });
    }
  });
});

describe('POST /poe/quote answers', () => {
  it.each(vectors.quote)('$name is $expect', async (vector) => {
    const { client } = clientAnswering(vector.body);

    const outcome = await outcomeOf(
      client.poe.quote({ recordBytes: 100, recipientCount: 0, fileSizes: [] }),
    );

    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/poe/quote');
    } else {
      expect(outcome).toEqual(JSON.parse(vector.body));
    }
  });
});

describe('an upload session', () => {
  interface SessionAnswers {
    readonly grid?: { readonly chunk_bytes: number; readonly chunk_count: number };
    /** What the status says, or says differently once a completion was refused. */
    readonly status: Readonly<Record<string, unknown>>;
    /** Whether the first completion is refused as incomplete. */
    readonly incomplete?: boolean;
  }

  /** A gateway with one open session for `file`. It records the chunks it is sent. */
  function clientWithSession(file: Uint8Array, answers: SessionAnswers) {
    const digest = bytesToHex(sha256(file));
    const session = {
      session_id: 'sess-grid',
      ...(answers.grid ?? { chunk_bytes: 16, chunk_count: 2 }),
      received: [] as ReadonlyArray<number>,
    };
    const all = Array.from({ length: Math.min(session.chunk_count, 4) }, (_, index) => index);
    const sent: number[] = [];
    let refusals = answers.incomplete === true ? 1 : 0;
    let refused = false;
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const { pathname } = new URL(url);
      const answer = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status });
      const chunk = /\/chunks\/(\d+)$/.exec(pathname);
      if (chunk !== null) {
        sent.push(Number(chunk[1]));
        return answer({ index: Number(chunk[1]), received: sent, remaining: 0, complete: true });
      }
      if (pathname.endsWith('/complete')) {
        if (refusals-- > 0) {
          refused = true;
          sent.length = 0;
          return answer({ code: 'incomplete-upload', status: 409, detail: 'chunks missing' }, 409);
        }
        return answer({
          ok: true,
          uri: `ar://${'G'.repeat(43)}`,
          sha256: digest,
          bytes: file.length,
          charged_usd_micros: 1,
        });
      }
      if (init?.method === 'POST') return answer(session);
      return answer({
        ...session,
        state: 'open',
        sha256: digest,
        total_bytes: file.length,
        missing: all,
        ...(answers.incomplete === true && !refused ? {} : answers.status),
      });
    });
    const client = new Label309Client({
      baseUrl: BASE_URL,
      apiKey: 'opaque-bearer-token',
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    const upload = (sessionId?: string) =>
      outcomeOf(
        client.poe.uploadResumable({
          source: file,
          threshold: 1,
          ...(sessionId !== undefined ? { sessionId } : {}),
        }),
      );
    return { upload, sent, all };
  }

  function expectOutcome(outcome: unknown, expected: 'ok' | 'malformed', bytes: number): void {
    if (expected === 'ok') {
      expect(outcome).toMatchObject({ bytes });
      return;
    }
    expect(outcome).toMatchObject({ code: 'INTERRUPTED', sessionId: 'sess-grid' });
    expect((outcome as Error).cause).toBeInstanceOf(MalformedResponseError);
  }

  it.each(
    vectors.session_grid.flatMap((vector) => [
      { ...vector, call: 'a new session', sessionId: undefined },
      { ...vector, call: 'a resumed session', sessionId: 'sess-grid' },
    ]),
  )('chunks, $name: $expect for $call', async ({ sessionId, ...vector }) => {
    const { chunk_bytes, chunk_count, total_bytes } = vector;
    const { upload, sent, all } = clientWithSession(new Uint8Array(total_bytes).fill(7), {
      grid: { chunk_bytes, chunk_count },
      status: {},
    });

    const outcome = await upload(sessionId);

    expect([...sent].sort()).toEqual(vector.expect === 'ok' ? all : []);
    expectOutcome(outcome, vector.expect, total_bytes);
  });

  it.each(vectors.session_status)('a status, $name: $expect', async (vector) => {
    const { received, missing } = vector;
    const { upload, sent } = clientWithSession(new Uint8Array(20).fill(7), {
      // A member that is `undefined` is left out of the JSON text.
      status: { received, missing },
    });

    const outcome = await upload('sess-grid');

    expect([...sent].sort()).toEqual(vector.sends);
    expectOutcome(outcome, vector.expect, 20);
  });

  it.each(vectors.session_repair)(
    'a completion refused as incomplete, $name: $expect',
    async (vector) => {
      const { upload, sent } = clientWithSession(new Uint8Array(20).fill(7), {
        status: vector.status,
        incomplete: true,
      });

      const outcome = await upload();

      expect([...sent].sort()).toEqual(vector.sends);
      expectOutcome(outcome, vector.expect, 20);
    },
  );
});

describe('GET /records answers', () => {
  it.each(vectors.records_list)('$name is $expect', async (vector) => {
    const { client } = clientAnswering(vector.body);

    const outcome = await outcomeOf(client.records.list());

    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/records');
      return;
    }
    const page = outcome as Awaited<ReturnType<typeof client.records.list>>;
    expect(page.data.map((row) => row.tx_hash)).toEqual(vector.tx_hashes);
    expect(page.tip_block_height).toBe(vector.tip_block_height);
  });
});

describe('GET /records/count answers', () => {
  it.each(vectors.records_count)('$name is $expect', async (vector) => {
    const { client } = clientAnswering(vector.body);

    const outcome = await outcomeOf(client.records.count({ signer: 'a'.repeat(64) }));

    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/records/count');
    } else {
      expect(outcome).toMatchObject({
        count: (JSON.parse(vector.body) as { count: number }).count,
      });
    }
  });
});

describe('GET /account/balance answers', () => {
  it.each(vectors.balance)('$name is $expect', async (vector) => {
    const { client } = clientAnswering(vector.body);

    const outcome = await outcomeOf(client.account.balance());

    if (vector.expect === 'malformed') {
      expectMalformed(outcome, '/account/balance');
    } else {
      const sent = (JSON.parse(vector.body) as { balance_usd_micros: string }).balance_usd_micros;
      expect(outcome).toEqual({ balanceUsdMicros: sent });
      expect(BigInt((outcome as { balanceUsdMicros: string }).balanceUsdMicros)).toBe(BigInt(sent));
    }
  });
});
