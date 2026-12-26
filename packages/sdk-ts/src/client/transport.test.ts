// What every gateway call has in common: how a `Retry-After` header is read,
// how long a request may take, when a failed call is repeated and how long the
// client waits in between, and what the client keeps to itself. The shared
// vectors under tests/fixtures/client pin the numbers the three SDKs agree on.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { Label309HttpError } from './http-error';
import { parseRetryAfter } from './http-helpers';
import { InvalidClientConfigError } from './invalid-client-config-error';
import { Label309Client } from './label-309-client';
import { MalformedResponseError } from './malformed-response-error';
import { RateLimitedError } from './rate-limited-error';
import { RequestTimeoutError } from './request-timeout-error';
import {
  DEFAULT_TIMEOUTS,
  GatewayTransport,
  chunkPutTimeoutMs,
  completeTimeoutMs,
  singleShotTimeoutMs,
  withRetries,
} from './transport';

const here = path.dirname(fileURLToPath(import.meta.url));

function vectors<T>(name: string): T {
  const file = path.resolve(here, '../../tests/fixtures/client', name);
  return JSON.parse(fs.readFileSync(file, 'utf8')) as T;
}

const BASE_URL = 'https://gateway.example/api/v1';

function problem(status: number, headers: Record<string, string> = {}): Response {
  return new Response(
    JSON.stringify({ type: 'about:blank', title: 'x', status, code: 'rate-limited' }),
    { status, headers: { 'content-type': 'application/problem+json', ...headers } },
  );
}

afterEach(() => {
  vi.useRealTimers();
});

describe('Retry-After', () => {
  const { vectors: cases } = vectors<{
    vectors: ReadonlyArray<{ header: string; seconds: number | null }>;
  }>('retry-after.json');

  it.each(cases)('reads $header as $seconds', ({ header, seconds }) => {
    expect(parseRetryAfter(header)).toBe(seconds ?? undefined);
  });

  it('reads an absent header as nothing', () => {
    expect(parseRetryAfter(null)).toBeUndefined();
  });

  // Only values a response can carry unchanged: an HTTP header holds no
  // characters beyond Latin-1, and its surrounding whitespace is not part of it.
  const sendable = cases.filter(({ header }) => {
    try {
      return new Headers({ 'retry-after': header }).get('retry-after') === header;
    } catch {
      return false;
    }
  });

  it.each(sendable)(
    'puts $header on the error of a 429 as $seconds',
    async ({ header, seconds }) => {
      const fetchMock = vi.fn().mockResolvedValue(problem(429, { 'retry-after': header }));
      const client = new Label309Client({
        baseUrl: BASE_URL,
        fetch: fetchMock as unknown as typeof globalThis.fetch,
      });

      const error = await client.account.balance().catch((e: unknown) => e);

      expect(error).toBeInstanceOf(RateLimitedError);
      expect((error as Label309HttpError).retryAfterSeconds).toBe(seconds ?? undefined);
    },
  );
});

describe('request time limits', () => {
  const { vectors: cases } = vectors<{
    vectors: ReadonlyArray<{
      bytes: number;
      chunk_put_ms: number;
      single_shot_ms: number;
      complete_ms: number;
    }>;
  }>('timeouts.json');

  it.each(cases)('for $bytes bytes under the default options', (vector) => {
    expect(chunkPutTimeoutMs(DEFAULT_TIMEOUTS, vector.bytes)).toBe(vector.chunk_put_ms);
    expect(singleShotTimeoutMs(DEFAULT_TIMEOUTS, vector.bytes)).toBe(vector.single_shot_ms);
    expect(completeTimeoutMs(DEFAULT_TIMEOUTS, vector.bytes)).toBe(vector.complete_ms);
  });

  it('start from the configured limits, and default the one left out', () => {
    const transport = new GatewayTransport({
      baseUrl: BASE_URL,
      fetch: vi.fn() as unknown as typeof globalThis.fetch,
      timeouts: { requestMs: 1_000 },
    });
    expect(transport.timeouts).toEqual({ requestMs: 1_000, uploadMs: DEFAULT_TIMEOUTS.uploadMs });
    expect(chunkPutTimeoutMs(transport.timeouts, 65_536)).toBe(2_000);
    expect(singleShotTimeoutMs(transport.timeouts, 65_536)).toBe(DEFAULT_TIMEOUTS.uploadMs + 1_000);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'refuse a configured limit of %s',
    (value) => {
      for (const timeouts of [{ requestMs: value }, { uploadMs: value }]) {
        expect(
          () =>
            new Label309Client({
              baseUrl: BASE_URL,
              fetch: vi.fn() as unknown as typeof globalThis.fetch,
              timeouts,
            }),
        ).toThrow(InvalidClientConfigError);
      }
    },
  );

  it('end a request whose transport never answers and ignores the abort signal', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(() => new Promise<Response>(() => undefined));
    const client = new Label309Client({
      baseUrl: BASE_URL,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    let outcome: unknown;
    void client.account.balance().catch((error: unknown) => {
      outcome = error;
    });

    await vi.advanceTimersByTimeAsync(59_999);
    expect(outcome).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);

    expect(outcome).toBeInstanceOf(RequestTimeoutError);
    expect(outcome).toMatchObject({ endpoint: '/account/balance', timeoutMs: 60_000 });
  });

  it('cover the body as well as the headers', async () => {
    vi.useFakeTimers();
    // Headers arrive at once; the body never ends.
    const fetchMock = vi.fn(
      async () => new Response(new ReadableStream<Uint8Array>({ start() {} }), { status: 200 }),
    );
    const client = new Label309Client({
      baseUrl: BASE_URL,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      timeouts: { requestMs: 5_000 },
    });
    let outcome: unknown;
    void client.account.balance().catch((error: unknown) => {
      outcome = error;
    });

    await vi.advanceTimersByTimeAsync(5_000);

    expect(outcome).toBeInstanceOf(RequestTimeoutError);
    expect(outcome).toMatchObject({ timeoutMs: 5_000 });
  });

  it('give way to the caller, whose abort reason is what the call rejects with', async () => {
    const fetchMock = vi.fn(() => new Promise<Response>(() => undefined));
    const transport = new GatewayTransport({
      baseUrl: BASE_URL,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    const controller = new AbortController();
    const reason = new Error('the user closed the window');

    const pending = transport.request({
      method: 'GET',
      path: '/account/balance',
      signal: controller.signal,
    });
    controller.abort(reason);

    await expect(pending).rejects.toBe(reason);
  });
});

describe('repeating a call', () => {
  /** Run `withRetries` under fake timers and record when each attempt started. */
  async function schedule(
    failures: ReadonlyArray<unknown>,
    maxRetries: number,
  ): Promise<{ startedAt: number[]; outcome: unknown }> {
    vi.useFakeTimers();
    const origin = Date.now();
    const startedAt: number[] = [];
    let call = 0;
    let outcome: unknown;
    void withRetries(
      async () => {
        startedAt.push(Date.now() - origin);
        const failure = failures[call++];
        if (failure !== undefined) throw failure;
        return 'done';
      },
      { maxRetries },
    ).then(
      (value) => {
        outcome = value;
      },
      (error: unknown) => {
        outcome = error;
      },
    );
    await vi.advanceTimersByTimeAsync(3_600_000);
    return { startedAt, outcome };
  }

  const refusal = (status: number, retryAfterSeconds?: number): Label309HttpError =>
    new Label309HttpError({
      problem: {
        type: 'about:blank',
        title: 'x',
        status,
        detail: 'x',
        code: 'x',
        trace_id: '01977c00-0000-7000-8000-000000000000',
      },
      retryAfterSeconds,
    });
  const unavailable = (retryAfterSeconds?: number): Label309HttpError =>
    refusal(503, retryAfterSeconds);

  it('waits 250 ms, 500 ms, 1 s and 2 s, then gives the last failure back', async () => {
    const last = unavailable();
    const { startedAt, outcome } = await schedule(
      [unavailable(), unavailable(), unavailable(), unavailable(), last],
      4,
    );

    expect(startedAt).toEqual([0, 250, 750, 1_750, 3_750]);
    expect(outcome).toBe(last);
  });

  it('stops as soon as an attempt succeeds', async () => {
    const { startedAt, outcome } = await schedule([unavailable(), unavailable()], 4);

    expect(startedAt).toEqual([0, 250, 750]);
    expect(outcome).toBe('done');
  });

  it('never comes back sooner than the gateway asked', async () => {
    const { startedAt } = await schedule([unavailable(3), unavailable(0), unavailable(1)], 4);

    // 3 s beats the 250 ms step; 0 s does not beat the 500 ms step; 1 s
    // equals the third step.
    expect(startedAt).toEqual([0, 3_000, 3_500, 4_500]);
  });

  it('keeps the last step for retries beyond the ladder, and makes none when given none', async () => {
    const six = await schedule(
      Array.from({ length: 7 }, () => unavailable()),
      6,
    );
    expect(six.startedAt).toEqual([0, 250, 750, 1_750, 3_750, 5_750, 7_750]);

    const none = await schedule([unavailable()], 0);
    expect(none.startedAt).toEqual([0]);
    expect(none.outcome).toBeInstanceOf(Label309HttpError);
  });

  it.each([408, 429, 500, 502, 503, 504])('repeats after HTTP %i', async (status) => {
    const { startedAt, outcome } = await schedule([refusal(status)], 4);
    expect(startedAt).toHaveLength(2);
    expect(outcome).toBe('done');
  });

  it.each([400, 401, 402, 403, 404, 409, 410, 413, 422])(
    'takes HTTP %i as the answer',
    async (status) => {
      const failure = refusal(status);
      const { startedAt, outcome } = await schedule([failure], 4);
      expect(startedAt).toHaveLength(1);
      expect(outcome).toBe(failure);
    },
  );

  it('repeats after a timeout, and not after a body it cannot use or a bug', async () => {
    const timeout = new RequestTimeoutError({ endpoint: '/x', timeoutMs: 1 });
    expect((await schedule([timeout], 4)).startedAt).toHaveLength(2);

    const malformed = new MalformedResponseError({ httpStatus: 200, endpoint: '/x' });
    expect((await schedule([malformed], 4)).startedAt).toHaveLength(1);

    expect((await schedule([new TypeError('not a network error')], 4)).startedAt).toHaveLength(1);
  });

  it('ends the wait when the caller cancels', async () => {
    const controller = new AbortController();
    const reason = new Error('cancelled');
    let attempts = 0;
    const pending = withRetries(
      async () => {
        attempts++;
        throw unavailable(300);
      },
      { maxRetries: 4, signal: controller.signal },
    );
    setTimeout(() => controller.abort(reason), 20);

    await expect(pending).rejects.toBe(reason);
    expect(attempts).toBe(1);
  });
});

describe('what the transport tells apart in a failed exchange', () => {
  function transportFailingWith(error: unknown): {
    transport: GatewayTransport;
    fetchMock: ReturnType<typeof vi.fn>;
  } {
    const fetchMock = vi.fn().mockRejectedValue(error);
    return {
      transport: new GatewayTransport({
        baseUrl: BASE_URL,
        fetch: fetchMock as unknown as typeof globalThis.fetch,
      }),
      fetchMock,
    };
  }

  it('repeats a connection that broke, and hands back the platform error untouched', async () => {
    vi.useFakeTimers();
    const broken = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }),
    });
    const { transport, fetchMock } = transportFailingWith(broken);
    let outcome: unknown;
    void withRetries(() => transport.request({ method: 'GET', path: '/records' }), {
      maxRetries: 2,
    }).catch((error: unknown) => {
      outcome = error;
    });

    await vi.advanceTimersByTimeAsync(10_000);

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(outcome).toBe(broken);
  });

  it.each([
    'CERT_HAS_EXPIRED',
    'DEPTH_ZERO_SELF_SIGNED_CERT',
    'ERR_TLS_CERT_ALTNAME_INVALID',
    'ERR_INVALID_URL',
  ])('does not repeat a request refused with %s', async (code) => {
    const refused = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('refused'), { code }),
    });
    const { transport, fetchMock } = transportFailingWith(refused);

    await expect(
      withRetries(() => transport.request({ method: 'GET', path: '/records' }), {
        maxRetries: 4,
      }),
    ).rejects.toBe(refused);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('what the client keeps to itself', () => {
  const API_KEY = 'sk-secret-key-that-must-not-be-printed';

  it('shows the API key in no printed or serialised form of the client', async () => {
    const fetchMock = vi.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response('{"balance_usd_micros":"1"}', { status: 200 }),
    );
    const client = new Label309Client({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });

    const shown = [
      inspect(client, { depth: Infinity, showHidden: true, getters: true }),
      inspect(client.poe, { depth: Infinity, showHidden: true, getters: true }),
      inspect(client.records, { depth: Infinity, showHidden: true, getters: true }),
      inspect(client.account, { depth: Infinity, showHidden: true, getters: true }),
      JSON.stringify(client),
      String(client),
    ].join('\n');

    expect(shown).not.toContain(API_KEY);
    // The gateway is the one place the key goes.
    await client.account.balance();
    const headers = new Headers(fetchMock.mock.calls[0]![1]!.headers);
    expect(headers.get('authorization')).toBe(`Bearer ${API_KEY}`);
  });

  it('shows the API key on no error a call raises', async () => {
    const outcomes: Array<() => Promise<Response>> = [
      async () => problem(429, { 'retry-after': '1' }),
      async () => new Response('<html>', { status: 200 }),
      async () => {
        throw new TypeError('fetch failed');
      },
    ];
    for (const respond of outcomes) {
      const client = new Label309Client({
        baseUrl: BASE_URL,
        apiKey: API_KEY,
        fetch: vi.fn(respond) as unknown as typeof globalThis.fetch,
      });

      const error = await client.account.balance().catch((e: unknown) => e);

      expect(error).toBeInstanceOf(Error);
      const shown = `${inspect(error, { depth: Infinity, showHidden: true })}\n${JSON.stringify(error)}`;
      expect(shown).not.toContain(API_KEY);
    }
  });

  const { vectors: headerValues } = vectors<{
    vectors: ReadonlyArray<{ name: string; value: string; accepted: boolean }>;
  }>('header-values.json');
  const refusedValues = headerValues.filter(({ accepted }) => !accepted);
  const acceptedValues = headerValues.filter(({ accepted }) => accepted);

  // Every form in which an error can be printed or passed on.
  const shownBy = (error: unknown): string =>
    `${String(error)}\n${inspect(error, { depth: Infinity, showHidden: true })}\n${JSON.stringify(error)}`;

  it.each(refusedValues)(
    'refuses an API key that a header cannot carry ($name) without quoting it',
    ({ value }) => {
      let error: unknown;
      try {
        new Label309Client({ baseUrl: BASE_URL, apiKey: value, fetch: vi.fn() });
      } catch (thrown) {
        error = thrown;
      }

      expect(error).toBeInstanceOf(InvalidClientConfigError);
      expect(shownBy(error)).not.toContain(value);
    },
  );

  it.each(refusedValues)(
    'refuses an idempotency key that a header cannot carry ($name) before anything is sent',
    async ({ value }) => {
      const fetchMock = vi.fn();
      const client = new Label309Client({
        baseUrl: BASE_URL,
        fetch: fetchMock as unknown as typeof globalThis.fetch,
      });

      const onPublish = await client.poe
        .publish({ record: 'aa', quoteId: 'q', idempotencyKey: value })
        .catch((e: unknown) => e);
      // A chunked upload would send the key last, after every chunk.
      const onUpload = await client.poe
        .uploadResumable({ source: new Uint8Array(64), threshold: 8, idempotencyKey: value })
        .catch((e: unknown) => e);

      for (const error of [onPublish, onUpload]) {
        expect(error).toBeInstanceOf(TypeError);
        expect(shownBy(error)).not.toContain(value);
      }
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each(acceptedValues)('sends a key of visible ASCII as given ($name)', async ({ value }) => {
    const fetchMock = vi.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response('{"id":"poe-1","status":"pending"}', { status: 202 }),
    );
    const client = new Label309Client({
      baseUrl: BASE_URL,
      apiKey: value,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });

    await client.poe.publish({ record: 'aa', quoteId: 'q', idempotencyKey: value });

    const headers = new Headers(fetchMock.mock.calls[0]![1]!.headers);
    expect(headers.get('authorization')).toBe(`Bearer ${value}`.trim());
    expect(headers.get('idempotency-key')).toBe(value);
  });

  it('reports an unusable 2xx body by status and endpoint, without the body', async () => {
    const body = '<html>a login page with a session token in it: tok_12345</html>';
    const client = new Label309Client({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: vi.fn(
        async () => new Response(body, { status: 200 }),
      ) as unknown as typeof globalThis.fetch,
    });

    const error = await client.account.balance().catch((e: unknown) => e);

    expect(error).toBeInstanceOf(MalformedResponseError);
    expect(error).toMatchObject({ httpStatus: 200, endpoint: '/account/balance' });
    expect(inspect(error, { depth: Infinity, showHidden: true })).not.toContain('tok_12345');
  });
});
