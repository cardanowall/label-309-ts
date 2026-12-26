// Behaviour tests for poe.wait() — the SSE status-stream follower. The fetch
// is mocked with streaming Responses (ReadableStream bodies fed SSE frames),
// so the assertions cover the real protocol surface: target resolution,
// terminal-failure rejection, raw-status normalization, reconnect resume via
// `last-event-id`, keepalive/oversized-line handling, a connection gone
// silent, deadline expiry, and abort.

import { afterEach, describe, expect, it, vi } from 'vitest';

import { Label309Client } from './label-309-client';
import { MalformedResponseError } from './malformed-response-error';
import { NotFoundError } from './not-found-error';
import { PoeFailedError } from './poe-failed-error';
import type { PoeWaitInternalOptions } from './poe-events';
import { PoeWaitTimeoutError } from './poe-wait-timeout-error';
import type { PoeStatusSnapshot, PoeWaitOptions } from './types';

const POE_ID = 'poe_06bqrjg0csvqfanaqexvqexvqc';

function makeClient(fetchMock: ReturnType<typeof vi.fn>): Label309Client {
  return new Label309Client({
    baseUrl: 'https://cardanowall.com/api/v1',
    apiKey: 'opaque-bearer-token',
    fetch: fetchMock as unknown as typeof globalThis.fetch,
  });
}

/** Instant-backoff options so reconnect tests never really sleep. */
function waitOptions(options: PoeWaitOptions): PoeWaitOptions {
  const internal: PoeWaitInternalOptions = {
    ...options,
    sleep: async () => undefined,
    jitter: () => 1,
  };
  return internal;
}

function snapshotBody(
  status: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    id: POE_ID,
    status,
    tx_hash: null,
    block_height: null,
    block_time: null,
    num_confirmations: 0,
    request_id: 'req-0001',
    ...extra,
  };
}

function sseFrame(event: string, data: unknown, id?: number): string {
  const lines: string[] = [];
  if (id !== undefined) lines.push(`id: ${id}`);
  lines.push(`event: ${event}`);
  lines.push(`data: ${JSON.stringify(data)}`);
  return `${lines.join('\n')}\n\n`;
}

/** A closed event-stream Response replaying `frames` in order. */
function sseResponse(frames: readonly string[], status = 200): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of frames) controller.enqueue(encoder.encode(frame));
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { 'content-type': 'text/event-stream' },
  });
}

/** An event-stream Response that stays open after replaying `frames`. */
function openSseResponse(frames: readonly string[]): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of frames) controller.enqueue(encoder.encode(frame));
      // Deliberately never closed: the wait must resolve/reject without a
      // server-side close.
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

describe('PoeNamespace.wait — happy paths', () => {
  it('follows submitting → confirming → confirmed and resolves the confirmed snapshot', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      openSseResponse([
        sseFrame('state', snapshotBody('submitting'), 1),
        sseFrame('poe_status_changed', snapshotBody('confirming', { tx_hash: 'a'.repeat(64) }), 2),
        sseFrame(
          'poe_status_changed',
          snapshotBody('confirmed', {
            tx_hash: 'a'.repeat(64),
            block_height: 123456,
            block_time: '2026-01-01T00:00:00Z',
            num_confirmations: 3,
          }),
          3,
        ),
      ]),
    );
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    expect(snapshot).toEqual<PoeStatusSnapshot>({
      id: POE_ID,
      status: 'confirmed',
      tx_hash: 'a'.repeat(64),
      block_height: 123456,
      block_time: '2026-01-01T00:00:00Z',
      num_confirmations: 3,
      request_id: 'req-0001',
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`https://cardanowall.com/api/v1/poe/events/${POE_ID}`);
    const headers = new Headers(init.headers);
    expect(headers.get('accept')).toBe('text/event-stream');
    expect(headers.get('authorization')).toBe('Bearer opaque-bearer-token');
    expect(headers.get('last-event-id')).toBeNull();
  });

  it('resolves instantly when the initial state snapshot is already confirmed', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(openSseResponse([sseFrame('state', snapshotBody('confirmed'), 9)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));
    expect(snapshot.status).toBe('confirmed');
  });

  it("target 'submitted' resolves on confirming without waiting for confirmation", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        openSseResponse([
          sseFrame('state', snapshotBody('submitting'), 1),
          sseFrame('poe_status_changed', snapshotBody('confirming'), 2),
        ]),
      );
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'submitted' }));
    expect(snapshot.status).toBe('confirming');
  });
});

describe('PoeNamespace.wait — terminal failure', () => {
  it("rejects with PoeFailedError when the stream reports status 'failed'", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        openSseResponse([
          sseFrame('state', snapshotBody('submitting'), 1),
          sseFrame('poe_status_changed', snapshotBody('failed'), 2),
        ]),
      );
    const client = makeClient(fetchMock);

    const rejection = client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));
    await expect(rejection).rejects.toBeInstanceOf(PoeFailedError);
    const err = (await rejection.catch((e: unknown) => e)) as PoeFailedError;
    expect(err.snapshot.status).toBe('failed');
    expect(err.snapshot.id).toBe(POE_ID);
  });

  it('normalizes cardano_submission_failed carrying raw permanent_failure to failed', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        openSseResponse([
          sseFrame('state', snapshotBody('submitting'), 1),
          sseFrame('cardano_submission_failed', snapshotBody('permanent_failure'), 2),
        ]),
      );
    const client = makeClient(fetchMock);

    const rejection = client.poe.wait(POE_ID, waitOptions({ target: 'submitted' }));
    await expect(rejection).rejects.toBeInstanceOf(PoeFailedError);
    const err = (await rejection.catch((e: unknown) => e)) as PoeFailedError;
    expect(err.snapshot.status).toBe('failed');
  });
});

describe('PoeNamespace.wait — status normalization', () => {
  it("raw 'submitted' satisfies target 'submitted' and surfaces as 'confirming'", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(openSseResponse([sseFrame('state', snapshotBody('submitted'), 4)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'submitted' }));
    expect(snapshot.status).toBe('confirming');
  });
});

describe('PoeNamespace.wait — reconnect', () => {
  it('resumes with last-event-id after the stream ends without the target', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('submitting'), 7)]))
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 8)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [, secondInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(new Headers(secondInit.headers).get('last-event-id')).toBe('7');
  });

  it('does not resume from an id whose frame never terminated (uncommitted id buffer)', async () => {
    // The stream drops between `id:` + `data:` and the blank line: the frame
    // was never dispatched, so its id must not be committed — resuming from
    // it would skip the interrupted (here: terminal) frame on replay. The
    // reconnect must carry NO last-event-id, and the cut-off `confirmed`
    // payload must not have resolved the wait.
    const truncated = `id: 42\nevent: poe_status_changed\ndata: ${JSON.stringify(
      snapshotBody('confirmed'),
    )}\n`; // no terminating blank line
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(sseResponse([truncated]))
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 43)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [, secondInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(new Headers(secondInit.headers).get('last-event-id')).toBeNull();
  });

  it('ignores ping keepalives and still resolves', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        openSseResponse([
          sseFrame('ping', {}),
          sseFrame('state', snapshotBody('submitting'), 1),
          sseFrame('ping', {}),
          sseFrame('poe_status_changed', snapshotBody('confirmed'), 2),
        ]),
      );
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));
    expect(snapshot.status).toBe('confirmed');
  });

  it('drops the connection on an oversized line and reconnects instead of buffering', async () => {
    // A single 70 KiB line (no newline) breaches the 64 KiB per-line cap.
    const oversized = 'data: ' + 'a'.repeat(70_000);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        sseResponse([sseFrame('state', snapshotBody('submitting'), 3), oversized]),
      )
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 4)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    // The pre-overflow frame still resumed the reconnect from its id.
    const [, secondInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(new Headers(secondInit.headers).get('last-event-id')).toBe('3');
  });
});

describe('PoeNamespace.wait — deadline and abort', () => {
  it('rejects with PoeWaitTimeoutError carrying the last snapshot', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(openSseResponse([sseFrame('state', snapshotBody('submitting'), 1)]));
    const client = makeClient(fetchMock);

    const rejection = client.poe.wait(POE_ID, waitOptions({ target: 'confirmed', timeoutMs: 50 }));
    await expect(rejection).rejects.toBeInstanceOf(PoeWaitTimeoutError);
    const err = (await rejection.catch((e: unknown) => e)) as PoeWaitTimeoutError;
    expect(err.lastSnapshot?.status).toBe('submitting');
  });

  it('rejects promptly when the abort signal fires mid-wait', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(openSseResponse([sseFrame('state', snapshotBody('submitting'), 1)]));
    const client = makeClient(fetchMock);
    const controller = new AbortController();

    const rejection = client.poe.wait(
      POE_ID,
      waitOptions({ target: 'confirmed', signal: controller.signal }),
    );
    setTimeout(() => controller.abort(), 10);

    await expect(rejection).rejects.toMatchObject({ name: 'AbortError' });
  });
});

describe('PoeNamespace.wait — connect-time HTTP handling', () => {
  it('throws the typed error immediately on a definitive 404', async () => {
    const problem = {
      type: 'about:blank',
      title: 'not-found',
      status: 404,
      detail: 'no such record',
      code: 'not-found',
      trace_id: '01977c00-0000-7000-8000-000000000000',
    };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(problem), {
        status: 404,
        headers: { 'content-type': 'application/problem+json' },
      }),
    );
    const client = makeClient(fetchMock);

    await expect(
      client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' })),
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('retries after a 429 concurrent-stream cap and then resolves', async () => {
    const problem = {
      type: 'about:blank',
      title: 'rate-limited',
      status: 429,
      detail: 'stream cap',
      code: 'rate-limited',
      trace_id: '01977c00-0000-7000-8000-000000000001',
    };
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(problem), {
          status: 429,
          headers: { 'content-type': 'application/problem+json', 'retry-after': '1' },
        }),
      )
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 1)]));
    const client = makeClient(fetchMock);

    const snapshot = await client.poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));
    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['a number of seconds', '7', 7_000],
    ['more than the cap', '999999999', 300_000],
    ['less than the reconnect step', '0', 1_000],
    ['a date', 'Wed, 21 Oct 2026 07:28:00 GMT', 1_000],
    ['a signed number', '+5', 1_000],
    ['a fraction', '1.5', 1_000],
  ])(
    'waits by a Retry-After that is %s only as far as it is readable',
    async (_label, header, expectedMs) => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(
          new Response('{}', {
            status: 429,
            headers: { 'content-type': 'application/problem+json', 'retry-after': header },
          }),
        )
        .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 1)]));
      const waits: number[] = [];
      const options: PoeWaitInternalOptions = {
        target: 'confirmed',
        sleep: async (ms) => {
          waits.push(ms);
        },
        jitter: () => 1,
      };

      await makeClient(fetchMock).poe.wait(POE_ID, options);

      // The first reconnect step is one second; a readable header can only
      // lengthen it, and never beyond five minutes.
      expect(waits).toEqual([expectedMs]);
    },
  );

  it('reconnects after a 408 and a 503 like after any passing refusal', async () => {
    const refusal = (status: number): Response =>
      new Response('{}', { status, headers: { 'content-type': 'application/problem+json' } });
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(refusal(408))
      .mockResolvedValueOnce(refusal(503))
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 1)]));

    const snapshot = await makeClient(fetchMock).poe.wait(
      POE_ID,
      waitOptions({ target: 'confirmed' }),
    );

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

describe('PoeNamespace.wait — failures that waiting cannot cure', () => {
  it('raises a rejected certificate at once', async () => {
    const certificateError = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('self-signed certificate'), {
        code: 'DEPTH_ZERO_SELF_SIGNED_CERT',
      }),
    });
    const fetchMock = vi.fn().mockRejectedValue(certificateError);

    await expect(
      makeClient(fetchMock).poe.wait(POE_ID, waitOptions({ target: 'confirmed' })),
    ).rejects.toBe(certificateError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('keeps trying after a refused connection, which can pass', async () => {
    const refused = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
    });
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(refused)
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 1)]));

    const snapshot = await makeClient(fetchMock).poe.wait(
      POE_ID,
      waitOptions({ target: 'confirmed' }),
    );

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('rejects a stream that reports on another record', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        sseResponse([sseFrame('state', snapshotBody('confirmed', { id: 'poe_someone_elses' }), 1)]),
      );

    const error = await makeClient(fetchMock)
      .poe.wait(POE_ID, waitOptions({ target: 'confirmed' }))
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(MalformedResponseError);
    expect(error).toMatchObject({ httpStatus: 200, endpoint: `/poe/events/${POE_ID}` });
    // Asking again would get the same stream.
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('PoeNamespace.wait — silence and the default deadline', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('replaces a connection that delivered nothing for 90 seconds, resuming from the last event', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      // Delivers one event, then stays open without another byte.
      .mockResolvedValueOnce(openSseResponse([sseFrame('state', snapshotBody('submitting'), 7)]))
      .mockResolvedValueOnce(
        sseResponse([sseFrame('poe_status_changed', snapshotBody('confirmed'), 8)]),
      );
    const waiting = makeClient(fetchMock).poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    await vi.advanceTimersByTimeAsync(89_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(2_000);
    const snapshot = await waiting;

    expect(snapshot.status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [, secondInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(new Headers(secondInit.headers).get('last-event-id')).toBe('7');
  });

  it('gives up on a connection that never answers, and tries another', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockReturnValueOnce(new Promise<Response>(() => undefined))
      .mockResolvedValueOnce(sseResponse([sseFrame('state', snapshotBody('confirmed'), 1)]));
    const waiting = makeClient(fetchMock).poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    await vi.advanceTimersByTimeAsync(91_000);

    expect((await waiting).status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('keeps a connection whose keepalives arrive, however long the record takes', async () => {
    vi.useFakeTimers();
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(sseFrame('state', snapshotBody('submitting'), 1)));
        let pings = 0;
        const timer = setInterval(() => {
          pings++;
          if (pings < 10) {
            controller.enqueue(encoder.encode(sseFrame('ping', {})));
            return;
          }
          clearInterval(timer);
          controller.enqueue(
            encoder.encode(sseFrame('poe_status_changed', snapshotBody('confirmed'), 2)),
          );
        }, 30_000);
      },
    });
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } }),
      );
    const waiting = makeClient(fetchMock).poe.wait(POE_ID, waitOptions({ target: 'confirmed' }));

    // Five minutes pass before the record confirms.
    await vi.advanceTimersByTimeAsync(300_000);

    expect((await waiting).status).toBe('confirmed');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('does not end at once under a deadline the platform timer cannot count', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockImplementation(async () => new Promise(() => undefined));
    let outcome: unknown;
    void makeClient(fetchMock)
      .poe.wait(POE_ID, waitOptions({ target: 'confirmed', timeoutMs: 30 * 24 * 60 * 60_000 }))
      .catch((error: unknown) => {
        outcome = error;
      });

    await vi.advanceTimersByTimeAsync(60_000);
    expect(outcome).toBeUndefined();
  });

  it('ends after 30 minutes when the caller names no deadline', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockImplementation(async () =>
        openSseResponse([sseFrame('state', snapshotBody('submitting'), 1)]),
      );
    let outcome: unknown;
    void makeClient(fetchMock)
      .poe.wait(POE_ID, waitOptions({ target: 'confirmed' }))
      .then(
        (value) => {
          outcome = value;
        },
        (error: unknown) => {
          outcome = error;
        },
      );

    await vi.advanceTimersByTimeAsync(30 * 60_000 - 1_000);
    expect(outcome).toBeUndefined();

    await vi.advanceTimersByTimeAsync(2_000);
    expect(outcome).toBeInstanceOf(PoeWaitTimeoutError);
    expect((outcome as PoeWaitTimeoutError).lastSnapshot?.status).toBe('submitting');
  });
});
