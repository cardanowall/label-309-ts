// The default transport, alone and under the recording egress, against a
// local server that misbehaves in time.

import { gzipSync } from 'node:zlib';

import { afterEach, describe, expect, it } from 'vitest';

import {
  breakOffAfter,
  drip,
  endlessBytes,
  silent,
  startServer,
  type Handler,
  type LocalServer,
} from '../../tests/_support/local-server';
import { collectBody } from './body';
import { wrapFetchOutbound, type EgressAnswer, type HttpCallRecord } from './egress';
import { defaultFetchOutbound, type FetchOutboundOptions } from './transport';

let server: LocalServer | undefined;
afterEach(async () => {
  await server?.close();
  server = undefined;
});

async function serve(handler: Handler): Promise<string> {
  server = await startServer(handler);
  return server.url;
}

// A server that tells whether the client went away before the answer ended.
async function serveWatched(
  handler: Handler,
): Promise<{ url: string; closedEarly: () => boolean }> {
  let closedEarly = false;
  const url = await serve((req, res) => {
    res.on('close', () => {
      closedEarly = !res.writableEnded;
    });
    handler(req, res);
  });
  return { url, closedEarly: () => closedEarly };
}

function options(overrides: Partial<FetchOutboundOptions> = {}): FetchOutboundOptions {
  return { method: 'GET', purpose: 'arweave', signal: new AbortController().signal, ...overrides };
}

async function elapsed(run: () => Promise<unknown>): Promise<{ error: unknown; ms: number }> {
  const startedAt = Date.now();
  try {
    await run();
    return { error: undefined, ms: Date.now() - startedAt };
  } catch (error) {
    return { error, ms: Date.now() - startedAt };
  }
}

const whole = (answer: EgressAnswer): Promise<Uint8Array> => collectBody(answer.body);
const GET = { method: 'GET', purpose: 'arweave' } as const;

describe('default transport', () => {
  it('hands out the body in the pieces it arrives in', async () => {
    const url = await serve(drip({ pieces: 3, pieceBytes: 10, everyMs: 20 }));
    const result = await defaultFetchOutbound(`${url}/x`, options());
    expect(result.status).toBe(200);
    const sizes: number[] = [];
    for await (const piece of result.body as AsyncIterable<Uint8Array>) {
      sizes.push(piece.byteLength);
    }
    expect(sizes.length).toBeGreaterThan(1);
    expect(sizes.reduce((sum, size) => sum + size, 0)).toBe(30);
  });

  it('reports a redirect with its location and does not follow it', async () => {
    const url = await serve((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/elsewhere' });
        res.end();
        return;
      }
      res.end('followed');
    });
    const result = await defaultFetchOutbound(`${url}/start`, options());
    expect(result).toMatchObject({ status: 302, location: '/elsewhere' });
    expect(server!.requests).toEqual(['/start']);
  });

  it('sends the headers of the request and reports the range of the answer', async () => {
    let asked: string | undefined;
    const url = await serve((req, res) => {
      asked = req.headers.range;
      res.writeHead(206, { 'content-range': 'bytes 2-4/5' });
      res.end('cde');
    });
    const result = await defaultFetchOutbound(
      `${url}/x`,
      options({ headers: { range: 'bytes=2-' } }),
    );
    expect(asked).toBe('bytes=2-');
    expect(result).toMatchObject({ status: 206, contentRange: 'bytes 2-4/5' });
  });

  it('reports the size an answer announces, unless the body is compressed on the way', async () => {
    const url = await serve((req, res) => {
      if (req.url === '/plain') {
        res.writeHead(200, { 'content-length': '5' });
        res.end('hello');
        return;
      }
      // The announced size is the one of the compressed bytes, which is not
      // the size of the body the caller receives.
      const gzip = gzipSync('hello');
      res.writeHead(200, { 'content-encoding': 'gzip', 'content-length': String(gzip.length) });
      res.end(gzip);
    });
    const plain = await defaultFetchOutbound(`${url}/plain`, options());
    expect(plain.contentLength).toBe(5);
    const compressed = await defaultFetchOutbound(`${url}/gzip`, options());
    expect(compressed.contentLength).toBeUndefined();
    const body = await collectBody(compressed.body as AsyncIterable<Uint8Array>);
    expect(new TextDecoder().decode(body)).toBe('hello');
  });

  it('closes the connection when the rest of the body is not wanted', async () => {
    const { url, closedEarly } = await serveWatched(endlessBytes(5));
    const result = await defaultFetchOutbound(`${url}/x`, options());
    const body = (result.body as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
    await body.next();
    await body.return!();
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('fails when nobody listens at the address', async () => {
    const url = await serve(silent);
    await server!.close();
    const { error } = await elapsed(() => defaultFetchOutbound(`${url}/x`, options()));
    expect(error).toMatchObject({ code: 'OUTBOUND_FAILED' });
  });

  it('fails the read of a body whose connection breaks', async () => {
    const url = await serve(breakOffAfter(1000));
    const result = await defaultFetchOutbound(`${url}/x`, options());
    const { error } = await elapsed(() => collectBody(result.body as AsyncIterable<Uint8Array>));
    expect(error).toMatchObject({ code: 'OUTBOUND_FAILED' });
  });

  it('ends with the reason of the signal when it is aborted, before and after the answer', async () => {
    const url = await serve(silent);
    const reason = new Error('the caller gave up');
    const before = new AbortController();
    setTimeout(() => before.abort(reason), 30);
    const waiting = await elapsed(() =>
      defaultFetchOutbound(`${url}/x`, options({ signal: before.signal })),
    );
    expect(waiting.error).toBe(reason);

    await server!.close();
    const streaming = await serve(endlessBytes(5));
    const after = new AbortController();
    const result = await defaultFetchOutbound(`${streaming}/x`, options({ signal: after.signal }));
    setTimeout(() => after.abort(reason), 30);
    const reading = await elapsed(() => collectBody(result.body as AsyncIterable<Uint8Array>));
    expect(reading.error).toBe(reason);
  });
});

describe('recording egress over the default transport', () => {
  function egress(limits: Record<string, number | null>, audit: HttpCallRecord[] = []) {
    return wrapFetchOutbound(defaultFetchOutbound, audit, { limits });
  }

  it('gives up on a server that accepts the request and never answers', async () => {
    const { url, closedEarly } = await serveWatched(silent);
    const fetchFn = egress({ connectTimeoutMs: 40, idleTimeoutMs: 60 });
    const { error, ms } = await elapsed(() => fetchFn(`${url}/x`, GET, whole));
    expect(error).toMatchObject({ code: 'OUTBOUND_TIMEOUT', limit: 'connectTimeoutMs' });
    expect(ms).toBeGreaterThanOrEqual(90);
    expect(ms).toBeLessThan(1000);
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('gives up on a body that stops arriving, and records what had arrived', async () => {
    const { url, closedEarly } = await serveWatched(
      drip({ pieces: 3, pieceBytes: 10, everyMs: 5, finish: false }),
    );
    const audit: HttpCallRecord[] = [];
    const fetchFn = egress({ connectTimeoutMs: 40, idleTimeoutMs: 60 }, audit);
    const { error, ms } = await elapsed(() => fetchFn(`${url}/x`, GET, whole));
    expect(error).toMatchObject({ code: 'OUTBOUND_TIMEOUT', limit: 'idleTimeoutMs' });
    expect(ms).toBeLessThan(1000);
    expect(audit).toEqual([expect.objectContaining({ status: null, bytes: 30 })]);
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('records what it had read when the connection breaks', async () => {
    const url = await serve(breakOffAfter(1000));
    const audit: HttpCallRecord[] = [];
    const { error } = await elapsed(() => egress({}, audit)(`${url}/x`, GET, whole));
    expect(error).toMatchObject({ code: 'OUTBOUND_FAILED' });
    expect(audit).toEqual([expect.objectContaining({ status: null, bytes: 1000 })]);
  });

  it('reads a slow but steady download that takes longer than every single limit', async () => {
    // 64 pieces of 32 KiB, 10 ms apart: 2 MiB over more than 600 ms, while no
    // limit of the call is above 100 ms.
    const url = await serve(drip({ pieces: 64, pieceBytes: 32 * 1024, everyMs: 10 }));
    const startedAt = Date.now();
    const bytes = await egress({
      maxFetchBytes: 4 * 1024 * 1024,
      connectTimeoutMs: 40,
      idleTimeoutMs: 100,
    })(`${url}/x`, GET, whole);
    expect(bytes.byteLength).toBe(64 * 32 * 1024);
    expect(Date.now() - startedAt).toBeGreaterThan(140);
  });

  it('waits as long as limits allow that are longer than a timer counts', async () => {
    // A timer that is asked for more than about 25 days fires at once.
    const url = await serve(drip({ pieces: 3, pieceBytes: 10, everyMs: 20 }));
    const month = 31 * 24 * 60 * 60 * 1000;
    const bytes = await egress({
      connectTimeoutMs: month,
      idleTimeoutMs: month,
      explorerTimeoutMs: month,
      runTimeoutMs: month,
    })(`${url}/x`, { method: 'GET', purpose: 'cardano' }, whole);
    expect(bytes.byteLength).toBe(30);
  });

  it('stops reading at the ceiling and closes the connection', async () => {
    const { url, closedEarly } = await serveWatched(
      drip({ pieces: 1000, pieceBytes: 1024, everyMs: 2 }),
    );
    const { error } = await elapsed(() => egress({ maxFetchBytes: 4096 })(`${url}/x`, GET, whole));
    expect(error).toMatchObject({ code: 'OUTBOUND_BODY_TOO_LARGE', limitBytes: 4096 });
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('accepts a body of exactly the ceiling', async () => {
    const url = await serve((_req, res) => res.end(Buffer.alloc(4096, 1)));
    const bytes = await egress({ maxFetchBytes: 4096 })(`${url}/x`, GET, whole);
    expect(bytes.byteLength).toBe(4096);
  });

  it('closes the connection of an answer whose body is not read', async () => {
    const { url, closedEarly } = await serveWatched((_req, res) => {
      res.writeHead(404);
      const timer = setInterval(() => res.write('no such thing '), 5);
      res.on('close', () => clearInterval(timer));
    });
    const audit: HttpCallRecord[] = [];
    const status = await egress({}, audit)(`${url}/x`, GET, (answer) => answer.status);
    expect(status).toBe(404);
    expect(audit).toEqual([expect.objectContaining({ status: 404, bytes: 0 })]);
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('closes the connection when the caller aborts in the middle of a body', async () => {
    const { url, closedEarly } = await serveWatched(endlessBytes(5));
    const controller = new AbortController();
    const reason = new Error('the caller gave up');
    const fetchFn = wrapFetchOutbound(defaultFetchOutbound, [], { signal: controller.signal });
    setTimeout(() => controller.abort(reason), 50);
    const { error } = await elapsed(() => fetchFn(`${url}/x`, GET, whole));
    expect(error).toBe(reason);
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('ends a body that never finishes when the time of the run is up', async () => {
    const { url, closedEarly } = await serveWatched(endlessBytes(5));
    const audit: HttpCallRecord[] = [];
    const fetchFn = egress({ runTimeoutMs: 150, idleTimeoutMs: 100 }, audit);
    const { error, ms } = await elapsed(() => fetchFn(`${url}/x`, GET, whole));
    expect(error).toMatchObject({ code: 'RUN_LIMIT_REACHED', limit: 'runTimeoutMs' });
    expect(ms).toBeLessThan(1000);
    expect(audit).toEqual([expect.objectContaining({ status: null, purpose: 'arweave' })]);
    await expect.poll(closedEarly, { timeout: 1000 }).toBe(true);
  });

  it('ends an explorer answer that arrives a byte at a time', async () => {
    const url = await serve(endlessBytes(5));
    const fetchFn = egress({ explorerTimeoutMs: 120, idleTimeoutMs: 100 });
    const { error, ms } = await elapsed(() =>
      fetchFn(`${url}/tip`, { method: 'GET', purpose: 'cardano' }, whole),
    );
    expect(error).toMatchObject({ code: 'OUTBOUND_TIMEOUT', limit: 'explorerTimeoutMs' });
    expect(ms).toBeLessThan(1000);
  });

  it('makes no further request once the time of the run is up', async () => {
    const url = await serve(silent);
    const fetchFn = egress({ runTimeoutMs: 60 });
    await elapsed(() => fetchFn(`${url}/first`, GET, whole));
    const { error } = await elapsed(() => fetchFn(`${url}/second`, GET, whole));
    expect(error).toMatchObject({ code: 'RUN_LIMIT_REACHED', limit: 'runTimeoutMs' });
    expect(server!.requests).toEqual(['/first']);
  });
});
