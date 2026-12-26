// The recording egress over a scripted transport: what it refuses, what it
// follows, how it reads a body, what it counts and what it writes down.

import { describe, expect, it } from 'vitest';

import { collectBody } from './body';
import { wrapFetchOutbound, type EgressAnswer, type HttpCallRecord } from './egress';
import type { FetchOutbound, FetchOutboundOptions, FetchOutboundResult } from './transport';

interface Sent {
  readonly url: string;
  readonly opts: FetchOutboundOptions;
}

// A transport that answers each address from a table and remembers what it
// was asked.
function scripted(answers: Record<string, Partial<FetchOutboundResult>>): {
  transport: FetchOutbound;
  sent: Sent[];
} {
  const sent: Sent[] = [];
  const transport: FetchOutbound = async (url, opts) => {
    sent.push({ url, opts });
    const answer = answers[url];
    if (answer === undefined) throw new Error(`unexpected request to ${url}`);
    return { status: 200, body: new Uint8Array(0), ...answer };
  };
  return { transport, sent };
}

// A body that arrives in pieces of the given sizes and then ends, fails or
// goes silent. It remembers whether it was closed.
function pieces(
  sizes: ReadonlyArray<number>,
  after: 'end' | 'silence' | Error = 'end',
): { body: AsyncIterable<Uint8Array>; state: { handedOut: number; closed: boolean } } {
  const state = { handedOut: 0, closed: false };
  const done: IteratorResult<Uint8Array> = { done: true, value: undefined };
  const body: AsyncIterable<Uint8Array> = {
    [Symbol.asyncIterator]: () => ({
      async next() {
        const size = sizes[state.handedOut];
        if (size !== undefined) {
          state.handedOut += 1;
          return { done: false, value: new Uint8Array(size) };
        }
        if (after === 'silence') return new Promise<IteratorResult<Uint8Array>>(() => undefined);
        if (after !== 'end') throw after;
        return done;
      },
      async return() {
        state.closed = true;
        return done;
      },
    }),
  };
  return { body, state };
}

const never: FetchOutbound = () => new Promise<FetchOutboundResult>(() => undefined);
const GET = { method: 'GET', purpose: 'arweave' } as const;
const whole = (answer: EgressAnswer): Promise<Uint8Array> => collectBody(answer.body);
const statusOf = (answer: EgressAnswer): number => answer.status;
const rows = (audit: HttpCallRecord[]): Array<[number | null, number]> =>
  audit.map((row) => [row.status, row.bytes]);

describe('recording egress', () => {
  it('refuses a denied host before anything is sent', async () => {
    const { transport, sent } = scripted({});
    const audit: HttpCallRecord[] = [];
    const egress = wrapFetchOutbound(transport, audit, { denyHosts: ['*.operator.example'] });
    await expect(egress('https://api.operator.example/x', GET, whole)).rejects.toMatchObject({
      code: 'SERVICE_INDEPENDENCE_VIOLATION',
      host: 'api.operator.example',
    });
    expect(sent).toEqual([]);
    expect(audit).toEqual([
      {
        url: 'https://api.operator.example/x',
        method: 'GET',
        status: null,
        bytes: 0,
        durationMs: expect.any(Number),
        purpose: 'arweave',
      },
    ]);
  });

  it('refuses an address that is not http or https', async () => {
    const { transport, sent } = scripted({});
    const egress = wrapFetchOutbound(transport, []);
    await expect(egress('file:///etc/hosts', GET, whole)).rejects.toMatchObject({
      code: 'URI_TARGET_FORBIDDEN',
    });
    expect(sent).toEqual([]);
  });

  it('asks the transport for the request alone and records what it read itself', async () => {
    const { transport, sent } = scripted({
      'https://gw.example/abc': { body: pieces([3, 4]).body, contentRange: 'bytes 5-11/12' },
    });
    const audit: HttpCallRecord[] = [];
    const egress = wrapFetchOutbound(transport, audit, {
      limits: { maxFetchBytes: 1000, connectTimeoutMs: 11, idleTimeoutMs: 22 },
    });
    const seen = await egress(
      'https://gw.example/abc',
      { ...GET, headers: { range: 'bytes=5-' } },
      async (answer) => ({
        status: answer.status,
        contentRange: answer.contentRange,
        length: (await collectBody(answer.body)).byteLength,
      }),
    );
    expect(seen).toEqual({ status: 200, contentRange: 'bytes 5-11/12', length: 7 });
    // No limit travels to the transport: the egress enforces them all.
    expect(Object.keys(sent[0]!.opts).sort()).toEqual(['headers', 'method', 'purpose', 'signal']);
    expect(sent[0]!.opts.headers).toEqual({ range: 'bytes=5-' });
    expect(audit).toEqual([
      expect.objectContaining({ url: 'https://gw.example/abc', status: 200, bytes: 7 }),
    ]);
  });

  it('reads a body that an own transport hands out in one piece', async () => {
    const { transport } = scripted({ 'https://gw.example/abc': { body: new Uint8Array(9) } });
    const audit: HttpCallRecord[] = [];
    const bytes = await wrapFetchOutbound(transport, audit)('https://gw.example/abc', GET, whole);
    expect(bytes.byteLength).toBe(9);
    expect(rows(audit)).toEqual([[200, 9]]);
  });

  it('cuts a recorded address to 2048 characters', async () => {
    const url = `https://gw.example/${'a'.repeat(5000)}`;
    const audit: HttpCallRecord[] = [];
    const egress = wrapFetchOutbound(scripted({ [url]: {} }).transport, audit);
    await egress(url, GET, whole);
    expect(audit[0]!.url).toBe(url.slice(0, 2048));
  });

  describe('the body', () => {
    it('stops at the byte ceiling, closes the stream and hands out nothing above it', async () => {
      const { body, state } = pieces([6, 5, 1000]);
      const { transport } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, { limits: { maxFetchBytes: 10 } });
      const received: number[] = [];
      await expect(
        egress('https://gw.example/abc', GET, async (answer) => {
          for await (const piece of answer.body) received.push(piece.byteLength);
        }),
      ).rejects.toMatchObject({ code: 'OUTBOUND_BODY_TOO_LARGE', limitBytes: 10 });
      expect(received).toEqual([6]);
      expect(state).toEqual({ handedOut: 2, closed: true });
      // What arrived is written down, though the call has no answer.
      expect(rows(audit)).toEqual([[null, 11]]);
    });

    it('accepts a body of exactly the ceiling', async () => {
      const { transport } = scripted({ 'https://gw.example/abc': { body: pieces([4, 6]).body } });
      const egress = wrapFetchOutbound(transport, [], { limits: { maxFetchBytes: 10 } });
      await expect(egress('https://gw.example/abc', GET, whole)).resolves.toHaveLength(10);
    });

    it('fails the call with the failure of the stream and counts what had arrived', async () => {
      const reset = new Error('the connection was reset');
      const { body, state } = pieces([30], reset);
      const { transport } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      await expect(egress('https://gw.example/abc', GET, whole)).rejects.toBe(reset);
      expect(state.closed).toBe(true);
      expect(rows(audit)).toEqual([[null, 30]]);
    });

    it('fails the call even when its reader swallows the failure of the stream', async () => {
      const { transport } = scripted({
        'https://gw.example/abc': { body: pieces([30], new Error('reset')).body },
      });
      const egress = wrapFetchOutbound(transport, []);
      await expect(
        egress('https://gw.example/abc', GET, (answer) => whole(answer).catch(() => 'fine')),
      ).rejects.toThrow('reset');
    });

    it('ends a body that goes silent for longer than idleTimeoutMs', async () => {
      const { body, state } = pieces([8], 'silence');
      const { transport, sent } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, { limits: { idleTimeoutMs: 40 } });
      const startedAt = Date.now();
      await expect(egress('https://gw.example/abc', GET, whole)).rejects.toMatchObject({
        code: 'OUTBOUND_TIMEOUT',
        limit: 'idleTimeoutMs',
      });
      expect(Date.now() - startedAt).toBeLessThan(1000);
      expect(state.closed).toBe(true);
      expect(sent[0]!.opts.signal.aborted).toBe(true);
      expect(rows(audit)).toEqual([[null, 8]]);
    });

    it('does not cut a body whose pieces each arrive in time, however long the whole takes', async () => {
      const slow: AsyncIterable<Uint8Array> = {
        async *[Symbol.asyncIterator]() {
          for (let i = 0; i < 8; i++) {
            await new Promise((resolve) => setTimeout(resolve, 20));
            yield new Uint8Array(5);
          }
        },
      };
      const { transport } = scripted({ 'https://gw.example/abc': { body: slow } });
      const egress = wrapFetchOutbound(transport, [], {
        limits: { connectTimeoutMs: 30, idleTimeoutMs: 60 },
      });
      await expect(egress('https://gw.example/abc', GET, whole)).resolves.toHaveLength(40);
    });

    it('closes a body its reader did not want and records the answer', async () => {
      const { body, state } = pieces([100]);
      const { transport, sent } = scripted({ 'https://gw.example/abc': { status: 404, body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      await expect(egress('https://gw.example/abc', GET, statusOf)).resolves.toBe(404);
      expect(state).toEqual({ handedOut: 0, closed: true });
      // A transport that only listens to its signal is told as well.
      expect(sent[0]!.opts.signal.aborted).toBe(true);
      expect(rows(audit)).toEqual([[404, 0]]);
    });

    it('closes a body its reader stopped reading', async () => {
      const { body, state } = pieces([10, 10, 10]);
      const { transport } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      await egress('https://gw.example/abc', GET, async (answer) => {
        for await (const _piece of answer.body) break;
      });
      expect(state).toEqual({ handedOut: 1, closed: true });
      expect(rows(audit)).toEqual([[200, 10]]);
    });

    it('closes the body when its reader fails for a reason of its own', async () => {
      const { body, state } = pieces([10, 10]);
      const { transport } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      await expect(
        egress('https://gw.example/abc', GET, async (answer) => {
          for await (const _piece of answer.body) throw new Error('the disk is full');
        }),
      ).rejects.toThrow('the disk is full');
      expect(state.closed).toBe(true);
      expect(rows(audit)).toEqual([[200, 10]]);
    });

    it('tells of every piece it read, and of none that crossed the ceiling', async () => {
      const { transport } = scripted({
        'https://gw.example/abc': { body: pieces([4, 4, 4]).body },
      });
      const egress = wrapFetchOutbound(transport, [], { limits: { maxFetchBytes: 10 } });
      const heard: unknown[] = [];
      await expect(
        egress('https://gw.example/abc', { ...GET, onPiece: (read) => heard.push(read) }, whole),
      ).rejects.toMatchObject({ code: 'OUTBOUND_BODY_TOO_LARGE' });
      expect(heard).toEqual([{ received: 4 }, { received: 8 }]);
    });

    it('reads nothing of a body that announces more than the ceiling', async () => {
      const { body, state } = pieces([4, 4, 4]);
      const { transport } = scripted({ 'https://gw.example/abc': { body, contentLength: 12 } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, { limits: { maxFetchBytes: 10 } });
      await expect(egress('https://gw.example/abc', GET, whole)).rejects.toMatchObject({
        code: 'OUTBOUND_BODY_TOO_LARGE',
      });
      expect(state).toEqual({ handedOut: 0, closed: true });
      expect(rows(audit)).toEqual([[null, 0]]);
    });

    it('reads what is left of the bytes of the run, whatever the answer announces', async () => {
      const { transport } = scripted({
        'https://gw.example/abc': { body: pieces([4, 4, 4]).body, contentLength: 12 },
      });
      const egress = wrapFetchOutbound(transport, [], { limits: { maxTotalFetchBytes: 10 } });
      const heard: unknown[] = [];
      await expect(
        egress('https://gw.example/abc', { ...GET, onPiece: (read) => heard.push(read) }, whole),
      ).rejects.toMatchObject({ limit: 'maxTotalFetchBytes' });
      expect(heard).toEqual([
        { received: 4, total: 12 },
        { received: 8, total: 12 },
      ]);
    });

    it('counts one byte beyond the ceiling, however large the piece that crosses it', async () => {
      for (const sizes of [[1000], [11, 989], [10, 1, 989]]) {
        const { transport } = scripted({
          'https://gw.example/abc': { body: pieces(sizes).body },
          'https://gw.example/def': { body: pieces([9]).body },
        });
        const audit: HttpCallRecord[] = [];
        // What the first answer left of the budget is the same each time.
        const egress = wrapFetchOutbound(transport, audit, {
          limits: { maxFetchBytes: 10, maxTotalFetchBytes: 20 },
        });
        await expect(egress('https://gw.example/abc', GET, whole)).rejects.toMatchObject({
          code: 'OUTBOUND_BODY_TOO_LARGE',
        });
        await egress('https://gw.example/def', GET, whole);
        expect(audit.map((row) => row.bytes)).toEqual([11, 9]);
      }
    });

    it('fails the call with what a listener to its pieces throws, and closes the body', async () => {
      const full = new Error('the progress bar broke');
      const { body, state } = pieces([4, 4]);
      const { transport } = scripted({ 'https://gw.example/abc': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      const onPiece = (): void => {
        throw full;
      };
      await expect(egress('https://gw.example/abc', { ...GET, onPiece }, whole)).rejects.toBe(full);
      expect(state).toEqual({ handedOut: 1, closed: true });
      expect(rows(audit)).toEqual([[null, 4]]);
    });

    it('leaves a body that was read to its end alone', async () => {
      const { body, state } = pieces([10]);
      const { transport, sent } = scripted({ 'https://gw.example/abc': { body } });
      await wrapFetchOutbound(transport, [])('https://gw.example/abc', GET, whole);
      expect(state.closed).toBe(false);
      expect(sent[0]!.opts.signal.aborted).toBe(false);
    });
  });

  describe('redirects', () => {
    it('follows an Arweave gateway to its sandbox subdomain, one row per request', async () => {
      const first = pieces([50]);
      const { transport, sent } = scripted({
        'https://gw.example/abc': {
          status: 302,
          location: 'https://sandbox.gw.example/abc',
          body: first.body,
        },
        'https://sandbox.gw.example/abc': { body: new Uint8Array(3) },
      });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      const bytes = await egress(
        'https://gw.example/abc',
        { ...GET, headers: { authorization: 'secret' } },
        whole,
      );
      expect(bytes.byteLength).toBe(3);
      expect(audit.map((row) => [row.url, row.status, row.bytes])).toEqual([
        ['https://gw.example/abc', 302, 0],
        ['https://sandbox.gw.example/abc', 200, 3],
      ]);
      // The body of the redirect itself is not read, and is closed.
      expect(first.state).toEqual({ handedOut: 0, closed: true });
      // Headers stay with the host they were meant for.
      expect(sent[0]!.opts.headers).toEqual({ authorization: 'secret' });
      expect(sent[1]!.opts.headers).toBeUndefined();
    });

    it('asks every hop for the same range', async () => {
      const { transport, sent } = scripted({
        'https://gw.example/abc': { status: 302, location: 'https://sandbox.gw.example/abc' },
        'https://sandbox.gw.example/abc': {
          status: 206,
          contentRange: 'bytes 5-7/8',
          body: new Uint8Array(3),
        },
      });
      const egress = wrapFetchOutbound(transport, []);
      const seen = await egress(
        'https://gw.example/abc',
        { ...GET, headers: { authorization: 'secret' }, rangeFrom: 5 },
        async (answer) => [answer.status, (await collectBody(answer.body)).byteLength],
      );
      expect(seen).toEqual([206, 3]);
      // The range says which bytes are wanted, so it travels where the other
      // headers do not.
      expect(sent.map(({ opts }) => opts.headers)).toEqual([
        { authorization: 'secret', range: 'bytes=5-' },
        { range: 'bytes=5-' },
      ]);
    });

    it('refuses a redirect to another host and records the hop it did not make', async () => {
      const { transport, sent } = scripted({
        'https://gw.example/abc': { status: 302, location: 'https://evil.example/abc' },
      });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit);
      await expect(egress('https://gw.example/abc', GET, whole)).rejects.toMatchObject({
        code: 'OUTBOUND_REDIRECT_REFUSED',
      });
      expect(sent).toHaveLength(1);
      expect(audit.map((row) => [row.url, row.status])).toEqual([
        ['https://gw.example/abc', 302],
        ['https://evil.example/abc', null],
      ]);
    });

    it('follows five redirects and refuses the sixth', async () => {
      const answers: Record<string, Partial<FetchOutboundResult>> = {};
      for (let hop = 0; hop < 7; hop++) {
        answers[`https://gw.example/${hop}`] = {
          status: 302,
          location: `https://gw.example/${hop + 1}`,
        };
      }
      const { transport, sent } = scripted(answers);
      const egress = wrapFetchOutbound(transport, []);
      await expect(egress('https://gw.example/0', GET, whole)).rejects.toMatchObject({
        code: 'OUTBOUND_REDIRECT_REFUSED',
      });
      expect(sent.map((s) => s.url)).toEqual(
        [0, 1, 2, 3, 4, 5].map((n) => `https://gw.example/${n}`),
      );
    });

    it.each(['ipfs', 'cardano'] as const)(
      'hands a redirect to a %s call back as its answer',
      async (purpose) => {
        const { transport, sent } = scripted({
          'https://gw.example/abc': { status: 302, location: 'https://gw.example/other' },
        });
        const egress = wrapFetchOutbound(transport, []);
        const status = await egress('https://gw.example/abc', { method: 'GET', purpose }, statusOf);
        expect(status).toBe(302);
        expect(sent).toHaveLength(1);
      },
    );
  });

  describe('limits of the run', () => {
    it('stops content requests at maxFetchAttempts, redirect hops included', async () => {
      const { transport, sent } = scripted({
        'https://gw.example/a': { status: 302, location: 'https://gw.example/b' },
        'https://gw.example/b': {},
        'https://gw.example/c': {},
        'https://koios.example/tip': {},
      });
      const egress = wrapFetchOutbound(transport, [], { limits: { maxFetchAttempts: 2 } });
      expect(egress.contentRequestsLeft()).toBe(2);
      await egress('https://gw.example/a', GET, whole);
      expect(egress.contentRequestsLeft()).toBe(0);
      await expect(egress('https://gw.example/c', GET, whole)).rejects.toMatchObject({
        code: 'RUN_LIMIT_REACHED',
        limit: 'maxFetchAttempts',
        value: 2,
      });
      expect(sent.map((s) => s.url)).toEqual(['https://gw.example/a', 'https://gw.example/b']);
      // An explorer call is not a content request.
      await expect(
        egress('https://koios.example/tip', { method: 'GET', purpose: 'cardano' }, statusOf),
      ).resolves.toBe(200);
      expect(egress.contentRequestsLeft()).toBe(0);
    });

    it('counts no content requests when their limit is switched off', async () => {
      const { transport } = scripted({ 'https://gw.example/a': {} });
      const egress = wrapFetchOutbound(transport, [], { limits: { maxFetchAttempts: null } });
      await egress('https://gw.example/a', GET, whole);
      expect(egress.contentRequestsLeft()).toBeNull();
    });

    it('lets a fetch read no more than what is left of maxTotalFetchBytes', async () => {
      const second = pieces([30, 11, 500]);
      const { transport, sent } = scripted({
        'https://gw.example/a': { body: new Uint8Array(60) },
        'https://gw.example/b': { body: second.body },
        'https://gw.example/c': {},
      });
      const egress = wrapFetchOutbound(transport, [], {
        limits: { maxFetchBytes: 80, maxTotalFetchBytes: 100 },
      });
      await egress('https://gw.example/a', GET, whole);
      await expect(egress('https://gw.example/b', GET, whole)).rejects.toMatchObject({
        code: 'RUN_LIMIT_REACHED',
        limit: 'maxTotalFetchBytes',
      });
      // 40 were left: reading stopped with the piece that crossed them.
      expect(second.state).toEqual({ handedOut: 2, closed: true });
      // The budget is spent: the next request is not sent at all.
      await expect(egress('https://gw.example/c', GET, whole)).rejects.toMatchObject({
        limit: 'maxTotalFetchBytes',
      });
      expect(sent).toHaveLength(2);
    });

    it('counts what a failed fetch had read', async () => {
      const sent: string[] = [];
      const transport: FetchOutbound = async (url) => {
        sent.push(url);
        return { status: 200, body: pieces([30], new Error('the connection was reset')).body };
      };
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, {
        limits: { maxFetchBytes: 80, maxTotalFetchBytes: 90 },
      });
      for (const name of ['a', 'b', 'c']) {
        await expect(egress(`https://gw.example/${name}`, GET, whole)).rejects.toThrow('reset');
      }
      // Three failures of 30 bytes each have used up the 90.
      await expect(egress('https://gw.example/d', GET, whole)).rejects.toMatchObject({
        code: 'RUN_LIMIT_REACHED',
        limit: 'maxTotalFetchBytes',
      });
      expect(sent).toHaveLength(3);
      expect(rows(audit)).toEqual([
        [null, 30],
        [null, 30],
        [null, 30],
        [null, 0],
      ]);
    });

    it('counts a request that got no answer as an attempt and no bytes', async () => {
      const transport: FetchOutbound = async () => {
        throw new Error('nobody listens');
      };
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, {
        limits: { maxFetchBytes: 10, maxTotalFetchBytes: 10, maxFetchAttempts: 2 },
      });
      for (const name of ['a', 'b']) {
        await expect(egress(`https://gw.example/${name}`, GET, whole)).rejects.toThrow('nobody');
      }
      await expect(egress('https://gw.example/c', GET, whole)).rejects.toMatchObject({
        limit: 'maxFetchAttempts',
      });
      expect(rows(audit)).toEqual([
        [null, 0],
        [null, 0],
        [null, 0],
      ]);
    });

    it('does not count the bytes of an explorer answer against the content bytes', async () => {
      const transport: FetchOutbound = async () => ({ status: 200, body: new Uint8Array(10) });
      const egress = wrapFetchOutbound(transport, [], {
        limits: { maxFetchBytes: 10, maxTotalFetchBytes: 10 },
      });
      const tip = { method: 'GET', purpose: 'cardano' } as const;
      await expect(egress('https://koios.example/tip', tip, whole)).resolves.toHaveLength(10);
      await expect(egress('https://gw.example/a', GET, whole)).resolves.toHaveLength(10);
    });

    it('says whether the run may go on', async () => {
      const stop = new AbortController();
      const reason = new Error('closed');
      const open = wrapFetchOutbound(never, [], { signal: stop.signal });
      expect(() => open.checkRun()).not.toThrow();
      stop.abort(reason);
      expect(() => open.checkRun()).toThrow(reason);

      const timed = wrapFetchOutbound(never, [], { limits: { runTimeoutMs: 20 } });
      expect(() => timed.checkRun()).not.toThrow();
      await new Promise((resolve) => setTimeout(resolve, 40));
      expect(() => timed.checkRun()).toThrow(
        expect.objectContaining({ code: 'RUN_LIMIT_REACHED', limit: 'runTimeoutMs' }),
      );
    });

    it('ends a call when the time of the run is up, even if the transport never settles', async () => {
      const egress = wrapFetchOutbound(never, [], { limits: { runTimeoutMs: 40 } });
      const startedAt = Date.now();
      await expect(egress('https://gw.example/a', GET, whole)).rejects.toMatchObject({
        code: 'RUN_LIMIT_REACHED',
        limit: 'runTimeoutMs',
      });
      expect(Date.now() - startedAt).toBeLessThan(1000);
    });

    it('ends a body that never finishes when the time of the run is up', async () => {
      const { body, state } = pieces([5], 'silence');
      const { transport } = scripted({ 'https://gw.example/a': { body } });
      const audit: HttpCallRecord[] = [];
      const egress = wrapFetchOutbound(transport, audit, { limits: { runTimeoutMs: 40 } });
      await expect(egress('https://gw.example/a', GET, whole)).rejects.toMatchObject({
        limit: 'runTimeoutMs',
      });
      expect(state.closed).toBe(true);
      expect(rows(audit)).toEqual([[null, 5]]);
    });

    it('gives up on a transport that does not answer within connectTimeoutMs + idleTimeoutMs', async () => {
      const egress = wrapFetchOutbound(never, [], {
        limits: { connectTimeoutMs: 20, idleTimeoutMs: 30 },
      });
      const startedAt = Date.now();
      await expect(egress('https://gw.example/a', GET, whole)).rejects.toMatchObject({
        code: 'OUTBOUND_TIMEOUT',
        limit: 'connectTimeoutMs',
      });
      expect(Date.now() - startedAt).toBeGreaterThanOrEqual(45);
    });

    it('ends an explorer call after explorerTimeoutMs and leaves a content call alone', async () => {
      const egress = wrapFetchOutbound(never, [], {
        limits: { explorerTimeoutMs: 30, runTimeoutMs: 120 },
      });
      await expect(
        egress('https://koios.example/tip', { method: 'GET', purpose: 'cardano' }, whole),
      ).rejects.toMatchObject({ code: 'OUTBOUND_TIMEOUT', limit: 'explorerTimeoutMs' });
      await expect(egress('https://gw.example/a', GET, whole)).rejects.toMatchObject({
        limit: 'runTimeoutMs',
      });
    });

    it('lets one call have a lower ceiling than the run allows a fetch', async () => {
      const { transport } = scripted({
        'https://koios.example/tip': { body: pieces([4096, 1]).body },
      });
      const egress = wrapFetchOutbound(transport, []);
      await expect(
        egress(
          'https://koios.example/tip',
          { method: 'GET', purpose: 'cardano', maxBytes: 4096 },
          whole,
        ),
      ).rejects.toMatchObject({ code: 'OUTBOUND_BODY_TOO_LARGE', limitBytes: 4096 });
    });
  });

  describe('when the caller aborts', () => {
    it('rejects with the reason of the signal, and so does every later call', async () => {
      const controller = new AbortController();
      const reason = new Error('enough');
      const egress = wrapFetchOutbound(never, [], { signal: controller.signal });
      const pending = egress('https://gw.example/a', GET, whole);
      controller.abort(reason);
      await expect(pending).rejects.toBe(reason);
      await expect(egress('https://gw.example/b', GET, whole)).rejects.toBe(reason);
    });

    it('closes the body it was reading', async () => {
      const controller = new AbortController();
      const reason = new Error('enough');
      const { body, state } = pieces([5], 'silence');
      const { transport, sent } = scripted({ 'https://gw.example/a': { body } });
      const egress = wrapFetchOutbound(transport, [], { signal: controller.signal });
      const pending = egress('https://gw.example/a', GET, whole);
      setTimeout(() => controller.abort(reason), 20);
      await expect(pending).rejects.toBe(reason);
      expect(state.closed).toBe(true);
      expect(sent[0]!.opts.signal.aborted).toBe(true);
    });

    it('closes the body of an answer that arrives after the call was given up on', async () => {
      const controller = new AbortController();
      const { body, state } = pieces([5]);
      let answer!: (result: FetchOutboundResult) => void;
      const transport: FetchOutbound = () =>
        new Promise<FetchOutboundResult>((resolve) => {
          answer = resolve;
        });
      const egress = wrapFetchOutbound(transport, [], { signal: controller.signal });
      const pending = egress('https://gw.example/a', GET, whole);
      controller.abort(new Error('enough'));
      await expect(pending).rejects.toThrow('enough');
      answer({ status: 200, body });
      await expect.poll(() => state.closed).toBe(true);
    });
  });
});
