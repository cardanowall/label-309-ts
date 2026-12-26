// downloadContent beyond the shared vectors: what only this language can
// show (the arguments it refuses, a body that goes silent, a callback that
// throws) and one download over a real connection into a real file.

import fs from 'node:fs/promises';
import os from 'node:os';
import nodePath from 'node:path';

import { blake2b256, sha256 } from '@cardanowall/crypto-core/hash';
import { afterAll, describe, expect, it } from 'vitest';

import { memoryTarget } from '../../tests/_support/download';
import { startServer, type LocalServer } from '../../tests/_support/local-server';
import { AR_TXID, utf8 } from '../../tests/_support/records';
import type { FetchOutbound, FetchOutboundResult } from '../fetch/transport';
import { downloadContent, type DownloadContentOptions, type DownloadTarget } from './download';
import { ARWEAVE_GATEWAY_DEFAULTS, VerifierInputError } from './input';

const CONTENT = utf8('alpha beta gamma delta');
const GATEWAY = 'https://gw.example';
const URI = `ar://${AR_TXID}`;
const hashesOf = (bytes: Uint8Array): Record<string, Uint8Array> => ({
  'sha2-256': sha256(bytes),
  'blake2b-256': blake2b256(bytes),
});

type Answer = (range: string | undefined) => FetchOutboundResult | Promise<FetchOutboundResult>;

// A gateway whose answers are given one per request, in order.
function gateway(...answers: Answer[]): { transport: FetchOutbound; asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    transport: async (url, opts) => {
      const range = opts.headers?.['range'];
      const answer = answers[asked.length];
      asked.push(range === undefined ? url : `${url} ${range}`);
      if (answer === undefined) throw new Error('no connection');
      return answer(range);
    },
  };
}

const whole: Answer = () => ({ status: 200, body: CONTENT });

function call(
  transport: FetchOutbound,
  options: Partial<DownloadContentOptions> = {},
): Promise<Awaited<ReturnType<typeof downloadContent>>> {
  return downloadContent({
    uris: [URI],
    arweaveGatewayChain: [GATEWAY],
    expected: { hashes: hashesOf(CONTENT) },
    target: memoryTarget(),
    fetchOutbound: transport,
    ...options,
  });
}

describe('downloadContent: arguments', () => {
  const target = memoryTarget();
  const cases: Array<[string, Partial<Record<keyof DownloadContentOptions, unknown>>]> = [
    ['uris', { uris: 'ar://x' }],
    ['uris', { uris: [URI, 7] }],
    ['expected', { expected: undefined }],
    ['expected', { expected: {} }],
    ['expected', { expected: { hashes: hashesOf(CONTENT), judge: () => true } }],
    ['expected.judge', { expected: { judge: 'yes' } }],
    ['expected.hashes', { expected: { hashes: 'abc' } }],
    ['expected.hashes.blake2b-256', { expected: { hashes: { 'blake2b-256': 'ab'.repeat(32) } } }],
    ['target.write', { target: {} }],
    ['target.read', { target: { write: target.write, truncate: target.truncate } }],
    ['resumeFrom', { resumeFrom: -1 }],
    ['resumeFrom', { resumeFrom: 1.5 }],
    ['resumeFrom', { resumeFrom: 11, limits: { maxFetchBytes: 10 } }],
    ['arweaveGatewayChain[0]', { arweaveGatewayChain: ['gw.example'] }],
    ['ipfsGatewayChain', { ipfsGatewayChain: 'https://ipfs.example' }],
    ['denyHosts', { denyHosts: 'localhost' }],
    ['limits.maxFetchBytes', { limits: { maxFetchBytes: 0 } }],
    ['onProgress', { onProgress: 'log' }],
    ['signal', { signal: {} }],
    ['fetchOutbound', { fetchOutbound: 'fetch' }],
  ];

  it.each(cases)('refuses %s before anything else happens', async (field, wrong) => {
    const { transport, asked } = gateway(whole);
    const held = memoryTarget(utf8('what the target held'));
    const thrown: unknown = await call(transport, {
      target: held,
      ...(wrong as Partial<DownloadContentOptions>),
    }).catch((e: unknown) => e);
    expect(thrown).toBeInstanceOf(VerifierInputError);
    expect((thrown as VerifierInputError).field).toBe(field);
    expect(asked).toEqual([]);
    expect(held.bytes()).toEqual(utf8('what the target held'));
  });

  it('asks the gateways the verifier asks when none are named', async () => {
    const { transport, asked } = gateway(whole);
    const result = await downloadContent({
      uris: [URI],
      expected: { hashes: hashesOf(CONTENT) },
      target: memoryTarget(),
      fetchOutbound: transport,
    });
    expect(result.outcome).toBe('complete');
    expect(asked).toEqual([`${ARWEAVE_GATEWAY_DEFAULTS[0]}/${AR_TXID}`]);
  });
});

describe('downloadContent: the parts of the caller', () => {
  it('continues a body that goes silent as one that broke off', async () => {
    const silence: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator]: () => {
        let handedOut = false;
        return {
          next: () => {
            if (handedOut) return new Promise<IteratorResult<Uint8Array>>(() => undefined);
            handedOut = true;
            return Promise.resolve({ done: false, value: CONTENT.subarray(0, 6) });
          },
          return: () => Promise.resolve({ done: true, value: undefined }),
        };
      },
    };
    const { transport, asked } = gateway(
      () => ({ status: 200, body: silence }),
      () => ({ status: 206, contentRange: 'bytes 6-21/22', body: CONTENT.subarray(6) }),
    );
    const target = memoryTarget();
    const result = await call(transport, { target, limits: { idleTimeoutMs: 40 } });
    expect(result.outcome).toBe('complete');
    expect(asked).toEqual([`${GATEWAY}/${AR_TXID}`, `${GATEWAY}/${AR_TXID} bytes=6-`]);
    expect(target.bytes()).toEqual(CONTENT);
  });

  it('ends with what the progress callback throws, and asks nothing further', async () => {
    const { transport, asked } = gateway(() => ({
      status: 200,
      body: (async function* () {
        yield CONTENT.subarray(0, 6);
        yield CONTENT.subarray(6, 11);
        yield CONTENT.subarray(11);
      })(),
    }));
    const target = memoryTarget();
    const broken = new Error('the progress bar is gone');
    let calls = 0;
    const thrown: unknown = await call(transport, {
      target,
      arweaveGatewayChain: [GATEWAY, 'https://other.example'],
      onProgress: () => {
        calls += 1;
        if (calls === 2) throw broken;
      },
    }).catch((e: unknown) => e);
    expect(thrown).toBe(broken);
    expect(asked).toHaveLength(1);
    // The piece the callback was told about is in the target.
    expect(target.bytes()).toEqual(CONTENT.subarray(0, 11));
  });

  it('does not call the progress callback after it returned', async () => {
    const { transport } = gateway(whole);
    let calls = 0;
    await call(transport, { onProgress: () => (calls += 1) });
    const atReturn = calls;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(atReturn).toBe(1);
    expect(calls).toBe(atReturn);
  });

  it('refuses a judge that answers neither yes nor no', async () => {
    const { transport } = gateway(whole);
    const thrown: unknown = await call(transport, {
      expected: { judge: (() => 'fine') as unknown as () => boolean },
    }).catch((e: unknown) => e);
    expect(thrown).toBeInstanceOf(VerifierInputError);
    expect((thrown as VerifierInputError).field).toBe('expected.judge');
  });

  it('hands the judge the content in pieces it can read once, with its length', async () => {
    const { transport } = gateway(whole);
    const seen: Array<[number, number]> = [];
    const result = await call(transport, {
      expected: {
        judge: async (content, length) => {
          let read = 0;
          for await (const piece of content) read += piece.byteLength;
          seen.push([read, length]);
          return true;
        },
      },
    });
    expect(result.outcome).toBe('complete');
    expect(seen).toEqual([[22, 22]]);
  });

  it('reports a target that does not hand back what was written to it', async () => {
    const { transport } = gateway(whole);
    const forgetful: DownloadTarget = { ...memoryTarget(), read: () => new Uint8Array(0) };
    const thrown: unknown = await call(transport, {
      target: forgetful,
      expected: {
        judge: async (content) => {
          for await (const _piece of content) void _piece;
          return true;
        },
      },
    }).catch((e: unknown) => e);
    expect(thrown).toBeInstanceOf(VerifierInputError);
    expect((thrown as VerifierInputError).field).toBe('target');
  });

  it('has no outcome when it is cancelled while the judge decides', async () => {
    const { transport } = gateway(whole);
    const cancel = new AbortController();
    const reason = new Error('the caller left');
    const thrown: unknown = await call(transport, {
      signal: cancel.signal,
      expected: {
        judge: () => {
          cancel.abort(reason);
          return true;
        },
      },
    }).catch((e: unknown) => e);
    expect(thrown).toBe(reason);
  });

  it('ends with the reason of the signal when that made the judge fail', async () => {
    const { transport } = gateway(whole);
    const cancel = new AbortController();
    const reason = new Error('the caller left');
    const thrown: unknown = await call(transport, {
      signal: cancel.signal,
      expected: {
        judge: async () => {
          cancel.abort(reason);
          throw new Error('the judge was interrupted');
        },
      },
    }).catch((e: unknown) => e);
    expect(thrown).toBe(reason);
  });

  it('records every request, also the one it refused to make', async () => {
    const { transport } = gateway(
      () => ({
        status: 200,
        body: (async function* () {
          yield CONTENT.subarray(0, 6);
          throw new Error('the connection was lost');
        })(),
      }),
      () => ({ status: 206, contentRange: 'bytes 6-21/22', body: CONTENT.subarray(6) }),
    );
    const result = await call(transport, {
      arweaveGatewayChain: ['https://denied.example', GATEWAY],
      denyHosts: ['denied.example'],
    });
    expect(result.outcome).toBe('complete');
    expect(result.auditTrail.map((row) => [row.url, row.status, row.bytes, row.purpose])).toEqual([
      [`https://denied.example/${AR_TXID}`, null, 0, 'arweave'],
      [`${GATEWAY}/${AR_TXID}`, null, 6, 'arweave'],
      [`${GATEWAY}/${AR_TXID}`, 206, 16, 'arweave'],
    ]);
  });
});

describe('downloadContent: a real connection and a real file', () => {
  // 300 000 bytes with no period a wrong offset could hide in.
  const content = new Uint8Array(300_000);
  for (let i = 0; i < content.length; i++) content[i] = (i * 31 + (i >> 8)) & 0xff;

  const servers: LocalServer[] = [];
  const scratch: string[] = [];
  afterAll(async () => {
    await Promise.all(servers.map((server) => server.close()));
    await Promise.all(scratch.map((dir) => fs.rm(dir, { recursive: true, force: true })));
  });

  async function fileTarget(): Promise<{
    target: DownloadTarget;
    path: string;
    close: () => Promise<void>;
  }> {
    const dir = await fs.mkdtemp(nodePath.join(os.tmpdir(), 'download-content-'));
    scratch.push(dir);
    const path = nodePath.join(dir, 'content.bin');
    const file = await fs.open(path, 'w+');
    return {
      path,
      close: () => file.close(),
      target: {
        write: async (piece, position) => {
          await file.write(piece, 0, piece.byteLength, position);
        },
        truncate: (length) => file.truncate(length),
        read: async (position, length) => {
          const { bytesRead, buffer } = await file.read(
            new Uint8Array(length),
            0,
            length,
            position,
          );
          return buffer.subarray(0, bytesRead);
        },
      },
    };
  }

  // A gateway that drops the connection in the middle of its first answer
  // and serves ranges afterwards, unless `rangesFail` says otherwise.
  async function flakyGateway(state: { rangesFail: boolean }): Promise<{
    server: LocalServer;
    ranges: Array<{ range: string | undefined; encoding: string | undefined }>;
  }> {
    const ranges: Array<{ range: string | undefined; encoding: string | undefined }> = [];
    const server = await startServer((req, res) => {
      const range = req.headers.range;
      ranges.push({ range, encoding: req.headers['accept-encoding'] as string | undefined });
      const from = range === undefined ? null : Number(/^bytes=([0-9]+)-$/.exec(range)?.[1]);
      if (from === null) {
        res.writeHead(200, { 'content-length': String(content.length) });
        // The pause lets the bytes reach the client before the connection goes.
        res.write(content.subarray(0, 100_000), () => setTimeout(() => res.destroy(), 30));
        return;
      }
      if (state.rangesFail) {
        res.writeHead(503).end();
        return;
      }
      res.writeHead(206, {
        'content-range': `bytes ${from}-${content.length - 1}/${content.length}`,
        'content-length': String(content.length - from),
      });
      res.end(content.subarray(from));
    });
    servers.push(server);
    return { server, ranges };
  }

  it('continues a dropped connection with a range request and writes the file once, in order', async () => {
    const { server, ranges } = await flakyGateway({ rangesFail: false });
    const { target, path, close } = await fileTarget();
    const result = await downloadContent({
      uris: [URI],
      arweaveGatewayChain: [server.url],
      expected: { hashes: hashesOf(content) },
      target,
    });
    await close();

    expect(result.outcome).toBe('complete');
    expect(result.received).toBe(content.length);
    expect(new Uint8Array(await fs.readFile(path))).toEqual(content);
    expect(ranges).toHaveLength(2);
    const resumedAt = Number(/^bytes=([0-9]+)-$/.exec(ranges[1]!.range ?? '')?.[1]);
    expect(resumedAt).toBeGreaterThan(0);
    expect(resumedAt).toBeLessThanOrEqual(100_000);
    expect(ranges[1]!.encoding).toBe('identity');
  });

  it('goes on in a later call from the bytes an earlier one left in the file', async () => {
    const state = { rangesFail: true };
    const { server, ranges } = await flakyGateway(state);
    const { target, path, close } = await fileTarget();
    const options: DownloadContentOptions = {
      uris: [URI],
      arweaveGatewayChain: [server.url],
      expected: { hashes: hashesOf(content) },
      target,
    };

    const first = await downloadContent(options);
    expect(first.outcome).toBe('unavailable');
    expect(first.received).toBeGreaterThan(0);
    expect((await fs.stat(path)).size).toBe(first.received);

    state.rangesFail = false;
    const second = await downloadContent({ ...options, resumeFrom: first.received });
    await close();
    expect(second.outcome).toBe('complete');
    expect(new Uint8Array(await fs.readFile(path))).toEqual(content);
    // The later call asked for the rest only.
    expect(ranges.at(-1)!.range).toBe(`bytes=${first.received}-`);
  });
});
