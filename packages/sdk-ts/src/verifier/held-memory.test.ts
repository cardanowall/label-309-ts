// What a run keeps of content it has read: nothing. Every piece of a body is
// newly allocated here, so a piece that anything still refers to stays in
// memory, and after a collection the memory tells how many do.
//
// The memory is sampled while the body is read. What is on its way at one
// moment comes and goes, what is kept only grows: so the least sample of the
// second half of the body, less the least of the first half, is what was kept
// of the 128 MiB read between them.

import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';

import { afterEach, describe, expect, it } from 'vitest';

import { wrapFetchOutbound } from '../fetch/egress';
import { startServer, type LocalServer } from '../../tests/_support/local-server';
import { AR_TXID, carry } from '../../tests/_support/records';
import { verifyResolved } from './verify';

// The collector can be called once the engine is told to expose it.
setFlagsFromString('--expose-gc');
const collect = runInNewContext('gc') as () => void;

const MIB = 1024 * 1024;
const PIECE_BYTES = 64 * 1024;
const PIECES = (256 * MIB) / PIECE_BYTES;
// Far below the 256 MiB of the body.
const KEPT_AT_MOST = 32 * MIB;

const macrotask = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

function heldBuffers(): number {
  collect();
  return process.memoryUsage().arrayBuffers;
}

function kept(samples: ReadonlyArray<number>): number {
  const half = samples.length / 2;
  return Math.min(...samples.slice(half)) - Math.min(...samples.slice(0, half));
}

let server: LocalServer | undefined;
afterEach(async () => {
  await server?.close();
  server = undefined;
});

describe('a body of 256 MiB that arrives in pieces', { timeout: 120_000 }, () => {
  it('is not held by the egress that reads and counts it', async () => {
    const first: Array<WeakRef<Uint8Array>> = [];
    const egress = wrapFetchOutbound(
      async () => ({
        status: 200,
        body: (async function* () {
          for (let i = 0; i < PIECES; i++) {
            const piece = new Uint8Array(PIECE_BYTES).fill(i);
            if (i < 64) first.push(new WeakRef(piece));
            yield piece;
            // Lets the collector see a piece as gone once it was read.
            if (i % 32 === 0) await macrotask();
          }
        })(),
      }),
      [],
      { limits: { maxFetchBytes: 512 * MIB } },
    );

    const held: number[] = [];
    let firstPiecesAlive = -1;
    const bytes = await egress(
      'https://gateway.example/content',
      { method: 'GET', purpose: 'arweave' },
      async (answer) => {
        let read = 0;
        let pieces = 0;
        for await (const piece of answer.body) {
          read += piece.byteLength;
          pieces += 1;
          if (pieces % 512 === 0) {
            await macrotask();
            held.push(heldBuffers());
            if (firstPiecesAlive < 0) {
              firstPiecesAlive = first.filter((ref) => ref.deref() !== undefined).length;
            }
          }
        }
        return read;
      },
    );
    expect(bytes).toBe(256 * MIB);
    expect(firstPiecesAlive).toBe(0);
    expect(held.length).toBe(PIECES / 512);
    expect(kept(held)).toBeLessThan(KEPT_AT_MOST);
  });

  it('is not held on its way from a server through the default transport into the digests', async () => {
    const hash = createHash('sha256');
    const piece = Buffer.alloc(PIECE_BYTES, 0x61);
    for (let i = 0; i < PIECES; i++) hash.update(piece);
    const record = carry({
      items: [{ hashes: { 'sha2-256': hash.digest() }, uris: [`ar://${AR_TXID}`] }],
    });

    // The server writes as fast as the client reads and no faster, so what
    // it has not sent yet does not pile up in this process either.
    server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      Readable.from(
        (function* () {
          for (let i = 0; i < PIECES; i++) yield Buffer.alloc(PIECE_BYTES, 0x61);
        })(),
      ).pipe(res);
    });

    const held: number[] = [];
    let nextSample = 32 * MIB;
    const report = await verifyResolved({
      txHash: record.txHash,
      metadataCbor: record.metadataCbor,
      confirmationDepth: 50,
      blockTime: 1700000000,
      arweaveGatewayChain: [server.url],
      limits: { maxFetchBytes: 512 * MIB, maxTotalFetchBytes: null },
      onProgress: ({ received }) => {
        if (received < nextSample) return;
        nextSample += 32 * MIB;
        held.push(heldBuffers());
      },
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'checked' }]);
    expect(report.auditTrail.map((call) => [call.status, call.bytes])).toEqual([[200, 256 * MIB]]);
    expect(held.length).toBe(8);
    expect(kept(held)).toBeLessThan(KEPT_AT_MOST);
  });
});
