// Every run ends within its limits, whatever the servers do. These tests use
// the platform transport against a local server that never answers, answers
// a byte at a time, or never finishes a body; and one that is slow but
// steady, which must succeed.

import { afterEach, describe, expect, it, vi } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';

import { passphraseSealedPoeSeal } from '@cardanowall/crypto-core/sealed-poe';

import {
  breakOffAfter,
  drip,
  endlessBytes,
  silent,
  startServer,
  type LocalServer,
} from '../../tests/_support/local-server';
import { ARWEAVE, AR_TXID, carry, hex, rawCid, utf8 } from '../../tests/_support/records';
import { resolveCardanoTx } from './resolve';
import { verifyResolved, verifyTx } from './verify';

const servers: LocalServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});
async function listen(handler: Parameters<typeof startServer>[0]): Promise<LocalServer> {
  const server = await startServer(handler);
  servers.push(server);
  return server;
}
const serve = async (handler: Parameters<typeof startServer>[0]): Promise<string> =>
  (await listen(handler)).url;

// Generous enough for a loaded machine, and far below the time a run without
// limits would take: forever.
const SOON_MS = 4000;
async function within<T>(run: Promise<T>): Promise<T> {
  const started = Date.now();
  const result = await run;
  expect(Date.now() - started).toBeLessThan(SOON_MS);
  return result;
}

const carried = carry({
  items: [{ hashes: { 'sha2-256': sha256(new Uint8Array(0)) }, uris: [`ar://${AR_TXID}`] }],
});
const stated = {
  txHash: carried.txHash,
  metadataCbor: carried.metadataCbor,
  confirmationDepth: 50,
  blockTime: 1700000000,
};

describe('an explorer that misbehaves', () => {
  it('never answers: the run ends unverifiable at the explorer limit', async () => {
    const explorer = await serve(silent);
    const report = await within(
      verifyTx({
        txHash: carried.txHash,
        cardanoGatewayChain: [explorer],
        limits: { explorerTimeoutMs: 150 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual(['PROVIDER_UNAVAILABLE']);
    expect(report.auditTrail).toMatchObject([{ status: null, purpose: 'cardano' }]);
  });

  it('answers a byte at a time: each byte is in time, the answer is not', async () => {
    const explorer = await serve(drip({ pieces: 10_000, pieceBytes: 1, everyMs: 20 }));
    const report = await within(
      verifyTx({
        txHash: carried.txHash,
        cardanoGatewayChain: [explorer],
        limits: { explorerTimeoutMs: 200, idleTimeoutMs: 100 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual(['PROVIDER_UNAVAILABLE']);
  });

  it('a second explorer is asked after the first ran out of time', async () => {
    const stuck = await serve(silent);
    const good = await serve((request, response) => {
      const body =
        request.url === '/tx_cbor'
          ? [{ tx_hash: carried.txHash, cbor: hex(carried.txCbor) }]
          : request.url === '/tip'
            ? [{ block_height: 50 }]
            : [
                {
                  tx_hash: carried.txHash,
                  tx_timestamp: 1700000000,
                  absolute_slot: 99,
                  block_height: 1,
                },
              ];
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify(body));
    });
    const outcome = await within(
      resolveCardanoTx({
        txHash: carried.txHash,
        cardanoGatewayChain: [stuck, good],
        limits: { explorerTimeoutMs: 150 },
      }),
    );
    expect(outcome).toMatchObject({
      ok: true,
      resolved: { confirmationDepth: 50, sources: [{ url: good }] },
    });
  });

  it('the whole run has a deadline of its own, whatever the single limits allow', async () => {
    const explorers = await Promise.all([serve(silent), serve(silent), serve(silent)]);
    const report = await within(
      verifyTx({
        txHash: carried.txHash,
        cardanoGatewayChain: explorers,
        limits: { explorerTimeoutMs: 60_000, runTimeoutMs: 200 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual(['PROVIDER_UNAVAILABLE']);
    // The deadline ends the run: the explorers after the first are not asked.
    expect(report.auditTrail).toHaveLength(1);
  });
});

describe('a content gateway that misbehaves', () => {
  // The platform does not tell connecting from waiting for the first byte:
  // the two limits together bound the time until an answer begins.
  it('never answers: the source fails once the connect and idle limits have passed', async () => {
    const gateway = await serve(silent);
    const report = await within(
      verifyResolved({
        ...stated,
        arweaveGatewayChain: [gateway],
        limits: { connectTimeoutMs: 100, idleTimeoutMs: 100 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual([
      'CONTENT_UNAVAILABLE',
      'URI_FETCH_FAILED',
    ]);
  });

  it('stops in the middle of a body: the source fails at the idle limit', async () => {
    const gateway = await serve(drip({ pieces: 3, pieceBytes: 16, everyMs: 5, finish: false }));
    const report = await within(
      verifyResolved({
        ...stated,
        arweaveGatewayChain: [gateway],
        limits: { idleTimeoutMs: 150 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual([
      'CONTENT_UNAVAILABLE',
      'URI_FETCH_FAILED',
    ]);
  });

  it('never finishes a body: the run deadline ends the claim on the limit', async () => {
    const gateway = await serve(endlessBytes(10));
    const report = await within(
      verifyResolved({
        ...stated,
        arweaveGatewayChain: [gateway],
        limits: { runTimeoutMs: 250 },
      }),
    );
    expect(report.verdict).toBe('unverifiable');
    expect(report.issues.map((issue) => issue.code)).toEqual(['CONTENT_FETCH_LIMIT_EXCEEDED']);
  });

  it('a large download that is slow but steady succeeds, though it outlasts every single limit', async () => {
    const pieces = 40;
    const pieceBytes = 64 * 1024;
    const content = new Uint8Array(pieces * pieceBytes).fill(0x5a);
    const large = carry({
      items: [{ hashes: { 'sha2-256': sha256(content) }, uris: [`ar://${AR_TXID}`] }],
    });
    const gateway = await serve(drip({ pieces, pieceBytes, everyMs: 15, fill: 0x5a }));
    const started = Date.now();
    const report = await verifyResolved({
      txHash: large.txHash,
      metadataCbor: large.metadataCbor,
      confirmationDepth: 50,
      blockTime: 1700000000,
      arweaveGatewayChain: [gateway],
      limits: { connectTimeoutMs: 300, idleTimeoutMs: 300 },
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'checked' }]);
    // The download took longer than either limit: they bound silence, not length.
    expect(Date.now() - started).toBeGreaterThan(300);
  });
});

describe('a gateway that keeps breaking off', () => {
  it('has every broken download counted, until the byte limit of the run stops the run', async () => {
    const txid = (letter: string) => letter.repeat(43);
    const many = carry({
      items: [
        {
          hashes: { 'sha2-256': sha256(new Uint8Array(0)) },
          uris: ['C', 'D', 'E', 'F', 'G'].map((letter) => `ar://${txid(letter)}`),
        },
      ],
    });
    // Each answer announces 1500 bytes, sends 1000 and drops the connection.
    const gateway = await listen(breakOffAfter(1000, 1500));
    const report = await within(
      verifyResolved({
        txHash: many.txHash,
        metadataCbor: many.metadataCbor,
        confirmationDepth: 50,
        blockTime: 1700000000,
        arweaveGatewayChain: [gateway.url],
        limits: { maxFetchBytes: 2000, maxTotalFetchBytes: 2500 },
      }),
    );
    // Two downloads of 1000 bytes leave 500, which the third answer crosses
    // with its 501st byte.
    // Uncounted, all five addresses would have been asked.
    expect(gateway.requests).toHaveLength(3);
    expect(report.auditTrail.map((call) => [call.status, call.bytes])).toEqual([
      [null, 1000],
      [null, 1000],
      [null, 501],
    ]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(report.issues.map((issue) => `${issue.code} ${issue.path.join('.')}`)).toEqual([
      'CONTENT_FETCH_LIMIT_EXCEEDED items.0',
      'URI_FETCH_FAILED items.0.uris.0',
      'URI_FETCH_FAILED items.0.uris.1',
    ]);
  });
});

// One derivation takes a good part of a second, and several times that on a
// busy machine: the outcome, not a stopwatch, shows that no second one began.
describe('a record that asks for many key derivations', { timeout: 60_000 }, () => {
  it('gets none after the time of the run is up', async () => {
    const plaintext = utf8('sealed to a passphrase');
    const hashes = { 'sha2-256': sha256(plaintext) };
    const sealed = await passphraseSealedPoeSeal({
      plaintext,
      hashes,
      passphrase: 'the passphrase',
      params: { m: 65536, t: 3, p: 1 },
    });
    const items = 6;
    const record = carry({
      items: Array.from({ length: items }, () => ({ hashes, enc: sealed.envelope })),
    });
    // The right passphrase comes last: a run without a limit would derive
    // three keys for each of the six items and open them all.
    const report = await verifyResolved({
      txHash: record.txHash,
      metadataCbor: record.metadataCbor,
      confirmationDepth: 50,
      blockTime: 1700000000,
      decryption: [
        { passphrase: 'wrong' },
        { passphrase: 'wrong too' },
        { passphrase: 'the passphrase' },
      ],
      ciphertextBytes: Object.fromEntries(
        Array.from({ length: items }, (_, i) => [i, sealed.blob]),
      ),
      limits: { runTimeoutMs: 20 },
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual(
      Array.from({ length: items }, () => ({
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'CONTENT_FETCH_LIMIT_EXCEEDED' },
      })),
    );
    expect(report.issues.map((issue) => `${issue.code} ${issue.path.join('.')}`)).toEqual(
      Array.from({ length: items }, (_, i) => `CONTENT_FETCH_LIMIT_EXCEEDED items.${i}`),
    );
  });
});

describe('the time of the run is up at the moment a ciphertext has arrived', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('derives no key, and still reports the address that was passed over', async () => {
    const plaintext = utf8('sealed to a passphrase');
    const hashes = { 'sha2-256': sha256(plaintext) };
    const sealed = await passphraseSealedPoeSeal({
      plaintext,
      hashes,
      passphrase: 'the passphrase',
      params: { m: 65536, t: 3, p: 1 },
    });
    // The first address is one this run declines: it has no IPFS gateway.
    const record = carry({
      items: [
        {
          hashes,
          uris: [`ipfs://${rawCid(sealed.blob)}`, `ar://${AR_TXID}`],
          enc: sealed.envelope,
        },
      ],
    });

    // Only the clock is in the hands of the test: the timers stay real.
    vi.useFakeTimers({ toFake: ['Date'] });
    const report = await verifyResolved({
      txHash: record.txHash,
      metadataCbor: record.metadataCbor,
      confirmationDepth: 50,
      blockTime: 1700000000,
      arweaveGatewayChain: [ARWEAVE],
      decryption: [{ passphrase: 'the passphrase' }],
      limits: { runTimeoutMs: 30_000 },
      fetchOutbound: async () => ({
        status: 200,
        body: (async function* () {
          yield sealed.blob;
          vi.setSystemTime(Date.now() + 60_000);
        })(),
      }),
    });

    // The ciphertext arrived whole, and the right passphrase was not used.
    expect(report.auditTrail.map((call) => [call.status, call.bytes])).toEqual([
      [200, sealed.blob.byteLength],
    ]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'CONTENT_FETCH_LIMIT_EXCEEDED' },
      },
    ]);
    expect(report.issues.map((issue) => `${issue.code} ${issue.path.join('.')}`)).toEqual([
      'CONTENT_FETCH_LIMIT_EXCEEDED items.0',
      'URI_TARGET_FORBIDDEN items.0.uris.0',
    ]);
  });
});

describe('the caller gives up', () => {
  it('a run against a silent server rejects with the reason of the signal', async () => {
    const explorer = await serve(silent);
    const stop = new AbortController();
    const reason = new Error('closed');
    setTimeout(() => stop.abort(reason), 50);
    await expect(
      within(
        verifyTx({ txHash: carried.txHash, cardanoGatewayChain: [explorer], signal: stop.signal }),
      ),
    ).rejects.toBe(reason);
  });
});
