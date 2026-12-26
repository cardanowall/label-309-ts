// Stopping a run and following it: the signal ends a run with its reason and
// never with a report, the progress callback hears of every piece of content
// the run reads, and neither changes what a run reports.

import { describe, expect, it } from 'vitest';

import { merkleSha2256Root, sha256 } from '@cardanowall/crypto-core/hash';
import { x25519PublicKey } from '@cardanowall/crypto-core/kem';
import { encodeLeavesList } from '@cardanowall/crypto-core/merkle';
import { eciesSealedPoeWrap } from '@cardanowall/crypto-core/sealed-poe';

import type { FetchOutbound, FetchOutboundResult } from '../fetch/transport';
import {
  ARWEAVE,
  AR_TXID,
  AR_TXID_2,
  answer,
  carry,
  koios,
  network,
  seed,
  utf8,
  type Carried,
} from '../../tests/_support/records';
import { verifyReportToDict } from './serialize';
import type { VerifyProgress, VerifyReport, VerifyResolvedInput } from './types';
import { verifyResolved, verifyTx } from './verify';

const CONTENT = utf8('0123456789');
const HASHES = { 'sha2-256': sha256(CONTENT) };
const AR_URL = `${ARWEAVE}/${AR_TXID}`;
const ITEM = carry({ items: [{ hashes: HASHES, uris: [`ar://${AR_TXID}`] }] });

const RECIPIENT = seed(71);

function sealedItem(text: string) {
  const plaintext = utf8(text);
  const hashes = { 'sha2-256': sha256(plaintext) };
  const { envelope, ciphertext } = eciesSealedPoeWrap({
    plaintext,
    hashes,
    recipientPublicKeys: [x25519PublicKey({ secretKey: RECIPIENT })],
    kem: 'x25519',
  });
  return { item: { hashes, enc: envelope }, ciphertext };
}

interface Served {
  readonly result: FetchOutboundResult;
  readonly closed: () => boolean;
}

// An answer whose body arrives in pieces of `size` bytes. `then` runs before
// each piece after the first, `breakAfter` pieces in the body fails.
function inPieces(
  bytes: Uint8Array,
  size: number,
  options: {
    readonly announce?: boolean;
    readonly breakAfter?: number;
    readonly betweenPieces?: () => void;
  } = {},
): Served {
  let closed = false;
  let sent = 0;
  const done: IteratorResult<Uint8Array> = { done: true, value: undefined };
  return {
    closed: () => closed,
    result: {
      status: 200,
      ...(options.announce === true ? { contentLength: bytes.byteLength } : {}),
      body: {
        [Symbol.asyncIterator]: () => ({
          async next() {
            if (sent > 0) options.betweenPieces?.();
            if (sent === options.breakAfter) throw new Error('the connection was reset');
            const piece = bytes.subarray(sent * size, (sent + 1) * size);
            if (piece.byteLength === 0) return done;
            sent += 1;
            return { done: false, value: piece };
          },
          async return() {
            closed = true;
            return done;
          },
        }),
      },
    },
  };
}

function run(
  carried: Carried,
  transport: FetchOutbound,
  options: Partial<VerifyResolvedInput> = {},
): Promise<VerifyReport> {
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    arweaveGatewayChain: [ARWEAVE],
    fetchOutbound: transport,
    ...options,
  });
}

describe('the progress callback', () => {
  it('hears of every piece of a content body, with the size the source announced', async () => {
    const seen: VerifyProgress[] = [];
    const report = await run(ITEM, async () => inPieces(CONTENT, 4, { announce: true }).result, {
      onProgress: (progress) => void seen.push(progress),
    });
    expect(report.verdict).toBe('valid');
    const at = { claim: 'items', index: 0, total: 10, gateway: ARWEAVE };
    expect(seen).toEqual([
      { ...at, received: 4 },
      { ...at, received: 8 },
      { ...at, received: 10 },
    ]);
  });

  it('starts again from nothing when another source is read', async () => {
    const one = 'https://one.example';
    const two = 'https://two.example';
    const seen: Array<[string, number, number | undefined]> = [];
    const report = await run(
      ITEM,
      async (url) =>
        url.startsWith(one)
          ? inPieces(CONTENT, 4, { breakAfter: 2 }).result
          : inPieces(CONTENT, 4).result,
      {
        arweaveGatewayChain: [one, two],
        onProgress: ({ gateway, received, total }) => void seen.push([gateway, received, total]),
      },
    );
    expect(report.verdict).toBe('valid');
    expect(seen).toEqual([
      [one, 4, undefined],
      [one, 8, undefined],
      [two, 4, undefined],
      [two, 8, undefined],
      [two, 10, undefined],
    ]);
  });

  it('names the claim the bytes belong to: an item, its ciphertext, a leaves list', async () => {
    const recipient = seed(70);
    const plaintext = utf8('sealed');
    const sealedHashes = { 'sha2-256': sha256(plaintext) };
    const { envelope, ciphertext } = eciesSealedPoeWrap({
      plaintext,
      hashes: sealedHashes,
      recipientPublicKeys: [x25519PublicKey({ secretKey: recipient })],
      kem: 'x25519',
    });
    const leaves = [sha256(utf8('a')), sha256(utf8('b'))];
    const root = merkleSha2256Root(leaves);
    const leavesList = encodeLeavesList({ leaves, root });
    const leavesTxid = 'L'.repeat(43);
    const record = carry({
      items: [
        { hashes: HASHES, uris: [`ar://${AR_TXID}`] },
        { hashes: sealedHashes, uris: [`ar://${AR_TXID_2}`], enc: envelope },
      ],
      merkle: [
        { alg: 'rfc9162-sha256', root, leaf_count: leaves.length, uris: [`ar://${leavesTxid}`] },
      ],
    });
    const bodies: Record<string, Uint8Array> = {
      [AR_URL]: CONTENT,
      [`${ARWEAVE}/${AR_TXID_2}`]: ciphertext,
      [`${ARWEAVE}/${leavesTxid}`]: leavesList,
    };
    const seen = new Set<string>();
    const report = await run(record, async (url) => inPieces(bodies[url]!, 1 << 20).result, {
      decryption: [{ recipientSecretKey: recipient }],
      onProgress: ({ claim, index }) => void seen.add(`${claim} ${index}`),
    });
    expect(report.verdict).toBe('valid');
    expect([...seen]).toEqual(['items 0', 'items 1', 'merkle 0']);
  });

  it('hears nothing of explorer answers, redirects and supplied bytes', async () => {
    const leaves = [sha256(utf8('a'))];
    const root = merkleSha2256Root(leaves);
    const record = carry({
      items: [{ hashes: HASHES, uris: [`ar://${AR_TXID}`] }],
      merkle: [{ alg: 'rfc9162-sha256', root, leaf_count: 1 }],
    });
    const sandbox = `https://sandbox.arweave.net/${AR_TXID}`;
    const explorer = network(koios(record)).transport;
    const seen: VerifyProgress[] = [];
    const report = await verifyTx({
      txHash: record.txHash,
      arweaveGatewayChain: [ARWEAVE],
      merkleLeaves: { 0: encodeLeavesList({ leaves, root }) },
      fetchOutbound: async (url, options) => {
        if (url === AR_URL) {
          return { ...answer(utf8('moved'), 302), location: sandbox };
        }
        if (url === sandbox) return inPieces(CONTENT, 10).result;
        return explorer(url, options);
      },
      onProgress: (progress) => void seen.push(progress),
    });
    expect(report.verdict).toBe('valid');
    expect(report.merkle).toEqual([{ contentCheck: 'checked' }]);
    expect(seen).toEqual([{ claim: 'items', index: 0, received: 10, gateway: ARWEAVE }]);
  });

  it('that throws ends the run with its error, closes the body and stops the run', async () => {
    const error = new Error('the window was closed');
    const two = carry({
      items: [
        { hashes: HASHES, uris: [`ar://${AR_TXID}`] },
        { hashes: HASHES, uris: [`ar://${AR_TXID_2}`] },
      ],
    });
    const asked: string[] = [];
    let served: Served | undefined;
    await expect(
      run(
        two,
        async (url) => {
          asked.push(url);
          served = inPieces(CONTENT, 4);
          return served.result;
        },
        {
          onProgress: () => {
            throw error;
          },
        },
      ),
    ).rejects.toBe(error);
    expect(served!.closed()).toBe(true);
    expect(asked).toEqual([AR_URL]);
  });

  it('and the signal leave the report as it is without them', async () => {
    const transport: FetchOutbound = async () => inPieces(CONTENT, 4, { announce: true }).result;
    const written = (report: VerifyReport): unknown => {
      const dict = verifyReportToDict(report) as { auditTrail: Array<Record<string, unknown>> };
      // The time a call took is the one thing that differs between two runs.
      return { ...dict, auditTrail: dict.auditTrail.map(({ durationMs: _ms, ...row }) => row) };
    };
    const plain = await run(ITEM, transport);
    const followed = await run(ITEM, transport, {
      signal: new AbortController().signal,
      onProgress: () => undefined,
    });
    expect(written(followed)).toEqual(written(plain));
  });
});

describe('a signal that is aborted', () => {
  const reason = new Error('the caller gave up');

  it('before the run began makes no request and gives no report', async () => {
    const stop = new AbortController();
    stop.abort(reason);
    const asked: string[] = [];
    const transport: FetchOutbound = async (url) => {
      asked.push(url);
      return answer(CONTENT);
    };
    await expect(run(ITEM, transport, { signal: stop.signal })).rejects.toBe(reason);
    await expect(
      verifyTx({ txHash: ITEM.txHash, fetchOutbound: transport, signal: stop.signal }),
    ).rejects.toBe(reason);
    // A run that has no request to make and no bytes to look at has no
    // report either.
    const sealedOnly = carry({ items: [sealedItem('for somebody else').item] });
    await expect(run(sealedOnly, transport, { signal: stop.signal })).rejects.toBe(reason);
    expect(asked).toEqual([]);
  });

  it('between two pieces of a body ends the run, closes the body and asks nobody else', async () => {
    const stop = new AbortController();
    const asked: string[] = [];
    let served: Served | undefined;
    await expect(
      run(
        ITEM,
        async (url) => {
          asked.push(url);
          served = inPieces(CONTENT, 4, { betweenPieces: () => stop.abort(reason) });
          return served.result;
        },
        { signal: stop.signal, arweaveGatewayChain: [ARWEAVE, 'https://two.example'] },
      ),
    ).rejects.toBe(reason);
    expect(served!.closed()).toBe(true);
    expect(asked).toEqual([AR_URL]);
  });

  it('while an explorer is asked ends the run without a verdict', async () => {
    const stop = new AbortController();
    await expect(
      verifyTx({
        txHash: ITEM.txHash,
        signal: stop.signal,
        fetchOutbound: async () => {
          stop.abort(reason);
          return answer(utf8('[]'));
        },
      }),
    ).rejects.toBe(reason);
  });

  it('between two claims ends the run before supplied bytes of the next are used', async () => {
    const first = sealedItem('first');
    const second = sealedItem('second');
    const record = carry({ items: [first.item, second.item] });
    const stop = new AbortController();
    const opened: number[] = [];
    await expect(
      run(record, async () => answer(CONTENT), {
        signal: stop.signal,
        decryption: [{ recipientSecretKey: RECIPIENT }],
        ciphertextBytes: { 0: first.ciphertext, 1: second.ciphertext },
        onPlaintext: (index) => {
          opened.push(index);
          stop.abort(reason);
        },
      }),
    ).rejects.toBe(reason);
    expect(opened).toEqual([0]);
  });

  it('is the reason a run ends with when it made a callback fail', async () => {
    const sealed = sealedItem('first');
    const stop = new AbortController();
    await expect(
      run(carry({ items: [sealed.item] }), async () => answer(CONTENT), {
        signal: stop.signal,
        decryption: [{ recipientSecretKey: RECIPIENT }],
        ciphertextBytes: { 0: sealed.ciphertext },
        onPlaintext: async () => {
          stop.abort(reason);
          throw new Error('the file was closed');
        },
      }),
    ).rejects.toBe(reason);
  });
});
