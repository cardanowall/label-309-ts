// Content of a plain item is hashed while it arrives and never held, so the
// byte ceiling of a fetch is a policy and not a memory bound.
//
// The gateway of these tests hands out every piece in one and the same
// buffer, which it overwrites for the next piece. A verifier that kept pieces
// to hash them later would hash the last piece many times over and could not
// arrive at the digests of the content.

import { createHash } from 'node:crypto';

import { blake2b256, sha256 } from '@cardanowall/crypto-core/hash';
import { describe, expect, it } from 'vitest';

import type { FetchOutbound } from '../fetch/transport';
import { ARWEAVE, AR_TXID, IPFS, carry, rawCid } from '../../tests/_support/records';
import type { VerifyReport, VerifyResolvedInput } from './types';
import { verifyResolved } from './verify';

const MIB = 1024 * 1024;
const PIECE_BYTES = 64 * 1024;

interface Streamed {
  readonly transport: FetchOutbound;
  /** Pieces handed out so far, over all requests. */
  readonly handedOut: () => number;
  readonly closedEarly: () => boolean;
}

// A gateway that answers every request with `pieces` pieces made on the fly:
// piece `i` is filled with the byte `i mod 251`.
function streamed(pieces: number): Streamed {
  const buffer = new Uint8Array(PIECE_BYTES);
  let handedOut = 0;
  let closedEarly = false;
  const done: IteratorResult<Uint8Array> = { done: true, value: undefined };
  return {
    handedOut: () => handedOut,
    closedEarly: () => closedEarly,
    transport: async () => {
      let next = 0;
      return {
        status: 200,
        body: {
          [Symbol.asyncIterator]: () => ({
            async next() {
              if (next === pieces) return done;
              buffer.fill(next % 251);
              next += 1;
              handedOut += 1;
              return { done: false, value: buffer };
            },
            async return() {
              closedEarly = next < pieces;
              return done;
            },
          }),
        },
      };
    },
  };
}

// The SHA-256 of what `streamed(pieces)` serves, from another implementation.
function sha256OfStreamed(pieces: number): Uint8Array {
  const hash = createHash('sha256');
  const piece = new Uint8Array(PIECE_BYTES);
  for (let i = 0; i < pieces; i++) {
    piece.fill(i % 251);
    hash.update(piece);
  }
  return new Uint8Array(hash.digest());
}

// The same content in one piece of memory, for digests of a small one.
function contentOfStreamed(pieces: number): Uint8Array {
  const content = new Uint8Array(pieces * PIECE_BYTES);
  for (let i = 0; i < pieces; i++) content.fill(i % 251, i * PIECE_BYTES, (i + 1) * PIECE_BYTES);
  return content;
}

function run(
  members: Record<string, unknown>,
  gateway: Streamed,
  options: Partial<VerifyResolvedInput> = {},
): Promise<VerifyReport> {
  const carried = carry(members);
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    arweaveGatewayChain: [ARWEAVE],
    ipfsGatewayChain: [IPFS],
    fetchOutbound: gateway.transport,
    ...options,
  });
}

const codesAt = (report: VerifyReport) =>
  report.issues.map((issue) => `${issue.code} ${issue.severity} ${issue.path.join('.')}`);

describe('content of a plain item', () => {
  const PIECES_200_MIB = (200 * MIB) / PIECE_BYTES;
  const item200 = {
    items: [
      { hashes: { 'sha2-256': sha256OfStreamed(PIECES_200_MIB) }, uris: [`ar://${AR_TXID}`] },
    ],
  };

  it('of 200 MiB is checked under a ceiling that admits it', async () => {
    const gateway = streamed(PIECES_200_MIB);
    const report = await run(item200, gateway, {
      limits: { maxFetchBytes: 256 * MIB, maxTotalFetchBytes: null },
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'checked' }]);
    expect(report.issues).toEqual([]);
    expect(report.auditTrail.map((call) => [call.status, call.bytes])).toEqual([[200, 200 * MIB]]);
  }, 60_000);

  it('of 200 MiB is cut at the default ceiling, and the gateway is not read further', async () => {
    const gateway = streamed(PIECES_200_MIB);
    const report = await run(item200, gateway);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(report.issues.map((issue) => `${issue.code} ${issue.path.join('.')}`)).toEqual([
      'CONTENT_UNAVAILABLE items.0',
      'CONTENT_FETCH_LIMIT_EXCEEDED items.0.uris.0',
    ]);
    // 64 MiB and the one piece that crossed them.
    expect(gateway.handedOut()).toBe((64 * MIB) / PIECE_BYTES + 1);
    expect(gateway.closedEarly()).toBe(true);
  }, 60_000);

  it('has every digest the item names computed on the one pass', async () => {
    const content = contentOfStreamed(5);
    const hashes = { 'sha2-256': sha256(content), 'blake2b-256': blake2b256(content) };
    const uris = [`ar://${AR_TXID}`];

    const both = await run({ items: [{ hashes, uris }] }, streamed(5));
    expect(both.items).toEqual([{ contentCheck: 'checked' }]);

    const wrong = { ...hashes, 'blake2b-256': blake2b256(content.subarray(1)) };
    const one = await run({ items: [{ hashes: wrong, uris }] }, streamed(5));
    expect(one.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(codesAt(one)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0',
    ]);
  });

  it.each(['sha2-256', 'blake2b-256'] as const)(
    'is checked against a %s address on the same pass',
    async (alg) => {
      const content = contentOfStreamed(5);
      const address = `ipfs://${rawCid(content, alg)}`;

      // The bytes are what the address names, and not what the record commits to.
      const other = { 'sha2-256': sha256(content.subarray(1)) };
      const condemned = await run({ items: [{ hashes: other, uris: [address] }] }, streamed(5));
      expect(condemned.verdict).toBe('failed');
      expect(codesAt(condemned)).toEqual(['URI_INTEGRITY_MISMATCH error items.0']);

      // The bytes are not what the address names: the gateway is at fault.
      const served = await run({ items: [{ hashes: other, uris: [address] }] }, streamed(4));
      expect(served.verdict).toBe('unverifiable');
      expect(codesAt(served)).toEqual([
        'CONTENT_UNAVAILABLE error items.0',
        'URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0',
      ]);
    },
  );
});
