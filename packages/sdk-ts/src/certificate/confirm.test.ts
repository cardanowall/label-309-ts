// Confirming a certificate against the chain, through the public function
// and a scripted explorer: every state, every reason, and what a run asks.

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { merkleSha2256Root, sha256 } from '@cardanowall/crypto-core/hash';

import {
  answerJson,
  carry,
  hex,
  koios,
  KOIOS,
  network,
  txCarrying,
  type Route,
} from '../../tests/_support/records';
import { VerifierInputError } from '../verifier/input';

import { buildInclusionCertificate } from './build';
import { confirmInclusionCertificate } from './confirm';
import type { InclusionCertificateV1 } from './types';

const leaves = [0, 1, 2, 3].map((i) => sha256(new Uint8Array([i])));
const root = merkleSha2256Root(leaves);
const commit = { alg: 'rfc9162-sha256', root, leaf_count: 4 };
// The block the scripted explorer puts every transaction in.
const BLOCK_TIME = 1_700_000_000;
const BLOCK_SLOT = 99;

const anchored = carry({ merkle: [commit] });

function certificateFor(
  txHash: string,
  over: { readonly network?: string; readonly blockTime?: number } = {},
): InclusionCertificateV1 {
  return buildInclusionCertificate({
    anchor: {
      chain: 'cardano',
      network: over.network ?? 'mainnet',
      txHash,
      metadataLabel: 309,
      blockTime: over.blockTime ?? BLOCK_TIME,
      // A link the producer chose: no run may follow it.
      explorerUrls: ['https://explorer.invalid/tx/1'],
    },
    merkle: { treeAlg: 'rfc9162-sha256', root, treeSize: 4 },
    leaves,
    targets: [{ leaf: leaves[2]! }],
  });
}

const certificate = certificateFor(anchored.txHash);

describe('confirmInclusionCertificate', () => {
  it('confirms a file the chain agrees with, and shows the chain facts as the chain has them', async () => {
    const net = network(koios(anchored));
    const result = await confirmInclusionCertificate(certificate, { fetchOutbound: net.transport });

    expect(result).toMatchObject({
      state: 'confirmed',
      math: { ok: true, items: [{ index: 2, verified: true }] },
      chain: {
        txHash: anchored.txHash,
        network: 'mainnet',
        merkleIndex: 0,
        blockTime: BLOCK_TIME,
        blockSlot: BLOCK_SLOT,
        confirmationDepth: 50,
        sources: [
          {
            source: 'explorer',
            provider: 'koios',
            url: KOIOS,
            confirmationDepth: 50,
            block_time: BLOCK_TIME,
            block_slot: BLOCK_SLOT,
          },
        ],
      },
    });
    expect(result.reason).toBeUndefined();
    expect(result.auditTrail.map((call) => [call.purpose, call.url, call.status])).toEqual([
      ['cardano', `${KOIOS}/tx_cbor`, 200],
      ['cardano', `${KOIOS}/tx_info`, 200],
      ['cardano', `${KOIOS}/tip`, 200],
    ]);
    // Only the explorer of the run was asked, never a link from the file.
    expect(net.asked.every((url) => url.startsWith(KOIOS))).toBe(true);
  });

  it('finds the commitment among several and names its position', async () => {
    const other = { ...commit, root: sha256(new Uint8Array([9])) };
    const tx = carry({ merkle: [other, commit] });
    const result = await confirmInclusionCertificate(certificateFor(tx.txHash), {
      fetchOutbound: network(koios(tx)).transport,
    });
    expect(result.state).toBe('confirmed');
    expect(result.chain?.merkleIndex).toBe(1);
  });

  describe('rejected without a call: the file itself is wrong', () => {
    it('a value that is not a certificate', async () => {
      const net = network();
      const result = await confirmInclusionCertificate(
        { format: 'something else' },
        { fetchOutbound: net.transport },
      );
      expect(result).toEqual({
        state: 'rejected',
        math: {
          ok: false,
          items: [],
          anchorClaim: null,
          rejection: { reason: 'UNSUPPORTED_FORMAT', path: ['format'] },
        },
        auditTrail: [],
      });
      expect(net.asked).toEqual([]);
    });

    it('a proof that does not fold to the root, whatever the file says of it', async () => {
      const net = network(koios(anchored));
      const item = certificate.items[0]!;
      const broken = {
        ...certificate,
        items: [{ ...item, proof: [hex(sha256(new Uint8Array([7]))), ...item.proof.slice(1)] }],
      };
      const result = await confirmInclusionCertificate(broken, { fetchOutbound: net.transport });
      expect(result.state).toBe('rejected');
      expect(result.reason).toBeUndefined();
      expect(result.math.items).toEqual([
        { index: 2, leaf: hex(leaves[2]!), verified: false, reason: 'ROOT_MISMATCH' },
      ]);
      expect(result.chain).toBeUndefined();
      expect(net.asked).toEqual([]);
    });
  });

  describe('rejected: the chain contradicts the file', () => {
    const rejectedWith = async (
      file: InclusionCertificateV1,
      tx: { readonly txHash: string; readonly txCbor: Uint8Array },
    ) => {
      const result = await confirmInclusionCertificate(file, {
        fetchOutbound: network(koios(tx)).transport,
      });
      expect(result.state).toBe('rejected');
      expect(result.math.ok).toBe(true);
      return result;
    };

    it('METADATA_NOT_FOUND: the transaction carries no label 309', async () => {
      const tx = txCarrying(null);
      const result = await rejectedWith(certificateFor(tx.txHash), tx);
      expect(result.reason).toBe('METADATA_NOT_FOUND');
      expect(result.chain).toBeUndefined();
    });

    it('RECORD_INVALID: its label 309 metadata is not a valid record', async () => {
      const notARecord = encodeCanonicalCbor(new Map([['v', 1]]) as unknown as CanonicalCborValue);
      const tx = txCarrying(notARecord);
      const result = await rejectedWith(certificateFor(tx.txHash), tx);
      expect(result.reason).toBe('RECORD_INVALID');
    });

    it('ROOT_NOT_IN_RECORD: the record commits to other roots only', async () => {
      const tx = carry({ merkle: [{ ...commit, root: sha256(new Uint8Array([9])) }] });
      const result = await rejectedWith(certificateFor(tx.txHash), tx);
      expect(result.reason).toBe('ROOT_NOT_IN_RECORD');
      expect(result.chain).toBeUndefined();
    });

    it('TREE_SIZE_MISMATCH: the root is committed for a tree of another size', async () => {
      const tx = carry({ merkle: [{ ...commit, leaf_count: 5 }] });
      const result = await rejectedWith(certificateFor(tx.txHash), tx);
      expect(result.reason).toBe('TREE_SIZE_MISMATCH');
    });

    it('BLOCK_TIME_MISMATCH: the block is final and has another time than the file states', async () => {
      const result = await rejectedWith(
        certificateFor(anchored.txHash, { blockTime: BLOCK_TIME - 3600 }),
        anchored,
      );
      expect(result.reason).toBe('BLOCK_TIME_MISMATCH');
      // The time shown is the chain's, not the earlier one the file claims.
      expect(result.chain).toMatchObject({ blockTime: BLOCK_TIME, confirmationDepth: 50 });
    });

    it('NETWORK_MISMATCH: the transaction is on another network than the file names', async () => {
      const result = await rejectedWith(
        certificateFor(anchored.txHash, { network: 'preprod' }),
        anchored,
      );
      expect(result.reason).toBe('NETWORK_MISMATCH');
    });
  });

  describe('unconfirmed: the run could not establish it', () => {
    const unconfirmedWith = async (
      routes: Route[],
      options: Parameters<typeof confirmInclusionCertificate>[1] = {},
    ) => {
      const result = await confirmInclusionCertificate(certificate, {
        fetchOutbound: network(...routes).transport,
        ...options,
      });
      expect(result.state).toBe('unconfirmed');
      expect(result.math.ok).toBe(true);
      return result;
    };

    it('TX_NOT_FOUND: the explorer knows no such transaction', async () => {
      const result = await unconfirmedWith([
        (url) => (url === `${KOIOS}/tx_cbor` ? answerJson([]) : undefined),
      ]);
      expect(result.reason).toBe('TX_NOT_FOUND');
      expect(result.chain).toBeUndefined();
    });

    it('TX_NOT_FOUND: the transaction belongs to another network than the run reads', async () => {
      const testnet = carry({ merkle: [commit] }, { networkId: 0 });
      const result = await confirmInclusionCertificate(certificateFor(testnet.txHash), {
        fetchOutbound: network(koios(testnet)).transport,
      });
      expect(result).toMatchObject({ state: 'unconfirmed', reason: 'TX_NOT_FOUND' });
    });

    it('PROVIDER_UNAVAILABLE: no explorer gave a usable answer', async () => {
      const result = await unconfirmedWith([]);
      expect(result.reason).toBe('PROVIDER_UNAVAILABLE');
      expect(result.auditTrail.map((call) => call.status)).toEqual([500]);
    });

    it('PROVIDER_UNAVAILABLE: two explorers that must agree state different blocks', async () => {
      const second = 'https://koios.example/api/v1';
      const moved: Route = (url) =>
        url === `${second}/tx_info`
          ? answerJson([
              {
                tx_hash: anchored.txHash,
                tx_timestamp: BLOCK_TIME + 20,
                absolute_slot: BLOCK_SLOT + 1,
                block_height: 1000,
              },
            ])
          : undefined;
      const result = await unconfirmedWith([koios(anchored), moved, koios(anchored, 50, second)], {
        cardanoGatewayChain: [KOIOS, second],
        minExplorers: 2,
      });
      expect(result.reason).toBe('PROVIDER_UNAVAILABLE');
    });

    it('PROVIDER_UNAVAILABLE: the only explorer is on the deny list and is not asked', async () => {
      const net = network(koios(anchored));
      const result = await confirmInclusionCertificate(certificate, {
        fetchOutbound: net.transport,
        denyHosts: ['api.koios.rest'],
      });
      expect(result).toMatchObject({ state: 'unconfirmed', reason: 'PROVIDER_UNAVAILABLE' });
      expect(net.asked).toEqual([]);
      expect(result.auditTrail.map((call) => call.status)).toEqual([null]);
    });

    it('TX_INTEGRITY_MISMATCH: the explorer serves bytes of another transaction', async () => {
      const other = carry({ merkle: [{ ...commit, leaf_count: 5 }] });
      const result = await unconfirmedWith([
        koios({ txHash: anchored.txHash, txCbor: other.txCbor }),
      ]);
      expect(result.reason).toBe('TX_INTEGRITY_MISMATCH');
    });

    it('INSUFFICIENT_CONFIRMATIONS: the block can still be replaced', async () => {
      const result = await unconfirmedWith([koios(anchored, 3)]);
      expect(result.reason).toBe('INSUFFICIENT_CONFIRMATIONS');
      expect(result.chain).toMatchObject({ merkleIndex: 0, confirmationDepth: 3 });
      // The caller decides how deep is deep enough.
      const lenient = await confirmInclusionCertificate(certificate, {
        fetchOutbound: network(koios(anchored, 3)).transport,
        confirmationDepthThreshold: 3,
      });
      expect(lenient.state).toBe('confirmed');
    });
  });

  it('refuses an option it cannot work with before anything is asked', async () => {
    const net = network(koios(anchored));
    await expect(
      confirmInclusionCertificate(certificate, {
        fetchOutbound: net.transport,
        confirmationDepthThreshold: -1,
      }),
    ).rejects.toBeInstanceOf(VerifierInputError);
    await expect(
      confirmInclusionCertificate(certificate, { fetchOutbound: net.transport, minExplorers: 2 }),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT', field: 'minExplorers' });
    expect(net.asked).toEqual([]);
  });

  it('ends with the reason of its signal and makes no request once it was given up on', async () => {
    const net = network(koios(anchored));
    const gaveUp = new Error('the user closed the page');
    await expect(
      confirmInclusionCertificate(certificate, {
        fetchOutbound: net.transport,
        signal: AbortSignal.abort(gaveUp),
      }),
    ).rejects.toBe(gaveUp);
    expect(net.asked).toEqual([]);
  });
});
