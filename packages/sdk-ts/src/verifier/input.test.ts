// Arguments a run cannot work with are refused before any request, with the
// name of the field at fault.

import { describe, expect, it } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';

import { carry, network, utf8 } from '../../tests/_support/records';
import { VerifierInputError } from './input';
import { resolveCardanoTx } from './resolve';
import type { VerifyResolvedInput, VerifyTxInput } from './types';
import { verifyResolved, verifyTx } from './verify';

const carried = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('content')) } }] });
const TX_HASH = carried.txHash;

async function fieldRefused(run: (transport: VerifyTxInput['fetchOutbound']) => Promise<unknown>) {
  const net = network();
  const error = await run(net.transport).then(
    () => null,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VerifierInputError);
  expect(net.asked).toEqual([]);
  expect((error as VerifierInputError).code).toBe('INVALID_INPUT');
  return (error as VerifierInputError).field;
}

const tx = (over: Record<string, unknown>) =>
  fieldRefused((fetchOutbound) =>
    verifyTx({ txHash: TX_HASH, fetchOutbound, ...over } as VerifyTxInput),
  );

const resolved = (over: Record<string, unknown>) =>
  fieldRefused((fetchOutbound) =>
    verifyResolved({
      txHash: TX_HASH,
      metadataCbor: carried.metadataCbor,
      confirmationDepth: 50,
      blockTime: 1700000000,
      fetchOutbound,
      ...over,
    } as VerifyResolvedInput),
  );

describe('verifyTx refuses', () => {
  it.each([
    ['a hash that is not 64 hex digits', { txHash: 'abc' }, 'txHash'],
    ['a hash with a 0x prefix', { txHash: `0x${TX_HASH}` }, 'txHash'],
    ['a hash that is not text', { txHash: 5 }, 'txHash'],
    ['an unknown network', { cardanoNetwork: 'preview' }, 'cardanoNetwork'],
    ['an unknown profile', { profile: 'everything' }, 'profile'],
    ['a negative threshold', { confirmationDepthThreshold: -1 }, 'confirmationDepthThreshold'],
    ['a fractional threshold', { confirmationDepthThreshold: 1.5 }, 'confirmationDepthThreshold'],
    [
      'a threshold above 32 bits',
      { confirmationDepthThreshold: 2 ** 32 },
      'confirmationDepthThreshold',
    ],
    ['a limit of zero', { limits: { idleTimeoutMs: 0 } }, 'limits.idleTimeoutMs'],
    [
      'a limit that is not a whole number',
      { limits: { maxFetchBytes: 1.5 } },
      'limits.maxFetchBytes',
    ],
    [
      'null for a limit that cannot be lifted',
      { limits: { maxFetchBytes: null } },
      'limits.maxFetchBytes',
    ],
    [
      'an explorer that is not http(s)',
      { cardanoGatewayChain: ['ftp://explorer.example'] },
      'cardanoGatewayChain[0]',
    ],
    [
      'an explorer address with credentials',
      { cardanoGatewayChain: ['https://u:p@explorer.example'] },
      'cardanoGatewayChain[0]',
    ],
    [
      'an explorer address with a query',
      { cardanoGatewayChain: ['https://a.example', 'https://b.example/?key=1'] },
      'cardanoGatewayChain[1]',
    ],
    [
      'a gateway address with a fragment',
      { arweaveGatewayChain: ['https://a.example/#x'] },
      'arweaveGatewayChain[0]',
    ],
    [
      'a gateway that is not an address',
      { ipfsGatewayChain: ['ipfs.example'] },
      'ipfsGatewayChain[0]',
    ],
    ['no explorer at all', { cardanoGatewayChain: [] }, 'cardanoGatewayChain'],
    [
      'more explorers required than configured',
      { cardanoGatewayChain: ['https://a.example', 'https://a.example/'], minExplorers: 2 },
      'minExplorers',
    ],
    [
      'more explorers required than configured, one of them spelled twice',
      { cardanoGatewayChain: ['http://127.0.0.1/x', 'HTTP://127.1:80/x'], minExplorers: 2 },
      'minExplorers',
    ],
    ['zero required explorers', { minExplorers: 0 }, 'minExplorers'],
    ['a keyring entry with neither credential', { decryption: [{}] }, 'decryption[0]'],
    [
      'a keyring entry with both credentials',
      { decryption: [{ recipientSecretKey: new Uint8Array(32), passphrase: 'p' }] },
      'decryption[0]',
    ],
    [
      'a recipient key that is not 32 bytes',
      { decryption: [{ passphrase: 'p' }, { recipientSecretKey: new Uint8Array(31) }] },
      'decryption[1].recipientSecretKey',
    ],
    [
      'a passphrase that is not text',
      { decryption: [{ passphrase: 7 }] },
      'decryption[0].passphrase',
    ],
    [
      'ciphertext under a key that is no item index',
      { ciphertextBytes: { '-1': new Uint8Array(1) } },
      'ciphertextBytes',
    ],
    [
      'a leaves list under a key that is no index',
      { merkleLeaves: { '1.5': new Uint8Array(1) } },
      'merkleLeaves',
    ],
    ['a leaves list that is not bytes', { merkleLeaves: { 0: 'text' } }, 'merkleLeaves[0]'],
    ['a deny list that is not a list of names', { denyHosts: [5] }, 'denyHosts'],
    ['a fetchContent that is not a boolean', { fetchContent: 'no' }, 'fetchContent'],
    ['a signal that is not one', { signal: { aborted: false } }, 'signal'],
    ['a progress callback that is not a function', { onProgress: true }, 'onProgress'],
    ['a plaintext callback that is not a function', { onPlaintext: {} }, 'onPlaintext'],
  ])('%s', async (_what, over, field) => {
    expect(await tx(over)).toBe(field);
  });

  it('accepts a second explorer through the Blockfrost project id', async () => {
    const net = network();
    const report = await verifyTx({
      txHash: TX_HASH,
      blockfrostProjectId: 'project',
      minExplorers: 2,
      fetchOutbound: net.transport,
    });
    expect(report.verdict).toBe('unverifiable');
    expect(new Set(net.asked.map((url) => new URL(url).host))).toEqual(
      new Set(['api.koios.rest', 'cardano-mainnet.blockfrost.io']),
    );
  });
});

describe('verifyResolved refuses', () => {
  it.each([
    ['a depth of zero', { confirmationDepth: 0 }, 'confirmationDepth'],
    ['a fractional depth', { confirmationDepth: 2.5 }, 'confirmationDepth'],
    ['a negative block time', { blockTime: -1 }, 'blockTime'],
    ['a block time beyond the year 9999', { blockTime: 253402300800 }, 'blockTime'],
    ['a slot that is not a whole number', { blockSlot: 1.5 }, 'blockSlot'],
    ['a slot a double cannot hold', { blockSlot: 2 ** 53 }, 'blockSlot'],
    ['a record body that is not bytes', { metadataCbor: 'a0' }, 'metadataCbor'],
    ['a transaction that is not bytes', { txCbor: 'a0' }, 'txCbor'],
    ['a hash that is not 64 hex digits', { txHash: '' }, 'txHash'],
  ])('%s', async (_what, over, field) => {
    expect(await resolved(over)).toBe(field);
  });

  it('accepts the largest values', async () => {
    const report = await verifyResolved({
      txHash: TX_HASH,
      metadataCbor: carried.metadataCbor,
      confirmationDepth: 1,
      confirmationDepthThreshold: 0,
      blockTime: 253402300799,
      blockSlot: 2 ** 53 - 1,
    });
    expect(report.verdict).toBe('valid');
  });
});

describe('resolveCardanoTx refuses', () => {
  it.each([
    ['a hash that is not 64 hex digits', { txHash: 'zz' }, 'txHash'],
    ['more explorers required than configured', { minExplorers: 2 }, 'minExplorers'],
    ['an unknown network', { cardanoNetwork: 'testnet' }, 'cardanoNetwork'],
    ['a deny list that is not a list of names', { denyHosts: 'localhost' }, 'denyHosts'],
    ['a signal that is not one', { signal: 'stop' }, 'signal'],
  ])('%s', async (_what, over, field) => {
    const refused = await fieldRefused((fetchOutbound) =>
      resolveCardanoTx({ txHash: TX_HASH, fetchOutbound, ...over } as Parameters<
        typeof resolveCardanoTx
      >[0]),
    );
    expect(refused).toBe(field);
  });
});
