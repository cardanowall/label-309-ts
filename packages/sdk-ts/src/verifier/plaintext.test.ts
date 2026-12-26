// The plaintext of a sealed item reaches the caller in one way: the callback
// of a run, after the item was decrypted and matched the record.

import { describe, expect, it } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';
import { x25519PublicKey } from '@cardanowall/crypto-core/kem';
import { eciesSealedPoeWrap, passphraseSealedPoeSeal } from '@cardanowall/crypto-core/sealed-poe';

import {
  ARWEAVE,
  AR_TXID,
  AR_TXID_2,
  IPFS,
  at,
  carry,
  hex,
  koios,
  network,
  rawCid,
  seed,
  utf8,
  type Carried,
  type Route,
} from '../../tests/_support/records';
import { verifyReportToDict } from './serialize';
import type { VerifyReport, VerifyResolvedInput } from './types';
import { verifyResolved, verifyTx } from './verify';

const RECIPIENT = seed(60);
const recipient = [{ recipientSecretKey: RECIPIENT }];

function sealed(text: string) {
  const plaintext = utf8(text);
  const hashes = { 'sha2-256': sha256(plaintext) };
  const { envelope, ciphertext } = eciesSealedPoeWrap({
    plaintext,
    hashes,
    recipientPublicKeys: [x25519PublicKey({ secretKey: RECIPIENT })],
    kem: 'x25519',
  });
  return { plaintext, hashes, enc: envelope, ciphertext };
}

const FIRST = sealed('the first sealed item');
const SECOND = sealed('the second sealed item');
const PLAIN = utf8('an item anybody may read');
const AR_URL = `${ARWEAVE}/${AR_TXID}`;
const AR_2_URL = `${ARWEAVE}/${AR_TXID_2}`;

// Two sealed items around a plain one.
const RECORD = carry({
  items: [
    { hashes: FIRST.hashes, uris: [`ar://${AR_TXID}`], enc: FIRST.enc },
    { hashes: { 'sha2-256': sha256(PLAIN) }, uris: [`ipfs://${rawCid(PLAIN)}`] },
    { hashes: SECOND.hashes, uris: [`ar://${AR_TXID_2}`], enc: SECOND.enc },
  ],
});
const ROUTES: Route[] = [
  at(AR_URL, FIRST.ciphertext),
  at(`${IPFS}/ipfs/${rawCid(PLAIN)}`, PLAIN),
  at(AR_2_URL, SECOND.ciphertext),
];

function run(
  carried: Carried,
  options: Partial<VerifyResolvedInput> & { readonly routes?: Route[] } = {},
): Promise<VerifyReport> {
  const { routes = ROUTES, ...rest } = options;
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    arweaveGatewayChain: [ARWEAVE],
    ipfsGatewayChain: [IPFS],
    fetchOutbound: network(...routes).transport,
    decryption: recipient,
    ...rest,
  });
}

describe('the plaintext callback', () => {
  it('receives each sealed item once, in order, and the run waits for it', async () => {
    const net = network(...ROUTES);
    const events: string[] = [];
    const received = new Map<number, Uint8Array>();
    const report = await run(RECORD, {
      fetchOutbound: async (url, options) => {
        events.push(`fetch ${url}`);
        return net.transport(url, options);
      },
      onPlaintext: async (index, plaintext) => {
        events.push(`begin ${index}`);
        await new Promise((resolve) => setTimeout(resolve, 20));
        received.set(index, plaintext);
        events.push(`end ${index}`);
      },
    });
    expect(report.verdict).toBe('valid');
    expect([...received]).toEqual([
      [0, FIRST.plaintext],
      [2, SECOND.plaintext],
    ]);
    // Nothing of a later item happens before the callback of an earlier one
    // has finished.
    expect(events).toEqual([
      `fetch ${AR_URL}`,
      'begin 0',
      'end 0',
      `fetch ${IPFS}/ipfs/${rawCid(PLAIN)}`,
      `fetch ${AR_2_URL}`,
      'begin 2',
      'end 2',
    ]);
  });

  it('is the only place plaintext appears: the report carries none', async () => {
    const report = await run(RECORD, { onPlaintext: () => undefined });
    const written = JSON.stringify(verifyReportToDict(report));
    for (const { plaintext } of [FIRST, SECOND]) {
      expect(written).not.toContain(hex(plaintext));
      expect(written).not.toContain(new TextDecoder().decode(plaintext));
    }
    expect(report.items).toEqual([
      { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
      { contentCheck: 'checked' },
      { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
    ]);
  });

  it('is called by the run that starts from a transaction hash as well', async () => {
    const seen: number[] = [];
    const report = await verifyTx({
      txHash: RECORD.txHash,
      arweaveGatewayChain: [ARWEAVE],
      ipfsGatewayChain: [IPFS],
      fetchOutbound: network(koios(RECORD), ...ROUTES).transport,
      decryption: recipient,
      onPlaintext: (index) => void seen.push(index),
    });
    expect(report.verdict).toBe('valid');
    expect(seen).toEqual([0, 2]);
  });

  it('receives the plaintext of an item sealed to a passphrase', { timeout: 60_000 }, async () => {
    const plaintext = utf8('opened by a passphrase');
    const hashes = { 'sha2-256': sha256(plaintext) };
    const { envelope, blob } = await passphraseSealedPoeSeal({
      plaintext,
      hashes,
      passphrase: 'correct horse battery staple',
      params: { m: 65536, t: 3, p: 1 },
    });
    const received: Uint8Array[] = [];
    const report = await run(carry({ items: [{ hashes, enc: envelope }] }), {
      decryption: [{ passphrase: 'correct horse battery staple' }],
      ciphertextBytes: { 0: blob },
      onPlaintext: (_index, bytes) => void received.push(bytes),
    });
    expect(report.verdict).toBe('valid');
    expect(received).toEqual([plaintext]);
  });

  describe('is not called', () => {
    const never = (): never => {
      throw new Error('the callback must not be called');
    };

    it('while the transaction is not deep enough', async () => {
      const report = await run(RECORD, { confirmationDepth: 3, onPlaintext: never });
      expect(report.verdict).toBe('pending');
    });

    it('for a key that is not a recipient', async () => {
      const report = await run(RECORD, {
        decryption: [{ recipientSecretKey: seed(61) }],
        onPlaintext: never,
      });
      expect(report.items.map((entry) => entry.decryption?.code)).toEqual([
        'WRONG_RECIPIENT_KEY',
        undefined,
        'WRONG_RECIPIENT_KEY',
      ]);
    });

    it('for a ciphertext that does not open', async () => {
      const altered = Uint8Array.from(FIRST.ciphertext);
      altered[altered.length - 1]! ^= 0x01;
      const single = carry({
        items: [{ hashes: FIRST.hashes, uris: [`ar://${AR_TXID}`], enc: FIRST.enc }],
      });
      const report = await run(single, { routes: [at(AR_URL, altered)], onPlaintext: never });
      expect(report.items[0]?.contentCheck).toBe('not_checked');
    });

    it('for an item of which one copy opens and another, bound to its address, does not', async () => {
      const altered = Uint8Array.from(FIRST.ciphertext);
      altered[altered.length - 1]! ^= 0x01;
      const twoCopies = carry({
        items: [
          {
            hashes: FIRST.hashes,
            uris: [`ar://${AR_TXID}`, `ipfs://${rawCid(altered)}`],
            enc: FIRST.enc,
          },
        ],
      });
      const report = await run(twoCopies, {
        routes: [at(AR_URL, FIRST.ciphertext), at(`${IPFS}/ipfs/${rawCid(altered)}`, altered)],
        onPlaintext: never,
      });
      expect(report.verdict).toBe('failed');
      expect(report.items[0]?.contentCheck).toBe('mismatched');
    });

    it('without decryption: under a lower profile, or without a keyring', async () => {
      const lower = await run(RECORD, { profile: 'core', onPlaintext: never });
      const noKeyring = await run(RECORD, { decryption: [], onPlaintext: never });
      for (const report of [lower, noKeyring]) {
        expect(report.items.map((entry) => entry.decryption)).toEqual([
          undefined,
          undefined,
          undefined,
        ]);
      }
    });
  });

  describe('that fails', () => {
    it.each([
      [
        'by throwing',
        (error: Error) => () => {
          throw error;
        },
      ],
      ['by rejecting', (error: Error) => () => Promise.reject(error)],
    ])('%s ends the run with its error, and no later item is touched', async (_how, failing) => {
      const error = new Error('the disk is full');
      const net = network(...ROUTES);
      await expect(
        run(RECORD, { fetchOutbound: net.transport, onPlaintext: failing(error) }),
      ).rejects.toBe(error);
      expect(net.asked).toEqual([AR_URL]);
    });
  });
});
