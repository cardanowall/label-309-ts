// The verification pipeline through its two entry points: what a run reports
// for a record on chain, the four verdicts, the binding of caller-supplied
// transaction bytes, and the conformance profiles.

import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { coseSign1Label309Build } from '@cardanowall/crypto-core/cose';
import { sha256 } from '@cardanowall/crypto-core/hash';
import { x25519PublicKey } from '@cardanowall/crypto-core/kem';
import { eciesSealedPoeWrap } from '@cardanowall/crypto-core/sealed-poe';
import { getPublicKeyEd25519 } from '@cardanowall/crypto-core/sig';
import { hexToBytes } from '@cardanowall/crypto-core/util';
import { encodeRecordBodyForSigning, PoeRecordSchema } from '@cardanowall/poe-standard';

import {
  ARWEAVE,
  AR_TXID,
  answerJson,
  answerStatus,
  at,
  carry,
  hex,
  koios,
  KOIOS,
  network,
  seed,
  txCarrying,
  utf8,
  type Carried,
} from '../../tests/_support/records';
import { sliceTxComponents } from './cbor-walker';
import { recordBodyCarriedBy } from './tx-record';
import { verifyResolved, verifyTx } from './verify';

const explorerVectors = JSON.parse(
  readFileSync(new URL('../../tests/fixtures/verifier/explorers.json', import.meta.url), 'utf8'),
) as {
  vectors: Array<{
    input: { txHash: string };
    responses: Array<{ json: Array<{ cbor?: string }> }>;
  }>;
};

const CONTENT = utf8('exact bytes');
const PLAIN_ITEM = { hashes: { 'sha2-256': sha256(CONTENT) } };

function signed(members: Record<string, unknown>, options: { alg?: number; break?: boolean } = {}) {
  const key = seed(11);
  const pub = getPublicKeyEd25519({ seed: key });
  let cose = coseSign1Label309Build({
    protectedHeader: new Map<number | string, unknown>([
      [1, options.alg ?? -8],
      [4, pub],
    ]),
    unprotectedHeader: new Map(),
    recordBodyCbor: encodeRecordBodyForSigning(PoeRecordSchema.parse({ v: 1, ...members })),
    signerSecretKey: key,
  });
  if (options.break === true) {
    cose = Uint8Array.from(cose);
    cose[cose.length - 30]! ^= 0x01;
  }
  return { carried: carry({ ...members, sigs: [{ cose_sign1: cose }] }), signerPub: hex(pub) };
}

function sealedTo(recipientSecret: Uint8Array, plaintext: Uint8Array) {
  const hashes = { 'sha2-256': sha256(plaintext) };
  const { envelope, ciphertext } = eciesSealedPoeWrap({
    plaintext,
    hashes,
    recipientPublicKeys: [x25519PublicKey({ secretKey: recipientSecret })],
    kem: 'x25519',
  });
  return { item: { hashes, uris: [`ar://${AR_TXID}`], enc: envelope }, ciphertext };
}

const stated = (c: Carried) => ({
  txHash: c.txHash,
  metadataCbor: c.metadataCbor,
  confirmationDepth: 50,
  blockTime: 1700000000,
});

describe('verifyTx: a record on chain', () => {
  it('reports a signed record as valid, with the chain facts and who stated them', async () => {
    const { carried, signerPub } = signed({ items: [PLAIN_ITEM] });
    const net = network(koios(carried));
    const report = await verifyTx({ txHash: carried.txHash, fetchOutbound: net.transport });

    expect(report).toMatchObject({
      verdict: 'valid',
      exitCode: 0,
      profile: 'recipient-sealed',
      network: 'cardano:mainnet',
      txHash: carried.txHash,
      confirmationDepth: 50,
      confirmationThreshold: 15,
      block_time: 1700000000,
      block_slot: 99,
      chainFactSources: [
        {
          source: 'explorer',
          provider: 'koios',
          url: KOIOS,
          confirmationDepth: 50,
          block_time: 1700000000,
          block_slot: 99,
        },
      ],
      signatures: [{ index: 0, verdict: 'valid', signerType: 'in-signature-kid', signerPub }],
      // A hash-only item names no place to fetch from: nothing to check.
      items: [{ contentCheck: 'not_checked' }],
      merkle: [],
      issues: [],
    });
    expect(report.record).toEqual(carried.record);
    expect(report.auditTrail.map((call) => [call.purpose, call.url, call.status])).toEqual([
      ['cardano', `${KOIOS}/tx_cbor`, 200],
      ['cardano', `${KOIOS}/tx_info`, 200],
      ['cardano', `${KOIOS}/tip`, 200],
    ]);
  });

  it('accepts the transaction hash in upper case and reports it in lower case', async () => {
    const carried = carry({ items: [PLAIN_ITEM] });
    const report = await verifyTx({
      txHash: carried.txHash.toUpperCase(),
      fetchOutbound: network(koios(carried)).transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.txHash).toBe(carried.txHash);
  });

  it('fetches the content of an item and compares it with the digests', async () => {
    const carried = carry({ items: [{ ...PLAIN_ITEM, uris: [`ar://${AR_TXID}`] }] });
    const report = await verifyTx({
      txHash: carried.txHash,
      arweaveGatewayChain: [ARWEAVE],
      fetchOutbound: network(koios(carried), at(`${ARWEAVE}/${AR_TXID}`, CONTENT)).transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'checked' }]);
  });

  it('decrypts a sealed item for a recipient and checks the plaintext', async () => {
    const recipient = seed(50);
    const { item, ciphertext } = sealedTo(recipient, utf8('hello-world'));
    const carried = carry({ items: [item] });
    const report = await verifyTx({
      txHash: carried.txHash,
      arweaveGatewayChain: [ARWEAVE],
      decryption: [{ recipientSecretKey: recipient }],
      fetchOutbound: network(koios(carried), at(`${ARWEAVE}/${AR_TXID}`, ciphertext)).transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([
      { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
    ]);
  });
});

describe('verifyTx: the four verdicts', () => {
  const carried = carry({ items: [{ ...PLAIN_ITEM, uris: [`ar://${AR_TXID}`] }] });

  it('is pending below the confirmation threshold, and checks nothing further', async () => {
    const net = network(koios(carried, 14), at(`${ARWEAVE}/${AR_TXID}`, CONTENT));
    const report = await verifyTx({ txHash: carried.txHash, fetchOutbound: net.transport });
    expect(report.verdict).toBe('pending');
    expect(report.exitCode).toBe(3);
    expect(report.issues).toMatchObject([
      { code: 'INSUFFICIENT_CONFIRMATIONS', path: [], severity: 'info' },
    ]);
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(net.asked.filter((url) => url.startsWith(ARWEAVE))).toEqual([]);
  });

  it('is not pending at exactly the threshold', async () => {
    const report = await verifyTx({
      txHash: carried.txHash,
      confirmationDepthThreshold: 14,
      arweaveGatewayChain: [ARWEAVE],
      fetchOutbound: network(koios(carried, 14), at(`${ARWEAVE}/${AR_TXID}`, CONTENT)).transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.confirmationThreshold).toBe(14);
  });

  it('is unverifiable when no explorer answers', async () => {
    const report = await verifyTx({
      txHash: carried.txHash,
      fetchOutbound: network(() => answerStatus(503)).transport,
    });
    expect(report).toMatchObject({ verdict: 'unverifiable', exitCode: 2 });
    expect(report.issues.map((issue) => issue.code)).toEqual(['PROVIDER_UNAVAILABLE']);
    expect(report.record).toBeUndefined();
    expect(report.confirmationDepth).toBeUndefined();
  });

  it('is unverifiable when the explorer does not know the transaction', async () => {
    const report = await verifyTx({
      txHash: carried.txHash,
      fetchOutbound: network(() => answerJson([])).transport,
    });
    expect(report).toMatchObject({ verdict: 'unverifiable', exitCode: 2 });
    expect(report.issues.map((issue) => issue.code)).toEqual(['TX_NOT_FOUND']);
  });

  it('is unverifiable when the served bytes are another transaction', async () => {
    const other = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('other')) } }] });
    const report = await verifyTx({
      txHash: carried.txHash,
      fetchOutbound: network(koios({ txHash: carried.txHash, txCbor: other.txCbor })).transport,
    });
    expect(report).toMatchObject({ verdict: 'unverifiable', exitCode: 2 });
    expect(report.issues.map((issue) => issue.code)).toEqual(['TX_INTEGRITY_MISMATCH']);
    expect(report.record).toBeUndefined();
  });

  it('fails a transaction that carries no label 309: the bound bytes prove the absence', async () => {
    const bare = txCarrying(null);
    const report = await verifyTx({
      txHash: bare.txHash,
      fetchOutbound: network(koios(bare)).transport,
    });
    expect(report).toMatchObject({ verdict: 'failed', exitCode: 1, metadataLabels: [674] });
    expect(report.issues.map((issue) => issue.code)).toEqual(['METADATA_NOT_FOUND']);
  });

  it('fails a record whose signature does not verify', async () => {
    const broken = signed({ items: [PLAIN_ITEM] }, { break: true }).carried;
    const report = await verifyTx({
      txHash: broken.txHash,
      fetchOutbound: network(koios(broken)).transport,
    });
    expect(report).toMatchObject({ verdict: 'failed', exitCode: 1 });
    expect(report.issues).toMatchObject([{ code: 'SIGNATURE_INVALID', path: ['sigs', 0] }]);
    expect(report.signatures?.[0]?.verdict).toBe('invalid');
  });

  it('rejects with the reason of the signal when the caller aborts', async () => {
    const stop = new AbortController();
    const reason = new Error('the user closed the page');
    const run = verifyTx({
      txHash: carried.txHash,
      signal: stop.signal,
      fetchOutbound: (_url, options) =>
        new Promise((_resolve, reject) => {
          options.signal.addEventListener('abort', () => reject(options.signal.reason));
          stop.abort(reason);
        }),
    });
    await expect(run).rejects.toBe(reason);
  });
});

describe('signature algorithms this verifier does not check', () => {
  // -19 is registered and not implemented; -7 is outside the registry.
  it.each([-19, -7])(
    'alg %i is unsupported, said once, and never fails the record',
    async (alg) => {
      const { carried } = signed({ items: [PLAIN_ITEM] }, { alg });
      const report = await verifyTx({
        txHash: carried.txHash,
        fetchOutbound: network(koios(carried)).transport,
      });
      expect(report.verdict).toBe('valid');
      expect(report.signatures?.[0]?.verdict).toBe('unsupported');
      expect(report.issues).toMatchObject([
        { code: 'SIGNATURE_UNSUPPORTED', path: ['sigs', 0], severity: 'info' },
      ]);
    },
  );
});

describe('verifyResolved: a record body and chain facts from the caller', () => {
  const carried = carry({ items: [PLAIN_ITEM] });

  it('verifies the body without a request and says the chain facts are the caller’s', async () => {
    const net = network();
    const report = await verifyResolved({
      ...stated(carried),
      blockSlot: 7,
      fetchOutbound: net.transport,
    });
    expect(report).toMatchObject({
      verdict: 'valid',
      confirmationDepth: 50,
      block_time: 1700000000,
      block_slot: 7,
      chainFactSources: [
        { source: 'caller', confirmationDepth: 50, block_time: 1700000000, block_slot: 7 },
      ],
    });
    expect(report.txSummary).toBeUndefined();
    expect(net.asked).toEqual([]);
  });

  it('fails a body the structural validator refuses, with its issues', async () => {
    const report = await verifyResolved({ ...stated(carried), metadataCbor: Uint8Array.of(0xa0) });
    expect(report.verdict).toBe('failed');
    expect(report.issues.length).toBeGreaterThan(0);
    expect(report.issues.every((issue) => issue.severity === 'error')).toBe(true);
    expect(report.record).toBeUndefined();
  });

  it('is pending when the caller states a depth below the threshold', async () => {
    const report = await verifyResolved({ ...stated(carried), confirmationDepth: 3 });
    expect(report.verdict).toBe('pending');
  });

  describe('with the raw transaction', () => {
    it('refuses a slot the transaction cannot be in, as it refuses an explorer that states one', async () => {
      // The transaction of the vectors is valid in the slots from 1000 to 1999.
      const [served] = explorerVectors.vectors;
      const txCbor = hexToBytes(served!.responses[0]!.json[0]!.cbor!);
      const carriedBody = recordBodyCarriedBy(sliceTxComponents(txCbor));
      if (carriedBody.kind !== 'carried') throw new Error('the transaction carries a record');
      const inSlot = (blockSlot: number) =>
        verifyResolved({
          txHash: served!.input.txHash,
          txCbor,
          metadataCbor: carriedBody.body,
          confirmationDepth: 50,
          blockTime: 1700000000,
          blockSlot,
        });
      expect((await inSlot(1999)).verdict).toBe('valid');
      for (const slot of [999, 2000]) {
        const report = await inSlot(slot);
        expect(report.verdict).toBe('unverifiable');
        expect(report.issues.map((issue) => issue.code)).toEqual(['TX_INTEGRITY_MISMATCH']);
        expect(report.record).toBeUndefined();
        expect(report.txSummary).toBeUndefined();
      }
    });

    it('binds the body to the transaction and describes the transaction', async () => {
      const report = await verifyResolved({ ...stated(carried), txCbor: carried.txCbor });
      expect(report.verdict).toBe('valid');
      expect(report.metadataLabels).toEqual([309]);
      expect(report.txSummary).toBeDefined();
      expect(report.chainFactSources).toMatchObject([{ source: 'caller' }]);
    });

    it('is unverifiable when the bytes are another transaction', async () => {
      const other = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('other')) } }] });
      const report = await verifyResolved({ ...stated(carried), txCbor: other.txCbor });
      expect(report.verdict).toBe('unverifiable');
      expect(report.issues.map((issue) => issue.code)).toEqual(['TX_INTEGRITY_MISMATCH']);
      expect(report.record).toBeUndefined();
      expect(report.txSummary).toBeUndefined();
      expect(report.metadataLabels).toBeUndefined();
    });

    it('is unverifiable when the transaction carries another record than the supplied body', async () => {
      const other = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('other')) } }] });
      const report = await verifyResolved({
        ...stated(other),
        metadataCbor: carried.metadataCbor,
        txCbor: other.txCbor,
      });
      expect(report.verdict).toBe('unverifiable');
      expect(report.issues.map((issue) => issue.code)).toEqual(['TX_INTEGRITY_MISMATCH']);
      expect(report.record).toBeUndefined();
      expect(report.txSummary).toBeUndefined();
      expect(report.metadataLabels).toBeUndefined();
    });

    it('fails when the transaction carries no label 309', async () => {
      const bare = txCarrying(null);
      const report = await verifyResolved({
        ...stated(carried),
        txHash: bare.txHash,
        txCbor: bare.txCbor,
      });
      expect(report.verdict).toBe('failed');
      expect(report.issues.map((issue) => issue.code)).toEqual(['METADATA_NOT_FOUND']);
    });

    it('is unverifiable when the transaction belongs to another network', async () => {
      const testnet = carry({ items: [PLAIN_ITEM] }, { networkId: 0 });
      const mainnetRun = await verifyResolved({ ...stated(testnet), txCbor: testnet.txCbor });
      expect(mainnetRun.verdict).toBe('unverifiable');
      expect(mainnetRun.issues.map((issue) => issue.code)).toEqual(['TX_INTEGRITY_MISMATCH']);

      const preprodRun = await verifyResolved({
        ...stated(testnet),
        txCbor: testnet.txCbor,
        cardanoNetwork: 'preprod',
      });
      expect(preprodRun).toMatchObject({ verdict: 'valid', network: 'cardano:preprod' });
    });
  });
});

describe('conformance profiles', () => {
  it('a core run skips signatures and says so', async () => {
    const { carried } = signed({ items: [PLAIN_ITEM] }, { break: true });
    const report = await verifyResolved({ ...stated(carried), profile: 'core' });
    expect(report.verdict).toBe('valid');
    expect(report.signatures).toBeUndefined();
    expect(report.issues).toMatchObject([
      { code: 'OUT_OF_PROFILE_SKIPPED', path: ['sigs'], severity: 'info' },
    ]);
  });

  it('a run without a keyring never fetches the ciphertext of a sealed item', async () => {
    const { item, ciphertext } = sealedTo(seed(50), utf8('secret'));
    const carried = carry({ items: [item] });
    const net = network(at(`${ARWEAVE}/${AR_TXID}`, ciphertext));
    const report = await verifyResolved({ ...stated(carried), fetchOutbound: net.transport });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(net.asked).toEqual([]);
  });

  it('a keyring under a profile that does not decrypt is reported as unused', async () => {
    const recipient = seed(50);
    const { item, ciphertext } = sealedTo(recipient, utf8('secret'));
    const carried = carry({ items: [item] });
    const net = network(at(`${ARWEAVE}/${AR_TXID}`, ciphertext));
    for (const profile of ['signed', 'sealed'] as const) {
      const report = await verifyResolved({
        ...stated(carried),
        profile,
        decryption: [{ recipientSecretKey: recipient }],
        fetchOutbound: net.transport,
      });
      expect(report.verdict).toBe('valid');
      expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
      expect(report.issues).toMatchObject([
        { code: 'OUT_OF_PROFILE_SKIPPED', path: ['items', 0, 'enc'], severity: 'info' },
      ]);
    }
    expect(net.asked).toEqual([]);
  });
});
