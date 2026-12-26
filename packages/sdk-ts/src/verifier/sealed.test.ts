// Sealed items through the public entry points: the two key paths, what each
// way of failing says about the record, that the order of the keyring does
// not matter, and when plaintext is handed to the caller.

import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';
import { x25519PublicKey } from '@cardanowall/crypto-core/kem';
import {
  derivePassphraseCek,
  eciesSealedPoeWrap,
  passphraseSealedPoeSeal,
} from '@cardanowall/crypto-core/sealed-poe';
import {
  eciesSealedPoeWrapDeterministic,
  passphraseSealedPoeSealDeterministic,
} from '@cardanowall/crypto-core/testing';

import {
  ARWEAVE,
  AR_TXID,
  AR_TXID_2,
  IPFS,
  at,
  carry,
  network,
  permutations,
  rawCid,
  seed,
  utf8,
  type Carried,
  type Route,
} from '../../tests/_support/records';
import type { VerifyReport, VerifyResolvedInput } from './types';
import { verifyResolved } from './verify';

// The real derivation, counted.
vi.mock('@cardanowall/crypto-core/sealed-poe', async (importOriginal) => {
  const real = await importOriginal<typeof import('@cardanowall/crypto-core/sealed-poe')>();
  return { ...real, derivePassphraseCek: vi.fn(real.derivePassphraseCek) };
});

const PLAINTEXT = utf8('for the recipient only');
const HASHES = { 'sha2-256': sha256(PLAINTEXT) };
const AR = `ar://${AR_TXID}`;
const AR_URL = `${ARWEAVE}/${AR_TXID}`;

const RECIPIENT = seed(50);
const STRANGER = seed(51);
const ANOTHER_STRANGER = seed(52);

function sealToRecipient() {
  const { envelope, ciphertext } = eciesSealedPoeWrap({
    plaintext: PLAINTEXT,
    hashes: HASHES,
    recipientPublicKeys: [x25519PublicKey({ secretKey: RECIPIENT })],
    kem: 'x25519',
  });
  return { enc: envelope, ciphertext };
}

// What a dishonest sender publishes: an envelope bound to the digests of one
// content beside a body that holds another. Sealing refuses to produce that,
// so it is put together from two seals under the same secrets: every chunk
// authenticates, and the content is not the one the record names.
const OTHER_PLAINTEXT = utf8('not the content the record names');
const OTHER_HASHES = { 'sha2-256': sha256(OTHER_PLAINTEXT) };

function sealOtherContentToRecipient() {
  const secrets = {
    recipientPublicKeys: [x25519PublicKey({ secretKey: RECIPIENT })],
    kem: 'x25519' as const,
    cek: new Uint8Array(32).fill(0xc1),
    nonce: new Uint8Array(24).fill(0x24),
    ephemeralSecrets: [seed(41)],
  };
  const claimed = eciesSealedPoeWrapDeterministic({
    ...secrets,
    plaintext: PLAINTEXT,
    hashes: HASHES,
  });
  const other = eciesSealedPoeWrapDeterministic({
    ...secrets,
    plaintext: OTHER_PLAINTEXT,
    hashes: OTHER_HASHES,
  });
  return { enc: claimed.envelope, ciphertext: other.ciphertext };
}

function run(
  carried: Carried,
  options: Partial<VerifyResolvedInput> & { readonly routes?: Route[] } = {},
): Promise<VerifyReport> {
  const { routes = [], ...rest } = options;
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    arweaveGatewayChain: [ARWEAVE],
    ipfsGatewayChain: [IPFS],
    fetchOutbound: network(...routes).transport,
    ...rest,
  });
}

const codesAt = (report: VerifyReport) =>
  report.issues.map((issue) => `${issue.code} ${issue.severity} ${issue.path.join('.')}`);

function broken(bytes: Uint8Array): Uint8Array {
  const out = Uint8Array.from(bytes);
  out[out.length - 1]! ^= 0x01;
  return out;
}

describe('an item sealed to recipient keys', () => {
  const { enc, ciphertext } = sealToRecipient();
  const carried = carry({ items: [{ hashes: HASHES, uris: [AR], enc }] });
  const recipient = [{ recipientSecretKey: RECIPIENT }];

  it('opens for a recipient, from the supplied ciphertext and without a request', async () => {
    const net = network(at(AR_URL, ciphertext));
    const report = await run(carried, {
      decryption: recipient,
      ciphertextBytes: { 0: ciphertext },
      fetchOutbound: net.transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([
      { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
    ]);
    expect(net.asked).toEqual([]);
  });

  it('opens whichever place the right key has in the keyring', async () => {
    for (const keys of permutations([STRANGER, RECIPIENT, ANOTHER_STRANGER])) {
      const report = await run(carried, {
        decryption: keys.map((recipientSecretKey) => ({ recipientSecretKey })),
        routes: [at(AR_URL, ciphertext)],
      });
      expect(report.verdict).toBe('valid');
      expect(report.issues).toEqual([]);
    }
  });

  it('a key that is no recipient leaves the run without a verdict on the record', async () => {
    const report = await run(carried, {
      decryption: [{ recipientSecretKey: STRANGER }],
      ciphertextBytes: { 0: ciphertext },
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'WRONG_RECIPIENT_KEY' },
      },
    ]);
    expect(codesAt(report)).toEqual(['WRONG_RECIPIENT_KEY error items.0.enc']);
  });

  it('supplied ciphertext that the right key cannot open condemns the record', async () => {
    const report = await run(carried, {
      decryption: recipient,
      ciphertextBytes: { 0: broken(ciphertext) },
    });
    expect(report.verdict).toBe('failed');
    expect(report.items).toEqual([
      { contentCheck: 'mismatched', decryption: { decrypted: false, code: 'TAMPERED_CIPHERTEXT' } },
    ]);
    expect(codesAt(report)).toEqual(['TAMPERED_CIPHERTEXT error items.0.enc']);
  });

  it('the same from a gateway speaks against the gateway', async () => {
    const report = await run(carried, {
      decryption: recipient,
      routes: [at(AR_URL, broken(ciphertext))],
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'CIPHERTEXT_UNAVAILABLE' },
      },
    ]);
    expect(codesAt(report)).toEqual([
      'CIPHERTEXT_UNAVAILABLE error items.0',
      'URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0',
    ]);
  });

  it('and condemns the record when the bytes are verified against their address', async () => {
    const altered = broken(ciphertext);
    const bound = carry({
      items: [{ hashes: HASHES, uris: [`ipfs://${rawCid(altered)}`], enc }],
    });
    const report = await run(bound, {
      decryption: recipient,
      routes: [at(`${IPFS}/ipfs/${rawCid(altered)}`, altered)],
    });
    expect(report.verdict).toBe('failed');
    expect(codesAt(report)).toEqual(['TAMPERED_CIPHERTEXT error items.0.enc']);
  });

  it('a good copy is found behind a bad one, in either order of the URIs', async () => {
    const routes = [at(AR_URL, broken(ciphertext)), at(`${ARWEAVE}/${AR_TXID_2}`, ciphertext)];
    for (const uris of permutations([AR, `ar://${AR_TXID_2}`])) {
      const report = await run(carry({ items: [{ hashes: HASHES, uris, enc }] }), {
        decryption: recipient,
        routes,
      });
      expect(report.verdict).toBe('valid');
      expect(report.items[0]?.contentCheck).toBe('checked');
    }
  });

  it('plaintext that does not have the digests of the item fails the record, whoever served it', async () => {
    const sealed = sealOtherContentToRecipient();
    const seen: number[] = [];
    const report = await run(carry({ items: [{ hashes: HASHES, uris: [AR], enc: sealed.enc }] }), {
      decryption: recipient,
      routes: [at(AR_URL, sealed.ciphertext)],
      onPlaintext: (index) => void seen.push(index),
    });
    expect(seen).toEqual([]);
    expect(report.verdict).toBe('failed');
    expect(report.items).toEqual([
      {
        contentCheck: 'mismatched',
        decryption: { decrypted: true, plaintextHashOk: false, code: 'URI_INTEGRITY_MISMATCH' },
      },
    ]);
    expect(codesAt(report)).toEqual(['URI_INTEGRITY_MISMATCH error items.0']);
  });

  it('ciphertext that cannot be obtained leaves the item unchecked', async () => {
    const report = await run(carried, { decryption: recipient });
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual([
      'CIPHERTEXT_UNAVAILABLE error items.0',
      'URI_FETCH_FAILED warning items.0.uris.0',
    ]);
  });

  it('ciphertext above the byte ceiling leaves the item unchecked, and its URI says why', async () => {
    const report = await run(carried, {
      decryption: recipient,
      routes: [at(AR_URL, ciphertext)],
      limits: { maxFetchBytes: ciphertext.length - 1 },
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'CIPHERTEXT_UNAVAILABLE' },
      },
    ]);
    expect(codesAt(report)).toEqual([
      'CIPHERTEXT_UNAVAILABLE error items.0',
      'CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0',
    ]);
  });

  it('with fetching off and nothing supplied, the item is not looked at', async () => {
    const report = await run(carried, { decryption: recipient, fetchContent: false });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([
      { contentCheck: 'not_checked', decryption: { decrypted: false } },
    ]);
    expect(report.issues).toEqual([]);
  });

  it('a keyring of passphrases cannot open it, and supplied ciphertext is reported as unused', async () => {
    const report = await run(carried, {
      decryption: [{ passphrase: 'a passphrase' }],
      ciphertextBytes: { 0: ciphertext },
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'WRONG_DECRYPTION_INPUT_SHAPE' },
      },
    ]);
    expect(codesAt(report)).toEqual([
      'WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc',
      'OUT_OF_PROFILE_SKIPPED info items.0.enc',
    ]);
  });

  it('ciphertext supplied for an item that is not sealed is reported as unused', async () => {
    const mixed = carry({ items: [{ hashes: HASHES, uris: [AR], enc }, { hashes: HASHES }] });
    const report = await run(mixed, {
      decryption: recipient,
      ciphertextBytes: { 0: ciphertext, 1: ciphertext, 5: ciphertext },
    });
    expect(report.verdict).toBe('valid');
    expect(codesAt(report)).toEqual([
      'OUT_OF_PROFILE_SKIPPED info items.1.enc',
      'OUT_OF_PROFILE_SKIPPED info items.5.enc',
    ]);
  });
});

// Argon2id at the floor the registry allows takes a good part of a second per
// key, and several times that on a busy machine.
describe('an item sealed to a passphrase', { timeout: 60_000 }, () => {
  // The registry floor of Argon2id; one worker keeps the suite quick.
  const params = { m: 65536, t: 3, p: 1 };
  const PASSPHRASE = 'correct horse battery staple';
  let carriedItem: { hashes: typeof HASHES; uris: string[]; enc: unknown };
  let carried: Carried;
  let blob: Uint8Array;

  beforeAll(async () => {
    const sealed = await passphraseSealedPoeSeal({
      plaintext: PLAINTEXT,
      hashes: HASHES,
      passphrase: PASSPHRASE,
      params,
    });
    blob = sealed.blob;
    carriedItem = { hashes: HASHES, uris: [AR], enc: sealed.envelope };
    carried = carry({ items: [carriedItem] });
  });

  it('opens with the passphrase, whichever place it has in the keyring', async () => {
    for (const keyring of permutations(['not the passphrase', PASSPHRASE])) {
      const report = await run(carried, {
        decryption: keyring.map((passphrase) => ({ passphrase })),
        routes: [at(AR_URL, blob)],
      });
      expect(report.verdict).toBe('valid');
      expect(report.items).toEqual([
        { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } },
      ]);
      expect(report.issues).toEqual([]);
    }
  });

  describe('costs a key derivation', () => {
    const derivedFrom = () =>
      vi.mocked(derivePassphraseCek).mock.calls.map(([args]) => args.passphrase);
    const keyring = [{ passphrase: 'not the passphrase' }, { passphrase: PASSPHRASE }];

    beforeEach(() => {
      vi.mocked(derivePassphraseCek).mockClear();
    });

    it('only for bytes that are long enough to be a ciphertext', async () => {
      const report = await run(carried, {
        decryption: keyring,
        routes: [at(AR_URL, blob.subarray(0, 47))],
      });
      expect(derivedFrom()).toEqual([]);
      expect(report.items).toEqual([
        {
          contentCheck: 'not_checked',
          decryption: { decrypted: false, code: 'CIPHERTEXT_UNAVAILABLE' },
        },
      ]);

      await run(carried, {
        decryption: [{ passphrase: PASSPHRASE }],
        routes: [at(AR_URL, blob.subarray(0, 48))],
      });
      expect(derivedFrom()).toEqual([PASSPHRASE]);
    });

    it('once per passphrase, however many copies of the item are judged', async () => {
      const twice = carry({
        items: [{ ...carriedItem, uris: [AR, `ar://${AR_TXID_2}`] }],
      });
      const damagedElsewhere = Uint8Array.from(blob);
      damagedElsewhere[damagedElsewhere.length - 2]! ^= 0x01;
      const report = await run(twice, {
        decryption: keyring,
        routes: [at(AR_URL, broken(blob)), at(`${ARWEAVE}/${AR_TXID_2}`, damagedElsewhere)],
      });
      expect(report.auditTrail.map((call) => [call.status, call.bytes])).toEqual([
        [200, blob.length],
        [200, blob.length],
      ]);
      expect(derivedFrom()).toEqual(['not the passphrase', PASSPHRASE]);
      expect(report.verdict).toBe('unverifiable');
    });
  });

  it('cannot tell a wrong passphrase from altered ciphertext, and does not blame the record', async () => {
    const report = await run(carried, {
      decryption: [{ passphrase: 'not the passphrase' }],
      ciphertextBytes: { 0: blob },
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'TAMPERED_CIPHERTEXT' },
      },
    ]);
    expect(codesAt(report)).toEqual(['TAMPERED_CIPHERTEXT error items.0.enc']);
  });

  it('blames the record once the passphrase is proven right and the stream is broken', async () => {
    const report = await run(carried, {
      decryption: [{ passphrase: PASSPHRASE }],
      ciphertextBytes: { 0: broken(blob) },
    });
    expect(report.verdict).toBe('failed');
    expect(report.items).toEqual([
      { contentCheck: 'mismatched', decryption: { decrypted: false, code: 'TAMPERED_CIPHERTEXT' } },
    ]);
  });

  it('holds a copy at its own content address against the record once another one opened', async () => {
    // No passphrase opens bytes with another key commitment. Alone they leave
    // the item undecided; beside a copy that opened they are wrong bytes, and
    // the address says that the record itself names them.
    const foreign = new Uint8Array(100).fill(0x37);
    const cid = rawCid(foreign);
    for (const uris of permutations([AR, `ipfs://${cid}`])) {
      const report = await run(carry({ items: [{ ...carriedItem, uris }] }), {
        decryption: [{ passphrase: PASSPHRASE }],
        routes: [at(AR_URL, blob), at(`${IPFS}/ipfs/${cid}`, foreign)],
      });
      expect(report.verdict).toBe('failed');
      expect(codesAt(report)).toEqual(['TAMPERED_CIPHERTEXT error items.0.enc']);
    }

    // Where nothing shows that the address names them, the gateway is at fault.
    const report = await run(
      carry({ items: [{ ...carriedItem, uris: [`ar://${AR_TXID_2}`, AR] }] }),
      {
        decryption: [{ passphrase: PASSPHRASE }],
        routes: [at(`${ARWEAVE}/${AR_TXID_2}`, foreign), at(AR_URL, blob)],
      },
    );
    expect(report.verdict).toBe('valid');
    expect(codesAt(report)).toEqual(['URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0']);
  });

  it('plaintext that does not have the digests of the item fails the record', async () => {
    // The commitment of the honest seal in front of the stream of another
    // content under the same key: the passphrase is proven right, every chunk
    // authenticates, and the content is not the one the record names.
    const secrets = {
      passphrase: PASSPHRASE,
      params,
      salt: new Uint8Array(16).fill(0x42),
      nonce: new Uint8Array(24).fill(0x24),
    };
    const claimed = await passphraseSealedPoeSealDeterministic({
      ...secrets,
      plaintext: PLAINTEXT,
      hashes: HASHES,
    });
    const other = await passphraseSealedPoeSealDeterministic({
      ...secrets,
      plaintext: OTHER_PLAINTEXT,
      hashes: OTHER_HASHES,
    });
    const blobOfOther = Uint8Array.from([
      ...claimed.blob.subarray(0, 32),
      ...other.blob.subarray(32),
    ]);
    const seen: number[] = [];
    const report = await run(
      carry({ items: [{ hashes: HASHES, uris: [AR], enc: claimed.envelope }] }),
      {
        decryption: [{ passphrase: 'not the passphrase' }, { passphrase: PASSPHRASE }],
        routes: [at(AR_URL, blobOfOther)],
        onPlaintext: (index) => void seen.push(index),
      },
    );
    expect(seen).toEqual([]);
    expect(report.verdict).toBe('failed');
    expect(report.items).toEqual([
      {
        contentCheck: 'mismatched',
        decryption: { decrypted: true, plaintextHashOk: false, code: 'URI_INTEGRITY_MISMATCH' },
      },
    ]);
    expect(codesAt(report)).toEqual(['URI_INTEGRITY_MISMATCH error items.0']);
  });

  it('a passphrase that is empty after normalisation is refused before anything is fetched', async () => {
    const net = network(at(AR_URL, blob));
    const report = await run(carried, {
      decryption: [{ passphrase: '  \u3000 ' }],
      fetchOutbound: net.transport,
    });
    expect(net.asked).toEqual([]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([
      {
        contentCheck: 'not_checked',
        decryption: { decrypted: false, code: 'ENC_PASSPHRASE_EMPTY' },
      },
    ]);
    expect(codesAt(report)).toEqual(['ENC_PASSPHRASE_EMPTY error items.0.enc']);
  });

  it('and is of no interest beside a passphrase that opens the item', async () => {
    const report = await run(carried, {
      decryption: [{ passphrase: ' ' }, { passphrase: PASSPHRASE }],
      ciphertextBytes: { 0: blob },
    });
    expect(report.verdict).toBe('valid');
    expect(report.issues).toEqual([]);
  });

  it('a keyring of recipient keys cannot open it', async () => {
    const report = await run(carried, {
      decryption: [{ recipientSecretKey: RECIPIENT }],
      routes: [at(AR_URL, blob)],
    });
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual(['WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc']);
  });
});
