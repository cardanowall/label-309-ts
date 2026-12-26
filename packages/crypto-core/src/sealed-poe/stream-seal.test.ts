// The high-level streaming seal / unwrap wrappers (`sealStream` /
// `unwrapStream`). The streamed output MUST be byte-identical to the buffered
// `eciesSealedPoeWrap` / `eciesSealedPoeUnwrap` path, so the byte-parity tests
// use the pinned vectors (`wrap-*.json`, `unwrap-*.json`) as the oracle. The
// load-bearing proof is that source read boundaries are NOT STREAM chunk
// boundaries, so the streamed plaintext is fed in odd-sized producer chunks
// (1 B, 65535, 65537, exact 64 KiB, exact 2×64 KiB) and the concatenated
// ciphertext is asserted against the buffered output. The rest pins how a
// stream ends: normally only for an item that opened in full, with a
// `SealedStreamError` naming the reason otherwise.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';

import { x25519PublicKey } from '../kem/x25519';
import { eciesSealedPoeWrapDeterministic, sealStreamDeterministic } from '../testing';

import type { ItemHashes } from './content-hashes';
import { EciesSealedPoeError, SealedStreamError } from './errors';
import { CHUNK_SIZE, SEALED_CHUNK_SIZE } from './stream';
import { sealStream, unwrapStream } from './stream-seal';
import { eciesSealedPoeUnwrap } from './unwrap';
import {
  eciesSealedPoeWrap,
  SEALED_POE_AEAD,
  type Mlkem768X25519Slot,
  type SealedEnvelope,
  type X25519Slot,
} from './wrap';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.resolve(here, '../../tests/fixtures/sealed-poe');

function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0);
  if (hex.length % 2 !== 0) throw new Error(`hexToBytes: odd-length hex ${hex.length}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hashesFromHex(hashes: Record<string, string>): ItemHashes {
  return Object.fromEntries(Object.entries(hashes).map(([alg, hex]) => [alg, hexToBytes(hex)]));
}

function patterned(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 7 + 3) & 0xff;
  return out;
}

// A producer that hands `bytes` over in fixed-size reads (the source's read
// boundaries, deliberately NOT aligned to CHUNK_SIZE). A `readSize` of 0 yields
// the whole buffer in one read; an empty buffer yields nothing at all.
async function* chunkedSource(bytes: Uint8Array, readSize: number): AsyncGenerator<Uint8Array> {
  if (bytes.length === 0) return;
  const step = readSize <= 0 ? bytes.length : readSize;
  for (let off = 0; off < bytes.length; off += step) {
    yield bytes.subarray(off, Math.min(off + step, bytes.length));
  }
}

async function collect(iter: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let total = 0;
  for await (const part of iter) {
    parts.push(part);
    total += part.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

// The producer read sizes that exercise the R1 EOF-lookahead boundaries: each
// straddles or aligns to CHUNK_SIZE differently, so the re-chunker's pending /
// final-flag logic is driven across every boundary class.
const READ_SIZES = [1, 65535, 65537, CHUNK_SIZE, 2 * CHUNK_SIZE, 0];

// ---------------------------------------------------------------------------
// Seal byte-parity against the pinned wrap-*.json vectors
// ---------------------------------------------------------------------------

interface WrapVector {
  name: string;
  recipient_publics_hex: string[];
  ephemeral_secrets_hex: string[];
  cek_hex: string;
  nonce_hex: string;
  plaintext_hex: string;
  hashes: Record<string, string>;
  expected_slots_mac_hex: string;
  expected_ciphertext_hex: string;
}

function loadWrap(filename: string): WrapVector {
  return (
    JSON.parse(fs.readFileSync(path.join(fixturesDir, filename), 'utf8')) as { vector: WrapVector }
  ).vector;
}

describe('sealStream — byte-identical ciphertext against pinned wrap vectors', () => {
  for (const file of ['wrap-n1-empty.json', 'wrap-n3.json', 'wrap-n32.json']) {
    const vector = loadWrap(file);
    const plaintext = hexToBytes(vector.plaintext_hex);
    // Feed the same plaintext through the stream in several producer chunkings;
    // every one must reproduce the pinned ciphertext byte-for-byte.
    for (const readSize of READ_SIZES) {
      it(`${vector.name}: producer reads of ${readSize || 'whole'} → pinned ciphertext`, async () => {
        const { envelope, ciphertext } = await sealStreamDeterministic({
          plaintext: chunkedSource(plaintext, readSize),
          recipientPublicKeys: vector.recipient_publics_hex.map(hexToBytes),
          hashes: hashesFromHex(vector.hashes),
          cek: hexToBytes(vector.cek_hex),
          nonce: hexToBytes(vector.nonce_hex),
          ephemeralSecrets: vector.ephemeral_secrets_hex.map(hexToBytes),
          kem: 'x25519',
        });
        // The envelope is resolved up front and matches the buffered wrap.
        expect(envelope.kem).toBe('x25519');
        expect(bytesToHex(envelope.slots_mac)).toBe(vector.expected_slots_mac_hex);
        // The streamed body is byte-identical to the pinned ciphertext.
        expect(bytesToHex(await collect(ciphertext))).toBe(vector.expected_ciphertext_hex);
      });
    }
  }
});

// ---------------------------------------------------------------------------
// Seal byte-parity against the buffered path across the 64 KiB chunk boundary.
// No vector covers a multi-chunk plaintext, so the buffered
// eciesSealedPoeWrap (itself pinned by wrap.kat.test.ts) is the equivalence
// oracle — the standard incremental-vs-whole proof, zero new vectors.
// ---------------------------------------------------------------------------

describe('sealStream — equals the buffered seal across the chunk boundary', () => {
  // Deterministic envelope inputs so the buffered and streamed seals are fully
  // byte-identical and the only variable is the producer chunking: a fixed CEK,
  // nonce, AND ephemeral secret (otherwise the random epk per call would change
  // the slots_mac even though the body ciphertext, keyed only by CEK+nonce, stays
  // the same).
  const priv = new Uint8Array(32).fill(0x11);
  const recipientPublicKeys = [x25519PublicKey({ secretKey: priv })];
  const cek = new Uint8Array(32).fill(0x22);
  const nonce = new Uint8Array(24).fill(0x33);
  const ephemeralSecrets = [new Uint8Array(32).fill(0x44)];

  const lengths: Array<{ name: string; length: number }> = [
    { name: 'empty', length: 0 },
    { name: '1 byte', length: 1 },
    { name: 'one below the boundary', length: CHUNK_SIZE - 1 },
    { name: 'exactly one chunk', length: CHUNK_SIZE },
    { name: 'one over the boundary', length: CHUNK_SIZE + 1 },
    { name: 'exactly two chunks', length: 2 * CHUNK_SIZE },
    { name: 'two chunks plus a tail', length: 2 * CHUNK_SIZE + 777 },
  ];

  for (const { name, length } of lengths) {
    const plaintext = patterned(length);
    const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
    const buffered = eciesSealedPoeWrapDeterministic({
      plaintext,
      hashes,
      recipientPublicKeys,
      cek,
      nonce,
      ephemeralSecrets,
      kem: 'x25519',
    });
    for (const readSize of READ_SIZES) {
      it(`${name} (${length} B), producer reads of ${readSize || 'whole'}`, async () => {
        const { envelope, ciphertext } = await sealStreamDeterministic({
          plaintext: chunkedSource(plaintext, readSize),
          recipientPublicKeys,
          hashes,
          cek,
          nonce,
          ephemeralSecrets,
          kem: 'x25519',
        });
        expect(bytesToHex(envelope.slots_mac)).toBe(bytesToHex(buffered.envelope.slots_mac));
        expect(bytesToHex(await collect(ciphertext))).toBe(bytesToHex(buffered.ciphertext));
      });
    }
  }
});

// ---------------------------------------------------------------------------
// Unwrap byte-parity against the pinned unwrap-*.json vectors
// ---------------------------------------------------------------------------

interface SlotHex {
  epk_hex?: string;
  kem_ct_hex?: string;
  wrap_hex: string;
}

interface EnvelopeHex {
  scheme: number;
  aead: string;
  kem: string;
  nonce_hex: string;
  slots: SlotHex[];
  slots_mac_hex: string;
}

interface UnwrapVector {
  name: string;
  recipient_secrets_hex: string[];
  hashes: Record<string, string>;
  envelope: EnvelopeHex;
  ciphertext_hex: string;
  expected_plaintext_hex: string;
}

function loadUnwrap(filename: string): UnwrapVector {
  return (
    JSON.parse(fs.readFileSync(path.join(fixturesDir, filename), 'utf8')) as {
      vector: UnwrapVector;
    }
  ).vector;
}

function envelopeFromHex(env: EnvelopeHex): SealedEnvelope {
  if (env.kem === 'mlkem768x25519') {
    const slots: Mlkem768X25519Slot[] = env.slots.map((s) => ({
      kem_ct: hexToBytes(s.kem_ct_hex ?? ''),
      wrap: hexToBytes(s.wrap_hex),
    }));
    return {
      scheme: env.scheme as 1,
      aead: env.aead as typeof SEALED_POE_AEAD,
      kem: 'mlkem768x25519',
      nonce: hexToBytes(env.nonce_hex),
      slots,
      slots_mac: hexToBytes(env.slots_mac_hex),
    };
  }
  const slots: X25519Slot[] = env.slots.map((s) => ({
    epk: hexToBytes(s.epk_hex ?? ''),
    wrap: hexToBytes(s.wrap_hex),
  }));
  return {
    scheme: env.scheme as 1,
    aead: env.aead as typeof SEALED_POE_AEAD,
    kem: 'x25519',
    nonce: hexToBytes(env.nonce_hex),
    slots,
    slots_mac: hexToBytes(env.slots_mac_hex),
  };
}

describe('unwrapStream — byte-identical plaintext against pinned unwrap vectors', () => {
  for (const file of ['unwrap-n1-empty.json', 'unwrap-n3.json', 'unwrap-n32.json']) {
    const vector = loadUnwrap(file);
    const envelope = envelopeFromHex(vector.envelope);
    const ciphertext = hexToBytes(vector.ciphertext_hex);
    const hashes = hashesFromHex(vector.hashes);
    const recipientSecretKey = hexToBytes(vector.recipient_secrets_hex[0]!);
    for (const readSize of READ_SIZES) {
      it(`${vector.name}: ciphertext reads of ${readSize || 'whole'} → pinned plaintext`, async () => {
        const { plaintext } = unwrapStream({
          envelope,
          ciphertext: chunkedSource(ciphertext, readSize),
          hashes,
          keys: { recipientSecretKey },
        });
        expect(bytesToHex(await collect(plaintext))).toBe(vector.expected_plaintext_hex);
      });
    }
  }
});

// ---------------------------------------------------------------------------
// Unwrap byte-parity against the buffered path across the chunk boundary
// ---------------------------------------------------------------------------

describe('unwrapStream — equals the buffered unwrap across the chunk boundary', () => {
  const priv = new Uint8Array(32).fill(0x44);
  const recipientPublicKeys = [x25519PublicKey({ secretKey: priv })];

  const lengths = [
    0,
    1,
    CHUNK_SIZE - 1,
    CHUNK_SIZE,
    CHUNK_SIZE + 1,
    2 * CHUNK_SIZE,
    2 * CHUNK_SIZE + 5,
  ];
  for (const length of lengths) {
    const plaintext = patterned(length);
    const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
    const sealed = eciesSealedPoeWrap({ plaintext, hashes, recipientPublicKeys, kem: 'x25519' });
    for (const readSize of READ_SIZES) {
      it(`${length} B, ciphertext reads of ${readSize || 'whole'}`, async () => {
        const { plaintext: out } = unwrapStream({
          envelope: sealed.envelope,
          ciphertext: chunkedSource(sealed.ciphertext, readSize),
          hashes,
          keys: { recipientSecretKey: priv },
        });
        const recovered = await collect(out);
        expect(bytesToHex(recovered)).toBe(bytesToHex(plaintext));
        // And the buffered unwrap recovers the same bytes (oracle cross-check).
        const buffered = eciesSealedPoeUnwrap({
          envelope: sealed.envelope,
          ciphertext: sealed.ciphertext,
          hashes,
          recipientSecretKey: priv,
        });
        expect(buffered.matched).toBe(true);
        if (buffered.matched) expect(bytesToHex(buffered.plaintext)).toBe(bytesToHex(recovered));
      });
    }
  }
});

// ---------------------------------------------------------------------------
// How a plaintext stream ends
// ---------------------------------------------------------------------------

// Drains `iter` and reports how it ended: the bytes handed out before the end,
// and the error that ended it (undefined for a normal end).
async function drain(
  iter: AsyncIterable<Uint8Array>,
): Promise<{ released: Uint8Array; error: unknown }> {
  const parts: Uint8Array[] = [];
  let error: unknown;
  try {
    for await (const part of iter) parts.push(part);
  } catch (e) {
    error = e;
  }
  const released = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let off = 0;
  for (const part of parts) {
    released.set(part, off);
    off += part.length;
  }
  return { released, error };
}

describe('unwrapStream: every ending but a full open throws a SealedStreamError', () => {
  const priv = new Uint8Array(32).fill(0x55);
  const recipientPublicKeys = [
    x25519PublicKey({ secretKey: priv }),
    x25519PublicKey({ secretKey: new Uint8Array(32).fill(0x56) }),
  ];
  const plaintext = patterned(CHUNK_SIZE + 100); // spans two chunks
  const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
  const sealed = eciesSealedPoeWrap({ plaintext, hashes, recipientPublicKeys, kem: 'x25519' });

  const open = (
    overrides: Partial<Parameters<typeof unwrapStream>[0]>,
  ): AsyncIterable<Uint8Array> =>
    unwrapStream({
      envelope: sealed.envelope,
      ciphertext: chunkedSource(sealed.ciphertext, 12345),
      hashes,
      keys: { recipientSecretKey: priv },
      ...overrides,
    }).plaintext;

  const endings: Array<{ name: string; ciphertext: Uint8Array; released: number }> = [
    {
      name: 'a flipped byte in the first chunk',
      ciphertext: Uint8Array.from(sealed.ciphertext, (b, i) => (i === 3 ? b ^ 0x80 : b)),
      released: 0,
    },
    {
      name: 'a flipped byte in the last chunk',
      ciphertext: Uint8Array.from(sealed.ciphertext, (b, i) =>
        i === SEALED_CHUNK_SIZE + 5 ? b ^ 0x01 : b,
      ),
      released: CHUNK_SIZE,
    },
    {
      name: 'a body cut after its first chunk',
      ciphertext: sealed.ciphertext.subarray(0, SEALED_CHUNK_SIZE),
      released: 0,
    },
    {
      name: 'a body cut inside its last chunk',
      ciphertext: sealed.ciphertext.subarray(0, sealed.ciphertext.length - 1),
      released: CHUNK_SIZE,
    },
    {
      name: 'bytes after the last chunk',
      ciphertext: Uint8Array.of(...sealed.ciphertext, 0x00),
      released: CHUNK_SIZE,
    },
    { name: 'no bytes at all', ciphertext: new Uint8Array(0), released: 0 },
  ];

  it.each(endings)('$name: TAMPERED_CIPHERTEXT', async ({ ciphertext, released }) => {
    const ending = await drain(open({ ciphertext: chunkedSource(ciphertext, 12345) }));
    expect(ending.error).toBeInstanceOf(SealedStreamError);
    expect(ending.error).toMatchObject({ reason: 'TAMPERED_CIPHERTEXT' });
    // Only whole authenticated chunks before the fault were handed out, and
    // never the last one.
    expect(bytesToHex(ending.released)).toBe(bytesToHex(plaintext.subarray(0, released)));
  });

  it('a key that opens no slot: WRONG_RECIPIENT_KEY before any plaintext', async () => {
    const ending = await drain(
      open({ keys: { recipientSecretKey: new Uint8Array(32).fill(0x66) } }),
    );
    expect(ending.error).toBeInstanceOf(SealedStreamError);
    expect(ending.error).toMatchObject({ reason: 'WRONG_RECIPIENT_KEY' });
    expect(ending.released.length).toBe(0);
  });

  it('an altered slots_mac: TAMPERED_HEADER before any plaintext', async () => {
    const slotsMac = Uint8Array.from(sealed.envelope.slots_mac);
    slotsMac[0]! ^= 0x01;
    const ending = await drain(open({ envelope: { ...sealed.envelope, slots_mac: slotsMac } }));
    expect(ending.error).toBeInstanceOf(SealedStreamError);
    expect(ending.error).toMatchObject({ reason: 'TAMPERED_HEADER' });
    expect(ending.released.length).toBe(0);
  });

  it('a mistake in the envelope throws its typed error from the call, not from the stream', () => {
    expect(() =>
      unwrapStream({
        envelope: { ...sealed.envelope, nonce: new Uint8Array(23) },
        ciphertext: chunkedSource(sealed.ciphertext, 0),
        hashes,
        keys: { recipientSecretKey: priv },
      }),
    ).toThrow(expect.objectContaining({ code: 'NONCE_LENGTH_MISMATCH' }));
  });

  it('a failing source ends the stream with the error of the source', async () => {
    const failure = new Error('connection reset');
    async function* failing(): AsyncGenerator<Uint8Array> {
      yield sealed.ciphertext.subarray(0, SEALED_CHUNK_SIZE + 10);
      throw failure;
    }
    const ending = await drain(open({ ciphertext: failing() }));
    expect(ending.error).toBe(failure);
  });
});

// A sender can seal one content and name another in the record: the envelope
// and every chunk authenticate, and only the comparison with `hashes` tells.
// Sealing refuses to produce such an item, so it is assembled here from an
// honest seal of other content under the same claim.
describe('a plaintext that is not the one the hashes name', () => {
  const priv = new Uint8Array(32).fill(0x58);
  const recipientPublicKeys = [x25519PublicKey({ secretKey: priv })];
  const claimed = patterned(CHUNK_SIZE + 100);
  const actual = Uint8Array.from(claimed, (b, i) => (i === CHUNK_SIZE + 50 ? b ^ 0xff : b));
  // The claim names `claimed`; what gets sealed is `actual`.
  const falseClaim: ItemHashes = { 'sha2-256': sha256(claimed) };
  const fixed = {
    cek: new Uint8Array(32).fill(0x21),
    nonce: new Uint8Array(24).fill(0x22),
    ephemeralSecrets: [new Uint8Array(32).fill(0x23)],
  };

  it('is refused when sealing, buffered: nothing is returned', () => {
    expect(() =>
      eciesSealedPoeWrap({
        plaintext: actual,
        hashes: falseClaim,
        recipientPublicKeys,
        kem: 'x25519',
      }),
    ).toThrow(expect.objectContaining({ code: 'CONTENT_HASH_MISMATCH' }));
  });

  it('is refused when sealing a stream: the last chunk never comes out', async () => {
    const { ciphertext } = await sealStream({
      plaintext: chunkedSource(actual, 777),
      hashes: falseClaim,
      recipientPublicKeys,
      kem: 'x25519',
    });
    const ending = await drain(ciphertext);
    expect(ending.error).toBeInstanceOf(EciesSealedPoeError);
    expect(ending.error).toMatchObject({ code: 'CONTENT_HASH_MISMATCH' });
    // One full sealed chunk went out; the chunk that would end the stream did not.
    expect(ending.released.length).toBe(SEALED_CHUNK_SIZE);
  });

  // What a dishonest sender would publish next to the false claim: an envelope
  // whose slots_mac covers the claim, and a body that holds the other content.
  const forged = (() => {
    const honest = eciesSealedPoeWrapDeterministic({
      plaintext: claimed,
      hashes: falseClaim,
      recipientPublicKeys,
      kem: 'x25519',
      ...fixed,
    });
    const other = eciesSealedPoeWrapDeterministic({
      plaintext: actual,
      hashes: { 'sha2-256': sha256(actual) },
      recipientPublicKeys,
      kem: 'x25519',
      ...fixed,
    });
    // Same key and nonce, so the body of `other` opens under the envelope of
    // `honest`, whose slots_mac covers the false claim.
    return { envelope: honest.envelope, ciphertext: other.ciphertext };
  })();

  it('is not handed out by the buffered open: CONTENT_HASH_MISMATCH, no plaintext', () => {
    const result = eciesSealedPoeUnwrap({
      envelope: forged.envelope,
      ciphertext: forged.ciphertext,
      hashes: falseClaim,
      recipientSecretKey: priv,
    });
    expect(result).toEqual({ matched: false, reason: 'CONTENT_HASH_MISMATCH' });
  });

  it('ends the stream with CONTENT_HASH_MISMATCH before its last chunk', async () => {
    const ending = await drain(
      unwrapStream({
        envelope: forged.envelope,
        ciphertext: chunkedSource(forged.ciphertext, 4096),
        hashes: falseClaim,
        keys: { recipientSecretKey: priv },
      }).plaintext,
    );
    expect(ending.error).toBeInstanceOf(SealedStreamError);
    expect(ending.error).toMatchObject({ reason: 'CONTENT_HASH_MISMATCH' });
    expect(ending.released.length).toBe(CHUNK_SIZE);
  });
});

// ---------------------------------------------------------------------------
// Key-form parity: single / multi / bundle all drive the same selection
// ---------------------------------------------------------------------------

describe('unwrapStream — accepts the single / multi / bundle key forms', () => {
  const priv = new Uint8Array(32).fill(0x77);
  const recipientPublicKeys = [x25519PublicKey({ secretKey: priv })];
  const plaintext = patterned(200);
  const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
  const sealed = eciesSealedPoeWrap({ plaintext, hashes, recipientPublicKeys, kem: 'x25519' });

  it('the flat multi-priv chain recovers the plaintext', async () => {
    const { plaintext: out } = unwrapStream({
      envelope: sealed.envelope,
      ciphertext: chunkedSource(sealed.ciphertext, 0),
      hashes,
      keys: { recipientSecretKeys: [priv] },
    });
    expect(bytesToHex(await collect(out))).toBe(bytesToHex(plaintext));
  });

  it('the recipient key bundle (X25519 list) recovers the plaintext', async () => {
    const { plaintext: out } = unwrapStream({
      envelope: sealed.envelope,
      ciphertext: chunkedSource(sealed.ciphertext, 0),
      hashes,
      keys: { recipientKeyBundle: { x25519PrivateKeys: [priv], mlkem768x25519SecretSeeds: [] } },
    });
    expect(bytesToHex(await collect(out))).toBe(bytesToHex(plaintext));
  });
});

// ---------------------------------------------------------------------------
// AbortSignal cancellation
// ---------------------------------------------------------------------------

describe('sealStream / unwrapStream — AbortSignal', () => {
  it('an already-aborted signal rejects the seal before any body byte', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      sealStream({
        plaintext: chunkedSource(patterned(10), 0),
        recipientPublicKeys: [x25519PublicKey({ secretKey: new Uint8Array(32).fill(0x01) })],
        hashes: { 'sha2-256': sha256(patterned(10)) },
        signal: controller.signal,
        kem: 'x25519',
      }),
    ).rejects.toThrow();
  });

  it('aborting mid-body stops the seal stream', async () => {
    const controller = new AbortController();
    const recipientPublicKeys = [x25519PublicKey({ secretKey: new Uint8Array(32).fill(0x02) })];
    const plaintext = patterned(3 * CHUNK_SIZE);
    const { ciphertext } = await sealStream({
      plaintext: chunkedSource(plaintext, CHUNK_SIZE),
      recipientPublicKeys,
      hashes: { 'sha2-256': sha256(plaintext) },
      signal: controller.signal,
      kem: 'x25519',
    });
    const iter = ciphertext[Symbol.asyncIterator]();
    // First chunk drains fine; then abort and the next pull rejects.
    await iter.next();
    controller.abort();
    await expect(iter.next()).rejects.toThrow();
  });

  it('an abort holds even when one read of the source fills several chunks', async () => {
    const secretKey = new Uint8Array(32).fill(0x02);
    const plaintext = patterned(CHUNK_SIZE + 1);
    const hashes = { 'sha2-256': sha256(plaintext) };
    const recipientPublicKeys = [x25519PublicKey({ secretKey })];
    const { envelope, ciphertext } = eciesSealedPoeWrap({
      plaintext,
      recipientPublicKeys,
      hashes,
      kem: 'x25519',
    });

    async function abortedAfterFirstChunk(
      open: (signal: AbortSignal) => Promise<AsyncIterable<Uint8Array>>,
    ): Promise<void> {
      const controller = new AbortController();
      const iter = (await open(controller.signal))[Symbol.asyncIterator]();
      expect((await iter.next()).done).toBe(false);
      controller.abort();
      await expect(iter.next()).rejects.toBe(controller.signal.reason);
    }

    await abortedAfterFirstChunk(
      async (signal) =>
        (
          await sealStream({
            plaintext: chunkedSource(plaintext, plaintext.length),
            recipientPublicKeys,
            hashes,
            signal,
            kem: 'x25519',
          })
        ).ciphertext,
    );
    await abortedAfterFirstChunk(
      async (signal) =>
        unwrapStream({
          envelope,
          ciphertext: chunkedSource(ciphertext, ciphertext.length),
          hashes,
          keys: { recipientSecretKeys: [secretKey] },
          signal,
        }).plaintext,
    );
  });
});
