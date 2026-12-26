// The streaming passphrase pair (`passphraseSealStream` /
// `passphraseOpenStream`). The streamed blob MUST be byte-identical to the
// buffered `passphraseSealedPoeSeal` for the same passphrase / salt / params /
// nonce / hashes, so the byte-parity tests use the pinned vector
// (`passphrase-n1.json`) and the buffered pair as the oracle. Source read
// boundaries are NOT STREAM chunk boundaries, so plaintext and blob are fed in
// odd-sized producer chunks that cut across both the 64 KiB grid and the
// 48-byte open lookahead. The rest pins how the plaintext stream ends (normally
// only for an item that opened in full) and that a mistake in the arguments is
// a typed error from the call itself.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';

import {
  passphraseSealStreamDeterministic,
  passphraseSealedPoeSealDeterministic,
} from '../testing';

import type { ItemHashes } from './content-hashes';
import { EciesSealedPoeError, SealedStreamError } from './errors';
import {
  passphraseOpenStream,
  passphraseSealedPoeOpen,
  passphraseSealStream,
  type PassphraseSealedEnvelope,
} from './passphrase';
import { CHUNK_SIZE, SEALED_CHUNK_SIZE } from './stream';

const fixturesDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../tests/fixtures/sealed-poe',
);

// Every KDF-running test derives at the registry floors (m=65536, t=3, p=1)
// except the pinned vector (p=4); both are heavyweight in JS, so the
// KDF-running tests carry an explicit generous timeout.
const KDF_TIMEOUT = 120_000;

const PARAMS = { m: 65536, t: 3, p: 1 } as const;
const PASSPHRASE = 'correct horse battery staple';

function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0);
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

function fillBytes(b: number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  out.fill(b & 0xff);
  return out;
}

function patterned(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 7 + 3) & 0xff;
  return out;
}

// A producer that hands `bytes` over in fixed-size reads (the source's read
// boundaries, deliberately NOT aligned to the STREAM grid or the 48-byte open
// lookahead). A `readSize` of 0 yields the whole buffer in one read; an empty
// buffer yields nothing at all.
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

// ---------------------------------------------------------------------------
// Fixture replay against the pinned passphrase-n1.json vector
// ---------------------------------------------------------------------------

interface PassphraseN1Corpus {
  vector: {
    name: string;
    passphrase: string;
    salt_hex: string;
    params: { m: number; t: number; p: number };
    nonce_hex: string;
    hashes: Record<string, string>;
    plaintext_hex: string;
    expected_ciphertext_hex: string;
    expected_plaintext_hex: string;
  };
}

describe('passphraseSealStream / passphraseOpenStream — pinned vector (passphrase-n1.json)', () => {
  const { vector } = JSON.parse(
    fs.readFileSync(path.join(fixturesDir, 'passphrase-n1.json'), 'utf8'),
  ) as PassphraseN1Corpus;
  const hashes = hashesFromHex(vector.hashes);
  const plaintext = hexToBytes(vector.plaintext_hex);
  const pinnedBlob = hexToBytes(vector.expected_ciphertext_hex);

  // Odd producer read sizes plus one-shot: none aligns to the STREAM grid.
  for (const readSize of [1, 7, 31, 0]) {
    it(
      `streamed seal at producer reads of ${readSize || 'whole'} equals the pinned blob`,
      async () => {
        const { envelope, blob } = await passphraseSealStreamDeterministic({
          plaintext: chunkedSource(plaintext, readSize),
          hashes,
          passphrase: vector.passphrase,
          salt: hexToBytes(vector.salt_hex),
          params: vector.params,
          nonce: hexToBytes(vector.nonce_hex),
        });
        expect(envelope.passphrase.alg).toBe('argon2id');
        expect(bytesToHex(await collect(blob))).toBe(vector.expected_ciphertext_hex);
      },
      KDF_TIMEOUT,
    );
  }

  // The wire envelope, assembled from the vector's fields exactly as a
  // verifier receives it (no extra KDF run to obtain it).
  const envelope: PassphraseSealedEnvelope = {
    scheme: 1,
    aead: 'chacha20-poly1305-stream64k',
    nonce: hexToBytes(vector.nonce_hex),
    passphrase: {
      alg: 'argon2id',
      salt: hexToBytes(vector.salt_hex),
      params: vector.params,
    },
  };

  // Read sizes 47 and 48 straddle / align to the open's 48-byte lookahead
  // boundary, so the leftover-replay path is driven both ways.
  for (const readSize of [1, 7, 47, 48, 0]) {
    it(
      `streamed open at source reads of ${readSize || 'whole'} recovers the pinned plaintext`,
      async () => {
        const { plaintext: out } = passphraseOpenStream({
          envelope,
          blob: chunkedSource(pinnedBlob, readSize),
          passphrase: vector.passphrase,
          hashes,
        });
        expect(bytesToHex(await collect(out))).toBe(vector.expected_plaintext_hex);
      },
      KDF_TIMEOUT,
    );
  }
});

// ---------------------------------------------------------------------------
// Streaming equals buffered across the chunk-boundary matrix
// ---------------------------------------------------------------------------

describe('passphraseSealStream — equals the buffered seal across the chunk boundary', () => {
  const salt = fillBytes(0x5a, 16);
  const nonce = fillBytes(0x10, 24);

  const lengths: Array<{ name: string; length: number }> = [
    { name: 'empty', length: 0 },
    { name: '1 byte', length: 1 },
    { name: 'exactly one chunk', length: CHUNK_SIZE },
    { name: 'exactly two chunks', length: 2 * CHUNK_SIZE },
    { name: 'two chunks plus an odd tail', length: 2 * CHUNK_SIZE + 4242 },
  ];
  // Producer read sizes that cut across the 64 KiB grid differently.
  const readSizes = [1, 65537, CHUNK_SIZE];

  for (const { name, length } of lengths) {
    const plaintext = patterned(length);
    const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };

    it(
      `${name} (${length} B): every producer chunking equals the buffered blob, and the streamed open recovers it`,
      async () => {
        const buffered = await passphraseSealedPoeSealDeterministic({
          plaintext,
          hashes,
          passphrase: PASSPHRASE,
          salt,
          params: PARAMS,
          nonce,
        });
        for (const readSize of readSizes) {
          const { envelope, blob } = await passphraseSealStreamDeterministic({
            plaintext: chunkedSource(plaintext, readSize),
            hashes,
            passphrase: PASSPHRASE,
            salt,
            params: PARAMS,
            nonce,
          });
          expect(envelope).toEqual(buffered.envelope);
          expect(bytesToHex(await collect(blob))).toBe(bytesToHex(buffered.blob));
        }
        // The streamed open of the buffered blob recovers the plaintext, and
        // agrees with the buffered open (oracle cross-check).
        const { plaintext: out } = passphraseOpenStream({
          envelope: buffered.envelope,
          blob: chunkedSource(buffered.blob, 65537),
          passphrase: PASSPHRASE,
          hashes,
        });
        const recovered = await collect(out);
        expect(bytesToHex(recovered)).toBe(bytesToHex(plaintext));
        const bufferedOpen = await passphraseSealedPoeOpen({
          envelope: buffered.envelope,
          blob: buffered.blob,
          passphrase: PASSPHRASE,
          hashes,
        });
        expect(bufferedOpen.matched).toBe(true);
        if (bufferedOpen.matched) {
          expect(bytesToHex(bufferedOpen.plaintext)).toBe(bytesToHex(recovered));
        }
      },
      KDF_TIMEOUT * 5,
    );
  }
});

// ---------------------------------------------------------------------------
// How the plaintext stream ends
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

describe('passphraseOpenStream: every ending but a full open throws a SealedStreamError', () => {
  const salt = fillBytes(0x66, 16);
  const nonce = fillBytes(0x11, 24);
  // Spans two chunks, so a fault in the last one comes after plaintext went out.
  const plaintext = patterned(CHUNK_SIZE + 33);
  const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
  const other = Uint8Array.from(plaintext, (b, i) => (i === CHUNK_SIZE + 7 ? b ^ 0xff : b));
  const seal = (content: Uint8Array, claim: ItemHashes) =>
    passphraseSealedPoeSealDeterministic({
      plaintext: content,
      hashes: claim,
      passphrase: PASSPHRASE,
      salt,
      params: PARAMS,
      nonce,
    });

  const endings: Array<{
    name: string;
    blob: (honest: Uint8Array) => Uint8Array;
    passphrase?: string;
    released: number;
  }> = [
    { name: 'a wrong passphrase', blob: (b) => b, passphrase: 'wrong horse', released: 0 },
    {
      name: 'a flipped byte in the commitment header',
      blob: (b) => Uint8Array.from(b, (v, i) => (i === 0 ? v ^ 0x01 : v)),
      released: 0,
    },
    {
      name: 'a flipped byte in the last tag',
      blob: (b) => Uint8Array.from(b, (v, i) => (i === b.length - 1 ? v ^ 0x80 : v)),
      released: CHUNK_SIZE,
    },
    {
      name: 'a blob cut after its first chunk',
      blob: (b) => b.subarray(0, 32 + SEALED_CHUNK_SIZE),
      released: 0,
    },
    {
      name: 'a blob cut inside its last chunk',
      blob: (b) => b.subarray(0, b.length - 1),
      released: CHUNK_SIZE,
    },
    {
      name: 'bytes after the last chunk',
      blob: (b) => Uint8Array.of(...b, 0x00),
      released: CHUNK_SIZE,
    },
    {
      name: 'a blob cut inside the commitment header',
      blob: (b) => b.subarray(0, 47),
      released: 0,
    },
  ];

  it.each(endings)(
    '$name: TAMPERED_CIPHERTEXT',
    async ({ blob, passphrase, released }) => {
      const sealed = await seal(plaintext, hashes);
      const ending = await drain(
        passphraseOpenStream({
          envelope: sealed.envelope,
          blob: chunkedSource(blob(sealed.blob), 65537),
          passphrase: passphrase ?? PASSPHRASE,
          hashes,
        }).plaintext,
      );
      expect(ending.error).toBeInstanceOf(SealedStreamError);
      expect(ending.error).toMatchObject({ reason: 'TAMPERED_CIPHERTEXT' });
      expect(bytesToHex(ending.released)).toBe(bytesToHex(plaintext.subarray(0, released)));
    },
    KDF_TIMEOUT,
  );

  it(
    'a body that authenticates but is not the content the hashes name: CONTENT_HASH_MISMATCH',
    async () => {
      // What a dishonest sender would publish: the commitment header of a seal
      // of the claimed content, followed by the body of a seal of other content
      // under the same key.
      const claimed = await seal(plaintext, hashes);
      const actual = await seal(other, { 'sha2-256': sha256(other) });
      const forged = Uint8Array.of(...claimed.blob.subarray(0, 32), ...actual.blob.subarray(32));

      const ending = await drain(
        passphraseOpenStream({
          envelope: claimed.envelope,
          blob: chunkedSource(forged, 4096),
          passphrase: PASSPHRASE,
          hashes,
        }).plaintext,
      );
      expect(ending.error).toBeInstanceOf(SealedStreamError);
      expect(ending.error).toMatchObject({ reason: 'CONTENT_HASH_MISMATCH' });
      expect(ending.released.length).toBe(CHUNK_SIZE);

      // The buffered open refuses the same blob without handing out a byte.
      expect(
        await passphraseSealedPoeOpen({
          envelope: claimed.envelope,
          blob: forged,
          passphrase: PASSPHRASE,
          hashes,
        }),
      ).toEqual({ matched: false, reason: 'CONTENT_HASH_MISMATCH' });
    },
    KDF_TIMEOUT,
  );

  it('a source ending below the 48-byte floor fails without running the KDF', async () => {
    // Expensive (but accepted) parameters: if Argon2id ran before the floor
    // check, this test would run into its timeout.
    const envelope: PassphraseSealedEnvelope = {
      scheme: 1,
      aead: 'chacha20-poly1305-stream64k',
      nonce: fillBytes(0x12, 24),
      passphrase: {
        alg: 'argon2id',
        salt: fillBytes(0x13, 16),
        params: { m: 1048576, t: 8, p: 1 },
      },
    };
    const ending = await drain(
      passphraseOpenStream({
        envelope,
        blob: chunkedSource(patterned(47), 5),
        passphrase: PASSPHRASE,
        hashes,
      }).plaintext,
    );
    expect(ending.error).toMatchObject({ reason: 'TAMPERED_CIPHERTEXT' });
    expect(ending.released.length).toBe(0);
  }, 10_000);
});

describe('passphraseSealStream: content that is not the one the hashes name', () => {
  it(
    'fails with CONTENT_HASH_MISMATCH instead of emitting the last chunk',
    async () => {
      const plaintext = patterned(CHUNK_SIZE + 33);
      const { blob } = await passphraseSealStream({
        plaintext: chunkedSource(plaintext, 4096),
        hashes: { 'sha2-256': sha256(patterned(5)) },
        passphrase: PASSPHRASE,
        params: PARAMS,
      });
      const ending = await drain(blob);
      expect(ending.error).toBeInstanceOf(EciesSealedPoeError);
      expect(ending.error).toMatchObject({ code: 'CONTENT_HASH_MISMATCH' });
      // The commitment header and one sealed chunk went out, never the last chunk.
      expect(ending.released.length).toBe(32 + SEALED_CHUNK_SIZE);
    },
    KDF_TIMEOUT,
  );
});

// ---------------------------------------------------------------------------
// Typed caller-input rejections
// ---------------------------------------------------------------------------

describe('passphraseSealStream / passphraseOpenStream — typed rejections', () => {
  const hashes: ItemHashes = { 'sha2-256': sha256(patterned(10)) };
  const shortBlob = patterned(47);

  function envelope(overrides?: {
    aead?: string;
    params?: { m: number; t: number; p: number };
  }): PassphraseSealedEnvelope {
    return {
      scheme: 1,
      aead: (overrides?.aead ?? 'chacha20-poly1305-stream64k') as PassphraseSealedEnvelope['aead'],
      nonce: fillBytes(0x14, 24),
      passphrase: {
        alg: 'argon2id',
        salt: fillBytes(0x15, 16),
        params: overrides?.params ?? { m: 8, t: 1, p: 1 },
      },
    };
  }

  it('seal rejects a short salt before any plaintext byte is read', async () => {
    let pulled = false;
    // eslint-disable-next-line require-yield -- the assertion is that this body never runs.
    const source = (async function* (): AsyncGenerator<Uint8Array> {
      pulled = true;
      return;
    })();
    await expect(
      passphraseSealStreamDeterministic({
        plaintext: source,
        hashes,
        passphrase: PASSPHRASE,
        salt: fillBytes(0x01, 15),
        params: PARAMS,
        nonce: fillBytes(0x16, 24),
      }),
    ).rejects.toMatchObject({ code: 'ENC_PASSPHRASE_SALT_TOO_SHORT' });
    expect(pulled).toBe(false);
  });

  it('seal judges the hashes before the parameters', async () => {
    await expect(
      passphraseSealStream({
        plaintext: chunkedSource(patterned(10), 0),
        hashes,
        passphrase: PASSPHRASE,
        params: { m: 8, t: 1, p: 1 },
      }),
    ).rejects.toMatchObject({ code: 'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW' });
    await expect(
      passphraseSealStream({
        plaintext: chunkedSource(patterned(10), 0),
        hashes: {},
        passphrase: PASSPHRASE,
        params: { m: 8, t: 1, p: 1 },
      }),
    ).rejects.toMatchObject({ code: 'ENC_REQUIRES_CONTENT_HASH' });
  });

  it('open throws its typed errors from the call, in the pinned order, before the blob is read', () => {
    // Every call carries the SAME short blob: a typed error instead of the
    // short-blob ending proves the precedence.
    const openShort = (input: {
      env: PassphraseSealedEnvelope;
      passphrase: string;
      hashes: ItemHashes;
    }) =>
      passphraseOpenStream({
        envelope: input.env,
        blob: chunkedSource(shortBlob, 5),
        passphrase: input.passphrase,
        hashes: input.hashes,
      });

    // (1) The hash claim is judged before normalization, envelope, blob.
    expect(() =>
      openShort({ env: envelope({ aead: 'bogus' }), passphrase: ' \t ', hashes: {} }),
    ).toThrow(expect.objectContaining({ code: 'ENC_REQUIRES_CONTENT_HASH' }));
    // (2) Normalization is judged before the envelope and the blob.
    expect(() =>
      openShort({ env: envelope({ aead: 'bogus' }), passphrase: ' \t ', hashes }),
    ).toThrow(expect.objectContaining({ code: 'ENC_PASSPHRASE_EMPTY' }));
    // (3) The aead identifier is judged before the KDF floors and the blob.
    expect(() =>
      openShort({ env: envelope({ aead: 'bogus' }), passphrase: PASSPHRASE, hashes }),
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_AEAD_ALG' }));
    // (4) Below-floor params are a typed error even though the blob is also short.
    expect(() => openShort({ env: envelope(), passphrase: PASSPHRASE, hashes })).toThrow(
      expect.objectContaining({ code: 'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW' }),
    );
  });
});

// ---------------------------------------------------------------------------
// AbortSignal cancellation at chunk boundaries
// ---------------------------------------------------------------------------

describe('passphraseSealStream / passphraseOpenStream — AbortSignal', () => {
  const salt = fillBytes(0x77, 16);
  const nonce = fillBytes(0x17, 24);

  it('an already-aborted signal rejects the seal before any body byte', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      passphraseSealStream({
        plaintext: chunkedSource(patterned(10), 0),
        hashes: { 'sha2-256': sha256(patterned(10)) },
        passphrase: PASSPHRASE,
        params: PARAMS,
        signal: controller.signal,
      }),
    ).rejects.toThrow();
  });

  it('an already-aborted signal refuses the open before the source is pulled', () => {
    const controller = new AbortController();
    controller.abort();
    let pulled = false;
    // eslint-disable-next-line require-yield -- the assertion is that this body never runs.
    const source = (async function* (): AsyncGenerator<Uint8Array> {
      pulled = true;
      return;
    })();
    expect(() =>
      passphraseOpenStream({
        envelope: {
          scheme: 1,
          aead: 'chacha20-poly1305-stream64k',
          nonce,
          passphrase: { alg: 'argon2id', salt, params: PARAMS },
        },
        blob: source,
        passphrase: PASSPHRASE,
        hashes: { 'sha2-256': sha256(patterned(10)) },
        signal: controller.signal,
      }),
    ).toThrow();
    expect(pulled).toBe(false);
  });

  it(
    'aborting mid-body stops the seal stream at the next chunk boundary',
    async () => {
      const controller = new AbortController();
      const plaintext = patterned(3 * CHUNK_SIZE);
      const { blob } = await passphraseSealStream({
        plaintext: chunkedSource(plaintext, CHUNK_SIZE),
        hashes: { 'sha2-256': sha256(plaintext) },
        passphrase: PASSPHRASE,
        params: PARAMS,
        signal: controller.signal,
      });
      const iter = blob[Symbol.asyncIterator]();
      // The commitment header and the first sealed chunk drain fine; then
      // abort and the next pull rejects.
      await iter.next();
      await iter.next();
      controller.abort();
      await expect(iter.next()).rejects.toThrow();
    },
    KDF_TIMEOUT,
  );

  it(
    'aborting mid-body stops the open stream at the next chunk boundary',
    async () => {
      const controller = new AbortController();
      const plaintext = patterned(3 * CHUNK_SIZE);
      const hashes: ItemHashes = { 'sha2-256': sha256(plaintext) };
      const sealed = await passphraseSealedPoeSealDeterministic({
        plaintext,
        hashes,
        passphrase: PASSPHRASE,
        salt,
        params: PARAMS,
        nonce,
      });
      const { plaintext: out } = passphraseOpenStream({
        envelope: sealed.envelope,
        blob: chunkedSource(sealed.blob, CHUNK_SIZE),
        passphrase: PASSPHRASE,
        hashes,
        signal: controller.signal,
      });
      const iter = out[Symbol.asyncIterator]();
      await iter.next();
      controller.abort();
      await expect(iter.next()).rejects.toThrow();
    },
    KDF_TIMEOUT,
  );
});
