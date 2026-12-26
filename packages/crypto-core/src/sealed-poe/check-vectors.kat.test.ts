// What sealing and opening refuse, and in which order, against the shared
// vectors: check-order.json, content-hashes.json, resource-bounds.json,
// stream-endings.json and the envelope-fault groups of
// construction-negative.json. Every vector is run through the buffered function
// and its stream twin, which must agree: a mistake in the arguments is a typed
// error from the call, anything decided by keys or content is a reason
// (returned by the buffered opener, thrown from the iteration of the stream).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '../cbor/canonical';
import { eciesSealedPoeWrapDeterministic } from '../testing';

import { contentMatchesHashes, type ItemHashes } from './content-hashes';
import { EciesSealedPoeError, SealedStreamError } from './errors';
import {
  derivePassphraseCek,
  openWithPassphraseCek,
  PASSPHRASE_ARGON2_CEILING,
  passphraseOpenStream,
  passphraseSealedPoeOpen,
  passphraseSealedPoeSeal,
  passphraseSealStream,
  type PassphraseOpenLimits,
  type PassphraseSealedEnvelope,
} from './passphrase';
import { sealStream, unwrapStream } from './stream-seal';
import { itemHashesHash, MAX_DECODED_ENVELOPE_BYTES, MAX_SLOTS } from './transcript';
import { eciesSealedPoeTrialDecrypt, eciesSealedPoeUnwrap } from './unwrap';
import { eciesSealedPoeWrap, type SealedEnvelope, type SealedKem } from './wrap';

const fixturesDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../tests/fixtures/sealed-poe',
);
const load = <T>(file: string): T =>
  JSON.parse(fs.readFileSync(path.join(fixturesDir, file), 'utf8')) as T;

// Argon2id at the registry floors takes a while in JavaScript.
const KDF_TIMEOUT = 120_000;
// So does trying one key on every slot of an envelope at the size bound.
const SCAN_TIMEOUT = 60_000;

const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const toHex = (value: Uint8Array): string =>
  Array.from(value, (b) => b.toString(16).padStart(2, '0')).join('');
const hashesOf = (hashes: Record<string, string>): ItemHashes =>
  Object.fromEntries(Object.entries(hashes).map(([name, digest]) => [name, bytes(digest)]));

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
interface PassphraseEnvelopeHex {
  scheme: number;
  aead: string;
  nonce_hex: string;
  passphrase: { alg: string; salt_hex: string; params: { m: number; t: number; p: number } };
}

// The envelope as the record carries it, faults included: a slot keeps the
// fields it has, whatever its KEM would want.
function envelopeOf(envelope: EnvelopeHex): SealedEnvelope {
  return {
    scheme: envelope.scheme,
    aead: envelope.aead,
    kem: envelope.kem,
    nonce: bytes(envelope.nonce_hex),
    slots: envelope.slots.map((slot) => ({
      ...(slot.epk_hex !== undefined ? { epk: bytes(slot.epk_hex) } : {}),
      ...(slot.kem_ct_hex !== undefined ? { kem_ct: bytes(slot.kem_ct_hex) } : {}),
      wrap: bytes(slot.wrap_hex),
    })),
    slots_mac: bytes(envelope.slots_mac_hex),
  } as unknown as SealedEnvelope;
}

function passphraseEnvelopeOf(envelope: PassphraseEnvelopeHex): PassphraseSealedEnvelope {
  return {
    scheme: envelope.scheme,
    aead: envelope.aead,
    nonce: bytes(envelope.nonce_hex),
    passphrase: {
      alg: envelope.passphrase.alg,
      salt: bytes(envelope.passphrase.salt_hex),
      params: envelope.passphrase.params,
    },
  } as unknown as PassphraseSealedEnvelope;
}

interface LimitsJson {
  max_memory_kib?: number;
  max_iterations?: number;
  max_parallelism?: number;
}
const limitsOf = (limits?: LimitsJson): PassphraseOpenLimits | undefined =>
  limits === undefined
    ? undefined
    : {
        ...(limits.max_memory_kib !== undefined ? { maxMemoryKiB: limits.max_memory_kib } : {}),
        ...(limits.max_iterations !== undefined ? { maxIterations: limits.max_iterations } : {}),
        ...(limits.max_parallelism !== undefined ? { maxParallelism: limits.max_parallelism } : {}),
      };

async function* reads(source: Uint8Array, size: number): AsyncGenerator<Uint8Array> {
  for (let off = 0; off < source.length; off += size) yield source.subarray(off, off + size);
}

// The same source, counting how often it is read.
function counted(source: Uint8Array, size: number): AsyncIterable<Uint8Array> & { read: number } {
  const inner = reads(source, size);
  return {
    read: 0,
    async *[Symbol.asyncIterator]() {
      for await (const part of inner) {
        this.read += 1;
        yield part;
      }
    },
  };
}

// An argument is judged before the source is touched; only the content itself
// is judged by reading it.
function expectJudgedInTime(expected: Outcome, source: { read: number }): void {
  if ('error_code' in expected && expected.error_code !== 'CONTENT_HASH_MISMATCH') {
    expect(source.read).toBe(0);
  }
}

// What a call came to, in the words of the vectors.
type Outcome =
  | { error_code: string; index?: number }
  | { reason: string; released?: number }
  | { plaintext: string };

const thrown = (e: unknown): Outcome => {
  if (e instanceof SealedStreamError) return { reason: e.reason };
  if (e instanceof EciesSealedPoeError) {
    return { error_code: e.code, ...(e.index !== undefined ? { index: e.index } : {}) };
  }
  throw e;
};

function outcomeOf(
  run: () => { matched: true; plaintext: Uint8Array } | { matched: false; reason: string },
): Outcome {
  try {
    const result = run();
    return result.matched ? { plaintext: toHex(result.plaintext) } : { reason: result.reason };
  } catch (e) {
    return thrown(e);
  }
}

// Drains a stream: the bytes handed out, and how it ended.
async function drained(
  open: () => AsyncIterable<Uint8Array> | Promise<AsyncIterable<Uint8Array>>,
): Promise<{ released: Uint8Array; ending: Outcome | null }> {
  const parts: Uint8Array[] = [];
  let ending: Outcome | null = null;
  try {
    for await (const part of await open()) parts.push(part);
  } catch (e) {
    ending = thrown(e);
  }
  const released = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let off = 0;
  for (const part of parts) {
    released.set(part, off);
    off += part.length;
  }
  return { released, ending };
}

async function streamOutcome(open: () => AsyncIterable<Uint8Array>): Promise<Outcome> {
  const { released, ending } = await drained(open);
  return ending ?? { plaintext: toHex(released) };
}

interface Expected {
  expected_error_code?: string | null;
  expected_index?: number;
  expected_reason?: string | null;
  expected_plaintext_hex?: string;
}
const expectedOf = (vector: Expected): Outcome =>
  typeof vector.expected_error_code === 'string'
    ? {
        error_code: vector.expected_error_code,
        ...(vector.expected_index !== undefined ? { index: vector.expected_index } : {}),
      }
    : typeof vector.expected_reason === 'string'
      ? { reason: vector.expected_reason }
      : { plaintext: vector.expected_plaintext_hex ?? '' };

// ---------------------------------------------------------------------------
// Slots path
// ---------------------------------------------------------------------------

interface OpenVector extends Expected {
  name: string;
  envelope: EnvelopeHex;
  ciphertext_hex: string;
  hashes: Record<string, string>;
  recipient_secret_hex?: string;
  recipient_secrets_hex?: string[];
}

async function checkOpen(vector: OpenVector): Promise<void> {
  const envelope = envelopeOf(vector.envelope);
  const ciphertext = bytes(vector.ciphertext_hex);
  const hashes = hashesOf(vector.hashes);
  const keys = {
    recipientSecretKeys: (vector.recipient_secrets_hex ?? [vector.recipient_secret_hex!]).map(
      bytes,
    ),
  };
  const expected = expectedOf(vector);

  expect(outcomeOf(() => eciesSealedPoeUnwrap({ envelope, ciphertext, hashes, ...keys }))).toEqual(
    expected,
  );
  const source = counted(ciphertext, 4096);
  expect(
    await streamOutcome(
      () => unwrapStream({ envelope, ciphertext: source, hashes, keys }).plaintext,
    ),
  ).toEqual(expected);
  expectJudgedInTime(expected, source);
}

interface SealVector {
  name: string;
  kem: string;
  recipient_publics_hex: string[];
  plaintext_hex: string;
  hashes: Record<string, string>;
  expected_error_code: string;
  expected_index?: number;
}

async function checkSeal(vector: SealVector): Promise<void> {
  const args = {
    hashes: hashesOf(vector.hashes),
    recipientPublicKeys: vector.recipient_publics_hex.map(bytes),
    kem: vector.kem as SealedKem,
  };
  const plaintext = bytes(vector.plaintext_hex);
  const expected = expectedOf(vector);

  let buffered: Outcome | null = null;
  try {
    eciesSealedPoeWrap({ ...args, plaintext });
  } catch (e) {
    buffered = thrown(e);
  }
  expect(buffered).toEqual(expected);

  const source = counted(plaintext, 4096);
  const streamed = await drained(
    async () => (await sealStream({ ...args, plaintext: source })).ciphertext,
  );
  expect(streamed.ending).toEqual(expected);
  expectJudgedInTime(expected, source);
}

// ---------------------------------------------------------------------------
// Passphrase path
// ---------------------------------------------------------------------------

interface PassphraseOpenVector extends Expected {
  name: string;
  envelope: PassphraseEnvelopeHex;
  ciphertext_hex: string;
  passphrase: string;
  hashes: Record<string, string>;
  limits?: LimitsJson;
}

async function checkPassphraseOpen(vector: PassphraseOpenVector): Promise<void> {
  const envelope = passphraseEnvelopeOf(vector.envelope);
  const blob = bytes(vector.ciphertext_hex);
  const hashes = hashesOf(vector.hashes);
  const limits = limitsOf(vector.limits);
  const common = { envelope, passphrase: vector.passphrase, hashes, ...(limits ? { limits } : {}) };
  const expected = expectedOf(vector);

  let buffered: Outcome;
  try {
    const result = await passphraseSealedPoeOpen({ ...common, blob });
    buffered = result.matched ? { plaintext: toHex(result.plaintext) } : { reason: result.reason };
  } catch (e) {
    buffered = thrown(e);
  }
  expect(buffered).toEqual(expected);
  const source = counted(blob, 4096);
  expect(
    await streamOutcome(() => passphraseOpenStream({ ...common, blob: source }).plaintext),
  ).toEqual(expected);
  expectJudgedInTime(expected, source);
}

interface PassphraseSealVector {
  name: string;
  passphrase: string;
  params: { m: number; t: number; p: number };
  plaintext_hex: string;
  hashes: Record<string, string>;
  expected_error_code: string;
}

async function checkPassphraseSeal(vector: PassphraseSealVector): Promise<void> {
  const args = {
    hashes: hashesOf(vector.hashes),
    passphrase: vector.passphrase,
    params: vector.params,
  };
  const plaintext = bytes(vector.plaintext_hex);
  const expected = expectedOf(vector);

  let buffered: Outcome | null = null;
  try {
    await passphraseSealedPoeSeal({ ...args, plaintext });
  } catch (e) {
    buffered = thrown(e);
  }
  expect(buffered).toEqual(expected);

  const source = counted(plaintext, 4096);
  const streamed = await drained(
    async () => (await passphraseSealStream({ ...args, plaintext: source })).blob,
  );
  expect(streamed.ending).toEqual(expected);
  expectJudgedInTime(expected, source);
}

// ---------------------------------------------------------------------------
// construction-negative.json and check-order.json
// ---------------------------------------------------------------------------

describe('construction-negative.json: one envelope fault', () => {
  const corpus = load<{
    header_flip_vectors: OpenVector[];
    hybrid_duplicate_kem_ct_vectors: OpenVector[];
  }>('construction-negative.json');

  it.each([...corpus.header_flip_vectors, ...corpus.hybrid_duplicate_kem_ct_vectors])(
    'open: $name',
    checkOpen,
  );
});

describe('check-order.json: the first of two faults', () => {
  const corpus = load<{
    open_vectors: OpenVector[];
    seal_vectors: SealVector[];
    passphrase_open_vectors: PassphraseOpenVector[];
    passphrase_seal_vectors: PassphraseSealVector[];
  }>('check-order.json');

  it.each(corpus.open_vectors)('open: $name', checkOpen);
  it.each(corpus.seal_vectors)('seal: $name', checkSeal);
  it.each(corpus.passphrase_open_vectors)(
    'passphrase open: $name',
    checkPassphraseOpen,
    KDF_TIMEOUT,
  );
  it.each(corpus.passphrase_seal_vectors)(
    'passphrase seal: $name',
    checkPassphraseSeal,
    KDF_TIMEOUT,
  );
});

// ---------------------------------------------------------------------------
// content-hashes.json
// ---------------------------------------------------------------------------

describe('content-hashes.json', () => {
  const corpus = load<{
    hashes_vectors: Array<{
      name: string;
      hashes: Record<string, string>;
      expected_error_code: string | null;
    }>;
    content_vectors: Array<{
      name: string;
      content_hex: string;
      hashes: Record<string, string>;
      expected_matches: boolean;
    }>;
    seal_vectors: Array<
      SealVector & { ephemeral_secrets_hex: string[]; cek_hex: string; nonce_hex: string }
    >;
    passphrase_seal_vectors: PassphraseSealVector[];
    open_vectors: OpenVector[];
    passphrase_open_vectors: PassphraseOpenVector[];
  }>('content-hashes.json');

  // An envelope whose only possible complaint is about the hashes it is read
  // against.
  const anyEnvelope = envelopeOf(corpus.open_vectors[0]!.envelope);
  const anyKey = bytes(corpus.open_vectors[0]!.recipient_secrets_hex![0]!);

  it.each(corpus.hashes_vectors)('judges the map: $name', (vector) => {
    const hashes = hashesOf(vector.hashes);
    const judged = (run: () => unknown): string | null => {
      try {
        run();
        return null;
      } catch (e) {
        if (e instanceof EciesSealedPoeError) return e.code;
        throw e;
      }
    };
    expect(judged(() => itemHashesHash(hashes))).toBe(vector.expected_error_code);
    expect(
      judged(() =>
        eciesSealedPoeTrialDecrypt({
          envelope: anyEnvelope,
          hashes,
          recipientSecretKeys: [anyKey],
        }),
      ),
    ).toBe(vector.expected_error_code);
    // Sealing judges the map before its other arguments: here, no recipient.
    expect(
      judged(() =>
        eciesSealedPoeWrap({
          plaintext: new Uint8Array(0),
          hashes,
          recipientPublicKeys: [],
          kem: 'x25519',
        }),
      ),
    ).toBe(vector.expected_error_code ?? 'ENC_SLOTS_EMPTY');
  });

  it.each(corpus.content_vectors)('holds content against the map: $name', (vector) => {
    expect(contentMatchesHashes(hashesOf(vector.hashes), bytes(vector.content_hex))).toBe(
      vector.expected_matches,
    );
  });

  it.each(corpus.seal_vectors)('refuses to seal: $name', async (vector) => {
    await checkSeal(vector);
    expect(() =>
      eciesSealedPoeWrapDeterministic({
        plaintext: bytes(vector.plaintext_hex),
        hashes: hashesOf(vector.hashes),
        recipientPublicKeys: vector.recipient_publics_hex.map(bytes),
        kem: vector.kem as SealedKem,
        cek: bytes(vector.cek_hex),
        nonce: bytes(vector.nonce_hex),
        ephemeralSecrets: vector.ephemeral_secrets_hex.map(bytes),
      }),
    ).toThrow(expect.objectContaining({ code: vector.expected_error_code }));
  });

  it.each(corpus.passphrase_seal_vectors)(
    'refuses to seal: $name',
    checkPassphraseSeal,
    KDF_TIMEOUT,
  );
  it.each(corpus.open_vectors)('opens only the content named: $name', checkOpen);
  it.each(corpus.passphrase_open_vectors)(
    'opens only the content named: $name',
    checkPassphraseOpen,
    KDF_TIMEOUT,
  );
});

// ---------------------------------------------------------------------------
// resource-bounds.json
// ---------------------------------------------------------------------------

describe('resource-bounds.json', () => {
  const corpus = load<{
    reference: {
      max_slots: number;
      max_envelope_bytes: number;
      argon2id_ceiling: { m: number; t: number; p: number };
    };
    open_vectors: Array<OpenVector & { slot_count: number; envelope_bytes: number }>;
    seal_vectors: Array<
      Omit<SealVector, 'recipient_publics_hex' | 'expected_error_code'> & {
        recipient_count: number;
        recipient_public_hex: string;
        expected_error_code?: string;
      }
    >;
    passphrase_open_vectors: PassphraseOpenVector[];
    passphrase_seal_vectors: PassphraseSealVector[];
  }>('resource-bounds.json');

  it('names the bounds the code enforces', () => {
    expect(corpus.reference).toEqual({
      max_slots: MAX_SLOTS,
      max_envelope_bytes: MAX_DECODED_ENVELOPE_BYTES,
      argon2id_ceiling: { ...PASSPHRASE_ARGON2_CEILING },
    });
  });

  it.each(corpus.open_vectors)(
    'slots and size: $name',
    async (vector) => {
      // The size the vector states is the canonical encoding of the envelope.
      const envelope = envelopeOf(vector.envelope);
      expect(envelope.slots).toHaveLength(vector.slot_count);
      expect(
        encodeCanonicalCbor({
          ...envelope,
          slots: envelope.slots.map((slot) => ({ ...slot })),
        } as unknown as CanonicalCborValue).length,
      ).toBe(vector.envelope_bytes);
      await checkOpen(vector);
    },
    SCAN_TIMEOUT,
  );

  it.each(corpus.seal_vectors)(
    'number of recipients: $name',
    async (vector) => {
      const args = {
        hashes: hashesOf(vector.hashes),
        recipientPublicKeys: new Array<Uint8Array>(vector.recipient_count).fill(
          bytes(vector.recipient_public_hex),
        ),
        kem: vector.kem as SealedKem,
      };
      const plaintext = bytes(vector.plaintext_hex);
      const expected =
        vector.expected_error_code === undefined
          ? { slots: vector.recipient_count }
          : { code: vector.expected_error_code };
      const sealed = async (
        seal: () => { envelope: SealedEnvelope } | Promise<{ envelope: SealedEnvelope }>,
      ) => {
        try {
          return { slots: (await seal()).envelope.slots.length };
        } catch (e) {
          return { code: (e as EciesSealedPoeError).code };
        }
      };
      expect(await sealed(() => eciesSealedPoeWrap({ ...args, plaintext }))).toEqual(expected);
      expect(
        await sealed(() => sealStream({ ...args, plaintext: reads(plaintext, 4096) })),
      ).toEqual(expected);
    },
    SCAN_TIMEOUT,
  );

  it.each(corpus.passphrase_open_vectors)(
    'Argon2id limits when opening: $name',
    async (vector) => {
      await checkPassphraseOpen(vector);
      // Deriving the key alone enforces the same limits.
      if (vector.expected_error_code !== undefined) {
        const limits = limitsOf(vector.limits);
        await expect(
          derivePassphraseCek({
            envelope: passphraseEnvelopeOf(vector.envelope),
            passphrase: vector.passphrase,
            ...(limits ? { limits } : {}),
          }),
        ).rejects.toMatchObject({ code: vector.expected_error_code });
      }
    },
    KDF_TIMEOUT,
  );

  it.each(corpus.passphrase_seal_vectors)(
    'Argon2id ceiling when sealing: $name',
    checkPassphraseSeal,
  );
});

// ---------------------------------------------------------------------------
// stream-endings.json
// ---------------------------------------------------------------------------

type Transform =
  | { kind: 'flip_byte'; offset: number }
  | { kind: 'truncate_to'; length: number }
  | { kind: 'append_hex'; bytes_hex: string };

function transformed(source: Uint8Array, transforms: Transform[]): Uint8Array {
  let out = source;
  for (const transform of transforms) {
    if (transform.kind === 'flip_byte') {
      out = Uint8Array.from(out, (b, i) => (i === transform.offset ? b ^ 0x01 : b));
    } else if (transform.kind === 'truncate_to') {
      out = out.subarray(0, transform.length);
    } else {
      out = Uint8Array.of(...out, ...bytes(transform.bytes_hex));
    }
  }
  return out;
}

interface EndingVector {
  name: string;
  transforms: Transform[];
  recipient_secrets_hex?: string[];
  slots_mac_hex?: string;
  passphrase?: string;
  expected_reason: string | null;
  expected_plaintext_released: number;
}

describe('stream-endings.json', () => {
  const corpus = load<{
    plaintext_hex: string;
    hashes: Record<string, string>;
    slots: {
      envelope: EnvelopeHex;
      recipient_secrets_hex: string[];
      ciphertext_hex: string;
      vectors: EndingVector[];
    };
    passphrase: {
      envelope: PassphraseEnvelopeHex;
      passphrase: string;
      ciphertext_hex: string;
      vectors: EndingVector[];
    };
    seal_vectors: Array<{
      name: string;
      path: 'slots' | 'passphrase';
      kem?: string;
      recipient_publics_hex?: string[];
      passphrase?: string;
      params?: { m: number; t: number; p: number };
      hashes: Record<string, string>;
      expected_error_code: string;
      expected_ciphertext_released: number;
    }>;
  }>('stream-endings.json');
  const plaintext = bytes(corpus.plaintext_hex);
  const hashes = hashesOf(corpus.hashes);

  // How the stream is expected to end, and with how much plaintext handed out.
  const expectedEnding = (vector: EndingVector) => ({
    ending: vector.expected_reason === null ? null : { reason: vector.expected_reason },
    released: toHex(plaintext.subarray(0, vector.expected_plaintext_released)),
  });
  const observed = async (open: () => AsyncIterable<Uint8Array>) => {
    const { released, ending } = await drained(open);
    return { ending, released: toHex(released) };
  };
  // The buffered opener: the same reason, and no plaintext unless it is whole.
  const expectedBuffered = (vector: EndingVector): Outcome =>
    vector.expected_reason === null
      ? { plaintext: corpus.plaintext_hex }
      : { reason: vector.expected_reason };

  describe('slots path', () => {
    const base = bytes(corpus.slots.ciphertext_hex);
    it.each(corpus.slots.vectors)('$name', async (vector) => {
      const envelope = envelopeOf({
        ...corpus.slots.envelope,
        ...(vector.slots_mac_hex !== undefined ? { slots_mac_hex: vector.slots_mac_hex } : {}),
      });
      const keys = {
        recipientSecretKeys: (
          vector.recipient_secrets_hex ?? corpus.slots.recipient_secrets_hex
        ).map(bytes),
      };
      const ciphertext = transformed(base, vector.transforms);
      // The result must not depend on how the source cuts its reads.
      for (const readSize of [1024, 65_536, 65_537, 1 << 20]) {
        expect(
          await observed(
            () =>
              unwrapStream({ envelope, ciphertext: reads(ciphertext, readSize), hashes, keys })
                .plaintext,
          ),
        ).toEqual(expectedEnding(vector));
      }
      expect(
        outcomeOf(() => eciesSealedPoeUnwrap({ envelope, ciphertext, hashes, ...keys })),
      ).toEqual(expectedBuffered(vector));
    });
  });

  describe('passphrase path', () => {
    const base = bytes(corpus.passphrase.ciphertext_hex);
    const envelope = passphraseEnvelopeOf(corpus.passphrase.envelope);
    const READ_SIZES = [47, 1024, 65_537, 1 << 20];

    it.each(corpus.passphrase.vectors.map((vector, i) => ({ ...vector, i })))(
      '$name',
      async (vector) => {
        const passphrase = vector.passphrase ?? corpus.passphrase.passphrase;
        const blob = transformed(base, vector.transforms);
        const readSize = READ_SIZES[vector.i % READ_SIZES.length]!;
        expect(
          await observed(
            () =>
              passphraseOpenStream({ envelope, blob: reads(blob, readSize), passphrase, hashes })
                .plaintext,
          ),
        ).toEqual(expectedEnding(vector));

        let buffered: Outcome;
        if (vector.passphrase === undefined) {
          // Opening under the key derived once from the right passphrase is the
          // same decision as opening under the passphrase.
          const result = openWithPassphraseCek({ envelope, cek: await rightCek(), blob, hashes });
          buffered = result.matched
            ? { plaintext: toHex(result.plaintext) }
            : { reason: result.reason };
        } else {
          const result = await passphraseSealedPoeOpen({ envelope, blob, passphrase, hashes });
          buffered = result.matched
            ? { plaintext: toHex(result.plaintext) }
            : { reason: result.reason };
        }
        expect(buffered).toEqual(expectedBuffered(vector));
      },
      KDF_TIMEOUT,
    );

    let cek: Promise<Uint8Array> | undefined;
    const rightCek = (): Promise<Uint8Array> =>
      (cek ??= derivePassphraseCek({ envelope, passphrase: corpus.passphrase.passphrase }));
  });

  it.each(corpus.seal_vectors)(
    'sealing a stream of other content: $name',
    async (vector) => {
      const wrong = hashesOf(vector.hashes);
      const { released, ending } = await drained(async () =>
        vector.path === 'slots'
          ? (
              await sealStream({
                plaintext: reads(plaintext, 5000),
                hashes: wrong,
                recipientPublicKeys: vector.recipient_publics_hex!.map(bytes),
                kem: vector.kem as SealedKem,
              })
            ).ciphertext
          : (
              await passphraseSealStream({
                plaintext: reads(plaintext, 5000),
                hashes: wrong,
                passphrase: vector.passphrase!,
                params: vector.params!,
              })
            ).blob,
      );
      expect(ending).toEqual({ error_code: vector.expected_error_code });
      expect(released.length).toBe(vector.expected_ciphertext_released);
    },
    KDF_TIMEOUT,
  );
});
