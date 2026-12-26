// Passphrase-path sealed PoE: the CEK is derived directly from a normalised
// passphrase via Argon2id — no ephemeral keypair, no slots, no trial-decrypt
// loop, and no on-chain slots_mac. The key commitment that `slots_mac`
// provides on the slots path lives instead in a 32-byte header prepended
// INSIDE the ciphertext blob (same object, same URI, same fetch), so a
// chain-only observer gets no offline passphrase-test oracle: testing a guess
// requires possession of the blob itself.
//
//   blob = commitment(32) || STREAM chunks
//
// The commitment is an HMAC keyed by an HKDF leaf of the CEK over the
// passphrase-transcript hash, which binds the header fields, the Argon2id
// parameters, the normalization profile, and the item's hash claim. Open
// verifies it in constant time BEFORE any chunk is opened; a wrong passphrase
// is indistinguishable from a tampered record by design.

import { randomBytes } from '@noble/ciphers/utils.js';

import { argon2idV13 } from '../kdf/argon2id';
import { compareCt } from '../util/compare-ct';

import { contentMatchesHashes, type ItemHashes } from './content-hashes';
import { EciesSealedPoeError, SealedStreamError } from './errors';
import { normalizePassphrase } from './passphrase-normalize';
import { streamOpen, streamSeal, StreamTamperedError, TAG_SIZE } from './stream';
import { openBody, sealBody, type SealedPlaintextStream } from './stream-body';
import {
  computePassphraseCommitment,
  computePassphraseHash,
  itemHashesHash,
  passphrasePayloadKey,
} from './transcript';
import { SEALED_POE_AEAD } from './wrap';

const CEK_LENGTH = 32 as const;
const NONCE_LENGTH = 24 as const;
const COMMITMENT_LENGTH = 32 as const;
// The smallest well-formed passphrase-path blob: the 32-byte commitment header
// plus the lone tag of an empty final STREAM chunk. Shared by the buffered
// open's length check and the streaming open's lookahead, so both enforce the
// same pre-KDF floor.
const MIN_PASSPHRASE_BLOB_LENGTH = COMMITMENT_LENGTH + TAG_SIZE;
// Registry-pinned Argon2id constraints: salt 16..64 bytes; m (KiB) ≥ 65536,
// t ≥ 3, p ≥ 1; each parameter a uint ≤ 2^32 − 1. The floors are exported so
// a consumer that must stay in lockstep with them (a record-size estimator
// charging the canonical producer parameters, say) reads the one authoritative
// value instead of pinning its own copy.
export const PASSPHRASE_SALT_MIN_LENGTH = 16 as const;
const SALT_MAX_LENGTH = 64 as const;
export const PASSPHRASE_ARGON2_M_MIN = 65536 as const;
export const PASSPHRASE_ARGON2_T_MIN = 3 as const;
export const PASSPHRASE_ARGON2_P_MIN = 1 as const;
const PARAM_VALUE_MAX = 0xffff_ffff;

export interface PassphraseParams {
  readonly m: number;
  readonly t: number;
  readonly p: number;
}

// The reference ceiling on Argon2id work factors: 2 GiB of memory, 16 passes,
// 8 lanes. The parameters of an envelope are read from a record anyone can
// publish, and Argon2id allocates `m` KiB before it computes anything, so
// without a ceiling one record makes every reader that tries a passphrase on it
// allocate whatever its author wrote. This is the one constant behind both the
// structural validator's default and the check made here before any memory is
// allocated. It is deployment policy, not a wire rule: a reader may move it
// with `PassphraseOpenLimits`; sealing never exceeds it.
export const PASSPHRASE_ARGON2_CEILING: PassphraseParams = Object.freeze({
  m: 2_097_152,
  t: 16,
  p: 8,
});

// The most Argon2id work a reader accepts from an envelope. A field left out
// keeps its value from `PASSPHRASE_ARGON2_CEILING`; a field may be set lower,
// or higher for a reader that knows its records and has the memory.
export interface PassphraseOpenLimits {
  readonly maxMemoryKiB?: number;
  readonly maxIterations?: number;
  readonly maxParallelism?: number;
}

// Producer default: the registry floors for memory and iterations plus the
// RFC 9106 §4 recommended parallelism.
const DEFAULT_PARAMS: PassphraseParams = { m: 65536, t: 3, p: 4 };

// The passphrase-path `enc` envelope as carried on chain: no kem, no slots, no
// slots_mac: the commitment lives in the ciphertext blob.
export interface PassphraseSealedEnvelope {
  readonly scheme: 1;
  readonly aead: typeof SEALED_POE_AEAD;
  readonly nonce: Uint8Array;
  readonly passphrase: {
    readonly alg: 'argon2id';
    readonly salt: Uint8Array;
    readonly params: PassphraseParams;
  };
}

// What every passphrase seal takes, whatever form the plaintext comes in. The
// salt (16 bytes) and the nonce are drawn fresh on every call: a fixed or
// derived salt would make equal passphrases yield equal keys across records.
interface PassphraseSealInputs {
  // The item's plaintext-hash claim; bound into the commitment so a spliced
  // envelope fails the header check before any chunk opens. The plaintext must
  // be the one these digests name, or nothing is sealed.
  readonly hashes: ItemHashes;
  readonly passphrase: string;
  // Defaults to m=65536 KiB, t=3, p=4. Never above `PASSPHRASE_ARGON2_CEILING`.
  readonly params?: PassphraseParams;
}

export interface PassphraseSealArgs extends PassphraseSealInputs {
  readonly plaintext: Uint8Array;
}

// The salt and nonce a test vector fixes in place of fresh randomness. Not part
// of the public sealing functions; only the `testing` entry point supplies them.
export interface FixedPassphraseSecrets {
  readonly salt: Uint8Array;
  readonly nonce: Uint8Array;
}

export interface PassphraseSealedPoeOutput {
  readonly envelope: PassphraseSealedEnvelope;
  // commitment(32) || STREAM chunks, published as one object.
  readonly blob: Uint8Array;
}

export interface PassphraseOpenArgs {
  readonly envelope: PassphraseSealedEnvelope;
  readonly blob: Uint8Array;
  readonly passphrase: string;
  readonly hashes: ItemHashes;
  readonly limits?: PassphraseOpenLimits;
}

// Every decryption-layer failure (wrong passphrase, tampered salt/params/
// header, tampered commitment, malformed or tampered stream) collapses to the
// single TAMPERED_CIPHERTEXT outcome: the response gives an untrusted caller
// nothing to distinguish. CONTENT_HASH_MISMATCH is the one outcome past that
// layer: the passphrase was right and the blob intact, and the plaintext is not
// the one the item's `hashes` name. Neither carries plaintext.
export type PassphraseOpenResult =
  | { readonly matched: true; readonly plaintext: Uint8Array }
  | { readonly matched: false; readonly reason: 'TAMPERED_CIPHERTEXT' | 'CONTENT_HASH_MISMATCH' };

export interface DerivePassphraseCekArgs {
  readonly envelope: PassphraseSealedEnvelope;
  readonly passphrase: string;
  readonly limits?: PassphraseOpenLimits;
}

export interface PassphraseCekOpenArgs {
  readonly envelope: PassphraseSealedEnvelope;
  // The key `derivePassphraseCek` returned for this envelope.
  readonly cek: Uint8Array;
  readonly blob: Uint8Array;
  readonly hashes: ItemHashes;
}

// The stage at which a blob failed under an already derived key.
//   * `key_commitment`: the key does not reproduce the 32-byte header of the
//     blob. A mistyped passphrase and a changed header look the same here.
//   * `blob`: the blob is too short to be a ciphertext of this path, or its
//     header matched and a chunk then failed. No passphrase could open it.
// The split is for the holder of the passphrase. A service that answers
// callers it does not trust must give them the generic outcome only.
export type PassphraseCekOpenResult =
  | { readonly matched: true; readonly plaintext: Uint8Array }
  | {
      readonly matched: false;
      readonly reason: 'TAMPERED_CIPHERTEXT';
      readonly failed: 'key_commitment' | 'blob';
    }
  | { readonly matched: false; readonly reason: 'CONTENT_HASH_MISMATCH' };

function assertUint32(value: number, name: string): void {
  if (!Number.isInteger(value) || value < 0 || value > PARAM_VALUE_MAX) {
    throw new EciesSealedPoeError(
      'INVALID_PASSPHRASE_PARAMS',
      `passphrase.params.${name} MUST be a uint in 0..2^32-1, got ${String(value)}`,
    );
  }
}

// Shape checks shared by seal (over caller inputs) and open (over wire data),
// run before any KDF or AEAD primitive, in a pinned order: nonce, salt, the
// range of each parameter, then the floors.
function assertPassphraseBlock(args: {
  salt: Uint8Array;
  params: PassphraseParams;
  nonce: Uint8Array;
}): void {
  if (args.nonce.length !== NONCE_LENGTH) {
    throw new EciesSealedPoeError(
      'NONCE_LENGTH_MISMATCH',
      `nonce MUST be exactly ${NONCE_LENGTH} bytes, got ${args.nonce.length}`,
    );
  }
  if (args.salt.length < PASSPHRASE_SALT_MIN_LENGTH) {
    throw new EciesSealedPoeError(
      'ENC_PASSPHRASE_SALT_TOO_SHORT',
      `passphrase.salt MUST be at least ${PASSPHRASE_SALT_MIN_LENGTH} bytes, got ${args.salt.length}`,
    );
  }
  if (args.salt.length > SALT_MAX_LENGTH) {
    throw new EciesSealedPoeError(
      'ENC_PASSPHRASE_SALT_TOO_LONG',
      `passphrase.salt MUST be at most ${SALT_MAX_LENGTH} bytes, got ${args.salt.length}`,
    );
  }
  assertUint32(args.params.m, 'm');
  assertUint32(args.params.t, 't');
  assertUint32(args.params.p, 'p');
  if (
    args.params.m < PASSPHRASE_ARGON2_M_MIN ||
    args.params.t < PASSPHRASE_ARGON2_T_MIN ||
    args.params.p < PASSPHRASE_ARGON2_P_MIN
  ) {
    throw new EciesSealedPoeError(
      'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW',
      `passphrase.params MUST satisfy m >= ${PASSPHRASE_ARGON2_M_MIN}, t >= ${PASSPHRASE_ARGON2_T_MIN}, p >= ${PASSPHRASE_ARGON2_P_MIN}; got m=${args.params.m}, t=${args.params.t}, p=${args.params.p}`,
    );
  }
}

// The ceiling a call works under. A limit that is not a positive integer is a
// mistake of the caller: compared as it stands, a NaN would switch the ceiling
// off without a word.
function resolveCeiling(limits: PassphraseOpenLimits | undefined): PassphraseParams {
  const ceiling: PassphraseParams = {
    m: limits?.maxMemoryKiB ?? PASSPHRASE_ARGON2_CEILING.m,
    t: limits?.maxIterations ?? PASSPHRASE_ARGON2_CEILING.t,
    p: limits?.maxParallelism ?? PASSPHRASE_ARGON2_CEILING.p,
  };
  for (const value of [ceiling.m, ceiling.t, ceiling.p]) {
    if (!Number.isInteger(value) || value < 1 || value > PARAM_VALUE_MAX) {
      throw new EciesSealedPoeError(
        'INVALID_PASSPHRASE_PARAMS',
        `each passphrase limit MUST be an integer in 1..2^32-1, got ${String(value)}`,
      );
    }
  }
  return ceiling;
}

// Checked after the floors and before Argon2id is given anything to allocate.
function assertWithinCeiling(params: PassphraseParams, ceiling: PassphraseParams): void {
  if (params.m > ceiling.m || params.t > ceiling.t || params.p > ceiling.p) {
    throw new EciesSealedPoeError(
      'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY',
      `passphrase.params m=${params.m}, t=${params.t}, p=${params.p} exceed the accepted ceiling m=${ceiling.m}, t=${ceiling.t}, p=${ceiling.p}`,
    );
  }
}

// The identifiers and the shape of an envelope read from a record, checked
// before any KDF or AEAD work on the open path: scheme, aead, alg, then the
// passphrase block.
function assertOpenableEnvelope(envelope: PassphraseSealedEnvelope): void {
  if (envelope.scheme !== 1) {
    throw new EciesSealedPoeError(
      'UNSUPPORTED_ENVELOPE_SCHEME',
      `envelope.scheme=${String(envelope.scheme)} unsupported (expected 1)`,
    );
  }
  if (envelope.aead !== SEALED_POE_AEAD) {
    throw new EciesSealedPoeError(
      'UNSUPPORTED_AEAD_ALG',
      `envelope.aead=${String(envelope.aead)} unsupported (expected '${SEALED_POE_AEAD}')`,
    );
  }
  if (envelope.passphrase.alg !== 'argon2id') {
    throw new EciesSealedPoeError(
      'ENC_PASSPHRASE_ALG_UNSUPPORTED',
      `passphrase.alg=${String(envelope.passphrase.alg)} unsupported (expected 'argon2id')`,
    );
  }
  assertPassphraseBlock({
    salt: envelope.passphrase.salt,
    params: envelope.passphrase.params,
    nonce: envelope.nonce,
  });
}

// CEK = argon2id(password, salt, params, 32) with the Argon2 version pinned at
// 0x13. `password` is the already-normalized passphrase byte string
// (cardano-poe-pw-norm-v1 via `normalizePassphrase`): normalization is a
// separate, earlier step so its typed rejections fire before any
// blob-dependent work on the open path.
async function argon2Cek(
  password: Uint8Array,
  salt: Uint8Array,
  params: PassphraseParams,
): Promise<Uint8Array> {
  try {
    return await argon2idV13({
      password,
      salt,
      memSizeKB: params.m,
      iterations: params.t,
      parallelism: params.p,
      outBytes: CEK_LENGTH,
    });
  } catch (cause) {
    throw new EciesSealedPoeError('KDF_DERIVATION_FAILED', 'argon2id rejected the derivation', {
      cause,
    });
  }
}

function commitmentFor(
  envelope: PassphraseSealedEnvelope,
  cek: Uint8Array,
  hashesHash: Uint8Array,
): Uint8Array {
  const pwHash = computePassphraseHash({
    aead: envelope.aead,
    nonce: envelope.nonce,
    hashesHash,
    salt: envelope.passphrase.salt,
    params: envelope.passphrase.params,
  });
  return computePassphraseCommitment({ cek, pwHash });
}

// A seal whose inputs have all been judged, with nothing derived yet.
interface PassphraseSealPlan {
  readonly envelope: PassphraseSealedEnvelope;
  readonly password: Uint8Array;
  readonly hashesHash: Uint8Array;
}

// Typed rejections of a seal, in a pinned order and all before Argon2id runs:
// the item's hash claim, passphrase normalization, then the passphrase block
// (nonce, salt, parameter range, floors) and the ceiling.
function planPassphraseSeal(
  args: PassphraseSealInputs,
  fixed: FixedPassphraseSecrets | undefined,
): PassphraseSealPlan {
  const hashesHash = itemHashesHash(args.hashes);
  const password = normalizePassphrase(args.passphrase);
  const salt = fixed?.salt ?? randomBytes(PASSPHRASE_SALT_MIN_LENGTH);
  const nonce = fixed?.nonce ?? randomBytes(NONCE_LENGTH);
  const params = args.params ?? DEFAULT_PARAMS;
  assertPassphraseBlock({ salt, params, nonce });
  assertWithinCeiling(params, PASSPHRASE_ARGON2_CEILING);
  return {
    envelope: {
      scheme: 1,
      aead: SEALED_POE_AEAD,
      nonce,
      passphrase: { alg: 'argon2id', salt, params: { m: params.m, t: params.t, p: params.p } },
    },
    password,
    hashesHash,
  };
}

// The expensive half of a seal: the key, and from it the commitment header of
// the blob and the key the body is sealed under.
async function keyPassphraseSeal(
  plan: PassphraseSealPlan,
): Promise<{ commitment: Uint8Array; payloadKey: Uint8Array }> {
  const { envelope } = plan;
  const cek = await argon2Cek(plan.password, envelope.passphrase.salt, envelope.passphrase.params);
  return {
    commitment: commitmentFor(envelope, cek, plan.hashesHash),
    payloadKey: passphrasePayloadKey({ cek, nonce: envelope.nonce }),
  };
}

// The buffered seal behind `passphraseSealedPoeSeal` and its vector twin.
export async function passphraseSealBuffered(
  args: PassphraseSealArgs,
  fixed?: FixedPassphraseSecrets,
): Promise<PassphraseSealedPoeOutput> {
  const plan = planPassphraseSeal(args, fixed);
  // Checked before the key derivation: a plaintext that is not the one `hashes`
  // names is never sealed, and no Argon2id work is spent on it.
  if (!contentMatchesHashes(args.hashes, args.plaintext)) {
    throw new EciesSealedPoeError(
      'CONTENT_HASH_MISMATCH',
      'plaintext does not match the digests in hashes',
    );
  }
  const { commitment, payloadKey } = await keyPassphraseSeal(plan);
  const stream = streamSeal({ payloadKey, plaintext: args.plaintext });

  const blob = new Uint8Array(commitment.length + stream.length);
  blob.set(commitment, 0);
  blob.set(stream, commitment.length);
  return { envelope: plan.envelope, blob };
}

/**
 * Seal `plaintext` under a passphrase. The salt and the nonce are drawn fresh
 * on every call.
 */
export async function passphraseSealedPoeSeal(
  args: PassphraseSealArgs,
): Promise<PassphraseSealedPoeOutput> {
  return passphraseSealBuffered(args);
}

// Open `blob` under a key that is already derived. `hashesHash` is the digest of
// the item's hash claim; the envelope has passed `assertOpenableEnvelope`.
function openBlobUnderCek(
  envelope: PassphraseSealedEnvelope,
  cek: Uint8Array,
  blob: Uint8Array,
  hashes: ItemHashes,
  hashesHash: Uint8Array,
): PassphraseCekOpenResult {
  // A blob shorter than the 32-byte commitment header plus the lone tag of an
  // empty final chunk cannot be well-formed under any key.
  if (blob.length < MIN_PASSPHRASE_BLOB_LENGTH) {
    return { matched: false, reason: 'TAMPERED_CIPHERTEXT', failed: 'blob' };
  }

  // Constant-time commitment check BEFORE any chunk is opened: the commitment
  // (not merely a Poly1305 tag deep in the stream) is what a correct passphrase
  // must reproduce, and a mismatch never begins streaming.
  const expected = commitmentFor(envelope, cek, hashesHash);
  if (!compareCt(expected, blob.subarray(0, COMMITMENT_LENGTH))) {
    return { matched: false, reason: 'TAMPERED_CIPHERTEXT', failed: 'key_commitment' };
  }

  let plaintext: Uint8Array;
  try {
    plaintext = streamOpen({
      payloadKey: passphrasePayloadKey({ cek, nonce: envelope.nonce }),
      ciphertext: blob.subarray(COMMITMENT_LENGTH),
    });
  } catch (e) {
    if (!(e instanceof StreamTamperedError)) throw e;
    return { matched: false, reason: 'TAMPERED_CIPHERTEXT', failed: 'blob' };
  }
  // The right passphrase and an intact blob, holding content other than the
  // one the record names: the sender's claim is false, and the plaintext is
  // not handed out as if it were confirmed.
  if (!contentMatchesHashes(hashes, plaintext)) {
    return { matched: false, reason: 'CONTENT_HASH_MISMATCH' };
  }
  return { matched: true, plaintext };
}

/**
 * Derive the content-encryption key of a passphrase-path envelope.
 *
 * Argon2id is the expensive step of opening, and the key depends only on the
 * passphrase and the envelope, never on the ciphertext blob. A caller that
 * tries several copies of a blob derives the key once and opens each copy with
 * `openWithPassphraseCek`.
 *
 * Typed rejections fire in a pinned order: passphrase normalization, the
 * envelope identifiers and shape, the ceiling on the parameters, then the
 * derivation itself.
 */
export async function derivePassphraseCek(args: DerivePassphraseCekArgs): Promise<Uint8Array> {
  const ceiling = resolveCeiling(args.limits);
  const password = normalizePassphrase(args.passphrase);
  assertOpenableEnvelope(args.envelope);
  assertWithinCeiling(args.envelope.passphrase.params, ceiling);
  return argon2Cek(password, args.envelope.passphrase.salt, args.envelope.passphrase.params);
}

/**
 * Open a passphrase-path blob with a key from `derivePassphraseCek`. Runs no
 * key derivation. The result names the stage that failed, see
 * `PassphraseCekOpenResult`.
 */
export function openWithPassphraseCek(args: PassphraseCekOpenArgs): PassphraseCekOpenResult {
  const hashesHash = itemHashesHash(args.hashes);
  assertOpenableEnvelope(args.envelope);
  if (args.cek.length !== CEK_LENGTH) {
    throw new EciesSealedPoeError(
      'INVALID_CEK_LENGTH',
      `cek MUST be exactly ${CEK_LENGTH} bytes, got ${args.cek.length}`,
    );
  }
  return openBlobUnderCek(args.envelope, args.cek, args.blob, args.hashes, hashesHash);
}

// Everything an open needs before the blob is looked at, with the typed
// rejections in their pinned order: the item's hash claim, passphrase
// normalization, the envelope (scheme, aead, alg, nonce, salt, parameter range,
// floors), then the ceiling. Every one of them strictly precedes any
// blob-dependent generic failure, so a malformed call is reported the same way
// whatever blob accompanies it.
function prepareOpen(args: {
  readonly envelope: PassphraseSealedEnvelope;
  readonly passphrase: string;
  readonly hashes: ItemHashes;
  readonly limits?: PassphraseOpenLimits;
}): { hashesHash: Uint8Array; password: Uint8Array } {
  const ceiling = resolveCeiling(args.limits);
  const hashesHash = itemHashesHash(args.hashes);
  const password = normalizePassphrase(args.passphrase);
  assertOpenableEnvelope(args.envelope);
  assertWithinCeiling(args.envelope.passphrase.params, ceiling);
  return { hashesHash, password };
}

export async function passphraseSealedPoeOpen(
  args: PassphraseOpenArgs,
): Promise<PassphraseOpenResult> {
  const { envelope, blob } = args;
  const { hashesHash, password } = prepareOpen(args);

  // A blob below the floor is rejected before the KDF, so no Argon2 work is
  // spent on it. The blob is public input; the early return reveals nothing.
  if (blob.length < MIN_PASSPHRASE_BLOB_LENGTH) {
    return { matched: false, reason: 'TAMPERED_CIPHERTEXT' };
  }

  const cek = await argon2Cek(password, envelope.passphrase.salt, envelope.passphrase.params);
  const opened = openBlobUnderCek(envelope, cek, blob, args.hashes, hashesHash);
  return opened.matched ? opened : { matched: false, reason: opened.reason };
}

// =============================================================================
// Streaming twins
// =============================================================================
//
// `passphraseSealStream` / `passphraseOpenStream` are the async-iterable twins
// of the buffered pair above, mirroring the KEM-slots streaming pair
// (`sealStream` / `unwrapStream` in `stream-seal.ts`): AsyncIterable in/out,
// AbortSignal checked at chunk boundaries, and a multi-gigabyte payload sealed
// or opened without ever buffering the whole plaintext or blob. The output is
// byte-identical to the buffered pair for the same passphrase / salt / params
// / nonce / hashes: the commitment header and the content payload key are a
// pure function of those inputs, never of the plaintext, so they are derived
// up front through the exact same helpers the buffered pair uses, and the body
// then runs through the same machine as the KEM-slots streams. What the two
// streams promise is stated in `stream-body.ts`.

// Input to `passphraseSealStream`: the buffered seal's inputs with the
// plaintext supplied as an async stream instead of a buffer. `signal` is
// checked at every chunk boundary while the body streams.
export interface PassphraseSealStreamArgs extends PassphraseSealInputs {
  readonly plaintext: AsyncIterable<Uint8Array>;
  readonly signal?: AbortSignal;
}

export interface PassphraseSealStreamResult {
  // Fully resolved before the first body byte is read.
  readonly envelope: PassphraseSealedEnvelope;
  // Drains the blob: the 32-byte commitment header first, then the sealed
  // STREAM one chunk at a time. Publishable only once it has been consumed to
  // its end without an error (see `stream-body.ts`).
  readonly blob: AsyncIterable<Uint8Array>;
}

// The streaming seal behind `passphraseSealStream` and its vector twin.
export async function passphraseSealStreamWith(
  args: PassphraseSealStreamArgs,
  fixed?: FixedPassphraseSecrets,
): Promise<PassphraseSealStreamResult> {
  args.signal?.throwIfAborted();
  const plan = planPassphraseSeal(args, fixed);
  const { commitment, payloadKey } = await keyPassphraseSeal(plan);

  async function* drive(): AsyncGenerator<Uint8Array> {
    yield commitment;
    yield* sealBody({
      payloadKey,
      plaintext: args.plaintext,
      hashes: args.hashes,
      signal: args.signal,
    });
  }

  return { envelope: plan.envelope, blob: drive() };
}

/**
 * Seal a plaintext stream under a passphrase. The envelope and the 32-byte
 * commitment header depend only on the passphrase, the KDF inputs, the nonce,
 * and the item's `hashes`, never on the plaintext, so they are resolved up
 * front; the `blob` iterable then yields the commitment first and drives the
 * body seal lazily as it is consumed. Peak memory is one CHUNK_SIZE plaintext
 * block plus one sealed block.
 *
 * Typed input errors reject this call, in the buffered seal's order, and so
 * does a failed key derivation. A plaintext that does not match `hashes` fails
 * the `blob` iteration with `CONTENT_HASH_MISMATCH` before its last chunk is
 * emitted. `signal` aborts the body seal at the next chunk boundary.
 */
export async function passphraseSealStream(
  args: PassphraseSealStreamArgs,
): Promise<PassphraseSealStreamResult> {
  return passphraseSealStreamWith(args);
}

export interface PassphraseOpenStreamArgs {
  readonly envelope: PassphraseSealedEnvelope;
  // The ciphertext blob source: commitment(32) || STREAM chunks.
  readonly blob: AsyncIterable<Uint8Array>;
  readonly passphrase: string;
  readonly hashes: ItemHashes;
  readonly limits?: PassphraseOpenLimits;
  readonly signal?: AbortSignal;
}

/**
 * Open a passphrase-path blob while streaming its body.
 *
 * A mistake in the call or in the envelope throws its typed
 * `EciesSealedPoeError` from this call, in the buffered open's order, before
 * anything is read from the blob. Everything that depends on the passphrase or
 * on the blob surfaces from the `plaintext` iteration:
 *
 *   - The blob's first 48 bytes (the commitment header plus the lone tag of the
 *     smallest well-formed STREAM) are read before any key derivation. A source
 *     that ends below that floor is `TAMPERED_CIPHERTEXT`, and Argon2id never
 *     runs for it.
 *   - The key is derived and the commitment verified in constant time BEFORE
 *     any chunk is opened. A wrong passphrase and a changed header are both
 *     `TAMPERED_CIPHERTEXT`, with nothing handed out.
 *   - The body then ends as every stream does: `TAMPERED_CIPHERTEXT` for a
 *     body that is altered, cut or extended, `CONTENT_HASH_MISMATCH` when the
 *     plaintext is not the one `hashes` names.
 */
export function passphraseOpenStream(args: PassphraseOpenStreamArgs): SealedPlaintextStream {
  args.signal?.throwIfAborted();
  const { envelope } = args;
  const { hashesHash, password } = prepareOpen(args);

  async function* drive(): AsyncGenerator<Uint8Array> {
    // The source is read by hand (instead of `for await`) so that the bytes it
    // hands over past the 48-byte lookahead are kept and replayed into the
    // body. In exchange, the `finally` closes it on every way out: the end, an
    // error, an abort, or a consumer that stops early.
    const source = args.blob[Symbol.asyncIterator]();
    try {
      const lookahead = new Uint8Array(MIN_PASSPHRASE_BLOB_LENGTH);
      let filled = 0;
      let leftover: Uint8Array | null = null;
      while (filled < MIN_PASSPHRASE_BLOB_LENGTH) {
        args.signal?.throwIfAborted();
        const step = await source.next();
        if (step.done === true) break;
        const take = Math.min(MIN_PASSPHRASE_BLOB_LENGTH - filled, step.value.length);
        lookahead.set(step.value.subarray(0, take), filled);
        filled += take;
        if (take < step.value.length) leftover = step.value.subarray(take);
      }
      args.signal?.throwIfAborted();
      if (filled < MIN_PASSPHRASE_BLOB_LENGTH) {
        throw new SealedStreamError(
          'TAMPERED_CIPHERTEXT',
          'the blob is shorter than its commitment header and one tag',
        );
      }

      const cek = await argon2Cek(password, envelope.passphrase.salt, envelope.passphrase.params);
      const expected = commitmentFor(envelope, cek, hashesHash);
      if (!compareCt(expected, lookahead.subarray(0, COMMITMENT_LENGTH))) {
        throw new SealedStreamError(
          'TAMPERED_CIPHERTEXT',
          'the key does not reproduce the commitment header of the blob',
        );
      }

      // The body: the lookahead past the commitment header, then the bytes
      // over-read while filling it, then the rest of the source.
      const body = (async function* (): AsyncGenerator<Uint8Array> {
        yield lookahead.subarray(COMMITMENT_LENGTH);
        if (leftover !== null) yield leftover;
        for (;;) {
          const step = await source.next();
          if (step.done === true) return;
          yield step.value;
        }
      })();
      yield* openBody({
        payloadKey: passphrasePayloadKey({ cek, nonce: envelope.nonce }),
        ciphertext: body,
        hashes: args.hashes,
        signal: args.signal,
      });
    } finally {
      await source.return?.();
    }
  }

  return { plaintext: drive() };
}
