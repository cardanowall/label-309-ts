// Multi-recipient sealed-PoE wrap (age-style KEM-then-wrap slots + segmented
// STREAM content). Wire-field names are fixed by the standard: scheme, aead,
// kem, nonce, slots, slots_mac.
//
// Two KEM branches share one envelope shape, discriminated on the envelope-level
// `kem` field:
//
//   • kem: 'x25519'            — classical age-style ECIES. Per-slot epk(32) + wrap(48).
//   • kem: 'mlkem768x25519'    — X-Wing hybrid (ML-KEM-768 + X25519). Per-slot the
//                                1120-byte X-Wing ciphertext as a single byte
//                                string (`kem_ct`) + wrap(48). No per-slot epk.
//
// The slot type is a discriminated union so every consumer is forced — at compile
// time — to branch on the KEM before touching kem-specific fields.

import { bytesToHex, randomBytes } from '@noble/ciphers/utils.js';

import { chacha20Poly1305Encrypt } from '../aead/chacha20-poly1305';
import {
  mlkem768x25519Encapsulate,
  MLKEM768X25519_ENC_LENGTH,
  MLKEM768X25519_ESEED_LENGTH,
  MLKEM768X25519_PUBLIC_KEY_LENGTH,
  mlkem768x25519PublicKeyIsValid,
} from '../kem/mlkem768x25519';
import { isLowOrderX25519PublicKey, x25519Ecdh, x25519PublicKey } from '../kem/x25519';
import { hkdfSha256 } from '../kdf/hkdf';

import { contentMatchesHashes, type ItemHashes } from './content-hashes';
import { sealedEnvelopeEncodedLength } from './envelope-size';
import { EciesSealedPoeError } from './errors';
import { streamSeal } from './stream';
import {
  computeSlotsHash,
  computeSlotsMac,
  itemHashesHash,
  MAX_DECODED_ENVELOPE_BYTES,
  MAX_SLOTS,
  slotsPayloadKey,
  x25519KekSalt,
  xwingKekSalt,
} from './transcript';

// The envelope-level KEM discriminator.
export type SealedKem = 'x25519' | 'mlkem768x25519';

// The sole registered content format under enc.scheme 1: ChaCha20-Poly1305 in
// the 64 KiB segmented STREAM layout. Producers MUST emit this identifier
// byte-exact.
export const SEALED_POE_AEAD = 'chacha20-poly1305-stream64k' as const;

// HKDF info strings — fixed protocol labels for KEK derivation. Each doubles as
// the per-slot wrap AEAD AAD (never empty AAD). Byte-length invariants enforce
// that the SCREAMING_SNAKE constants stay in sync with the ASCII literals every
// conformant verifier hashes against.
export const CARDANO_POE_HKDF_INFO_KEK: Uint8Array = new TextEncoder().encode('cardano-poe-kek-v1');
// Hybrid (X-Wing) per-slot KEK label. Distinct from the classical label so a
// KEK derived under one KEM can never collide with the other.
export const CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519: Uint8Array = new TextEncoder().encode(
  'cardano-poe-kek-mlkem768x25519-v1',
);

const ZERO_NONCE_12: Uint8Array = new Uint8Array(12);
const X25519_PUBLIC_KEY_LENGTH = 32 as const;
const X25519_SECRET_KEY_LENGTH = 32 as const;
const CEK_LENGTH = 32 as const;
const NONCE_LENGTH = 24 as const;
const WRAP_LENGTH = 48 as const;
const SLOTS_MAC_LENGTH = 32 as const;

if (CARDANO_POE_HKDF_INFO_KEK.length !== 18) {
  throw new Error('CARDANO_POE_HKDF_INFO_KEK byte-length invariant violated (expected 18)');
}
if (CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519.length !== 33) {
  throw new Error(
    'CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519 byte-length invariant violated (expected 33)',
  );
}
if (ZERO_NONCE_12.length !== 12) {
  throw new Error('ZERO_NONCE_12 byte-length invariant violated (expected 12)');
}

// Classical per-slot wire shape: { epk: bstr(32), wrap: bstr(48) }.
export interface X25519Slot {
  readonly epk: Uint8Array;
  readonly wrap: Uint8Array;
}

// Hybrid per-slot wire shape: { kem_ct: bstr(1120), wrap: bstr(48) }. `kem_ct`
// is the X-Wing ciphertext as a single byte string. There is NO per-slot epk
// (the X25519 ephemeral is the trailing 32 bytes of kem_ct) and NO per-slot kem
// field — the KEM identifier is hoisted to envelope scope (every slot shares it).
export interface Mlkem768X25519Slot {
  readonly kem_ct: Uint8Array;
  readonly wrap: Uint8Array;
}

// Sealed envelope wire shape (discriminated on `kem`).
export type SealedEnvelope =
  | {
      readonly scheme: 1;
      readonly aead: typeof SEALED_POE_AEAD;
      readonly kem: 'x25519';
      readonly nonce: Uint8Array;
      readonly slots: ReadonlyArray<X25519Slot>;
      readonly slots_mac: Uint8Array;
    }
  | {
      readonly scheme: 1;
      readonly aead: typeof SEALED_POE_AEAD;
      readonly kem: 'mlkem768x25519';
      readonly nonce: Uint8Array;
      readonly slots: ReadonlyArray<Mlkem768X25519Slot>;
      readonly slots_mac: Uint8Array;
    };

export interface SealedPoeOutput {
  readonly envelope: SealedEnvelope;
  readonly ciphertext: Uint8Array;
}

export interface WrapArgs {
  readonly plaintext: Uint8Array;
  // The item's plaintext-hash claim (registered algorithm id → digest bytes).
  // Its labelled digest is bound into the slots transcript, so the on-chain
  // slots_mac match also confirms the envelope belongs to this hash claim. The
  // plaintext must be the one these digests name, or nothing is sealed.
  readonly hashes: ItemHashes;
  readonly recipientPublicKeys: ReadonlyArray<Uint8Array>;
  // The KEM every slot is wrapped under; each recipient key must be a public
  // key of this KEM. `mlkem768x25519` is the one to choose unless a recipient
  // only has a classical key.
  readonly kem: SealedKem;
}

// The secrets a test vector fixes in place of fresh randomness. Not part of
// the public sealing functions: a content key or nonce that repeats reveals
// both plaintexts, so only the `testing` entry point can supply them.
export interface FixedSealSecrets {
  readonly cek: Uint8Array;
  readonly nonce: Uint8Array;
  // One per recipient, in recipient order: a 32-byte X25519 ephemeral scalar
  // under `x25519`, 64 bytes of X-Wing encapsulation randomness under
  // `mlkem768x25519`.
  readonly ephemeralSecrets: ReadonlyArray<Uint8Array>;
}

// Anonymity invariant: wire ordering MUST NOT encode "primary
// recipient first". A CSPRNG-keyed Fisher-Yates shuffle uniformly permutes the
// slot array so trial-decrypt order leaks no recipient identity. The
// slot-set HMAC is computed AFTER this shuffle, binding the on-wire order.
//
// Draw an unbiased index in [0, m) from a CSPRNG uint32 via rejection sampling.
// A plain `u32 % m` skews toward the low residues whenever `m` does not divide
// 2^32 evenly: the values [0, 2^32 mod m) each occur one extra time. This
// function exists purely to produce a UNIFORM permutation, so the bias — though
// cryptographically negligible — is exactly the property we cannot tolerate.
// We reject any draw landing in the final partial block [limit, 2^32) and
// redraw, leaving only the residues that map uniformly onto [0, m).
// Exported (from this module only, not from the package) so the rejection-bound
// arithmetic can be asserted directly, without a flaky distribution check.
export function uniformIndexBelow(m: number): number {
  // 2^32 mod m, computed without overflowing the 32-bit space.
  const limit = 0x1_0000_0000 - (0x1_0000_0000 % m);
  const buf = new Uint32Array(1);
  let x: number;
  do {
    crypto.getRandomValues(buf);
    x = buf[0] as number;
  } while (x >= limit);
  return x % m;
}

function csprngShuffle<T>(arr: T[]): void {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = uniformIndexBelow(i + 1);
    const tmp = arr[i] as T;
    arr[i] = arr[j] as T;
    arr[j] = tmp;
  }
}

// Wrap the CEK for one classical recipient: age-style ECIES stanza with the
// labelled-hash KEK salt binding nonce, epk, and pub_R.
function wrapSlotX25519(args: {
  pubR: Uint8Array;
  privEph: Uint8Array | undefined;
  cek: Uint8Array;
  nonce: Uint8Array;
}): X25519Slot {
  const privEph = args.privEph ?? randomBytes(X25519_SECRET_KEY_LENGTH);
  const epk = x25519PublicKey({ secretKey: privEph });
  const shared = x25519Ecdh({ secretKey: privEph, theirPublicKey: args.pubR });
  const kek = hkdfSha256({
    ikm: shared,
    salt: x25519KekSalt({ nonce: args.nonce, epk, pubR: args.pubR }),
    info: CARDANO_POE_HKDF_INFO_KEK,
    length: 32,
  });
  // Per-slot wrap AAD MUST be the 18-byte ASCII literal of the KEK info
  // string (never empty AAD).
  const wrap = chacha20Poly1305Encrypt({
    key: kek,
    nonce: ZERO_NONCE_12,
    aad: CARDANO_POE_HKDF_INFO_KEK,
    plaintext: args.cek,
  });
  if (wrap.length !== WRAP_LENGTH) {
    throw new Error(`internal: wrap.length=${wrap.length}, expected ${WRAP_LENGTH}`);
  }
  return { epk, wrap };
}

// Wrap the CEK for one hybrid recipient: X-Wing encapsulation → HKDF → AEAD.
// The KEK info label doubles as the wrap AEAD AAD, mirroring the classical path.
function wrapSlotMlkem768X25519(args: {
  pubR: Uint8Array;
  eseed: Uint8Array | undefined;
  cek: Uint8Array;
  nonce: Uint8Array;
}): Mlkem768X25519Slot {
  // The caller judged the key (assertSealInputs), so encapsulation cannot
  // refuse it.
  const { enc, ss } = mlkem768x25519Encapsulate({
    publicKey: args.pubR,
    ...(args.eseed !== undefined ? { eseed: args.eseed } : {}),
  });
  if (enc.length !== MLKEM768X25519_ENC_LENGTH) {
    throw new Error(`internal: enc.length=${enc.length}, expected ${MLKEM768X25519_ENC_LENGTH}`);
  }
  // The hybrid KEK salt binds the envelope nonce, the slot's own X-Wing
  // ciphertext, and the recipient public key, mirroring the classical salt: the
  // ciphertext anchors the KEK to a slot-unique value and `pub_R` binds it to
  // the specific recipient. It is computed outside the KEM, over the slot's wire
  // bytes, so it holds X-Wing as a black-box KEM.
  const kek = hkdfSha256({
    ikm: ss,
    salt: xwingKekSalt({ nonce: args.nonce, kemCt: enc, pubR: args.pubR }),
    info: CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
    length: 32,
  });
  const wrap = chacha20Poly1305Encrypt({
    key: kek,
    nonce: ZERO_NONCE_12,
    aad: CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
    plaintext: args.cek,
  });
  if (wrap.length !== WRAP_LENGTH) {
    throw new Error(`internal: wrap.length=${wrap.length}, expected ${WRAP_LENGTH}`);
  }
  return { kem_ct: enc, wrap };
}

// The zero-nonce per-slot wrap is sound only while every slot has its own KEK,
// and the KEK is a function of the slot's KEM material. Repeated material means
// the randomness repeated (a broken or injected source), so nothing is sealed.
function assertUniqueKemMaterial(
  materials: ReadonlyArray<Uint8Array>,
  field: 'epk' | 'kem_ct',
): void {
  const seen = new Set<string>();
  materials.forEach((material, i) => {
    const key = bytesToHex(material);
    if (seen.has(key)) {
      throw new EciesSealedPoeError(
        'ENC_SLOTS_DUPLICATE_KEM_MATERIAL',
        `slots[${i}].${field} duplicates an earlier slot; per-slot KEK uniqueness is violated`,
      );
    }
    seen.add(key);
  });
}

// The envelope half of the wrap, shared by the buffered and the streaming
// sealer: the CEK and nonce drawn (or taken), the slots built and shuffled, and
// slots_mac computed. Everything EXCEPT sealing the body. The envelope depends
// only on CEK, nonce, recipients, and hashes, never on the plaintext, so it is
// fully resolved before a single content byte is read.
export interface SealedEnvelopeBuild {
  readonly envelope: SealedEnvelope;
  readonly payloadKey: Uint8Array;
}

// Input to `buildSealedEnvelope`: the wrap args minus `plaintext` (the body is
// the streaming/buffered caller's concern, not the envelope's).
export type EnvelopeArgs = Omit<WrapArgs, 'plaintext'>;

const EPHEMERAL_SECRET_LENGTH: Readonly<Record<SealedKem, number>> = {
  x25519: X25519_SECRET_KEY_LENGTH,
  mlkem768x25519: MLKEM768X25519_ESEED_LENGTH,
};

// A seal whose inputs have all been judged, with nothing drawn or derived yet.
interface SealPlan {
  readonly args: EnvelopeArgs;
  readonly fixed: FixedSealSecrets | undefined;
  readonly hashesHash: Uint8Array;
}

// Typed rejections fire in a pinned order, all before any key work: the hash
// claim, the KEM identifier, the recipient list (present, not too many, not too
// large an envelope), each recipient key in turn, then (for a vector) the fixed
// secrets.
function planSeal(args: EnvelopeArgs, fixed: FixedSealSecrets | undefined): SealPlan {
  // Judged before anything else: an item whose hash claim cannot stand is not
  // sealed, whatever else is wrong with the call.
  const hashesHash = itemHashesHash(args.hashes);
  assertSealInputs(args, fixed);
  return { args, fixed, hashesHash };
}

// An envelope with `count` empty-valued slots of `kem`: every field has the
// length the sealed one will have, which is all its encoded size depends on.
function envelopeOfSize(kem: SealedKem, count: number): SealedEnvelope {
  const header = {
    scheme: 1,
    aead: SEALED_POE_AEAD,
    nonce: new Uint8Array(NONCE_LENGTH),
    slots_mac: new Uint8Array(SLOTS_MAC_LENGTH),
  } as const;
  const wrap = new Uint8Array(WRAP_LENGTH);
  return kem === 'x25519'
    ? {
        ...header,
        kem,
        slots: new Array<X25519Slot>(count).fill({
          epk: new Uint8Array(X25519_PUBLIC_KEY_LENGTH),
          wrap,
        }),
      }
    : {
        ...header,
        kem,
        slots: new Array<Mlkem768X25519Slot>(count).fill({
          kem_ct: new Uint8Array(MLKEM768X25519_ENC_LENGTH),
          wrap,
        }),
      };
}

function assertSealInputs(args: EnvelopeArgs, fixed: FixedSealSecrets | undefined): void {
  const { kem, recipientPublicKeys } = args;
  if (kem !== 'x25519' && kem !== 'mlkem768x25519') {
    throw new EciesSealedPoeError(
      'UNSUPPORTED_KEM_ALG',
      `kem=${String(kem)} unsupported (expected 'x25519' or 'mlkem768x25519')`,
    );
  }
  const n = recipientPublicKeys.length;
  if (n < 1) {
    throw new EciesSealedPoeError(
      'ENC_SLOTS_EMPTY',
      `recipientPublicKeys.length=${n} must be >= 1`,
    );
  }
  // The bounds every reader applies to the envelope, in the reader's order. An
  // envelope above one of them is refused by the record encoder and by every
  // recipient, so nothing is sealed, and no storage paid, for a record nobody
  // could use. A transaction carries far less: whoever assembles the record
  // still polices its own byte budget.
  if (n > MAX_SLOTS) {
    throw new EciesSealedPoeError(
      'ENC_SLOTS_TOO_MANY',
      `recipientPublicKeys.length=${n} exceeds MAX_SLOTS=${MAX_SLOTS}`,
    );
  }
  const envelopeBytes = sealedEnvelopeEncodedLength(envelopeOfSize(kem, n));
  if (envelopeBytes > MAX_DECODED_ENVELOPE_BYTES) {
    throw new EciesSealedPoeError(
      'ENC_ENVELOPE_TOO_LARGE',
      `an envelope for ${n} recipients is ${envelopeBytes} bytes; the bound is MAX_DECODED_ENVELOPE_BYTES=${MAX_DECODED_ENVELOPE_BYTES}`,
    );
  }
  const expectedPubLen =
    kem === 'x25519' ? X25519_PUBLIC_KEY_LENGTH : MLKEM768X25519_PUBLIC_KEY_LENGTH;
  for (let i = 0; i < n; i++) {
    const pub = recipientPublicKeys[i];
    if (!(pub instanceof Uint8Array) || pub.length !== expectedPubLen) {
      throw new EciesSealedPoeError(
        'INVALID_RECIPIENT_KEY',
        `recipientPublicKeys[${i}] MUST be exactly ${expectedPubLen} bytes for kem='${kem}'`,
        { index: i },
      );
    }
    // Key generation never outputs a small-order X25519 point. Sealing to one
    // would give the classical path no secret at all and leave the hybrid path
    // on ML-KEM alone, so the key is refused, whichever KEM it belongs to.
    if (isLowOrderX25519PublicKey(pub.subarray(expectedPubLen - X25519_PUBLIC_KEY_LENGTH))) {
      throw new EciesSealedPoeError(
        'INVALID_RECIPIENT_KEY',
        `recipientPublicKeys[${i}] carries a small-order X25519 point`,
        { index: i },
      );
    }
    if (kem === 'mlkem768x25519' && !mlkem768x25519PublicKeyIsValid(pub)) {
      throw new EciesSealedPoeError(
        'INVALID_RECIPIENT_KEY',
        `recipientPublicKeys[${i}] fails the ML-KEM modulus check`,
        { index: i },
      );
    }
  }
  if (fixed === undefined) return;
  if (fixed.ephemeralSecrets.length !== n) {
    throw new EciesSealedPoeError(
      'EPHEMERAL_SECRETS_COUNT_MISMATCH',
      `ephemeralSecrets.length=${fixed.ephemeralSecrets.length} must match recipientPublicKeys.length=${n}`,
    );
  }
  fixed.ephemeralSecrets.forEach((secret, i) => {
    if (secret.length !== EPHEMERAL_SECRET_LENGTH[kem]) {
      throw new EciesSealedPoeError(
        'INVALID_EPHEMERAL_SECRET_LENGTH',
        `ephemeralSecrets[${i}] MUST be exactly ${EPHEMERAL_SECRET_LENGTH[kem]} bytes for kem='${kem}', got ${secret.length}`,
      );
    }
  });
  if (fixed.cek.length !== CEK_LENGTH) {
    throw new EciesSealedPoeError(
      'INVALID_CEK_LENGTH',
      `cek MUST be exactly ${CEK_LENGTH} bytes, got ${fixed.cek.length}`,
    );
  }
  if (fixed.nonce.length !== NONCE_LENGTH) {
    throw new EciesSealedPoeError(
      'NONCE_LENGTH_MISMATCH',
      `nonce MUST be exactly ${NONCE_LENGTH} bytes, got ${fixed.nonce.length}`,
    );
  }
}

// With `fixed`, every random input is taken from it and the slots keep the
// order of the recipients, so the output is a pure function of the arguments.
export function buildSealedEnvelope(
  args: EnvelopeArgs,
  fixed?: FixedSealSecrets,
): SealedEnvelopeBuild {
  return wrapContentKey(planSeal(args, fixed));
}

// The key work of a seal: draws the CEK and the nonce and wraps the CEK to
// every recipient.
function wrapContentKey({ args, fixed, hashesHash }: SealPlan): SealedEnvelopeBuild {
  const { kem, recipientPublicKeys } = args;

  const cek = fixed?.cek ?? randomBytes(CEK_LENGTH);
  const nonce = fixed?.nonce ?? randomBytes(NONCE_LENGTH);

  // Anonymity invariant (see csprngShuffle): the slots are permuted before the
  // transcript is built, so the MAC binds the on-wire order.
  const ordered = <S>(
    slots: S[],
    field: 'epk' | 'kem_ct',
    material: (slot: S) => Uint8Array,
  ): S[] => {
    assertUniqueKemMaterial(slots.map(material), field);
    if (fixed === undefined) csprngShuffle(slots);
    return slots;
  };
  const slotsMac = (slots: ReadonlyArray<X25519Slot | Mlkem768X25519Slot>): Uint8Array =>
    sizedSlotsMac(cek, computeSlotsHash({ aead: SEALED_POE_AEAD, kem, nonce, slots, hashesHash }));

  let envelope: SealedEnvelope;
  if (kem === 'x25519') {
    const slots = ordered(
      recipientPublicKeys.map((pubR, i) =>
        wrapSlotX25519({ pubR, privEph: fixed?.ephemeralSecrets[i], cek, nonce }),
      ),
      'epk',
      (slot) => slot.epk,
    );
    envelope = { scheme: 1, aead: SEALED_POE_AEAD, kem, nonce, slots, slots_mac: slotsMac(slots) };
  } else {
    const slots = ordered(
      recipientPublicKeys.map((pubR, i) =>
        wrapSlotMlkem768X25519({ pubR, eseed: fixed?.ephemeralSecrets[i], cek, nonce }),
      ),
      'kem_ct',
      (slot) => slot.kem_ct,
    );
    envelope = { scheme: 1, aead: SEALED_POE_AEAD, kem, nonce, slots, slots_mac: slotsMac(slots) };
  }

  // Content is encrypted under a derived `payload_key` (a separate HKDF leaf of
  // the CEK salted by the envelope-unique nonce), never under the CEK directly,
  // in the segmented STREAM format. There is no content AAD: the content binds
  // to the header transitively, since payload_key derives from the CEK and the
  // CEK is committed to the full header (including hashes_hash) by slots_mac.
  // The key is derived here (not in the caller) so the buffered and streaming
  // seal paths share one derivation.
  return { envelope, payloadKey: slotsPayloadKey({ cek, nonce }) };
}

// The buffered seal behind `eciesSealedPoeWrap` and its vector twin.
export function sealBuffered(args: WrapArgs, fixed?: FixedSealSecrets): SealedPoeOutput {
  const plan = planSeal(args, fixed);
  // The record will say that this ciphertext holds the content `hashes` names.
  // Sealing anything else would publish a claim no recipient can confirm, so it
  // is refused before a key is drawn or anything is encrypted.
  if (!contentMatchesHashes(args.hashes, args.plaintext)) {
    throw new EciesSealedPoeError(
      'CONTENT_HASH_MISMATCH',
      'plaintext does not match the digests in hashes',
    );
  }
  const { envelope, payloadKey } = wrapContentKey(plan);
  return { envelope, ciphertext: streamSeal({ payloadKey, plaintext: args.plaintext }) };
}

/**
 * Seal `plaintext` to every key in `recipientPublicKeys`. The content key, the
 * nonce and the per-recipient KEM randomness are drawn fresh on every call, and
 * the slots are shuffled so their order says nothing about the recipients.
 */
export function eciesSealedPoeWrap(args: WrapArgs): SealedPoeOutput {
  return sealBuffered(args);
}

function sizedSlotsMac(cek: Uint8Array, slotsHash: Uint8Array): Uint8Array {
  const slotsMac = computeSlotsMac({ cek, slotsHash });
  if (slotsMac.length !== SLOTS_MAC_LENGTH) {
    throw new Error(`internal: slots_mac.length=${slotsMac.length}, expected ${SLOTS_MAC_LENGTH}`);
  }
  return slotsMac;
}
