// Opening a sealed item: the one place the verifier calls the sealed-PoE
// primitives.
//
// The primitives answer in their own vocabulary, and differently for the two
// key paths. Here every answer becomes one of a few outcomes the verifier
// reasons about. The primitives compare the plaintext with the item's digests
// themselves and hand it out only when it matches, so nothing is hashed here.

import {
  EciesSealedPoeError,
  derivePassphraseCek,
  eciesSealedPoeUnwrap,
  normalizePassphrase,
  openWithPassphraseCek,
  sealedEnvelopeFromParsed,
  type PassphraseSealedEnvelope,
} from '@cardanowall/crypto-core/sealed-poe';
import type { ErrorCode } from '@cardanowall/poe-standard';

type Hashes = Readonly<Record<string, Uint8Array>>;

export type OpenOutcome =
  /** Decrypted, and the plaintext has the digests the item commits to. */
  | { readonly kind: 'opened'; readonly plaintext: Uint8Array }
  /** Decrypted to bytes that do not have them. */
  | { readonly kind: 'other_plaintext' }
  /** Slots path: no slot accepts any of the keys. */
  | { readonly kind: 'not_a_recipient' }
  /** Slots path: a slot opened, and the authenticated header does not hold. */
  | { readonly kind: 'header_altered' }
  /**
   * Passphrase path: the key does not reproduce the commitment the blob
   * begins with. A mistyped passphrase and an altered blob look the same.
   */
  | { readonly kind: 'key_commitment_mismatch' }
  /** The key is right and the ciphertext stream is not intact. */
  | { readonly kind: 'stream_broken' }
  /** The primitives refused the input before doing any work. */
  | InputFailure;

export interface InputFailure {
  readonly kind: 'refused';
  readonly code: ErrorCode;
  readonly message: string;
}

// The refusals that have a code of their own in the report. Any other refusal
// happened before a key could be derived.
function refusal(e: EciesSealedPoeError): InputFailure {
  const code: ErrorCode =
    e.code === 'ENC_PASSPHRASE_UNNORMALIZABLE' || e.code === 'ENC_PASSPHRASE_EMPTY'
      ? e.code
      : 'KDF_DERIVATION_FAILED';
  return { kind: 'refused', code, message: e.message };
}

/** Whether the item is sealed to recipient keys (`enc.slots`) rather than to a passphrase. */
export function isSlotsPath(enc: unknown): boolean {
  return Array.isArray((enc as { slots?: unknown }).slots);
}

/** Open a slots-path blob with every recipient key of the keyring at once. */
export function openWithRecipientKeys(args: {
  readonly enc: unknown;
  readonly hashes: Hashes;
  readonly ciphertext: Uint8Array;
  readonly secretKeys: ReadonlyArray<Uint8Array>;
}): OpenOutcome {
  const envelope = sealedEnvelopeFromParsed(
    args.enc as Parameters<typeof sealedEnvelopeFromParsed>[0],
  );
  // A validated record always has a readable envelope; one that has none
  // fails the way an altered header does.
  if (envelope === null) return { kind: 'header_altered' };
  let result;
  try {
    result = eciesSealedPoeUnwrap({
      envelope,
      ciphertext: args.ciphertext,
      hashes: args.hashes,
      recipientSecretKeys: args.secretKeys,
    });
  } catch (e) {
    if (e instanceof EciesSealedPoeError) return refusal(e);
    throw e;
  }
  if (result.matched) return { kind: 'opened', plaintext: result.plaintext };
  switch (result.reason) {
    case 'WRONG_RECIPIENT_KEY':
      return { kind: 'not_a_recipient' };
    case 'TAMPERED_HEADER':
      return { kind: 'header_altered' };
    case 'TAMPERED_CIPHERTEXT':
      return { kind: 'stream_broken' };
    case 'CONTENT_HASH_MISMATCH':
      return { kind: 'other_plaintext' };
  }
}

/**
 * Why a passphrase cannot be used at all, or `null` when it can. This costs
 * nothing and needs no ciphertext, so it is asked before anything is fetched.
 */
export function passphraseRefusal(passphrase: string): InputFailure | null {
  try {
    normalizePassphrase(passphrase);
    return null;
  } catch (e) {
    if (e instanceof EciesSealedPoeError) return refusal(e);
    throw e;
  }
}

// A passphrase-path blob is a 32-byte key commitment followed by the stream,
// and the shortest stream is the 16-byte tag of one empty chunk.
const SHORTEST_PASSPHRASE_BLOB = 32 + 16;

/** Whether the bytes are too short to be a passphrase-path blob under any key. */
export function isShorterThanAnyBlob(blob: Uint8Array): boolean {
  return blob.length < SHORTEST_PASSPHRASE_BLOB;
}

/**
 * The key a passphrase gives for an envelope. This is the expensive step of
 * the passphrase path (Argon2id, at least 64 MiB of memory) and does not
 * depend on the ciphertext, so one key serves every copy of the blob.
 */
export async function deriveKey(args: {
  readonly enc: unknown;
  readonly passphrase: string;
}): Promise<{ readonly kind: 'key'; readonly cek: Uint8Array } | InputFailure> {
  try {
    const cek = await derivePassphraseCek({
      envelope: args.enc as PassphraseSealedEnvelope,
      passphrase: args.passphrase,
    });
    return { kind: 'key', cek };
  } catch (e) {
    if (e instanceof EciesSealedPoeError) return refusal(e);
    throw e;
  }
}

/** Open a passphrase-path blob with a key from `deriveKey`. */
export function openWithKey(args: {
  readonly enc: unknown;
  readonly hashes: Hashes;
  readonly blob: Uint8Array;
  readonly cek: Uint8Array;
}): OpenOutcome {
  let result;
  try {
    result = openWithPassphraseCek({
      envelope: args.enc as PassphraseSealedEnvelope,
      cek: args.cek,
      blob: args.blob,
      hashes: args.hashes,
    });
  } catch (e) {
    if (e instanceof EciesSealedPoeError) return refusal(e);
    throw e;
  }
  if (result.matched) return { kind: 'opened', plaintext: result.plaintext };
  if (result.reason === 'CONTENT_HASH_MISMATCH') return { kind: 'other_plaintext' };
  return result.failed === 'key_commitment'
    ? { kind: 'key_commitment_mismatch' }
    : { kind: 'stream_broken' };
}
