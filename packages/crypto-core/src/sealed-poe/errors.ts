// Sealed-PoE construction error taxonomy (wire-shape + partitioning-oracle
// pre-checks + caller-input validation).
//
// Codes whose concept exists in the wire error-code registry reuse the registry
// string verbatim (UNSUPPORTED_ENVELOPE_SCHEME, UNSUPPORTED_AEAD_ALG,
// ENC_PASSPHRASE_EMPTY, ...), so a consumer correlating construction failures
// with validator/verifier reports sees one vocabulary. Conditions that exist
// only at the construction API boundary (raw caller-input lengths, a plaintext
// that is not the one the item's hashes name) carry construction-local names
// with no wire counterpart.

export type EciesSealedPoeErrorCode =
  // Wire-registry codes (same concept, same string).
  | 'ENC_SLOTS_EMPTY'
  | 'ENC_SLOTS_MAC_INVALID_LENGTH'
  | 'ENC_SLOTS_DUPLICATE_KEM_MATERIAL'
  | 'ENC_SLOTS_TOO_MANY'
  | 'ENC_ENVELOPE_TOO_LARGE'
  | 'ENC_REQUIRES_CONTENT_HASH'
  | 'ENC_PASSPHRASE_EMPTY'
  | 'ENC_PASSPHRASE_UNNORMALIZABLE'
  | 'ENC_PASSPHRASE_ALG_UNSUPPORTED'
  | 'ENC_PASSPHRASE_SALT_TOO_SHORT'
  | 'ENC_PASSPHRASE_SALT_TOO_LONG'
  | 'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW'
  | 'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY'
  | 'HASH_DIGEST_LENGTH_MISMATCH'
  | 'KEM_EPK_LENGTH_MISMATCH'
  | 'KEM_CT_LENGTH_MISMATCH'
  | 'NONCE_LENGTH_MISMATCH'
  | 'WRAP_LENGTH_MISMATCH'
  | 'UNSUPPORTED_ENVELOPE_SCHEME'
  | 'UNSUPPORTED_AEAD_ALG'
  | 'UNSUPPORTED_HASH_ALG'
  | 'UNSUPPORTED_KEM_ALG'
  | 'KDF_DERIVATION_FAILED'
  // Construction-local codes (no wire counterpart).
  | 'CONTENT_HASH_MISMATCH'
  | 'INVALID_CEK_LENGTH'
  | 'INVALID_EPHEMERAL_SECRET_LENGTH'
  | 'EPHEMERAL_SECRETS_COUNT_MISMATCH'
  | 'INVALID_RECIPIENT_KEY'
  | 'INVALID_PASSPHRASE_PARAMS'
  | 'PASSPHRASE_INPUT_TOO_LONG';

export class EciesSealedPoeError extends Error {
  readonly code: EciesSealedPoeErrorCode;
  /** For `INVALID_RECIPIENT_KEY`: the position of the key in the list it came in. */
  readonly index?: number;

  constructor(
    code: EciesSealedPoeErrorCode,
    message: string,
    options?: { cause?: unknown; index?: number },
  ) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'EciesSealedPoeError';
    this.code = code;
    if (options?.index !== undefined) this.index = options.index;
  }
}

// Why a sealed item did not open. These are diagnostics for the holder of the
// key or passphrase; a service answering callers it does not trust gives them
// one generic failure whichever of these fired.
//
//   WRONG_RECIPIENT_KEY    no slot opens under any supplied key
//   TAMPERED_HEADER        a slot opens, but the header does not hold together
//   TAMPERED_CIPHERTEXT    the ciphertext is cut, altered or extended, or (on
//                          the passphrase path) the passphrase is wrong
//   CONTENT_HASH_MISMATCH  everything authenticated, and the plaintext is not
//                          the one the item's `hashes` name
export type SealedOpenFailureReason =
  'WRONG_RECIPIENT_KEY' | 'TAMPERED_HEADER' | 'TAMPERED_CIPHERTEXT' | 'CONTENT_HASH_MISMATCH';

/** Ends the plaintext stream of an item that did not open; see the stream openers. */
export class SealedStreamError extends Error {
  readonly reason: SealedOpenFailureReason;

  constructor(reason: SealedOpenFailureReason, message: string) {
    super(message);
    this.name = 'SealedStreamError';
    this.reason = reason;
  }
}
