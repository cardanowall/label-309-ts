import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { concatBytes, randomBytes } from '@noble/hashes/utils.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

import { x25519EcdhUnchecked, x25519PublicKey } from './x25519';

// X-Wing (ML-KEM-768 + X25519) hybrid KEM per draft-connolly-cfrg-xwing-kem-10.
//
// The construction is assembled here from ML-KEM-768, X25519 and the SHA3-256
// combiner because decapsulation has to be a total function of the wire bytes.
// ML-KEM already is one (implicit rejection), and the draft feeds the plain
// RFC 7748 X25519 output into the combiner, so a small-order X25519 ciphertext
// contributes an all-zero secret. A library that refuses such a point instead
// would let one crafted slot abort the scan over all the others. A wrong shared
// secret is the only failure mode, and callers treat it as a non-match.

export const MLKEM768X25519_PUBLIC_KEY_LENGTH = 1216 as const;
export const MLKEM768X25519_ENC_LENGTH = 1120 as const;
export const MLKEM768X25519_SHARED_SECRET_LENGTH = 32 as const;
export const MLKEM768X25519_SEED_LENGTH = 32 as const;
export const MLKEM768X25519_ESEED_LENGTH = 64 as const;

const MLKEM768_PUBLIC_KEY_LENGTH = 1184;
const MLKEM768_CIPHERTEXT_LENGTH = 1088;
const MLKEM768_SEED_LENGTH = 64;

// The six ASCII bytes `\.//^\` that domain-separate the X-Wing combiner.
const COMBINER_LABEL = Uint8Array.of(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c);

export interface Mlkem768X25519KeyPair {
  // The 32-byte root seed IS the secret key: the ML-KEM coins and the X25519
  // scalar are re-expanded from it via SHAKE-256 at decapsulation. (Later X-Wing
  // drafts also define an optional expanded decapsulation-key form; we keep the
  // seed-only key, which the draft-10 Appendix C vectors still pin.)
  readonly secretSeed: Uint8Array;
  readonly publicKey: Uint8Array;
}

export interface Mlkem768X25519EncapsulateOpts {
  readonly publicKey: Uint8Array;
  // Optional 64-byte encapsulation randomness (msgRand). When supplied the
  // ciphertext and shared secret are fully deterministic; a 32-byte value is
  // rejected by noble, so we pin the length here too.
  readonly eseed?: Uint8Array;
}

export interface Mlkem768X25519Encapsulation {
  readonly enc: Uint8Array;
  readonly ss: Uint8Array;
}

export interface Mlkem768X25519DecapsulateOpts {
  readonly secretSeed: Uint8Array;
  readonly enc: Uint8Array;
}

interface ExpandedSecretKey {
  readonly mlkemSecretKey: Uint8Array;
  readonly mlkemPublicKey: Uint8Array;
  readonly x25519SecretKey: Uint8Array;
  readonly x25519PublicKey: Uint8Array;
}

// SHAKE-256(seed, 96) = ML-KEM keygen coins `d ‖ z` followed by the X25519 scalar.
function expandSeed(seed: Uint8Array): ExpandedSecretKey {
  const expanded = shake256(seed, { dkLen: MLKEM768_SEED_LENGTH + 32 });
  const mlkem = ml_kem768.keygen(expanded.subarray(0, MLKEM768_SEED_LENGTH));
  const x25519SecretKey = expanded.slice(MLKEM768_SEED_LENGTH);
  expanded.fill(0);
  return {
    mlkemSecretKey: mlkem.secretKey,
    mlkemPublicKey: mlkem.publicKey,
    x25519SecretKey,
    x25519PublicKey: x25519PublicKey({ secretKey: x25519SecretKey }),
  };
}

function wipe(expanded: ExpandedSecretKey): void {
  expanded.mlkemSecretKey.fill(0);
  expanded.x25519SecretKey.fill(0);
}

// SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label). Consumes both component secrets.
function combine(args: {
  readonly mlkemSecret: Uint8Array;
  readonly x25519Secret: Uint8Array;
  readonly x25519Ciphertext: Uint8Array;
  readonly x25519PublicKey: Uint8Array;
}): Uint8Array {
  const input = concatBytes(
    args.mlkemSecret,
    args.x25519Secret,
    args.x25519Ciphertext,
    args.x25519PublicKey,
    COMBINER_LABEL,
  );
  const shared = sha3_256(input);
  input.fill(0);
  args.mlkemSecret.fill(0);
  args.x25519Secret.fill(0);
  return shared;
}

export function mlkem768x25519Keygen(seed: Uint8Array): Mlkem768X25519KeyPair {
  if (seed.length !== MLKEM768X25519_SEED_LENGTH) {
    throw new Error(
      `mlkem768x25519 seed must be ${MLKEM768X25519_SEED_LENGTH} bytes, got ${seed.length}`,
    );
  }
  const expanded = expandSeed(seed);
  wipe(expanded);
  return {
    secretSeed: seed.slice(),
    publicKey: concatBytes(expanded.mlkemPublicKey, expanded.x25519PublicKey),
  };
}

// FIPS 203 section 7.2, the modulus check on an ML-KEM encapsulation key: its
// first 1152 bytes pack 768 coefficients of 12 bits each, and every one must be
// below q = 3329. A key that fails it was not produced by key generation.
const MLKEM_Q = 3329;
const MLKEM768_COEFFICIENT_BYTES = 1152;

/**
 * Whether `publicKey` is a usable X-Wing public key: 1216 bytes whose ML-KEM
 * half passes the FIPS 203 modulus check. The X25519 half is judged by the
 * caller, which decides what a small-order point means for it.
 */
export function mlkem768x25519PublicKeyIsValid(publicKey: Uint8Array): boolean {
  if (publicKey.length !== MLKEM768X25519_PUBLIC_KEY_LENGTH) return false;
  for (let i = 0; i < MLKEM768_COEFFICIENT_BYTES; i += 3) {
    const middle = publicKey[i + 1]!;
    const low = publicKey[i]! | ((middle & 0x0f) << 8);
    const high = (middle >> 4) | (publicKey[i + 2]! << 4);
    if (low >= MLKEM_Q || high >= MLKEM_Q) return false;
  }
  return true;
}

export function mlkem768x25519Encapsulate(
  opts: Mlkem768X25519EncapsulateOpts,
): Mlkem768X25519Encapsulation {
  if (opts.publicKey.length !== MLKEM768X25519_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `mlkem768x25519 public key must be ${MLKEM768X25519_PUBLIC_KEY_LENGTH} bytes, got ${opts.publicKey.length}`,
    );
  }
  if (opts.eseed !== undefined && opts.eseed.length !== MLKEM768X25519_ESEED_LENGTH) {
    throw new Error(
      `mlkem768x25519 eseed must be ${MLKEM768X25519_ESEED_LENGTH} bytes, got ${opts.eseed.length}`,
    );
  }
  const mlkemPublicKey = opts.publicKey.subarray(0, MLKEM768_PUBLIC_KEY_LENGTH);
  const recipientX25519 = opts.publicKey.subarray(MLKEM768_PUBLIC_KEY_LENGTH);
  const eseed = opts.eseed?.slice() ?? randomBytes(MLKEM768X25519_ESEED_LENGTH);

  // ML-KEM applies the FIPS 203 modulus check to the encapsulation key and
  // throws on an invalid one (see mlkem768x25519PublicKeyIsValid).
  const mlkem = ml_kem768.encapsulate(mlkemPublicKey, eseed.subarray(0, 32));
  const ephemeral = eseed.subarray(32);
  const x25519Ciphertext = x25519PublicKey({ secretKey: ephemeral });
  const x25519Secret = x25519EcdhUnchecked({
    secretKey: ephemeral,
    theirPublicKey: recipientX25519,
  });
  eseed.fill(0);

  return {
    enc: concatBytes(mlkem.cipherText, x25519Ciphertext),
    ss: combine({
      mlkemSecret: mlkem.sharedSecret,
      x25519Secret,
      x25519Ciphertext,
      x25519PublicKey: recipientX25519,
    }),
  };
}

export function mlkem768x25519Decapsulate(opts: Mlkem768X25519DecapsulateOpts): Uint8Array {
  if (opts.secretSeed.length !== MLKEM768X25519_SEED_LENGTH) {
    throw new Error(
      `mlkem768x25519 secret seed must be ${MLKEM768X25519_SEED_LENGTH} bytes, got ${opts.secretSeed.length}`,
    );
  }
  if (opts.enc.length !== MLKEM768X25519_ENC_LENGTH) {
    throw new Error(
      `mlkem768x25519 enc must be ${MLKEM768X25519_ENC_LENGTH} bytes, got ${opts.enc.length}`,
    );
  }
  const expanded = expandSeed(opts.secretSeed);
  const x25519Ciphertext = opts.enc.subarray(MLKEM768_CIPHERTEXT_LENGTH);
  const shared = combine({
    mlkemSecret: ml_kem768.decapsulate(
      opts.enc.subarray(0, MLKEM768_CIPHERTEXT_LENGTH),
      expanded.mlkemSecretKey,
    ),
    x25519Secret: x25519EcdhUnchecked({
      secretKey: expanded.x25519SecretKey,
      theirPublicKey: x25519Ciphertext,
    }),
    x25519Ciphertext,
    x25519PublicKey: expanded.x25519PublicKey,
  });
  wipe(expanded);
  return shared;
}
