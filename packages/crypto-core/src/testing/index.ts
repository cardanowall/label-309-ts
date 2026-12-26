// Sealing with fixed secrets, FOR TEST VECTORS ONLY.
//
// Every public sealing function draws its content key, nonce, KEM randomness
// and salt fresh on each call, and offers no way to supply them. The functions
// here take them from the caller instead, which is what a reproducible test
// vector needs and what nothing else may do: a content key and nonce used for
// two files reveal both of them, and a repeated passphrase salt makes equal
// passphrases yield equal keys. Do not call these from code that seals real
// content.
//
// Apart from where the secrets come from, each function is its public twin:
// the same checks in the same order and the same bytes for the same secrets.
// On the slots path the slots also keep the order of the recipients (the public
// functions shuffle them).

import {
  passphraseSealBuffered,
  passphraseSealStreamWith,
  type FixedPassphraseSecrets,
  type PassphraseSealArgs,
  type PassphraseSealedPoeOutput,
  type PassphraseSealStreamArgs,
  type PassphraseSealStreamResult,
} from '../sealed-poe/passphrase';
import {
  sealStreamWith,
  type SealStreamArgs,
  type SealStreamResult,
} from '../sealed-poe/stream-seal';
import {
  sealBuffered,
  type FixedSealSecrets,
  type SealedPoeOutput,
  type WrapArgs,
} from '../sealed-poe/wrap';

export type { FixedPassphraseSecrets, FixedSealSecrets };

/** `eciesSealedPoeWrap` with the content key, nonce and KEM randomness given. */
export function eciesSealedPoeWrapDeterministic(
  args: WrapArgs & FixedSealSecrets,
): SealedPoeOutput {
  return sealBuffered(args, args);
}

/** `sealStream` with the content key, nonce and KEM randomness given. */
export async function sealStreamDeterministic(
  args: SealStreamArgs & FixedSealSecrets,
): Promise<SealStreamResult> {
  return sealStreamWith(args, args);
}

/** `passphraseSealedPoeSeal` with the salt and nonce given. */
export async function passphraseSealedPoeSealDeterministic(
  args: PassphraseSealArgs & FixedPassphraseSecrets,
): Promise<PassphraseSealedPoeOutput> {
  return passphraseSealBuffered(args, args);
}

/** `passphraseSealStream` with the salt and nonce given. */
export async function passphraseSealStreamDeterministic(
  args: PassphraseSealStreamArgs & FixedPassphraseSecrets,
): Promise<PassphraseSealStreamResult> {
  return passphraseSealStreamWith(args, args);
}
