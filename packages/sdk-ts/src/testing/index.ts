// Preparing seals with a given random generator, FOR TESTS AND VECTORS ONLY.
//
// `sealPrepare` and `passphraseSealPrepare` draw every secret from the
// platform's generator and offer no way to supply one. The functions here take
// the generator from the caller, which is what a reproducible vector needs and
// what nothing else may do: whoever can repeat the generator can open the seal.
// Never publish a seal prepared here.

export { passphraseSealPrepareWithRng, sealPrepareWithRng } from '../client/sealed';
export type { DeterministicRng } from '../client/sealed';
