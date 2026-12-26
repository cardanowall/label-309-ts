// High-level streaming sealed-PoE seal / unwrap. These wrap the incremental
// `StreamSealer` / `StreamOpener` seam (see `stream.ts`) and the envelope layer
// into one async-iterable API, so a multi-gigabyte payload is sealed or opened
// without ever buffering the whole plaintext or ciphertext. The output is
// byte-identical to the buffered `eciesSealedPoeWrap` path for the same CEK and
// nonce: the envelope is produced up front (it depends only on CEK, nonce,
// recipients, and hashes, never on the plaintext), then the body is re-chunked
// to exactly CHUNK_SIZE and driven through the same per-chunk AEAD.
//
// The source's read boundaries are NOT the STREAM chunk boundaries: an
// `AsyncIterable` may hand over bytes in any sizes. Both directions therefore
// re-chunk with a one-block EOF lookahead (`rechunk.ts`, shared with the
// streaming passphrase pair): a full-size block is kept PENDING and only
// marked `final` once the next read proves end-of-input, because the STREAM
// final flag lives in the nonce and a final chunk may itself be full size. An
// exact multiple of the chunk size has NO trailing empty chunk; only a truly
// empty input is the single empty-final case.
//
// What a stream promises, in both directions, is stated in `stream-body.ts`.

import type { ItemHashes } from './content-hashes';
import { SealedStreamError } from './errors';
import { openBody, sealBody, type SealedPlaintextStream } from './stream-body';
import { slotsPayloadKey } from './transcript';
import { prepareContentKeyRecovery, type RecipientSecretKeys } from './unwrap';
import {
  buildSealedEnvelope,
  type EnvelopeArgs,
  type FixedSealSecrets,
  type SealedEnvelope,
} from './wrap';

// Input to `sealStream`: the same envelope inputs as `eciesSealedPoeWrap`, with
// the plaintext supplied as an async stream instead of a buffer. `signal` is
// checked at every chunk boundary while the body streams.
export interface SealStreamArgs extends EnvelopeArgs {
  readonly plaintext: AsyncIterable<Uint8Array>;
  readonly signal?: AbortSignal;
}

export interface SealStreamResult {
  // Fully resolved before the first body byte is read.
  readonly envelope: SealedEnvelope;
  // Drains the sealed body, CHUNK_SIZE plaintext at a time. Publishable only
  // once it has been consumed to its end without an error (see `stream-body.ts`).
  readonly ciphertext: AsyncIterable<Uint8Array>;
}

// The streaming seal behind `sealStream` and its vector twin.
export function sealStreamWith(args: SealStreamArgs, fixed?: FixedSealSecrets): SealStreamResult {
  args.signal?.throwIfAborted();
  const { envelope, payloadKey } = buildSealedEnvelope(args, fixed);
  return {
    envelope,
    ciphertext: sealBody({
      payloadKey,
      plaintext: args.plaintext,
      hashes: args.hashes,
      signal: args.signal,
    }),
  };
}

/**
 * Seal a sealed-PoE record while streaming its body. The envelope (slots and
 * slots_mac) is built up front, from fresh randomness, and returned at once;
 * the `ciphertext` iterable drives the body seal lazily as it is consumed. Peak
 * memory is one CHUNK_SIZE plaintext block plus one sealed block.
 *
 * Typed input errors reject this call, in the order `eciesSealedPoeWrap` gives
 * them. A plaintext that does not match `hashes` fails the `ciphertext`
 * iteration with `CONTENT_HASH_MISMATCH` before its last chunk is emitted.
 * `signal` aborts the body seal at the next chunk boundary.
 */
export async function sealStream(args: SealStreamArgs): Promise<SealStreamResult> {
  return sealStreamWith(args);
}

export interface UnwrapStreamArgs {
  readonly envelope: SealedEnvelope;
  readonly ciphertext: AsyncIterable<Uint8Array>;
  // The item's plaintext-hash claim. Bound into the slots transcript, and the
  // digests the plaintext must match before the stream ends normally.
  readonly hashes: ItemHashes;
  // Exactly one of the three key forms `eciesSealedPoeUnwrap` accepts.
  readonly keys: RecipientSecretKeys;
  readonly signal?: AbortSignal;
}

/**
 * Open a sealed-PoE record while streaming its body.
 *
 * A mistake in the call or in the envelope (an unsupported identifier, a
 * malformed slot, a key of the wrong length, a `hashes` map that cannot stand)
 * throws its typed `EciesSealedPoeError` from this call, in the order
 * `eciesSealedPoeUnwrap` gives them, before anything is read. Everything that
 * depends on the keys or on the ciphertext surfaces from the `plaintext`
 * iteration as a `SealedStreamError`: `WRONG_RECIPIENT_KEY` or
 * `TAMPERED_HEADER` before the first chunk when no slot opens,
 * `TAMPERED_CIPHERTEXT` for a body that is altered, cut or extended, and
 * `CONTENT_HASH_MISMATCH` when the plaintext is not the one `hashes` names.
 */
export function unwrapStream(args: UnwrapStreamArgs): SealedPlaintextStream {
  args.signal?.throwIfAborted();
  const { envelope, hashes } = args;
  const recoverContentKey = prepareContentKeyRecovery(envelope, hashes, args.keys);

  async function* drive(): AsyncGenerator<Uint8Array> {
    const scan = recoverContentKey();
    if (!scan.found) {
      throw new SealedStreamError(
        scan.reason,
        scan.reason === 'WRONG_RECIPIENT_KEY'
          ? 'no slot opens under the supplied keys'
          : 'a slot opens, but the envelope header does not hold together',
      );
    }
    yield* openBody({
      payloadKey: slotsPayloadKey({ cek: scan.cek, nonce: envelope.nonce }),
      ciphertext: args.ciphertext,
      hashes,
      signal: args.signal,
    });
  }

  return { plaintext: drive() };
}
