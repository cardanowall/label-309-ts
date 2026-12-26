// The body of a sealed item as a stream, shared by both key paths (the KEM
// slots pair in `stream-seal.ts` and the passphrase pair in `passphrase.ts`).
//
// What a stream promises (both directions, and the passphrase pair alike):
//
//   Opening. The plaintext is handed out chunk by chunk as it authenticates,
//   and it is TENTATIVE until the stream ends. The stream ends normally only
//   when every chunk authenticated, the last one was marked last, and the whole
//   plaintext matched the item's `hashes`. In every other case the iteration
//   throws: a `SealedStreamError` naming the reason when the item did not open,
//   or the source's own error when reading the ciphertext failed. "Tentative"
//   means: write the chunks to a private temporary file and rename it into
//   place only after the iteration finished without an error; delete it
//   otherwise. Nothing read before the end has been confirmed to be the
//   content the record names.
//
//   Sealing. The ciphertext stream is complete only if the plaintext matched
//   `hashes`: the last sealed chunk is held back until the whole input has been
//   hashed, and a mismatch throws `CONTENT_HASH_MISMATCH` in its place. What
//   was emitted before is a ciphertext without an end, which no reader accepts.

import { ContentHashCheck, type ItemHashes } from './content-hashes';
import { EciesSealedPoeError, SealedStreamError } from './errors';
import { rechunkPlaintext, rechunkSealed } from './rechunk';
import { StreamOpener, StreamSealer, StreamTamperedError } from './stream';

/**
 * The plaintext of an item being opened. There is no separate outcome to
 * check: the iteration either reaches its end, which confirms the whole item,
 * or throws a `SealedStreamError` naming why the item did not open (the
 * source's own error when reading the ciphertext failed).
 *
 * Every chunk is tentative until the iteration has ended: write the chunks to
 * a private temporary file and rename it into place only after the iteration
 * finished without an error, and delete it otherwise. Nothing read before the
 * end has been confirmed to be the content the record names.
 */
export interface SealedPlaintextStream {
  readonly plaintext: AsyncIterable<Uint8Array>;
}

/**
 * The sealed body of `plaintext` under `payloadKey`: one sealed chunk per
 * CHUNK_SIZE of input, the last one emitted only after the whole input matched
 * `hashes`. Shared by both key paths.
 */
export async function* sealBody(args: {
  readonly payloadKey: Uint8Array;
  readonly plaintext: AsyncIterable<Uint8Array>;
  readonly hashes: ItemHashes;
  readonly signal: AbortSignal | undefined;
}): AsyncGenerator<Uint8Array> {
  const sealer = new StreamSealer(args.payloadKey);
  const check = new ContentHashCheck(args.hashes);
  for await (const { chunk, final } of rechunkPlaintext(args.plaintext, args.signal)) {
    // One read can fill several chunks, so the signal is asked before each.
    args.signal?.throwIfAborted();
    check.update(chunk);
    if (final && !check.matches()) {
      throw new EciesSealedPoeError(
        'CONTENT_HASH_MISMATCH',
        'plaintext does not match the digests in hashes',
      );
    }
    yield sealer.sealChunk(chunk, final);
  }
}

/**
 * The plaintext of a sealed body under `payloadKey`, chunk by chunk, with the
 * endings every stream has: a chunk that fails its tag, a body that is
 * cut or runs on past its last chunk, and a plaintext that is not the one
 * `hashes` names each throw a `SealedStreamError`. The last chunk is handed out
 * only after the hashes matched. Shared by both key paths.
 */
export async function* openBody(args: {
  readonly payloadKey: Uint8Array;
  readonly ciphertext: AsyncIterable<Uint8Array>;
  readonly hashes: ItemHashes;
  readonly signal: AbortSignal | undefined;
}): AsyncGenerator<Uint8Array> {
  const opener = new StreamOpener(args.payloadKey);
  const check = new ContentHashCheck(args.hashes);
  try {
    for await (const { chunk, final } of rechunkSealed(args.ciphertext, args.signal)) {
      args.signal?.throwIfAborted();
      const plaintext = opener.openChunk(chunk, final);
      check.update(plaintext);
      if (final && !check.matches()) {
        throw new SealedStreamError(
          'CONTENT_HASH_MISMATCH',
          'the plaintext authenticated but does not match the digests in hashes',
        );
      }
      yield plaintext;
    }
  } catch (e) {
    if (e instanceof StreamTamperedError) {
      throw new SealedStreamError('TAMPERED_CIPHERTEXT', e.message);
    }
    throw e;
  }
}
