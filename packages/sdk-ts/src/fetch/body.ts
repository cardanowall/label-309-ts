// A body between a stream and one piece of memory.

/** `bytes` as a body of one piece. */
export function bodyOfBytes(bytes: Uint8Array): AsyncIterable<Uint8Array> {
  return {
    async *[Symbol.asyncIterator]() {
      if (bytes.byteLength > 0) yield bytes;
    },
  };
}

/** The size of the first block a body is collected in, and of the largest. */
const FIRST_BLOCK = 64 * 1024;
const LARGEST_BLOCK = 4 * 1024 * 1024;

/**
 * The whole of a body in one piece of memory. Only for a body that is known
 * to be small enough to hold: one that is read through the recording egress
 * is never longer than the byte ceiling of its call.
 *
 * Every piece is copied before the next one is asked for, because a transport
 * of the caller may fill the same buffer again. The copies go into blocks, so
 * that a body in very many small pieces costs no more than its bytes.
 */
export async function collectBody(body: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const full: Uint8Array[] = [];
  let block = new Uint8Array(0);
  let used = 0;
  let length = 0;
  for await (const piece of body) {
    length += piece.byteLength;
    for (let taken = 0; taken < piece.byteLength;) {
      if (used === block.byteLength) {
        if (used > 0) full.push(block);
        block = new Uint8Array(Math.min(Math.max(FIRST_BLOCK, length), LARGEST_BLOCK));
        used = 0;
      }
      const part = piece.subarray(taken, taken + block.byteLength - used);
      block.set(part, used);
      used += part.byteLength;
      taken += part.byteLength;
    }
  }
  const whole = new Uint8Array(length);
  let offset = 0;
  for (const held of [...full, block.subarray(0, used)]) {
    whole.set(held, offset);
    offset += held.byteLength;
  }
  return whole;
}
