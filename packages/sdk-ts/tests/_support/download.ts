// A target in memory, for tests that download into it. It behaves like a
// file: a write changes the bytes it covers and nothing else.

import type { DownloadTarget } from '../../src/verifier/download';

export interface MemoryTarget extends DownloadTarget {
  /** What the target holds. */
  bytes(): Uint8Array;
}

export function memoryTarget(initial: Uint8Array = new Uint8Array(0)): MemoryTarget {
  let held = initial.slice();
  return {
    write(piece, position) {
      if (position + piece.byteLength > held.byteLength) {
        const longer = new Uint8Array(position + piece.byteLength);
        longer.set(held);
        held = longer;
      }
      held.set(piece, position);
    },
    truncate(length) {
      held = held.slice(0, length);
    },
    read: (position, length) => held.slice(position, position + length),
    bytes: () => held,
  };
}
