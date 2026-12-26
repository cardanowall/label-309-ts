// A CBOR reader that locates items in the bytes instead of decoding them.
//
// Two inputs need it. A transaction is hash-bound as fetched, so its parts are
// sliced out verbatim and never decoded and encoded again. And a few encodings
// Label 309 accepts are well-formed CBOR but not canonical: the transport array
// around a record body and the protected header of a signature.
//
// Every well-formed encoding is read, indefinite lengths included: the ledger
// allows them, and common tooling emits them for Plutus data and long lists. The
// caller applies whatever stricter rule its own layer has. A structural violation
// throws `RangeError("MALFORMED_CBOR: …")`.

import { concatBytes } from './encode';

export interface CborHead {
  readonly mt: number;
  readonly payloadStart: number;
  /** The head's argument. A `bigint`: a transaction may carry any 64-bit integer. */
  readonly argument: bigint;
  /**
   * An indefinite-length string, array, or map. Such a head carries no length:
   * `argument` is zero.
   */
  readonly indefinite: boolean;
}

/** A half-open byte range `[start, end)`. */
export interface CborSpan {
  readonly start: number;
  readonly end: number;
}

const AI_INDEFINITE = 31;
/** The byte that ends an indefinite-length string, array, or map. */
const BREAK = 0xff;
const ARGUMENT_SIZE: Readonly<Record<number, number>> = { 24: 1, 25: 2, 26: 4, 27: 8 };

/** Read one CBOR head at `pos`. */
export function readCborHead(bytes: Uint8Array, pos: number): CborHead {
  if (pos >= bytes.length) {
    throw new RangeError('MALFORMED_CBOR: truncated input (no head byte)');
  }
  const head = bytes[pos]!;
  const mt = head >> 5;
  const ai = head & 0x1f;
  const argumentStart = pos + 1;

  if (ai < 24) {
    return { mt, payloadStart: argumentStart, argument: BigInt(ai), indefinite: false };
  }
  if (ai === AI_INDEFINITE) {
    if (mt >= 2 && mt <= 5) {
      return { mt, payloadStart: argumentStart, argument: 0n, indefinite: true };
    }
    if (mt === 7) {
      throw new RangeError('MALFORMED_CBOR: break outside an indefinite-length item');
    }
  }
  const size = ARGUMENT_SIZE[ai];
  if (size === undefined) {
    throw new RangeError(`MALFORMED_CBOR: reserved additional info ai=${ai} for major type ${mt}`);
  }
  const payloadStart = argumentStart + size;
  if (payloadStart > bytes.length) {
    throw new RangeError(`MALFORMED_CBOR: truncated ${size}-byte argument`);
  }
  let argument = 0n;
  for (let i = argumentStart; i < payloadStart; i++)
    argument = (argument << 8n) | BigInt(bytes[i]!);
  if (mt === 7 && ai === 24 && argument < 32n) {
    throw new RangeError('MALFORMED_CBOR: a simple value below 32 takes the one-byte form');
  }
  return { mt, payloadStart, argument, indefinite: false };
}

/** The byte offset past a byte or text string whose head is `head`. */
function skipString(bytes: Uint8Array, head: CborHead): number {
  if (!head.indefinite) {
    if (head.argument > BigInt(bytes.length - head.payloadStart)) {
      throw new RangeError(
        `MALFORMED_CBOR: truncated ${head.mt === 2 ? 'byte' : 'text'} string payload`,
      );
    }
    return head.payloadStart + Number(head.argument);
  }
  let pos = head.payloadStart;
  while (bytes[pos] !== BREAK) {
    const chunk = readCborHead(bytes, pos);
    if (chunk.mt !== head.mt || chunk.indefinite) {
      throw new RangeError(
        'MALFORMED_CBOR: an indefinite-length string holds something other than definite-length strings of its own type',
      );
    }
    pos = skipString(bytes, chunk);
  }
  return pos + 1;
}

/**
 * The number of items a definite-length array or map holds, a map entry counting
 * as two. Every item takes at least one byte, so a count the input cannot hold is
 * refused before anything loops over it.
 */
function definiteItemCount(bytes: Uint8Array, head: CborHead): number {
  const items = head.mt === 5 ? head.argument * 2n : head.argument;
  if (items > BigInt(bytes.length - head.payloadStart)) {
    throw new RangeError('MALFORMED_CBOR: truncated array or map');
  }
  return Number(items);
}

/** An array or map `skipCborItem` has entered and not yet left. */
type OpenContainer =
  | { readonly indefinite: false; owed: number }
  | { readonly indefinite: true; readonly isMap: boolean; seen: number };

/**
 * The byte offset immediately past the CBOR item that begins at `pos`.
 *
 * The open containers live on the heap, never on the call stack: the bytes come
 * from a provider and are not hash-bound yet, and a transaction may legitimately
 * carry Plutus data nested far deeper than a recursive walk could survive.
 */
function skipCborItem(bytes: Uint8Array, start: number): number {
  const open: OpenContainer[] = [];
  let pos = start;
  for (;;) {
    // Step over one head. `continue` means the item it starts is not over yet.
    const container = open.at(-1);
    if (container?.indefinite === true && bytes[pos] === BREAK) {
      if (container.isMap && container.seen % 2 !== 0) {
        throw new RangeError('MALFORMED_CBOR: map key without a value');
      }
      open.pop();
      pos += 1;
    } else {
      let head = readCborHead(bytes, pos);
      // A tag is a prefix of the item it tags.
      while (head.mt === 6) head = readCborHead(bytes, head.payloadStart);
      if (head.mt === 2 || head.mt === 3) {
        pos = skipString(bytes, head);
      } else {
        pos = head.payloadStart;
        if (head.mt === 4 || head.mt === 5) {
          if (head.indefinite) {
            open.push({ indefinite: true, isMap: head.mt === 5, seen: 0 });
            continue;
          }
          const owed = definiteItemCount(bytes, head);
          if (owed > 0) {
            open.push({ indefinite: false, owed });
            continue;
          }
        }
        // Integers, simple values, and floats are their head alone.
      }
    }
    // An item ended at `pos`. Credit it to its container, which may complete that
    // container and so on outwards.
    for (;;) {
      const parent = open.at(-1);
      if (parent === undefined) return pos;
      if (parent.indefinite) {
        parent.seen += 1;
        break;
      }
      parent.owed -= 1;
      if (parent.owed > 0) break;
      open.pop();
    }
  }
}

/**
 * The byte span of every item directly inside the array or map whose head is
 * `head`; a map yields its keys and values alternately. Both length forms are
 * accepted. A container of more than `atMost` items is refused without collecting
 * the rest.
 */
export function cborItemSpans(
  bytes: Uint8Array,
  head: CborHead,
  atMost = Number.POSITIVE_INFINITY,
): CborSpan[] {
  const spans: CborSpan[] = [];
  let pos = head.payloadStart;
  const next = (): void => {
    if (spans.length === atMost) {
      throw new RangeError(`MALFORMED_CBOR: the container holds more than ${atMost} items`);
    }
    const end = skipCborItem(bytes, pos);
    spans.push({ start: pos, end });
    pos = end;
  };
  if (head.indefinite) {
    while (bytes[pos] !== BREAK) next();
    if (head.mt === 5 && spans.length % 2 !== 0) {
      throw new RangeError('MALFORMED_CBOR: map key without a value');
    }
  } else {
    for (let left = definiteItemCount(bytes, head); left > 0; left--) next();
  }
  return spans;
}

/**
 * The payload of the byte or text string at `pos`, the chunks of an
 * indefinite-length one joined.
 */
export function cborStringPayload(bytes: Uint8Array, pos: number): Uint8Array {
  const head = readCborHead(bytes, pos);
  if (head.mt !== 2 && head.mt !== 3) {
    throw new RangeError('MALFORMED_CBOR: expected a byte or text string');
  }
  // Also checks that every chunk is a definite-length string of the same type.
  const end = skipString(bytes, head);
  if (!head.indefinite) return bytes.subarray(head.payloadStart, end);
  const chunks: Uint8Array[] = [];
  const utf8 = new TextDecoder('utf-8', { fatal: true });
  let next = head.payloadStart;
  while (bytes[next] !== BREAK) {
    const chunk = readCborHead(bytes, next);
    next = skipString(bytes, chunk);
    const payload = bytes.subarray(chunk.payloadStart, next);
    if (head.mt === 3) {
      // Each chunk of a text string is a text string of its own: a character may
      // not be split between two of them.
      try {
        utf8.decode(payload);
      } catch (cause) {
        throw new RangeError('MALFORMED_CBOR: invalid UTF-8 in a text string', { cause });
      }
    }
    chunks.push(payload);
  }
  return concatBytes(chunks);
}

/** Require `bytes` to be exactly one CBOR item, with nothing after it. */
export function assertSingleCborItem(bytes: Uint8Array): void {
  if (skipCborItem(bytes, 0) !== bytes.length) {
    throw new RangeError('MALFORMED_CBOR: trailing bytes after the CBOR item');
  }
}

/** One entry of a map: the key's head, and the span of the value under it. */
export interface CborMapEntry {
  readonly key: CborHead;
  readonly value: CborSpan;
}

/** The entries of the map whose head is `head`, in the order they are encoded. */
export function cborMapEntries(bytes: Uint8Array, head: CborHead): CborMapEntry[] {
  const spans = cborItemSpans(bytes, head);
  const entries: CborMapEntry[] = [];
  for (let i = 0; i < spans.length; i += 2) {
    entries.push({ key: readCborHead(bytes, spans[i]!.start), value: spans[i + 1]! });
  }
  return entries;
}
