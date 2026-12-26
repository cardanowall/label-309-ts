// The canonical encoder: RFC 8949 §4.2.1 bytes for exactly the values the
// canonical decoder reads back.
//
// A general-purpose library emits whatever it is given: a float for 1.5, a tag
// for a Date or an integer past 64 bits, the `undefined` simple value. The
// decoder refuses all of those, so a record holding one would be signed,
// published, and then unreadable. Here such a value is an error up front.

import { CanonicalCborError } from './errors';
import { MAX_CBOR_NESTING_DEPTH } from './structure';

const MAX_ARGUMENT = 0xffff_ffff_ffff_ffffn;
const UTF8 = new TextEncoder();
const BYTE_ORDER_MARK = '\ufeff';
// In a `u` pattern this matches only a surrogate that is not part of a pair.
const LONE_SURROGATE = /\p{Surrogate}/u;

function unencodable(detail: string): CanonicalCborError {
  return new CanonicalCborError('MALFORMED_CBOR', `cbor encode failed: ${detail}`);
}

/** A CBOR head: the major type and its argument in the shortest form. */
export function encodeCborHead(major: number, argument: number | bigint): Uint8Array {
  const type = major << 5;
  if (argument < 24) return Uint8Array.of(type | Number(argument));
  const size = argument < 0x100 ? 1 : argument < 0x1_0000 ? 2 : argument < 0x1_0000_0000 ? 4 : 8;
  const out = new Uint8Array(1 + size);
  out[0] = type | (24 + Math.log2(size));
  let rest = BigInt(argument);
  for (let i = size; i > 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

/** The canonical bytes of a map, given the canonical bytes of its entries. */
export function encodeCborMap(
  entries: ReadonlyArray<readonly [key: Uint8Array, value: Uint8Array]>,
): Uint8Array {
  const sorted = [...entries].sort(([a], [b]) => compareBytes(a, b));
  for (let i = 1; i < sorted.length; i++) {
    if (compareBytes(sorted[i - 1]![0], sorted[i]![0]) === 0) {
      throw unencodable('a map holds the same key twice');
    }
  }
  return concatBytes([encodeCborHead(5, sorted.length), ...sorted.flat()]);
}

/** The canonical bytes of an array, given the canonical bytes of its items. */
export function encodeCborArray(items: ReadonlyArray<Uint8Array>): Uint8Array {
  return concatBytes([encodeCborHead(4, items.length), ...items]);
}

/** The canonical bytes of a byte string (major type 2) or text string (3). */
export function encodeCborString(major: 2 | 3, payload: Uint8Array): Uint8Array {
  return concatBytes([encodeCborHead(major, payload.length), payload]);
}

/**
 * The canonical bytes of `value`. `depth` is how many arrays and maps enclose it.
 * With `omitUndefined`, an object property or a `Map` entry set to `undefined`
 * counts as absent.
 */
export function encodeItem(value: unknown, depth: number, omitUndefined: boolean): Uint8Array {
  switch (typeof value) {
    case 'boolean':
      return Uint8Array.of(value ? 0xf5 : 0xf4);
    case 'number':
      // -2^53 is not a "safe" integer, but it is the one the decoder gives for
      // the largest argument it still reads as a number.
      if (!(Number.isSafeInteger(value) || value === -(2 ** 53)) || Object.is(value, -0)) {
        throw unencodable(
          `${Object.is(value, -0) ? '-0' : value} is not an exact integer; pass an integer beyond 2^53 - 1 as a bigint`,
        );
      }
      return value < 0 ? encodeCborHead(1, -1 - value) : encodeCborHead(0, value);
    case 'bigint': {
      const argument = value < 0n ? -1n - value : value;
      if (argument > MAX_ARGUMENT) throw unencodable('an integer does not fit in 64 bits');
      return encodeCborHead(value < 0n ? 1 : 0, argument);
    }
    case 'string':
      if (LONE_SURROGATE.test(value)) throw unencodable('a text string is not well-formed Unicode');
      if (value.startsWith(BYTE_ORDER_MARK)) {
        throw unencodable('a text string starts with a byte-order mark');
      }
      return encodeCborString(3, UTF8.encode(value));
    case 'object':
      break;
    default:
      throw unencodable(`a value of type ${typeof value} has no canonical CBOR encoding`);
  }
  if (value === null) return Uint8Array.of(0xf6);
  if (value instanceof Uint8Array) return encodeCborString(2, value);
  if (depth === MAX_CBOR_NESTING_DEPTH) {
    throw unencodable(`arrays and maps nest deeper than ${MAX_CBOR_NESTING_DEPTH} levels`);
  }
  const encode = (item: unknown): Uint8Array => encodeItem(item, depth + 1, omitUndefined);
  // Array.from visits the holes of a sparse array, which `map` skips.
  if (Array.isArray(value)) return encodeCborArray(Array.from(value, encode));
  return encodeCborMap(
    mapEntries(value)
      .filter(([, item]) => !(omitUndefined && item === undefined))
      .map(([key, item]) => [encode(key), encode(item)] as const),
  );
}

// The entries of a `Map` or of a plain object; no other object stands for a map.
function mapEntries(value: object): Array<[key: unknown, item: unknown]> {
  if (value instanceof Map) return [...value];
  if (!isPlainObject(value)) {
    throw unencodable(
      `an object of type ${value.constructor?.name ?? 'unknown'} has no canonical CBOR encoding`,
    );
  }
  // `Object.entries` passes over symbol keys, and the property would be lost.
  const enumerable = Object.prototype.propertyIsEnumerable;
  if (Object.getOwnPropertySymbols(value).some((key) => enumerable.call(value, key))) {
    throw unencodable('a map key of type symbol has no canonical CBOR encoding');
  }
  return Object.entries(value);
}

// An object literal, from this realm or another, or one without a prototype.
function isPlainObject(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || Object.getPrototypeOf(prototype) === null;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const shared = Math.min(a.length, b.length);
  for (let i = 0; i < shared; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

/** `parts` joined into one array. */
export function concatBytes(parts: ReadonlyArray<Uint8Array>): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
