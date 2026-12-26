// Label 309 metadata-label-309 carriage: the whole-body chunk-array transport.
//
// The Cardano ledger caps every metadata byte string and text string at 64
// bytes, so a serialised record body crosses the ledger as an opaque
// whole-body chunk array: a definite-length CBOR array of definite-length
// byte strings of at most 64 bytes each, whose in-order concatenation is the
// canonical record-body bytes. This transport split is the ONLY chunking the
// format performs — fields inside the reassembled body are ordinary CBOR
// values with no per-field chunk wrappers and no 64-byte cap of their own.
//
// This module owns both directions of that transport:
//
//   - `chunkRecordBody`        — producer: canonical body bytes → the chunk
//                                array stored as the label-309 value.
//   - `reassembleLabel309Value`— consumer: raw label-309 value bytes → the
//                                record body, enforcing the carriage-error
//                                taxonomy (`MALFORMED_CBOR` for every
//                                non-chunk-array shape, `CHUNK_TOO_LARGE` for
//                                an oversized element, zero-length elements
//                                tolerated).
//
// Reassembly happens BEFORE structural validation: `validatePoeRecord`
// receives the concatenated body and never sees the transport wrapper.

import {
  assertSingleCborItem,
  cborItemSpans,
  encodeCanonicalCbor,
  readCborHead,
} from '@cardanowall/crypto-core/cbor';

import { SEVERITY, type ErrorCode } from './error-codes';
import type { ValidationIssue } from './validator';

/** The ledger's per-metadatum string cap: the maximum transport chunk size. */
export const TRANSPORT_CHUNK_MAX_BYTES = 64;

/**
 * Split a serialised record body into the whole-body transport chunk array —
 * the value a producer stores under metadata label 309.
 *
 * Uses the minimal split: every chunk except the last is exactly 64 bytes.
 * The chunk-array form is required regardless of body length, so a body of
 * 64 bytes or fewer still yields a one-element array. Chunks are copies — a
 * caller mutating the input body afterwards cannot corrupt them.
 *
 * A canonical CBOR record body is never empty, so zero-length input is a
 * caller bug and throws `RangeError` (the `1* bstr` transport grammar cannot
 * represent an empty body).
 */
export function chunkRecordBody(body: Uint8Array): Uint8Array[] {
  if (body.length === 0) {
    throw new RangeError('record body must be non-empty; a CBOR value is at least one byte');
  }
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < body.length; offset += TRANSPORT_CHUNK_MAX_BYTES) {
    chunks.push(body.slice(offset, Math.min(offset + TRANSPORT_CHUNK_MAX_BYTES, body.length)));
  }
  return chunks;
}

/**
 * Serialise the transport chunk array to the CBOR bytes of the label-309
 * value (the byte form of `chunkRecordBody`'s output). Convenience for
 * producers and test harnesses that embed the value at the byte level.
 */
export function encodeLabel309Value(body: Uint8Array): Uint8Array {
  return encodeCanonicalCbor(chunkRecordBody(body));
}

export type Label309ReassemblyResult =
  | { readonly ok: true; readonly body: Uint8Array }
  | { readonly ok: false; readonly issue: ValidationIssue };

/**
 * Reassemble a label-309 value into the record body, enforcing the
 * carriage-error taxonomy:
 *
 *   - a definite-length array of definite-length byte strings each ≤ 64
 *     bytes is accepted; the body is the in-order concatenation;
 *   - zero-length elements are tolerated (chunk boundaries are
 *     semantics-free, including degenerate ones) — an array whose
 *     concatenation is empty reassembles to zero bytes, and the failure then
 *     surfaces from the canonical decode of the empty body, not from this
 *     layer;
 *   - an element longer than 64 bytes is `CHUNK_TOO_LARGE`;
 *   - every other shape — a non-array value, a non-byte-string element, an
 *     indefinite-length array or element, bytes that are not one well-formed
 *     CBOR item — is `MALFORMED_CBOR`.
 *
 * Elements are judged in order, so the first offending one decides the code. How
 * a length is written is not judged: the canonical profile, shortest form
 * included, binds the record body, not this wrapper.
 *
 * The input is the raw CBOR bytes of the label-309 value exactly as carried
 * in the transaction's auxiliary data.
 */
export function reassembleLabel309Value(valueBytes: Uint8Array): Label309ReassemblyResult {
  try {
    assertSingleCborItem(valueBytes);
  } catch (cause) {
    return failure(
      'MALFORMED_CBOR',
      `label-309 value failed to decode: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  }
  const head = readCborHead(valueBytes, 0);
  if (head.mt !== 4) {
    return failure(
      'MALFORMED_CBOR',
      'label-309 value must be the whole-body chunk array (a CBOR array of byte strings), regardless of body length',
    );
  }
  if (head.indefinite) {
    return failure('MALFORMED_CBOR', 'the label-309 chunk array has an indefinite length');
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  for (const { start, end } of cborItemSpans(valueBytes, head)) {
    const i = chunks.length;
    const chunkHead = readCborHead(valueBytes, start);
    if (chunkHead.mt !== 2) {
      return failure('MALFORMED_CBOR', `chunk array element ${i} is not a byte string`);
    }
    if (chunkHead.indefinite) {
      return failure('MALFORMED_CBOR', `chunk array element ${i} has an indefinite length`);
    }
    const chunk = valueBytes.subarray(chunkHead.payloadStart, end);
    if (chunk.length > TRANSPORT_CHUNK_MAX_BYTES) {
      return failure(
        'CHUNK_TOO_LARGE',
        `chunk array element ${i} is ${chunk.length} bytes; the ledger caps metadata byte strings at ${TRANSPORT_CHUNK_MAX_BYTES}`,
      );
    }
    chunks.push(chunk);
    total += chunk.length;
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return { ok: true, body };
}

function failure(code: ErrorCode, message: string): Label309ReassemblyResult {
  return { ok: false, issue: { code, path: [], message, severity: SEVERITY[code] } };
}
