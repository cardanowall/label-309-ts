// Position-aware CBOR walker for byte-faithful transaction dissection.
//
// The verifier MUST fetch raw transaction CBOR and slice its components
// VERBATIM (never decode-then-re-encode). A re-encode pass would silently
// launder a non-conformant on-chain record into a conformant one — a CBOR
// decoder normalises non-canonical input (sorts map keys, collapses
// indefinite-length encodings) — and would break both integrity bindings,
// which are defined over the bytes exactly as fetched:
//
//   * blake2b-256(transaction-body bytes)  == the transaction id;
//   * blake2b-256(auxiliary-data bytes)    == the body's auxiliary_data_hash.
//
// This module owns three byte-level concerns:
//
//   * `sliceTxComponents`        — split a transaction into the exact body /
//                                  witness-set / auxiliary-data byte slices.
//   * `unwrapAuxiliaryData`      — unwrap auxiliary-data bytes down to the
//                                  raw label-309 value, accepting all three
//                                  Conway-era envelope forms and dispatching
//                                  on the top-level CBOR type and tag ONLY
//                                  (never on map-key inspection).
//   * `auxiliaryDataHashFromTxBody` — read the body's `auxiliary_data_hash`
//                                  field (key 7) for the integrity binding.
//
// Chunk-array reassembly of the label-309 value is NOT here: it is the
// shared transport step `reassembleLabel309Value` in
// `@cardanowall/poe-standard/carriage`.

import {
  assertSingleCborItem,
  cborItemSpans,
  cborMapEntries,
  readCborHead,
  type CborSpan,
} from '@cardanowall/crypto-core/cbor';

// CBOR tag 259 wraps the keyed-map auxiliary-data form (Conway).
const CARDANO_AUX_DATA_TAG = 259n;
const POE_LABEL = 309n;
const AUX_DATA_HASH_BODY_KEY = 7n;

/**
 * Byte-faithful components of a Cardano transaction, located by walking the
 * tx CBOR without a decode-then-re-encode pass.
 *
 * Every field is an EXACT on-chain byte slice: `blake2b256(txBody)` equals the
 * transaction id, `blake2b256(auxiliaryData)` equals the body's
 * `auxiliary_data_hash`, and the witness set decodes to the vkey witnesses
 * that authorised the transaction. `auxiliaryData` is `null` when the
 * transaction carries none (CBOR null/undefined at the auxiliary-data
 * position).
 */
export interface TxComponents {
  readonly txBody: Uint8Array;
  readonly witnessSet: Uint8Array;
  readonly auxiliaryData: Uint8Array | null;
}

/**
 * Slice the transaction CBOR into its byte-faithful components.
 * Accepts the four-element post-Alonzo shape `[body, witness_set, is_valid,
 * auxiliary_data]` and the three-element pre-Alonzo shape
 * `[body, witness_set, auxiliary_data]`. Throws
 * `RangeError("MALFORMED_CBOR: …")` on structural violations.
 */
export function sliceTxComponents(txCbor: Uint8Array): TxComponents {
  assertSingleCborItem(txCbor);
  const txHead = readCborHead(txCbor, 0);
  if (txHead.mt !== 4) {
    throw new RangeError(`MALFORMED_CBOR: tx CBOR is not a CBOR array (major type ${txHead.mt})`);
  }
  const items = cborItemSpans(txCbor, txHead, 4);
  if (items.length < 3) {
    throw new RangeError(
      `MALFORMED_CBOR: tx CBOR array has ${items.length} elements; expected 3 ([body, witness_set, auxiliary_data]) or 4 ([body, witness_set, is_valid, auxiliary_data])`,
    );
  }
  const slice = ({ start, end }: CborSpan): Uint8Array => txCbor.slice(start, end);
  const aux = items[items.length - 1]!;
  const auxFirstByte = txCbor[aux.start]!;
  // `null` and `undefined` both mean the transaction carries no auxiliary data.
  const hasAux = auxFirstByte !== 0xf6 && auxFirstByte !== 0xf7;
  return {
    txBody: slice(items[0]!),
    witnessSet: slice(items[1]!),
    auxiliaryData: hasAux ? slice(aux) : null,
  };
}

/**
 * The unwrapped view of one auxiliary-data value: the raw label-309 value
 * bytes (the transport chunk array exactly as carried; `null` when the
 * metadata carries no label-309 entry) plus the ascending-sorted list of
 * every metadata label present.
 */
export interface UnwrappedAuxiliaryData {
  readonly label309: Uint8Array | null;
  /** A label above 2^53 - 1 is rounded to the nearest number. */
  readonly metadataLabels: ReadonlyArray<number | string>;
}

/**
 * Unwrap auxiliary-data bytes down to the label-309 value. All three
 * Conway-era envelope forms are accepted, dispatching PURELY on the top-level
 * CBOR type and tag:
 *
 *   * tag 259            → keyed map; the metadata map sits under integer key 0;
 *   * untagged array     → the two-element `[ transaction_metadata,
 *                          auxiliary_scripts ]` form; the metadata map is
 *                          element 0;
 *   * untagged map       → ALWAYS the metadata map itself.
 *
 * Map keys are never inspected to guess the shape — a metadata map is keyed
 * by integer labels, so any key-sniffing heuristic would silently mis-parse
 * legitimate metadata (e.g. a metadata map whose only label is 0). Any other
 * top-level shape, and any tag other than 259, throws
 * `RangeError("MALFORMED_CBOR: …")`.
 *
 * A tag-259 map with no key 0, and a metadata map with no entry under label
 * 309, are well-formed auxiliary data that simply carry no PoE record —
 * `label309` is `null` and the caller emits METADATA_NOT_FOUND.
 */
export function unwrapAuxiliaryData(auxBytes: Uint8Array): UnwrappedAuxiliaryData {
  assertSingleCborItem(auxBytes);
  const head = readCborHead(auxBytes, 0);
  let metadataMapPos: number | null;

  if (head.mt === 6) {
    if (head.argument !== CARDANO_AUX_DATA_TAG) {
      throw new RangeError(
        `MALFORMED_CBOR: auxiliary data carries CBOR tag ${head.argument}; only tag ${CARDANO_AUX_DATA_TAG} is an auxiliary-data envelope`,
      );
    }
    const inner = readCborHead(auxBytes, head.payloadStart);
    if (inner.mt !== 5) {
      throw new RangeError(
        `MALFORMED_CBOR: tag-${CARDANO_AUX_DATA_TAG} auxiliary data must wrap a map (major type ${inner.mt})`,
      );
    }
    // Find integer key 0 (the transaction_metadata entry); other keys carry
    // scripts and are skipped without inspection.
    metadataMapPos = null;
    for (const { key, value } of cborMapEntries(auxBytes, inner)) {
      if (key.mt === 0 && key.argument === 0n) metadataMapPos = value.start;
    }
  } else if (head.mt === 4) {
    const elements = cborItemSpans(auxBytes, head, 2).length;
    if (elements !== 2) {
      throw new RangeError(
        `MALFORMED_CBOR: untagged auxiliary-data array must be the two-element [transaction_metadata, auxiliary_scripts] form (got ${elements} elements)`,
      );
    }
    metadataMapPos = head.payloadStart;
  } else if (head.mt === 5) {
    // An untagged map is always the metadata map itself.
    metadataMapPos = 0;
  } else {
    throw new RangeError(
      `MALFORMED_CBOR: auxiliary data has major type ${head.mt}; expected map, array, or tag ${CARDANO_AUX_DATA_TAG}`,
    );
  }

  if (metadataMapPos === null) {
    return { label309: null, metadataLabels: [] };
  }

  const metaHead = readCborHead(auxBytes, metadataMapPos);
  if (metaHead.mt !== 5) {
    throw new RangeError(
      `MALFORMED_CBOR: transaction metadata is not a CBOR map (major type ${metaHead.mt})`,
    );
  }
  const labels: bigint[] = [];
  let label309: Uint8Array | null = null;
  for (const { key, value } of cborMapEntries(auxBytes, metaHead)) {
    // The ledger pins metadata labels as unsigned integers; any other key
    // type cannot appear in on-chain transaction metadata.
    if (key.mt !== 0) {
      throw new RangeError(
        `MALFORMED_CBOR: metadata map key has major type ${key.mt}; metadata labels are unsigned integers`,
      );
    }
    labels.push(key.argument);
    if (key.argument === POE_LABEL) label309 = auxBytes.slice(value.start, value.end);
  }
  labels.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { label309, metadataLabels: labels.map(exactInteger) };
}

/** An unsigned integer as a number where a number carries it exactly, else its decimal digits. */
export function exactInteger(value: bigint): number | string {
  return value <= Number.MAX_SAFE_INTEGER ? Number(value) : value.toString();
}

/**
 * Read the transaction body's `auxiliary_data_hash` (body-map key 7) as an
 * exact byte slice; `null` when the body carries no key 7. Throws
 * `RangeError("MALFORMED_CBOR: …")` when the body is not a CBOR map.
 */
export function auxiliaryDataHashFromTxBody(txBody: Uint8Array): Uint8Array | null {
  const head = readCborHead(txBody, 0);
  if (head.mt !== 5) {
    throw new RangeError(
      `MALFORMED_CBOR: transaction body is not a CBOR map (major type ${head.mt})`,
    );
  }
  for (const { key, value } of cborMapEntries(txBody, head)) {
    if (key.mt === 0 && key.argument === AUX_DATA_HASH_BODY_KEY) {
      const valueHead = readCborHead(txBody, value.start);
      if (valueHead.mt !== 2 || valueHead.indefinite) {
        throw new RangeError(
          `MALFORMED_CBOR: auxiliary_data_hash (body key 7) is not a definite-length byte string (major type ${valueHead.mt})`,
        );
      }
      return txBody.slice(valueHead.payloadStart, value.end);
    }
  }
  return null;
}
