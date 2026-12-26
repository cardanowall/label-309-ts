// Label 309 v1 record encoder.
//
// Produces canonical CBOR bytes per RFC 8949 §4.2.1 deterministic encoding —
// definite lengths, bytewise-lexicographically sorted map keys, no duplicate
// keys, shortest-form integers. The canonical layer
// (`@cardanowall/crypto-core/cbor`) owns those rules.
//
// Under the Label 309 wire shapes every record field already IS its CBOR value —
// `hashes` is a text-keyed map of byte-string digests, each URI is a single text
// string, `kem_ct` / `cose_sign1` / `cose_key` are single byte strings — so the
// record is encoded as it stands. A typed record reaches the encoder with its
// optional fields either absent or explicitly `undefined`; CBOR has no
// counterpart for the latter, so both spell "absent" on the wire.
//
// The encoders that produce bytes for publication check what they wrote: the
// result is read back by the structural validator, and a record it would
// reject never leaves as bytes.

import {
  CanonicalCborError,
  encodeCanonicalCbor,
  type CanonicalCborValue,
} from '@cardanowall/crypto-core/cbor';

import type { PoeRecord } from './schema';
import { validatePoeRecord, type ValidationIssue } from './validator';

export interface EncodeRecordOptions {
  /**
   * Names of the critical extensions the publisher implements. A record whose
   * `crit` lists any other name is refused, as every verifier would refuse it
   * that does not know the extension. Default: none.
   */
  readonly supportedCriticalExtensions?: ReadonlySet<string>;
}

/** A record that the structural validator rejects; `issues` is its full list. */
export class InvalidRecordError extends Error {
  override readonly name = 'InvalidRecordError';
  readonly issues: readonly ValidationIssue[];

  constructor(issues: readonly ValidationIssue[]) {
    const errors = issues.filter((issue) => issue.severity === 'error');
    const shown = errors
      .slice(0, 5)
      .map(
        (issue) =>
          `${issue.code} at ${issue.path.length === 0 ? 'the record' : issue.path.join('.')}`,
      );
    const more = errors.length > shown.length ? `, and ${errors.length - shown.length} more` : '';
    super(`not a valid Label 309 record: ${shown.join(', ')}${more}`);
    this.issues = issues;
  }
}

const withoutSigs = (record: PoeRecord): PoeRecord => ({ ...record, sigs: undefined });

const canonicalBytes = (record: PoeRecord): Uint8Array =>
  encodeCanonicalCbor(record as unknown as CanonicalCborValue, { omitUndefined: true });

/**
 * Canonical CBOR bytes of the full record body: the bytes the chunk-array
 * transport carries on chain (see `carriage.ts`).
 *
 * The bytes are validated as a public verifier with the reference resource
 * bounds would validate them. Throws `InvalidRecordError` for a record that
 * does not pass, or that canonical CBOR cannot carry, so that nothing a
 * verifier rejects is published. To encode anything else, use the canonical
 * CBOR encoder.
 */
export function encodePoeRecord(record: PoeRecord, options: EncodeRecordOptions = {}): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = canonicalBytes(record);
  } catch (cause) {
    if (!(cause instanceof CanonicalCborError)) throw cause;
    throw new InvalidRecordError([
      { code: 'MALFORMED_CBOR', path: [], message: cause.message, severity: 'error' },
    ]);
  }
  const result = validatePoeRecord(
    bytes,
    options.supportedCriticalExtensions === undefined
      ? undefined
      : { supportedCriticalExtensions: options.supportedCriticalExtensions },
  );
  if (!result.valid) throw new InvalidRecordError(result.issues);
  return bytes;
}

/**
 * Canonical CBOR bytes of the record body **with `sigs` removed**: the body a
 * record-level signature covers, for a producer about to sign it. Producers
 * prepend the 25-byte UTF-8 domain prefix `cardano-poe-record-sig-v1` before
 * invoking Ed25519 (the crypto-core helper `buildLabel309SigStructure` handles
 * the prefix and the `Sig_structure` wrapping). Extension keys are part of the
 * signed body and pass through verbatim.
 *
 * Checked like `encodePoeRecord`: throws `InvalidRecordError` rather than hand
 * out an invalid body to sign. Signatures already on the record are not
 * judged, since they are not part of the body.
 */
export function encodeRecordBodyForSigning(
  record: PoeRecord,
  options: EncodeRecordOptions = {},
): Uint8Array {
  return encodePoeRecord(withoutSigs(record), options);
}

/**
 * The same bytes as `encodeRecordBodyForSigning`, without the check: the body
 * that the signatures of a record cover, for a verifier. A verifier has
 * already validated the record under its own options, and a second judgement
 * here could only disagree with the first.
 */
export function encodeSignedRecordBody(record: PoeRecord): Uint8Array {
  return canonicalBytes(withoutSigs(record));
}
