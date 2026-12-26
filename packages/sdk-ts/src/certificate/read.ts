// Reading a certificate file.
//
// `readInclusionCertificate` takes any JSON value and answers with either the
// certificate, typed, or the first thing that keeps the value from being one.
// It never throws. Each field is stated once below (its name, whether the
// file must carry it, and the values it may hold) in the order of the
// companion document, which is also the order defects are found in: the
// rejection names the first one.
//
// Rules that hold for every field:
//   - a member that is `null` reads as a member that is absent;
//   - members this version does not know are ignored and not handed on;
//   - a number is read by its value, so `309.0` is the integer 309, while a
//     text or a boolean is never a number.
//
// What the reader settles is whether the file is a certificate. Whether an
// item proves anything (its index lies in the tree, its leaf and proof are
// digests, the proof folds to the root) is the verifier's question, answered
// per item, so one bad item does not hide the verdicts of the others.

import {
  CERTIFICATE_TREE_ALG,
  INCLUSION_CERTIFICATE_FORMAT_V1,
  METADATA_LABEL_309,
} from './constants';
import {
  MAX_BLOCK_TIME,
  MAX_COUNT,
  MAX_TREE_SIZE,
  blockTimeIso,
  digestFromHex,
  isTransactionHash,
} from './field-rules';
import type {
  InclusionCertificateAnchor,
  InclusionCertificateItem,
  InclusionCertificateMerkle,
  InclusionCertificateRejection,
  InclusionCertificateRejectionReason,
  InclusionCertificateV1,
  InclusionCertificateVerification,
} from './types';

export type InclusionCertificateReading =
  | { readonly ok: true; readonly certificate: InclusionCertificateV1 }
  | { readonly ok: false; readonly rejection: InclusionCertificateRejection };

export function readInclusionCertificate(input: unknown): InclusionCertificateReading {
  try {
    return { ok: true, certificate: certificate(input, []) };
  } catch (thrown) {
    if (thrown instanceof Rejected) return { ok: false, rejection: thrown.rejection };
    throw thrown;
  }
}

// -----------------------------------------------------------------------------
// The certificate, field by field
// -----------------------------------------------------------------------------

function certificate(value: unknown, path: Path): InclusionCertificateV1 {
  const member = membersOf(value, path, 'NOT_AN_OBJECT');
  return {
    ...member.required('format', only(INCLUSION_CERTIFICATE_FORMAT_V1, 'UNSUPPORTED_FORMAT')),
    ...member.optional('generated_at', text),
    ...member.required('anchor', anchor),
    ...member.required('merkle', merkle),
    ...member.required('items', atLeastOne(listOf(item), 'NO_ITEMS')),
    ...member.required('claim', text),
    ...member.required('verification', verification),
  };
}

function anchor(value: unknown, path: Path): InclusionCertificateAnchor {
  const member = membersOf(value, path);
  const upToBlockTime = {
    ...member.required('chain', only('cardano', 'UNSUPPORTED_ANCHOR')),
    ...member.required('network', text),
    ...member.required('tx_hash', textThat(isTransactionHash)),
    ...member.required('metadata_label', only(METADATA_LABEL_309, 'UNSUPPORTED_ANCHOR')),
    ...member.required('block_time', integer(0, MAX_BLOCK_TIME)),
  };
  return {
    ...upToBlockTime,
    // The rendering is a function of the time, so exactly one text is right.
    ...member.required(
      'block_time_iso',
      only(blockTimeIso(upToBlockTime.block_time), 'INVALID_FIELD'),
    ),
    ...member.optional('block_height', count),
    ...member.optional('slot', count),
    ...member.optional('confirmations_at_generation', count),
    ...member.optional('explorer_urls', listOf(text)),
  };
}

function merkle(value: unknown, path: Path): InclusionCertificateMerkle {
  const member = membersOf(value, path);
  return {
    ...member.required('tree_alg', only(CERTIFICATE_TREE_ALG, 'UNSUPPORTED_TREE_ALG')),
    ...member.required('root', textThat(isDigest)),
    ...member.required('tree_size', integer(1, MAX_TREE_SIZE)),
    ...member.optional('leaves_list_uri', text),
    ...member.optional('leaves_list_url', text),
  };
}

function item(value: unknown, path: Path): InclusionCertificateItem {
  const member = membersOf(value, path);
  return {
    ...member.required('leaf', text),
    ...member.optional('leaf_alg', text),
    // Any integer reads: a producer writes -1 for a target it did not find.
    ...member.required('index', integer(-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER)),
    ...member.required('proof', listOf(text)),
    ...member.required('verified', flag),
    ...member.optional('label', text),
    ...member.optional('error', text),
  };
}

function verification(value: unknown, path: Path): InclusionCertificateVerification {
  const member = membersOf(value, path);
  return {
    ...member.optional('method', text),
    ...member.optional('independent_tools', listOf(text)),
    ...member.optional('requires_issuer_trust', flag),
    ...member.optional('time_asserted_by', text),
  };
}

// -----------------------------------------------------------------------------
// The parser the fields above are written in
// -----------------------------------------------------------------------------
//
// A reader turns a present value into its typed form or rejects it. The path
// is one array for the whole reading: a step into a member or an element
// pushes its segment and pops it on the way out, so walking a long list
// allocates nothing, and a rejection copies the path as it stands.

type Path = Array<string | number>;
type Reader<T> = (value: unknown, path: Path) => T;

/**
 * Carries the first defect out of the nested readers; never leaves this
 * module. Not an Error: it is a verdict, and a stack trace would be wasted on it.
 */
class Rejected {
  constructor(readonly rejection: InclusionCertificateRejection) {}
}

function reject(reason: InclusionCertificateRejectionReason, path: Path): never {
  throw new Rejected({ reason, path: [...path] });
}

function step<T>(path: Path, segment: string | number, read: Reader<T>, value: unknown): T {
  path.push(segment);
  const result = read(value, path);
  path.pop();
  return result;
}

interface Members {
  /** The named member, which the file must carry. */
  required<Name extends string, T>(name: Name, read: Reader<T>): { readonly [K in Name]: T };
  /** The named member when the file carries it; no key at all when it does not. */
  optional<Name extends string, T>(name: Name, read: Reader<T>): { readonly [K in Name]?: T };
}

function membersOf(
  value: unknown,
  path: Path,
  otherwise: InclusionCertificateRejectionReason = 'INVALID_FIELD',
): Members {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return reject(otherwise, path);
  }
  const object = value as Readonly<Record<string, unknown>>;
  // Own members only, so a name like `constructor` cannot read as present.
  const present = (name: string): unknown =>
    Object.hasOwn(object, name) ? (object[name] ?? undefined) : undefined;
  const read = <Name extends string, T>(name: Name, reader: Reader<T>, found: unknown) =>
    ({ [name]: step(path, name, reader, found) }) as { readonly [K in Name]: T };
  return {
    required(name, reader) {
      const found = present(name);
      if (found === undefined) {
        path.push(name);
        return reject('MISSING_FIELD', path);
      }
      return read(name, reader, found);
    },
    optional(name, reader) {
      const found = present(name);
      return found === undefined ? {} : read(name, reader, found);
    },
  };
}

const text: Reader<string> = (value, path) =>
  typeof value === 'string' ? value : reject('INVALID_FIELD', path);

const flag: Reader<boolean> = (value, path) =>
  typeof value === 'boolean' ? value : reject('INVALID_FIELD', path);

/** A JSON number whose value is an integer in `min .. max`. */
function integer(min: number, max: number): Reader<number> {
  return (value, path) => {
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
      return reject('INVALID_FIELD', path);
    }
    // JSON can spell zero as -0; the certificate means the integer.
    return value === 0 ? 0 : value;
  };
}

/** A height, a slot or a number of confirmations. */
const count = integer(0, MAX_COUNT);

function textThat(holds: (value: string) => boolean): Reader<string> {
  return (value, path) => {
    const read = text(value, path);
    return holds(read) ? read : reject('INVALID_FIELD', path);
  };
}

const isDigest = (hex: string): boolean => digestFromHex(hex) !== null;

/**
 * The one value this version accepts in a field. A value of another type is
 * an invalid field; a value of the right type that is not `expected` is
 * rejected with `otherwise`.
 */
function only<T extends string | number>(
  expected: T,
  otherwise: InclusionCertificateRejectionReason,
): Reader<T> {
  const sameType: Reader<string | number> =
    typeof expected === 'string'
      ? text
      : integer(-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
  return (value, path) => (sameType(value, path) === expected ? expected : reject(otherwise, path));
}

function listOf<T>(element: Reader<T>): Reader<T[]> {
  return (value, path) =>
    Array.isArray(value)
      ? Array.from(value, (entry: unknown, index) => step(path, index, element, entry))
      : reject('INVALID_FIELD', path);
}

function atLeastOne<T>(
  list: Reader<T[]>,
  otherwise: InclusionCertificateRejectionReason,
): Reader<T[]> {
  return (value, path) => {
    const entries = list(value, path);
    return entries.length > 0 ? entries : reject(otherwise, path);
  };
}
