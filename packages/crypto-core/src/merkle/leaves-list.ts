// Canonical-CBOR codec for the off-chain Merkle leaves-list artefact.
// The on-chain `merkle[]` field binds to this file via `uris[]` / `leaf_count`;
// the file itself carries the full leaf set. Canonical CBOR is RFC 8949 §4.2.1.
//
// CDDL:
//
//   leaves-list = {
//     "format":     "cardano-poe-merkle-leaves-v1",
//     "tree_alg":   "rfc9162-sha256",
//     "root":       bytes .size 32,
//     "leaves":     [ + bytes .size 32 ],
//     "leaf_count": 1..4294967295,
//     ? "leaf_alg": tstr,
//   }
//
// Canonical ordering is bytewise-lexicographic on encoded map keys (RFC 8949
// §4.2.1) so the wire-key order is fixed regardless of insertion
// order: root (4B) < format (6B) < leaves (6B) < leaf_alg (8B) < tree_alg (8B)
// < leaf_count (10B).

import { decodeCanonicalCbor, encodeCanonicalCbor } from '../cbor/canonical';
import { decodedMapEntries } from '../cbor/decoded-map';
import { assertDeterministicStructure } from '../cbor/structure';
import { compareCt } from '../util/compare-ct';
import { merkleSha2256Root } from '../hash/merkle-sha2-256';

export const LEAVES_LIST_FORMAT_V1 = 'cardano-poe-merkle-leaves-v1' as const;
const TREE_ALG_RFC9162 = 'rfc9162-sha256' as const;
const DIGEST_LENGTH = 32;
const MAX_LEAF_COUNT = 0xffff_ffff;
/** What one leaf takes in the document: a two-byte head and the digest. */
const ENCODED_LEAF_LENGTH = 34;
/** The items a document may hold beside its leaves; the keys and fields are 13. */
const ITEMS_BESIDE_LEAVES = 65_536;
const REGISTERED_FORMATS = new Set<string>([LEAVES_LIST_FORMAT_V1]);
// The document is a closed map: these keys and no others.
const KEYS: ReadonlySet<unknown> = new Set([
  'format',
  'tree_alg',
  'root',
  'leaves',
  'leaf_count',
  'leaf_alg',
]);

export type MerkleLeavesListErrorCode =
  | 'SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED'
  | 'SCHEMA_MERKLE_LEAVES_MALFORMED'
  | 'SCHEMA_MERKLE_LEAF_COUNT_MISMATCH'
  | 'MERKLE_ROOT_MISMATCH';

export class MerkleLeavesListError extends Error {
  readonly code: MerkleLeavesListErrorCode;
  constructor(code: MerkleLeavesListErrorCode, message?: string, options?: { cause?: unknown }) {
    super(message ? `${code}: ${message}` : code, options);
    this.code = code;
    this.name = 'MerkleLeavesListError';
  }
}

export interface EncodeLeavesListArgs {
  readonly leaves: ReadonlyArray<Uint8Array>;
  readonly root: Uint8Array;
  readonly leafAlg?: string;
}

export interface DecodedLeavesList {
  readonly format: typeof LEAVES_LIST_FORMAT_V1;
  readonly treeAlg: typeof TREE_ALG_RFC9162;
  readonly root: Uint8Array;
  readonly leaves: Uint8Array[];
  readonly leafCount: number;
  readonly leafAlg?: string;
}

export function encodeLeavesList(args: EncodeLeavesListArgs): Uint8Array {
  if (!(args.root instanceof Uint8Array) || args.root.length !== DIGEST_LENGTH) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `root must be a Uint8Array(${DIGEST_LENGTH})`,
    );
  }
  if (args.leaves.length < 1) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'leaves array must be non-empty',
    );
  }
  const leavesCopy: Uint8Array[] = [];
  for (let i = 0; i < args.leaves.length; i++) {
    const leaf = args.leaves[i];
    if (!(leaf instanceof Uint8Array) || leaf.length !== DIGEST_LENGTH) {
      throw new MerkleLeavesListError(
        'SCHEMA_MERKLE_LEAVES_MALFORMED',
        `leaves[${i}] must be a Uint8Array(${DIGEST_LENGTH})`,
      );
    }
    leavesCopy.push(leaf);
  }
  if (args.leafAlg !== undefined && typeof args.leafAlg !== 'string') {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'leaf_alg must be a string when present',
    );
  }
  const map: Record<string, unknown> = {
    format: LEAVES_LIST_FORMAT_V1,
    tree_alg: TREE_ALG_RFC9162,
    root: args.root,
    leaves: leavesCopy,
    leaf_count: leavesCopy.length,
  };
  if (args.leafAlg !== undefined) {
    map['leaf_alg'] = args.leafAlg;
  }
  try {
    return encodeCanonicalCbor(map as never);
  } catch (cause) {
    // Only `leaf_alg` is free text; the other fields were checked above.
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `leaf_alg cannot be encoded: ${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
  }
}

export function decodeLeavesList(bytes: Uint8Array): DecodedLeavesList {
  let decoded: unknown;
  try {
    // The document comes from a gateway, and one of nothing but one-byte items
    // would take gigabytes once decoded.
    const maxItems = ITEMS_BESIDE_LEAVES + Math.floor(bytes.length / ENCODED_LEAF_LENGTH);
    if (bytes.length > maxItems) assertDeterministicStructure(bytes, maxItems);
    decoded = decodeCanonicalCbor(bytes);
  } catch (cause) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `leaves-list is not canonical CBOR: ${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
  }
  const map = decodedMapEntries(decoded);
  if (map === null) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'leaves-list MUST be a CBOR map',
    );
  }

  // The format comes first: under a format this reader does not implement, no
  // other rule of this one applies.
  const format = map.get('format');
  if (typeof format !== 'string') {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'format must be a text string',
    );
  }
  if (!REGISTERED_FORMATS.has(format)) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED',
      `format '${format}' is not in the registered set`,
    );
  }

  for (const key of map.keys()) {
    if (!KEYS.has(key)) {
      throw new MerkleLeavesListError(
        'SCHEMA_MERKLE_LEAVES_MALFORMED',
        typeof key === 'string'
          ? `unknown leaves-list key '${key}'`
          : 'a leaves-list key must be a text string',
      );
    }
  }

  const treeAlg = map.get('tree_alg');
  if (treeAlg !== TREE_ALG_RFC9162) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `tree_alg must be '${TREE_ALG_RFC9162}'`,
    );
  }

  const root = map.get('root');
  if (!(root instanceof Uint8Array) || root.length !== DIGEST_LENGTH) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `root must be a ${DIGEST_LENGTH}-byte byte string`,
    );
  }

  const leavesRaw = map.get('leaves');
  if (!Array.isArray(leavesRaw) || leavesRaw.length < 1) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'leaves must be a non-empty array',
    );
  }
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < leavesRaw.length; i++) {
    const leaf = leavesRaw[i];
    if (!(leaf instanceof Uint8Array) || leaf.length !== DIGEST_LENGTH) {
      throw new MerkleLeavesListError(
        'SCHEMA_MERKLE_LEAVES_MALFORMED',
        `leaves[${i}] must be a ${DIGEST_LENGTH}-byte byte string`,
      );
    }
    leaves.push(leaf);
  }

  const leafCount = map.get('leaf_count');
  if (typeof leafCount !== 'number' || leafCount < 1 || leafCount > MAX_LEAF_COUNT) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      `leaf_count must be an integer in 1..${MAX_LEAF_COUNT}`,
    );
  }
  if (leaves.length !== leafCount) {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAF_COUNT_MISMATCH',
      `leaves.length (${leaves.length}) != leaf_count (${leafCount})`,
    );
  }

  const leafAlg = map.get('leaf_alg');
  if (map.has('leaf_alg') && typeof leafAlg !== 'string') {
    throw new MerkleLeavesListError(
      'SCHEMA_MERKLE_LEAVES_MALFORMED',
      'leaf_alg must be a text string when present',
    );
  }

  const recomputed = merkleSha2256Root(leaves);
  if (!compareCt(recomputed, root)) {
    throw new MerkleLeavesListError(
      'MERKLE_ROOT_MISMATCH',
      'leaves recompute does not match declared root',
    );
  }

  const out: DecodedLeavesList = {
    format: LEAVES_LIST_FORMAT_V1,
    treeAlg: TREE_ALG_RFC9162,
    root,
    leaves,
    leafCount,
    ...(typeof leafAlg === 'string' ? { leafAlg } : {}),
  };
  return out;
}
