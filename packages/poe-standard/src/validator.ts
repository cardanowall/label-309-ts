// Label 309 v1 structural validator (the Part A structural-validation role).
//
// Pure function over the reassembled CBOR record body — performs no I/O,
// opens no socket, verifies no signature cryptographically, decodes no
// ciphertext. Chain resolution, URI fetching, decryption, and
// confirmation-depth checks are the verifier's concern (the Part B role).
// The transport chunk array is reassembled BEFORE this function runs (see
// `carriage.ts`); the carriage codes (`CHUNK_TOO_LARGE`, the transport
// `MALFORMED_CBOR` reuse) are emitted by that step, not here.
//
// Pipeline:
//   Step 1  Canonical CBOR decode — `decodeCanonicalCbor` surfaces malformed /
//           non-canonical / duplicate-key / indefinite-length inputs as the
//           single MALFORMED_CBOR code.
//   Step 2  Schema parse — the closed Zod shapes in `./schema.ts`; the mapper
//           below lifts each Zod issue to its canonical structural code.
//           An entry or an envelope of the wrong shape is reported for its
//           shape alone; everything else in the record is still checked.
//   Step 3  Domain checks — cross-field rules, registry membership, URI shape
//           (the offline CID profile), the encryption-envelope union
//           (typed scheme-1 vs the degrade-to-opaque reading), `sigs[i]`
//           COSE_Sign1 structural decode, `crit[]` shape, exact-integer
//           range enforcement.
//   Step 4  Result emission — every collected issue is sorted (path
//           segment-wise, registry-order tie-break) and the record is valid
//           iff no error-severity issue is present.
//
// The validator NEVER throws — failure paths route through the discriminated
// `ValidationResult` union so callers handle errors as data, and its output
// is deterministic for any given `(bytes, options)` pair.

import { z } from 'zod';

import {
  decodeCanonicalCbor,
  encodeCanonicalCbor,
  type CanonicalCborValue,
} from '@cardanowall/crypto-core/cbor';
import { CoseVerifyError, decodeCoseSign1 } from '@cardanowall/crypto-core/cose';
// The verifier resource bounds the sealed-PoE unwrap layer enforces. Importing
// the same constants, rather than re-declaring them, makes the structural
// validator and the unwrap layer default to identical thresholds. Both are
// deployment-pinned reference values, not wire fields — `ValidatorOptions`
// overrides them per deployment.
import {
  MAX_DECODED_ENVELOPE_BYTES,
  MAX_SLOTS,
  PASSPHRASE_ARGON2_CEILING,
  type PassphraseParams,
} from '@cardanowall/crypto-core/sealed-poe';

import { parseCid } from './cid';
import { SEVERITY, errorCodeRegistryIndex, type ErrorCode, type Severity } from './error-codes';
import { quoteForMessage } from './quote';
import {
  EncScheme1Schema,
  isExtensionKey,
  isTextKeyedMap,
  PoeRecordSchema,
  TOP_LEVEL_BASE_KEYS,
  type EncScheme1,
  type ItemEntry,
  type MerkleCommit,
  type PassphraseBlock,
  type PoeRecord,
  type SigEntry,
  type Slot,
  type TextKeyedMap,
} from './schema';

export { validateCidProfile } from './cid';

// =============================================================================
// Registries (closed catalogue of this implementation)
// =============================================================================
//
// Each is a `Map`, not an object: a record names its algorithms with arbitrary
// text, and an object would also answer to "constructor" or "toString".

// Content-hash algorithm registry. Map value = digest length.
const HASH_ALG_LENGTHS: ReadonlyMap<string, number> = new Map([
  ['sha2-256', 32],
  ['blake2b-256', 32],
]);

// Merkle list-commitment algorithm registry. Map value = root length.
const MERKLE_COMMIT_ALG_LENGTHS: ReadonlyMap<string, number> = new Map([['rfc9162-sha256', 32]]);

// Content-format (AEAD) registry. Value = the registered `enc.nonce` length.
const AEAD_NONCE_LENGTHS: ReadonlyMap<string, number> = new Map([
  ['chacha20-poly1305-stream64k', 24],
]);

// Unauthenticated-cipher family. An `enc.aead` naming any of these is rejected
// with `UNAUTHENTICATED_CIPHER_FORBIDDEN` in EVERY role — a forbidden
// primitive is a recognised hazard, not an unknown identifier, so it never
// takes the degrade-to-opaque reading. Two arms:
//   - block-cipher modes with no integrity (`cbc`, `ctr`, `ecb`, `cfb`,
//     `ofb`) appearing as a delimited token, matching every key-size spelling
//     (`aes-cbc`, `aes-256-cbc`, `des-ede3-cbc`, …);
//   - legacy stream/block ciphers as a leading token (`rc4`, `des`, `3des`).
// The token delimiters keep authenticated AEADs (`aes-256-gcm`,
// `chacha20-poly1305-stream64k`) from matching.
const UNAUTHENTICATED_CIPHER_RE =
  /(?:^|[-_])(?:cbc|ctr|ecb|cfb|ofb)(?:[-_]|$)|^(?:rc4|des|3des)(?:[-_]|$)/i;

// KEM registry, expressed as a per-KEM slot DESCRIPTOR. Each registered KEM
// pins the exact recipient-slot shape:
//
//   - x25519:         `{ epk: bstr(32), wrap: bstr(48) }` — classical
//     ephemeral-static X25519.
//   - mlkem768x25519: `{ kem_ct: bstr(1120), wrap: bstr(48) }` — the X-Wing
//     hybrid; the encapsulation is a SINGLE 1120-byte byte string and there
//     is NO per-slot `epk` (the X25519 ephemeral is the trailing 32 bytes of
//     `kem_ct`).
//
// A descriptor declares the slot's ciphertext-bearing field and its exact
// byte length; `wrap` is 48 bytes for every KEM (32-byte CEK + 16-byte AEAD
// tag). The validator branches on the descriptor so adding a future KEM is a
// registry edit, not a new code path.
type KemSlotField = 'epk' | 'kem_ct';
interface KemSlotDescriptor {
  readonly field: KemSlotField;
  readonly fieldLength: number;
  readonly wrapLength: number;
}
const KEM_SLOT_DESCRIPTORS: ReadonlyMap<string, KemSlotDescriptor> = new Map([
  ['x25519', { field: 'epk', fieldLength: 32, wrapLength: 48 }],
  ['mlkem768x25519', { field: 'kem_ct', fieldLength: 1120, wrapLength: 48 }],
]);

const KEM_FIELD_LENGTH_CODE: Readonly<Record<KemSlotField, ErrorCode>> = {
  epk: 'KEM_EPK_LENGTH_MISMATCH',
  kem_ct: 'KEM_CT_LENGTH_MISMATCH',
};

// Passphrase KDF registry.
const PASSPHRASE_KDF_ALGS: ReadonlySet<string> = new Set(['argon2id']);

// Signature-algorithm registry: COSE `alg` labels. `-8` (EdDSA, pinned to
// Ed25519) is the mandatory baseline; `-19` (Ed25519 fully-specified) is
// verified identically when accepted. Anything else is tagged
// `SIGNATURE_UNSUPPORTED` (info-severity) — signatures are optional, so an
// unrecognised algorithm never fails the record by itself.
const KNOWN_SIG_ALG_IDS: ReadonlySet<number> = new Set([-8, -19]);

// Every numeric wire field is a CBOR unsigned integer pinned to this range
// and handled as an EXACT integer (the canonical decoder surfaces values
// above 2^53 − 1 as `bigint`, so no precision is ever lost before the range
// check rejects).
const UINT32_MAX = 0xffff_ffff;

// =============================================================================
// Options
// =============================================================================

export type ValidatorRole = 'public' | 'recipient_or_strict';

export interface ValidatorOptions {
  /**
   * Names of the critical extensions this validator implements. Default: the
   * empty set — a default-configured validator therefore fails every
   * `crit`-bearing record with `EXTENSION_UNSUPPORTED_CRITICAL`, by design.
   */
  readonly supportedCriticalExtensions?: ReadonlySet<string>;
  /**
   * The validation reading for dual-severity envelope dispositions.
   * `public` (default): an envelope under an unsupported `scheme` / `kem` /
   * `aead` degrades to opaque and `ENC_UNSUPPORTED` is informational.
   * `recipient_or_strict` (the recipient verifier and strict sealed-crypto
   * mode): the same condition is a hard reject — `ENC_UNSUPPORTED` escalates
   * to `error` and co-fires with the identifier-specific `UNSUPPORTED_*`
   * code.
   */
  readonly role?: ValidatorRole;
  /** Slot-count resource bound (reference bound 1024; deployments MAY tighten). */
  readonly maxSlots?: number;
  /** Decoded-envelope byte resource bound (reference bound 65536). */
  readonly maxEncEnvelopeBytes?: number;
  /**
   * Upper policy ceiling on Argon2id parameters
   * (`ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`): a guard against a record that
   * asks a reader for gigabytes of memory, distinct from the normative floors.
   * Defaults to the reference ceiling that sealing and opening enforce,
   * `PASSPHRASE_ARGON2_CEILING`; `null` disables it.
   */
  readonly passphraseParamsCeiling?: PassphraseParams | null;
}

interface ResolvedOptions {
  readonly supportedCriticalExtensions: ReadonlySet<string>;
  readonly role: ValidatorRole;
  readonly maxSlots: number;
  readonly maxEncEnvelopeBytes: number;
  readonly passphraseParamsCeiling: PassphraseParams | null;
}

const EMPTY_EXTENSION_SET: ReadonlySet<string> = new Set();

function resolveOptions(options?: ValidatorOptions): ResolvedOptions {
  return {
    supportedCriticalExtensions: options?.supportedCriticalExtensions ?? EMPTY_EXTENSION_SET,
    role: options?.role ?? 'public',
    maxSlots: options?.maxSlots ?? MAX_SLOTS,
    maxEncEnvelopeBytes: options?.maxEncEnvelopeBytes ?? MAX_DECODED_ENVELOPE_BYTES,
    passphraseParamsCeiling:
      options?.passphraseParamsCeiling === undefined
        ? PASSPHRASE_ARGON2_CEILING
        : options.passphraseParamsCeiling,
  };
}

// =============================================================================
// Result types
// =============================================================================

export interface ValidationIssue {
  /**
   * Segments from the record root: text map keys and integer array indices
   * (e.g. `["items", 0, "hashes", "sha2-256"]`). A dotted string is a display
   * rendering only — the segment list is the API form, so map keys containing
   * `.` need no escaping.
   */
  readonly path: ReadonlyArray<string | number>;
  readonly code: ErrorCode;
  readonly severity: Severity;
  readonly message: string;
}

export type ValidationResult =
  | {
      readonly valid: true;
      readonly record: PoeRecord;
      readonly warnings?: ReadonlyArray<ValidationIssue>;
      readonly info?: ReadonlyArray<ValidationIssue>;
    }
  | { readonly valid: false; readonly issues: ReadonlyArray<ValidationIssue> };

// =============================================================================
// Public entry point
// =============================================================================

export function validatePoeRecord(bytes: Uint8Array, options?: ValidatorOptions): ValidationResult {
  const opts = resolveOptions(options);

  // Step 1 — canonical CBOR decode. Every decode failure surfaces as the
  // single MALFORMED_CBOR code: malformed/truncated bytes, indefinite-length
  // (streaming) encodings, non-canonical map-key ordering, duplicate map
  // keys, non-minimal integers, and invalid UTF-8. There is no separate
  // duplicate-key code — canonical-decode rejection covers it.
  let decoded: unknown;
  try {
    decoded = decodeCanonicalCbor(bytes);
  } catch (cause) {
    return {
      valid: false,
      issues: [
        {
          code: 'MALFORMED_CBOR',
          path: [],
          message: cause instanceof Error ? cause.message : String(cause),
          severity: 'error',
        },
      ],
    };
  }

  // Step 2 — schema parse.
  const parse = PoeRecordSchema.safeParse(decoded);
  const issues = parse.success ? [] : mapZodIssues(parse.error.issues, decoded);

  // Step 3 — domain checks. Issues of every severity are collected together;
  // no error-severity issue stops the walk.
  if (isTextKeyedMap(decoded)) checkRecord(decoded, opts, issues);

  // Step 4 — result emission. The full issue list is sorted once (path
  // segment-wise, registry-order tie-break); the record is valid iff no
  // error-severity issue is present, and warnings / info never fail it.
  const sorted = sortIssues(issues);
  if (!parse.success || sorted.some((issue) => issue.severity === 'error')) {
    return { valid: false, issues: sorted };
  }
  const warnings = sorted.filter((issue) => issue.severity === 'warning');
  const info = sorted.filter((issue) => issue.severity === 'info');
  const result: {
    valid: true;
    record: PoeRecord;
    warnings?: ReadonlyArray<ValidationIssue>;
    info?: ReadonlyArray<ValidationIssue>;
  } = { valid: true, record: parse.data };
  if (warnings.length > 0) result.warnings = warnings;
  if (info.length > 0) result.info = info;
  return result;
}

// =============================================================================
// Step 2 helpers — Zod issue → structural-code mapping
// =============================================================================

// Lift a Zod issue list to canonical structural issues. An
// `unrecognized_keys` issue names every stray key of one closed map in a
// single Zod issue; it is expanded here into one canonical issue per key,
// attributed at the key itself — the same per-key attribution the domain
// pass uses for closed maps it walks by hand.
function mapZodIssues(
  zissues: ReadonlyArray<z.core.$ZodIssue>,
  decodedRoot?: unknown,
): ValidationIssue[] {
  const out: ValidationIssue[] = [];
  for (const zissue of zissues) {
    if (zissue.code === 'unrecognized_keys') {
      for (const key of zissue.keys) {
        const path = [...(zissue.path as ReadonlyArray<string | number>), key];
        const code = unknownKeyCode(path);
        out.push(issueOf(code, path, `unrecognized key ${quoteForMessage(key)} in a closed map`));
      }
      continue;
    }
    out.push(mapZodIssue(zissue, decodedRoot));
  }
  return out;
}

// The canonical code for a stray key, by position: a stray key inside a
// `sigs[i]` entry violates the sig-entry closed-map rule; everywhere else a
// stray key in a closed map is the generic SCHEMA_UNKNOWN_FIELD. (Slot maps
// never reach this dispatch — their schema is permissive and the KEM-driven
// domain gate emits ENC_SLOT_INVALID_SHAPE for stray slot keys.)
function unknownKeyCode(path: ReadonlyArray<string | number>): ErrorCode {
  if (path.length >= 2 && path[0] === 'sigs' && typeof path[1] === 'number') {
    return 'SIG_ENTRY_INVALID_SHAPE';
  }
  return 'SCHEMA_UNKNOWN_FIELD';
}

function mapZodIssue(zissue: z.core.$ZodIssue, decodedRoot?: unknown): ValidationIssue {
  const path = zissue.path as ReadonlyArray<string | number>;
  // Refinements with an explicit `params.code` win unconditionally — they are
  // the canonical taxonomy code attached at schema-definition time
  // (SUPERSEDES_TX_INVALID_LENGTH, ENC_SLOTS_MAC_INVALID_LENGTH, the salt
  // bounds).
  const explicit = (zissue as { params?: { code?: string } }).params?.code as ErrorCode | undefined;
  if (explicit !== undefined) {
    return issueOf(explicit, path, zissue.message);
  }

  // By position: `sigs[i]…` → SIG_ENTRY_INVALID_SHAPE (the sig-entry closed-map
  // rule), a slot element or a field within a slot → ENC_SLOT_INVALID_SHAPE.
  //
  // The typed envelope parse runs with the `enc` map as its root, so a slot
  // issue arrives with the relative path `slots[j]…`; `checkItemEnc` prefixes
  // the `items[i].enc` segments afterwards. (The top-level record parse never
  // descends into `enc` — the item schema holds it as `unknown` for the
  // typed-vs-opaque dispatch.)
  const inEntryOf = (field: string): boolean =>
    path.length >= 2 && path[0] === field && typeof path[1] === 'number';
  if (inEntryOf('slots')) return issueOf('ENC_SLOT_INVALID_SHAPE', path, zissue.message);
  if (inEntryOf('sigs')) return issueOf('SIG_ENTRY_INVALID_SHAPE', path, zissue.message);

  // Everywhere else a field is absent, or holds the wrong literal (`v`), or the
  // wrong type. Zod names an absent field after whatever its schema wanted there,
  // so absence is read off the value.
  if (valueAtPath(decodedRoot, path) === undefined) {
    return issueOf('SCHEMA_MISSING_REQUIRED', path, zissue.message);
  }
  return issueOf(
    zissue.code === 'invalid_value' ? 'SCHEMA_INVALID_LITERAL' : 'SCHEMA_TYPE_MISMATCH',
    path,
    zissue.message,
  );
}

// =============================================================================
// Step 3 helpers — domain checks
// =============================================================================

// `issues` holds what the schema parse found. The rules on the record's own
// fields read a field only when it has the right type; an entry of `items`,
// `merkle`, or `sigs` is judged only when its shape is right, so the typed
// checks below never see anything else.
function checkRecord(record: TextKeyedMap, opts: ResolvedOptions, issues: ValidationIssue[]): void {
  const misshapen = new Set(issues.map(({ path }) => entryKey(path[0], path[1])));
  const eachEntry = <Entry>(
    field: 'items' | 'merkle' | 'sigs',
    check: (entry: Entry, idx: number) => void,
  ): void => {
    const entries = record[field];
    if (!Array.isArray(entries)) return;
    entries.forEach((entry, i) => {
      if (!misshapen.has(entryKey(field, i))) check(entry as Entry, i);
    });
  };

  checkCardinality(record, issues);

  // Unknown top-level fields: keys outside the base set that match neither
  // extension-key namespace (typos, control-character keys).
  const topLevelKeys = new Set(Object.keys(record));
  for (const key of topLevelKeys) {
    if (TOP_LEVEL_BASE_KEYS.has(key) || isExtensionKey(key)) continue;
    issues.push(
      issueOf('SCHEMA_UNKNOWN_FIELD', [key], `unknown top-level field: ${quoteForMessage(key)}`),
    );
  }
  const crit = record['crit'];
  if (Array.isArray(crit)) checkCrit(crit, topLevelKeys, opts.supportedCriticalExtensions, issues);

  eachEntry<ItemEntry>('items', (item, i) => {
    checkItemHashes(item, i, issues);
    if (item.uris !== undefined) checkUris(item.uris, ['items', i, 'uris'], issues);
    if (item.enc !== undefined) checkItemEnc(item, i, opts, issues);
  });
  eachEntry<MerkleCommit>('merkle', (commit, i) => checkMerkleCommit(commit, i, issues));
  eachEntry<SigEntry>('sigs', (entry, i) => checkSigEntry(entry, i, issues));
}

function entryKey(field: unknown, index: unknown): string {
  return `${String(field)}.${String(index)}`;
}

// Cardinality: a record commits to at least one item or Merkle root
// (SCHEMA_EMPTY_RECORD at the root otherwise), and an array that is present is
// not empty. A record that commits to nothing is reported once, not again at its
// empty arrays. A field that is no array has no count to check.
function checkCardinality(record: TextKeyedMap, issues: ValidationIssue[]): void {
  const isEmpty = (field: string): boolean => {
    const entries = record[field];
    return Array.isArray(entries) && entries.length === 0;
  };
  const commitsToNothing = ['items', 'merkle'].every(
    (field) => record[field] === undefined || isEmpty(field),
  );
  if (commitsToNothing) {
    issues.push(
      issueOf(
        'SCHEMA_EMPTY_RECORD',
        [],
        'record must carry at least one of items[] or merkle[] non-empty',
      ),
    );
  }
  for (const field of commitsToNothing ? ['sigs'] : ['items', 'merkle', 'sigs']) {
    if (isEmpty(field)) {
      issues.push(
        issueOf('SCHEMA_TYPE_MISMATCH', [field], `${field}[] must be non-empty when present`),
      );
    }
  }
}

// Hash-map: non-empty, registry membership, per-algorithm digest length.
function checkItemHashes(item: ItemEntry, idx: number, issues: ValidationIssue[]): void {
  const entries = Object.entries(item.hashes);
  if (entries.length === 0) {
    issues.push(
      issueOf(
        'SCHEMA_TYPE_MISMATCH',
        ['items', idx, 'hashes'],
        'hashes must be a non-empty CBOR map of <alg-id> -> <digest>',
      ),
    );
    return;
  }
  for (const [alg, digest] of entries) {
    const expected = HASH_ALG_LENGTHS.get(alg);
    if (expected === undefined) {
      issues.push(
        issueOf(
          'UNSUPPORTED_HASH_ALG',
          ['items', idx, 'hashes', alg],
          `unknown hash alg: ${quoteForMessage(alg)}`,
        ),
      );
      continue;
    }
    if (digest.length !== expected) {
      issues.push(
        issueOf(
          'HASH_DIGEST_LENGTH_MISMATCH',
          ['items', idx, 'hashes', alg],
          `hashes['${alg}'] digest length ${digest.length} != ${expected}`,
        ),
      );
    }
  }
}

// URI shape: each entry is one absolute URI in a single text string.
function checkUris(
  uris: ReadonlyArray<string>,
  basePath: ReadonlyArray<string | number>,
  issues: ValidationIssue[],
): void {
  if (uris.length === 0) {
    issues.push(issueOf('SCHEMA_TYPE_MISMATCH', basePath, 'uris[] must be non-empty when present'));
    return;
  }
  uris.forEach((uri, ui) => checkOneUri(uri, [...basePath, ui], issues));
}

function checkOneUri(
  uri: string,
  path: ReadonlyArray<string | number>,
  issues: ValidationIssue[],
): void {
  const rejection = fetchSetUriRejection(uri);
  if (rejection !== null) issues.push(issueOf('INVALID_URI', path, rejection));
}

/** Whether `body` is a valid Arweave transaction id: exactly 43 unpadded
 * base64url characters (`[A-Za-z0-9_-]`). */
function isArweaveTxid(body: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(body);
}

/**
 * The single grammar for a record fetch-set URI. Returns `null` when `uri` is a
 * well-formed member of the v1 fetch set (`ar://` / `ipfs://`), or the exact
 * rejection reason otherwise. The canonical record validator (`checkOneUri`)
 * AND every producer-side pre-check (`isFetchSetUri`) delegate here, so a
 * producer can never emit a URI a downstream verifier would reject — the early
 * check and the canonical check are literally the same function.
 */
export function fetchSetUriRejection(uri: string): string | null {
  // Absolute URI, no fragment, scheme in `{ar://, ipfs://}`.
  if (uri.includes('#')) {
    return "URI contains a fragment identifier ('#'), which is forbidden";
  }
  const sepIdx = uri.indexOf('://');
  if (sepIdx <= 0 || !/^[a-z][a-z0-9+.-]*$/i.test(uri.slice(0, sepIdx))) {
    return 'URI is not absolute (missing scheme://hierarchical-part)';
  }
  // RFC 3986 §3.1: the scheme is case-insensitive, so case-fold the SCHEME
  // ONLY, then ALWAYS validate the body. The body is matched verbatim — a
  // base64url Arweave txid and a base58btc CID are case-significant.
  const scheme = uri.slice(0, sepIdx).toLowerCase();
  const rest = uri.slice(sepIdx + '://'.length);
  if (scheme === 'ar') {
    return isArweaveTxid(rest)
      ? null
      : 'ar:// URI does not match `^ar://[A-Za-z0-9_-]{43}$` (43-char base64url txid, no path/query/fragment)';
  }
  if (scheme === 'ipfs') {
    const slash = rest.indexOf('/');
    const cid = parseCid(slash === -1 ? rest : rest.slice(0, slash));
    if (cid === null) return 'ipfs:// URI is not a valid CID under the Label 309 profile';
    if (cid.version === 0 && slash !== -1) {
      return 'a CIDv0 takes no path under the Label 309 profile; write the CID as CIDv1';
    }
    return null;
  }
  return 'unsupported URI scheme; v1 PoE URI set is {ar://, ipfs://}';
}

/**
 * Whether `uri` is a well-formed member of a record's fetch set under the
 * strict Label 309 grammar (see {@link fetchSetUriRejection}). Producer helpers
 * call this to reject a malformed content or mirror URI early, using the exact
 * grammar the canonical record validator enforces.
 */
export function isFetchSetUri(uri: string): boolean {
  return fetchSetUriRejection(uri) === null;
}

/**
 * Whether `uri` is an absolute Arweave transaction URI: `ar://` followed by a
 * valid 43-character base64url txid, with no fragment, path, or query.
 *
 * This is the exact form a sealed-ciphertext upload receipt carries — the
 * gateway is the only Arweave writer and every sealed ciphertext is stored on
 * Arweave — so the sealed submit path constrains resume-receipt URIs to it. A
 * URI accepted here is always a valid fetch-set member (so the assembled record
 * still passes canonical validation), and its encoded width is fixed at `5 + 43`
 * bytes, which is what keeps the pre-upload exact-size quote exact.
 */
export function isArweaveTxUri(uri: string): boolean {
  return uri.startsWith('ar://') && isArweaveTxid(uri.slice('ar://'.length));
}

// =============================================================================
// Encryption envelope — the typed-vs-opaque union
// =============================================================================
//
// `enc = enc-scheme-1 / enc-opaque`. The disposition is decided by identifier
// support, never by shape success:
//
//   - When `scheme`, `kem`, and `aead` are ALL supported identifiers, the
//     envelope is held to the full scheme-1 shape and key-path rules; an
//     envelope that fails them is rejected with its typed code, never
//     reclassified as opaque.
//   - When any of the three names an identifier this implementation does not
//     support, the envelope becomes OPAQUE: no shape, length, or key-path
//     rule is applied against an unknown identifier; the item is tagged
//     ENC_UNSUPPORTED (info in the public reading; error co-firing with the
//     identifier-specific UNSUPPORTED_* code in the recipient role / strict
//     sealed-crypto mode).
//   - Carve-out: an `aead` naming a forbidden unauthenticated cipher family
//     is rejected UNAUTHENTICATED_CIPHER_FORBIDDEN in every role — a
//     recognised hazard, not an unknown identifier.
//
// The content-hash binding (ENC_REQUIRES_CONTENT_HASH) inspects the item's
// `hashes` map, not the envelope, so it applies even under an opaque
// envelope.

function checkItemEnc(
  item: ItemEntry,
  idx: number,
  opts: ResolvedOptions,
  issues: ValidationIssue[],
): void {
  const encPath: ReadonlyArray<string | number> = ['items', idx, 'enc'];

  // Content-hash binding: an `enc`-bearing item MUST commit to at least one
  // REGISTERED content hash — the ciphertext is otherwise bound to no
  // plaintext digest. A presence check, not a non-empty check: `{md5: …}`
  // fails it (and MAY co-fire with UNSUPPORTED_HASH_ALG on the same item).
  const hasContentHash = Object.keys(item.hashes).some((alg) => HASH_ALG_LENGTHS.has(alg));
  if (!hasContentHash) {
    issues.push(
      issueOf(
        'ENC_REQUIRES_CONTENT_HASH',
        encPath,
        'item carries `enc` but `hashes` has no registered content-hash entry (sha2-256 or blake2b-256)',
      ),
    );
  }

  const rawEnc = item.enc;
  if (!isTextKeyedMap(rawEnc)) {
    issues.push(
      issueOf('SCHEMA_TYPE_MISMATCH', encPath, 'enc must be a CBOR map with text keys only'),
    );
    return;
  }

  // Decoded-envelope byte resource bound — a generic decode limit that
  // applies in every reading, opaque included. Canonical decode → canonical
  // encode is byte-identical, so re-encoding the decoded envelope measures
  // exactly the wire bytes of the `enc` subtree.
  const envelopeBytes = encodeCanonicalCbor(rawEnc as CanonicalCborValue).length;
  if (envelopeBytes > opts.maxEncEnvelopeBytes) {
    issues.push(
      issueOf(
        'ENC_ENVELOPE_TOO_LARGE',
        encPath,
        `decoded envelope is ${envelopeBytes} bytes; the resource bound is ${opts.maxEncEnvelopeBytes}`,
      ),
    );
  }

  // `scheme` is structurally required in BOTH readings, as a CBOR unsigned
  // integer (the opaque grammar admits any uint; the typed grammar pins 1).
  const scheme = rawEnc['scheme'];
  if (scheme === undefined) {
    issues.push(
      issueOf('SCHEMA_MISSING_REQUIRED', [...encPath, 'scheme'], 'enc.scheme is required'),
    );
    return;
  }
  if (!isUint(scheme)) {
    issues.push(
      issueOf(
        'SCHEMA_TYPE_MISMATCH',
        [...encPath, 'scheme'],
        'enc.scheme must be a CBOR unsigned integer',
      ),
    );
    return;
  }

  // Forbidden-cipher carve-out: rejected in every role, never opaque.
  const aead = rawEnc['aead'];
  if (typeof aead === 'string' && UNAUTHENTICATED_CIPHER_RE.test(aead)) {
    issues.push(
      issueOf(
        'UNAUTHENTICATED_CIPHER_FORBIDDEN',
        [...encPath, 'aead'],
        `${quoteForMessage(aead)} is an unauthenticated cipher; Label 309 mandates an authenticated (AEAD) cipher`,
      ),
    );
    return;
  }

  // Unknown-envelope rule: collect every identifier outside the implemented
  // set. A non-text `kem` / `aead` is not an identifier at all — it is a type
  // violation of whichever reading applies, handled by the typed pass below.
  const kem = rawEnc['kem'];
  const unsupported: Array<{ field: 'scheme' | 'kem' | 'aead'; code: ErrorCode; id: string }> = [];
  if (!(typeof scheme === 'number' && scheme === 1)) {
    unsupported.push({ field: 'scheme', code: 'UNSUPPORTED_ENVELOPE_SCHEME', id: String(scheme) });
  }
  if (typeof kem === 'string' && !KEM_SLOT_DESCRIPTORS.has(kem)) {
    unsupported.push({ field: 'kem', code: 'UNSUPPORTED_KEM_ALG', id: kem });
  }
  if (typeof aead === 'string' && !AEAD_NONCE_LENGTHS.has(aead)) {
    unsupported.push({ field: 'aead', code: 'UNSUPPORTED_AEAD_ALG', id: aead });
  }
  if (unsupported.length > 0) {
    // Degrade to opaque: the envelope is bounded metadata only. No shape,
    // length, nonce, slot, or key-path rule may be applied against an
    // unknown identifier.
    const named = unsupported.map((u) => `${u.field}=${quoteForMessage(u.id)}`).join(', ');
    const message =
      `envelope uses identifiers this implementation does not support (${named}); ` +
      'the envelope is opaque and only the content-hash claim is validated';
    if (opts.role === 'recipient_or_strict') {
      issues.push({ code: 'ENC_UNSUPPORTED', path: encPath, message, severity: 'error' });
      for (const u of unsupported) {
        issues.push(
          issueOf(
            u.code,
            [...encPath, u.field],
            `enc.${u.field} ${quoteForMessage(u.id)} is not supported`,
          ),
        );
      }
    } else {
      issues.push({ code: 'ENC_UNSUPPORTED', path: encPath, message, severity: 'info' });
    }
    return;
  }

  // Fully supported identifiers → the typed scheme-1 pass is mandatory.
  // An envelope that fails its shape is not judged further.
  const encParse = EncScheme1Schema.safeParse(rawEnc);
  if (!encParse.success) {
    for (const mapped of mapZodIssues(encParse.error.issues, rawEnc)) {
      issues.push({ ...mapped, path: [...encPath, ...mapped.path] });
    }
    return;
  }
  checkScheme1Envelope(encParse.data, rawEnc, encPath, opts, issues);
}

function checkScheme1Envelope(
  enc: EncScheme1,
  rawEnc: object,
  encPath: ReadonlyArray<string | number>,
  opts: ResolvedOptions,
  issues: ValidationIssue[],
): void {
  // Nonce length is registered per content format (24 bytes for
  // chacha20-poly1305-stream64k). Checked only under a supported `aead` —
  // which is guaranteed on this path.
  const expectedNonceLen = AEAD_NONCE_LENGTHS.get(enc.aead)!;
  if (enc.nonce.length !== expectedNonceLen) {
    issues.push(
      issueOf(
        'NONCE_LENGTH_MISMATCH',
        [...encPath, 'nonce'],
        `nonce length ${enc.nonce.length} != ${expectedNonceLen} for ${enc.aead}`,
      ),
    );
  }

  // Key-path cross-field rules. Exactly one of `slots` / `passphrase` is
  // present; `passphrase` forbids `kem`, `slots`, and `slots_mac`; `slots`
  // requires both `kem` and `slots_mac`; `slots_mac` binds nothing without
  // `slots`. Each independent rule emits its own code — they co-fire where
  // several apply.
  const hasSlots = enc.slots !== undefined;
  const hasSlotsMac = enc.slots_mac !== undefined;
  const hasPassphrase = enc.passphrase !== undefined;
  const hasKem = enc.kem !== undefined;

  if (hasPassphrase && (hasSlots || hasSlotsMac || hasKem)) {
    issues.push(
      issueOf(
        'ENC_EXCLUSIVITY_VIOLATION',
        encPath,
        'enc.passphrase is mutually exclusive with kem / slots / slots_mac; exactly one key path is allowed',
      ),
    );
  }
  if (hasSlots && !hasSlotsMac) {
    issues.push(
      issueOf('ENC_SLOTS_MAC_REQUIRED', encPath, 'enc.slots present but enc.slots_mac absent'),
    );
  }
  if (hasSlotsMac && !hasSlots) {
    issues.push(
      issueOf('ENC_SLOTS_REQUIRED', encPath, 'enc.slots_mac present but enc.slots absent'),
    );
  }
  if (hasSlots && !hasKem) {
    issues.push(issueOf('ENC_KEM_REQUIRED', encPath, 'enc.slots present but enc.kem absent'));
  }
  if (!hasSlots && !hasPassphrase) {
    issues.push(
      issueOf(
        'ENC_NO_KEY_PATH',
        encPath,
        'enc requires either slots or passphrase — no on-chain key path otherwise',
      ),
    );
  }

  if (hasSlots) {
    const slots = enc.slots!;
    if (slots.length < 1) {
      issues.push(
        issueOf('ENC_SLOTS_EMPTY', [...encPath, 'slots'], 'slots[] must carry at least one slot'),
      );
    } else if (slots.length > opts.maxSlots) {
      // Slot-count resource bound: reject before walking any slot, so a
      // hostile record cannot drive unbounded per-slot work.
      issues.push(
        issueOf(
          'ENC_SLOTS_TOO_MANY',
          [...encPath, 'slots'],
          `slots length ${slots.length} exceeds the slot-count bound ${opts.maxSlots}`,
        ),
      );
    } else if (hasKem) {
      // The descriptor exists — `kem` is registered on this path.
      const descriptor = KEM_SLOT_DESCRIPTORS.get(enc.kem!)!;
      const rawSlotKeys = rawSlotKeySets(rawEnc);
      // Per-slot KEK uniqueness: the zero-nonce per-slot wrap is safe only
      // because each slot draws fresh KEM randomness; two slots sharing the
      // same encapsulation material would derive the same KEK. Reject the
      // repeat before any cryptographic layer would.
      const seenKemMaterial = new Set<string>();
      slots.forEach((slot, si) => {
        const slotPath = [...encPath, 'slots', si] as const;
        checkSlotShape(
          slot,
          rawSlotKeys[si] ?? new Set<string>(),
          descriptor,
          enc.kem!,
          slotPath,
          issues,
        );
        const material = descriptor.field === 'epk' ? slot.epk : slot.kem_ct;
        if (material !== undefined) {
          const key = bytesToHex(material);
          if (seenKemMaterial.has(key)) {
            issues.push(
              issueOf(
                'ENC_SLOTS_DUPLICATE_KEM_MATERIAL',
                [...slotPath, descriptor.field],
                `slot ${si} ${descriptor.field} duplicates an earlier slot — per-slot KEK uniqueness is violated`,
              ),
            );
          } else {
            seenKemMaterial.add(key);
          }
        }
      });
    }
  }

  if (hasPassphrase) {
    checkPassphraseBlock(enc.passphrase!, [...encPath, 'passphrase'], opts, issues);
  }
}

// KEM-driven per-slot shape gate. The descriptor for the declared envelope
// `kem` pins which ciphertext-bearing field MUST be present at what exact
// length, and forbids everything else: the other KEM's field, any stray key
// (a slot is a CLOSED 2-key map), and a missing required field all surface
// as ENC_SLOT_INVALID_SHAPE. `rawKeys` is the slot's key set exactly as it
// appeared on the wire, so the permissive slot schema cannot mask a foreign
// field.
const SLOT_KEY_UNIVERSE: ReadonlySet<string> = new Set(['epk', 'kem_ct', 'wrap']);

function checkSlotShape(
  slot: Slot,
  rawKeys: ReadonlySet<string>,
  descriptor: KemSlotDescriptor,
  kem: string,
  slotPath: ReadonlyArray<string | number>,
  issues: ValidationIssue[],
): void {
  const foreignField: KemSlotField = descriptor.field === 'epk' ? 'kem_ct' : 'epk';
  if (rawKeys.has(foreignField)) {
    issues.push(
      issueOf(
        'ENC_SLOT_INVALID_SHAPE',
        [...slotPath, foreignField],
        `slot carries '${foreignField}' but kem='${kem}' expects '${descriptor.field}'`,
      ),
    );
  }
  for (const key of rawKeys) {
    if (!SLOT_KEY_UNIVERSE.has(key)) {
      issues.push(
        issueOf(
          'ENC_SLOT_INVALID_SHAPE',
          [...slotPath, key],
          `slot carries unexpected key ${quoteForMessage(key)}; a slot is a 2-key map {${descriptor.field}, wrap}`,
        ),
      );
    }
  }

  const ctField = descriptor.field === 'epk' ? slot.epk : slot.kem_ct;
  if (ctField === undefined) {
    issues.push(
      issueOf(
        'ENC_SLOT_INVALID_SHAPE',
        [...slotPath, descriptor.field],
        `slot for kem='${kem}' is missing required '${descriptor.field}'`,
      ),
    );
  } else if (ctField.length !== descriptor.fieldLength) {
    issues.push(
      issueOf(
        KEM_FIELD_LENGTH_CODE[descriptor.field],
        [...slotPath, descriptor.field],
        `slot.${descriptor.field} length ${ctField.length} != ${descriptor.fieldLength} for ${kem}`,
      ),
    );
  }

  if (slot.wrap === undefined) {
    issues.push(
      issueOf(
        'ENC_SLOT_INVALID_SHAPE',
        [...slotPath, 'wrap'],
        `slot for kem='${kem}' is missing required 'wrap'`,
      ),
    );
  } else if (slot.wrap.length !== descriptor.wrapLength) {
    issues.push(
      issueOf(
        'WRAP_LENGTH_MISMATCH',
        [...slotPath, 'wrap'],
        `slot.wrap length ${slot.wrap.length} != ${descriptor.wrapLength}`,
      ),
    );
  }
}

// Passphrase block: KDF registry membership, then the registered algorithm's
// CLOSED parameter map with exact-integer range, floors, and the deployment
// ceiling. Salt bounds are schema refinements and have already fired.
function checkPassphraseBlock(
  pp: PassphraseBlock,
  ppPath: ReadonlyArray<string | number>,
  opts: ResolvedOptions,
  issues: ValidationIssue[],
): void {
  if (!PASSPHRASE_KDF_ALGS.has(pp.alg)) {
    issues.push(
      issueOf(
        'ENC_PASSPHRASE_ALG_UNSUPPORTED',
        [...ppPath, 'alg'],
        `unknown passphrase kdf alg: ${quoteForMessage(pp.alg)}`,
      ),
    );
    return; // no algorithm-specific params rule can apply
  }

  // argon2id: `params` is the CLOSED map of exactly {m, t, p}.
  const paramsPath = [...ppPath, 'params'] as const;
  const params = pp.params;
  for (const key of Object.keys(params)) {
    if (key !== 'm' && key !== 't' && key !== 'p') {
      issues.push(
        issueOf(
          'SCHEMA_UNKNOWN_FIELD',
          [...paramsPath, key],
          `unknown argon2id params field: ${quoteForMessage(key)}`,
        ),
      );
    }
  }

  const floors = { m: 65_536, t: 3, p: 1 } as const;
  const ceiling = opts.passphraseParamsCeiling;
  for (const name of ['m', 't', 'p'] as const) {
    const value: unknown = params[name];
    if (value === undefined) {
      issues.push(
        issueOf(
          'SCHEMA_MISSING_REQUIRED',
          [...paramsPath, name],
          `argon2id params.${name} is required`,
        ),
      );
      continue;
    }
    // Exact-integer discipline: values above 2^53 − 1 arrive as `bigint`,
    // so an out-of-range value is rejected without precision loss.
    if (!isUint(value)) {
      issues.push(
        issueOf(
          'SCHEMA_TYPE_MISMATCH',
          [...paramsPath, name],
          `argon2id params.${name} must be a CBOR unsigned integer`,
        ),
      );
      continue;
    }
    if (!uintWithin(value, 0, UINT32_MAX)) {
      issues.push(
        issueOf(
          'SCHEMA_TYPE_MISMATCH',
          [...paramsPath, name],
          `argon2id params.${name} exceeds the pinned wire range 0 .. 2^32 - 1`,
        ),
      );
      continue;
    }
    const num = Number(value);
    if (num < floors[name]) {
      issues.push(
        issueOf(
          'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW',
          [...paramsPath, name],
          `argon2id requires ${name} >= ${floors[name]}`,
        ),
      );
      continue;
    }
    if (ceiling !== null && num > ceiling[name]) {
      issues.push(
        issueOf(
          'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY',
          [...paramsPath, name],
          `argon2id params.${name} = ${num} exceeds the deployment ceiling ${ceiling[name]}`,
        ),
      );
    }
  }
}

// Extract the per-slot RAW key sets from the decoded `enc` value, so the
// closed-slot rule sees keys the permissive slot schema does not model. The
// canonical decoder yields a plain object for a text-keyed CBOR map and a
// `Map` for a map carrying any non-text key.
function rawSlotKeySets(rawEnc: object): ReadonlyArray<ReadonlySet<string>> {
  const slots = (rawEnc as Record<string, unknown>)['slots'];
  if (!Array.isArray(slots)) return [];
  return slots.map((slot) => {
    const keys = new Set<string>();
    if (slot instanceof Map) {
      for (const k of slot.keys()) if (typeof k === 'string') keys.add(k);
    } else if (typeof slot === 'object' && slot !== null) {
      for (const k of Object.keys(slot as Record<string, unknown>)) keys.add(k);
    }
    return keys;
  });
}

// =============================================================================
// Merkle commitments
// =============================================================================

function checkMerkleCommit(commit: MerkleCommit, idx: number, issues: ValidationIssue[]): void {
  const basePath: ReadonlyArray<string | number> = ['merkle', idx];
  const expectedRootLen = MERKLE_COMMIT_ALG_LENGTHS.get(commit.alg);
  if (expectedRootLen === undefined) {
    issues.push(
      issueOf(
        'UNSUPPORTED_MERKLE_COMMIT_ALG',
        [...basePath, 'alg'],
        `unknown merkle commitment alg: ${quoteForMessage(commit.alg)}`,
      ),
    );
  } else if (commit.root.length !== expectedRootLen) {
    issues.push(
      issueOf(
        'HASH_DIGEST_LENGTH_MISMATCH',
        [...basePath, 'root'],
        `merkle entry root length ${commit.root.length} != ${expectedRootLen} for ${commit.alg}`,
      ),
    );
  }

  // `leaf_count` is REQUIRED and pinned to `1 .. 2^32 − 1`, compared as an
  // exact integer: the decoder surfaces values above 2^53 − 1 as `bigint`,
  // so 2^53 + 1 cannot round to a boundary value before rejection. A
  // negative value is a CBOR type violation (nint where uint is required),
  // distinct from an out-of-range unsigned value.
  const leafCount = commit.leaf_count;
  if (!isUint(leafCount)) {
    issues.push(
      issueOf(
        'SCHEMA_TYPE_MISMATCH',
        [...basePath, 'leaf_count'],
        'leaf_count must be a CBOR unsigned integer',
      ),
    );
  } else if (!uintWithin(leafCount, 1, UINT32_MAX)) {
    issues.push(
      issueOf(
        'SCHEMA_MERKLE_LEAF_COUNT_INVALID',
        [...basePath, 'leaf_count'],
        `leaf_count ${String(leafCount)} is outside the pinned range 1 .. 2^32 - 1`,
      ),
    );
  }

  if (commit.uris !== undefined) {
    checkUris(commit.uris, [...basePath, 'uris'], issues);
  }
}

// =============================================================================
// Record-level signature entries
// =============================================================================

function checkSigEntry(entry: SigEntry, idx: number, issues: ValidationIssue[]): void {
  // The `cose_key` checks that hold under any algorithm run FIRST: a leaked
  // private scalar must be named even when the COSE_Sign1 is also malformed.
  let coseKey: ReadonlyMap<unknown, unknown> | null = null;
  if (entry.cose_key !== undefined) {
    const inspected = inspectCoseKey(entry.cose_key, idx);
    if (inspected.issue !== undefined) {
      issues.push(inspected.issue);
      return;
    }
    coseKey = inspected.key;
  }

  let cose: ReturnType<typeof decodeCoseSign1>;
  try {
    cose = decodeCoseSign1(entry.cose_sign1);
  } catch (cause) {
    issues.push(
      issueOf(
        'MALFORMED_SIG_COSE_SIGN1',
        ['sigs', idx],
        cause instanceof CoseVerifyError || cause instanceof Error ? cause.message : String(cause),
      ),
    );
    return;
  }

  // Detached-only: the COSE_Sign1 payload MUST be CBOR null. An attached
  // payload — even zero-length — is rejected; a producer chaining a CIP-30
  // signData result must null the payload before embedding.
  if (cose.payload !== null) {
    issues.push(
      issueOf(
        'MALFORMED_SIG_COSE_SIGN1',
        ['sigs', idx],
        'COSE_Sign1 payload must be null (detached); attached form forbidden',
      ),
    );
    return;
  }

  // Signature-algorithm registry check (info severity: signatures are
  // optional, so an unrecognised algorithm never fails the record alone). An
  // absent `alg`, or one that is no integer, names no registered algorithm
  // either.
  const alg = cose.protectedHeader.get(1);
  if (typeof alg !== 'number' || !KNOWN_SIG_ALG_IDS.has(alg)) {
    issues.push(
      issueOf(
        'SIGNATURE_UNSUPPORTED',
        ['sigs', idx],
        `COSE_Sign1 protected alg (${typeof alg === 'string' ? 'a text identifier' : describeLabelValue(alg)}) is not -8 or -19`,
      ),
    );
  } else if (coseKey !== null) {
    // What an inline key must look like is the algorithm's business: the
    // Ed25519 shape is asked only of a signature that names Ed25519.
    const keyIssue = inspectEd25519CoseKey(coseKey, idx);
    if (keyIssue !== null) {
      issues.push(keyIssue);
      return;
    }
  }

  // Path-1 (32-byte protected-header `kid`) and path-2 (`cose_key` sidecar)
  // are mutually exclusive.
  const protectedKid = cose.protectedHeader.get(4);
  if (
    protectedKid instanceof Uint8Array &&
    protectedKid.length === 32 &&
    entry.cose_key !== undefined
  ) {
    issues.push(
      issueOf(
        'SIG_ENTRY_KID_COSE_KEY_CONFLICT',
        ['sigs', idx],
        'sigs[i] carries both a 32-byte protected `kid` (path 1) and an inline `cose_key` (path 2); paths are mutually exclusive',
      ),
    );
  }
}

// A decoded header value for a message. An array or a map is only named:
// turning one into text would run whatever `toString` entry the publisher gave it.
function describeLabelValue(value: unknown): string {
  if (value === undefined) return 'absent';
  return typeof value === 'object' && value !== null
    ? 'a byte string, array or map'
    : String(value);
}

type CoseKeyInspection =
  | { readonly key: ReadonlyMap<unknown, unknown>; readonly issue?: undefined }
  | { readonly issue: ValidationIssue };

function isCoseLabel(value: unknown): boolean {
  return typeof value === 'number' || typeof value === 'bigint' || typeof value === 'string';
}

// The labels that hold private key material, by key type (label 1), from the
// IANA COSE Key Type Parameters registry: RSA (3) carries the private exponent,
// the primes and the CRT values under -3 to -12, a symmetric key (4) is its
// own secret under -1, and an algorithm key pair (7) carries `priv` under -2.
// OKP (1) and EC2 (2) carry the private scalar `d` under -4.
const PRIVATE_KEY_LABELS_BY_KTY: ReadonlyMap<unknown, readonly number[]> = new Map([
  [3, [-3, -4, -5, -6, -7, -8, -9, -10, -11, -12]],
  [4, [-1]],
  [7, [-2]],
]);

// Label -4 counts as private under every key type, also one that is absent,
// unregistered or misshapen: a key that cannot be classified must not slip a
// private scalar past the guard.
function carriesPrivateKeyMaterial(key: ReadonlyMap<unknown, unknown>): number | null {
  if (key.has(-4)) return -4;
  for (const label of PRIVATE_KEY_LABELS_BY_KTY.get(key.get(1)) ?? []) {
    if (key.has(label)) return label;
  }
  return null;
}

/**
 * Whether the bytes of a `cose_key` hold private key material: the rule behind
 * `SIG_PRIVATE_KEY_LEAKED`. Bytes that are not a canonical COSE_Key hold none.
 */
export function coseKeyHoldsPrivateMaterial(coseKey: Uint8Array): boolean {
  let key: unknown;
  try {
    key = decodeCanonicalCbor(coseKey);
  } catch {
    return false;
  }
  return key instanceof Map && carriesPrivateKeyMaterial(key) !== null;
}

// COSE_Key inspector (path-2 `sigs[i].cose_key` blob): the checks that hold
// whatever algorithm the signature names.
//   1. Private-material guard (FIRST) → SIG_PRIVATE_KEY_LEAKED. Publishing a
//      private key on the permanent ledger is catastrophic and irreversible,
//      so this is a load-bearing producer-side preflight.
//   2. Well-formedness (RFC 9052 section 7): a map whose labels are integers
//      or text strings and that names its key type under label 1. Any failure
//      → MALFORMED_SIG_COSE_SIGN1.
function inspectCoseKey(keyBytes: Uint8Array, i: number): CoseKeyInspection {
  const malformed = (message: string): CoseKeyInspection => ({
    issue: issueOf('MALFORMED_SIG_COSE_SIGN1', ['sigs', i, 'cose_key'], message),
  });

  let decoded: unknown;
  try {
    decoded = decodeCanonicalCbor(keyBytes);
  } catch (cause) {
    return malformed(
      `sigs[${i}].cose_key failed to decode as cbor<COSE_Key>: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  }

  // The canonical decoder returns a `Map` for a map with at least one key that
  // is not text. A map of text keys alone arrives as a plain object: it has no
  // integer label, so it can carry neither the private scalar nor a key type.
  const key = decoded instanceof Map ? (decoded as ReadonlyMap<unknown, unknown>) : null;

  const privateLabel = key === null ? null : carriesPrivateKeyMaterial(key);
  if (privateLabel !== null) {
    return {
      issue: issueOf(
        'SIG_PRIVATE_KEY_LEAKED',
        ['sigs', i, 'cose_key'],
        `cose_key carries private key material (COSE_Key label ${privateLabel}); publishing a private key on the permanent ledger is forbidden`,
      ),
    };
  }

  if (key === null) {
    return malformed(`sigs[${i}].cose_key must be a COSE_Key map with a kty (label 1)`);
  }
  for (const label of key.keys()) {
    if (!isCoseLabel(label)) {
      return malformed(`sigs[${i}].cose_key COSE_Key labels must be integers or text strings`);
    }
  }
  if (!isCoseLabel(key.get(1))) {
    return malformed(
      `sigs[${i}].cose_key COSE_Key kty (label 1) must be an integer or a text string; got ${describeLabelValue(key.get(1))}`,
    );
  }
  return { key };
}

// The shape an Ed25519 signature needs from its inline key: `kty = 1` (OKP),
// `crv = 6` (Ed25519), and a 32-byte `-2` (x). Asked only when the signature
// names an Ed25519 algorithm. Any failure → MALFORMED_SIG_COSE_SIGN1.
function inspectEd25519CoseKey(
  key: ReadonlyMap<unknown, unknown>,
  i: number,
): ValidationIssue | null {
  const kty = key.get(1);
  if (kty !== 1) {
    return issueOf(
      'MALFORMED_SIG_COSE_SIGN1',
      ['sigs', i, 'cose_key'],
      `sigs[${i}].cose_key COSE_Key kty (label 1) must be 1 (OKP); got ${typeof kty === 'string' ? 'a text identifier' : describeLabelValue(kty)}`,
    );
  }
  const crv = key.get(-1);
  if (crv !== 6) {
    return issueOf(
      'MALFORMED_SIG_COSE_SIGN1',
      ['sigs', i, 'cose_key'],
      `sigs[${i}].cose_key COSE_Key crv (label -1) must be 6 (Ed25519); got ${typeof crv === 'string' ? 'a text identifier' : describeLabelValue(crv)}`,
    );
  }
  const x = key.get(-2);
  if (!(x instanceof Uint8Array) || x.length !== 32) {
    const got = x instanceof Uint8Array ? `${x.length}-byte bstr` : typeof x;
    return issueOf(
      'MALFORMED_SIG_COSE_SIGN1',
      ['sigs', i, 'cose_key'],
      `sigs[${i}].cose_key COSE_Key label -2 must be a 32-byte byte string (Ed25519 public key); got ${got}`,
    );
  }
  return null;
}

// =============================================================================
// `crit[]` shape + critical-extension support
// =============================================================================

function checkCrit(
  crit: readonly unknown[],
  topLevelKeys: ReadonlySet<string>,
  supportedCriticalExtensions: ReadonlySet<string>,
  issues: ValidationIssue[],
): void {
  // `crit` has `1*` cardinality: an empty array is a malformed shape.
  if (crit.length === 0) {
    issues.push(
      issueOf(
        'SCHEMA_TYPE_MISMATCH',
        ['crit'],
        'crit[] must carry at least one entry when present',
      ),
    );
    return;
  }
  const seen = new Set<string>();
  for (const [i, critName] of crit.entries()) {
    if (typeof critName !== 'string') continue;
    let reason: string | null = null;
    if (TOP_LEVEL_BASE_KEYS.has(critName)) {
      reason = `'${critName}' is a base key and MUST NOT appear in crit[]`;
    } else if (!isExtensionKey(critName)) {
      reason = `${quoteForMessage(critName)} does not match the extension-key form (^x-.+ or ^[a-z]+-.+, no control characters)`;
    } else if (!topLevelKeys.has(critName)) {
      reason = `${quoteForMessage(critName)} is named in crit but absent from the record map`;
    } else if (seen.has(critName)) {
      reason = `${quoteForMessage(critName)} appears more than once in crit[]`;
    }
    seen.add(critName);
    if (reason !== null) {
      issues.push(issueOf('CRIT_SHAPE_INVALID', ['crit', i], reason));
      continue;
    }
    // Shape-valid entry: accepted iff this validator implements the named
    // extension. The default supported set is empty, so a default-configured
    // validator fails every `crit`-bearing record — by design.
    if (!supportedCriticalExtensions.has(critName)) {
      issues.push(
        issueOf(
          'EXTENSION_UNSUPPORTED_CRITICAL',
          ['crit', i],
          `crit lists extension ${quoteForMessage(critName)} that this validator does not implement`,
        ),
      );
    }
  }
}

// Hex rendering for byte-equality keys (the duplicate-KEM-material set).
function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

// =============================================================================
// Exact-integer helpers
// =============================================================================

// A CBOR unsigned integer as the canonical decoder surfaces it: a
// non-negative `number` for values up to 2^53 − 1, a non-negative `bigint`
// above (exact in both representations). A negative value is a different
// CBOR major type and is never a uint.
function isUint(value: unknown): value is number | bigint {
  if (typeof value === 'number') return Number.isInteger(value) && value >= 0;
  if (typeof value === 'bigint') return value >= 0n;
  return false;
}

function uintWithin(value: number | bigint, min: number, max: number): boolean {
  if (typeof value === 'bigint') return value >= BigInt(min) && value <= BigInt(max);
  return value >= min && value <= max;
}

// =============================================================================
// Issue construction and deterministic ordering
// =============================================================================

function issueOf(
  code: ErrorCode,
  path: ReadonlyArray<string | number>,
  message: string,
): ValidationIssue {
  return { code, path, message, severity: SEVERITY[code] };
}

const PATH_UTF8 = new TextEncoder();

// Bytewise comparison of the UTF-8 encodings — the only collation that is
// byte-stable across runs and across language implementations (no locale
// tables, no UTF-16 code-unit artefacts for non-BMP keys).
function compareTextSegments(a: string, b: string): number {
  const ab = PATH_UTF8.encode(a);
  const bb = PATH_UTF8.encode(b);
  const n = Math.min(ab.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = ab[i]! - bb[i]!;
    if (d !== 0) return d;
  }
  return ab.length - bb.length;
}

// Segment-wise path order: integer segments compare numerically, text
// segments compare by UTF-8 bytes, an integer segment orders before a text
// segment where the kinds differ, and a strict prefix orders before its
// extensions. Issues on an identical path tie-break by the position of their
// code in the canonical error-code registry.
function compareIssues(a: ValidationIssue, b: ValidationIssue): number {
  const ap = a.path;
  const bp = b.path;
  const n = Math.min(ap.length, bp.length);
  for (let i = 0; i < n; i++) {
    const x = ap[i]!;
    const y = bp[i]!;
    const xIsNum = typeof x === 'number';
    const yIsNum = typeof y === 'number';
    if (xIsNum !== yIsNum) return xIsNum ? -1 : 1;
    if (xIsNum && yIsNum) {
      if (x !== y) return (x as number) < (y as number) ? -1 : 1;
    } else {
      const d = compareTextSegments(x as string, y as string);
      if (d !== 0) return d;
    }
  }
  if (ap.length !== bp.length) return ap.length - bp.length;
  return errorCodeRegistryIndex(a.code) - errorCodeRegistryIndex(b.code);
}

function sortIssues(issues: ReadonlyArray<ValidationIssue>): ValidationIssue[] {
  return [...issues].sort(compareIssues);
}

function valueAtPath(root: unknown, path: ReadonlyArray<string | number>): unknown {
  let cur: unknown = root;
  for (const seg of path) {
    if (cur === null || cur === undefined) return undefined;
    if (cur instanceof Map) {
      cur = cur.get(seg);
      continue;
    }
    if (typeof cur !== 'object') return undefined;
    cur = (cur as Record<string | number, unknown>)[seg];
  }
  return cur;
}
