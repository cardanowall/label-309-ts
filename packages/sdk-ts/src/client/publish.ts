// High-level publish helpers — collapse the quote + uploads + publish flow
// into single calls for the common shapes:
//
//   1. `publishContent({content, quoteId, signer?})` — anchor a single content
//      blob by its `sha2-256` (or `blake2b-256`) digest. No Arweave, no
//      /uploads — the record is constructed entirely client-side and posted
//      directly to /publish against a caller-supplied quote.
//
//   2. `publishPrehashed({hashes, quoteId, signer?})` — the caller already
//      holds the digest(s).
//
//   3. `publishMerkle({leaves, signer?})` — anchor an arbitrary number of leaf
//      hashes under a single RFC 9162 §2.1.1 root, with the leaves-list CBOR
//      uploaded to Arweave. The helper quotes internally from the exact-width
//      record-size estimate, enforces the caller's price cap, and refreshes
//      the price lock when the upload outlived it.
//
// The sealed-PoE flow lives in `./sealed`: the two-phase `sealPrepare` /
// `submitSealed` pair plus the one-shot `publishSealed` wrapper.
//
// Signer architecture: the SDK does NOT hold identity keys (privacy contract
// in `off-host-sign.ts`). The helpers take an optional `Signer` that owns the
// Ed25519 private key (in-memory `@noble/ed25519`, AWS KMS, GCP HSM, …). The
// helper builds the canonical `Sig_structure`, hands the bytes to the signer,
// and never sees the private key. When `signer` is omitted the record
// publishes unsigned (conformance profile `core` for hash-only;
// `sealed` for sealed envelopes).

import {
  sha256,
  blake2b256,
  merkleSha2256Root,
  MERKLE_ALG_ID,
} from '@cardanowall/crypto-core/hash';
import { encodeLeavesList } from '@cardanowall/crypto-core/merkle';
import {
  encodePoeRecord,
  isFetchSetUri,
  type MerkleCommit,
  type PoeRecord,
} from '@cardanowall/poe-standard';

import { estimateRecordBytes, type RecordShape } from '../estimate/index';
import { bytesToHex } from '../hex';
import { MaxUsdExceededError } from './max-usd-exceeded-error';
import { assembleCoseSign1, prepareSigStructure } from './off-host-sign';
import { requestQuote, submitRecord } from './poe-wire';
import { isCharge, uploadResumable } from './resumable-upload';
import type { GatewayTransport } from './transport';
import type {
  PublishContentInput,
  PublishMerkleInput,
  PublishMerkleResponse,
  PublishPrehashedInput,
  PublishResponse,
  QuoteInput,
  QuoteResponse,
  Signer,
  SupportedHashAlg,
} from './types';

const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;
const LEAF_DIGEST_LENGTH = 32;

// An Arweave transaction id is always 43 base64url characters, so a not-yet-
// minted `ar://<tx>` URI has a fixed final width. Charging a placeholder of
// exactly that width in a pre-upload record-size estimate keeps the quoted
// `record_bytes` an upper bound of the published record.
const ARWEAVE_TX_ID_CHARS = 43;

export class PublishError extends Error {
  readonly code:
    | 'INVALID_SIGNER_PUBKEY'
    | 'INVALID_SIGNER_SIGNATURE'
    | 'INVALID_LEAVES'
    | 'INVALID_DIGEST'
    | 'INVALID_RECIPIENT'
    | 'UNSUPPORTED_HASH_ALG'
    | 'INVALID_MAX_USD'
    | 'INVALID_QUOTE_AMOUNT'
    | 'INVALID_SUPERSEDES'
    | 'INVALID_URI';

  constructor(code: PublishError['code'], message: string) {
    super(message);
    this.name = 'PublishError';
    this.code = code;
  }
}

// The transaction-hash width `supersedes` carries as lowercase hex.
const SUPERSEDES_HEX_LENGTH = 64;

/**
 * Resolve the effective co-hash algorithm set from a primary choice plus any
 * extra algorithms: the union in first-seen order, deduplicated by wire id,
 * defaulting to a single `sha2-256` when both are empty. A single algorithm
 * therefore yields a `hashes` map with exactly one entry.
 */
export function resolveHashAlgs(
  primary: SupportedHashAlg | undefined,
  extra: readonly SupportedHashAlg[] | undefined,
): SupportedHashAlg[] {
  const out: SupportedHashAlg[] = [];
  for (const alg of [...(primary !== undefined ? [primary] : []), ...(extra ?? [])]) {
    if (!out.includes(alg)) out.push(alg);
  }
  if (out.length === 0) out.push('sha2-256');
  return out;
}

/**
 * Parse an optional `supersedes` value into the 32-byte transaction hash the
 * record carries, or `undefined` when none was supplied. Shared by every
 * producer path so `supersedes` validation is identical across the SDK.
 * Rejects anything that is not exactly 64 hex characters with
 * `INVALID_SUPERSEDES`.
 */
export function resolveSupersedes(value: string | undefined): Uint8Array<ArrayBuffer> | undefined {
  if (value === undefined) return undefined;
  if (value.length !== SUPERSEDES_HEX_LENGTH || !/^[0-9a-fA-F]+$/.test(value)) {
    throw new PublishError('INVALID_SUPERSEDES', 'supersedes must be the 64-hex transaction hash');
  }
  return cloneToOwnedBuffer(hexToBytes(value, 'INVALID_SUPERSEDES'));
}

/**
 * Validate an optional content-discovery URI list against the fetch set,
 * returning a fresh array when every entry is well-formed or `undefined` when
 * none was supplied. The per-URI grammar is the SAME strict `isFetchSetUri`
 * the canonical record validator enforces, so a producer can never emit a
 * record a verifier would reject on its content URIs.
 */
export function validateFetchSetUris(uris: readonly string[] | undefined): string[] | undefined {
  if (uris === undefined) return undefined;
  for (const uri of uris) {
    if (!isFetchSetUri(uri)) {
      throw new PublishError('INVALID_URI', `${uri} is not a valid ar:// or ipfs:// fetch-set uri`);
    }
  }
  return [...uris];
}

/** The value of one hex digit, or `undefined` for any other character. */
function hexNibble(code: number): number | undefined {
  if (code >= 48 && code <= 57) return code - 48; // 0-9
  if (code >= 97 && code <= 102) return code - 97 + 10; // a-f
  if (code >= 65 && code <= 70) return code - 65 + 10; // A-F
  return undefined;
}

/**
 * Strict hex decode: an even length and every character in `[0-9a-fA-F]`
 * (mixed case accepted), rejecting whitespace, sign characters, and any other
 * byte. This is deliberately stricter than `parseInt`, which silently tolerates
 * `"4z"`, `" 4"`, `"+5"`, or `"-1"` and would decode corrupted digest / leaf
 * bytes that then get hashed, priced, and anchored on-chain. The accept/reject
 * set matches the Rust SDK's `hex::decode`, so the same input is honoured or
 * refused identically across implementations. `code` is the `PublishError`
 * code the caller's field maps to (leaves vs digest).
 */
function hexToBytes(hex: string, code: PublishError['code']): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new PublishError(code, `hex string has odd length: ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi === undefined || lo === undefined) {
      throw new PublishError(code, `invalid hex byte at offset ${i * 2}`);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

export function toBytes(content: Uint8Array | string): Uint8Array {
  if (typeof content === 'string') return new TextEncoder().encode(content);
  return content;
}

// Allocate a fresh Uint8Array (with a concrete ArrayBuffer backing, not
// ArrayBufferLike) so the result satisfies the strict `Uint8Array<ArrayBuffer>`
// generic that Zod infers for hash-digest schemas. @noble/hashes returns the
// generic `Uint8Array<ArrayBufferLike>` shape; an explicit clone collapses it
// to the strict variant without `as` casts.
function cloneToOwnedBuffer(src: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(src.length));
  out.set(src);
  return out;
}

export function hashContent(bytes: Uint8Array, alg: SupportedHashAlg): Uint8Array<ArrayBuffer> {
  if (alg === 'sha2-256') return cloneToOwnedBuffer(sha256(bytes));
  if (alg === 'blake2b-256') return cloneToOwnedBuffer(blake2b256(bytes));
  throw new PublishError(
    'UNSUPPORTED_HASH_ALG',
    `hashAlg must be 'sha2-256' or 'blake2b-256', got '${alg as string}'`,
  );
}

export function assertSigner(signer: Signer): void {
  if (
    !(signer.signerPubkey instanceof Uint8Array) ||
    signer.signerPubkey.length !== ED25519_PUBLIC_KEY_LENGTH
  ) {
    throw new PublishError(
      'INVALID_SIGNER_PUBKEY',
      `signer.signerPubkey must be a Uint8Array(${ED25519_PUBLIC_KEY_LENGTH})`,
    );
  }
  if (typeof signer.sign !== 'function') {
    throw new PublishError('INVALID_SIGNER_PUBKEY', 'signer.sign must be a function');
  }
}

/**
 * Sign a record path-1 (in-memory Ed25519 / KMS / HSM) and return the final
 * canonical-CBOR bytes ready for /publish. The signature is embedded into the
 * record's `sigs[]` field; the record bytes are everything /publish receives.
 */
async function signAndEncodeRecord(record: PoeRecord, signer: Signer): Promise<Uint8Array> {
  const { sigStructureBytes } = prepareSigStructure({
    record,
    signerPubkey: signer.signerPubkey,
  });
  const signature = await signer.sign(sigStructureBytes);
  if (!(signature instanceof Uint8Array) || signature.length !== ED25519_SIGNATURE_LENGTH) {
    throw new PublishError(
      'INVALID_SIGNER_SIGNATURE',
      `signer.sign() must return a Uint8Array(${ED25519_SIGNATURE_LENGTH}); got length ${
        signature instanceof Uint8Array ? signature.length : 'non-Uint8Array'
      }`,
    );
  }
  const { sigEntry } = assembleCoseSign1({
    record,
    signerPubkey: signer.signerPubkey,
    signature,
  });
  const signed: PoeRecord = { ...record, sigs: [sigEntry] };
  return encodePoeRecord(signed);
}

export async function encodeRecord(
  record: PoeRecord,
  signer: Signer | undefined,
): Promise<Uint8Array> {
  if (signer === undefined) return encodePoeRecord(record);
  return signAndEncodeRecord(record, signer);
}

// =============================================================================
// Quote freshness and the price cap
// =============================================================================

/**
 * A worst-case-width stand-in for a not-yet-minted `ar://<tx>` URI, used in
 * pre-upload record-size estimates.
 */
export function arweaveUriPlaceholder(): string {
  return `ar://${'A'.repeat(ARWEAVE_TX_ID_CHARS)}`;
}

// The quote-expiry safety margin: a quote expiring within this window is
// refreshed rather than raced against the gateway's TTL check at consume time.
const QUOTE_EXPIRY_SKEW_MS = 30_000;

/**
 * Parse an RFC 3339 timestamp (date, time, optional fractional seconds, a
 * `Z` or `±HH:MM` offset) to epoch milliseconds. Returns `undefined` for
 * anything else — including a timestamp with no offset, which `Date.parse`
 * would otherwise read in the host's local zone and make the freshness
 * verdict machine-dependent.
 */
function rfc3339ToEpochMs(text: string): number | undefined {
  const match =
    /^(\d{4}-\d{2}-\d{2})[Tt ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)([Zz]|[+-]\d{2}:\d{2})$/.exec(
      text.trim(),
    );
  if (match === null) return undefined;
  const offset = match[3]!;
  const iso = `${match[1]}T${match[2]}${offset === 'z' ? 'Z' : offset}`;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? undefined : ms;
}

/**
 * Whether the price lock is still comfortably inside its TTL. An unparseable
 * `expires_at` reads as fresh: the client cannot assess it, a re-quote would
 * carry an equally unparseable one, and the gateway stays the authority at
 * consume time.
 */
export function quoteIsFresh(quote: QuoteResponse): boolean {
  const expires = rfc3339ToEpochMs(quote.expires_at);
  if (expires === undefined) return true;
  return Date.now() + QUOTE_EXPIRY_SKEW_MS < expires;
}

/**
 * Normalize a caller-supplied price cap to a non-negative bigint of USD
 * micro-cents. Strings must be plain decimal integers (money never rides a
 * float). Returns `undefined` when no cap was given.
 */
export function normalizeMaxUsdMicros(value: bigint | string | undefined): bigint | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'bigint') {
    if (value < 0n) {
      throw new PublishError('INVALID_MAX_USD', `maxUsdMicros must be non-negative, got ${value}`);
    }
    return value;
  }
  if (!/^\d+$/.test(value)) {
    throw new PublishError(
      'INVALID_MAX_USD',
      `maxUsdMicros must be a decimal micro-USD string, got ${JSON.stringify(value)}`,
    );
  }
  return BigInt(value);
}

/**
 * Every number read from a quote is held against micro-USD: the caller's cap,
 * a price shown before, a charge. A quote in another currency has no such
 * number, however its amounts look.
 */
function assertInUsd(quote: QuoteResponse): void {
  if (quote.currency !== 'USD') {
    throw new PublishError(
      'INVALID_QUOTE_AMOUNT',
      `a quote in ${JSON.stringify(quote.currency)} is not a price in USD`,
    );
  }
}

/**
 * A quote's price as an integer. Money is a run of decimal digits on the wire;
 * anything else (a sign, a fraction, an exponent) is not a price this client
 * compares.
 */
export function quotedUsdMicros(quote: QuoteResponse): bigint {
  assertInUsd(quote);
  if (!/^\d+$/.test(quote.amount)) {
    throw new PublishError(
      'INVALID_QUOTE_AMOUNT',
      `quote amount ${JSON.stringify(quote.amount)} is not a decimal micro-USD string`,
    );
  }
  return BigInt(quote.amount);
}

/**
 * The two things a quote is made of for a publish whose files are stored
 * first: the storage of the files, charged as each file arrives, and what the
 * publish itself charges (network and service). `undefined` when the quote
 * does not carry its parts as plain decimal integers.
 */
function quoteParts(
  quote: QuoteResponse,
): { readonly storage: bigint; readonly publish: bigint } | undefined {
  assertInUsd(quote);
  // The answer is read as it came: only the members asked for were checked.
  const breakdown = quote.breakdown as Partial<Record<string, unknown>> | null | undefined;
  if (typeof breakdown !== 'object' || breakdown === null) return undefined;
  const parts: bigint[] = [];
  for (const name of ['storage_usd_micros', 'network_usd_micros', 'service_usd_micros']) {
    const part = breakdown[name];
    if (typeof part !== 'string' || !/^\d+$/.test(part)) return undefined;
    parts.push(BigInt(part));
  }
  return { storage: parts[0]!, publish: parts[1]! + parts[2]! };
}

/** The charges the gateway named, added up. */
function namedCharges(charges: ReadonlyArray<number | undefined>): bigint {
  let named = 0n;
  for (const charge of charges) {
    if (charge === undefined) continue;
    // Anything else would lower the price, or make it something other than a
    // number of micro-USD.
    if (!isCharge(charge)) {
      throw new RangeError('a charge is a whole, non-negative number of micro-USD');
    }
    named += BigInt(charge);
  }
  return named;
}

/**
 * The price of a quote for files that are all stored: its total, or, when
 * that is more, what is already known to be spent with it. That is every
 * charge named for a file, plus the parts the publish charges.
 */
function quotePrice(quote: QuoteResponse, charges: ReadonlyArray<number | undefined>): bigint {
  const total = quotedUsdMicros(quote);
  const known = namedCharges(charges) + (quoteParts(quote)?.publish ?? 0n);
  return known > total ? known : total;
}

function refuseAbove(maxUsdMicros: bigint, price: bigint): void {
  if (price > maxUsdMicros) {
    throw new MaxUsdExceededError({ quotedUsdMicros: price.toString(), maxUsdMicros });
  }
}

/** A file of a publish whose files are stored one after the other. */
export interface FileToStore {
  /** The size of the file in bytes. */
  readonly bytes: number;
  /**
   * What the gateway charged for storing it, once it is stored and the answer
   * said so.
   */
  readonly chargedUsdMicros?: number | undefined;
}

/** What is known about a publish some of whose files are still to be stored. */
export interface StoringForPublish {
  /** A quote for the whole publish: all of its files and its record. */
  readonly quote: QuoteResponse;
  /** Every file of the publish, stored or not. */
  readonly files: ReadonlyArray<FileToStore>;
}

/**
 * What a publish comes to in total, in micro-USD, while its files are being
 * stored. For a caller who stores several files with `uploadResumable` and
 * publishes them in one record: hold this against the price you agreed to
 * before every upload, and `priceAfterStoring` before the publish. The sealed
 * helpers do both with their `maxUsdMicros`.
 *
 * It is what was charged so far, plus a forecast for the other files, plus
 * what the publish charges. The forecast for a file is its share, by size, of
 * the storage part of the quote. A file stored with no charge named, or with a
 * charge of zero, was stored before: its answer does not say what that cost,
 * so it counts with its forecast too. A quote that does not name its parts is
 * shared out as a whole, and the price is then never less than its total.
 *
 * Throws a `PublishError` (`INVALID_QUOTE_AMOUNT`) for a quote that is not in
 * USD or whose total is not a decimal number, and a `RangeError` for a size or
 * a charge that is not a whole, non-negative number.
 */
export function priceWhileStoring(storing: StoringForPublish): bigint {
  const { quote, files } = storing;
  const total = quotedUsdMicros(quote);
  const parts = quoteParts(quote);
  const charged = namedCharges(files.map((file) => file.chargedUsdMicros));
  let allBytes = 0n;
  let forecastBytes = 0n;
  for (const { bytes, chargedUsdMicros } of files) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new RangeError('the size of a file is a whole, non-negative number of bytes');
    }
    allBytes += BigInt(bytes);
    if (chargedUsdMicros === undefined || chargedUsdMicros === 0) forecastBytes += BigInt(bytes);
  }
  const { storage, publish } = parts ?? { storage: total, publish: 0n };
  // Rounded down: a forecast that is a fraction too high would refuse a
  // publish that costs exactly what was agreed to.
  const forecast = allBytes === 0n ? storage : (storage * forecastBytes) / allBytes;
  const price = charged + forecast + publish;
  return total > price && (parts === undefined || charged === 0n) ? total : price;
}

/** Refuse to go on when what a publish comes to exceeds the caller's cap. */
export function enforceMaxUsdMicros(
  maxUsdMicros: bigint | undefined,
  storing: StoringForPublish,
): void {
  if (maxUsdMicros !== undefined) refuseAbove(maxUsdMicros, priceWhileStoring(storing));
}

/**
 * What storing the files cost. A charge the gateway named for a file counts
 * as it is. A file without one, or with a charge of zero, was stored before:
 * the answer does not say what that cost, so the storage part of the quote
 * the uploads ran under stands in for the whole set unless the named charges
 * already exceed it. `undefined` when that part is needed and not known.
 */
function storageSpent(
  charges: ReadonlyArray<number | undefined>,
  uploadedUnder: QuoteResponse,
): bigint | undefined {
  const named = namedCharges(charges);
  if (charges.every((charge) => charge !== undefined && charge > 0)) return named;
  const quoted = quoteParts(uploadedUnder)?.storage;
  if (quoted === undefined) return undefined;
  return named > quoted ? named : quoted;
}

/** What is known about a publish whose files are stored. */
export interface StoredForPublish {
  /** The quote the uploads ran under. */
  readonly uploadedUnder: QuoteResponse;
  /** The quote the publish is about to consume; the same one while it is live. */
  readonly toConsume: QuoteResponse;
  /** What the gateway charged for each stored file, where it said. */
  readonly charges: ReadonlyArray<number | undefined>;
}

/**
 * What a publish costs in total, in micro-USD, once its files are stored. For
 * a caller who stores content with `uploadResumable` and publishes it in a
 * second call: hold this against the price you agreed to before you publish.
 * `publishMerkle` and the sealed helpers do so with their `maxUsdMicros`.
 *
 * The total of the quote about to be consumed is not the answer: storage was
 * charged when the bytes arrived, at the price of that moment, and the publish
 * charges only the network and service parts of its quote. So the price is what
 * storage was charged plus those two parts. Where one of them is not known,
 * the total of the quote stands in for the sum, and never less than what is
 * known.
 *
 * Throws a `PublishError` (`INVALID_QUOTE_AMOUNT`) for a quote that is not in
 * USD, or whose total is needed and is not a decimal number, and a
 * `RangeError` for a charge that is not a whole, non-negative number.
 */
export function priceAfterStoring(stored: StoredForPublish): bigint {
  const publish = quoteParts(stored.toConsume)?.publish;
  const storage =
    publish === undefined ? undefined : storageSpent(stored.charges, stored.uploadedUnder);
  return publish === undefined || storage === undefined
    ? quotePrice(stored.toConsume, stored.charges)
    : storage + publish;
}

/**
 * The quote to publish with, once the files are stored: the one the uploads
 * ran under while its price lock is still live, a new one for the same shape
 * when a slow upload outlived it. Either way the publish is held to the cap
 * first (`priceAfterStoring`): the price may have moved while
 * an upload ran, and the cap is a promise about what gets spent.
 */
export async function quoteToPublishWith(
  transport: GatewayTransport,
  stored: {
    readonly uploadedUnder: QuoteResponse;
    readonly input: QuoteInput;
    readonly maxUsdMicros: bigint | undefined;
    readonly charges: ReadonlyArray<number | undefined>;
  },
): Promise<QuoteResponse> {
  const toConsume = quoteIsFresh(stored.uploadedUnder)
    ? stored.uploadedUnder
    : await requestQuote(transport, stored.input);
  if (stored.maxUsdMicros !== undefined) {
    const { uploadedUnder, charges } = stored;
    refuseAbove(stored.maxUsdMicros, priceAfterStoring({ uploadedUnder, toConsume, charges }));
  }
  return toConsume;
}

/**
 * Hash-only PoE — anchor a single content blob's digest, optionally with
 * one path-1 signature. No Arweave, no /uploads.
 */
export async function publishContent(
  transport: GatewayTransport,
  input: PublishContentInput,
): Promise<PublishResponse> {
  if (input.signer !== undefined) assertSigner(input.signer);
  const uris = validateFetchSetUris(input.uris);
  const supersedes = resolveSupersedes(input.supersedes);
  const contentBytes = toBytes(input.content);
  // The primary `hashAlg` and any repeatable `hashAlgs` union into the item's
  // co-hash set (dedup, default `sha2-256`); a single algorithm yields
  // exactly one entry.
  const hashes: Record<string, Uint8Array<ArrayBuffer>> = {};
  for (const alg of resolveHashAlgs(input.hashAlg, input.hashAlgs)) {
    hashes[alg] = hashContent(contentBytes, alg);
  }

  const record: PoeRecord = {
    v: 1,
    items: [{ hashes, ...(uris !== undefined ? { uris } : {}) }],
    ...(supersedes !== undefined ? { supersedes } : {}),
  };
  const recordBytes = await encodeRecord(record, input.signer);
  return submitRecord(transport, {
    record: recordBytes,
    quoteId: input.quoteId,
    ...(input.idempotencyKey !== undefined ? { idempotencyKey: input.idempotencyKey } : {}),
  });
}

// `sha2-256` and `blake2b-256` both produce 32-byte digests. Kept as a
// per-alg map for forward-compat when wider hash registries land.
const DIGEST_BYTE_LENGTH: Record<SupportedHashAlg, number> = {
  'sha2-256': 32,
  'blake2b-256': 32,
};

/**
 * Hash-already-computed PoE — anchor a precomputed content digest (the user
 * already has it), optionally signed. The SDK does not re-hash; it
 * constructs a single-item record with the supplied digests in
 * `items[0].hashes`.
 */
export async function publishPrehashed(
  transport: GatewayTransport,
  input: PublishPrehashedInput,
): Promise<PublishResponse> {
  if (input.signer !== undefined) assertSigner(input.signer);
  const uris = validateFetchSetUris(input.uris);
  const supersedes = resolveSupersedes(input.supersedes);
  const entries = Object.entries(input.hashes) as Array<[SupportedHashAlg, string | undefined]>;
  const present = entries.filter(([, hex]) => typeof hex === 'string' && hex.length > 0) as Array<
    [SupportedHashAlg, string]
  >;
  if (present.length === 0) {
    throw new PublishError(
      'INVALID_DIGEST',
      'publishPrehashed requires at least one digest in `hashes`',
    );
  }
  const decoded: Record<string, Uint8Array<ArrayBuffer>> = {};
  for (const [alg, hex] of present) {
    if (!Object.hasOwn(DIGEST_BYTE_LENGTH, alg)) {
      throw new PublishError(
        'UNSUPPORTED_HASH_ALG',
        `unsupported hash algorithm '${alg as string}' (expected 'sha2-256' or 'blake2b-256')`,
      );
    }
    const bytes = hexToBytes(hex, 'INVALID_DIGEST');
    const expected = DIGEST_BYTE_LENGTH[alg];
    if (bytes.length !== expected) {
      throw new PublishError(
        'INVALID_DIGEST',
        `hashes[${alg}] must be a ${expected}-byte digest (got ${bytes.length} bytes)`,
      );
    }
    decoded[alg] = cloneToOwnedBuffer(bytes);
  }

  const record: PoeRecord = {
    v: 1,
    items: [{ hashes: decoded, ...(uris !== undefined ? { uris } : {}) }],
    ...(supersedes !== undefined ? { supersedes } : {}),
  };
  const recordBytes = await encodeRecord(record, input.signer);
  return submitRecord(transport, {
    record: recordBytes,
    quoteId: input.quoteId,
    ...(input.idempotencyKey !== undefined ? { idempotencyKey: input.idempotencyKey } : {}),
  });
}

/**
 * Merkle batch publish — N leaves under one transaction. The leaves-list
 * CBOR is uploaded to Arweave as a single blob; the on-chain record carries
 * `merkle[0] = { alg: 'rfc9162-sha256', root, leaf_count, uris: [ar://<tx>] }`.
 *
 * The helper owns the whole priced flow: it quotes internally from the
 * exact-width record-size estimate (the `ar://` URI exists only after the
 * upload, but an Arweave transaction id is fixed-width, so the estimate is
 * exact), enforces `maxUsdMicros`, uploads the canonical leaves-list,
 * refreshes the price lock when the upload outlived it, and publishes. The
 * response carries the exact published record bytes.
 *
 * Only `sha2-256` leaves are supported because `rfc9162-sha256` is the only
 * registered tree algorithm and its underlying hash is SHA-256 (32-byte
 * leaves).
 */
export async function publishMerkle(
  transport: GatewayTransport,
  input: PublishMerkleInput,
): Promise<PublishMerkleResponse> {
  if (input.signer !== undefined) assertSigner(input.signer);
  if (input.hashAlg !== undefined && input.hashAlg !== 'sha2-256') {
    throw new PublishError(
      'UNSUPPORTED_HASH_ALG',
      `publishMerkle only supports 'sha2-256' leaves; got '${input.hashAlg as string}'`,
    );
  }
  if (input.leaves.length < 1) {
    throw new PublishError('INVALID_LEAVES', 'publishMerkle requires at least one leaf hash');
  }
  const supersedes = resolveSupersedes(input.supersedes);
  const maxUsdMicros = normalizeMaxUsdMicros(input.maxUsdMicros);

  const leaves: Uint8Array[] = input.leaves.map((leaf, idx) => {
    const bytes = typeof leaf === 'string' ? hexToBytes(leaf, 'INVALID_LEAVES') : leaf;
    if (!(bytes instanceof Uint8Array) || bytes.length !== LEAF_DIGEST_LENGTH) {
      throw new PublishError(
        'INVALID_LEAVES',
        `leaves[${idx}] must be a ${LEAF_DIGEST_LENGTH}-byte sha2-256 digest`,
      );
    }
    return bytes;
  });

  const root = cloneToOwnedBuffer(merkleSha2256Root(leaves));
  const leavesListCbor = encodeLeavesList({
    leaves,
    root,
    ...(input.leafAlg !== undefined ? { leafAlg: input.leafAlg } : {}),
  });

  // The record side of the quote is the exact-width upper-bound estimate
  // with the fixed-width URI placeholder; the storage side is the exact
  // leaves-list byte count.
  const shape: RecordShape = {
    signed: input.signer !== undefined,
    supersedes: supersedes !== undefined,
    merkle: { alg: MERKLE_ALG_ID, uris: [arweaveUriPlaceholder()] },
  };
  const quoteInput: QuoteInput = {
    recordBytes: estimateRecordBytes(shape),
    recipientCount: 0,
    fileSizes: [leavesListCbor.length],
  };
  let quote = await requestQuote(transport, quoteInput);
  enforceMaxUsdMicros(maxUsdMicros, { quote, files: [{ bytes: leavesListCbor.length }] });

  // Upload the leaves-list to Arweave (as a chunked session when it is large).
  const { uri, chargedUsdMicros } = await uploadResumable(transport, {
    source: leavesListCbor,
    ...(input.chunkBytes !== undefined ? { chunkBytes: input.chunkBytes } : {}),
  });

  // A large upload can outlive the price lock; publish only against a live
  // one, and only when storage plus the publish stay under the cap.
  quote = await quoteToPublishWith(transport, {
    uploadedUnder: quote,
    input: quoteInput,
    maxUsdMicros,
    charges: [chargedUsdMicros],
  });

  // Build the on-chain record with the resulting `ar://` URI.
  const merkleEntry: MerkleCommit = {
    alg: MERKLE_ALG_ID,
    root,
    leaf_count: leaves.length,
    uris: [uri],
  };
  const record: PoeRecord = {
    v: 1,
    merkle: [merkleEntry],
    ...(supersedes !== undefined ? { supersedes } : {}),
  };
  const recordBytes = await encodeRecord(record, input.signer);
  const published = await submitRecord(transport, {
    record: recordBytes,
    quoteId: quote.quote_id,
  });

  return {
    id: published.id,
    tx_hash: published.tx_hash,
    status: published.status,
    root: bytesToHex(root),
    leaf_count: leaves.length,
    ar_uri: uri,
    recordBytes,
    balance_after_usd_micros: published.balance_after_usd_micros,
  };
}
