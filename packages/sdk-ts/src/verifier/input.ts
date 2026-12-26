// Input validation: every argument of a run is checked once, before anything
// else happens.
//
// A value the verifier cannot work with is the caller's mistake, and it is
// reported as one: `VerifierInputError` is thrown before the first network
// call, so a bad credential or a mistyped address is never read as a
// statement about a record.

import { compareCt } from '@cardanowall/crypto-core/util';
import { quoteForMessage } from '@cardanowall/poe-standard';

import { canonicalHost } from '../fetch/deny-hosts';
import { LIMIT_NAMES, NULLABLE_LIMITS, type VerifyLimits } from '../fetch/limits';
import { defaultFetchOutbound, type FetchOutbound } from '../fetch/transport';
import { DEFAULT_PROFILE } from './profile';
import type { Gateways } from './sources';
import type {
  CardanoNetwork,
  DecryptionCredential,
  OnPlaintext,
  OnProgress,
  Profile,
} from './types';
import { PROFILE_RANK } from './types';

/** An argument of a run is not usable. `field` names it. */
export class VerifierInputError extends Error {
  readonly code = 'INVALID_INPUT';
  readonly field: string;
  constructor(field: string, message: string) {
    super(`${field} ${message}`);
    this.name = 'VerifierInputError';
    this.field = field;
  }
}

export const CONFIRMATION_DEPTH_THRESHOLD_DEFAULT = 15;

// Arweave has public gateways a verifier may ask by default. IPFS has none
// here on purpose: an IPFS gateway is not the producer's storage provider,
// and a silent default would tie the verifier to a host the record never
// named.
export const ARWEAVE_GATEWAY_DEFAULTS: ReadonlyArray<string> = [
  'https://turbo-gateway.com',
  'https://arweave.net',
  'https://permagate.io',
];

const KOIOS_URL: Readonly<Record<CardanoNetwork, string>> = {
  mainnet: 'https://api.koios.rest/api/v1',
  preprod: 'https://preprod.koios.rest/api/v1',
};
const BLOCKFROST_URL: Readonly<Record<CardanoNetwork, string>> = {
  mainnet: 'https://cardano-mainnet.blockfrost.io/api/v0',
  preprod: 'https://cardano-preprod.blockfrost.io/api/v0',
};

/** The latest second of the year 9999: no block time lies beyond it. */
export const MAX_BLOCK_TIME = 253_402_300_799;
const MAX_UINT32 = 0xffff_ffff;

function isIntegerIn(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

export function checkTxHash(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new VerifierInputError('txHash', 'must be 64 hexadecimal characters');
  }
  return value.toLowerCase();
}

function checkCardanoNetwork(value: unknown): CardanoNetwork {
  if (value === undefined) return 'mainnet';
  if (value !== 'mainnet' && value !== 'preprod') {
    throw new VerifierInputError('cardanoNetwork', 'must be "mainnet" or "preprod"');
  }
  return value;
}

function checkProfile(value: unknown): Profile {
  if (value === undefined) return DEFAULT_PROFILE;
  if (typeof value !== 'string' || !Object.prototype.hasOwnProperty.call(PROFILE_RANK, value)) {
    throw new VerifierInputError(
      'profile',
      'must be "core", "signed", "sealed" or "recipient-sealed"',
    );
  }
  return value as Profile;
}

export function checkThreshold(value: unknown): number {
  if (value === undefined) return CONFIRMATION_DEPTH_THRESHOLD_DEFAULT;
  if (!isIntegerIn(value, 0, MAX_UINT32)) {
    throw new VerifierInputError(
      'confirmationDepthThreshold',
      'must be an integer from 0 to 4294967295',
    );
  }
  return value;
}

export function checkLimits(value: unknown): VerifyLimits {
  if (value === undefined) return {};
  if (typeof value !== 'object' || value === null) {
    throw new VerifierInputError('limits', 'must be an object');
  }
  const limits = value as Record<string, unknown>;
  for (const name of LIMIT_NAMES) {
    const limit = limits[name];
    if (limit === undefined) continue;
    if (limit === null && NULLABLE_LIMITS.has(name)) continue;
    if (!isIntegerIn(limit, 1, Number.MAX_SAFE_INTEGER)) {
      throw new VerifierInputError(
        `limits.${name}`,
        NULLABLE_LIMITS.has(name)
          ? 'must be a positive integer, or null for no limit'
          : 'must be a positive integer',
      );
    }
  }
  return limits as VerifyLimits;
}

// A base address is where requests are built from: anything it carried beyond
// scheme, host, port and path would be sent along or silently dropped.
function checkBaseUrl(field: string, value: unknown): string {
  let url: URL | null = null;
  if (typeof value === 'string') {
    try {
      url = new URL(value);
    } catch {
      // Not an address: refused below.
    }
  }
  if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:')) {
    throw new VerifierInputError(field, 'must be an http or https address');
  }
  if (url.username !== '' || url.password !== '') {
    throw new VerifierInputError(field, 'must not carry credentials');
  }
  if ((value as string).includes('?') || (value as string).includes('#')) {
    throw new VerifierInputError(field, 'must not carry a query or a fragment');
  }
  return (value as string).replace(/\/+$/, '');
}

// What a base address reaches, whatever spelling it was written in: a scheme
// or a host in capitals and a port that is the default one change nothing. So do
// the `.` and `..` of a path, which are resolved here as they are in a request.
// The rest of the path is compared as it is, because a server may tell its
// spellings apart.
function reachedBy(base: string): string {
  const url = new URL(base);
  const port = url.port !== '' ? url.port : url.protocol === 'https:' ? '443' : '80';
  return `${url.protocol}//${canonicalHost(url.hostname)} ${port} ${url.pathname.replace(/\/+$/, '')}`;
}

/**
 * The base addresses of `value`, without trailing slashes, in order. Two
 * spellings of one address are one entry, the first of them.
 */
function checkBaseUrls(field: string, value: unknown): string[] {
  if (!Array.isArray(value)) throw new VerifierInputError(field, 'must be a list of addresses');
  const bases = new Map<string, string>();
  value.forEach((entry, index) => {
    const base = checkBaseUrl(`${field}[${index}]`, entry);
    const reached = reachedBy(base);
    if (!bases.has(reached)) bases.set(reached, base);
  });
  return [...bases.values()];
}

export interface GatewayInput {
  readonly arweaveGatewayChain?: unknown;
  readonly ipfsGatewayChain?: unknown;
}

/** The gateways content is fetched from. An empty Arweave chain means "the defaults", as an absent one does. */
export function checkGateways(input: GatewayInput): Gateways {
  const arweave =
    input.arweaveGatewayChain === undefined
      ? []
      : checkBaseUrls('arweaveGatewayChain', input.arweaveGatewayChain);
  return {
    arweave: arweave.length > 0 ? arweave : ARWEAVE_GATEWAY_DEFAULTS,
    ipfs:
      input.ipfsGatewayChain === undefined
        ? []
        : checkBaseUrls('ipfsGatewayChain', input.ipfsGatewayChain),
  };
}

export function checkDenyHosts(value: unknown): ReadonlyArray<string> {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
    throw new VerifierInputError('denyHosts', 'must be a list of host names');
  }
  return value as string[];
}

function checkBytes(field: string, value: unknown): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new VerifierInputError(field, 'must be bytes');
  return value;
}

// Bytes supplied by position: the keys are indexes into `items[]` / `merkle[]`.
function checkBytesByIndex(field: string, value: unknown): Map<number, Uint8Array> {
  const byIndex = new Map<number, Uint8Array>();
  if (value === undefined) return byIndex;
  if (typeof value !== 'object' || value === null) {
    throw new VerifierInputError(field, 'must map indexes to bytes');
  }
  for (const [key, bytes] of Object.entries(value)) {
    const index = /^(0|[1-9][0-9]*)$/.test(key) ? Number(key) : NaN;
    if (!Number.isSafeInteger(index)) {
      throw new VerifierInputError(
        field,
        `has the key ${quoteForMessage(key)}, which is not a non-negative integer`,
      );
    }
    byIndex.set(index, checkBytes(`${field}[${key}]`, bytes));
  }
  return byIndex;
}

// A callback of the caller: absent, or something that can be called. Found
// here, a wrong value is an error of the call and not one in the middle of a
// run.
export function checkCallback<F>(field: string, value: F | undefined): F | undefined {
  if (value !== undefined && typeof value !== 'function') {
    throw new VerifierInputError(field, 'must be a function');
  }
  return value;
}

// Told apart by what a run does with it, so that a signal of another realm
// or of a polyfill is taken as well.
export function checkSignal(value: unknown): AbortSignal | undefined {
  if (value === undefined) return undefined;
  const signal = value as Partial<AbortSignal> | null;
  if (
    typeof signal !== 'object' ||
    signal === null ||
    typeof signal.aborted !== 'boolean' ||
    typeof signal.throwIfAborted !== 'function' ||
    typeof signal.addEventListener !== 'function' ||
    typeof signal.removeEventListener !== 'function'
  ) {
    throw new VerifierInputError('signal', 'must be an AbortSignal');
  }
  return signal as AbortSignal;
}

/**
 * Runs a public operation that `signal` can end. A run the caller gave up on
 * has no outcome, however far it got, and it ends with the signal's reason,
 * also when a callback of the caller failed because of the same signal.
 */
export async function untilAborted<T>(
  signal: AbortSignal | undefined,
  run: () => Promise<T>,
): Promise<T> {
  try {
    signal?.throwIfAborted();
    return await run();
  } finally {
    signal?.throwIfAborted();
  }
}

interface Keyring {
  readonly recipientSecretKeys: ReadonlyArray<Uint8Array>;
  readonly passphrases: ReadonlyArray<string>;
}

// A credential listed twice is one credential: each is tried once.
function checkKeyring(value: unknown): Keyring {
  const recipientSecretKeys: Uint8Array[] = [];
  const passphrases: string[] = [];
  if (value === undefined) return { recipientSecretKeys, passphrases };
  if (!Array.isArray(value)) throw new VerifierInputError('decryption', 'must be a list');
  value.forEach((entry: unknown, index) => {
    const field = `decryption[${index}]`;
    const credential = (typeof entry === 'object' && entry !== null ? entry : {}) as Partial<
      Record<'recipientSecretKey' | 'passphrase', unknown>
    >;
    const given = [credential.recipientSecretKey, credential.passphrase].filter(
      (member) => member !== undefined,
    ).length;
    if (given !== 1) {
      throw new VerifierInputError(
        field,
        'must carry either recipientSecretKey or passphrase, and not both',
      );
    }
    if (credential.recipientSecretKey !== undefined) {
      const key = credential.recipientSecretKey;
      if (!(key instanceof Uint8Array) || key.length !== 32) {
        throw new VerifierInputError(`${field}.recipientSecretKey`, 'must be exactly 32 bytes');
      }
      if (!recipientSecretKeys.some((known) => compareCt(known, key))) {
        recipientSecretKeys.push(key);
      }
      return;
    }
    if (typeof credential.passphrase !== 'string') {
      throw new VerifierInputError(`${field}.passphrase`, 'must be text');
    }
    if (!passphrases.includes(credential.passphrase)) passphrases.push(credential.passphrase);
  });
  return { recipientSecretKeys, passphrases };
}

// -----------------------------------------------------------------------------
// Explorers
// -----------------------------------------------------------------------------

export interface Explorer {
  readonly provider: 'koios' | 'blockfrost';
  /** The base address, without a trailing slash. */
  readonly url: string;
  readonly projectId?: string;
}

export interface ExplorerInput {
  readonly cardanoNetwork?: unknown;
  readonly cardanoGatewayChain?: unknown;
  readonly blockfrostProjectId?: unknown;
  readonly minExplorers?: unknown;
}

export interface ExplorerSettings {
  readonly cardanoNetwork: CardanoNetwork;
  /** In the order they are asked: the Koios chain, then Blockfrost. */
  readonly explorers: ReadonlyArray<Explorer>;
  readonly minExplorers: number;
}

export function checkExplorers(input: ExplorerInput): ExplorerSettings {
  const cardanoNetwork = checkCardanoNetwork(input.cardanoNetwork);
  const explorers: Explorer[] = (
    input.cardanoGatewayChain === undefined
      ? [KOIOS_URL[cardanoNetwork]]
      : checkBaseUrls('cardanoGatewayChain', input.cardanoGatewayChain)
  ).map((url) => ({ provider: 'koios', url }));
  if (input.blockfrostProjectId !== undefined) {
    if (typeof input.blockfrostProjectId !== 'string' || input.blockfrostProjectId === '') {
      throw new VerifierInputError('blockfrostProjectId', 'must be a non-empty text');
    }
    explorers.push({
      provider: 'blockfrost',
      url: BLOCKFROST_URL[cardanoNetwork],
      projectId: input.blockfrostProjectId,
    });
  }
  if (explorers.length === 0) {
    throw new VerifierInputError(
      'cardanoGatewayChain',
      'is empty and no blockfrostProjectId is given: there is no explorer to ask',
    );
  }
  const minExplorers = input.minExplorers ?? 1;
  if (!isIntegerIn(minExplorers, 1, Number.MAX_SAFE_INTEGER)) {
    throw new VerifierInputError('minExplorers', 'must be a positive integer');
  }
  if (minExplorers > explorers.length) {
    throw new VerifierInputError(
      'minExplorers',
      `is ${minExplorers}, but only ${explorers.length} different explorers are configured`,
    );
  }
  return { cardanoNetwork, explorers, minExplorers };
}

// -----------------------------------------------------------------------------
// The settings of one run
// -----------------------------------------------------------------------------

/** What both entry points take, as the caller wrote it. */
export interface RunInput {
  readonly txHash?: unknown;
  readonly profile?: unknown;
  readonly cardanoNetwork?: unknown;
  readonly confirmationDepthThreshold?: unknown;
  readonly arweaveGatewayChain?: unknown;
  readonly ipfsGatewayChain?: unknown;
  readonly denyHosts?: unknown;
  readonly fetchContent?: unknown;
  readonly limits?: unknown;
  readonly signal?: unknown;
  readonly decryption?: unknown;
  readonly ciphertextBytes?: unknown;
  readonly merkleLeaves?: unknown;
  readonly onPlaintext?: OnPlaintext | undefined;
  readonly onProgress?: OnProgress | undefined;
  readonly fetchOutbound?: FetchOutbound | undefined;
}

/** The same, checked and with every default filled in. */
export interface RunSettings extends Keyring {
  /** Lower case. */
  readonly txHash: string;
  readonly profile: Profile;
  readonly cardanoNetwork: CardanoNetwork;
  readonly confirmationThreshold: number;
  readonly arweaveGateways: ReadonlyArray<string>;
  readonly ipfsGateways: ReadonlyArray<string>;
  readonly denyHosts: ReadonlyArray<string>;
  readonly fetchContent: boolean;
  readonly limits: VerifyLimits;
  readonly signal: AbortSignal | undefined;
  readonly ciphertextBytes: ReadonlyMap<number, Uint8Array>;
  readonly merkleLeaves: ReadonlyMap<number, Uint8Array>;
  readonly onPlaintext: OnPlaintext | undefined;
  readonly onProgress: OnProgress | undefined;
  readonly transport: FetchOutbound;
}

export function checkRunInput(input: RunInput): RunSettings {
  const gateways = checkGateways(input);
  if (input.fetchContent !== undefined && typeof input.fetchContent !== 'boolean') {
    throw new VerifierInputError('fetchContent', 'must be true or false');
  }
  return {
    txHash: checkTxHash(input.txHash),
    profile: checkProfile(input.profile),
    cardanoNetwork: checkCardanoNetwork(input.cardanoNetwork),
    confirmationThreshold: checkThreshold(input.confirmationDepthThreshold),
    arweaveGateways: gateways.arweave,
    ipfsGateways: gateways.ipfs,
    denyHosts: checkDenyHosts(input.denyHosts),
    fetchContent: input.fetchContent ?? true,
    limits: checkLimits(input.limits),
    signal: checkSignal(input.signal),
    ...checkKeyring(input.decryption as ReadonlyArray<DecryptionCredential> | undefined),
    ciphertextBytes: checkBytesByIndex('ciphertextBytes', input.ciphertextBytes),
    merkleLeaves: checkBytesByIndex('merkleLeaves', input.merkleLeaves),
    onPlaintext: checkCallback('onPlaintext', input.onPlaintext),
    onProgress: checkCallback('onProgress', input.onProgress),
    transport: checkCallback('fetchOutbound', input.fetchOutbound) ?? defaultFetchOutbound,
  };
}

// -----------------------------------------------------------------------------
// Chain facts stated by the caller
// -----------------------------------------------------------------------------

export interface CallerChainFactsInput {
  readonly metadataCbor?: unknown;
  readonly confirmationDepth?: unknown;
  readonly blockTime?: unknown;
  readonly blockSlot?: unknown;
  readonly txCbor?: unknown;
}

export interface CallerChainFactsSettings {
  readonly metadataCbor: Uint8Array;
  readonly confirmationDepth: number;
  readonly blockTime: number;
  readonly blockSlot: number | undefined;
  readonly txCbor: Uint8Array | undefined;
}

export function checkCallerChainFacts(input: CallerChainFactsInput): CallerChainFactsSettings {
  // A transaction in a block has depth = tip - block + 1, so at least 1.
  if (!isIntegerIn(input.confirmationDepth, 1, Number.MAX_SAFE_INTEGER)) {
    throw new VerifierInputError(
      'confirmationDepth',
      'must be an integer of at least 1: a transaction in the tip block has depth 1',
    );
  }
  if (!isIntegerIn(input.blockTime, 0, MAX_BLOCK_TIME)) {
    throw new VerifierInputError(
      'blockTime',
      `must be an integer from 0 to ${MAX_BLOCK_TIME} (POSIX seconds)`,
    );
  }
  if (input.blockSlot !== undefined && !isIntegerIn(input.blockSlot, 0, Number.MAX_SAFE_INTEGER)) {
    throw new VerifierInputError('blockSlot', 'must be an integer from 0 to 9007199254740991');
  }
  return {
    metadataCbor: checkBytes('metadataCbor', input.metadataCbor),
    confirmationDepth: input.confirmationDepth,
    blockTime: input.blockTime,
    blockSlot: input.blockSlot as number | undefined,
    txCbor: input.txCbor === undefined ? undefined : checkBytes('txCbor', input.txCbor),
  };
}
