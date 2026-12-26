// Resolving a transaction: an ordered chain of explorers (Koios-compatible
// endpoints, then Blockfrost when a project id is given), with the bytes of
// every answer bound to the requested hash before anything is read out of
// them.
//
// The raw transaction is fetched, never an explorer's JSON rendering of its
// metadata: a rendering loses the exact bytes a signature was made over.
//
// What the binding establishes is certain: these bytes are the transaction.
// What it cannot establish is stated by the explorer: that the transaction is
// in a block, at which height, slot and time. Those chain facts are checked
// for shape and against the transaction itself, and `minExplorers` lets a
// caller require that several explorers agree on them.
//
// When nobody serves, the outcome follows the strongest evidence seen:
//
//   * TX_INTEGRITY_MISMATCH: an explorer served bytes of another transaction;
//   * TX_NOT_FOUND: an explorer answered that it knows no such transaction;
//   * PROVIDER_UNAVAILABLE: no explorer gave a usable answer.
//
// One explorer's "not found" is not the chain's, so the others are still
// asked.

import { quoteForMessage } from '@cardanowall/poe-standard';

import { collectBody } from '../fetch/body';
import { deniedHostOf } from '../fetch/deny-hosts';
import {
  wrapFetchOutbound,
  type Egress,
  type EgressRequest,
  type HttpCallRecord,
} from '../fetch/egress';
import {
  isBodyTooLargeError,
  isDenyHostError,
  isOutboundTimeoutError,
  isRunLimitError,
} from '../fetch/errors';
import { EXPLORER_ANSWER_MAX_BYTES, type VerifyLimits } from '../fetch/limits';
import { defaultFetchOutbound, type FetchOutbound } from '../fetch/transport';
import type { TxComponents } from './cbor-walker';
import {
  MAX_BLOCK_TIME,
  checkCallback,
  checkDenyHosts,
  checkExplorers,
  checkLimits,
  checkSignal,
  checkTxHash,
  untilAborted,
  type Explorer,
  type ExplorerSettings,
} from './input';
import { bindTransaction } from './tx-binding';
import {
  isOnNetwork,
  networkOfTxBody,
  otherNetworkMessage,
  slotIsWithinValidityInterval,
} from './tx-body';
import type { CardanoNetwork, ExplorerChainFacts } from './types';

export interface ResolveCardanoTxInput {
  /** 64 hex characters, in either case. */
  readonly txHash: string;
  readonly cardanoNetwork?: CardanoNetwork;
  /** Koios-compatible base addresses, asked in order. Default: the public Koios endpoint of the network. */
  readonly cardanoGatewayChain?: ReadonlyArray<string>;
  /** Adds the Blockfrost endpoint of the network after the Koios chain. */
  readonly blockfrostProjectId?: string;
  /**
   * How many explorers must serve the transaction and agree on its block time
   * and slot. They are asked in order until that many agree. Default 1.
   */
  readonly minExplorers?: number;
  readonly limits?: VerifyLimits;
  readonly denyHosts?: ReadonlyArray<string>;
  readonly fetchOutbound?: FetchOutbound;
  readonly signal?: AbortSignal;
  /** Receives one row per network call, whatever the outcome. */
  readonly auditTrail?: HttpCallRecord[];
}

export interface ResolvedTx {
  /** Lower case. */
  readonly txHash: string;
  /**
   * The network the run asked about. A transaction whose own body names
   * another one is not resolved; a body that names none does not confirm it.
   */
  readonly network: CardanoNetwork;
  /** The raw transaction, bound to `txHash`. */
  readonly txCbor: Uint8Array;
  readonly components: TxComponents;
  /**
   * Depth in blocks, the smallest that the explorers which agree state: depth
   * 1 is the tip block.
   */
  readonly confirmationDepth: number;
  /** POSIX seconds UTC. */
  readonly blockTime: number;
  readonly blockSlot: number;
  /**
   * Every explorer that served the chain facts, in the order asked. One whose
   * block differs from `blockTime` and `blockSlot` was outvoted.
   */
  readonly sources: ReadonlyArray<ExplorerChainFacts>;
}

export type ResolveFailureCode =
  | 'TX_NOT_FOUND'
  | 'PROVIDER_UNAVAILABLE'
  | 'TX_INTEGRITY_MISMATCH'
  /** An explorer of the run is on the deny list. */
  | 'SERVICE_INDEPENDENCE_VIOLATION';

export type ResolveOutcome =
  | { readonly ok: true; readonly resolved: ResolvedTx }
  | { readonly ok: false; readonly code: ResolveFailureCode; readonly message: string };

/**
 * Fetch a transaction from the configured explorers, bind its bytes to the
 * hash, and read its chain facts. Throws `VerifierInputError` for an argument
 * it cannot work with; every other outcome is returned.
 */
export async function resolveCardanoTx(input: ResolveCardanoTxInput): Promise<ResolveOutcome> {
  const txHash = checkTxHash(input.txHash);
  const settings = checkExplorers(input);
  const denyHosts = checkDenyHosts(input.denyHosts);
  const signal = checkSignal(input.signal);
  const egress = wrapFetchOutbound(
    checkCallback('fetchOutbound', input.fetchOutbound) ?? defaultFetchOutbound,
    input.auditTrail ?? [],
    { denyHosts, limits: checkLimits(input.limits), ...(signal !== undefined ? { signal } : {}) },
  );
  return untilAborted(signal, () =>
    resolveThroughEgress({ txHash, settings, denyHosts, egress, signal }),
  );
}

type Attempt =
  | {
      readonly kind: 'served';
      readonly txCbor: Uint8Array;
      readonly components: TxComponents;
      readonly facts: ExplorerChainFacts;
    }
  | { readonly kind: 'not_found'; readonly detail: string }
  | { readonly kind: 'integrity_mismatch'; readonly detail: string }
  | { readonly kind: 'unusable'; readonly detail: string };

// An answer that is not complete and consistent. The explorer is passed over.
class Unusable extends Error {}

/**
 * The resolver on an egress the caller already holds, so that one run has one
 * clock and one audit trail. `denyHosts` is the list that egress enforces.
 */
export async function resolveThroughEgress(args: {
  readonly txHash: string;
  readonly settings: ExplorerSettings;
  readonly denyHosts: ReadonlyArray<string>;
  readonly egress: Egress;
  readonly signal: AbortSignal | undefined;
}): Promise<ResolveOutcome> {
  const { txHash, settings, egress } = args;
  const { cardanoNetwork, explorers, minExplorers } = settings;

  // A denied explorer ends the run wherever it stands in the chain: without
  // this pass it would do so only when no earlier explorer served. The call
  // is made so that the egress refuses and records it.
  let refusal: string | null = null;
  for (const explorer of explorers) {
    if (deniedHostOf(explorer.url, args.denyHosts) === null) continue;
    try {
      await firstRequest(explorer, txHash, egress);
    } catch (e) {
      if (!isDenyHostError(e)) throw e;
      refusal ??= e.message;
    }
  }
  if (refusal !== null) {
    return { ok: false, code: 'SERVICE_INDEPENDENCE_VIOLATION', message: refusal };
  }

  type Served = Extract<Attempt, { kind: 'served' }>;
  const served: Served[] = [];
  // Those that name the same block as the one that answered last.
  let agreeing: Served[] = [];
  let integrityMismatch: string | null = null;
  let notFound: string | null = null;
  const unusable: string[] = [];
  for (const explorer of explorers) {
    let attempt: Attempt;
    try {
      attempt = await askExplorer({ explorer, txHash, cardanoNetwork, egress });
    } catch (e) {
      // The caller gave up: that is not an answer of any kind.
      if (args.signal?.aborted === true) throw args.signal.reason;
      // The time of the run is up: no later explorer can answer either.
      if (isRunLimitError(e))
        return { ok: false, code: 'PROVIDER_UNAVAILABLE', message: e.message };
      // What a transport of the caller throws is text this verifier did not
      // write.
      const why =
        e instanceof Unusable || isOutboundTimeoutError(e) || isBodyTooLargeError(e)
          ? e.message
          : `the request failed: ${quoteForMessage(e instanceof Error ? e.message : String(e))}`;
      attempt = { kind: 'unusable', detail: `${explorer.url}: ${why}` };
    }
    if (attempt.kind === 'served') {
      served.push(attempt);
      agreeing = served.filter((other) => isSameBlock(other.facts, attempt.facts));
    } else if (attempt.kind === 'integrity_mismatch') integrityMismatch ??= attempt.detail;
    else if (attempt.kind === 'not_found') notFound ??= attempt.detail;
    else unusable.push(attempt.detail);
    if (agreeing.length === minExplorers) break;
  }

  const stated = served
    .map(({ facts }) => `${facts.url} (time ${facts.block_time}, slot ${facts.block_slot})`)
    .join(', ');
  if (served.length === 0) {
    if (integrityMismatch !== null) {
      return {
        ok: false,
        code: 'TX_INTEGRITY_MISMATCH',
        message: `no explorer served bytes that are transaction ${txHash}: ${integrityMismatch}`,
      };
    }
    if (notFound !== null) {
      return {
        ok: false,
        code: 'TX_NOT_FOUND',
        message: `no explorer knows transaction ${txHash}: ${notFound}`,
      };
    }
    return { ok: false, code: 'PROVIDER_UNAVAILABLE', message: unusable.join('; ') };
  }
  if (served.length < minExplorers) {
    const silent = [integrityMismatch, notFound, ...unusable].filter((d) => d !== null);
    return {
      ok: false,
      code: 'PROVIDER_UNAVAILABLE',
      message: `${minExplorers} explorers must serve the transaction, ${served.length} did: ${stated}; the others: ${silent.join('; ')}`,
    };
  }
  if (agreeing.length < minExplorers) {
    return {
      ok: false,
      code: 'PROVIDER_UNAVAILABLE',
      message: `the explorers disagree on the block of the transaction: ${stated}`,
    };
  }
  const first = agreeing[0]!;
  return {
    ok: true,
    resolved: {
      txHash,
      network: cardanoNetwork,
      txCbor: first.txCbor,
      components: first.components,
      confirmationDepth: Math.min(...agreeing.map(({ facts }) => facts.confirmationDepth)),
      blockTime: first.facts.block_time,
      blockSlot: first.facts.block_slot,
      sources: served.map(({ facts }) => facts),
    },
  };
}

function isSameBlock(a: ExplorerChainFacts, b: ExplorerChainFacts): boolean {
  return a.block_time === b.block_time && a.block_slot === b.block_slot;
}

// Whether an entry that names its transaction as `stated` is about another one
// than `id`. An entry that names none is taken as the answer to the question.
function isAboutAnother(stated: unknown, id: string): boolean {
  return stated !== undefined && stated !== null && stated !== id;
}

// What an explorer said about the block of the transaction, as it said it.
interface StatedFacts {
  readonly blockTime: unknown;
  readonly blockSlot: unknown;
  readonly blockHeight: unknown;
  readonly tipHeight: unknown;
}

const JSON_HEADERS = { 'content-type': 'application/json', accept: 'application/json' };

interface ExplorerAnswer {
  readonly status: number;
  readonly bytes: Uint8Array;
}

// One answer of an explorer, in memory. Its size is bounded before anything
// is parsed, and only an answer of 200 has a body this resolver reads.
function ask(
  egress: Egress,
  url: string,
  request: Omit<EgressRequest, 'purpose' | 'maxBytes'>,
): Promise<ExplorerAnswer> {
  return egress(
    url,
    { ...request, purpose: 'cardano', maxBytes: EXPLORER_ANSWER_MAX_BYTES },
    async (answer) => ({
      status: answer.status,
      bytes: answer.status === 200 ? await collectBody(answer.body) : new Uint8Array(0),
    }),
  );
}

function firstRequest(explorer: Explorer, txHash: string, egress: Egress): Promise<ExplorerAnswer> {
  return explorer.provider === 'koios'
    ? ask(egress, `${explorer.url}/tx_cbor`, {
        method: 'POST',
        headers: JSON_HEADERS,
        body: JSON.stringify({ _tx_hashes: [txHash] }),
      })
    : ask(egress, `${explorer.url}/txs/${encodeURIComponent(txHash)}/cbor`, {
        method: 'GET',
        headers: blockfrostHeaders(explorer),
      });
}

function blockfrostHeaders(explorer: Explorer): Record<string, string> {
  return { project_id: explorer.projectId ?? '', accept: 'application/json' };
}

async function askExplorer(args: {
  readonly explorer: Explorer;
  readonly txHash: string;
  readonly cardanoNetwork: CardanoNetwork;
  readonly egress: Egress;
}): Promise<Attempt> {
  const { explorer, txHash, cardanoNetwork, egress } = args;
  const at = (detail: string): string => `${explorer.url}: ${detail}`;

  // 1. The bytes.
  const cborAnswer = await firstRequest(explorer, txHash, egress);
  let cborHex: unknown;
  if (explorer.provider === 'koios') {
    const rows = jsonOf(cborAnswer, 'tx_cbor');
    if (!Array.isArray(rows)) throw new Unusable('tx_cbor did not answer with a list');
    if (rows.length === 0) {
      return { kind: 'not_found', detail: at('knows no such transaction') };
    }
    cborHex = objectOf(rows[0], 'tx_cbor')['cbor'];
  } else {
    if (cborAnswer.status === 404) {
      return { kind: 'not_found', detail: at('knows no such transaction') };
    }
    cborHex = objectOf(jsonOf(cborAnswer, 'the transaction bytes'), 'the transaction bytes')[
      'cbor'
    ];
  }
  const txCbor = bytesOfHex(cborHex);

  // 2. They are bound to the hash before anything else is asked or read.
  const bound = bindTransaction(txHash, txCbor);
  if (bound.kind === 'unreadable') throw new Unusable(bound.message);
  if (bound.kind === 'mismatch') return { kind: 'integrity_mismatch', detail: at(bound.message) };
  const { components } = bound;

  // 3. A transaction of another network is not the one this run looks for.
  const bodyNetwork = networkOfTxBody(components.txBody);
  if (bodyNetwork !== null && !isOnNetwork(bodyNetwork, cardanoNetwork)) {
    return { kind: 'not_found', detail: at(otherNetworkMessage(bodyNetwork, cardanoNetwork)) };
  }

  // 4. The chain facts. Every request is made before a value is judged. Depth
  // is counted from the two heights: a number of confirmations that an explorer
  // states itself is not read, because explorers do not count it alike.
  const stated =
    explorer.provider === 'koios'
      ? await koiosFacts(explorer, txHash, egress)
      : await blockfrostFacts(explorer, txHash, egress);

  const confirmationDepth =
    naturalNumber(stated.tipHeight, 'the tip height') -
    naturalNumber(stated.blockHeight, 'the block height') +
    1;
  if (confirmationDepth < 1) {
    throw new Unusable('the tip is reported below the block of the transaction');
  }
  const blockTime = naturalNumber(stated.blockTime, 'the block time');
  if (blockTime > MAX_BLOCK_TIME) throw new Unusable('the block time is past the year 9999');
  const blockSlot = naturalNumber(stated.blockSlot, 'the block slot');
  if (!slotIsWithinValidityInterval(components.txBody, blockSlot)) {
    throw new Unusable(
      `slot ${blockSlot} is outside the validity interval of the transaction itself`,
    );
  }

  return {
    kind: 'served',
    txCbor,
    components,
    facts: {
      source: 'explorer',
      provider: explorer.provider,
      url: explorer.url,
      confirmationDepth,
      block_time: blockTime,
      block_slot: blockSlot,
    },
  };
}

async function koiosFacts(
  explorer: Explorer,
  txHash: string,
  egress: Egress,
): Promise<StatedFacts> {
  const infoAnswer = await ask(egress, `${explorer.url}/tx_info`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ _tx_hashes: [txHash] }),
  });
  const rows = jsonOf(infoAnswer, 'tx_info');
  if (!Array.isArray(rows)) throw new Unusable('tx_info did not answer with a list');
  // The bytes are bound to the hash and these facts are not, so an entry that
  // names another transaction is not one of them.
  const info = rows
    .map((row) => objectOf(row, 'tx_info'))
    .find((row) => !isAboutAnother(row['tx_hash'], txHash));
  if (info === undefined) {
    throw new Unusable('tx_info has no entry for a transaction whose bytes were served');
  }
  const tipAnswer = await ask(egress, `${explorer.url}/tip`, {
    method: 'GET',
    headers: { accept: 'application/json' },
  });
  const tipRows = jsonOf(tipAnswer, 'tip');
  if (!Array.isArray(tipRows) || tipRows.length === 0) throw new Unusable('tip has no entry');
  return {
    blockTime: info['tx_timestamp'],
    blockSlot: info['absolute_slot'],
    blockHeight: info['block_height'],
    tipHeight: objectOf(tipRows[0], 'tip')['block_height'],
  };
}

async function blockfrostFacts(
  explorer: Explorer,
  txHash: string,
  egress: Egress,
): Promise<StatedFacts> {
  const headers = blockfrostHeaders(explorer);
  const txAnswer = await ask(egress, `${explorer.url}/txs/${encodeURIComponent(txHash)}`, {
    method: 'GET',
    headers,
  });
  const tx = objectOf(jsonOf(txAnswer, 'the transaction'), 'the transaction');
  if (isAboutAnother(tx['hash'], txHash)) throw new Unusable('it describes another transaction');
  const tipAnswer = await ask(egress, `${explorer.url}/blocks/latest`, {
    method: 'GET',
    headers,
  });
  const tip = objectOf(jsonOf(tipAnswer, 'the latest block'), 'the latest block');
  return {
    blockTime: tx['block_time'],
    blockSlot: tx['slot'],
    blockHeight: tx['block_height'],
    tipHeight: tip['height'],
  };
}

function jsonOf(answer: ExplorerAnswer, what: string): unknown {
  if (answer.status !== 200) throw new Unusable(`${what} answered HTTP ${answer.status}`);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(answer.bytes));
  } catch {
    throw new Unusable(`${what} did not answer with JSON`);
  }
}

function objectOf(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Unusable(`${what} did not answer with an object`);
  }
  return value as Record<string, unknown>;
}

// A JSON number with an integral value from 0 to 2^53 - 1. `1700000000.0` is
// one; a number written as text is not.
function naturalNumber(value: unknown, what: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Unusable(`${what} is not a whole number from 0 to 2^53 - 1`);
  }
  return value;
}

function bytesOfHex(value: unknown): Uint8Array {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(value)) {
    throw new Unusable('the transaction bytes are not hexadecimal text');
  }
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}
