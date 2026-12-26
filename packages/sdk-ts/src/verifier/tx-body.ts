// What a bound transaction body says about where and when it can be on chain.
//
// Once the body is bound to the requested hash, these fields are as certain
// as the hash itself, so they can contradict an explorer: a transaction of
// another network is not the one this run looks for, and a block slot outside
// the validity interval cannot be the slot of this transaction.

import {
  cborItemSpans,
  cborMapEntries,
  cborStringPayload,
  readCborHead,
  type CborHead,
  type CborSpan,
} from '@cardanowall/crypto-core/cbor';

import type { CardanoNetwork } from './types';

const BODY_KEY_OUTPUTS = 1n;
const BODY_KEY_INVALID_HEREAFTER = 3n;
const BODY_KEY_INVALID_BEFORE = 8n;
const BODY_KEY_NETWORK_ID = 15n;

const MAINNET_ID = 1n;

function uintKeyedFields(bytes: Uint8Array, head: CborHead): Map<bigint, CborSpan> {
  const fields = new Map<bigint, CborSpan>();
  for (const { key, value } of cborMapEntries(bytes, head)) {
    if (key.mt === 0) fields.set(key.argument, value);
  }
  return fields;
}

function bodyFields(txBody: Uint8Array): Map<bigint, CborSpan> {
  const head = readCborHead(txBody, 0);
  return head.mt === 5 ? uintKeyedFields(txBody, head) : new Map();
}

function uintAt(bytes: Uint8Array, span: CborSpan | undefined): bigint | null {
  if (span === undefined) return null;
  const head = readCborHead(bytes, span.start);
  return head.mt === 0 ? head.argument : null;
}

// The address of an output: element 0 of the legacy array form, key 0 of the
// map form. `null` for anything else.
function outputAddress(bytes: Uint8Array, output: CborSpan): Uint8Array | null {
  const head = readCborHead(bytes, output.start);
  let address: CborSpan | undefined;
  if (head.mt === 4) [address] = cborItemSpans(bytes, head);
  else if (head.mt === 5) address = uintKeyedFields(bytes, head).get(0n);
  if (address === undefined || readCborHead(bytes, address.start).mt !== 2) return null;
  return cborStringPayload(bytes, address.start);
}

/**
 * The network a transaction body belongs to: its `network_id` (key 15) when
 * it has one, else the network of its first output with a Shelley payment
 * address (header types 0 to 7). `null` when the body names no network: one
 * whose outputs are all Byron addresses proves nothing.
 *
 * A test network cannot be told from another test network.
 */
export function networkOfTxBody(txBody: Uint8Array): 'mainnet' | 'test' | null {
  try {
    const fields = bodyFields(txBody);
    const networkId = uintAt(txBody, fields.get(BODY_KEY_NETWORK_ID));
    if (networkId !== null) return networkId === MAINNET_ID ? 'mainnet' : 'test';

    const outputs = fields.get(BODY_KEY_OUTPUTS);
    if (outputs === undefined) return null;
    const head = readCborHead(txBody, outputs.start);
    if (head.mt !== 4) return null;
    for (const output of cborItemSpans(txBody, head)) {
      const address = outputAddress(txBody, output);
      if (address === null || address.length === 0) continue;
      const header = address[0]!;
      if (header >> 4 > 7) continue;
      return BigInt(header & 0x0f) === MAINNET_ID ? 'mainnet' : 'test';
    }
    return null;
  } catch {
    // A body this reader cannot walk names no network.
    return null;
  }
}

/** Whether a body of `bodyNetwork` can be a transaction of the network the run verifies. */
export function isOnNetwork(
  bodyNetwork: 'mainnet' | 'test' | null,
  cardanoNetwork: CardanoNetwork,
): boolean {
  return bodyNetwork === null || (bodyNetwork === 'mainnet') === (cardanoNetwork === 'mainnet');
}

export function otherNetworkMessage(
  bodyNetwork: 'mainnet' | 'test',
  cardanoNetwork: CardanoNetwork,
): string {
  return `the transaction belongs to ${bodyNetwork === 'mainnet' ? 'mainnet' : 'a test network'}, this run verifies cardano:${cardanoNetwork}`;
}

/**
 * Whether a block at `slot` can hold this transaction: not before `invalid
 * before` (key 8), and before `invalid hereafter` (key 3), each when present.
 */
export function slotIsWithinValidityInterval(txBody: Uint8Array, slot: number): boolean {
  let fields: Map<bigint, CborSpan>;
  try {
    fields = bodyFields(txBody);
  } catch {
    return true;
  }
  const invalidBefore = uintAt(txBody, fields.get(BODY_KEY_INVALID_BEFORE));
  const invalidHereafter = uintAt(txBody, fields.get(BODY_KEY_INVALID_HEREAFTER));
  const at = BigInt(slot);
  return (
    (invalidBefore === null || at >= invalidBefore) &&
    (invalidHereafter === null || at < invalidHereafter)
  );
}
