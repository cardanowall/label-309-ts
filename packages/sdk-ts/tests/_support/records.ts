// Records, the transactions that carry them, and a scripted network, for
// tests that drive the verifier through its public entry points.

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import { blake2b256, sha256 } from '@cardanowall/crypto-core/hash';
import {
  chunkRecordBody,
  encodePoeRecord,
  PoeRecordSchema,
  type PoeRecord,
} from '@cardanowall/poe-standard';

import type {
  FetchOutbound,
  FetchOutboundOptions,
  FetchOutboundResult,
} from '../../src/fetch/transport';

export const KOIOS = 'https://api.koios.rest/api/v1';
export const ARWEAVE = 'https://arweave.net';
export const IPFS = 'https://ipfs.example';
export const AR_TXID = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
export const AR_TXID_2 = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function seed(byte: number): Uint8Array {
  return new Uint8Array(32).fill(byte);
}

function base32(bytes: Uint8Array): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0;
  let acc = 0;
  let out = '';
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(acc >> bits) & 0x1f]!;
    }
  }
  if (bits > 0) out += alphabet[(acc << (5 - bits)) & 0x1f]!;
  return out;
}

/**
 * The raw-codec CIDv1 of `content`: an address a verifier can check bytes
 * against. Its multihash is SHA-256 unless BLAKE2b-256 is asked for.
 */
export function rawCid(content: Uint8Array, alg: 'sha2-256' | 'blake2b-256' = 'sha2-256'): string {
  const multihash =
    alg === 'sha2-256'
      ? [0x12, 0x20, ...sha256(content)]
      : [0xa0, 0xe4, 0x02, 0x20, ...blake2b256(content)];
  return `b${base32(Uint8Array.from([0x01, 0x55, ...multihash]))}`;
}

export interface Carried {
  readonly txHash: string;
  readonly txCbor: Uint8Array;
  readonly record: PoeRecord;
  readonly metadataCbor: Uint8Array;
}

/**
 * A transaction whose bytes satisfy the binding to its hash: the body commits
 * to the auxiliary data, and the hash is the Blake2b-256 of the body. With
 * `null` it carries another label and no label 309.
 */
export function txCarrying(
  recordBody: Uint8Array | null,
  options: { readonly networkId?: number } = {},
): { readonly txHash: string; readonly txCbor: Uint8Array } {
  const map = (entries: Array<[number | string, CanonicalCborValue]>): CanonicalCborValue =>
    new Map(entries) as unknown as CanonicalCborValue;
  const aux =
    recordBody !== null
      ? map([[309, chunkRecordBody(recordBody)]])
      : map([[674, map([['msg', ['hello']]])]]);
  const body = map([
    [0, [[new Uint8Array(32), 0]]],
    [1, []],
    [2, 170000],
    [7, blake2b256(encodeCanonicalCbor(aux))],
    ...(options.networkId !== undefined
      ? ([[15, options.networkId]] as Array<[number, CanonicalCborValue]>)
      : []),
  ]);
  const txCbor = encodeCanonicalCbor([body, map([]), true, aux]);
  return { txHash: hex(blake2b256(encodeCanonicalCbor(body))), txCbor };
}

/** A record with the given members, and the transaction that carries it. */
export function carry(
  members: Record<string, unknown>,
  options: { readonly networkId?: number } = {},
): Carried {
  const record = PoeRecordSchema.parse({ v: 1, ...members });
  const metadataCbor = encodePoeRecord(record);
  return { ...txCarrying(metadataCbor, options), record, metadataCbor };
}

export type Route = (
  url: string,
  options: FetchOutboundOptions,
) => FetchOutboundResult | Promise<FetchOutboundResult> | undefined;

export const answer = (bytes: Uint8Array, status = 200): FetchOutboundResult => ({
  status,
  body: bytes,
});
export const answerJson = (value: unknown, status = 200): FetchOutboundResult =>
  answer(utf8(JSON.stringify(value)), status);
export const answerStatus = (status: number): FetchOutboundResult =>
  answer(new Uint8Array(0), status);

/** Serve `bytes` at exactly `url`. */
export const at =
  (url: string, bytes: Uint8Array): Route =>
  (asked) =>
    asked === url ? answer(bytes) : undefined;

export interface ScriptedNetwork {
  readonly transport: FetchOutbound;
  /** Every address the verifier asked, in order. */
  readonly asked: string[];
}

/** A transport that answers from `routes`, first match first, and 500 otherwise. */
export function network(...routes: Route[]): ScriptedNetwork {
  const asked: string[] = [];
  return {
    asked,
    transport: async (url, options) => {
      asked.push(url);
      for (const route of routes) {
        const result = await route(url, options);
        if (result !== undefined) return result;
      }
      return answerStatus(500);
    },
  };
}

/** A Koios explorer at `base` that serves the transaction at the given depth. */
export function koios(
  tx: { readonly txHash: string; readonly txCbor: Uint8Array },
  confirmations = 50,
  base: string = KOIOS,
): Route {
  return (url) => {
    if (url === `${base}/tx_cbor`) {
      return answerJson([{ tx_hash: tx.txHash, cbor: hex(tx.txCbor) }]);
    }
    if (url === `${base}/tx_info`) {
      return answerJson([
        {
          tx_hash: tx.txHash,
          tx_timestamp: 1700000000,
          absolute_slot: 99,
          block_height: 1000,
        },
      ]);
    }
    if (url === `${base}/tip`) {
      return answerJson([{ block_height: 1000 + confirmations - 1 }]);
    }
    return undefined;
  };
}

/** Every order of `list`. */
export function permutations<T>(list: ReadonlyArray<T>): T[][] {
  if (list.length <= 1) return [[...list]];
  return list.flatMap((head, i) =>
    permutations([...list.slice(0, i), ...list.slice(i + 1)]).map((rest) => [head, ...rest]),
  );
}
