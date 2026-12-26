// The value rules of certificate fields. The reader, the builder and the CBOR
// encoders all ask here, so a file the builder writes is a file the reader
// accepts, and no rule is spelled twice.

import { hexToBytes } from '@cardanowall/crypto-core/util';

/** The last second of the year 9999: past it the ISO rendering grows a digit. */
export const MAX_BLOCK_TIME = 253_402_300_799;

/** The on-chain `leaf_count` ceiling, and the largest tree the proof fold is exact for. */
export const MAX_TREE_SIZE = 0xffff_ffff;

const TRANSACTION_HASH = /^[0-9a-f]{64}$/;
const DIGEST_HEX = /^[0-9a-fA-F]{64}$/;

export function isBlockTime(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= MAX_BLOCK_TIME;
}

/** The largest block height, slot or number of confirmations: what a JSON number carries exactly. */
export const MAX_COUNT = Number.MAX_SAFE_INTEGER;

export function isCount(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= MAX_COUNT;
}

/** The one rendering of a block time a certificate may carry: `YYYY-MM-DDTHH:MM:SS.000Z`. */
export function blockTimeIso(blockTime: number): string {
  return new Date(blockTime * 1000).toISOString();
}

/** A Cardano transaction id as a certificate spells it: 64 lowercase hex characters. */
export function isTransactionHash(text: string): boolean {
  return TRANSACTION_HASH.test(text);
}

/**
 * The 32 bytes a `root`, `leaf` or `proof[]` text stands for, or `null` when it
 * is anything but 64 hex characters. Either letter case reads the same; white
 * space, a `0x` prefix and odd lengths do not read at all.
 */
export function digestFromHex(text: string): Uint8Array | null {
  return DIGEST_HEX.test(text) ? hexToBytes(text.toLowerCase()) : null;
}
