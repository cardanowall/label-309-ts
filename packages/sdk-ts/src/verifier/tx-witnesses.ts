// Transaction-level decode for the Label 309 verifier.
//
// This module surfaces the Cardano TRANSACTION that carried a PoE record: which
// wallet vkey(s) signed it, the fee, the outputs, and the co-published metadata
// labels. It answers "who authorised and paid for this anchoring" — distinct
// from the record-level COSE authorship signatures handled in `signatures.ts`.
//
// Unlike label-309 extraction, this decode is purely INFORMATIONAL: it is not
// fed back into the structural validator, so it is not subject to the
// canonical-CBOR byte-faithfulness concern that forces `cbor-walker` to slice
// rather than decode. It slices all the same: only the fields reported here are
// read, so nothing else a transaction holds, however deep or unusual, can hide
// them. The slices are byte-faithful —
// `decodeTxWitnesses` verifies each signature against `blake2b256(txBody)`,
// which only equals the on-chain transaction hash when the body bytes are
// exactly as produced.

import {
  assertSingleCborItem,
  cborItemSpans,
  cborMapEntries,
  cborStringPayload,
  readCborHead,
  type CborHead,
  type CborSpan,
} from '@cardanowall/crypto-core/cbor';
import { blake2b224, blake2b256 } from '@cardanowall/crypto-core/hash';
import { verifyEd25519 } from '@cardanowall/crypto-core/sig';

import { bytesToHex } from '../hex';
import { exactInteger } from './cbor-walker';
import type { VerifyTxOutput, VerifyTxSummary, VerifyTxWitness } from './types';

const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;

// Conway-era transaction body map keys (RFC-style integer keys).
const BODY_KEY_INPUTS = 0n;
const BODY_KEY_OUTPUTS = 1n;
const BODY_KEY_FEE = 2n;
const BODY_KEY_INVALID_HEREAFTER = 3n; // ttl
const BODY_KEY_INVALID_BEFORE = 8n; // validity_interval_start
const BODY_KEY_REQUIRED_SIGNERS = 14n;
const BODY_KEY_NETWORK_ID = 15n;

// Witness-set map keys. Key 0 is the vkey witness set; every other key
// (native scripts, bootstrap witnesses, Plutus v1/v2/v3) is counted as a
// "script/other" witness without being deep-decoded.
const WITNESS_KEY_VKEY = 0n;
const WITNESS_KEY_REDEEMERS = 5n;

// The CBOR tag that marks an array as a mathematical set.
const CARDANO_SET_TAG = 258n;

/** The values of a map's unsigned-integer keys. */
function uintKeyedFields(bytes: Uint8Array, head: CborHead): Map<bigint, CborSpan> {
  const fields = new Map<bigint, CborSpan>();
  for (const { key, value } of cborMapEntries(bytes, head)) {
    if (key.mt === 0) fields.set(key.argument, value);
  }
  return fields;
}

/** The witness set's fields; none when the bytes are not a CBOR map. */
function witnessSetFields(witnessSetBytes: Uint8Array): Map<bigint, CborSpan> {
  assertSingleCborItem(witnessSetBytes);
  const head = readCborHead(witnessSetBytes, 0);
  return head.mt === 5 ? uintKeyedFields(witnessSetBytes, head) : new Map();
}

/** The elements of the array in `span`, none for any other value. */
function arrayElements(bytes: Uint8Array, span: CborSpan | undefined): CborSpan[] {
  if (span === undefined) return [];
  const head = readCborHead(bytes, span.start);
  return head.mt === 4 ? cborItemSpans(bytes, head) : [];
}

/**
 * The elements of the set in `span`, none for any other value. Since Conway a set
 * may be a tagged array instead of a bare one; both carry the same elements.
 */
function setElements(bytes: Uint8Array, span: CborSpan | undefined): CborSpan[] {
  if (span === undefined) return [];
  const { mt, argument, payloadStart } = readCborHead(bytes, span.start);
  return arrayElements(
    bytes,
    mt === 6 && argument === CARDANO_SET_TAG ? { start: payloadStart, end: span.end } : span,
  );
}

/** The byte string in `span`, or `null` when another type is there. */
function byteString(bytes: Uint8Array, span: CborSpan | undefined): Uint8Array | null {
  if (span === undefined || readCborHead(bytes, span.start).mt !== 2) return null;
  return cborStringPayload(bytes, span.start);
}

/** The unsigned integer in `span`, or `null` when another type is there. */
function uint(bytes: Uint8Array, span: CborSpan | undefined): bigint | null {
  if (span === undefined) return null;
  const head = readCborHead(bytes, span.start);
  return head.mt === 0 ? head.argument : null;
}

/**
 * Decode the vkey witnesses of a transaction and verify each signature against
 * the transaction body.
 *
 * Each Cardano vkey witness is `[vkey(32B), signature(64B)]`; the signed
 * message is `blake2b256(txBody)` (the transaction hash). A witness whose
 * signature is malformed or does not verify is reported with
 * `signature_valid: false` rather than dropped — the caller surfaces it
 * informationally and never fails the record on it. A witness without a 32-byte
 * vkey names nobody and is left out. Throws `RangeError` when the witness set is
 * not one well-formed CBOR item.
 */
export function decodeTxWitnesses(
  witnessSetBytes: Uint8Array,
  txBodyBytes: Uint8Array,
): VerifyTxWitness[] {
  const vkeyWitnesses = witnessSetFields(witnessSetBytes).get(WITNESS_KEY_VKEY);
  const txHash = blake2b256(txBodyBytes);

  const out: VerifyTxWitness[] = [];
  for (const witness of setElements(witnessSetBytes, vkeyWitnesses)) {
    const pair = arrayElements(witnessSetBytes, witness);
    const vkey = byteString(witnessSetBytes, pair[0]);
    const signature = byteString(witnessSetBytes, pair[1]);
    if (
      vkey?.length !== ED25519_PUBLIC_KEY_LENGTH ||
      signature?.length !== ED25519_SIGNATURE_LENGTH
    ) {
      // A structurally malformed witness still describes an attempted
      // authorisation; surface what we can (when the vkey is a valid pubkey)
      // and mark the signature invalid.
      if (vkey?.length === ED25519_PUBLIC_KEY_LENGTH) {
        out.push({
          type: 'vkey',
          vkey: bytesToHex(vkey),
          key_hash: bytesToHex(blake2b224(vkey)),
          signature_valid: false,
        });
      }
      continue;
    }
    let signatureValid: boolean;
    try {
      signatureValid = verifyEd25519({ publicKey: vkey, message: txHash, signature });
    } catch {
      signatureValid = false;
    }
    out.push({
      type: 'vkey',
      vkey: bytesToHex(vkey),
      key_hash: bytesToHex(blake2b224(vkey)),
      signature_valid: signatureValid,
    });
  }
  return out;
}

/**
 * Count the witness-set entries that are NOT vkey witnesses (native scripts,
 * bootstrap witnesses, Plutus v1/v2/v3). These are summed as a single
 * "script/other" count without deep-decoding their contents.
 */
function countScriptWitnesses(witnessSetBytes: Uint8Array): number {
  let count = 0;
  for (const [key, value] of witnessSetFields(witnessSetBytes)) {
    if (key === WITNESS_KEY_VKEY) continue;
    count +=
      key === WITNESS_KEY_REDEEMERS
        ? countRedeemers(witnessSetBytes, value)
        : setElements(witnessSetBytes, value).length;
  }
  return count;
}

/** Redeemers are a map or a plain array, never a tagged set. */
function countRedeemers(witnessSetBytes: Uint8Array, span: CborSpan): number {
  const head = readCborHead(witnessSetBytes, span.start);
  return head.mt === 5
    ? cborMapEntries(witnessSetBytes, head).length
    : arrayElements(witnessSetBytes, span).length;
}

/**
 * Decode a transaction body into a JSON-safe summary: fee, input/output counts,
 * the output addresses + lovelace amounts, validity interval, required signer
 * key hashes, and network id.
 *
 * All lovelace amounts are serialised as DECIMAL STRINGS so they survive JSON
 * round-trips exactly (Cardano coin values can exceed `Number.MAX_SAFE_INTEGER`
 * and BigInt is not JSON-native). Coin math is performed with BigInt internally.
 */
export function decodeTxSummary(
  txBodyBytes: Uint8Array,
  witnessSetBytes: Uint8Array,
  network: 'mainnet' | 'preprod',
): VerifyTxSummary {
  assertSingleCborItem(txBodyBytes);
  const head = readCborHead(txBodyBytes, 0);
  if (head.mt !== 5) {
    throw new RangeError('MALFORMED_CBOR: tx body is not a CBOR map');
  }
  const body = uintKeyedFields(txBodyBytes, head);

  const outputs: VerifyTxOutput[] = [];
  let totalOutput = 0n;
  for (const output of arrayElements(txBodyBytes, body.get(BODY_KEY_OUTPUTS))) {
    const { addressBytes, lovelace } = readOutput(txBodyBytes, output);
    totalOutput += lovelace;
    outputs.push({
      address: encodeCardanoAddress(addressBytes, network),
      lovelace: lovelace.toString(),
    });
  }

  const requiredSigners = setElements(txBodyBytes, body.get(BODY_KEY_REQUIRED_SIGNERS))
    .map((signer) => byteString(txBodyBytes, signer))
    .filter((signer) => signer !== null)
    .map((signer) => bytesToHex(signer));

  const summary: {
    -readonly [K in keyof VerifyTxSummary]: VerifyTxSummary[K];
  } = {
    fee_lovelace: coin(txBodyBytes, body.get(BODY_KEY_FEE)).toString(),
    input_count: setElements(txBodyBytes, body.get(BODY_KEY_INPUTS)).length,
    output_count: outputs.length,
    outputs,
    total_output_lovelace: totalOutput.toString(),
    script_witness_count: countScriptWitnesses(witnessSetBytes),
  };

  const invalidBefore = uint(txBodyBytes, body.get(BODY_KEY_INVALID_BEFORE));
  if (invalidBefore !== null) summary.invalid_before = exactInteger(invalidBefore);

  const invalidHereafter = uint(txBodyBytes, body.get(BODY_KEY_INVALID_HEREAFTER));
  if (invalidHereafter !== null) summary.invalid_hereafter = exactInteger(invalidHereafter);

  if (requiredSigners.length > 0) summary.required_signer_key_hashes = requiredSigners;

  const networkId = uint(txBodyBytes, body.get(BODY_KEY_NETWORK_ID));
  // The network ids the ledger defines: testnet and mainnet.
  if (networkId === 0n || networkId === 1n) summary.network_id = Number(networkId);

  return summary;
}

// A transaction output is EITHER a legacy array `[address, amount]` OR a map
// `{0: address, 1: amount}` (post-Babbage). `amount` is either a bare coin
// (uint) or a `[coin, multiasset]` pair — only the coin (lovelace) component is
// summarised here.
function readOutput(
  bytes: Uint8Array,
  output: CborSpan,
): { addressBytes: Uint8Array; lovelace: bigint } {
  const head = readCborHead(bytes, output.start);
  let address: CborSpan | undefined;
  let amount: CborSpan | undefined;
  if (head.mt === 4) {
    [address, amount] = cborItemSpans(bytes, head);
  } else if (head.mt === 5) {
    const fields = uintKeyedFields(bytes, head);
    address = fields.get(0n);
    amount = fields.get(1n);
  } else {
    throw new RangeError('MALFORMED_CBOR: tx output is neither a CBOR array nor a CBOR map');
  }
  const addressBytes = byteString(bytes, address);
  if (addressBytes === null) {
    throw new RangeError('MALFORMED_CBOR: tx output address is not a byte string');
  }
  const [coinWithAssets] = arrayElements(bytes, amount);
  return { addressBytes, lovelace: coin(bytes, coinWithAssets ?? amount) };
}

function coin(bytes: Uint8Array, span: CborSpan | undefined): bigint {
  const value = uint(bytes, span);
  if (value === null) {
    throw new RangeError('MALFORMED_CBOR: expected a non-negative integer coin value');
  }
  return value;
}

// -----------------------------------------------------------------------------
// Cardano address bech32 encoding (BIP-173, the CIP-19 bech32 form).
// -----------------------------------------------------------------------------
//
// Implemented inline so the published SDK keeps a minimal, auditable dependency
// surface (the verifier's only third-party deps are the cryptographic core).
// The header byte's high nibble is the address type and its low nibble is the
// network id (0 = testnet, 1 = mainnet). Payment-address types 0–7 use the
// `addr` HRP; stake/reward types 14–15 use the `stake` HRP. The header's
// network nibble is authoritative for the `_test` suffix; the caller's
// `network` argument is the fallback when a header is ambiguous.

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function encodeCardanoAddress(addressBytes: Uint8Array, network: 'mainnet' | 'preprod'): string {
  if (addressBytes.length === 0) {
    throw new RangeError('MALFORMED_CBOR: empty address byte string');
  }
  const header = addressBytes[0]!;
  const addressType = header >> 4;
  const networkNibble = header & 0x0f;
  const isStake = addressType === 14 || addressType === 15;
  // The header's network nibble is authoritative. Fall back to the caller's
  // network only when the nibble is not the canonical 0 (testnet) / 1 (mainnet).
  const isTestnet =
    networkNibble === 0 ? true : networkNibble === 1 ? false : network === 'preprod';
  const base = isStake ? 'stake' : 'addr';
  const hrp = isTestnet ? `${base}_test` : base;
  return bech32Encode(hrp, addressBytes);
}

function bech32Polymod(values: number[]): number {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const value of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) chk ^= generators[i]!;
    }
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

// 8-bit → 5-bit regrouping with zero-padding of the final group (the encode
// direction always pads).
function bech32ToWords(data: Uint8Array): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << 5) - 1;
  for (const value of data) {
    acc = (acc << 8) | value;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & maxv);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & maxv);
  return out;
}

function bech32Encode(hrp: string, data: Uint8Array): string {
  const words = bech32ToWords(data);
  const polymodInput = bech32HrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0]);
  const polymod = bech32Polymod(polymodInput) ^ 1;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >> (5 * (5 - i))) & 31);
  let result = `${hrp}1`;
  for (const w of words.concat(checksum)) result += BECH32_CHARSET.charAt(w);
  return result;
}
