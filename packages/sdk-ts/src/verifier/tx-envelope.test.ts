// Whole transactions in the encodings the ledger accepts outside the record:
// indefinite lengths, Plutus data nested past any call stack, 64-bit integers.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { blake2b256 } from '@cardanowall/crypto-core/hash';
import { getPublicKeyEd25519, signEd25519 } from '@cardanowall/crypto-core/sig';
import { reassembleLabel309Value } from '@cardanowall/poe-standard';
import { describe, expect, it } from 'vitest';

import { bytesToHex } from '../hex';
import { auxiliaryDataHashFromTxBody, sliceTxComponents, unwrapAuxiliaryData } from './cbor-walker';
import { decodeTxSummary, decodeTxWitnesses } from './tx-witnesses';

interface EnvelopeCorpus {
  vectors: Array<{
    name: string;
    transaction_cbor_hex: string;
    expected: {
      transaction_body_blake2b256: string;
      witness_set_blake2b256: string;
      auxiliary_data_blake2b256: string;
      // Decimal strings: a label may exceed 2^53 - 1.
      metadata_labels: string[];
      record_body_hex?: string;
      error_code?: string;
    };
  }>;
}

const hexToBytes = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));

const here = path.dirname(fileURLToPath(import.meta.url));
const corpus = JSON.parse(
  fs.readFileSync(
    path.resolve(here, '../../tests/fixtures/cardano/tx-envelope-encodings.json'),
    'utf8',
  ),
) as EnvelopeCorpus;

describe('transaction-envelope encodings', () => {
  for (const { name, transaction_cbor_hex, expected } of corpus.vectors) {
    it(name, () => {
      const { txBody, witnessSet, auxiliaryData } = sliceTxComponents(
        hexToBytes(transaction_cbor_hex),
      );
      expect(bytesToHex(blake2b256(txBody))).toBe(expected.transaction_body_blake2b256);
      expect(bytesToHex(blake2b256(witnessSet))).toBe(expected.witness_set_blake2b256);
      expect(bytesToHex(blake2b256(auxiliaryData!))).toBe(expected.auxiliary_data_blake2b256);
      expect(bytesToHex(auxiliaryDataHashFromTxBody(txBody)!)).toBe(
        expected.auxiliary_data_blake2b256,
      );

      const { label309, metadataLabels } = unwrapAuxiliaryData(auxiliaryData!);
      expect(metadataLabels.map(String)).toEqual(expected.metadata_labels);

      const reassembled = reassembleLabel309Value(label309!);
      if (reassembled.ok) {
        expect(bytesToHex(reassembled.body)).toBe(expected.record_body_hex);
      } else {
        expect(reassembled.issue.code).toBe(expected.error_code);
      }
    });
  }

  it('bytes after the transaction or the auxiliary data are refused', () => {
    const tx = hexToBytes(corpus.vectors[0]!.transaction_cbor_hex);
    const { auxiliaryData } = sliceTxComponents(tx);
    expect(() => sliceTxComponents(Uint8Array.of(...tx, 0x00))).toThrow(/MALFORMED_CBOR/);
    expect(() => unwrapAuxiliaryData(Uint8Array.of(...auxiliaryData!, 0x00))).toThrow(
      /MALFORMED_CBOR/,
    );
  });
});

/** `levels` copies of a one-item container head, closed over a zero. */
const nested = (head: number, levels: number): Uint8Array =>
  Uint8Array.from({ length: levels + 1 }, (_, i) => (i < levels ? head : 0));

describe('hostile nesting', () => {
  for (const head of [0x81, 0xa1, 0x9f, 0xbf, 0xc1]) {
    it(`a million levels of 0x${head.toString(16)} is MALFORMED_CBOR, not a stack overflow`, () => {
      const bytes = nested(head, 1_000_000);
      expect(() => unwrapAuxiliaryData(bytes)).toThrow(/MALFORMED_CBOR/);
      expect(() =>
        sliceTxComponents(Uint8Array.from([0x83, ...bytes.subarray(0, 100_000)])),
      ).toThrow(/MALFORMED_CBOR/);
    });
  }

  it('signers are reported beside deep Plutus data', () => {
    // {0: [], 1: [], 2: 0}
    const txBody = Uint8Array.of(0xa3, 0x00, 0x80, 0x01, 0x80, 0x02, 0x00);
    const seed = new Uint8Array(32).fill(7);
    const vkey = getPublicKeyEd25519({ seed });
    const signature = signEd25519({ message: blake2b256(txBody), seed });
    // {0: 258([[vkey, signature]]), 4: 258([<datum nested 2000 levels>, 0])}
    const setTag = [0xd9, 0x01, 0x02];
    const witnessSet = Uint8Array.from([
      ...[0xa2, 0x00, ...setTag, 0x81, 0x82, 0x58, 0x20, ...vkey, 0x58, 0x40, ...signature],
      ...[0x04, ...setTag, 0x82, ...nested(0x81, 2000), 0x00],
    ]);

    expect(decodeTxWitnesses(witnessSet, txBody)).toMatchObject([
      { vkey: bytesToHex(vkey), signature_valid: true },
    ]);
    expect(decodeTxSummary(txBody, witnessSet, 'mainnet').script_witness_count).toBe(2);
  });

  it('a field this report does not read cannot hide the ones it does', () => {
    // {2: 170000, 9: <2000 nested arrays>}
    const txBody = Uint8Array.from([
      ...[0xa2, 0x02, 0x1a, 0x00, 0x02, 0x98, 0x10],
      ...[0x09, ...nested(0x81, 2000)],
    ]);
    const seed = new Uint8Array(32).fill(7);
    const vkey = getPublicKeyEd25519({ seed });
    const signature = signEd25519({ message: blake2b256(txBody), seed });
    // {0: [<text of invalid UTF-8>, [vkey, signature]], 5: {[0, 0]: 0, [0, 1]: 0}},
    // the redeemers in their map form.
    const witnessSet = Uint8Array.from([
      ...[0xa2, 0x00, 0x82, 0x61, 0xff],
      ...[0x82, 0x58, 0x20, ...vkey, 0x58, 0x40, ...signature],
      ...[0x05, 0xa2, 0x82, 0x00, 0x00, 0x00, 0x82, 0x00, 0x01, 0x00],
    ]);

    expect(decodeTxWitnesses(witnessSet, txBody)).toMatchObject([
      { vkey: bytesToHex(vkey), signature_valid: true },
    ]);
    expect(decodeTxSummary(txBody, witnessSet, 'mainnet')).toMatchObject({
      fee_lovelace: '170000',
      script_witness_count: 2,
    });
  });
});

describe('what the report reads from a transaction', () => {
  // {0: [], 1: [], 2: 0}
  const TX_BODY = Uint8Array.of(0xa3, 0x00, 0x80, 0x01, 0x80, 0x02, 0x00);
  const EMPTY = Uint8Array.of(0xa0);
  const SET_TAG = [0xd9, 0x01, 0x02];

  it.each([
    ['nothing', []],
    ['a second item', [0xa0, 0x00]],
    ['a key without a value', [0xa1, 0x00]],
    ['an unfinished array', [0xa1, 0x00, 0x82, 0x00]],
  ])('a witness set holding %s is an error', (_name, bytes) => {
    const broken = Uint8Array.from(bytes);
    expect(() => decodeTxWitnesses(broken, TX_BODY)).toThrow(/MALFORMED_CBOR/);
    expect(() => decodeTxSummary(TX_BODY, broken, 'mainnet')).toThrow(/MALFORMED_CBOR/);
  });

  it('a transaction body with bytes after it is an error', () => {
    expect(() => decodeTxSummary(Uint8Array.of(...TX_BODY, 0x00), EMPTY, 'mainnet')).toThrow(
      /MALFORMED_CBOR/,
    );
  });

  it('only a set may carry the set tag', () => {
    // The outputs are a list, so a tagged one has no elements to count.
    const taggedOutputs = Uint8Array.from([
      ...[0xa3, 0x00, ...SET_TAG, 0x81, 0x00],
      ...[0x01, ...SET_TAG, 0x81, 0x00, 0x02, 0x00],
    ]);
    expect(decodeTxSummary(taggedOutputs, EMPTY, 'mainnet')).toMatchObject({
      input_count: 1,
      output_count: 0,
    });

    // The [vkey, signature] pair is a tuple, so a tagged one is no witness.
    const pair = [0x82, 0x58, 0x20, ...new Uint8Array(32), 0x58, 0x40, ...new Uint8Array(64)];
    const witnesses = (...items: number[]): number =>
      decodeTxWitnesses(Uint8Array.from([0xa1, 0x00, 0x81, ...items]), TX_BODY).length;
    expect(witnesses(...pair)).toBe(1);
    expect(witnesses(...SET_TAG, ...pair)).toBe(0);
  });

  it('only the redeemers are counted in map form', () => {
    const count = (key: number): number =>
      decodeTxSummary(TX_BODY, Uint8Array.of(0xa1, key, 0xa1, 0x00, 0x00), 'mainnet')
        .script_witness_count;
    expect(count(5)).toBe(1);
    expect(count(4)).toBe(0);
  });

  it('the redeemers are no set', () => {
    const count = (...tag: number[]): number =>
      decodeTxSummary(TX_BODY, Uint8Array.of(0xa1, 0x05, ...tag, 0x81, 0x00), 'mainnet')
        .script_witness_count;
    expect(count()).toBe(1);
    expect(count(...SET_TAG)).toBe(0);
  });

  it.each([
    [0, 0],
    [1, 1],
    [2, undefined],
  ])('network id %i is reported as %s', (id, reported) => {
    const body = Uint8Array.of(0xa4, ...TX_BODY.subarray(1), 0x0f, id);
    expect(decodeTxSummary(body, EMPTY, 'mainnet').network_id).toBe(reported);
  });
});
