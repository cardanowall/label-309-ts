// The record body a transaction carries: the label 309 value of its auxiliary
// data, put back together from its chunks.
//
// The transaction must already be bound to its hash: what is read here is then
// certain, and so is the absence of a label 309 value.

import { reassembleLabel309Value, type ValidationIssue } from '@cardanowall/poe-standard';

import { unwrapAuxiliaryData, type TxComponents } from './cbor-walker';

export type CarriedRecordBody =
  | { readonly kind: 'carried'; readonly body: Uint8Array }
  /** The transaction has no metadata under label 309. */
  | { readonly kind: 'absent' }
  /** The auxiliary data is not CBOR this verifier can walk. */
  | { readonly kind: 'malformed'; readonly message: string }
  /** The label 309 value is not the chunks of one record body. */
  | { readonly kind: 'unassembled'; readonly issue: ValidationIssue };

export function recordBodyCarriedBy(components: TxComponents): CarriedRecordBody {
  let label309: Uint8Array | null;
  try {
    label309 =
      components.auxiliaryData === null
        ? null
        : unwrapAuxiliaryData(components.auxiliaryData).label309;
  } catch (e) {
    return { kind: 'malformed', message: e instanceof Error ? e.message : String(e) };
  }
  if (label309 === null) return { kind: 'absent' };
  const reassembly = reassembleLabel309Value(label309);
  return reassembly.ok
    ? { kind: 'carried', body: reassembly.body }
    : { kind: 'unassembled', issue: reassembly.issue };
}
