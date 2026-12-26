// The size of a slots-path envelope as a record carries it: the length of the
// canonical CBOR encoding of the whole `enc` map, keys and length headers
// included. The structural validator measures the same bytes, so a record that
// one layer accepts is never too large for the other.
//
// The length is counted, never built: this runs on an envelope nobody has
// checked yet, and a hostile one must not make the reader allocate its size
// again before being refused.

import type { SealedEnvelope } from './wrap';

// A slot as it arrives, before its fields have been checked: the type of the
// envelope promises both fields of its KEM, the record it was read from may not
// have kept that promise.
export interface UncheckedSlot {
  readonly epk?: Uint8Array;
  readonly kem_ct?: Uint8Array;
  readonly wrap?: Uint8Array;
}

// A CBOR head: one byte, plus 1, 2, 4 or 8 bytes for an argument of 24 or more.
function headLength(argument: number): number {
  if (argument < 24) return 1;
  if (argument < 0x100) return 2;
  if (argument < 0x1_0000) return 3;
  if (argument < 0x1_0000_0000) return 5;
  return 9;
}

// A byte string, or a text string of ASCII characters, of `length` bytes.
function stringLength(length: number): number {
  return headLength(length) + length;
}

const text = (value: string): number => stringLength(value.length);

/**
 * Bytes of the canonical CBOR encoding of `envelope`. Each slot counts as the
 * two-entry map its KEM defines (`epk` or `kem_ct`, and `wrap`), with the byte
 * lengths the slot actually has; a field that is missing counts as empty.
 */
export function sealedEnvelopeEncodedLength(envelope: SealedEnvelope): number {
  const kemField = envelope.kem === 'x25519' ? 'epk' : 'kem_ct';
  let slots = headLength(envelope.slots.length);
  for (const slot of envelope.slots as ReadonlyArray<UncheckedSlot>) {
    slots +=
      1 +
      text(kemField) +
      stringLength(slot[kemField]?.length ?? 0) +
      text('wrap') +
      stringLength(slot.wrap?.length ?? 0);
  }
  return (
    1 +
    text('scheme') +
    headLength(envelope.scheme) +
    text('aead') +
    text(envelope.aead) +
    text('kem') +
    text(envelope.kem) +
    text('nonce') +
    stringLength(envelope.nonce.length) +
    text('slots') +
    slots +
    text('slots_mac') +
    stringLength(envelope.slots_mac.length)
  );
}
