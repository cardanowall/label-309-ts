// Record signatures.
//
// A record carries its signatures in `sigs[]`, one detached COSE_Sign1 per
// entry, over the canonical record body without `sigs`. The signer's Ed25519
// key reaches the verifier on one of two paths, which exclude each other on
// the wire:
//
//   1. the protected header carries the 32-byte public key as `kid`;
//   2. the entry carries the wallet's public key as a `COSE_Key` beside the
//      signature (`cose_key`), and the protected header carries the wallet's
//      29-byte stake address under `"address"`. The address is recomputed
//      from the key and from the network of the containing transaction,
//      never from the network byte the record itself states.
//
// Each entry is judged in this order, and the first finding decides:
//
//   * a `cose_key` that holds private key material is a compromised key,
//     whatever algorithm the signature names (SIG_PRIVATE_KEY_LEAKED);
//   * an algorithm other than EdDSA (-8) or Ed25519 (-19) is not judged at
//     all: the entry is `unsupported`, and no key is looked for;
//   * the key must be found on one of the two paths (SIGNER_KEY_UNRESOLVED);
//   * the signature must verify, strictly (RFC 8032 section 5.1.7), over the
//     protected header bytes exactly as the producer wrote them;
//   * on path 2 the address must be the one the key gives.
//
// Signatures are optional. An entry this verifier cannot judge is reported
// once as SIGNATURE_UNSUPPORTED (info) and takes nothing from the record; an
// entry it can judge and finds wrong fails the record.

import {
  coseKeyHoldsPrivateMaterial,
  encodeSignedRecordBody,
  type PoeRecord,
  type SigEntry,
} from '@cardanowall/poe-standard';
import {
  coseSign1Label309Verify,
  decodeCoseSign1,
  parseCoseKeyEd25519,
  type CoseSign1Decoded,
} from '@cardanowall/crypto-core/cose';
import { blake2b224 } from '@cardanowall/crypto-core/hash';
import { compareCt } from '@cardanowall/crypto-core/util';

import { bytesToHex } from '../hex';
import type { IssueSink } from './issues';
import type { SignatureFailureReason, VerifyRecordSignature } from './types';

// The wallet path binds to stake (reward) addresses only: one header byte for
// the network (mainnet 0xe1, every test network 0xe0), then the Blake2b-224
// hash of the stake verification key.
const CARDANO_MAINNET_STAKE_NETWORK_BYTE = 0xe1;
const CARDANO_PREPROD_STAKE_NETWORK_BYTE = 0xe0;
const CARDANO_STAKE_ADDRESS_LENGTH = 29;
const ED25519_PUBLIC_KEY_LENGTH = 32;

export interface VerifyRecordSignaturesArgs {
  readonly record: PoeRecord;
  readonly cardanoNetwork: 'mainnet' | 'preprod';
  readonly issues: IssueSink;
}

export function verifyRecordSignatures(args: VerifyRecordSignaturesArgs): VerifyRecordSignature[] {
  const { record, issues } = args;
  // Judges nothing: the record was validated under this verifier's own options.
  const recordBodyCbor = encodeSignedRecordBody(record);
  return (record.sigs ?? []).map((entry, i) => {
    const result = verifyOneSig(i, entry, recordBodyCbor, args.cardanoNetwork);
    if (result.reason === 'SIG_PRIVATE_KEY_LEAKED') {
      // The structural validator reports the same fact at the same place.
      issues.addOnce(
        'SIG_PRIVATE_KEY_LEAKED',
        ['sigs', i, 'cose_key'],
        'the cose_key of the entry holds private key material: the key is compromised, and its signature proves nothing',
      );
    } else if (result.verdict === 'invalid' || result.verdict === 'unresolved') {
      issues.add(
        result.reason ?? 'SIGNATURE_INVALID',
        ['sigs', i],
        signatureFailureMessage(result),
      );
    } else if (result.verdict === 'unsupported') {
      // Once per entry: the structural validator says the same about an
      // algorithm outside the registry.
      issues.addOnce(
        'SIGNATURE_UNSUPPORTED',
        ['sigs', i],
        'the signature algorithm of the entry is not one this verifier checks; the entry is unsupported, not invalid',
      );
    }
    return result;
  });
}

function signatureFailureMessage(result: VerifyRecordSignature): string {
  switch (result.reason) {
    case 'MALFORMED_SIG_COSE_SIGN1':
      return 'the cose_sign1 of the entry is not a detached COSE_Sign1 that can be verified';
    case 'SIGNER_KEY_UNRESOLVED':
      return 'neither the protected kid nor a cose_key gives a 32-byte Ed25519 public key';
    case 'WALLET_ADDRESS_MISMATCH':
      return 'the address in the protected header is not the stake address of the key on this network';
    default:
      return 'the signature does not verify under the key of the entry';
  }
}

function verifyOneSig(
  index: number,
  entry: SigEntry,
  recordBodyCbor: Uint8Array,
  cardanoNetwork: 'mainnet' | 'preprod',
): VerifyRecordSignature {
  if (entry.cose_key !== undefined && coseKeyHoldsPrivateMaterial(entry.cose_key)) {
    return { index, verdict: 'invalid', reason: 'SIG_PRIVATE_KEY_LEAKED' };
  }

  const coseBytes = entry.cose_sign1;
  let cose: CoseSign1Decoded;
  try {
    cose = decodeCoseSign1(coseBytes);
  } catch {
    return { index, verdict: 'invalid', reason: 'MALFORMED_SIG_COSE_SIGN1' };
  }

  // An algorithm this verifier does not check says nothing about the entry,
  // and nothing about its key either: no key is looked for.
  const alg = cose.protectedHeader.get(1) as unknown;
  if (alg !== -8 && alg !== -19) {
    return { index, verdict: 'unsupported', reason: 'SIGNATURE_UNSUPPORTED' };
  }

  const resolved = resolveSignerKey(cose, entry);
  if (resolved.kind === 'unresolved') {
    return { index, verdict: 'unresolved', reason: 'SIGNER_KEY_UNRESOLVED' };
  }
  const { pub, signerType } = resolved;
  const signer = { index, signerType, signerPub: bytesToHex(pub) };

  const verifyResult = coseSign1Label309Verify({
    message: coseBytes,
    detachedRecordBodyCbor: recordBodyCbor,
    expectedSignerKey: pub,
  });
  if (!verifyResult.ok) {
    const reason = mapVerifyError(verifyResult.error.code);
    return {
      ...signer,
      verdict: reason === 'SIGNATURE_UNSUPPORTED' ? 'unsupported' : 'invalid',
      reason,
    };
  }

  // The signature alone proves that the key signed the record. That the key
  // belongs to the address the wallet states is a second claim.
  if (signerType === 'wallet-inline-key' && !checkWalletAddressBinding(cose, pub, cardanoNetwork)) {
    return { ...signer, verdict: 'invalid', reason: 'WALLET_ADDRESS_MISMATCH' };
  }
  return { ...signer, verdict: 'valid' };
}

interface ResolvedPathOne {
  readonly kind: 'in-signature-kid';
  readonly pub: Uint8Array;
  readonly signerType: 'in-signature-kid';
}
interface ResolvedPathTwo {
  readonly kind: 'wallet-inline-key';
  readonly pub: Uint8Array;
  readonly signerType: 'wallet-inline-key';
}
type ResolvedKey = ResolvedPathOne | ResolvedPathTwo | { readonly kind: 'unresolved' };

function resolveSignerKey(cose: CoseSign1Decoded, entry: SigEntry): ResolvedKey {
  // Path 1: the `kid` of the protected header is the 32-byte public key. A
  // `kid` in the unprotected header is never read: nothing signs it, so
  // anyone could have rewritten it.
  const protectedKid = cose.protectedHeader.get(4) as unknown;
  if (
    protectedKid instanceof Uint8Array &&
    protectedKid.length === ED25519_PUBLIC_KEY_LENGTH &&
    entry.cose_key === undefined
  ) {
    return {
      kind: 'in-signature-kid',
      pub: protectedKid,
      signerType: 'in-signature-kid',
    };
  }
  // Path 2: the entry carries the wallet's public key as a COSE_Key. The
  // parser refuses a key that names an algorithm other than EdDSA.
  if (entry.cose_key !== undefined) {
    const pub = parseCoseKeyEd25519(entry.cose_key);
    if (pub !== null && pub.length === ED25519_PUBLIC_KEY_LENGTH) {
      return { kind: 'wallet-inline-key', pub, signerType: 'wallet-inline-key' };
    }
  }
  return { kind: 'unresolved' };
}

function mapVerifyError(code: string): SignatureFailureReason {
  switch (code) {
    case 'MALFORMED_SIG_COSE':
    case 'MALFORMED_SIG_COSE_SIGN1':
      return 'MALFORMED_SIG_COSE_SIGN1';
    case 'UNSUPPORTED_SIG_ALG':
      return 'SIGNATURE_UNSUPPORTED';
    case 'KID_UNRESOLVED':
      return 'SIGNER_KEY_UNRESOLVED';
    case 'SIGNATURE_INVALID':
      return 'SIGNATURE_INVALID';
    default:
      return 'SIGNATURE_INVALID';
  }
}

// Whether the `address` of the protected header is the stake address the key
// gives on this network. Any other kind of address (base, enterprise,
// pointer) is not 29 bytes of this form and fails the comparison.
function checkWalletAddressBinding(
  cose: CoseSign1Decoded,
  pub: Uint8Array,
  cardanoNetwork: 'mainnet' | 'preprod',
): boolean {
  const networkByte =
    cardanoNetwork === 'preprod'
      ? CARDANO_PREPROD_STAKE_NETWORK_BYTE
      : CARDANO_MAINNET_STAKE_NETWORK_BYTE;
  const rawAddress = cose.protectedHeader.get('address') as unknown;
  if (!(rawAddress instanceof Uint8Array)) {
    // A wallet signature without an address claims nothing to bind.
    return false;
  }
  if (rawAddress.length !== CARDANO_STAKE_ADDRESS_LENGTH) return false;
  const stakeKeyHash = blake2b224(pub);
  const derived = new Uint8Array(CARDANO_STAKE_ADDRESS_LENGTH);
  derived[0] = networkByte;
  derived.set(stakeKeyHash, 1);
  return compareCt(derived, rawAddress);
}
