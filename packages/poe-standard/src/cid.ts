// The Label 309 CID profile: which CIDs an `ipfs://` URI may carry.
//
// The profile is closed, so a CID has exactly one of these forms:
//   - CIDv0: 46 characters of base58btc holding a sha2-256 multihash;
//   - CIDv1: a multibase prefix (b, B, f, F, z), then version 1, a multicodec
//     (raw, dag-pb, dag-cbor), and a multihash (sha2-256 or blake2b-256).
//
// Every encoding rule is held strictly: one case per multibase prefix, no
// padding, zero trailing bits, varints in their shortest form, and nothing after
// the digest. Two verifiers can then never disagree about the same URI, and one
// content address has one spelling per multibase.

/** A CID inside the Label 309 profile. */
export interface ParsedCid {
  readonly version: 0 | 1;
  /** Multicodec: 0x55 (raw), 0x70 (dag-pb), or 0x71 (dag-cbor). */
  readonly codec: number;
  /** Multihash function: 0x12 (sha2-256) or 0xb220 (blake2b-256). */
  readonly multihashCode: number;
  /** The 32-byte digest. */
  readonly digest: Uint8Array;
}

const DIGEST_LENGTH = 32;
const CODEC_DAG_PB = 0x70;
// Every codec of the profile is below 0x80, so its varint is the byte itself.
const CODECS: ReadonlySet<number> = new Set([0x55, CODEC_DAG_PB, 0x71]);

// Each multihash function with its varint code and length exactly as they stand
// before the digest.
const SHA2_256 = { code: 0x12, header: [0x12, DIGEST_LENGTH] } as const;
const BLAKE2B_256 = { code: 0xb220, header: [0xa0, 0xe4, 0x02, DIGEST_LENGTH] } as const;

const CIDV0_LENGTH = 46;
// base16 of the longest CIDv1, behind its prefix. Nothing longer is decoded.
const MAX_CID_LENGTH = 1 + 2 * (2 + BLAKE2B_256.header.length + DIGEST_LENGTH);

/** Decode a CID, or return `null` when it is outside the Label 309 profile. */
export function parseCid(cid: string): ParsedCid | null {
  if (cid.length > MAX_CID_LENGTH) return null;
  if (cid.startsWith('Qm')) {
    if (cid.length !== CIDV0_LENGTH) return null;
    const multihash = decodeBase58btc(cid);
    const digest = multihash === null ? null : digestAfter(multihash, SHA2_256.header);
    return digest === null
      ? null
      : { version: 0, codec: CODEC_DAG_PB, multihashCode: SHA2_256.code, digest };
  }
  const bytes = decodeMultibase(cid);
  if (bytes === null || bytes[0] !== 1) return null;
  const codec = bytes[1];
  if (codec === undefined || !CODECS.has(codec)) return null;
  for (const { code, header } of [SHA2_256, BLAKE2B_256]) {
    const digest = digestAfter(bytes.subarray(2), header);
    if (digest !== null) return { version: 1, codec, multihashCode: code, digest };
  }
  return null;
}

/** Whether a CID is inside the Label 309 profile. */
export function validateCidProfile(cid: string): boolean {
  return parseCid(cid) !== null;
}

function digestAfter(multihash: Uint8Array, header: readonly number[]): Uint8Array | null {
  if (multihash.length !== header.length + DIGEST_LENGTH) return null;
  return header.every((byte, i) => multihash[i] === byte) ? multihash.slice(header.length) : null;
}

// The body is read in the case its prefix names and never folded into it.
function decodeMultibase(cid: string): Uint8Array | null {
  const body = cid.slice(1);
  switch (cid[0]) {
    case 'b':
      return decodePowerOfTwo(body, 'abcdefghijklmnopqrstuvwxyz234567', 5);
    case 'B':
      return decodePowerOfTwo(body, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 5);
    case 'f':
      return decodePowerOfTwo(body, '0123456789abcdef', 4);
    case 'F':
      return decodePowerOfTwo(body, '0123456789ABCDEF', 4);
    case 'z':
      return decodeBase58btc(body);
    default:
      return null;
  }
}

function decodePowerOfTwo(body: string, alphabet: string, bitsPerChar: number): Uint8Array | null {
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of body) {
    const value = alphabet.indexOf(ch);
    if (value < 0) return null;
    buffer = ((buffer << bitsPerChar) | value) & 0xfff;
    bits += bitsPerChar;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  // A whole unused character, or a set bit after the last byte, is an encoding
  // no byte string produces.
  if (bits >= bitsPerChar || (buffer & ((1 << bits) - 1)) !== 0) return null;
  return Uint8Array.from(out);
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function decodeBase58btc(body: string): Uint8Array | null {
  const littleEndian: number[] = [];
  for (const ch of body) {
    let carry = BASE58_ALPHABET.indexOf(ch);
    if (carry < 0) return null;
    for (let i = 0; i < littleEndian.length; i++) {
      carry += littleEndian[i]! * 58;
      littleEndian[i] = carry & 0xff;
      carry >>= 8;
    }
    if (carry > 0) littleEndian.push(carry);
  }
  // Each leading '1' stands for a leading zero byte.
  for (const ch of body) {
    if (ch !== '1') break;
    littleEndian.push(0);
  }
  return Uint8Array.from(littleEndian.reverse());
}
