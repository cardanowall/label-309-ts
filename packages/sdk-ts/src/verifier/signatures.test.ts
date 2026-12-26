// Record signatures: the two paths a signer's key arrives on, and the order
// an entry is judged in (leaked private key, algorithm, key, signature,
// wallet address).

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import {
  buildSigStructure,
  coseSign1Label309Build,
  encodeCoseSign1,
  type CoseHeader,
} from '@cardanowall/crypto-core/cose';
import { blake2b224 } from '@cardanowall/crypto-core/hash';
import { getPublicKeyEd25519, signEd25519 } from '@cardanowall/crypto-core/sig';
import {
  encodeRecordBodyForSigning,
  PoeRecordSchema,
  type PoeRecord,
} from '@cardanowall/poe-standard';

import { IssueSink } from './issues';
import { verifyRecordSignatures } from './signatures';

const MAINNET_STAKE_NETWORK_BYTE = 0xe1;

function makeSeed(byte: number): Uint8Array {
  const out = new Uint8Array(32);
  out.fill(byte);
  return out;
}

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

function buildEd25519CoseKey(pub: Uint8Array): Uint8Array {
  // RFC 9053 §7.2 OKP / Ed25519 COSE_Key.
  return encodeCanonicalCbor(
    new Map<number, unknown>([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, pub],
    ]) as unknown as CanonicalCborValue,
  );
}

interface BuiltRecord {
  readonly record: PoeRecord;
  readonly pub: Uint8Array;
}

function buildPath1Record(opts: { seed?: Uint8Array; tamper?: boolean } = {}): BuiltRecord {
  const seed = opts.seed ?? makeSeed(11);
  const pub = getPublicKeyEd25519({ seed });
  const recordBase = PoeRecordSchema.parse({
    v: 1,
    items: [{ hashes: { 'sha2-256': new Uint8Array(32).fill(0x77) } }],
  });
  const bodyCbor = encodeRecordBodyForSigning(recordBase);
  const protectedHeader: CoseHeader = new Map<number, unknown>([
    [1, -8],
    [4, pub],
  ]);
  let cose = coseSign1Label309Build({
    protectedHeader,
    unprotectedHeader: new Map(),
    recordBodyCbor: bodyCbor,
    signerSecretKey: seed,
  });
  if (opts.tamper) {
    cose = new Uint8Array(cose);
    cose[cose.length - 30] = (cose[cose.length - 30]! + 1) & 0xff;
  }
  return {
    record: {
      ...recordBase,
      sigs: [{ cose_sign1: cose }],
    } as PoeRecord,
    pub,
  };
}

function buildPath2Record(
  opts: {
    seed?: Uint8Array;
    mainnetAddress?: boolean;
    badAddress?: boolean;
  } = {},
): BuiltRecord {
  const seed = opts.seed ?? makeSeed(20);
  const pub = getPublicKeyEd25519({ seed });
  const recordBase = PoeRecordSchema.parse({
    v: 1,
    items: [{ hashes: { 'sha2-256': new Uint8Array(32).fill(0x88) } }],
  });
  const bodyCbor = encodeRecordBodyForSigning(recordBase);
  const stakeKeyHash = blake2b224(pub);
  const address = new Uint8Array(29);
  if (opts.mainnetAddress !== false) {
    address[0] = MAINNET_STAKE_NETWORK_BYTE;
  } else {
    address[0] = 0x12; // bogus network byte
  }
  if (opts.badAddress) {
    // overwrite the stake-hash with garbage so the binding fails
    address.set(new Uint8Array(28).fill(0x55), 1);
  } else {
    address.set(stakeKeyHash, 1);
  }
  const protectedHeader: CoseHeader = new Map<number | string, unknown>([
    [1, -8],
    ['address', address],
  ]);
  const cose = coseSign1Label309Build({
    protectedHeader,
    unprotectedHeader: new Map(),
    recordBodyCbor: bodyCbor,
    signerSecretKey: seed,
  });
  const coseKey = buildEd25519CoseKey(pub);
  return {
    record: {
      ...recordBase,
      sigs: [{ cose_sign1: cose, cose_key: coseKey }],
    } as PoeRecord,
    pub,
  };
}

describe('verifyRecordSignatures — path 1 (in-signature kid)', () => {
  it('happy path: 32-byte protected kid → verdict valid', () => {
    const built = buildPath1Record();
    const out = verifyRecordSignatures({
      record: built.record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out).toEqual([
      {
        index: 0,
        verdict: 'valid',
        signerType: 'in-signature-kid',
        signerPub: bytesToHex(built.pub),
      },
    ]);
  });

  it('tampered signature byte → verdict invalid, reason SIGNATURE_INVALID', () => {
    const built = buildPath1Record({ tamper: true });
    const out = verifyRecordSignatures({
      record: built.record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out[0]!.verdict).toBe('invalid');
    expect(out[0]!.reason).toBe('SIGNATURE_INVALID');
  });

  it('attached payload → MALFORMED_SIG_COSE_SIGN1', () => {
    // Build a COSE_Sign1 with an ATTACHED (non-null) payload. Label 309 mandates
    // a detached payload, so the verifier must reject this as malformed.
    const seed = makeSeed(30);
    const pub = getPublicKeyEd25519({ seed });
    const recordBase = PoeRecordSchema.parse({
      v: 1,
      items: [{ hashes: { 'sha2-256': new Uint8Array(32) } }],
    });
    const bodyCbor = encodeRecordBodyForSigning(recordBase);
    const protectedHeader: CoseHeader = new Map<number, unknown>([
      [1, -8],
      [4, pub],
    ]);
    const protectedBytes = encodeCanonicalCbor(protectedHeader as CanonicalCborValue);
    const sigStructure = buildSigStructure({
      context: 'Signature1',
      bodyProtectedBytes: protectedBytes,
      externalAad: new Uint8Array(0),
      payload: bodyCbor,
    });
    const signature = signEd25519({ seed, message: sigStructure });
    const cose = encodeCoseSign1({
      protectedHeader,
      unprotectedHeader: new Map(),
      payload: bodyCbor, // attached (non-null) → Label 309-non-conformant
      signature,
    });
    const record = {
      ...recordBase,
      sigs: [{ cose_sign1: cose }],
    } as PoeRecord;
    const out = verifyRecordSignatures({
      record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out[0]!.verdict).toBe('invalid');
    expect(out[0]!.reason).toBe('MALFORMED_SIG_COSE_SIGN1');
  });
});

describe('verifyRecordSignatures — path 2 (wallet inline cose_key)', () => {
  it('correct address binding → verdict valid', () => {
    const built = buildPath2Record();
    const out = verifyRecordSignatures({
      record: built.record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out[0]!.verdict).toBe('valid');
    expect(out[0]!.signerType).toBe('wallet-inline-key');
    expect(out[0]!.signerPub).toBe(bytesToHex(built.pub));
  });

  it('mismatched address bytes → WALLET_ADDRESS_MISMATCH', () => {
    const built = buildPath2Record({ badAddress: true });
    const out = verifyRecordSignatures({
      record: built.record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out[0]!.verdict).toBe('invalid');
    expect(out[0]!.reason).toBe('WALLET_ADDRESS_MISMATCH');
  });

  it('wrong network header → WALLET_ADDRESS_MISMATCH', () => {
    const built = buildPath2Record({ mainnetAddress: false });
    const out = verifyRecordSignatures({
      record: built.record,
      cardanoNetwork: 'mainnet',
      issues: new IssueSink(),
    });
    expect(out[0]!.verdict).toBe('invalid');
    expect(out[0]!.reason).toBe('WALLET_ADDRESS_MISMATCH');
  });
});

// One wallet-path entry with the given algorithm and COSE_Key, judged.
function judge(options: { alg?: unknown; coseKey: Map<unknown, unknown> | null }) {
  const seed = makeSeed(20);
  const pub = getPublicKeyEd25519({ seed });
  const recordBase = PoeRecordSchema.parse({
    v: 1,
    items: [{ hashes: { 'sha2-256': new Uint8Array(32).fill(0x88) } }],
  });
  const address = Uint8Array.from([MAINNET_STAKE_NETWORK_BYTE, ...blake2b224(pub)]);
  const cose = coseSign1Label309Build({
    protectedHeader: new Map<number | string, unknown>([
      ...('alg' in options ? [] : ([[1, -8]] as Array<[number, unknown]>)),
      ...(options.alg !== undefined ? ([[1, options.alg]] as Array<[number, unknown]>) : []),
      ['address', address],
    ]),
    unprotectedHeader: new Map(),
    recordBodyCbor: encodeRecordBodyForSigning(recordBase),
    signerSecretKey: seed,
  });
  const issues = new IssueSink();
  const [result] = verifyRecordSignatures({
    record: {
      ...recordBase,
      sigs: [
        {
          cose_sign1: cose,
          ...(options.coseKey !== null
            ? { cose_key: encodeCanonicalCbor(options.coseKey as unknown as CanonicalCborValue) }
            : {}),
        },
      ],
    } as PoeRecord,
    cardanoNetwork: 'mainnet',
    issues,
  });
  return {
    pub,
    result: result!,
    issues: issues
      .sorted()
      .map((issue) => `${issue.code} ${issue.severity} ${issue.path.join('.')}`),
  };
}

const publicKeyOf = (pub: Uint8Array, more: Array<[unknown, unknown]> = []) =>
  new Map<unknown, unknown>([[1, 1], [-1, 6], [-2, pub], ...more]);
const PUB = getPublicKeyEd25519({ seed: makeSeed(20) });

describe('a cose_key that holds private key material', () => {
  it.each([
    ['the private scalar of an Ed25519 key', publicKeyOf(PUB, [[-4, new Uint8Array(32)]])],
    [
      'label -4 under a key type this verifier does not know',
      new Map([
        [1, 99],
        [-4, 1],
      ]),
    ],
    [
      'the private exponent of an RSA key',
      new Map<unknown, unknown>([
        [1, 3],
        [-1, 1],
        [-2, 1],
        [-3, 1],
      ]),
    ],
    [
      'a CRT value of an RSA key',
      new Map<unknown, unknown>([
        [1, 3],
        [-1, 1],
        [-2, 1],
        [-7, 1],
      ]),
    ],
    [
      'the other primes of an RSA key',
      new Map<unknown, unknown>([
        [1, 3],
        [-1, 1],
        [-2, 1],
        [-12, []],
      ]),
    ],
    [
      'one value of a further prime of an RSA key',
      new Map<unknown, unknown>([
        [1, 3],
        [-1, 1],
        [-2, 1],
        [-11, 1],
      ]),
    ],
    [
      'a symmetric key',
      new Map<unknown, unknown>([
        [1, 4],
        [-1, new Uint8Array(32)],
      ]),
    ],
    [
      'the private key of an algorithm key pair',
      new Map<unknown, unknown>([
        [1, 7],
        [-1, 1],
        [-2, 1],
      ]),
    ],
  ])('%s: the entry is invalid, whatever else it says', (_what, coseKey) => {
    for (const alg of [-8, -19, -7]) {
      const { result, issues } = judge({ alg, coseKey });
      expect(result).toEqual({ index: 0, verdict: 'invalid', reason: 'SIG_PRIVATE_KEY_LEAKED' });
      expect(issues).toEqual(['SIG_PRIVATE_KEY_LEAKED error sigs.0.cose_key']);
    }
  });

  it('the public members of a key are not taken for private ones', () => {
    // Labels -1 and -2 are the curve and the public key of an Ed25519 key,
    // and the modulus and public exponent of an RSA key.
    expect(judge({ coseKey: publicKeyOf(PUB) }).result.verdict).toBe('valid');
    const rsa = judge({
      alg: -257,
      coseKey: new Map<unknown, unknown>([
        [1, 3],
        [-1, 1],
        [-2, 1],
      ]),
    });
    expect(rsa.result).toEqual({
      index: 0,
      verdict: 'unsupported',
      reason: 'SIGNATURE_UNSUPPORTED',
    });
  });
});

describe('the algorithm of an entry is read before its key', () => {
  const noKey = new Map<unknown, unknown>([
    [1, 2],
    [-1, 1],
  ]);

  it.each([
    ['an algorithm outside the registry', { alg: -7 }],
    ['an algorithm given as text', { alg: 'ES256' }],
    ['an algorithm that is neither a number nor text', { alg: [1] }],
    ['no algorithm at all', { alg: undefined }],
  ])('%s: unsupported, and the key is not looked for', (_what, header) => {
    const { result, issues } = judge({ ...header, coseKey: noKey });
    expect(result).toEqual({ index: 0, verdict: 'unsupported', reason: 'SIGNATURE_UNSUPPORTED' });
    expect(issues).toEqual(['SIGNATURE_UNSUPPORTED info sigs.0']);
  });

  it('an algorithm this verifier checks needs a key', () => {
    const { result, issues } = judge({ alg: -8, coseKey: noKey });
    expect(result).toEqual({ index: 0, verdict: 'unresolved', reason: 'SIGNER_KEY_UNRESOLVED' });
    expect(issues).toEqual(['SIGNER_KEY_UNRESOLVED error sigs.0']);
  });

  it.each([-8, -19])('under alg %i, a key that names another algorithm is not used', (alg) => {
    const { result } = judge({ alg, coseKey: publicKeyOf(PUB, [[3, -19]]) });
    expect(result).toEqual({ index: 0, verdict: 'unresolved', reason: 'SIGNER_KEY_UNRESOLVED' });
  });

  it('Ed25519 named as -19 has its key resolved and is reported as unsupported', () => {
    const { result, pub } = judge({ alg: -19, coseKey: publicKeyOf(PUB, [[3, -8]]) });
    expect(result).toEqual({
      index: 0,
      verdict: 'unsupported',
      reason: 'SIGNATURE_UNSUPPORTED',
      signerType: 'wallet-inline-key',
      signerPub: bytesToHex(pub),
    });
  });
});
