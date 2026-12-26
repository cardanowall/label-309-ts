// The portable form of a prepared passphrase seal
// (`prepared_passphrase_seal_json_v1`): what it round-trips, and what its
// parser refuses. A document that parses is one a retry can publish from
// without the passphrase, so the parser has to be as strict as the one for
// recipient seals: every rule is checked again on the way in, including by an
// author who recomputed the fingerprint after editing.

import { beforeAll, describe, expect, it } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';
import { PASSPHRASE_ARGON2_CEILING } from '@cardanowall/crypto-core/sealed-poe';
import { deriveX25519KeypairFromSeed } from '@cardanowall/crypto-core/seed-derive';

import { bytesToHex } from '../hex';
import {
  PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
  PreparedPassphraseSeal,
  PreparedSealJsonError,
  encodePassphraseSealedRecord,
  passphraseSealPrepareWithRng,
  preparedPassphraseSealFromJson,
  preparedPassphraseSealToJson,
  preparedSealFromJson,
  preparedSealToJson,
  sealPrepare,
  type DeterministicRng,
} from './sealed';

const PASSPHRASE = 'a passphrase that must stay out of the document';
const PLAINTEXT = 'the plaintext that must stay out of the document';

function counterRng(start: number): DeterministicRng {
  let state = start;
  return (out: Uint8Array) => {
    for (let i = 0; i < out.length; i++) {
      out[i] = state & 0xff;
      state = (state + 1) % 256;
    }
  };
}

function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

/** Compact JSON with keys sorted at every level: the canonical form, written independently. */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalize(entry)).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(',')}}`;
}

type Document = Record<string, unknown>;

function fingerprint(document: Document): string {
  const copy: Document = { ...document };
  delete copy['prepared_sha256'];
  return bytesToHex(sha256(new TextEncoder().encode(canonicalize(copy))));
}

let prepared: PreparedPassphraseSeal;
let canonical: string;

beforeAll(async () => {
  prepared = await passphraseSealPrepareWithRng(
    { items: [{ content: PLAINTEXT }], passphrase: PASSPHRASE },
    counterRng(7),
  );
  canonical = preparedPassphraseSealToJson(prepared);
});

/**
 * The canonical document with one edit applied and the fingerprint recomputed,
 * the way someone fixing up the checksum after a change would leave it.
 */
function edited(edit: (document: Document, item: Document) => void): string {
  const document = JSON.parse(canonical) as Document;
  edit(document, (document['items'] as Document[])[0]!);
  document['prepared_sha256'] = fingerprint(document);
  return canonicalize(document);
}

function envelopeOf(item: Document): Document {
  return item['envelope'] as Document;
}

function passphraseBlockOf(item: Document): Document {
  return envelopeOf(item)['passphrase'] as Document;
}

function codeOf(json: string): string {
  try {
    preparedPassphraseSealFromJson(json);
  } catch (error) {
    expect(error).toBeInstanceOf(PreparedSealJsonError);
    return (error as PreparedSealJsonError).code;
  }
  throw new Error('expected the document to be refused');
}

describe('prepared_passphrase_seal_json_v1', () => {
  it('round-trips to the same document, fingerprint and record', async () => {
    const restored = preparedPassphraseSealFromJson(canonical);

    expect(preparedPassphraseSealToJson(restored)).toBe(canonical);
    expect(restored.preparedSha256).toBe(prepared.preparedSha256);
    expect(restored.items.map((item) => item.itemId)).toEqual(
      prepared.items.map((item) => item.itemId),
    );
    const uris = [`ar://${'J'.repeat(43)}`];
    expect(bytesToHex(await encodePassphraseSealedRecord(restored, uris))).toBe(
      bytesToHex(await encodePassphraseSealedRecord(prepared, uris)),
    );
  });

  it('is the canonical form, and its fingerprint is the SHA-256 of that form without the fingerprint', () => {
    const document = JSON.parse(canonical) as Document;
    expect(canonicalize(document)).toBe(canonical);
    expect(document['version']).toBe(PREPARED_PASSPHRASE_SEAL_JSON_VERSION);
    expect(document['prepared_sha256']).toBe(fingerprint(document));
    expect(prepared.preparedSha256).toBe(fingerprint(document));
  });

  it('holds neither the passphrase nor the plaintext', () => {
    expect(canonical).not.toContain(PASSPHRASE);
    expect(canonical).not.toContain(PLAINTEXT);
    expect(canonical).not.toContain(base64url(new TextEncoder().encode(PASSPHRASE)));
    expect(canonical).not.toContain(base64url(new TextEncoder().encode(PLAINTEXT)));
  });

  it('refuses text that is not JSON, a foreign version and a changed fingerprint', () => {
    expect(codeOf('{nope')).toBe('PARSE');

    const document = JSON.parse(canonical) as Document;
    expect(
      codeOf(JSON.stringify({ ...document, version: 'prepared_passphrase_seal_json_v2' })),
    ).toBe('UNSUPPORTED_VERSION');

    const stored = document['prepared_sha256'] as string;
    const flipped = `${stored.startsWith('0') ? '1' : '0'}${stored.slice(1)}`;
    expect(codeOf(JSON.stringify({ ...document, prepared_sha256: flipped }))).toBe(
      'FINGERPRINT_MISMATCH',
    );
    const { prepared_sha256: _dropped, ...withoutFingerprint } = document;
    expect(codeOf(canonicalize(withoutFingerprint))).toBe('INVALID');
  });

  it('refuses a member it does not know, at every level', () => {
    const additions: Array<(document: Document, item: Document) => void> = [
      (document) => {
        document['kem'] = 'x25519';
      },
      (_document, item) => {
        item['note'] = 'x';
      },
      (_document, item) => {
        envelopeOf(item)['slots'] = [];
      },
      (_document, item) => {
        passphraseBlockOf(item)['hint'] = 'x';
      },
      (_document, item) => {
        (passphraseBlockOf(item)['params'] as Document)['v'] = 19;
      },
    ];
    for (const add of additions) expect(codeOf(edited(add))).toBe('PARSE');
  });

  it('does not read a recipient seal, and the recipient parser does not read this one', () => {
    const recipientSeal = sealPrepare({
      items: [{ content: 'x' }],
      recipients: [deriveX25519KeypairFromSeed(new Uint8Array(32).fill(1)).publicKey],
      kem: 'x25519',
    });
    expect(() => preparedPassphraseSealFromJson(preparedSealToJson(recipientSeal))).toThrow(
      PreparedSealJsonError,
    );
    expect(() => preparedSealFromJson(canonical)).toThrow(PreparedSealJsonError);
  });

  it('refuses cost parameters outside the sealing limits, even with a matching fingerprint', () => {
    const setParam = (name: string, value: number) => (_document: Document, item: Document) => {
      (passphraseBlockOf(item)['params'] as Document)[name] = value;
    };
    for (const edit of [
      setParam('m', 65535),
      setParam('t', 2),
      setParam('p', 0),
      setParam('m', PASSPHRASE_ARGON2_CEILING.m + 1),
      setParam('t', PASSPHRASE_ARGON2_CEILING.t + 1),
      setParam('p', PASSPHRASE_ARGON2_CEILING.p + 1),
    ]) {
      expect(codeOf(edited(edit))).toBe('INVALID');
    }
    // The floor and the ceiling themselves are accepted.
    for (const params of [{ m: 65536, p: 1, t: 3 }, PASSPHRASE_ARGON2_CEILING]) {
      const atBound = edited((_document, item) => {
        passphraseBlockOf(item)['params'] = { m: params.m, p: params.p, t: params.t };
      });
      expect(preparedPassphraseSealToJson(preparedPassphraseSealFromJson(atBound))).toBe(atBound);
    }
  });

  it('refuses another cipher, another key derivation, and components of the wrong length', () => {
    const edits: Array<(document: Document, item: Document) => void> = [
      (_document, item) => {
        envelopeOf(item)['aead'] = 'aes-256-gcm';
      },
      (_document, item) => {
        envelopeOf(item)['scheme'] = 2;
      },
      (_document, item) => {
        passphraseBlockOf(item)['alg'] = 'scrypt';
      },
      (_document, item) => {
        passphraseBlockOf(item)['salt'] = base64url(new Uint8Array(15));
      },
      (_document, item) => {
        passphraseBlockOf(item)['salt'] = base64url(new Uint8Array(17));
      },
      (_document, item) => {
        envelopeOf(item)['nonce'] = base64url(new Uint8Array(23));
      },
      (_document, item) => {
        item['hashes'] = { 'sha2-256': base64url(new Uint8Array(31)) };
      },
      (_document, item) => {
        item['hashes'] = {};
      },
      (document) => {
        document['items'] = [];
      },
    ];
    for (const edit of edits) expect(codeOf(edited(edit))).toBe('INVALID');
  });

  it('refuses a member of the wrong type', () => {
    const edits: Array<(document: Document, item: Document) => void> = [
      (_document, item) => {
        (passphraseBlockOf(item)['params'] as Document)['m'] = '65536';
      },
      (_document, item) => {
        (passphraseBlockOf(item)['params'] as Document)['t'] = 3.5;
      },
      (_document, item) => {
        envelopeOf(item)['nonce'] = 24;
      },
      (_document, item) => {
        envelopeOf(item)['scheme'] = '1';
      },
      (_document, item) => {
        envelopeOf(item)['passphrase'] = 'argon2id';
      },
      (_document, item) => {
        item['ciphertext'] = null;
      },
      (_document, item) => {
        item['hashes'] = ['sha2-256'];
      },
      (document) => {
        document['items'] = {};
      },
    ];
    for (const edit of edits) {
      expect(() => preparedPassphraseSealFromJson(edited(edit))).toThrow(PreparedSealJsonError);
    }
  });

  it('refuses bytes spelled in anything but unpadded, canonical base64url', () => {
    const salt = new Uint8Array(16).fill(0xfb);
    const canonicalSalt = base64url(salt);
    // 16 bytes leave four unused bits in the last character; `w` and `x`
    // decode to the same bytes, and only `w` is the canonical spelling.
    expect(canonicalSalt.endsWith('w')).toBe(true);
    const spellings = [
      `${canonicalSalt}==`,
      Buffer.from(salt).toString('base64'),
      `${canonicalSalt.slice(0, -1)}x`,
      ` ${canonicalSalt}`,
    ];
    for (const spelling of spellings) {
      const document = edited((_document, item) => {
        passphraseBlockOf(item)['salt'] = spelling;
      });
      expect(() => preparedPassphraseSealFromJson(document)).toThrow(PreparedSealJsonError);
    }
    // The canonical spelling of the same salt is a document like any other.
    const accepted = edited((_document, item) => {
      passphraseBlockOf(item)['salt'] = canonicalSalt;
    });
    expect(preparedPassphraseSealToJson(preparedPassphraseSealFromJson(accepted))).toBe(accepted);
  });

  it('refuses a ciphertext too short to hold a key commitment and one tag', () => {
    const withCiphertext = (length: number): string =>
      edited((_document, item) => {
        const ciphertext = new Uint8Array(length).fill(0x5a);
        item['ciphertext'] = base64url(ciphertext);
        // Keep the item id honest, so the length is the only thing wrong.
        item['item_id'] = bytesToHex(sha256(ciphertext));
      });
    expect(codeOf(withCiphertext(47))).toBe('INVALID');
    expect(codeOf(withCiphertext(0))).toBe('INVALID');
    // 32 bytes of commitment plus a 16-byte tag is the shortest real blob.
    expect(() => preparedPassphraseSealFromJson(withCiphertext(48))).not.toThrow();
  });

  it('refuses a swapped ciphertext whose item id was left alone', () => {
    const swapped = edited((_document, item) => {
      item['ciphertext'] = base64url(new Uint8Array(64).fill(0x11));
    });
    expect(codeOf(swapped)).toBe('INVALID');
  });

  it('accepts only the canonical text of a document', () => {
    const document = JSON.parse(canonical) as Document;
    // Same content, other spelling.
    expect(codeOf(JSON.stringify(document, null, 2))).toBe('INVALID');
    expect(codeOf(canonical.replace('"scheme":1', '"scheme":1.0'))).toBe('INVALID');
    expect(codeOf(canonical.replace('"scheme":1', '"scheme":1e0'))).toBe('INVALID');
    expect(codeOf(` ${canonical}`)).toBe('INVALID');
  });
});
