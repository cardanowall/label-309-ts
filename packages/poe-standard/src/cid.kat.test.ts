import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { parseCid, validateCidProfile } from './cid';
import { fetchSetUriRejection } from './validator';

interface CidCorpus {
  valid_cid_vectors: Array<{
    name: string;
    cid: string;
    version: number;
    codec: number;
    multihash_code: number;
    digest_hex: string;
  }>;
  invalid_cid_vectors: Array<{ name: string; cid: string }>;
  uri_vectors: Array<{ name: string; uri: string; valid: boolean }>;
}

const corpus = JSON.parse(
  fs.readFileSync(
    path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../crypto-core/tests/fixtures/uri/cid-profile.json',
    ),
    'utf8',
  ),
) as CidCorpus;

describe('CID profile vectors', () => {
  it.each(corpus.valid_cid_vectors)('parses $name', (v) => {
    const parsed = parseCid(v.cid);
    expect(parsed && { ...parsed, digest: Buffer.from(parsed.digest).toString('hex') }).toEqual({
      version: v.version,
      codec: v.codec,
      multihashCode: v.multihash_code,
      digest: v.digest_hex,
    });
  });

  it.each(corpus.invalid_cid_vectors)('refuses $name', (v) => {
    expect(parseCid(v.cid)).toBeNull();
    expect(validateCidProfile(v.cid)).toBe(false);
  });

  it.each(corpus.uri_vectors)('judges the URI $name', (v) => {
    expect(fetchSetUriRejection(v.uri) === null).toBe(v.valid);
  });
});
