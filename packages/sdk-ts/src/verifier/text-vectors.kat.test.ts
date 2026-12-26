// The shared vectors for the two text rules of the verifier: how an IPFS path
// is sent to a gateway, and how foreign text is quoted inside a message.

import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { ipfsRequestPath } from './ipfs-path';
import { quoteForMessage } from '@cardanowall/poe-standard';

function vectors<T>(name: string): T {
  const dir = nodePath.dirname(fileURLToPath(import.meta.url));
  return JSON.parse(
    fs.readFileSync(nodePath.resolve(dir, '../../tests/fixtures/verifier', name), 'utf8'),
  ) as T;
}

describe('ipfs request path', () => {
  const { vectors: paths } = vectors<{
    vectors: Array<{ name: string; path: string; requestPath: string | null }>;
  }>('ipfs-paths.json');
  it.each(paths)('$name', ({ path, requestPath }) => {
    expect(ipfsRequestPath(path)).toBe(requestPath);
  });
});

describe('quoting for a message', () => {
  const { vectors: quotes } = vectors<{ vectors: Array<{ text: string; quoted: string }> }>(
    'quote.json',
  );
  it.each(quotes.map((vector, index) => ({ index, ...vector })))(
    'vector $index',
    ({ text, quoted }) => {
      expect(quoteForMessage(text)).toBe(quoted);
    },
  );
});
