// The shared vectors of the network layer: host canonicalisation, deny-list
// decisions and redirect targets.

import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { canonicalHost, matchesDenyList } from './deny-hosts';
import { redirectTarget } from './redirect';
import type { HttpPurpose } from './transport';

function vectors<T>(name: string): T {
  const dir = nodePath.dirname(fileURLToPath(import.meta.url));
  return JSON.parse(
    fs.readFileSync(nodePath.resolve(dir, '../../tests/fixtures/verifier', name), 'utf8'),
  ) as T;
}

const denyHosts = vectors<{
  canonical: Array<{ host: string; canonical: string }>;
  decisions: Array<{ name: string; denyHosts: string[]; url: string; denied: boolean }>;
}>('deny-hosts.json');

describe('canonical host', () => {
  it.each(denyHosts.canonical)('$host', ({ host, canonical }) => {
    expect(canonicalHost(host)).toBe(canonical);
  });
});

describe('deny-list decision', () => {
  it.each(denyHosts.decisions)('$name', (vector) => {
    expect(matchesDenyList(new URL(vector.url).hostname, vector.denyHosts)).toBe(vector.denied);
  });
});

const redirects = vectors<{
  vectors: Array<{
    name: string;
    purpose: HttpPurpose;
    denyHosts: string[];
    startUrl: string;
    fromUrl: string;
    location: string | null;
    next: string | null;
  }>;
}>('redirects.json');

describe('redirect target', () => {
  it.each(redirects.vectors)('$name', ({ name: _name, next, ...args }) => {
    expect(redirectTarget(args)).toBe(next);
  });
});
