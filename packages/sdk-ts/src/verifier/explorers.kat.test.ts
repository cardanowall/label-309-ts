// Replays the shared explorer vectors: one verification run each, against a
// network that knows exactly the answers the vector lists.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import type { FetchOutbound } from '../fetch/transport';
import type { VerifyTxInput } from './types';
import { verifyTx } from './verify';

interface Vector {
  readonly name: string;
  readonly input: VerifyTxInput;
  readonly responses: ReadonlyArray<{
    readonly method: string;
    readonly url: string;
    readonly status: number;
    readonly json?: unknown;
    readonly text?: string;
  }>;
  readonly expected: {
    readonly verdict: string;
    readonly network: string;
    readonly issues: ReadonlyArray<string>;
    readonly confirmationDepth?: number;
    readonly block_time?: number;
    readonly block_slot?: number;
    readonly chainFactSources?: ReadonlyArray<unknown>;
    readonly requests: ReadonlyArray<string>;
  };
}

const { vectors } = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../tests/fixtures/verifier/explorers.json', import.meta.url)),
    'utf8',
  ),
) as { vectors: ReadonlyArray<Vector> };

describe('explorer vectors', () => {
  it.each(vectors.map((v) => [v.name, v] as const))('%s', async (_name, v) => {
    const requests: string[] = [];
    const unlisted: string[] = [];
    const transport: FetchOutbound = async (url, options) => {
      requests.push(url);
      const listed = v.responses.find((r) => r.url === url && r.method === options.method);
      if (listed === undefined) {
        unlisted.push(`${options.method} ${url}`);
        return { status: 500, body: new Uint8Array(0) };
      }
      const text = listed.json !== undefined ? JSON.stringify(listed.json) : (listed.text ?? '');
      return { status: listed.status, body: new TextEncoder().encode(text) };
    };

    const report = await verifyTx({ ...v.input, fetchOutbound: transport });

    expect(unlisted).toEqual([]);
    expect(requests).toEqual(v.expected.requests);
    expect({
      verdict: report.verdict,
      network: report.network,
      issues: report.issues.map((issue) => issue.code),
      confirmationDepth: report.confirmationDepth,
      block_time: report.block_time,
      block_slot: report.block_slot,
      chainFactSources: report.chainFactSources,
    }).toEqual({
      verdict: v.expected.verdict,
      network: v.expected.network,
      issues: v.expected.issues,
      confirmationDepth: v.expected.confirmationDepth,
      block_time: v.expected.block_time,
      block_slot: v.expected.block_slot,
      chainFactSources: v.expected.chainFactSources,
    });
  });
});
