// The shared vectors of downloadContent: each is one call against a script of
// gateway answers, with the requests it must make and the way it must end.

import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { memoryTarget } from '../../tests/_support/download';
import { collectBody } from '../fetch/body';
import { parseContentRange, parseUnsatisfiedRange } from '../fetch/content-range';
import type { VerifyLimits } from '../fetch/limits';
import type { FetchOutbound } from '../fetch/transport';
import {
  downloadContent,
  type DownloadContentOptions,
  type DownloadProgress,
  type DownloadTarget,
} from './download';
import { VerifierInputError } from './input';

/** Bytes as the file writes them: text, or one text many times. */
type Part = string | { readonly repeat: string; readonly times: number };

interface Exchange {
  readonly url: string;
  readonly range?: string;
  readonly status: number | null;
  readonly contentRange?: string;
  readonly contentLength?: number;
  readonly location?: string;
  readonly body?: Part[];
  readonly breaksOff?: true;
  readonly cancel?: true;
}

interface Vector {
  readonly name: string;
  readonly input: {
    readonly uris: string[];
    readonly arweaveGatewayChain: string[];
    readonly ipfsGatewayChain?: string[];
    readonly denyHosts?: string[];
    readonly limits?: VerifyLimits;
    readonly expected:
      | { readonly hashes: Record<string, string> }
      | { readonly judge: { readonly accepts?: string; readonly fails?: true } };
    readonly target?: string;
    readonly resumeFrom?: number;
    readonly targetFailsAtWrite?: number;
    readonly cancelled?: true;
  };
  readonly exchanges: Exchange[];
  readonly ends: {
    readonly outcome?: string;
    readonly error?: 'input' | 'target' | 'judge' | 'cancel';
    readonly field?: string;
    readonly target: string | Part[];
    readonly progress: DownloadProgress[];
    readonly [field: string]: unknown;
  };
}

const file = JSON.parse(
  fs.readFileSync(
    nodePath.resolve(
      nodePath.dirname(fileURLToPath(import.meta.url)),
      '../../tests/fixtures/verifier/download.json',
    ),
    'utf8',
  ),
) as {
  contentRanges: Array<{ header: string; range: object | null }>;
  unsatisfiedRanges: Array<{ header: string; size: number | null }>;
  vectors: Vector[];
};

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const unhex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);
const bytesOf = (part: Part): Uint8Array =>
  utf8(typeof part === 'string' ? part : part.repeat.repeat(part.times));

describe('Content-Range of an answer to a range request', () => {
  it.each(file.contentRanges)('$header', ({ header, range }) => {
    expect(parseContentRange(header)).toEqual(range);
  });
  it.each(file.unsatisfiedRanges)('of a 416: $header', ({ header, size }) => {
    expect(parseUnsatisfiedRange(header)).toBe(size);
  });
});

describe('downloadContent', () => {
  it.each(file.vectors)('$name', async ({ input, exchanges, ends }) => {
    const cancel = new AbortController();
    const cancelled = new Error('the caller cancelled');
    const targetError = new Error('the target is full');
    const judgeError = new Error('the judge has no key');

    // The script: request number n gets answer number n, whatever it asks.
    // What it asked is compared with the script afterwards.
    const asked: Array<{ url: string; range?: string }> = [];
    const transport: FetchOutbound = async (url, opts) => {
      const exchange = exchanges[asked.length];
      const range = opts.headers?.['range'];
      asked.push({ url, ...(range !== undefined ? { range } : {}) });
      if (exchange === undefined) throw new Error('a request the script does not know');
      if (exchange.status === null) throw new Error('no connection');
      return {
        status: exchange.status,
        ...(exchange.location !== undefined ? { location: exchange.location } : {}),
        ...(exchange.contentRange !== undefined ? { contentRange: exchange.contentRange } : {}),
        ...(exchange.contentLength !== undefined ? { contentLength: exchange.contentLength } : {}),
        body: (async function* () {
          for (const piece of exchange.body ?? []) yield bytesOf(piece);
          if (exchange.breaksOff === true) throw new Error('the connection was lost');
          if (exchange.cancel === true) {
            cancel.abort(cancelled);
            throw cancelled;
          }
        })(),
      };
    };

    const memory = memoryTarget(utf8(input.target ?? ''));
    let writes = 0;
    const target: DownloadTarget = {
      ...memory,
      write(piece, position) {
        writes += 1;
        if (writes === input.targetFailsAtWrite) throw targetError;
        return memory.write(piece, position);
      },
    };

    const expected: DownloadContentOptions['expected'] =
      'hashes' in input.expected
        ? {
            hashes: Object.fromEntries(
              Object.entries(input.expected.hashes).map(([alg, digest]) => [alg, unhex(digest)]),
            ),
          }
        : {
            judge: async (content, length) => {
              const judge = (input.expected as { judge: { accepts?: string; fails?: true } }).judge;
              if (judge.fails === true) throw judgeError;
              const whole = await collectBody(content);
              expect(whole.byteLength).toBe(length);
              return text(whole) === judge.accepts;
            },
          };

    if (input.cancelled === true) cancel.abort(cancelled);
    const progress: DownloadProgress[] = [];
    const call = downloadContent({
      uris: input.uris,
      arweaveGatewayChain: input.arweaveGatewayChain,
      ...(input.ipfsGatewayChain !== undefined ? { ipfsGatewayChain: input.ipfsGatewayChain } : {}),
      ...(input.denyHosts !== undefined ? { denyHosts: input.denyHosts } : {}),
      ...(input.limits !== undefined ? { limits: input.limits } : {}),
      ...(input.resumeFrom !== undefined ? { resumeFrom: input.resumeFrom } : {}),
      expected,
      target,
      onProgress: (step) => progress.push(step),
      signal: cancel.signal,
      fetchOutbound: transport,
    });

    if (ends.error !== undefined) {
      const thrown: unknown = await call.then(
        (result) => expect.unreachable(`ended with ${result.outcome}`),
        (e: unknown) => e,
      );
      if (ends.error === 'input') {
        expect(thrown).toBeInstanceOf(VerifierInputError);
        expect((thrown as VerifierInputError).field).toBe(ends.field);
      } else {
        expect(thrown).toBe(
          { target: targetError, judge: judgeError, cancel: cancelled }[ends.error],
        );
      }
    } else {
      const { auditTrail, failures, ...result } = await call;
      const { target: _target, progress: _progress, ...outcome } = ends;
      expect({
        ...result,
        failures: failures.map(({ message: _message, ...failure }) => failure),
      }).toEqual(outcome);
      // Every request that was made has its row, in order. A gateway that was
      // refused before a request has one too.
      const requested = asked.map(({ url }) => url);
      expect(
        auditTrail
          .map((row) => row.url)
          .filter((url) => requested.includes(url))
          .slice(0, requested.length),
      ).toEqual(requested);
    }

    expect(asked).toEqual(
      exchanges.map(({ url, range }) => ({ url, ...(range !== undefined ? { range } : {}) })),
    );
    const held = typeof ends.target === 'string' ? ends.target : ends.target.map(bytesOf);
    if (typeof held === 'string') {
      expect(text(memory.bytes())).toBe(held);
    } else {
      // Too long to print: compared as bytes.
      expect(Buffer.compare(memory.bytes(), Buffer.concat(held))).toBe(0);
    }
    expect(progress).toEqual(ends.progress);
  });
});
