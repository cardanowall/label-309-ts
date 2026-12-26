// The conformance command as a function: what it prints and the exit code it
// returns, with the real verifier behind it and a scripted explorer.

import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';

import { carry, koios, network, txCarrying, utf8 } from '../../tests/_support/records';
import { run } from './cli';

const recorded = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('exact bytes')) } }] });
const GATEWAY = 'https://koios.example/api/v1';

async function command(args: ReadonlyArray<string>, net = network()) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run(args, {
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    fetchOutbound: net.transport,
  });
  return { code, stdout: out.join(''), stderr: err.join(''), asked: net.asked };
}

const reportOf = (stdout: string) => JSON.parse(stdout) as { verdict: string; txHash: string };

describe('the exit code is the verdict', () => {
  it('0: a record that is valid, with its report as JSON on standard output', async () => {
    const { code, stdout, stderr } = await command([recorded.txHash], network(koios(recorded)));
    expect(code).toBe(0);
    expect(reportOf(stdout)).toMatchObject({ verdict: 'valid', txHash: recorded.txHash });
    expect(stderr).toBe('');
  });

  it('1: a transaction that carries no record', async () => {
    const bare = txCarrying(null);
    const { code, stdout } = await command([bare.txHash], network(koios(bare)));
    expect(code).toBe(1);
    expect(reportOf(stdout).verdict).toBe('failed');
  });

  it('2: no explorer answered', async () => {
    const { code, stdout } = await command([recorded.txHash]);
    expect(code).toBe(2);
    expect(reportOf(stdout).verdict).toBe('unverifiable');
  });

  it('3: a transaction that is not deep enough yet', async () => {
    const { code, stdout } = await command([recorded.txHash], network(koios(recorded, 3)));
    expect(code).toBe(3);
    expect(reportOf(stdout).verdict).toBe('pending');
  });
});

describe('the flags reach the verifier', () => {
  it('--threshold lowers the depth a transaction needs', async () => {
    const { code } = await command(
      [recorded.txHash, '--threshold', '3', '--json'],
      network(koios(recorded, 3)),
    );
    expect(code).toBe(0);
  });

  it('--gateway names the explorers that are asked, in order', async () => {
    const second = 'https://second.example/api/v1';
    const { code, asked } = await command(
      [recorded.txHash, '--gateway', GATEWAY, '--gateway', second],
      network(koios(recorded, 50, second)),
    );
    expect(code).toBe(0);
    expect(asked).toEqual([
      `${GATEWAY}/tx_cbor`,
      `${second}/tx_cbor`,
      `${second}/tx_info`,
      `${second}/tip`,
    ]);
  });
});

describe('4: the command itself failed', () => {
  it.each([
    ['no transaction hash', []],
    ['a hash that is not 64 hexadecimal characters', ['not-a-hash']],
    ['an unknown flag', ['--bogus', recorded.txHash]],
    ['a second positional argument', [recorded.txHash, recorded.txHash]],
    ['a threshold that is not a whole number', [recorded.txHash, '--threshold', '1.5']],
    ['a threshold past what the verifier counts', [recorded.txHash, '--threshold', '4294967296']],
    ['a flag without its value', [recorded.txHash, '--gateway']],
    ['a gateway that is not an http address', [recorded.txHash, '--gateway', 'ftp://x.example']],
  ])('%s', async (_what, args) => {
    const { code, stdout, stderr, asked } = await command(args, network(koios(recorded)));
    expect(code).toBe(4);
    // No report, and nothing was asked: the failure is said on standard error.
    expect(stdout).toBe('');
    expect(stderr).not.toBe('');
    expect(asked).toEqual([]);
  });
});

describe('--help and --version', () => {
  it('print to standard output, ask nothing and exit 0', async () => {
    for (const flag of ['--help', '-h', '--version', '-V']) {
      const { code, stdout, stderr, asked } = await command([flag]);
      expect(code).toBe(0);
      expect(stdout).not.toBe('');
      expect(stderr).toBe('');
      expect(asked).toEqual([]);
    }
  });

  it('name the version of the package', async () => {
    const manifest = JSON.parse(
      readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
    ) as { version: string };
    expect((await command(['--version'])).stdout).toBe(
      `cardanowall-sdk-conformance ${manifest.version}\n`,
    );
  });
});
