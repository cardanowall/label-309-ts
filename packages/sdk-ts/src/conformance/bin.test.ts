// The executable, as a consumer gets it: the package is packed, unpacked the
// way an installer lays it out, and the command is started through the link
// an installer creates for it. A local server plays the explorer.
//
// This reads the built package: build crypto-core, poe-standard and this
// package before running it.

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { sha256 } from '@cardanowall/crypto-core/hash';

import { startServer, type LocalServer } from '../../tests/_support/local-server';
import { carry, hex, txCarrying, utf8 } from '../../tests/_support/records';

const packageDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const COMMAND = 'cardanowall-sdk-conformance';

const recorded = carry({ items: [{ hashes: { 'sha2-256': sha256(utf8('exact bytes')) } }] });
const bare = txCarrying(null);

// One explorer per case, told apart by the first segment of the path.
const EXPLORERS: Record<string, { tx: typeof bare; confirmations: number } | undefined> = {
  recorded: { tx: recorded, confirmations: 50 },
  shallow: { tx: recorded, confirmations: 3 },
  bare: { tx: bare, confirmations: 50 },
};

let scratch: string;
let command: string;
let server: LocalServer;

function must(what: string, result: ReturnType<typeof spawnSync>): void {
  if (result.status !== 0) {
    throw new Error(`${what} failed: ${String(result.stderr ?? result.error)}`);
  }
}

beforeAll(async () => {
  if (!fs.existsSync(path.join(packageDir, 'dist'))) {
    throw new Error('the package is not built: run its build before this test');
  }
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sdk-conformance-'));
  must(
    'packing',
    spawnSync('pnpm', ['pack', '--pack-destination', scratch], {
      cwd: packageDir,
      encoding: 'utf8',
    }),
  );
  const tarball = fs.readdirSync(scratch).find((name) => name.endsWith('.tgz'))!;
  const installed = path.join(scratch, 'node_modules', '@cardanowall', 'sdk-ts');
  fs.mkdirSync(installed, { recursive: true });
  must(
    'unpacking',
    spawnSync(
      'tar',
      ['-xzf', path.join(scratch, tarball), '-C', installed, '--strip-components=1'],
      {
        encoding: 'utf8',
      },
    ),
  );
  const manifest = JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8')) as {
    readonly bin: Record<string, string>;
    readonly dependencies: Record<string, string>;
  };
  // The dependencies are the ones this workspace has installed.
  for (const dependency of Object.keys(manifest.dependencies)) {
    const link = path.join(scratch, 'node_modules', dependency);
    fs.mkdirSync(path.dirname(link), { recursive: true });
    fs.symlinkSync(fs.realpathSync(path.join(packageDir, 'node_modules', dependency)), link);
  }
  // What an installer does with `bin`: a link named after the command, to a
  // file it marks executable.
  const binDir = path.join(scratch, 'node_modules', '.bin');
  fs.mkdirSync(binDir);
  for (const [name, target] of Object.entries(manifest.bin)) {
    fs.chmodSync(path.join(installed, target), 0o755);
    fs.symlinkSync(path.join(installed, target), path.join(binDir, name));
  }
  command = path.join(binDir, COMMAND);

  server = await startServer((req, res) => {
    const [, name, endpoint] = (req.url ?? '').split('/');
    const explorer = EXPLORERS[name ?? ''];
    const rows =
      explorer === undefined
        ? undefined
        : endpoint === 'tx_cbor'
          ? [{ tx_hash: explorer.tx.txHash, cbor: hex(explorer.tx.txCbor) }]
          : endpoint === 'tx_info'
            ? [
                {
                  tx_hash: explorer.tx.txHash,
                  tx_timestamp: 1700000000,
                  absolute_slot: 99,
                  block_height: 1000,
                },
              ]
            : endpoint === 'tip'
              ? [{ block_height: 1000 + explorer.confirmations - 1 }]
              : undefined;
    req.resume();
    res.writeHead(rows === undefined ? 500 : 200, { 'content-type': 'application/json' });
    res.end(rows === undefined ? '' : JSON.stringify(rows));
  });
}, 120_000);

afterAll(async () => {
  await server?.close();
  if (scratch !== undefined) fs.rmSync(scratch, { recursive: true, force: true });
});

function start(args: ReadonlyArray<string>, options: { readonly closeStdout?: boolean } = {}) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(command, args, {
      // The link is started as a program: its first line asks for `node`.
      env: { ...process.env, PATH: `${path.dirname(process.execPath)}:${process.env['PATH']}` },
    });
    if (options.closeStdout) child.stdout.destroy();
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (piece: Buffer) => (stdout += piece.toString('utf8')));
    child.stderr.on('data', (piece: Buffer) => (stderr += piece.toString('utf8')));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

const against = (explorer: string, tx: { readonly txHash: string }, ...flags: string[]) =>
  start([tx.txHash, '--gateway', `${server.url}/${explorer}`, ...flags]);

describe('the installed command, started through its link', { timeout: 60_000 }, () => {
  it('verifies a transaction and exits with 0, the whole report on standard output', async () => {
    const { code, stdout, stderr } = await against('recorded', recorded);
    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({
      verdict: 'valid',
      txHash: recorded.txHash,
      confirmationDepth: 50,
    });
  });

  it('exits with 1, 2 and 3 for a failed, an unverifiable and a pending record', async () => {
    const failed = await against('bare', bare);
    expect([failed.code, JSON.parse(failed.stdout).verdict]).toEqual([1, 'failed']);
    const unverifiable = await against('nobody', recorded);
    expect([unverifiable.code, JSON.parse(unverifiable.stdout).verdict]).toEqual([
      2,
      'unverifiable',
    ]);
    const pending = await against('shallow', recorded);
    expect([pending.code, JSON.parse(pending.stdout).verdict]).toEqual([3, 'pending']);
    // The same transaction is deep enough for a caller who asks for less.
    expect((await against('shallow', recorded, '--threshold', '3')).code).toBe(0);
  });

  it('exits with 4 and no report when it cannot run', async () => {
    for (const args of [[], ['not-a-hash'], [recorded.txHash, '--bogus']]) {
      const { code, stdout, stderr } = await start(args);
      expect(code).toBe(4);
      expect(stdout).toBe('');
      expect(stderr).not.toBe('');
    }
  });

  it('exits with 4 when nobody takes the report, whatever the verdict', async () => {
    const { code, stderr } = await start([recorded.txHash, '--gateway', `${server.url}/recorded`], {
      closeStdout: true,
    });
    expect(code).toBe(4);
    expect(stderr).toContain('could not be written');
  });

  it('prints its usage and exits with 0', async () => {
    const { code, stdout } = await start(['--help']);
    expect(code).toBe(0);
    expect(stdout).toContain(COMMAND);
  });
});
