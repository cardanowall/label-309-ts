// The conformance command: one transaction through the standalone verifier,
// its report as JSON on standard output, its verdict as the exit code.
//
//   0 = valid, 1 = failed, 2 = unverifiable, 3 = pending,
//   4 = the command itself failed: arguments it cannot use, or a run that
//       ended without a report. Never a statement about a record.
//
// This module only exports functions; the executable is `bin.ts`.

import { version as VERSION } from '../../package.json';
import type { FetchOutbound } from '../fetch/transport';
import {
  exitCodeForVerdict,
  quoteForMessage,
  verifyReportToDict,
  verifyTx,
} from '../verifier/index';

const NAME = 'cardanowall-sdk-conformance';

interface ParsedArgs {
  readonly txHash: string | undefined;
  readonly gateways: ReadonlyArray<string>;
  readonly threshold: number | undefined;
  readonly showHelp: boolean;
  readonly showVersion: boolean;
  readonly error: string | undefined;
}

export function parseArgs(args: ReadonlyArray<string>): ParsedArgs {
  let txHash: string | undefined;
  const gateways: string[] = [];
  let threshold: number | undefined;
  let showHelp = false;
  let showVersion = false;
  let error: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--help' || arg === '-h') {
      showHelp = true;
    } else if (arg === '--version' || arg === '-V') {
      showVersion = true;
    } else if (arg === '--json') {
      // The report is always JSON; the flag is accepted for scripts that pass it.
    } else if (arg === '--gateway') {
      const v = args[++i];
      if (v === undefined) {
        error = '--gateway requires a value';
        break;
      }
      gateways.push(v);
    } else if (arg === '--threshold') {
      const v = args[++i];
      if (v === undefined || !/^[0-9]+$/.test(v)) {
        error = '--threshold requires a non-negative integer';
        break;
      }
      threshold = Number(v);
    } else if (arg.startsWith('-')) {
      error = `unknown flag: ${quoteForMessage(arg)}`;
      break;
    } else if (txHash === undefined) {
      txHash = arg;
    } else {
      error = `unexpected positional argument: ${quoteForMessage(arg)}`;
      break;
    }
  }

  return { txHash, gateways, threshold, showHelp, showVersion, error };
}

const USAGE = `Usage: ${NAME} <tx-hash> [--gateway <url>] [--threshold <n>] [--json]
       ${NAME} --version
       ${NAME} --help

Runs the standalone Label 309 verifier against one Cardano transaction and
prints its report as JSON.

  --gateway <url>   A Koios-compatible explorer to ask; repeat it to ask
                    several in order. Default: the public Koios endpoint.
  --threshold <n>   Blocks the transaction must be deep. Default 15.

Exit codes:
  0 = valid, 1 = failed, 2 = unverifiable, 3 = pending,
  4 = the command itself failed (arguments, or a run without a report).`;

/** Where a run of the command writes, and what it reaches the network through. */
export interface RunIO {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  /** A transport to use instead of the platform's `fetch`. */
  readonly fetchOutbound?: FetchOutbound;
}

/** Run the command with `args` (without the program name). Returns the exit code. */
export async function run(args: ReadonlyArray<string>, io: RunIO): Promise<number> {
  const parsed = parseArgs(args);
  if (parsed.showHelp) {
    io.stdout(USAGE + '\n');
    return 0;
  }
  if (parsed.showVersion) {
    io.stdout(`${NAME} ${VERSION}\n`);
    return 0;
  }
  const usageError =
    parsed.error ?? (parsed.txHash === undefined ? '<tx-hash> is required' : undefined);
  if (usageError !== undefined || parsed.txHash === undefined) {
    io.stderr(`${NAME}: ${usageError}\n${USAGE}\n`);
    return 4;
  }

  try {
    const report = await verifyTx({
      txHash: parsed.txHash,
      ...(parsed.gateways.length > 0 ? { cardanoGatewayChain: parsed.gateways } : {}),
      ...(parsed.threshold !== undefined ? { confirmationDepthThreshold: parsed.threshold } : {}),
      ...(io.fetchOutbound !== undefined ? { fetchOutbound: io.fetchOutbound } : {}),
    });
    io.stdout(JSON.stringify(verifyReportToDict(report), null, 2) + '\n');
    return exitCodeForVerdict(report);
  } catch (err) {
    // A run that throws has no report: an argument the verifier cannot work
    // with, or a failure of the host. Neither says anything about a record.
    io.stderr(`${NAME}: ${err instanceof Error ? err.message : String(err)}\n`);
    return 4;
  }
}
