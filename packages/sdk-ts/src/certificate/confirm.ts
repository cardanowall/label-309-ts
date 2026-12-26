// Confirming a certificate: the file's math, then its anchor on chain.
//
// `verifyInclusionCertificate` settles what the file can settle alone. This
// is the step after it: the transaction the file names is read from chain
// explorers the caller chooses, its bytes are bound to its hash, the record
// it carries is validated, and the commitment, the block time and the
// network are held against the file.
//
// Nothing the file says about where to look is used: its `explorer_urls` are
// the producer's word, and a producer who invents a root can invent a page
// that shows it.

import { validatePoeRecord } from '@cardanowall/poe-standard';

import { wrapFetchOutbound, type Egress, type HttpCallRecord } from '../fetch/egress';
import type { VerifyLimits } from '../fetch/limits';
import { defaultFetchOutbound, type FetchOutbound } from '../fetch/transport';
import {
  VerifierInputError,
  checkCallback,
  checkDenyHosts,
  checkExplorers,
  checkLimits,
  checkSignal,
  checkThreshold,
  untilAborted,
  type ExplorerSettings,
} from '../verifier/input';
import { resolveThroughEgress, type ResolvedTx } from '../verifier/resolve';
import { recordBodyCarriedBy } from '../verifier/tx-record';
import type { CardanoNetwork, ExplorerOptions } from '../verifier/types';

import { compareCertificateWithChain, type AnchorRecord } from './anchor';
import { readInclusionCertificate } from './read';
import type { InclusionCertificateConfirmResult } from './types';
import { verifyCertificateMath } from './verify';

/** How a confirmation reaches the chain. Every member is optional. */
export interface ConfirmInclusionCertificateOptions extends ExplorerOptions {
  /**
   * The network the run reads the transaction from. Default `mainnet`: a
   * certificate of another network is confirmed only when its network is
   * named here.
   */
  readonly cardanoNetwork?: CardanoNetwork;
  /** Blocks the transaction must be deep before the file is confirmed. Default 15. */
  readonly confirmationDepthThreshold?: number;
  readonly limits?: VerifyLimits;
  /** Hosts the run must not contact. A filter on names and IP literals. */
  readonly denyHosts?: ReadonlyArray<string>;
  /** Aborting it ends the run with the signal's reason, never with a result. */
  readonly signal?: AbortSignal;
  /** A transport to use instead of the platform's `fetch`. */
  readonly fetchOutbound?: FetchOutbound;
}

/**
 * Verify a certificate's math and confirm its anchor on chain.
 *
 * `input` is the parsed JSON of a certificate file, or anything else. A file
 * whose math fails is `rejected` without a network call. Otherwise the
 * transaction is read from the explorers of `options`, with the quorum and
 * the binding to the transaction hash of the verifier, and the answer says
 * what the chain carries:
 *
 * - `confirmed`: the record of the transaction commits to the file's root
 *   with the file's tree size, on the file's network, at the file's block
 *   time, and the transaction is at least `confirmationDepthThreshold` deep;
 * - `rejected`: the chain contradicts the file (see `reason`);
 * - `unconfirmed`: this run could not establish either.
 *
 * `chain` says what the run found: the block time, slot and depth are those
 * the explorers in `sources` state, never the file's, and `network` is the one
 * the run was asked to read. Throws `VerifierInputError` for an option it
 * cannot work with, before any call.
 */
export async function confirmInclusionCertificate(
  input: unknown,
  options: ConfirmInclusionCertificateOptions = {},
): Promise<InclusionCertificateConfirmResult> {
  if (typeof options !== 'object' || options === null) {
    throw new VerifierInputError('options', 'must be an object');
  }
  const settings = checkExplorers(options);
  const threshold = checkThreshold(options.confirmationDepthThreshold);
  const denyHosts = checkDenyHosts(options.denyHosts);
  const signal = checkSignal(options.signal);
  const auditTrail: HttpCallRecord[] = [];
  const egress = wrapFetchOutbound(
    checkCallback('fetchOutbound', options.fetchOutbound) ?? defaultFetchOutbound,
    auditTrail,
    { denyHosts, limits: checkLimits(options.limits), ...(signal !== undefined ? { signal } : {}) },
  );
  return untilAborted(signal, async () => ({
    ...(await confirmThroughEgress({ input, settings, threshold, denyHosts, egress, signal })),
    auditTrail,
  }));
}

async function confirmThroughEgress(args: {
  readonly input: unknown;
  readonly settings: ExplorerSettings;
  readonly threshold: number;
  readonly denyHosts: ReadonlyArray<string>;
  readonly egress: Egress;
  readonly signal: AbortSignal | undefined;
}): Promise<Omit<InclusionCertificateConfirmResult, 'auditTrail'>> {
  const { settings, threshold, denyHosts, egress, signal } = args;
  const reading = readInclusionCertificate(args.input);
  if (!reading.ok) {
    return {
      state: 'rejected',
      math: { ok: false, items: [], anchorClaim: null, rejection: reading.rejection },
    };
  }
  const { certificate } = reading;
  const math = verifyCertificateMath(certificate);
  if (!math.ok) return { state: 'rejected', math };

  const outcome = await resolveThroughEgress({
    txHash: certificate.anchor.tx_hash,
    settings,
    denyHosts,
    egress,
    signal,
  });
  if (!outcome.ok) {
    return {
      state: 'unconfirmed',
      math,
      // An explorer on the deny list was not asked: for this run it is one
      // more explorer that gave no answer.
      reason:
        outcome.code === 'SERVICE_INDEPENDENCE_VIOLATION' ? 'PROVIDER_UNAVAILABLE' : outcome.code,
    };
  }
  const { resolved } = outcome;

  const comparison = compareCertificateWithChain(
    certificate,
    {
      network: resolved.network,
      record: recordOf(resolved),
      blockTime: resolved.blockTime,
      confirmationDepth: resolved.confirmationDepth,
    },
    threshold,
  );
  return {
    state: comparison.state,
    math,
    ...('reason' in comparison ? { reason: comparison.reason } : {}),
    ...('merkleIndex' in comparison
      ? {
          chain: {
            txHash: resolved.txHash,
            network: resolved.network,
            merkleIndex: comparison.merkleIndex,
            blockTime: resolved.blockTime,
            blockSlot: resolved.blockSlot,
            confirmationDepth: resolved.confirmationDepth,
            sources: resolved.sources,
          },
        }
      : {}),
  };
}

// The record of the anchor transaction, validated as any public verifier
// reads it. What keeps the metadata from being a valid record does not
// matter here: a file anchored in it is refused either way.
function recordOf(resolved: ResolvedTx): AnchorRecord {
  const carried = recordBodyCarriedBy(resolved.components);
  if (carried.kind === 'absent') return { status: 'absent' };
  if (carried.kind !== 'carried') return { status: 'invalid' };
  const validation = validatePoeRecord(carried.body, { role: 'public' });
  return validation.valid
    ? { status: 'valid', merkle: validation.record.merkle ?? [] }
    : { status: 'invalid' };
}
