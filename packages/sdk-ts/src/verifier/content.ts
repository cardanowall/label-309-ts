// Obtaining the bytes of a claim: the one walk behind item content, Merkle
// leaves lists and sealed ciphertext.
//
// The URIs of a claim are alternative sources for the same bytes. Each is
// asked at the gateways of its scheme, and every copy that arrives is handed
// to the claim's own judge. What a copy that fails the judge means depends on
// whose bytes it is:
//
//   * attributable bytes (supplied by the caller, or fetched for a
//     content address they were verified against) are the record's own: the
//     record is condemned;
//   * any other fetched bytes say something about the gateway only: a
//     warning, and the walk goes on.
//
// The outcome must not depend on the order the record lists its URIs in, nor
// on the order of the gateways. So nothing a single source does ends the walk
// early except evidence about the record itself: a denied gateway is reported
// wherever it stands, and after the claim is satisfied the walk still visits
// the sources whose bytes can be attributed, because one of them could
// condemn the record.
//
// Two sources are passed over for reasons of this deployment alone: a fetch
// cut at the byte ceiling, and a URI the deployment declines. What they are
// worth is known only at the end. While the claim is open (nothing arrived,
// or nothing that could be judged), each is the reason a source that might
// have settled it was not used: an error about the run. Once the claim is
// settled they changed nothing, and an error would contradict a claim that
// was checked: the cut fetch is one more failed attempt, the declined URI is
// not mentioned.
//
// A limit of the whole run ends the walk and every later one, wherever it is
// reached: in a request, or while a copy is judged.

import type { ErrorCode } from '@cardanowall/poe-standard';
import { quoteForMessage } from '@cardanowall/poe-standard';

import { deniedHostOf } from '../fetch/deny-hosts';
import type { Egress } from '../fetch/egress';
import { isBodyTooLargeError, isRunLimitError } from '../fetch/errors';
import type { Taking } from './digests';
import type { IssuePath, IssueSink } from './issues';
import {
  askSource,
  planSources,
  refuseDeniedRequests,
  type Source,
  type SourceProgress,
} from './sources';
import type { OnProgress } from './types';

export interface ClaimContext {
  readonly egress: Egress;
  readonly arweaveGateways: ReadonlyArray<string>;
  readonly ipfsGateways: ReadonlyArray<string>;
  readonly denyHosts: ReadonlyArray<string>;
  /** Whether bytes that were not supplied may be fetched. */
  readonly fetchContent: boolean;
  readonly signal: AbortSignal | undefined;
  /** Hears of every piece of a content body the run reads. */
  readonly onProgress: OnProgress | undefined;
  readonly issues: IssueSink;
  /** Set when a limit of the whole run was reached: what it says goes into every later claim. */
  runLimit: string | null;
}

/** A claim of the record that is about bytes: `items[index]` or `merkle[index]`. */
export interface Claim {
  readonly kind: 'items' | 'merkle';
  readonly index: number;
}

/** What a claim makes of one copy of its bytes. */
export type Judgement<A, F> =
  /** The copy satisfies the claim. */
  | { readonly kind: 'accept'; readonly value: A }
  /**
   * The copy does not satisfy the claim. `unsure` marks a failure that a wrong
   * credential of the caller explains as well as wrong bytes do: it counts
   * against the bytes only once another copy proved the credential right.
   */
  | {
      readonly kind: 'reject';
      readonly code: ErrorCode;
      readonly message: string;
      readonly unsure?: boolean;
    }
  /** A finding that no other copy of the bytes could change. */
  | { readonly kind: 'final'; readonly value: F };

export type ClaimOutcome<A, F> =
  | { readonly kind: 'accepted'; readonly value: A }
  /** Attributable bytes failed the claim. `accepted` tells whether another source satisfied it. */
  | {
      readonly kind: 'condemned';
      readonly code: ErrorCode;
      readonly message: string;
      readonly accepted: boolean;
    }
  | { readonly kind: 'final'; readonly value: F }
  /** Bytes arrived and failed in a way the caller's credential may explain. */
  | { readonly kind: 'undecided'; readonly code: ErrorCode; readonly message: string }
  /** No copy settled the claim. `limit` says which limit of the whole run is the reason, when one is. */
  | { readonly kind: 'unavailable'; readonly limit: string | null }
  /** Nothing was supplied and nothing was to be fetched. */
  | { readonly kind: 'not_attempted' };

/**
 * Obtain the bytes of one claim and have them judged.
 *
 * What the walk itself reports about a single source goes to the path of
 * that URI inside the claim (`['items', i, 'uris', j]`). The end state is
 * returned for the caller to report.
 *
 * `taking` says what is kept of a copy while it arrives; `judge` then decides
 * on what was kept. Supplied bytes are taken the same way as fetched ones.
 */
export async function walkClaim<T, A, F>(args: {
  readonly ctx: ClaimContext;
  readonly claim: Claim;
  readonly uris: ReadonlyArray<string>;
  /** Bytes the caller supplied for this claim: they are used instead of the URIs. */
  readonly supplied: Uint8Array | undefined;
  /** What the bytes are, for messages: "content", "leaves list", "ciphertext". */
  readonly what: string;
  readonly taking: Taking<T>;
  readonly judge: (taken: T) => Judgement<A, F> | Promise<Judgement<A, F>>;
}): Promise<ClaimOutcome<A, F>> {
  const { ctx, claim, what, taking } = args;
  // The caller may have given up while an earlier claim was judged.
  ctx.signal?.throwIfAborted();

  // A judge that works for its answer may find the time of the run up. That
  // is the limit of the run like any other: null, and the walk is over.
  const judged = async (taken: T): Promise<Judgement<A, F> | null> => {
    try {
      return await args.judge(taken);
    } catch (e) {
      if (!isRunLimitError(e)) throw e;
      ctx.runLimit = e.message;
      return null;
    }
  };

  if (args.supplied !== undefined) {
    const judgement = await judged(await taking.takeHeld(args.supplied));
    if (judgement === null) return { kind: 'unavailable', limit: ctx.runLimit };
    if (judgement.kind === 'accept') return { kind: 'accepted', value: judgement.value };
    if (judgement.kind === 'final') return judgement;
    const { code, message } = judgement;
    return judgement.unsure === true
      ? { kind: 'undecided', code, message }
      : { kind: 'condemned', code, message, accepted: false };
  }
  if (!ctx.fetchContent) return { kind: 'not_attempted' };

  const { sources, declined } = planSources(args.uris, {
    arweave: ctx.arweaveGateways,
    ipfs: ctx.ipfsGateways,
  });
  const uriPath = (uriIndex: number): IssuePath => [claim.kind, claim.index, 'uris', uriIndex];

  // A progress callback that throws ends the run with what it threw. The
  // call it interrupted fails with the same error, which must not be taken
  // for a failure of the source.
  const progressFailure: { thrown: { readonly error: unknown } | null } = { thrown: null };
  const { onProgress } = ctx;
  const follow =
    onProgress === undefined
      ? undefined
      : (progress: SourceProgress): void => {
          try {
            onProgress({ claim: claim.kind, index: claim.index, ...progress });
          } catch (error) {
            progressFailure.thrown = { error };
            throw error;
          }
        };

  // A gateway on the deny list is reported for every source that would use
  // it, whether or not the walk gets that far.
  for (const { source, host } of await refuseDeniedRequests(ctx.egress, sources, ctx.denyHosts)) {
    ctx.issues.add(
      'SERVICE_INDEPENDENCE_VIOLATION',
      uriPath(source.uriIndex),
      `the ${what} of ${quoteForMessage(source.uri)} would be fetched from ${host}, which is on the deny list`,
    );
  }

  // Fetches that were cut at the byte ceiling, reported when the walk is over.
  const cut: Array<{ readonly uriIndex: number; readonly message: string }> = [];

  const blamesProvider = (source: Source, code: ErrorCode): void => {
    ctx.issues.add(
      'URI_PROVIDER_INTEGRITY_MISMATCH',
      uriPath(source.uriIndex),
      `the ${what} served for ${quoteForMessage(source.uri)} fails the record (${code}) and cannot be shown to be what the address names: this speaks against the gateway, not the record`,
    );
  };

  const visit = async (): Promise<ClaimOutcome<A, F>> => {
    let accepted: { readonly value: A } | null = null;
    const unsure: Array<{ source: Source; code: ErrorCode; message: string; bound: boolean }> = [];

    walk: for (const source of sources) {
      for (const request of source.requests) {
        if (ctx.runLimit !== null) break walk;
        // Once the claim is satisfied, only bytes that can be attributed to
        // their address are still of interest.
        if (accepted !== null && source.address === null) continue walk;
        if (deniedHostOf(request.url, ctx.denyHosts) !== null) continue;

        const from = `the fetch of ${quoteForMessage(source.uri)} from ${request.gateway}`;
        const failed = (why: string): void => {
          ctx.issues.add('URI_FETCH_FAILED', uriPath(source.uriIndex), `${from} ${why}`);
        };
        let copy: { readonly taken: T } | number;
        try {
          // Only an answer of 200 has a body that could be the bytes.
          copy = await askSource(
            ctx.egress,
            source,
            request,
            async (answer) =>
              answer.status === 200 ? { taken: await taking.take(answer.body) } : answer.status,
            follow !== undefined ? { onProgress: follow } : {},
          );
        } catch (e) {
          // The caller gave up, or a callback of the caller failed: the run has
          // no outcome.
          if (ctx.signal?.aborted === true) throw ctx.signal.reason;
          if (progressFailure.thrown !== null) throw progressFailure.thrown.error;
          if (isRunLimitError(e)) {
            ctx.runLimit = e.message;
            break walk;
          }
          if (isBodyTooLargeError(e)) {
            cut.push({
              uriIndex: source.uriIndex,
              message: `${from} was aborted at the ${e.limitBytes}-byte ceiling (limits.maxFetchBytes)`,
            });
            continue;
          }
          failed(`failed: ${quoteForMessage(e instanceof Error ? e.message : String(e))}`);
          continue;
        }
        if (typeof copy === 'number') {
          failed(`answered HTTP ${copy}`);
          continue;
        }

        const judgement = await judged(copy.taken);
        if (judgement === null) break walk;
        if (judgement.kind === 'final') return judgement;
        if (judgement.kind === 'accept') {
          accepted ??= { value: judgement.value };
          // The claim is satisfied. Whether the address contradicts it is
          // settled too, unless this gateway served the right content for an
          // address that names other bytes: the next one may serve those.
          if (source.address === null || taking.isAt(copy.taken, source.address)) continue walk;
          continue;
        }
        // A copy that fails the claim: its address decides whose fault it is.
        const bound = source.address !== null && taking.isAt(copy.taken, source.address);
        const { code, message } = judgement;
        if (judgement.unsure === true) {
          unsure.push({ source, code, message, bound });
          // Bound bytes are the same at every gateway.
          if (bound) continue walk;
          continue;
        }
        if (bound) return { kind: 'condemned', code, message, accepted: accepted !== null };
        blamesProvider(source, code);
      }
    }

    if (accepted !== null) {
      // The credential is proven right, so a copy it could not open is wrong
      // bytes: the record's own when they are bound to their address.
      const provable = unsure.find((failure) => failure.bound);
      if (provable !== undefined) {
        return {
          kind: 'condemned',
          code: provable.code,
          message: provable.message,
          accepted: true,
        };
      }
      for (const failure of unsure) blamesProvider(failure.source, failure.code);
      return { kind: 'accepted', value: accepted.value };
    }

    const first = unsure[0];
    if (first !== undefined) return { kind: 'undecided', code: first.code, message: first.message };
    return { kind: 'unavailable', limit: ctx.runLimit };
  };

  const outcome = await visit();
  const open = outcome.kind === 'unavailable' || outcome.kind === 'undecided';
  for (const { uriIndex, message } of cut) {
    ctx.issues.add(
      open ? 'CONTENT_FETCH_LIMIT_EXCEEDED' : 'URI_FETCH_FAILED',
      uriPath(uriIndex),
      message,
    );
  }
  if (open) {
    for (const { uriIndex, uri, why } of declined) {
      ctx.issues.add(
        'URI_TARGET_FORBIDDEN',
        uriPath(uriIndex),
        `${quoteForMessage(uri)} is not fetched: ${why}`,
      );
    }
  }
  return outcome;
}

/** The message of a claim that a limit left unchecked. */
export function limitMessage(what: string, limit: string): string {
  return `the ${what} was not obtained: ${limit}`;
}
