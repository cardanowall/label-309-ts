// The bytes of a claim, fetched into storage of the caller.
//
// A record names its content by hashes and by addresses. The verifier checks
// the one against the other and keeps nothing; this function is for the
// caller that wants the bytes. It asks the same plan of sources through the
// same egress, writes what arrives into a target piece by piece, and says how
// it ended. It is not a verdict about a record.
//
// What makes it more than one request:
//
//   * a body that breaks off is continued where it stopped: at the same
//     gateway while that gets the download on, then at the next source. A
//     gateway that keeps breaking off after a few bytes is left, and so is one
//     whose next request would be taken from the gateways still to be asked:
//     one bad gateway must not cost the call the good one behind it. When the
//     requests that were kept back kept a gateway from starting at its first
//     byte, the round they were kept for runs, on an empty target;
//   * a continuation is used only when the answer says that it starts at the
//     offset that was asked and belongs to content of the size named before.
//     One that brings less than the rest is continued in its turn.
//     Otherwise the target is emptied and that source starts from its first
//     byte, once;
//   * complete content that is not the expected one puts its gateway out when
//     every byte came from that gateway. Bytes of several gateways, or of an
//     earlier call, leave nobody to blame: everything is fetched again, each
//     gateway on its own;
//   * bytes that are what an address provably names, and still not the
//     expected content, say that the record is wrong. No other source is asked.
//
// However a call ends, the target holds exactly the first `received` bytes
// that were delivered, in order, and a later call can go on from there.

import { quoteForMessage } from '@cardanowall/poe-standard';

import { parseContentRange, parseUnsatisfiedRange } from '../fetch/content-range';
import { wrapFetchOutbound, type HttpCallRecord } from '../fetch/egress';
import { isBodyTooLargeError, isRunLimitError, type RunLimitError } from '../fetch/errors';
import { resolveLimits, type VerifyLimits } from '../fetch/limits';
import { maxRequestsOfOneFetch } from '../fetch/redirect';
import { defaultFetchOutbound, type FetchOutbound } from '../fetch/transport';
import {
  CONTENT_DIGEST_LENGTH,
  digestsAreAt,
  digestsMatchHashes,
  isContentDigestName,
  startDigests,
  type ContentDigests,
} from './digests';
import {
  checkCallback,
  checkDenyHosts,
  checkGateways,
  checkLimits,
  checkSignal,
  untilAborted,
  VerifierInputError,
} from './input';
import {
  askSource,
  planSources,
  refuseDeniedRequests,
  type Gateways,
  type Source,
  type SourceRequest,
} from './sources';

/**
 * Where the content goes: a file, a buffer, anything that can take bytes at a
 * position, be cut short, and hand back what it took.
 */
export interface DownloadTarget {
  /**
   * Stores the whole `piece` at `position`, or throws: a file that took a part
   * of it has to be given the rest. Pieces come in order and without gaps:
   * `position` is always the number of bytes the target holds. A target that
   * keeps the piece itself rather than a copy must not expect it to stay
   * unchanged when the transport is the caller's own.
   */
  write(piece: Uint8Array, position: number): void | Promise<void>;
  /** Cuts the target to its first `length` bytes. */
  truncate(length: number): void | Promise<void>;
  /**
   * The bytes from `position` on: at least one, at most `length`. Asked only
   * for bytes the target holds, in two cases: the bytes of an earlier call
   * that `resumeFrom` names, and the whole content for a judge.
   */
  read(position: number, length: number): Uint8Array | Promise<Uint8Array>;
}

/**
 * Decides whether complete content is the expected one, for content whose
 * hash no record carries (the ciphertext of a sealed item). `true` accepts
 * it. `false` refuses it, and the next source is tried: another gateway, or
 * the next URI when these bytes are the ones the address names, because then
 * every gateway has the same. When it throws, the call ends with what it
 * threw and the target keeps the content: a judge that cannot decide, for
 * want of the right key, does not cost a second download. The call waits for
 * the judge, also when it is cancelled meanwhile.
 */
export type DownloadJudge = (
  content: AsyncIterable<Uint8Array>,
  length: number,
) => boolean | Promise<boolean>;

/** How far a download is. */
export interface DownloadProgress {
  /** The bytes in the target. It goes back to 0 when the target was emptied. */
  readonly received: number;
  /** The size of the whole content, when the answer that is being read names it. */
  readonly total?: number;
  /** The gateway that is being read. */
  readonly gateway: string;
}

export interface DownloadContentOptions {
  /** The `uris` of the claim: alternative sources of the same bytes. */
  readonly uris: ReadonlyArray<string>;
  /**
   * What tells the right bytes from wrong ones: the `hashes` of the record's
   * item, or a judge of the caller. Of `hashes`, every algorithm this SDK
   * computes (`sha2-256`, `blake2b-256`) must match, and at least one of them
   * must be there. The digests are computed while the bytes arrive.
   */
  readonly expected:
    { readonly hashes: Readonly<Record<string, Uint8Array>> } | { readonly judge: DownloadJudge };
  readonly target: DownloadTarget;
  /**
   * The target already holds this many bytes of the content, from an earlier
   * call that reported them as `received`. They are read back and hashed, and
   * anything the target holds beyond them is cut off. Default 0: the target
   * is emptied.
   */
  readonly resumeFrom?: number;
  /** Arweave gateways, asked in order. Default: the gateways the verifier asks. */
  readonly arweaveGatewayChain?: ReadonlyArray<string>;
  /** IPFS gateways, asked in order. Default: none, and `ipfs://` is not fetched. */
  readonly ipfsGatewayChain?: ReadonlyArray<string>;
  /** Hosts that are never contacted. */
  readonly denyHosts?: ReadonlyArray<string>;
  /**
   * The limits of the call. `maxFetchBytes` is the largest content that is
   * accepted, however many requests it arrives in; the bytes are never held
   * in memory, so it can be raised to any size.
   */
  readonly limits?: VerifyLimits;
  /**
   * Called after each piece that was written. It is not called after the
   * call ended. When it throws, the call ends with what it threw.
   */
  readonly onProgress?: (progress: DownloadProgress) => void;
  /** Aborting it ends the call with the signal's reason. A call that starts aborted makes no request. */
  readonly signal?: AbortSignal;
  /** A transport to use instead of the platform's `fetch`. */
  readonly fetchOutbound?: FetchOutbound;
}

/**
 * Why a source did not deliver the content.
 *
 * - `declined`: the URI is not fetched at all (not `ar://` or `ipfs://`, or no gateway for it);
 * - `denied`: the gateway is on the deny list and was not contacted;
 * - `unreachable`: no usable answer, or a body that broke off and was not continued;
 * - `refused`: complete content that is not the expected one;
 * - `tooLarge`: more bytes than `limits.maxFetchBytes`.
 */
export type DownloadFailureReason = 'declined' | 'denied' | 'unreachable' | 'refused' | 'tooLarge';

export interface DownloadFailure {
  readonly uri: string;
  /** The gateway. Absent for `declined`, where none was chosen. */
  readonly gateway?: string;
  readonly reason: DownloadFailureReason;
  /** The host on the deny list, for `denied`. */
  readonly host?: string;
  /** What happened, for a person to read. */
  readonly message: string;
}

interface DownloadEnd {
  /**
   * The bytes the target holds: the first `received` bytes that were
   * delivered, in order. After `complete` it is the size of the content. After
   * any other outcome a later call may pass it as `resumeFrom`.
   */
  readonly received: number;
  /**
   * The sources that did not deliver the content, in the order of `uris` and
   * then of the gateways. A gateway is listed with what it did last.
   */
  readonly failures: ReadonlyArray<DownloadFailure>;
  /** Every request of the call. */
  readonly auditTrail: ReadonlyArray<HttpCallRecord>;
}

/**
 * How a download ended.
 *
 * - `complete`: the target holds the expected content. `uri` and `gateway`
 *   name the source that delivered its last byte.
 * - `recordMismatch`: `uri` is an address that names its bytes, a gateway
 *   delivered exactly those, and they do not have the expected `hashes`. The
 *   record contradicts itself; the target is empty. Never with a judge, whose
 *   refusal is no statement about the record.
 * - `unavailable`: no source delivered the content. `failures` says why.
 * - `limit`: a limit ended the call. `maxFetchBytes`: no source delivered the
 *   content and at least one had more bytes than are accepted. Any other: a
 *   limit of the whole call was reached and no further source was asked.
 */
export type DownloadResult =
  | (DownloadEnd & {
      readonly outcome: 'complete' | 'recordMismatch';
      readonly uri: string;
      readonly gateway: string;
    })
  | (DownloadEnd & { readonly outcome: 'unavailable' })
  | (DownloadEnd & {
      readonly outcome: 'limit';
      readonly limit: 'maxFetchBytes' | RunLimitError['limit'];
    });

// -----------------------------------------------------------------------------
// Input
// -----------------------------------------------------------------------------

type Expected =
  { readonly hashes: Readonly<Record<string, Uint8Array>> } | { readonly judge: DownloadJudge };

interface DownloadSettings {
  readonly uris: ReadonlyArray<string>;
  readonly expected: Expected;
  readonly target: DownloadTarget;
  readonly resumeFrom: number;
  readonly gateways: Gateways;
  readonly denyHosts: ReadonlyArray<string>;
  readonly limits: VerifyLimits;
  readonly onProgress: ((progress: DownloadProgress) => void) | undefined;
  readonly signal: AbortSignal | undefined;
  readonly transport: FetchOutbound;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

// The hashes this SDK computes, out of those the caller names. A name it does
// not know is left out: it could neither confirm nor refute anything.
function checkExpected(value: unknown): Expected {
  const expected = isObject(value) ? value : {};
  const { hashes, judge } = expected;
  if ((hashes === undefined) === (judge === undefined)) {
    throw new VerifierInputError('expected', 'must carry either hashes or judge, and not both');
  }
  if (judge !== undefined) {
    if (typeof judge !== 'function') {
      throw new VerifierInputError('expected.judge', 'must be a function');
    }
    return { judge: judge as DownloadJudge };
  }
  if (!isObject(hashes)) {
    throw new VerifierInputError('expected.hashes', 'must map hash algorithms to digests');
  }
  const computed: Record<string, Uint8Array> = {};
  for (const [alg, digest] of Object.entries(hashes)) {
    if (!isContentDigestName(alg)) continue;
    if (!(digest instanceof Uint8Array) || digest.byteLength !== CONTENT_DIGEST_LENGTH) {
      throw new VerifierInputError(
        `expected.hashes.${alg}`,
        `must be exactly ${CONTENT_DIGEST_LENGTH} bytes`,
      );
    }
    computed[alg] = digest;
  }
  if (Object.keys(computed).length === 0) {
    throw new VerifierInputError(
      'expected.hashes',
      'names no hash algorithm this SDK computes (sha2-256, blake2b-256)',
    );
  }
  return { hashes: computed };
}

function checkTarget(value: unknown): DownloadTarget {
  const target = (isObject(value) ? value : {}) as Partial<DownloadTarget>;
  for (const method of ['write', 'truncate', 'read'] as const) {
    if (typeof target[method] !== 'function') {
      throw new VerifierInputError(`target.${method}`, 'must be a function');
    }
  }
  return target as DownloadTarget;
}

function checkDownloadInput(input: DownloadContentOptions): DownloadSettings {
  if (!isObject(input)) throw new VerifierInputError('options', 'must be an object');
  const { uris } = input;
  if (!Array.isArray(uris) || uris.some((uri) => typeof uri !== 'string')) {
    throw new VerifierInputError('uris', 'must be a list of URIs');
  }
  const limits = checkLimits(input.limits);
  const { maxFetchBytes } = resolveLimits(limits);
  const resumeFrom = input.resumeFrom ?? 0;
  if (!Number.isSafeInteger(resumeFrom) || resumeFrom < 0 || resumeFrom > maxFetchBytes) {
    throw new VerifierInputError(
      'resumeFrom',
      `must be an integer from 0 to limits.maxFetchBytes (${maxFetchBytes})`,
    );
  }
  return {
    uris: uris as string[],
    expected: checkExpected(input.expected),
    target: checkTarget(input.target),
    resumeFrom,
    gateways: checkGateways(input),
    denyHosts: checkDenyHosts(input.denyHosts),
    limits,
    onProgress: checkCallback('onProgress', input.onProgress),
    signal: checkSignal(input.signal),
    transport: checkCallback('fetchOutbound', input.fetchOutbound) ?? defaultFetchOutbound,
  };
}

// -----------------------------------------------------------------------------
// The download
// -----------------------------------------------------------------------------

/** Bytes of the target are read back in pieces of this size. */
const READ_BACK_PIECE = 1024 * 1024;

/** A request that broke off after fewer new bytes than this did not get the download on. */
const SHORT_REQUEST_BYTES = 64 * 1024;
/** After this many of them in a row a gateway is left. */
const SHORT_REQUESTS_IN_A_ROW = 3;

// The requests one ask of a gateway is counted as when requests are kept
// back: the most it can take. `limits.maxFetchAttempts` counts redirect hops,
// and a gateway that redirects as often as it may must not use up what was
// kept for the others.
function requestsOfOneAsk(candidate: Candidate): number {
  return maxRequestsOfOneFetch(candidate.source.purpose);
}

// The first `length` bytes of the target. `short` makes the error for a
// target that hands out fewer.
async function* readBack(
  target: DownloadTarget,
  length: number,
  short: (held: number) => Error,
): AsyncGenerator<Uint8Array> {
  for (let position = 0; position < length;) {
    const asked = Math.min(READ_BACK_PIECE, length - position);
    const piece = await target.read(position, asked);
    if (!(piece instanceof Uint8Array) || piece.byteLength === 0 || piece.byteLength > asked) {
      throw short(position);
    }
    position += piece.byteLength;
    yield piece;
  }
}

// What one request came to.
type Attempt =
  /** The body ended: the target holds complete content. */
  | { readonly kind: 'ended' }
  /** An answer to a request for a range that cannot be used as one. */
  | { readonly kind: 'unusableRange'; readonly message: string }
  /** No usable answer, or a body that broke off. */
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'tooLarge' }
  | { readonly kind: 'limit'; readonly limit: RunLimitError['limit'] };

// What asking one gateway came to, however many requests it took.
type Visit =
  | { readonly kind: 'ended' }
  /**
   * It delivers nothing further. What it delivered stays in the target.
   * `startKeptBack`: it could not continue what the target holds, and its
   * start from the first byte was not made, only for lack of requests.
   */
  | { readonly kind: 'gaveUp'; readonly message: string; readonly startKeptBack?: true }
  | { readonly kind: 'tooLarge' }
  | { readonly kind: 'limit'; readonly limit: RunLimitError['limit'] };

interface Candidate {
  readonly source: Source;
  readonly request: SourceRequest;
}

/**
 * Fetch the bytes of a claim into `target`.
 *
 * The result is a value for everything the caller has to decide on. What is
 * the caller's own fault is thrown: an argument that cannot be used
 * (`VerifierInputError`), an error of the target, of the judge or of the
 * progress callback (thrown as it is), and the reason of the signal when the
 * call was cancelled.
 */
export async function downloadContent(options: DownloadContentOptions): Promise<DownloadResult> {
  const settings = checkDownloadInput(options);
  return untilAborted(settings.signal, () => download(settings));
}

async function download(settings: DownloadSettings): Promise<DownloadResult> {
  const { target, expected, signal, onProgress } = settings;
  const auditTrail: HttpCallRecord[] = [];
  const egress = wrapFetchOutbound(settings.transport, auditTrail, {
    denyHosts: settings.denyHosts,
    limits: settings.limits,
    ...(signal !== undefined ? { signal } : {}),
  });
  const { maxFetchBytes } = resolveLimits(settings.limits);
  const { sources, declined } = planSources(settings.uris, settings.gateways);

  // The target and what is known of the bytes in it.
  let received = settings.resumeFrom;
  let digests = await startDigests();
  // Whose bytes the target holds: the gateways of this call, and an earlier call.
  const writers = new Set<SourceRequest>();
  let fromEarlierCall = false;
  // The size of the whole content as answers to range requests named it.
  let namedTotal: number | null = null;
  // Whether the answer that ended last said that the content ends there: a
  // whole body does, a range only when the size of the whole was named.
  let endIsKnown = true;
  // The size the answer that is being read lets expect.
  let expectedTotal: number | undefined;

  // What each gateway did last, when it did not deliver the content.
  const failed = new Map<SourceRequest, Omit<DownloadFailure, 'uri' | 'gateway'>>();
  const failures = (): DownloadFailure[] => {
    const rows: Array<{ readonly uriIndex: number; readonly failure: DownloadFailure }> = [];
    for (const { uriIndex, uri, why } of declined) {
      rows.push({
        uriIndex,
        failure: { uri, reason: 'declined', message: `not fetched: ${why}` },
      });
    }
    for (const source of sources) {
      for (const request of source.requests) {
        const failure = failed.get(request);
        if (failure === undefined) continue;
        rows.push({
          uriIndex: source.uriIndex,
          failure: { uri: source.uri, gateway: request.gateway, ...failure },
        });
      }
    }
    return rows.sort((a, b) => a.uriIndex - b.uriIndex).map((row) => row.failure);
  };

  const end = <const O extends object>(outcome: O): O & DownloadEnd => ({
    ...outcome,
    received,
    failures: failures(),
    auditTrail,
  });

  if (received > 0) {
    // The bytes of the earlier call count like any others: they are hashed
    // with the rest, and nothing is taken on trust.
    const short = (held: number): Error =>
      new VerifierInputError(
        'resumeFrom',
        `is ${received}, but the target hands out no more than ${held} bytes`,
      );
    try {
      for await (const piece of readBack(target, received, short)) {
        egress.checkRun();
        digests.update(piece);
      }
    } catch (e) {
      if (!isRunLimitError(e)) throw e;
      return end({ outcome: 'limit', limit: e.limit });
    }
    fromEarlierCall = true;
  }
  // Whatever lies beyond is not part of this content.
  await target.truncate(received);

  // Empties the target: nobody vouches for what it held.
  const empty = async (): Promise<void> => {
    if (received > 0) await target.truncate(0);
    received = 0;
    digests = await startDigests();
    writers.clear();
    fromEarlierCall = false;
    namedTotal = null;
  };

  // What a part of the caller threw while a body was read: the target or the
  // progress callback. The request it interrupted fails with the same error,
  // which must not be taken for a failure of the gateway.
  let fault: { readonly error: unknown } | null = null;

  const write = async (piece: Uint8Array, request: SourceRequest): Promise<void> => {
    if (piece.byteLength === 0) return;
    try {
      await target.write(piece, received);
      digests.update(piece);
      received += piece.byteLength;
      writers.add(request);
      onProgress?.({
        received,
        ...(expectedTotal !== undefined ? { total: expectedTotal } : {}),
        gateway: request.gateway,
      });
    } catch (error) {
      fault ??= { error };
      throw error;
    }
  };

  // One request: for everything from the first byte the target lacks.
  const attempt = async ({ source, request }: Candidate): Promise<Attempt> => {
    const from = received;
    try {
      return await askSource<Attempt>(
        egress,
        source,
        request,
        async (answer) => {
          // Where the content ends, as far as an answer to a range request says it.
          let namedEnd = 0;
          if (from === 0) {
            // Only an answer of 200 has a body that could be the bytes.
            if (answer.status !== 200) {
              return { kind: 'failed', message: `answered HTTP ${answer.status}` };
            }
            expectedTotal = answer.contentLength;
            endIsKnown = true;
          } else {
            if (
              answer.status === 416 &&
              parseUnsatisfiedRange(answer.contentRange) === from &&
              (namedTotal === null || namedTotal === from)
            ) {
              // The content of this gateway ends where the target does: there
              // is nothing left to fetch, only to judge.
              namedTotal = from;
              endIsKnown = true;
              return { kind: 'ended' };
            }
            if (answer.status === 200 || answer.status === 416) {
              return {
                kind: 'unusableRange',
                message: `answered HTTP ${answer.status} when asked for the bytes from ${from} on`,
              };
            }
            if (answer.status !== 206) {
              return { kind: 'failed', message: `answered HTTP ${answer.status}` };
            }
            const range = parseContentRange(answer.contentRange);
            if (
              range === null ||
              range.start !== from ||
              (range.total !== null && namedTotal !== null && range.total !== namedTotal)
            ) {
              return {
                kind: 'unusableRange',
                message: `answered a request for the bytes from ${from} on with ${
                  answer.contentRange === undefined
                    ? 'no Content-Range'
                    : `the Content-Range ${quoteForMessage(answer.contentRange)}`
                }`,
              };
            }
            namedTotal = range.total ?? namedTotal;
            namedEnd = namedTotal ?? range.end + 1;
            endIsKnown = namedTotal !== null;
            expectedTotal =
              namedTotal ??
              (answer.contentLength !== undefined ? from + answer.contentLength : undefined);
          }
          for await (const piece of answer.body) await write(piece, request);
          // A server may answer with less than it was asked for. That is not
          // the whole content, and not a content the gateway stands for.
          if (received < namedEnd) {
            return {
              kind: 'failed',
              message: `its answer ended after ${received} of ${namedEnd} bytes`,
            };
          }
          return { kind: 'ended' };
        },
        // The limit is on the content, so a continuation may bring what is left of it.
        { ...(from > 0 ? { from } : {}), maxBytes: maxFetchBytes - from },
      );
    } catch (e) {
      if (signal?.aborted === true) throw signal.reason;
      if (fault !== null) throw fault.error;
      if (isRunLimitError(e)) return { kind: 'limit', limit: e.limit };
      if (isBodyTooLargeError(e)) return { kind: 'tooLarge' };
      return {
        kind: 'failed',
        message: `failed: ${quoteForMessage(e instanceof Error ? e.message : String(e))}`,
      };
    }
  };

  // One gateway, asked until it delivered the end of the content or is left.
  // `mayAskAgain` says whether the call can afford one more request to it.
  const visit = async (candidate: Candidate, mayAskAgain: () => boolean): Promise<Visit> => {
    const kept = 'the requests that are left are kept for the other gateways';
    let startedAgain = false;
    let shortInARow = 0;
    for (;;) {
      const before = received;
      const result = await attempt(candidate);
      if (result.kind === 'unusableRange') {
        // What the target holds and what this gateway serves do not fit
        // together. The gateway gets one start from its first byte; one that
        // then cannot continue its own body is passed over.
        if (startedAgain) return { kind: 'gaveUp', message: result.message };
        if (!mayAskAgain()) {
          return { kind: 'gaveUp', message: `${result.message}; ${kept}`, startKeptBack: true };
        }
        startedAgain = true;
        await empty();
        continue;
      }
      if (result.kind !== 'failed') return result;
      const brought = received - before;
      if (brought === 0) return { kind: 'gaveUp', message: result.message };
      // A gateway that delivered something is asked again at once, for the
      // rest, unless it only trickles or the other gateways would pay for it.
      shortInARow = brought < SHORT_REQUEST_BYTES ? shortInARow + 1 : 0;
      if (shortInARow === SHORT_REQUESTS_IN_A_ROW) {
        return {
          kind: 'gaveUp',
          message: `kept breaking off: ${SHORT_REQUESTS_IN_A_ROW} requests in a row brought less than ${SHORT_REQUEST_BYTES} bytes each`,
        };
      }
      if (!mayAskAgain()) return { kind: 'gaveUp', message: `kept breaking off: ${kept}` };
    }
  };

  // What the caller's judge says to the content in the target.
  const judged = async (judge: DownloadJudge): Promise<boolean> => {
    signal?.throwIfAborted();
    const short = (held: number): Error =>
      new VerifierInputError(
        'target',
        `hands out no more than ${held} of the ${received} bytes that were written to it`,
      );
    const verdict = await judge(readBack(target, received, short), received);
    if (typeof verdict !== 'boolean') {
      throw new VerifierInputError('expected.judge', 'must answer true or false');
    }
    return verdict;
  };

  const candidates: Candidate[] = sources.flatMap((source) =>
    source.requests.map((request) => ({ source, request })),
  );
  for (const { request, host } of await refuseDeniedRequests(egress, sources, settings.denyHosts)) {
    failed.set(request, {
      reason: 'denied',
      host,
      message: `the host ${host} is on the deny list`,
    });
  }

  // Gateways whose own content is known not to be the expected one, and
  // addresses whose content the judge refused, whoever serves it.
  const out = new Set<SourceRequest>();
  const refusedAddresses = new Set<Source>();
  const mayDeliver = ({ source, request }: Candidate): boolean =>
    !out.has(request) && !refusedAddresses.has(source);
  const putOut = (
    request: SourceRequest,
    failure: Omit<DownloadFailure, 'uri' | 'gateway'>,
  ): void => {
    out.add(request);
    failed.set(request, failure);
  };

  // While `mixing`, a gateway continues what the target holds, whoever
  // delivered it. After content that nobody could be blamed for was refused,
  // every gateway starts on an empty target.
  let mixing = true;
  let queue = candidates.filter(({ request }) => !failed.has(request));
  const startFromZero = async (): Promise<void> => {
    await empty();
    mixing = false;
    queue = queue.filter(mayDeliver);
  };
  // A gateway could not continue what the target holds and was not asked from
  // its first byte, because the requests for that were kept for the round from 0.
  let startKeptBack = false;
  for (let next = 0; ;) {
    if (next === queue.length) {
      // What the target holds kept a gateway from delivering, and the round
      // the requests were kept for has not run: it runs now. A gateway that
      // was only left while it continued does not bring this about: its bytes
      // may be good, and they stay for a later call.
      if (!mixing || !startKeptBack) break;
      await startFromZero();
      next = 0;
      continue;
    }
    const candidate = queue[next]!;
    const { source, request } = candidate;
    if (!mayDeliver(candidate)) {
      next += 1;
      continue;
    }
    if (!mixing) await empty();
    failed.delete(request);

    // Every gateway is asked once whatever is left. It is asked again only
    // when that leaves one ask, at its longest, for each gateway that may
    // still have its turn: those after it in this round, and, while bytes are
    // mixed, all that are not out, for the round from 0 that may follow.
    const position = next;
    const mayAskAgain = (): boolean => {
      const left = egress.contentRequestsLeft();
      if (left === null) return true;
      const waiting = [...queue.slice(position + 1), ...(mixing ? queue : [])].filter(mayDeliver);
      const keptBack = waiting.reduce((sum, other) => sum + requestsOfOneAsk(other), 0);
      return left - requestsOfOneAsk(candidate) >= keptBack;
    };

    const visited = await visit(candidate, mayAskAgain);
    if (visited.kind === 'limit') return end({ outcome: 'limit', limit: visited.limit });
    if (visited.kind === 'gaveUp') {
      failed.set(request, { reason: 'unreachable', message: visited.message });
      startKeptBack ||= visited.startKeptBack === true;
      next += 1;
      continue;
    }
    if (visited.kind === 'tooLarge') {
      // This gateway's own answer ran past the limit, whatever came before it.
      putOut(request, {
        reason: 'tooLarge',
        message: `delivered more than ${maxFetchBytes} bytes (limits.maxFetchBytes)`,
      });
      await empty();
      next += 1;
      continue;
    }

    const computed: ContentDigests = digests.finish();
    const accepted =
      'hashes' in expected
        ? digestsMatchHashes(computed, expected.hashes)
        : await judged(expected.judge);
    if (accepted) {
      return end({ outcome: 'complete', uri: source.uri, gateway: request.gateway });
    }
    // Bytes that are what their address names are the record's own, whoever
    // delivered them: no gateway could serve others for it.
    const bound = source.address !== null && digestsAreAt(computed, source.address);
    const alone = !fromEarlierCall && [...writers].every((writer) => writer === request);
    await empty();
    if (bound && 'hashes' in expected) {
      return end({ outcome: 'recordMismatch', uri: source.uri, gateway: request.gateway });
    }
    if (bound) {
      refusedAddresses.add(source);
      putOut(request, {
        reason: 'refused',
        message: 'delivered the bytes the address names, and the judge refused them',
      });
      next += 1;
      continue;
    }
    if (alone) {
      putOut(
        request,
        endIsKnown
          ? { reason: 'refused', message: 'delivered other bytes than the expected content' }
          : {
              reason: 'unreachable',
              message:
                'what it delivered is not the expected content, and it never said how large the content is: the end may be missing',
            },
      );
      next += 1;
      continue;
    }
    await startFromZero();
    next = 0;
  }

  const tooLarge = [...failed.values()].some((failure) => failure.reason === 'tooLarge');
  return end(tooLarge ? { outcome: 'limit', limit: 'maxFetchBytes' } : { outcome: 'unavailable' });
}
