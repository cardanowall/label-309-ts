// The recording egress: the one function a run reaches the network through.
//
// It refuses a denied host before anything is sent, follows the redirects an
// Arweave gateway needs, and writes one audit row per request: sent, refused
// or failed. The transport only hands out a stream; everything that bounds a
// call is done here, while the stream is read: the bytes are counted, the
// reading stops at the byte ceiling, a silence that lasts too long ends the
// call, and so does the end of the run. A run that goes through this function
// ends within its limits whatever a server does.
//
// The body of an answer exists only inside the reader the caller passes in.
// When the reader is done, whatever is left of the body is closed here, on
// every path, so no request stays open behind a call that returned.

import { after, type Timer } from '../timer';
import { bodyOfBytes } from './body';
import { deniedHostOf } from './deny-hosts';
import {
  BodyTooLargeError,
  DenyHostError,
  OutboundTimeoutError,
  RedirectRefusedError,
  RunLimitError,
  UnsupportedTargetError,
} from './errors';
import { resolveLimits, type ResolvedLimits, type VerifyLimits } from './limits';
import { followsRedirects, MAX_REDIRECT_HOPS, redirectTarget } from './redirect';
import type { FetchOutbound, FetchOutboundResult, HttpMethod, HttpPurpose } from './transport';

/**
 * One request as the audit trail records it. `status` is `null` when no
 * usable answer was received: the call was refused, failed, or was ended by a
 * limit. `bytes` is what was read of the body, whether or not the call
 * succeeded.
 */
export interface HttpCallRecord {
  readonly url: string;
  readonly method: HttpMethod;
  readonly status: number | null;
  readonly bytes: number;
  readonly durationMs: number;
  readonly purpose: HttpPurpose;
}

export interface EgressRequest {
  readonly method: HttpMethod;
  readonly purpose: HttpPurpose;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  /**
   * Ask for the body from this byte on (`range: bytes=<n>-`). Unlike
   * `headers`, which are meant for the host that is asked first, it goes to
   * every hop of a redirect: it says which bytes are wanted, not who asks.
   */
  readonly rangeFrom?: number;
  /** A lower byte ceiling than `limits.maxFetchBytes` for this call. */
  readonly maxBytes?: number;
  /**
   * Hears of every piece of the body after it was read and counted: the bytes
   * of this answer so far, and the size the answer announced. When it throws,
   * the call fails with what it threw.
   */
  readonly onPiece?: (read: BodyProgress) => void;
}

/** How far the body of one answer has been read. */
export interface BodyProgress {
  readonly received: number;
  /** The size the answer announced, when the transport knows one. */
  readonly total?: number;
}

/** The answer to one request, as its reader sees it. */
export interface EgressAnswer {
  readonly status: number;
  /** The Content-Range header of the answer, when it carries one. */
  readonly contentRange?: string;
  /** The size the answer announced for its body, when the transport knows one. A hint only. */
  readonly contentLength?: number;
  /**
   * The body. It is read at most once and only while the reader runs. A read
   * fails when the body crosses the byte ceiling of the call, when no byte
   * arrives for `limits.idleTimeoutMs`, and when the call or the run is ended.
   */
  readonly body: AsyncIterable<Uint8Array>;
}

/** The recording egress of one run. */
export interface Egress {
  /**
   * One request, redirects already followed. `read` receives the answer and
   * its result is the result of the call. A body that failed fails the call
   * with that failure, whatever the reader made of it.
   */
  <T>(
    url: string,
    request: EgressRequest,
    read: (answer: EgressAnswer) => T | Promise<T>,
  ): Promise<T>;
  /**
   * Whether the run may go on. Throws the reason of the caller's signal when
   * it was aborted, and `RunLimitError` when the time of the run is up. Work
   * that costs time without a request asks here before it starts.
   */
  readonly checkRun: () => void;
  /**
   * The content requests the run may still make, redirect hops included, or
   * `null` when `limits.maxFetchAttempts` is switched off. For a caller that
   * has to share them out between several sources.
   */
  readonly contentRequestsLeft: () => number | null;
}

export interface EgressOptions {
  readonly denyHosts?: ReadonlyArray<string>;
  readonly limits?: VerifyLimits;
  /** Aborting it ends the call in flight with the signal's reason. */
  readonly signal?: AbortSignal;
}

/** Addresses in audit rows and messages are cut to this many characters. */
export const MAX_RECORDED_URL_LENGTH = 2048;

export function cutUrl(url: string): string {
  return url.length > MAX_RECORDED_URL_LENGTH ? url.slice(0, MAX_RECORDED_URL_LENGTH) : url;
}

const PURPOSES: ReadonlySet<string> = new Set(['cardano', 'arweave', 'ipfs']);

const END: IteratorResult<Uint8Array> = { done: true, value: undefined };

// Nobody waits for a body that is not wanted: closing it is told, not awaited.
function close(body: AsyncIterator<Uint8Array>): void {
  try {
    void Promise.resolve(body.return?.()).catch(() => undefined);
  } catch {
    // A body that cannot be closed is the transport's to clean up.
  }
}

function iteratorOf(body: FetchOutboundResult['body']): AsyncIterator<Uint8Array> {
  return (body instanceof Uint8Array ? bodyOfBytes(body) : body)[Symbol.asyncIterator]();
}

// What one request came to: the result of its reader, or a redirect to follow.
type Step<T> = { readonly value: T } | { readonly location: string };

/**
 * Wrap a transport into the recording egress of one run. The run's clock
 * starts here: `limits.runTimeoutMs` counts from this call.
 */
export function wrapFetchOutbound(
  transport: FetchOutbound,
  audit: HttpCallRecord[],
  options: EgressOptions = {},
): Egress {
  const limits: ResolvedLimits = resolveLimits(options.limits);
  const denyHosts = options.denyHosts ?? [];
  const runDeadline = limits.runTimeoutMs === null ? null : Date.now() + limits.runTimeoutMs;
  let contentBytes = 0;
  let contentRequests = 0;

  const record = (
    url: string,
    request: EgressRequest,
    status: number | null,
    bytes: number,
    startedAt: number,
  ): void => {
    audit.push({
      url: cutUrl(url),
      method: request.method,
      status,
      bytes,
      durationMs: Date.now() - startedAt,
      purpose: request.purpose,
    });
  };

  const checkRun = (): void => {
    options.signal?.throwIfAborted();
    if (runDeadline !== null && Date.now() >= runDeadline) {
      throw new RunLimitError('runTimeoutMs', limits.runTimeoutMs!);
    }
  };

  // One request: what refuses it, what bounds it, its reader, its audit row.
  const send = async <T>(
    url: string,
    request: EgressRequest,
    read: (answer: EgressAnswer, location: string | undefined) => T | Promise<T>,
  ): Promise<T> => {
    options.signal?.throwIfAborted();
    const startedAt = Date.now();
    const refuse = (error: Error): never => {
      record(url, request, null, 0, startedAt);
      throw error;
    };

    if (!PURPOSES.has(request.purpose)) {
      refuse(new UnsupportedTargetError(url, 'a call must be for cardano, arweave or ipfs'));
    }
    let protocol: string | null = null;
    try {
      protocol = new URL(url).protocol;
    } catch {
      // Not an address at all: refused below.
    }
    if (protocol !== 'http:' && protocol !== 'https:') {
      refuse(new UnsupportedTargetError(url, 'only http and https addresses are called'));
    }
    const denied = deniedHostOf(url, denyHosts);
    if (denied !== null) refuse(new DenyHostError(denied, cutUrl(url)));

    const isContent = request.purpose !== 'cardano';
    const remainingMs = runDeadline === null ? null : runDeadline - Date.now();
    if (remainingMs !== null && remainingMs <= 0) {
      refuse(new RunLimitError('runTimeoutMs', limits.runTimeoutMs!));
    }
    let ceiling = Math.min(request.maxBytes ?? limits.maxFetchBytes, limits.maxFetchBytes);
    // Whether the ceiling of this call is what is left of the run's budget.
    let ceilingIsRunBudget = false;
    if (isContent) {
      if (limits.maxFetchAttempts !== null && contentRequests >= limits.maxFetchAttempts) {
        refuse(new RunLimitError('maxFetchAttempts', limits.maxFetchAttempts));
      }
      if (limits.maxTotalFetchBytes !== null) {
        const left = limits.maxTotalFetchBytes - contentBytes;
        if (left <= 0) refuse(new RunLimitError('maxTotalFetchBytes', limits.maxTotalFetchBytes));
        if (left < ceiling) {
          ceiling = left;
          ceilingIsRunBudget = true;
        }
      }
      contentRequests += 1;
    }

    // Everything that ends the call goes through this controller: the caller,
    // the end of the run, and the time limits below. The transport is told
    // through its signal, and every wait of this function ends when the
    // controller does, so the call ends even when a transport does not listen.
    const controller = new AbortController();
    const onCallerAbort = (): void => controller.abort(options.signal!.reason);
    options.signal?.addEventListener('abort', onCallerAbort, { once: true });
    const endAfter = (ms: number, error: () => Error): Timer =>
      after(ms, () => controller.abort(error()));
    const wholeCall: Timer[] = [];
    if (remainingMs !== null) {
      wholeCall.push(
        endAfter(remainingMs, () => new RunLimitError('runTimeoutMs', limits.runTimeoutMs!)),
      );
    }
    if (!isContent) {
      wholeCall.push(
        endAfter(
          limits.explorerTimeoutMs,
          () =>
            new OutboundTimeoutError(
              'explorerTimeoutMs',
              `no complete answer within ${limits.explorerTimeoutMs} ms`,
            ),
        ),
      );
    }
    // One wait of this call, with the time it may take: it ends with what is
    // waited for, or with the reason the call was ended for. It listens to
    // the controller for as long as it waits and no longer. Anything that
    // lived as long as the call and was raced against every wait would keep
    // what each wait gave, which for a body is every piece of it.
    const within = <V>(ms: number, error: () => Error, wait: Promise<V>): Promise<V> =>
      new Promise<V>((resolve, reject) => {
        const { signal } = controller;
        const timer = endAfter(ms, error);
        const onAbort = (): void => over(() => reject(signal.reason));
        const over = (settle: () => void): void => {
          timer.cancel();
          signal.removeEventListener('abort', onAbort);
          settle();
        };
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
        wait.then(
          (value) => over(() => resolve(value)),
          (e: unknown) => over(() => reject(e)),
        );
      });

    let status: number | null = null;
    let bytes = 0;
    let total: number | undefined;
    let body: AsyncIterator<Uint8Array> | null = null;
    // How the reading of the body went. `failure` is its first failure: it
    // fails the call, whatever the reader does with the error it was thrown.
    const reading: { ended: boolean; failure: { readonly error: unknown } | null } = {
      ended: false,
      failure: null,
    };
    const failBody = (error: unknown): never => {
      reading.failure ??= { error };
      throw reading.failure.error;
    };

    const counted: AsyncIterator<Uint8Array> = {
      async next() {
        if (reading.failure !== null) throw reading.failure.error;
        if (reading.ended || body === null) return END;
        if (controller.signal.aborted) return failBody(controller.signal.reason);
        // An answer that announces more than the call accepts can only cross
        // the ceiling or break off, so nothing of it is read. When the ceiling
        // is what is left of the run's budget, that much of it is still worth
        // having: a later run can go on from there.
        if (bytes === 0 && total !== undefined && total > ceiling && !ceilingIsRunBudget) {
          return failBody(new BodyTooLargeError(cutUrl(url), ceiling));
        }
        let piece: IteratorResult<Uint8Array>;
        try {
          piece = await within(
            limits.idleTimeoutMs,
            () =>
              new OutboundTimeoutError(
                'idleTimeoutMs',
                `no further byte of the answer within ${limits.idleTimeoutMs} ms`,
              ),
            body.next(),
          );
        } catch (e) {
          return failBody(controller.signal.aborted ? controller.signal.reason : e);
        }
        if (piece.done === true) {
          reading.ended = true;
          return END;
        }
        // What was read crossed the wire, so it counts, also when the call
        // fails: a gateway cannot send for free by never finishing. Of the
        // piece that crosses the ceiling one byte beyond it counts: how the
        // network cut the body must not decide what the run has left.
        const size = Math.min(piece.value.byteLength, ceiling - bytes + 1);
        bytes += size;
        if (isContent) contentBytes += size;
        if (bytes > ceiling) {
          return failBody(
            ceilingIsRunBudget
              ? new RunLimitError('maxTotalFetchBytes', limits.maxTotalFetchBytes!)
              : new BodyTooLargeError(cutUrl(url), ceiling),
          );
        }
        try {
          request.onPiece?.({ received: bytes, ...(total !== undefined ? { total } : {}) });
        } catch (e) {
          return failBody(e);
        }
        return piece;
      },
      // A reader that stops early: the body is closed when the call ends.
      async return() {
        return END;
      },
    };

    try {
      const headersMs = limits.connectTimeoutMs + limits.idleTimeoutMs;
      let answering: Promise<FetchOutboundResult>;
      let answer: FetchOutboundResult;
      const headers =
        request.rangeFrom === undefined
          ? request.headers
          : { ...request.headers, range: `bytes=${request.rangeFrom}-` };
      try {
        answering = Promise.resolve(
          transport(url, {
            method: request.method,
            purpose: request.purpose,
            ...(headers !== undefined ? { headers } : {}),
            ...(request.body !== undefined ? { body: request.body } : {}),
            signal: controller.signal,
          }),
        );
      } catch (e) {
        answering = Promise.reject(e);
      }
      try {
        answer = await within(
          headersMs,
          () => new OutboundTimeoutError('connectTimeoutMs', `no answer within ${headersMs} ms`),
          answering,
        );
      } catch (e) {
        // A transport that answers after the call was given up on hands out
        // a body nobody will read.
        answering.then(
          (late) => close(iteratorOf(late.body)),
          () => undefined,
        );
        throw controller.signal.aborted ? controller.signal.reason : e;
      }
      status = answer.status;
      total = answer.contentLength;
      body = iteratorOf(answer.body);

      let value: T;
      try {
        value = await read(
          {
            status: answer.status,
            ...(answer.contentRange !== undefined ? { contentRange: answer.contentRange } : {}),
            ...(answer.contentLength !== undefined ? { contentLength: answer.contentLength } : {}),
            body: { [Symbol.asyncIterator]: () => counted },
          },
          answer.location,
        );
      } catch (e) {
        throw reading.failure !== null ? reading.failure.error : e;
      }
      if (reading.failure !== null) throw reading.failure.error;
      // The call was ended while the reader was busy with something else.
      if (controller.signal.aborted) throw controller.signal.reason;
      return value;
    } finally {
      for (const timer of wholeCall) timer.cancel();
      options.signal?.removeEventListener('abort', onCallerAbort);
      if (body !== null && !reading.ended) {
        // The rest of the body is not wanted: the stream is told, and so is
        // the transport, for one that only listens to its signal.
        close(body);
        controller.abort();
      }
      record(url, request, reading.failure === null ? status : null, bytes, startedAt);
    }
  };

  const ask = async <T>(
    url: string,
    request: EgressRequest,
    read: (answer: EgressAnswer) => T | Promise<T>,
  ): Promise<T> => {
    let current = url;
    let currentRequest = request;
    for (let hop = 0; ; hop++) {
      const step = await send<Step<T>>(current, currentRequest, async (answer, location) => {
        const isRedirect = answer.status >= 300 && answer.status < 400;
        if (!isRedirect || !followsRedirects(request.purpose) || location === undefined) {
          return { value: await read(answer) };
        }
        return { location };
      });
      if ('value' in step) return step.value;
      const next =
        hop < MAX_REDIRECT_HOPS
          ? redirectTarget({
              purpose: request.purpose,
              denyHosts,
              startUrl: url,
              fromUrl: current,
              location: step.location,
            })
          : null;
      if (next === null) {
        // The hop that is not made has a row of its own.
        record(step.location, request, null, 0, Date.now());
        throw new RedirectRefusedError(
          hop < MAX_REDIRECT_HOPS
            ? 'the answer redirects to an address that is not followed: only https, only the host the fetch started from or a subdomain of it'
            : `the answer is redirect number ${hop + 1}; at most ${MAX_REDIRECT_HOPS} are followed`,
        );
      }
      // Headers were meant for the host that was asked first.
      if (new URL(next).host !== new URL(url).host && currentRequest.headers !== undefined) {
        const { headers: _dropped, ...withoutHeaders } = currentRequest;
        currentRequest = withoutHeaders;
      }
      current = next;
    }
  };
  const contentRequestsLeft = (): number | null =>
    limits.maxFetchAttempts === null
      ? null
      : Math.max(0, limits.maxFetchAttempts - contentRequests);
  return Object.assign(ask, { checkRun, contentRequestsLeft });
}
