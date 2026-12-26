// The transport: one HTTP request, one answer, its body as a stream.
//
// A transport never follows a redirect, never retries, and never decides how
// much of a body is read: it reports the status, the Location and
// Content-Range headers, and hands out the body piece by piece. The recording
// wrapper reads the stream, counts it, stops it at the byte ceiling and ends
// a call that takes too long, all through `signal`. A caller that supplies its
// own transport (`fetchOutbound` on the verifier inputs) implements this same
// contract.
//
// A request with a `range` header asks for bytes of the content by their
// offset, so its answer must not be compressed on the way. The platform's
// `fetch` sees to that by itself (it adds `accept-encoding: identity` to such
// a request); a transport on another client has to.

import { OutboundFailedError, RedirectRefusedError } from './errors';

/** What a call is for: an explorer, an Arweave gateway, an IPFS gateway. */
export type HttpPurpose = 'cardano' | 'arweave' | 'ipfs';
export type HttpMethod = 'GET' | 'POST';

export interface FetchOutboundOptions {
  readonly method: HttpMethod;
  readonly purpose: HttpPurpose;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  /**
   * Aborted when the call must end: the caller gave up, a limit was reached,
   * or the rest of the body is not wanted. A transport then stops and closes
   * the connection.
   */
  readonly signal: AbortSignal;
}

export interface FetchOutboundResult {
  readonly status: number;
  /** The Location header of the answer, when it carries one. */
  readonly location?: string;
  /** The Content-Range header of the answer, when it carries one. */
  readonly contentRange?: string;
  /**
   * The size the answer announces for its body, when it announces one and the
   * body is not compressed on the way. A body that announces more than the
   * call accepts is not read.
   */
  readonly contentLength?: number;
  /**
   * The body, after any content decoding, in the order it arrives. A stream
   * is read at most once, and its `return()` is called when the rest is not
   * wanted. A transport that already holds the whole body may hand it out as
   * one `Uint8Array`.
   */
  readonly body: AsyncIterable<Uint8Array> | Uint8Array;
}

export type FetchOutbound = (
  url: string,
  opts: FetchOutboundOptions,
) => Promise<FetchOutboundResult>;

// What a failed request or a failed read is reported as. When the call was
// ended through the signal, the reason of the signal is the answer: whoever
// ended the call knows what it means.
function failureOf(e: unknown, signal: AbortSignal): unknown {
  if (signal.aborted) return signal.reason;
  // Anything else is the platform: no connection, or a body that broke off.
  const cause = (e as { cause?: { code?: unknown } } | null)?.cause?.code;
  const message = e instanceof Error ? e.message : String(e);
  return new OutboundFailedError(typeof cause === 'string' ? `${message} (${cause})` : message);
}

// The body of a response as the stream the contract asks for. The reader is
// taken at once, so that `return()` closes the connection whether or not a
// piece was read.
function bodyOf(res: Response, signal: AbortSignal): AsyncIterable<Uint8Array> {
  const reader = res.body?.getReader();
  const end: IteratorResult<Uint8Array> = { done: true, value: undefined };
  const iterator: AsyncIterator<Uint8Array> = {
    async next() {
      if (reader === undefined) return end;
      try {
        const { done, value } = await reader.read();
        return done ? end : { done: false, value };
      } catch (e) {
        throw failureOf(e, signal);
      }
    },
    async return() {
      await reader?.cancel().catch(() => undefined);
      return end;
    },
  };
  return { [Symbol.asyncIterator]: () => iterator };
}

// The length a compressed answer announces is that of the compressed bytes,
// which is not what the body hands out.
function announcedLength(headers: Headers): number | null {
  const encoding = headers.get('content-encoding');
  if (encoding !== null && encoding.trim().toLowerCase() !== 'identity') return null;
  const announced = headers.get('content-length');
  if (announced === null || !/^[0-9]{1,15}$/.test(announced)) return null;
  return Number(announced);
}

/** The default transport, on the platform's `fetch`. */
export const defaultFetchOutbound: FetchOutbound = async (url, opts) => {
  const init: RequestInit = { method: opts.method, signal: opts.signal, redirect: 'manual' };
  if (opts.headers !== undefined) init.headers = { ...opts.headers };
  if (opts.body !== undefined) init.body = opts.body;
  let res: Response;
  try {
    // allow-raw-fetch: the one place this package touches the network.
    res = await fetch(url, init);
  } catch (e) {
    throw failureOf(e, opts.signal);
  }

  // A browser hides a redirect it was told not to follow: no status, no
  // Location. Asking again with redirects allowed would contact whatever
  // hosts the chain names before anyone could refuse them.
  if (res.type === 'opaqueredirect') {
    throw new RedirectRefusedError(
      'the answer is a redirect and this runtime hides where it leads; use a gateway that answers without redirects, or supply a transport of your own',
    );
  }

  const location = res.headers.get('location');
  const contentRange = res.headers.get('content-range');
  const contentLength = announcedLength(res.headers);
  return {
    status: res.status,
    ...(location !== null ? { location } : {}),
    ...(contentRange !== null ? { contentRange } : {}),
    ...(contentLength !== null ? { contentLength } : {}),
    body: bodyOf(res, opts.signal),
  };
};
