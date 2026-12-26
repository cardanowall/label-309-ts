// Response-side helpers shared by every gateway call: the `Retry-After`
// reading, the JSON body reading, and the mapping of a non-2xx answer onto the
// typed `Label309HttpError` family. They live here once so every endpoint
// treats a response the same way.

import type { Label309HttpError } from './http-error';
import { parseHttpError } from './parse-http-error';

/** The longest wait a `Retry-After` header can ask of the client, in seconds. */
export const MAX_RETRY_AFTER_SECONDS = 300;

const RETRY_AFTER_SECONDS = /^[0-9]{1,9}$/;

/**
 * Read a `Retry-After` header as whole seconds.
 *
 * Only the delta-seconds form counts, written as one to nine ASCII digits and
 * nothing else: no sign, no fraction, no surrounding whitespace, no HTTP date.
 * Anything else yields `undefined`, so a header the client does not fully
 * understand never stretches or shortens a wait. An accepted value is capped at
 * {@link MAX_RETRY_AFTER_SECONDS}, which keeps a misconfigured or hostile
 * gateway from parking the client for hours.
 */
export function parseRetryAfter(header: string | null): number | undefined {
  if (header === null || !RETRY_AFTER_SECONDS.test(header)) return undefined;
  return Math.min(Number(header), MAX_RETRY_AFTER_SECONDS);
}

/** Parse a response body as JSON; `undefined` when it is empty or not JSON. */
export function parseJsonBody(text: string): unknown {
  if (text.length === 0) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Build the most specific `Label309HttpError` for a non-2xx answer, decoding
 * the RFC 7807 body and lifting the request id and `Retry-After` headers.
 */
export function httpErrorFrom(status: number, headers: Headers, text: string): Label309HttpError {
  return parseHttpError({
    httpStatus: status,
    body: parseJsonBody(text) ?? null,
    requestId: headers.get('x-request-id') ?? undefined,
    retryAfterSeconds: parseRetryAfter(headers.get('retry-after')),
  });
}
