// The one door every gateway request goes through.
//
// It owns what all calls have in common: where the gateway is, the bearer
// credential, the time limit of a request, the reading of an answer, and the
// policy for repeating a call that failed for a passing reason. The namespaces
// and the upload/publish helpers describe a request and say what they expect
// back; none of them touches `fetch`, builds an `Authorization` header, or
// decides on its own how long to wait.
//
// The credential lives in a private field, so printing or serialising a client
// (or anything that holds this object) never reveals it.

import { after, type Timer } from '../timer';
import { Label309HttpError } from './http-error';
import { httpErrorFrom, parseJsonBody } from './http-helpers';
import { InvalidClientConfigError } from './invalid-client-config-error';
import { MalformedResponseError } from './malformed-response-error';
import { PartialUploadError } from './partial-upload-error';
import { RequestTimeoutError } from './request-timeout-error';
import type { ClientTimeouts, FetchImpl, Label309ClientConfig } from './types';

/** Time limits a client applies when the caller configures none. */
export const DEFAULT_TIMEOUTS: ClientTimeouts = { requestMs: 60_000, uploadMs: 330_000 };

/**
 * The slowest upload link a request is still given time for: every 64 KiB of
 * body adds a second to the limit of the request that carries it.
 */
const UPLOAD_BYTES_PER_SECOND = 65_536;

/**
 * The slowest pace at which a gateway is expected to assemble and store a
 * finished session: every 32 MiB of session adds a second to the completion
 * limit.
 */
const ASSEMBLY_BYTES_PER_SECOND = 33_554_432;

// Integer arithmetic, rounded down to a whole millisecond, so every SDK derives
// the same limit from the same byte count.
function transferAllowanceMs(bytes: number, bytesPerSecond: number): number {
  return Math.floor((bytes * 1000) / bytesPerSecond);
}

/** Time limit of one chunk PUT carrying `bytes` bytes. */
export function chunkPutTimeoutMs(timeouts: ClientTimeouts, bytes: number): number {
  return timeouts.requestMs + transferAllowanceMs(bytes, UPLOAD_BYTES_PER_SECOND);
}

/**
 * Time limit of a single-shot upload carrying `bytes` bytes in total. The
 * gateway stores the bytes before it answers, hence the longer base.
 */
export function singleShotTimeoutMs(timeouts: ClientTimeouts, bytes: number): number {
  return timeouts.uploadMs + transferAllowanceMs(bytes, UPLOAD_BYTES_PER_SECOND);
}

/** Time limit of completing a session of `sessionBytes` bytes. */
export function completeTimeoutMs(timeouts: ClientTimeouts, sessionBytes: number): number {
  return timeouts.uploadMs + transferAllowanceMs(sessionBytes, ASSEMBLY_BYTES_PER_SECOND);
}

function resolveFetch(provided: FetchImpl | undefined): FetchImpl {
  if (provided !== undefined) return provided;
  if (typeof globalThis.fetch === 'function') {
    // Bind to preserve `this` inside Node/browser fetch implementations.
    return globalThis.fetch.bind(globalThis);
  }
  throw new Error(
    'Label309Client: no fetch implementation available. Pass `fetch` in the config or run on a platform with globalThis.fetch.',
  );
}

function resolveBaseUrl(config: Label309ClientConfig): string {
  const baseUrl = config.baseUrl?.trim();
  if (baseUrl === undefined || baseUrl === '') {
    throw new InvalidClientConfigError(
      'Label309Client: baseUrl is required. Pass the full base URL of the Label 309 ' +
        'gateway you are targeting, including the API version segment ' +
        '(e.g. https://gateway.example.com/api/v1).',
    );
  }
  return baseUrl.replace(/\/$/, '');
}

const VISIBLE_ASCII = /^[\x21-\x7e]*$/;

/**
 * Whether a value the caller supplies may travel in a request header: visible
 * ASCII only, so no space, line break, control or non-ASCII character. A
 * platform that refuses a header value quotes it in its error, and a
 * credential must never end up in error text, so such a value is turned down
 * here, by an error that names the setting and not the value.
 */
function isHeaderValue(value: string): boolean {
  return VISIBLE_ASCII.test(value);
}

function notAHeaderValue(setting: string): string {
  return (
    `Label309Client: ${setting} may contain visible ASCII characters only ` +
    '(no spaces, line breaks or other control characters).'
  );
}

function resolveApiKey(apiKey: string | undefined): string | undefined {
  if (apiKey !== undefined && !isHeaderValue(apiKey)) {
    throw new InvalidClientConfigError(notAHeaderValue('apiKey'));
  }
  return apiKey;
}

/**
 * Refuse an idempotency key that cannot travel in a header. Every request is
 * held to it; a helper that sends the key only on its last request calls it
 * before the first.
 */
export function assertIdempotencyKey(idempotencyKey: string | undefined): void {
  if (idempotencyKey !== undefined && !isHeaderValue(idempotencyKey)) {
    throw new TypeError(notAHeaderValue('idempotencyKey'));
  }
}

function resolveTimeouts(provided: Partial<ClientTimeouts> | undefined): ClientTimeouts {
  const resolved = { ...DEFAULT_TIMEOUTS };
  for (const name of ['requestMs', 'uploadMs'] as const) {
    const value = provided?.[name];
    if (value === undefined) continue;
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new InvalidClientConfigError(
        `Label309Client: timeouts.${name} must be a positive whole number of milliseconds.`,
      );
    }
    resolved[name] = value;
  }
  return resolved;
}

/** What the signal was aborted with, or the platform's `AbortError` if nothing. */
export function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException('This operation was aborted', 'AbortError');
}

/** A sleep that ends early, rejecting with the abort reason, when `signal` fires. */
export function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortReason(signal));
      return;
    }
    const onAbort = (): void => {
      timer.cancel();
      reject(abortReason(signal!));
    };
    const timer = after(ms, () => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    });
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

// Failures of the exchange itself (the connection could not be made or broke
// before the answer was complete), as opposed to an answer the gateway gave.
// They are remembered by identity so the caller still receives the platform's
// own error object, untouched.
const exchangeFailures = new WeakSet<object>();

function exchangeFailure(error: unknown): object {
  const failure =
    typeof error === 'object' && error !== null
      ? error
      : new Error('the request could not be completed', { cause: error });
  exchangeFailures.add(failure);
  return failure;
}

// Error codes a runtime attaches when the request can never succeed as
// configured: the peer's certificate is not acceptable, or the URL/arguments
// are not usable. Repeating such a request only delays the report.
const UNRECOVERABLE_CODE =
  /CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|HOSTNAME_MISMATCH|INVALID_CA|ERR_TLS|ERR_SSL|ERR_INVALID_(URL|ARG|PROTOCOL)|UND_ERR_INVALID_ARG/;

/**
 * Whether a failed exchange is one that repeating cannot fix: a rejected TLS
 * certificate or an unusable URL/argument. Runtimes that expose a failure code
 * (Node) are recognised; a runtime that reports every failure alike (browsers)
 * leaves nothing to tell apart, and the failure counts as a passing one.
 */
export function isUnrecoverableExchangeFailure(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 5 && typeof current === 'object' && current !== null; depth++) {
    const code = (current as { code?: unknown }).code;
    if (typeof code === 'string' && UNRECOVERABLE_CODE.test(code)) return true;
    current = (current as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Whether a failure is worth repeating the same request for: the exchange
 * broke or ran out of time, the gateway answered 408, 429 or 5xx, or a storage
 * backend reported itself momentarily unavailable for every refused file.
 * Everything else is a verdict, and asking again would only repeat it.
 */
export function isTransient(error: unknown): boolean {
  if (error instanceof RequestTimeoutError) return true;
  if (error instanceof Label309HttpError) {
    return error.httpStatus === 408 || error.httpStatus === 429 || error.httpStatus >= 500;
  }
  if (error instanceof PartialUploadError) {
    return error.failed.every((entry) => entry.error.code === 'service-unavailable');
  }
  return (
    typeof error === 'object' &&
    error !== null &&
    exchangeFailures.has(error) &&
    !isUnrecoverableExchangeFailure(error)
  );
}

/** Retries a repeatable call is given when the caller names no other count. */
export const DEFAULT_MAX_RETRIES = 4;

/**
 * Pause before each retry, in order. A count above the ladder's length keeps
 * using its last step.
 */
const RETRY_WAITS_MS = [250, 500, 1_000, 2_000] as const;

function retryWaitMs(retry: number, error: unknown): number {
  const step = RETRY_WAITS_MS[Math.min(retry, RETRY_WAITS_MS.length - 1)]!;
  // A gateway that says when to come back is never asked sooner.
  const asked = error instanceof Label309HttpError ? error.retryAfterSeconds : undefined;
  return asked === undefined ? step : Math.max(step, asked * 1000);
}

/**
 * Run `attempt`, repeating it after a transient failure up to `maxRetries`
 * times. The failure of the last attempt, or the first definitive one, is
 * rethrown unchanged. Only calls the gateway treats as repeatable belong here.
 */
export async function withRetries<T>(
  attempt: () => Promise<T>,
  options: { readonly maxRetries: number; readonly signal?: AbortSignal | undefined },
): Promise<T> {
  for (let retry = 0; ; retry++) {
    try {
      return await attempt();
    } catch (error) {
      if (options.signal?.aborted || retry >= options.maxRetries || !isTransient(error)) {
        throw error;
      }
      await sleep(retryWaitMs(retry, error), options.signal);
    }
  }
}

export type JsonObject = Record<string, unknown>;

/**
 * A 2xx answer: its status, the endpoint it came from, and its parsed body
 * (`undefined` when the body was empty or not JSON). The readers return a
 * value of the asked shape or throw the `MalformedResponseError` for this
 * answer, so an endpoint states what it relies on in one line per field.
 */
export class GatewayReply {
  constructor(
    public readonly status: number,
    public readonly endpoint: string,
    public readonly body: unknown,
  ) {}

  malformed(): MalformedResponseError {
    return new MalformedResponseError({ httpStatus: this.status, endpoint: this.endpoint });
  }

  /** `value` as a JSON object (not an array, not `null`). */
  asObject(value: unknown): JsonObject {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      throw this.malformed();
    }
    return value as JsonObject;
  }

  /** The body as a JSON object. */
  object(): JsonObject {
    return this.asObject(this.body);
  }

  /** A non-empty string member. */
  string(from: JsonObject, key: string): string {
    const value = from[key];
    if (typeof value !== 'string' || value === '') throw this.malformed();
    return value;
  }

  /** An array member. */
  array(from: JsonObject, key: string): unknown[] {
    const value = from[key];
    if (!Array.isArray(value)) throw this.malformed();
    return value as unknown[];
  }

  /** A non-negative whole-number member. */
  count(from: JsonObject, key: string): number {
    const value = from[key];
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
      throw this.malformed();
    }
    return value;
  }
}

export interface GatewayRequest {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  /** Bare resource suffix appended to the base URL, e.g. `/poe/quote`. */
  readonly path: string;
  readonly query?: URLSearchParams;
  /** A JSON body. */
  readonly json?: unknown;
  /** A non-JSON body; its content type comes from `headers` or from the body itself. */
  readonly body?: Blob | FormData;
  readonly headers?: Readonly<Record<string, string>>;
  readonly idempotencyKey?: string | undefined;
  /** Time limit of this request; the client's `requestMs` when omitted. */
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal | undefined;
}

export class GatewayTransport {
  /** Gateway base URL, version segment included, without a trailing slash. */
  public readonly baseUrl: string;
  public readonly timeouts: ClientTimeouts;
  readonly #apiKey: string | undefined;
  readonly #fetch: FetchImpl;

  constructor(config: Label309ClientConfig) {
    this.#fetch = resolveFetch(config.fetch);
    this.baseUrl = resolveBaseUrl(config);
    this.timeouts = resolveTimeouts(config.timeouts);
    this.#apiKey = resolveApiKey(config.apiKey);
  }

  /**
   * Send a request and read its whole answer within the request's time limit.
   *
   * Resolves with the reply on 2xx. Rejects with the typed `Label309HttpError`
   * on any other status, with `RequestTimeoutError` when the limit elapses, with
   * the caller's abort reason when `signal` fires, and with the platform's own
   * error when the exchange breaks. An idempotency key that cannot travel in a
   * header rejects with a `TypeError` before anything is sent.
   */
  async request(spec: GatewayRequest): Promise<GatewayReply> {
    const callerSignal = spec.signal;
    if (callerSignal?.aborted) throw abortReason(callerSignal);
    assertIdempotencyKey(spec.idempotencyKey);

    const timeoutMs = spec.timeoutMs ?? this.timeouts.requestMs;
    const controller = new AbortController();
    let limit: Timer | undefined;
    let onCallerAbort: (() => void) | undefined;
    // The limit and the caller's abort settle the race themselves instead of
    // waiting for `fetch` to notice the signal: a plugged-in transport that
    // ignores it must not keep the call hanging.
    const interrupted = new Promise<never>((_, reject) => {
      limit = after(timeoutMs, () => {
        const error = new RequestTimeoutError({ endpoint: spec.path, timeoutMs });
        reject(error);
        controller.abort(error);
      });
      onCallerAbort = (): void => {
        const reason = abortReason(callerSignal!);
        reject(reason);
        controller.abort(reason);
      };
      callerSignal?.addEventListener('abort', onCallerAbort, { once: true });
    });

    try {
      return await Promise.race([this.#exchange(spec, controller.signal), interrupted]);
    } finally {
      limit?.cancel();
      if (onCallerAbort !== undefined) callerSignal?.removeEventListener('abort', onCallerAbort);
    }
  }

  /**
   * Open the response of a long-lived stream and hand it back unread. No time
   * limit applies here: a stream has no natural end, so its reader decides when
   * silence means a dead connection.
   */
  async openStream(spec: {
    readonly path: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly signal: AbortSignal;
  }): Promise<Response> {
    const headers = new Headers(spec.headers);
    if (this.#apiKey !== undefined) headers.set('authorization', `Bearer ${this.#apiKey}`);
    try {
      return await this.#fetch(`${this.baseUrl}${spec.path}`, {
        method: 'GET',
        headers,
        signal: spec.signal,
      });
    } catch (error) {
      if (spec.signal.aborted) throw error;
      throw exchangeFailure(error);
    }
  }

  async #exchange(spec: GatewayRequest, signal: AbortSignal): Promise<GatewayReply> {
    const query = spec.query?.toString() ?? '';
    const url = `${this.baseUrl}${spec.path}${query === '' ? '' : `?${query}`}`;
    const body = spec.json !== undefined ? JSON.stringify(spec.json) : spec.body;

    let response: Response;
    let text: string;
    try {
      response = await this.#fetch(url, {
        method: spec.method,
        headers: this.#headers(spec),
        ...(body !== undefined ? { body } : {}),
        signal,
      });
      text = await response.text();
    } catch (error) {
      if (signal.aborted) throw error;
      throw exchangeFailure(error);
    }
    if (!response.ok) throw httpErrorFrom(response.status, response.headers, text);
    return new GatewayReply(response.status, spec.path, parseJsonBody(text));
  }

  #headers(spec: GatewayRequest): Headers {
    const headers = new Headers({ accept: 'application/json' });
    // A body the caller supplies ready-made names its own content type (a
    // multipart form must, since only the platform knows its boundary).
    if (spec.body === undefined) headers.set('content-type', 'application/json');
    for (const [name, value] of Object.entries(spec.headers ?? {})) headers.set(name, value);
    if (this.#apiKey !== undefined) headers.set('authorization', `Bearer ${this.#apiKey}`);
    if (spec.idempotencyKey !== undefined) headers.set('idempotency-key', spec.idempotencyKey);
    return headers;
  }
}
