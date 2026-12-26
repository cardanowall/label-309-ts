// The typed failures of the network layer.
//
// They are told apart by their `code`, never by class identity: the package
// ships several entry points in two module formats, so an error thrown by a
// caller's transport may be an instance of another copy of the class.

function hasCode(e: unknown, code: string): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === code;
}

/** A call targeted a host on the deny list. Nothing was sent. */
export class DenyHostError extends Error {
  readonly code = 'SERVICE_INDEPENDENCE_VIOLATION';
  readonly host: string;
  readonly url: string;
  constructor(host: string, url: string) {
    super(`the host ${host} is on the deny list`);
    this.name = 'DenyHostError';
    this.host = host;
    this.url = url;
  }
}

export function isDenyHostError(e: unknown): e is DenyHostError {
  return hasCode(e, 'SERVICE_INDEPENDENCE_VIOLATION');
}

/** The address is not one a run may call: only http(s), and only the three purposes. */
export class UnsupportedTargetError extends Error {
  readonly code = 'URI_TARGET_FORBIDDEN';
  readonly url: string;
  constructor(url: string, message: string) {
    super(message);
    this.name = 'UnsupportedTargetError';
    this.url = url;
  }
}

/**
 * A limit of the whole run was reached. No later call of the run can succeed
 * either, so the caller stops asking.
 */
export class RunLimitError extends Error {
  readonly code = 'RUN_LIMIT_REACHED';
  readonly limit: 'runTimeoutMs' | 'maxTotalFetchBytes' | 'maxFetchAttempts';
  readonly value: number;
  constructor(limit: RunLimitError['limit'], value: number) {
    super(
      limit === 'runTimeoutMs'
        ? `the run reached its time limit of ${value} ms (limits.runTimeoutMs)`
        : limit === 'maxTotalFetchBytes'
          ? `the run reached its limit of ${value} content bytes (limits.maxTotalFetchBytes)`
          : `the run reached its limit of ${value} content requests (limits.maxFetchAttempts)`,
    );
    this.name = 'RunLimitError';
    this.limit = limit;
    this.value = value;
  }
}

export function isRunLimitError(e: unknown): e is RunLimitError {
  return hasCode(e, 'RUN_LIMIT_REACHED');
}

/** The body of an answer is larger than the call accepts. Reading stopped there. */
export class BodyTooLargeError extends Error {
  readonly code = 'OUTBOUND_BODY_TOO_LARGE';
  readonly url: string;
  readonly limitBytes: number;
  constructor(url: string, limitBytes: number) {
    super(`the answer is larger than ${limitBytes} bytes`);
    this.name = 'BodyTooLargeError';
    this.url = url;
    this.limitBytes = limitBytes;
  }
}

export function isBodyTooLargeError(e: unknown): e is BodyTooLargeError {
  return hasCode(e, 'OUTBOUND_BODY_TOO_LARGE');
}

/** One call took longer than a limit allows. */
export class OutboundTimeoutError extends Error {
  readonly code = 'OUTBOUND_TIMEOUT';
  readonly limit: 'connectTimeoutMs' | 'idleTimeoutMs' | 'explorerTimeoutMs';
  constructor(limit: OutboundTimeoutError['limit'], message: string) {
    super(message);
    this.name = 'OutboundTimeoutError';
    this.limit = limit;
  }
}

export function isOutboundTimeoutError(e: unknown): e is OutboundTimeoutError {
  return hasCode(e, 'OUTBOUND_TIMEOUT');
}

/** The answer is a redirect that is not followed. */
export class RedirectRefusedError extends Error {
  readonly code = 'OUTBOUND_REDIRECT_REFUSED';
  constructor(message: string) {
    super(message);
    this.name = 'RedirectRefusedError';
  }
}

/** The request failed on the way: no connection, or an answer that broke off. */
export class OutboundFailedError extends Error {
  readonly code = 'OUTBOUND_FAILED';
  constructor(message: string) {
    super(message);
    this.name = 'OutboundFailedError';
  }
}
