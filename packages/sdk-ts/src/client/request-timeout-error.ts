// Raised when a request does not finish (headers and body) within its time
// limit. The limit is enforced by the client itself, so it holds for any
// `fetch` implementation the caller plugs in, including one that ignores abort
// signals.
//
// A timeout says nothing about whether the gateway acted on the request, so the
// upload helpers treat it like a dropped connection and retry the calls that
// are safe to repeat.

export class RequestTimeoutError extends Error {
  /** The resource suffix the request went to, e.g. `/poe/quote`. */
  public readonly endpoint: string;
  /** The limit that elapsed, in milliseconds. */
  public readonly timeoutMs: number;

  constructor(args: { endpoint: string; timeoutMs: number }) {
    super(`request to ${args.endpoint} did not finish within ${args.timeoutMs}ms`);
    this.name = 'RequestTimeoutError';
    this.endpoint = args.endpoint;
    this.timeoutMs = args.timeoutMs;
  }
}
