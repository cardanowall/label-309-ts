// Raised when a gateway answers 2xx but the body is not an answer the client
// can rely on: it is empty, it is not JSON, or it lacks a field the call needs
// (a quote without an id, an upload entry that is neither stored, refused nor
// accepted, …). Treating such a body as success would hand the caller
// `undefined` where a URI or an id belongs, so the call fails here instead.
//
// The error names the HTTP status and the endpoint path only. It never carries
// the response body or the API key, so it is safe to log.

export class MalformedResponseError extends Error {
  /** The 2xx status the gateway answered with. */
  public readonly httpStatus: number;
  /** The resource suffix the request went to, e.g. `/poe/quote`. */
  public readonly endpoint: string;

  constructor(args: { httpStatus: number; endpoint: string }) {
    super(
      `the gateway answered ${args.httpStatus} on ${args.endpoint} with a body the client cannot use`,
    );
    this.name = 'MalformedResponseError';
    this.httpStatus = args.httpStatus;
    this.endpoint = args.endpoint;
  }
}
