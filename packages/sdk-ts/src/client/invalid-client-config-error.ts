// Raised synchronously from the Label309Client constructor when the config
// cannot be resolved into a usable client. Two things trigger it:
//
//   - a missing or empty `baseUrl`. The client is gateway-agnostic and has no
//     default deployment, so a full base URL — including the API version
//     segment, e.g. `https://gateway.example.com/api/v1` — must always be
//     supplied;
//   - a `timeouts` value that is not a positive whole number of milliseconds;
//   - an `apiKey` with a character that cannot travel in a request header
//     (a space, a line break, anything outside visible ASCII). The key is
//     otherwise opaque, and the message never contains it.

export class InvalidClientConfigError extends Error {
  public readonly code = 'INVALID_CLIENT_CONFIG' as const;
  constructor(message: string) {
    super(message);
    this.name = 'InvalidClientConfigError';
  }
}
