import { AccountNamespace } from './account';
import { PoeNamespace } from './poe';
import { RecordsNamespace } from './records';
import { GatewayTransport } from './transport';
import type { Label309ClientConfig } from './types';

export class Label309Client {
  public readonly poe: PoeNamespace;
  public readonly records: RecordsNamespace;
  public readonly account: AccountNamespace;

  /**
   * Construct a client against a Label 309 gateway.
   *
   * `config.baseUrl` is required and is used verbatim: the client is
   * gateway-agnostic and binds to no particular deployment. It must include
   * the API version segment (e.g. `https://gateway.example.com/api/v1`); the
   * client appends only the bare resource suffix (`/records`, `/poe/quote`,
   * …), so the version and any proxy path prefix live entirely in this value.
   * At most one trailing slash is stripped. A missing or empty `baseUrl`
   * throws `InvalidClientConfigError`: there is nowhere to send requests.
   *
   * `config.apiKey`, when supplied, is an opaque bearer token sent verbatim as
   * `Authorization: Bearer <apiKey>`. It is never parsed or used to infer the
   * URL (any gateway may issue keys in its own format), and it is held where
   * printing or serialising the client cannot reach it. A key that a request
   * header cannot carry (anything but visible ASCII, such as a pasted line
   * break) throws `InvalidClientConfigError`, which never quotes the key.
   * Omit it for anonymous read-only access.
   *
   * `config.timeouts` adjusts the per-request time limits; see
   * `ClientTimeouts`.
   *
   * PoE submissions debit the gateway's own balance model. Acquire a price lock
   * via `client.poe.quote(...)` first; the resulting `quote_id` is consumed by
   * the publish call.
   */
  constructor(config: Label309ClientConfig) {
    // One transport for the whole client: every namespace sends through the
    // same base URL, credential, time limits and retry policy.
    const transport = new GatewayTransport(config);
    this.poe = new PoeNamespace(transport);
    this.records = new RecordsNamespace(transport);
    this.account = new AccountNamespace(transport);
  }
}
