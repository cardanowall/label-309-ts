// `client.account.*` wraps the account read surface. The configured `baseUrl`
// carries the gateway version segment, so this method appends only the bare
// resource suffix:
//
//   GET /account/balance → account.balance()
//
// Auth is required (Bearer with `account:read` scope, or a session cookie when
// the gateway is browser-fronted). The configured API key is forwarded as
// `Authorization: Bearer …`.
//
// The balance is USD micro-cents carried as a decimal string on the wire
// (`balance_usd_micros`). The SDK preserves it verbatim as a string —
// `AccountBalance.balanceUsdMicros` — and never coerces it to a JS number, so
// the bigint value survives without precision loss.

import type { GatewayTransport } from './transport';
import type { AccountBalance } from './types';

// Whole micro-cents; a balance can be negative, so one leading minus is allowed.
const BALANCE_PATTERN = /^-?[0-9]+$/;

export class AccountNamespace {
  readonly #transport: GatewayTransport;

  constructor(transport: GatewayTransport) {
    this.#transport = transport;
  }

  /**
   * Fetch the caller's current prepaid USD balance.
   *
   * Returns `{ balanceUsdMicros }`, the gateway's `balance_usd_micros` field
   * (USD micro-cents as a decimal string). The string is preserved verbatim —
   * never parsed into a number — so no precision is lost. An account with no
   * ledger activity yet reads `"0"`.
   *
   * Requires authentication: 401 (UnauthorizedError) when anonymous, 403
   * (InsufficientScopeError) when the Bearer key lacks the `account:read`
   * scope. An answer whose balance is not a string of decimal digits rejects
   * with `MalformedResponseError`, so `BigInt(balanceUsdMicros)` is always safe.
   */
  async balance(): Promise<AccountBalance> {
    const reply = await this.#transport.request({ method: 'GET', path: '/account/balance' });
    const balance = reply.string(reply.object(), 'balance_usd_micros');
    if (!BALANCE_PATTERN.test(balance)) throw reply.malformed();
    return { balanceUsdMicros: balance };
  }
}
