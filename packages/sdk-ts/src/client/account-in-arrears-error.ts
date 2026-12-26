// 402 account-in-arrears — the account owes the gateway money (a reversed
// payment, such as a chargeback or a refund clawback, drove its balance below
// zero), so it may not publish anything until the debt is cleared. Distinct
// from `insufficient-funds`: that is a non-negative balance merely too small
// for one operation, where topping up the difference lets the same request
// through. Here every publish is refused, whatever it costs, until a top-up
// brings the balance back to zero or above. Reads are unaffected.
//
// Wire-format extension members (RFC 7807 §3.2). Money fields land as decimal
// strings so JSON parsing preserves bigint precision:
//
//   {
//     "balance_usd_micros": "<negative decimal string: minus the amount owed>",
//     "top_up_url":         "<gateway-provided URL, optional>"
//   }
//
// There is no `required_usd_micros`: the refusal is account-wide, not priced
// against the request.
//
// Field-name mapping (wire → SDK):
//   balance_usd_micros → balanceUsdMicros (string → bigint, negative)
//   top_up_url         → topUpUrl         (snake_case → camelCase)
//
// Idempotency contract: like every 402 this is non-committing — the gateway
// does NOT cache the response under the request's Idempotency-Key, so after
// the debt is cleared the consumer MAY retry with the SAME Idempotency-Key.

import { Label309HttpError, type Label309HttpErrorInit } from './http-error';

function readBigIntString(value: unknown): bigint | undefined {
  if (typeof value !== 'string') return undefined;
  if (!/^-?[0-9]+$/.test(value)) return undefined;
  try {
    return BigInt(value);
  } catch {
    return undefined;
  }
}

function readString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

export class AccountInArrearsError extends Label309HttpError {
  /** The effective balance in USD micros: negative by the amount owed. */
  public readonly balanceUsdMicros: bigint | undefined;
  public readonly topUpUrl: string | undefined;

  constructor(init: Label309HttpErrorInit) {
    super(init);
    this.name = 'AccountInArrearsError';
    this.balanceUsdMicros = readBigIntString(this.extensions['balance_usd_micros']);
    this.topUpUrl = readString(this.extensions['top_up_url']);
  }
}
