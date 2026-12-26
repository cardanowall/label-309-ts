// Raised by the priced publish helpers (the sealed submit and publish calls,
// `publishMerkle`) when a publish would cost more than the caller's cap:
// `maxUsdMicros`, or, for a sealed submit given a price preview and no explicit
// cap, the amount of that preview. Nothing has been spent when the initial
// quote breaches the cap. A breach found once the files are stored surfaces,
// for a sealed submit, inside a `SubmitSealedError` that carries the completed
// upload receipts.

/**
 * A publish would cost more than the caller's price cap.
 *
 * Money stays an integer in-process and a decimal string on the wire:
 * `quotedUsdMicros` is a decimal micro-USD string, `maxUsdMicros` the caller's
 * cap (1 USD = 1,000,000 micro-USD).
 */
export class MaxUsdExceededError extends Error {
  /**
   * The price that was held against the cap. Before anything is stored it is
   * the total of the gateway's quote. Once the files are stored it is what
   * their storage was charged plus what the publish would charge (the network
   * and service parts of the quote it would consume).
   */
  readonly quotedUsdMicros: string;
  /** The caller's cap in USD micro-cents. */
  readonly maxUsdMicros: bigint;

  constructor(args: { quotedUsdMicros: string; maxUsdMicros: bigint }) {
    super(
      `MAX_USD_EXCEEDED: the price of ${args.quotedUsdMicros} micro-USD exceeds the ` +
        `${args.maxUsdMicros} micro-USD cap`,
    );
    this.name = 'MaxUsdExceededError';
    this.quotedUsdMicros = args.quotedUsdMicros;
    this.maxUsdMicros = args.maxUsdMicros;
  }
}
