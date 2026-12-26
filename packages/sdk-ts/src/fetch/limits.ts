// The limits of one run: how long it waits and how much it reads.

/** Every limit is optional; an absent one takes its default. */
export interface VerifyLimits {
  /**
   * Establishing a connection. Default 10 000. `fetch` does not say when one
   * stands, so this and `idleTimeoutMs` bound the wait for the headers together.
   */
  readonly connectTimeoutMs?: number;
  /** The longest silence inside one call: no header, then no body byte. Default 30 000. */
  readonly idleTimeoutMs?: number;
  /** One whole call to a chain explorer, whose answers are small. Default 30 000. */
  readonly explorerTimeoutMs?: number;
  /** The whole run, every call included. Default 600 000; `null` for no limit. */
  readonly runTimeoutMs?: number | null;
  /**
   * The bytes of one fetch. Default 64 MiB. The content of an item without
   * `enc` is hashed while it arrives and never held, so for such content this
   * can be raised to any size without a cost in memory. A Merkle leaves list
   * and the ciphertext of a sealed item are held in memory whole, up to this
   * many bytes each.
   */
  readonly maxFetchBytes?: number;
  /** The content bytes of the whole run. Default 8 x `maxFetchBytes`; `null` for no limit. */
  readonly maxTotalFetchBytes?: number | null;
  /** The content requests of the whole run, redirect hops included. Default 256; `null` for no limit. */
  readonly maxFetchAttempts?: number | null;
}

export type ResolvedLimits = {
  readonly [K in keyof VerifyLimits]-?: Exclude<VerifyLimits[K], undefined>;
};

/** The byte ceiling of one fetch when the caller names none. */
export const DEFAULT_OUTBOUND_MAX_BYTES = 64 * 1024 * 1024;

/**
 * The ceiling of one explorer answer. The answers are a transaction and a few
 * numbers; anything larger is not an answer this verifier would use.
 */
export const EXPLORER_ANSWER_MAX_BYTES = 4 * 1024 * 1024;

export function resolveLimits(limits: VerifyLimits = {}): ResolvedLimits {
  const maxFetchBytes = limits.maxFetchBytes ?? DEFAULT_OUTBOUND_MAX_BYTES;
  return {
    connectTimeoutMs: limits.connectTimeoutMs ?? 10_000,
    idleTimeoutMs: limits.idleTimeoutMs ?? 30_000,
    explorerTimeoutMs: limits.explorerTimeoutMs ?? 30_000,
    runTimeoutMs: limits.runTimeoutMs === undefined ? 600_000 : limits.runTimeoutMs,
    maxFetchBytes,
    maxTotalFetchBytes:
      limits.maxTotalFetchBytes === undefined ? 8 * maxFetchBytes : limits.maxTotalFetchBytes,
    maxFetchAttempts: limits.maxFetchAttempts === undefined ? 256 : limits.maxFetchAttempts,
  };
}

/** The limits that may be `null`: `null` switches the limit off. */
export const NULLABLE_LIMITS: ReadonlySet<keyof VerifyLimits> = new Set<keyof VerifyLimits>([
  'runTimeoutMs',
  'maxTotalFetchBytes',
  'maxFetchAttempts',
]);

export const LIMIT_NAMES: ReadonlyArray<keyof VerifyLimits> = [
  'connectTimeoutMs',
  'idleTimeoutMs',
  'explorerTimeoutMs',
  'runTimeoutMs',
  'maxFetchBytes',
  'maxTotalFetchBytes',
  'maxFetchAttempts',
];
