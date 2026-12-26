// Terminal failure of a record: it reached the `failed` lifecycle status (the
// Cardano submission failed permanently and will not be retried by the
// gateway). Raised by `poe.wait()` when the watched record ends that way, and
// by `poe.publish()` when the gateway answers a publish with a record that has
// already failed for good (a repeat of bytes whose first submission ended that
// way): a 2xx carrying an id would otherwise read as success.
//
// The record's snapshot rides on the error so the caller can inspect its final
// state (tx hash, if one was ever assigned, request id, …) without a second
// call. From `poe.publish()` the snapshot is built from the publish answer,
// which has no block data or request id; those members are `null` / `0`.

import type { PoeStatusSnapshot } from './types';

export class PoeFailedError extends Error {
  /** The record's final projected snapshot (status is always `failed`). */
  public readonly snapshot: PoeStatusSnapshot;

  constructor(snapshot: PoeStatusSnapshot) {
    super(`PoE record ${snapshot.id} reached terminal status 'failed'`);
    this.name = 'PoeFailedError';
    this.snapshot = snapshot;
  }
}
