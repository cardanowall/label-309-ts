// The content claim of a plain item (one without `enc`): the bytes its URIs
// point to must have every digest of its `hashes`.
//
// The content is never held: its digests are computed while it arrives, so an
// item of any size is checked in constant memory, and the byte ceiling of a
// fetch can be raised to whatever a deployment is willing to read.
//
// An item that names no URI has nothing to fetch: its claim is `not_checked`
// and nothing is reported, because nothing was expected. A sealed item never
// comes here: its URIs hold ciphertext, and its claim is about the plaintext.

import type { ItemEntry } from '@cardanowall/poe-standard';

import { limitMessage, walkClaim, type ClaimContext, type Judgement } from './content';
import { asDigests, digestsMatchHashes } from './digests';
import type { ContentCheck } from './types';

export async function checkItemContent(args: {
  readonly item: ItemEntry;
  readonly itemIndex: number;
  readonly ctx: ClaimContext;
}): Promise<ContentCheck> {
  const { item, ctx } = args;
  const uris = item.uris ?? [];
  if (uris.length === 0) return 'not_checked';

  const basePath = ['items', args.itemIndex];
  const outcome = await walkClaim({
    ctx,
    claim: { kind: 'items', index: args.itemIndex },
    uris,
    supplied: undefined,
    what: 'content',
    taking: asDigests,
    judge: (digests): Judgement<true, never> =>
      digestsMatchHashes(digests, item.hashes)
        ? { kind: 'accept', value: true }
        : {
            kind: 'reject',
            code: 'URI_INTEGRITY_MISMATCH',
            message:
              'bytes that are provably the ones a URI of the item names do not have the digests the item commits to',
          },
  });
  switch (outcome.kind) {
    case 'accepted':
      return 'checked';
    case 'condemned':
      ctx.issues.add(outcome.code, basePath, outcome.message);
      return 'mismatched';
    case 'unavailable':
      if (outcome.limit !== null) {
        ctx.issues.add(
          'CONTENT_FETCH_LIMIT_EXCEEDED',
          basePath,
          limitMessage('content', outcome.limit),
        );
      } else {
        ctx.issues.add(
          'CONTENT_UNAVAILABLE',
          basePath,
          'no URI of the item yielded bytes with the digests the item commits to; the claim is unchecked',
        );
      }
      return 'not_checked';
    default:
      // Fetching is off: the claim was not looked at, and nothing failed.
      return 'not_checked';
  }
}
