// The claim of a Merkle commitment: the leaves-list document its URIs point
// to (or the one the caller supplied) folds to the root on chain, with the
// leaf count on chain.
//
// The document is the canonical-CBOR leaves list and nothing else. What a
// document that fails means follows the rule for all claim bytes: an
// attributable one is held against the record, any other against the gateway
// that served it.
//
// A commitment whose document cannot be obtained is MERKLE_LEAVES_UNAVAILABLE.
// Its severity depends on the rest of the record (a warning beside another
// verified content commitment, an error when it leaves the record with none),
// so it is returned to the caller, who knows the whole picture.

import { decodeLeavesList, MerkleLeavesListError } from '@cardanowall/crypto-core/merkle';
import { compareCt } from '@cardanowall/crypto-core/util';
import type { ErrorCode, MerkleCommit } from '@cardanowall/poe-standard';

import { limitMessage, walkClaim, type ClaimContext, type Judgement } from './content';
import { inMemory } from './digests';
import type { IssuePath } from './issues';
import type { ContentCheck } from './types';

const MERKLE_ALG = 'rfc9162-sha256';

export interface MerkleCommitOutcome {
  readonly contentCheck: ContentCheck;
  /** The path of a commitment whose leaves list could not be obtained. */
  readonly unavailable?: IssuePath;
}

const DOCUMENT_FAULT: Readonly<Record<string, string>> = {
  SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED:
    'the leaves list declares a format this verifier does not read',
  SCHEMA_MERKLE_LEAVES_MALFORMED: 'the bytes are not a well-formed leaves list',
  SCHEMA_MERKLE_LEAF_COUNT_MISMATCH:
    'the leaves list holds another number of leaves than it declares',
  MERKLE_ROOT_MISMATCH: 'the leaves of the list do not fold to the root the list declares',
};

// A checkpoint of a tiled log is text: an origin line, the tree size in
// decimal, the root hash in base64. A producer of a very large tree may point
// a commitment at one instead of a leaves list; this verifier does not read
// tiles, and says so rather than calling the document malformed.
function looksLikeCheckpoint(bytes: Uint8Array): boolean {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return false;
  }
  const lines = text.split('\n');
  return (
    lines.length >= 4 &&
    lines[0] !== '' &&
    /^(0|[1-9][0-9]*)$/.test(lines[1]!) &&
    /^[A-Za-z0-9+/]{43}=$/.test(lines[2]!)
  );
}

function judgeLeavesList(bytes: Uint8Array, commit: MerkleCommit): Judgement<true, never> {
  let decoded;
  try {
    decoded = decodeLeavesList(bytes);
  } catch (e) {
    const code: ErrorCode =
      e instanceof MerkleLeavesListError ? e.code : 'SCHEMA_MERKLE_LEAVES_MALFORMED';
    if (code === 'SCHEMA_MERKLE_LEAVES_MALFORMED' && looksLikeCheckpoint(bytes)) {
      return {
        kind: 'reject',
        code: 'MERKLE_UNSUPPORTED',
        message:
          'the commitment points at a checkpoint of a tiled log, which this verifier does not read',
      };
    }
    return { kind: 'reject', code, message: DOCUMENT_FAULT[code]! };
  }
  // The decoder has folded the leaves to the root the document declares; what
  // is left is to compare the document with the chain, count first.
  if (BigInt(decoded.leafCount) !== BigInt(commit.leaf_count)) {
    return {
      kind: 'reject',
      code: 'SCHEMA_MERKLE_LEAF_COUNT_MISMATCH',
      message: `the leaves list holds ${decoded.leafCount} leaves and the commitment on chain declares ${commit.leaf_count}`,
    };
  }
  if (!compareCt(decoded.root, commit.root)) {
    return {
      kind: 'reject',
      code: 'MERKLE_ROOT_MISMATCH',
      message: 'the leaves list folds to another root than the commitment on chain',
    };
  }
  return { kind: 'accept', value: true };
}

export async function checkMerkleCommit(args: {
  readonly commit: MerkleCommit;
  readonly commitIndex: number;
  /** A leaves list the caller supplied for this commitment. */
  readonly supplied: Uint8Array | undefined;
  /** Whether the record also makes an `items[]` content claim. */
  readonly recordHasItems: boolean;
  readonly ctx: ClaimContext;
}): Promise<MerkleCommitOutcome> {
  const { commit, ctx } = args;
  const basePath: IssuePath = ['merkle', args.commitIndex];

  // Not being able to check a commitment is no fault of a record that makes
  // another content claim; it is one of a record that makes no other.
  const unsupported = (message: string): MerkleCommitOutcome => {
    ctx.issues.add(
      'MERKLE_UNSUPPORTED',
      basePath,
      message,
      args.recordHasItems ? {} : { severity: 'error', issueClass: 'record' },
    );
    return { contentCheck: 'not_checked' };
  };
  if (commit.alg !== MERKLE_ALG) {
    return unsupported('the commitment uses an algorithm this verifier does not implement');
  }

  const outcome = await walkClaim({
    ctx,
    claim: { kind: 'merkle', index: args.commitIndex },
    uris: commit.uris ?? [],
    supplied: args.supplied,
    what: 'leaves list',
    taking: inMemory,
    judge: (bytes) => judgeLeavesList(bytes, commit),
  });
  switch (outcome.kind) {
    case 'accepted':
      return { contentCheck: 'checked' };
    case 'condemned':
      if (outcome.code === 'MERKLE_UNSUPPORTED') return unsupported(outcome.message);
      ctx.issues.add(outcome.code, basePath, outcome.message);
      return { contentCheck: 'mismatched' };
    case 'unavailable':
      if (outcome.limit === null) return { contentCheck: 'not_checked', unavailable: basePath };
      ctx.issues.add(
        'CONTENT_FETCH_LIMIT_EXCEEDED',
        basePath,
        limitMessage('leaves list', outcome.limit),
      );
      return { contentCheck: 'not_checked' };
    default:
      // Fetching is off and nothing was supplied: the claim was not looked at.
      return { contentCheck: 'not_checked' };
  }
}
