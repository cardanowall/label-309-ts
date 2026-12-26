// Decrypting a sealed item (recipient verifier).
//
// The ciphertext is obtained like any other bytes of a claim, and every
// credential of the keyring that fits the item's key path is tried on every
// copy. What a failure means:
//
//   * no slot accepts the key (WRONG_RECIPIENT_KEY): the caller is not a
//     recipient. The slots are on chain, so no other copy of the ciphertext
//     changes it, and it says nothing against the record;
//   * the authenticated header does not hold (TAMPERED_HEADER): also decided
//     by on-chain data, and it does condemn the record;
//   * the stream is broken under a key that is proven right
//     (TAMPERED_CIPHERTEXT): the copy is bad. That condemns the record when
//     the copy is attributable, and the gateway otherwise;
//   * on the passphrase path, the key does not reproduce the commitment at
//     the head of the blob: a mistyped passphrase and an altered blob look
//     the same. Unless another copy proves the passphrase right, the run
//     cannot tell, and the record is not condemned;
//   * it decrypts, and the plaintext does not have the item's digests
//     (URI_INTEGRITY_MISMATCH): the sender sealed something else than the
//     record claims.
//
// The outcome does not depend on the order of the credentials: on each copy
// they are tried until one is proven right, and the strongest finding wins.
//
// A passphrase is turned into a key by Argon2id, which is made to be slow
// and to take memory, and a record decides how many items ask for it. So a
// key is derived only once a ciphertext that could be one is in hand, once
// per item and passphrase, and never after the time of the run is up: the
// item then ends like every claim a limit of the run cuts.

import { errorCodeRegistryIndex, type ErrorCode, type ItemEntry } from '@cardanowall/poe-standard';

import { walkClaim, type ClaimContext, type Judgement } from './content';
import { inMemory } from './digests';
import type { IssuePath } from './issues';
import {
  deriveKey,
  isShorterThanAnyBlob,
  isSlotsPath,
  openWithKey,
  openWithRecipientKeys,
  passphraseRefusal,
  type InputFailure,
  type OpenOutcome,
} from './sealed-open';
import type { ContentCheck, DecryptionOutcome, OnPlaintext } from './types';

export interface ItemDecryptionResult {
  readonly contentCheck: ContentCheck;
  readonly decryption: DecryptionOutcome;
}

// A finding that settles the item, whoever served the copy. Three of them are
// about the envelope and the credential, which no other copy changes. The
// fourth, another plaintext, is about a copy that opened under the
// authenticated envelope: that attributes it to the record by itself.
type Final = Extract<
  OpenOutcome,
  { kind: 'other_plaintext' | 'not_a_recipient' | 'header_altered' | 'refused' }
>;

const STREAM_BROKEN = 'the bytes are not an intact ciphertext of this item: they do not decrypt';
const TYPO_OR_TAMPERING =
  'no passphrase of the keyring opens the ciphertext: either the passphrase is wrong, or the ciphertext was altered. The bytes cannot tell the two apart';

// Every credential on one copy; the strongest finding wins.
function judgeCopy(outcomes: ReadonlyArray<OpenOutcome>): Judgement<Uint8Array, Final> {
  const find = <K extends OpenOutcome['kind']>(kind: K) =>
    outcomes.find((o): o is Extract<OpenOutcome, { kind: K }> => o.kind === kind);

  const opened = find('opened');
  if (opened !== undefined) return { kind: 'accept', value: opened.plaintext };
  const final =
    find('other_plaintext') ?? find('header_altered') ?? find('not_a_recipient') ?? find('refused');
  if (final !== undefined) return { kind: 'final', value: final };
  if (find('stream_broken') !== undefined) {
    return { kind: 'reject', code: 'TAMPERED_CIPHERTEXT', message: STREAM_BROKEN };
  }
  return {
    kind: 'reject',
    code: 'TAMPERED_CIPHERTEXT',
    message: TYPO_OR_TAMPERING,
    unsure: true,
  };
}

export async function decryptItem(args: {
  readonly item: ItemEntry;
  readonly itemIndex: number;
  readonly recipientSecretKeys: ReadonlyArray<Uint8Array>;
  readonly passphrases: ReadonlyArray<string>;
  /** Ciphertext the caller supplied for this item. */
  readonly supplied: Uint8Array | undefined;
  readonly onPlaintext: OnPlaintext | undefined;
  readonly ctx: ClaimContext;
}): Promise<ItemDecryptionResult> {
  const { item, itemIndex, ctx } = args;
  const itemPath: IssuePath = ['items', itemIndex];
  const encPath: IssuePath = [...itemPath, 'enc'];
  const enc: unknown = item.enc;
  const slots = isSlotsPath(enc);

  const unopened = (code: ErrorCode): ItemDecryptionResult => ({
    contentCheck: 'not_checked',
    decryption: { decrypted: false, code },
  });

  const reportFinal = (finding: Final): ItemDecryptionResult => {
    switch (finding.kind) {
      case 'other_plaintext':
        ctx.issues.add(
          'URI_INTEGRITY_MISMATCH',
          itemPath,
          'the ciphertext decrypts, and the plaintext does not have the digests the item commits to: what was sealed is not what the record claims',
        );
        return {
          contentCheck: 'mismatched',
          decryption: { decrypted: true, plaintextHashOk: false, code: 'URI_INTEGRITY_MISMATCH' },
        };
      case 'not_a_recipient':
        ctx.issues.add(
          'WRONG_RECIPIENT_KEY',
          encPath,
          'no slot of the item accepts a recipient key of the keyring: the key is not a recipient of this item',
        );
        return unopened('WRONG_RECIPIENT_KEY');
      case 'header_altered':
        ctx.issues.add(
          'TAMPERED_HEADER',
          encPath,
          'a slot opened, and the authenticated header of the envelope does not hold',
        );
        return unopened('TAMPERED_HEADER');
      case 'refused':
        if (!refused.includes(finding)) refused.push(finding);
        return unopened(reportRefused()!);
    }
  };

  // The two key paths exclude each other on a valid record, and each takes
  // one shape of credential.
  if ((slots ? args.recipientSecretKeys : args.passphrases).length === 0) {
    ctx.issues.add(
      'WRONG_DECRYPTION_INPUT_SHAPE',
      encPath,
      slots
        ? 'the item is sealed to recipient keys and the keyring holds none'
        : 'the item is sealed to a passphrase and the keyring holds none',
    );
    return unopened('WRONG_DECRYPTION_INPUT_SHAPE');
  }
  if (args.supplied === undefined && !ctx.fetchContent) {
    return { contentCheck: 'not_checked', decryption: { decrypted: false } };
  }

  // A passphrase that cannot be used at all is known before anything is
  // fetched.
  const refused: InputFailure[] = [];
  const usable = slots
    ? []
    : args.passphrases.filter((passphrase) => {
        const failure = passphraseRefusal(passphrase);
        if (failure !== null) refused.push(failure);
        return failure === null;
      });
  // Reported only when nothing opened the item: one credential that works
  // makes the others' failures irrelevant.
  const reportRefused = (): ErrorCode | undefined => {
    const codes = [...new Set(refused.map((r) => r.code))].sort(
      (a, b) => errorCodeRegistryIndex(a) - errorCodeRegistryIndex(b),
    );
    for (const code of codes) {
      ctx.issues.add(code, encPath, refused.find((r) => r.code === code)!.message);
    }
    return codes[0];
  };
  if (!slots && usable.length === 0) return unopened(reportRefused()!);

  // The keys of this item, each derived when a copy first asks for it.
  const keys = new Map<string, Uint8Array | null>();
  const keyOf = async (passphrase: string): Promise<Uint8Array | null> => {
    const known = keys.get(passphrase);
    if (known !== undefined) return known;
    // Throws when the caller gave up, and the limit of the run when its time
    // is up.
    ctx.egress.checkRun();
    const derived = await deriveKey({ enc, passphrase });
    if (derived.kind === 'refused') refused.push(derived);
    const key = derived.kind === 'key' ? derived.cek : null;
    keys.set(passphrase, key);
    return key;
  };

  const openWithPassphrases = async (blob: Uint8Array): Promise<OpenOutcome[]> => {
    // No key opens bytes that are too short to be a blob: none is derived.
    if (isShorterThanAnyBlob(blob)) return [{ kind: 'stream_broken' }];
    const outcomes: OpenOutcome[] = [];
    for (const passphrase of usable) {
      const cek = await keyOf(passphrase);
      if (cek === null) continue;
      const outcome = openWithKey({ enc, hashes: item.hashes, blob, cek });
      outcomes.push(outcome);
      // A passphrase whose key the blob commits to is the right one: no
      // other can be, so no other key is worth deriving for this copy.
      if (outcome.kind !== 'key_commitment_mismatch') break;
    }
    // Every passphrase was refused at derivation: the copy was not judged.
    return outcomes.length > 0 ? outcomes : [refused[0]!];
  };

  const outcome = await walkClaim({
    ctx,
    claim: { kind: 'items', index: itemIndex },
    uris: item.uris ?? [],
    supplied: args.supplied,
    what: 'ciphertext',
    taking: inMemory,
    judge: async (blob) =>
      judgeCopy(
        slots
          ? [
              openWithRecipientKeys({
                enc,
                hashes: item.hashes,
                ciphertext: blob,
                secretKeys: args.recipientSecretKeys,
              }),
            ]
          : await openWithPassphrases(blob),
      ),
  });

  switch (outcome.kind) {
    case 'accepted':
      // The one moment plaintext leaves the verifier: decrypted, and proven
      // to be what the record commits to. A caller who gave up while the key
      // was derived gets none.
      ctx.signal?.throwIfAborted();
      await args.onPlaintext?.(itemIndex, outcome.value);
      return { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } };

    case 'condemned':
      // Attributable ciphertext that a proven key cannot open.
      ctx.issues.add(outcome.code, encPath, outcome.message, { issueClass: 'record' });
      return { contentCheck: 'mismatched', decryption: { decrypted: false, code: outcome.code } };

    case 'final':
      return reportFinal(outcome.value);

    case 'undecided':
      reportRefused();
      ctx.issues.add(outcome.code, encPath, outcome.message, { issueClass: 'run' });
      return unopened(outcome.code);

    case 'unavailable': {
      reportRefused();
      const code: ErrorCode =
        outcome.limit !== null ? 'CONTENT_FETCH_LIMIT_EXCEEDED' : 'CIPHERTEXT_UNAVAILABLE';
      ctx.issues.add(
        code,
        itemPath,
        outcome.limit !== null
          ? `the ciphertext was not opened: ${outcome.limit}`
          : 'no ciphertext was supplied and no URI of the item yielded one that opens; decryption could not proceed',
      );
      return unopened(code);
    }

    case 'not_attempted':
      return { contentCheck: 'not_checked', decryption: { decrypted: false } };
  }
}
