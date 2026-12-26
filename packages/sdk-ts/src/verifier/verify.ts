// The Label 309 standalone verifier.
//
// `verifyTx` runs these steps in order; a step whose outcome forecloses the
// rest ends the run:
//
//   1.  Resolve the transaction through the explorer chain, as raw bytes.
//       Nothing found, or nothing usable: `unverifiable`.
//   2.  Bind the bytes to the transaction hash (done inside the resolver, per
//       answer). No answer survives: TX_INTEGRITY_MISMATCH, `unverifiable`.
//   3.  Unwrap the auxiliary data and reassemble the label 309 value. No
//       label 309: METADATA_NOT_FOUND, `failed`, because the bound
//       transaction itself proves the absence.
//   4.  Validate the record structurally. A run that will decrypt validates
//       as a recipient verifier, every other run as a public one.
//   5.  Check the confirmation depth. Below the threshold:
//       INSUFFICIENT_CONFIRMATIONS, `pending`, and nothing further runs,
//       because nothing computed over a transaction that may yet be orphaned
//       is final.
//   6.  Verify the record signatures.
//   7.  Fetch and check item content and Merkle leaves lists.
//   8.  Decrypt sealed items with the keyring.
//   9.  Report: verdict, issues in the normative order, one entry per item
//       and per commitment, every network call.
//
// `verifyResolved` starts at step 4 with a record body and chain facts the
// caller supplies; when the caller also supplies the raw transaction, steps 2
// and 3 run over it first.
//
// Both check their whole input before step 1 and throw `VerifierInputError`
// for an argument they cannot work with. Aborting `signal` rejects the run
// with the signal's reason, and a callback of the caller that fails rejects
// it with that failure. None of these is ever reported as a verdict.

import { compareCt } from '@cardanowall/crypto-core/util';
import {
  SEVERITY,
  validatePoeRecord,
  type PoeRecord,
  type ValidationIssue,
} from '@cardanowall/poe-standard';

import { wrapFetchOutbound, type Egress, type HttpCallRecord } from '../fetch/egress';
import { unwrapAuxiliaryData, type TxComponents } from './cbor-walker';
import type { ClaimContext } from './content';
import { decryptItem } from './decrypt';
import {
  checkCallerChainFacts,
  checkExplorers,
  checkRunInput,
  untilAborted,
  type CallerChainFactsSettings,
  type ExplorerSettings,
  type RunSettings,
} from './input';
import { checkItemContent } from './items';
import { IssueSink } from './issues';
import { checkMerkleCommit, type MerkleCommitOutcome } from './merkle';
import { planProfileSkips } from './profile';
import { resolveThroughEgress } from './resolve';
import { verifyRecordSignatures } from './signatures';
import { bindTransaction } from './tx-binding';
import {
  isOnNetwork,
  networkOfTxBody,
  otherNetworkMessage,
  slotIsWithinValidityInterval,
} from './tx-body';
import { recordBodyCarriedBy } from './tx-record';
import { decodeTxSummary, decodeTxWitnesses } from './tx-witnesses';
import type {
  ChainFactSource,
  ExitCode,
  ItemReportEntry,
  MerkleReportEntry,
  Verdict,
  VerifyReport,
  VerifyResolvedInput,
  VerifyTxInput,
} from './types';
import { EXIT_CODE_FOR_VERDICT, PROFILE_RANK } from './types';

interface ChainFacts {
  readonly confirmationDepth: number;
  readonly blockTime: number;
  readonly blockSlot: number | undefined;
  readonly sources: ReadonlyArray<ChainFactSource>;
}

// What every report of one run has in common, whatever the run finds.
interface Run {
  readonly settings: RunSettings;
  readonly auditTrail: HttpCallRecord[];
  readonly egress: Egress;
  readonly chain?: ChainFacts;
  readonly txDescription?: TxDescriptionFields;
}

function startRun(settings: RunSettings): Run {
  const auditTrail: HttpCallRecord[] = [];
  const egress = wrapFetchOutbound(settings.transport, auditTrail, {
    denyHosts: settings.denyHosts,
    limits: settings.limits,
    ...(settings.signal !== undefined ? { signal: settings.signal } : {}),
  });
  return { settings, auditTrail, egress };
}

function report(
  run: Run,
  verdict: Verdict,
  issues: ReadonlyArray<ValidationIssue>,
  body: {
    readonly items?: ReadonlyArray<ItemReportEntry>;
    readonly merkle?: ReadonlyArray<MerkleReportEntry>;
    readonly record?: PoeRecord;
    readonly signatures?: VerifyReport['signatures'];
  } = {},
): VerifyReport {
  const { settings, chain } = run;
  return {
    verdict,
    exitCode: EXIT_CODE_FOR_VERDICT[verdict],
    issues,
    items: body.items ?? [],
    merkle: body.merkle ?? [],
    auditTrail: run.auditTrail,
    network: `cardano:${settings.cardanoNetwork}`,
    txHash: settings.txHash,
    profile: settings.profile,
    confirmationThreshold: settings.confirmationThreshold,
    ...(chain !== undefined
      ? {
          confirmationDepth: chain.confirmationDepth,
          block_time: chain.blockTime,
          ...(chain.blockSlot !== undefined ? { block_slot: chain.blockSlot } : {}),
          chainFactSources: chain.sources,
        }
      : {}),
    ...(body.record !== undefined ? { record: body.record } : {}),
    ...(body.signatures !== undefined && body.signatures.length > 0
      ? { signatures: body.signatures }
      : {}),
    ...run.txDescription,
  };
}

// A run that ends on one finding about the transaction as a whole.
function endsWith(run: Run, code: ValidationIssue['code'], message: string): VerifyReport {
  const issues = new IssueSink();
  issues.add(code, [], message);
  return report(run, issues.verdict(), issues.sorted());
}

export async function verifyTx(input: VerifyTxInput): Promise<VerifyReport> {
  const settings = checkRunInput(input);
  const explorers = checkExplorers(input);
  return untilAborted(settings.signal, () => verifyFetched(settings, explorers));
}

async function verifyFetched(
  settings: RunSettings,
  explorers: ExplorerSettings,
): Promise<VerifyReport> {
  const run = startRun(settings);

  // Steps 1 and 2.
  const outcome = await resolveThroughEgress({
    txHash: settings.txHash,
    settings: explorers,
    denyHosts: settings.denyHosts,
    egress: run.egress,
    signal: settings.signal,
  });
  if (!outcome.ok) return endsWith(run, outcome.code, outcome.message);
  const { resolved } = outcome;

  return verifyBoundTransaction(
    {
      ...run,
      chain: {
        confirmationDepth: resolved.confirmationDepth,
        blockTime: resolved.blockTime,
        blockSlot: resolved.blockSlot,
        sources: resolved.sources,
      },
      txDescription: describeTransaction(resolved.components, settings.cardanoNetwork),
    },
    resolved.components,
    null,
  );
}

/**
 * The same pipeline over a record body and chain facts the caller supplies:
 * the path a viewer takes to show indexed data without a chain fetch at
 * render time. The chain facts are the caller's word and the report says so.
 * With `txCbor` the record body is bound to the transaction; without it, the
 * caller alone vouches that the body is the label 309 metadata of `txHash`.
 */
export async function verifyResolved(input: VerifyResolvedInput): Promise<VerifyReport> {
  const settings = checkRunInput(input);
  const stated = checkCallerChainFacts(input);
  return untilAborted(settings.signal, () => verifySupplied(settings, stated));
}

async function verifySupplied(
  settings: RunSettings,
  stated: CallerChainFactsSettings,
): Promise<VerifyReport> {
  const chain: ChainFacts = {
    confirmationDepth: stated.confirmationDepth,
    blockTime: stated.blockTime,
    blockSlot: stated.blockSlot,
    sources: [
      {
        source: 'caller',
        confirmationDepth: stated.confirmationDepth,
        block_time: stated.blockTime,
        ...(stated.blockSlot !== undefined ? { block_slot: stated.blockSlot } : {}),
      },
    ],
  };
  const run: Run = { ...startRun(settings), chain };
  if (stated.txCbor === undefined) return verifyRecordBody(run, stated.metadataCbor);

  const bound = bindTransaction(settings.txHash, stated.txCbor);
  if (bound.kind !== 'bound') return endsWith(run, 'TX_INTEGRITY_MISMATCH', bound.message);
  const bodyNetwork = networkOfTxBody(bound.components.txBody);
  if (bodyNetwork !== null && !isOnNetwork(bodyNetwork, settings.cardanoNetwork)) {
    return endsWith(
      run,
      'TX_INTEGRITY_MISMATCH',
      otherNetworkMessage(bodyNetwork, settings.cardanoNetwork),
    );
  }
  if (
    stated.blockSlot !== undefined &&
    !slotIsWithinValidityInterval(bound.components.txBody, stated.blockSlot)
  ) {
    return endsWith(
      run,
      'TX_INTEGRITY_MISMATCH',
      `the supplied slot ${stated.blockSlot} is outside the validity interval of the supplied transaction itself`,
    );
  }
  return verifyBoundTransaction(
    { ...run, txDescription: describeTransaction(bound.components, settings.cardanoNetwork) },
    bound.components,
    stated.metadataCbor,
  );
}

// Step 3, over a transaction that is bound to its hash. `expectedBody` is the
// record body a caller supplied beside the transaction: it must be the one
// the transaction carries.
async function verifyBoundTransaction(
  run: Run,
  components: TxComponents,
  expectedBody: Uint8Array | null,
): Promise<VerifyReport> {
  const carried = recordBodyCarriedBy(components);
  if (carried.kind === 'malformed') return endsWith(run, 'MALFORMED_CBOR', carried.message);
  if (carried.kind === 'absent') {
    return endsWith(
      run,
      'METADATA_NOT_FOUND',
      'the transaction is the requested one and carries no metadata under label 309',
    );
  }
  if (carried.kind === 'unassembled') return report(run, 'failed', [carried.issue]);

  if (expectedBody !== null && !compareCt(carried.body, expectedBody)) {
    // Nothing of the transaction is shown beside a record it does not carry.
    const { txDescription: _unbound, ...withoutDescription } = run;
    return endsWith(
      withoutDescription,
      'TX_INTEGRITY_MISMATCH',
      'the supplied record body is not the label 309 metadata of the supplied transaction',
    );
  }
  return verifyRecordBody(run, carried.body);
}

// Steps 4 to 9.
async function verifyRecordBody(run: Run, recordBody: Uint8Array): Promise<VerifyReport> {
  const { settings } = run;
  const chain = run.chain!;

  // Step 4. A run that will decrypt must not process a sealed delivery under
  // an envelope it only half understands, so it validates in the role that
  // refuses one. A run that never decrypts keeps the public reading, keyring
  // or not.
  const hasKeyring = settings.recipientSecretKeys.length + settings.passphrases.length > 0;
  const decrypts = hasKeyring && PROFILE_RANK[settings.profile] >= PROFILE_RANK['recipient-sealed'];
  const validation = validatePoeRecord(recordBody, {
    role: decrypts ? 'recipient_or_strict' : 'public',
  });
  if (!validation.valid) return report(run, 'failed', validation.issues);
  const record = validation.record;
  const issues = new IssueSink();
  issues.pushAll(validation.warnings ?? []);
  issues.pushAll(validation.info ?? []);

  const items = record.items ?? [];
  const commits = record.merkle ?? [];

  // Step 5.
  if (chain.confirmationDepth < settings.confirmationThreshold) {
    issues.add(
      'INSUFFICIENT_CONFIRMATIONS',
      [],
      `the transaction is ${chain.confirmationDepth} blocks deep and the threshold is ${settings.confirmationThreshold}; signatures, content and decryption were not checked`,
    );
    return report(run, 'pending', issues.sorted(), {
      items: items.map(() => ({ contentCheck: 'not_checked' })),
      merkle: commits.map(() => ({ contentCheck: 'not_checked' })),
      record,
    });
  }

  // A field above the active profile is skipped and said to be: a record is
  // never invalid because this run does not implement an extension.
  const plan = planProfileSkips(settings.profile, record);
  issues.pushAll(plan.skips);

  // Step 6.
  let signatures: VerifyReport['signatures'];
  if (plan.verifySignatures && (record.sigs?.length ?? 0) > 0) {
    signatures = verifyRecordSignatures({
      record,
      cardanoNetwork: settings.cardanoNetwork,
      issues,
    });
  }

  // Steps 7 and 8.
  const ctx: ClaimContext = {
    egress: run.egress,
    arweaveGateways: settings.arweaveGateways,
    ipfsGateways: settings.ipfsGateways,
    denyHosts: settings.denyHosts,
    fetchContent: settings.fetchContent,
    signal: settings.signal,
    onProgress: settings.onProgress,
    issues,
    runLimit: null,
  };

  // Input that was supplied and cannot be used is said, so that a caller does
  // not take silence for "checked".
  const unused = (path: ReadonlyArray<string | number>, message: string): void => {
    issues.addOnce('OUT_OF_PROFILE_SKIPPED', path, message);
  };

  const itemEntries: ItemReportEntry[] = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i]!;
    if (item.enc === undefined || item.enc === null) {
      itemEntries.push({ contentCheck: await checkItemContent({ item, itemIndex: i, ctx }) });
      continue;
    }
    const supplied = settings.ciphertextBytes.get(i);
    if (!decrypts) {
      // Without decryption the claim of a sealed item cannot be checked: its
      // URIs hold ciphertext, and the claim is about the plaintext.
      if (hasKeyring) {
        unused(
          ['items', i, 'enc'],
          `the keyring is not used: decryption takes the profile 'recipient-sealed' and the run has '${settings.profile}'`,
        );
      } else if (supplied !== undefined) {
        unused(['items', i, 'enc'], 'the supplied ciphertext is not used: the run has no keyring');
      }
      itemEntries.push({ contentCheck: 'not_checked' });
      continue;
    }
    const result = await decryptItem({
      item,
      itemIndex: i,
      recipientSecretKeys: settings.recipientSecretKeys,
      passphrases: settings.passphrases,
      supplied,
      onPlaintext: settings.onPlaintext,
      ctx,
    });
    if (supplied !== undefined && result.decryption.code === 'WRONG_DECRYPTION_INPUT_SHAPE') {
      unused(
        ['items', i, 'enc'],
        'the supplied ciphertext is not used: the keyring holds no credential of the kind the item takes',
      );
    }
    itemEntries.push(result);
  }
  for (const i of settings.ciphertextBytes.keys()) {
    const item = items[i];
    if (item === undefined || item.enc === undefined || item.enc === null) {
      unused(
        ['items', i, 'enc'],
        `the supplied ciphertext is not used: the record has no sealed item at index ${i}`,
      );
    }
  }

  const merkleOutcomes: MerkleCommitOutcome[] = [];
  for (let i = 0; i < commits.length; i++) {
    merkleOutcomes.push(
      await checkMerkleCommit({
        commit: commits[i]!,
        commitIndex: i,
        supplied: settings.merkleLeaves.get(i),
        recordHasItems: items.length > 0,
        ctx,
      }),
    );
  }
  for (const i of settings.merkleLeaves.keys()) {
    if (i >= commits.length) {
      unused(
        ['merkle', i],
        `the supplied leaves list is not used: the record has no commitment at index ${i}`,
      );
    }
  }

  // A leaves list that could not be obtained is a warning beside another
  // content commitment that was verified, and leaves the run without a
  // verdict on the record when there is none.
  const anotherIsVerified =
    itemEntries.some((entry) => entry.contentCheck === 'checked') ||
    merkleOutcomes.some((outcome) => outcome.contentCheck === 'checked');
  for (const { unavailable } of merkleOutcomes) {
    if (unavailable === undefined) continue;
    issues.add(
      'MERKLE_LEAVES_UNAVAILABLE',
      unavailable,
      anotherIsVerified
        ? 'the leaves list could not be obtained; another content commitment of the record was verified'
        : 'the leaves list could not be obtained, and no content commitment of the record was verified',
      { severity: anotherIsVerified ? SEVERITY.MERKLE_LEAVES_UNAVAILABLE : 'error' },
    );
  }

  // Step 9.
  return report(run, issues.verdict(), issues.sorted(), {
    items: itemEntries,
    merkle: merkleOutcomes.map(({ contentCheck }) => ({ contentCheck })),
    record,
    signatures,
  });
}

// ─── Transaction-level description ───────────────────────────────────────────
//
// Decode the witnesses / summary / co-published-labels view from raw tx CBOR.
// Purely informational: a decode failure degrades to omitting the affected
// fields and never propagates into the verdict. The label-309 record is
// validated separately from the record-body bytes; this view only describes
// the carrying transaction.

type TxDescriptionFields = Pick<VerifyReport, 'txWitnesses' | 'txSummary' | 'metadataLabels'>;

function describeTransaction(
  components: TxComponents,
  network: 'mainnet' | 'preprod',
): TxDescriptionFields {
  const out: { -readonly [K in keyof TxDescriptionFields]: TxDescriptionFields[K] } = {};
  if (components.auxiliaryData !== null) {
    try {
      out.metadataLabels = unwrapAuxiliaryData(components.auxiliaryData).metadataLabels;
    } catch {
      // leave metadataLabels undefined
    }
  } else {
    out.metadataLabels = [];
  }
  try {
    out.txWitnesses = decodeTxWitnesses(components.witnessSet, components.txBody);
  } catch {
    // leave txWitnesses undefined
  }
  try {
    out.txSummary = decodeTxSummary(components.txBody, components.witnessSet, network);
  } catch {
    // leave txSummary undefined
  }
  return out;
}

// Convenience so callers can map verdicts to exit codes without importing the
// union shape.
export function exitCodeForVerdict(report: VerifyReport): ExitCode {
  return report.exitCode;
}

export type { Verdict, ExitCode };
