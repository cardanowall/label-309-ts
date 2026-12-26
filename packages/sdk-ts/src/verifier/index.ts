// Public surface of the Label 309 standalone verifier. Named exports only.

export * from './types';
export { verifyTx, verifyResolved, exitCodeForVerdict } from './verify';
export {
  ARWEAVE_GATEWAY_DEFAULTS,
  CONFIRMATION_DEPTH_THRESHOLD_DEFAULT,
  VerifierInputError,
} from './input';
export { downloadContent } from './download';
export type {
  DownloadContentOptions,
  DownloadFailure,
  DownloadFailureReason,
  DownloadJudge,
  DownloadProgress,
  DownloadResult,
  DownloadTarget,
} from './download';
export { resolveCardanoTx } from './resolve';
export type {
  ResolveCardanoTxInput,
  ResolvedTx,
  ResolveOutcome,
  ResolveFailureCode,
} from './resolve';
export { verifyRecordSignatures } from './signatures';
export {
  DEFAULT_PROFILE,
  detectConformanceProfile,
  profileImplements,
  planProfileSkips,
} from './profile';
export { bindTransactionBytes } from './tx-binding';
export type { TxBindingResult } from './tx-binding';
export { auxiliaryDataHashFromTxBody, sliceTxComponents, unwrapAuxiliaryData } from './cbor-walker';
export type { TxComponents, UnwrappedAuxiliaryData } from './cbor-walker';
export { decodeTxWitnesses, decodeTxSummary } from './tx-witnesses';
export { parseCid, type ParsedCid } from '@cardanowall/poe-standard';
export { verifyIpfsCidBinding, type CidBindingOutcome } from './cid';
export { compareIssuePaths, IssueSink, issueOf, sortIssues } from './issues';
export type { IssueClass, IssueOptions, IssuePath } from './issues';
export { quoteForMessage } from '@cardanowall/poe-standard';
export { verifyReportToDict } from './serialize';

// The network layer, so that one import serves a caller of the verifier.
export * from '../fetch/index';
