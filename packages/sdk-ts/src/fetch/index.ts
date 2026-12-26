// The network layer of the verifier: one transport contract, one recording
// egress, the deny list and the limits of a run.

export { defaultFetchOutbound } from './transport';
export type {
  FetchOutbound,
  FetchOutboundOptions,
  FetchOutboundResult,
  HttpMethod,
  HttpPurpose,
} from './transport';

export {
  BodyTooLargeError,
  isBodyTooLargeError,
  DenyHostError,
  isDenyHostError,
  OutboundFailedError,
  OutboundTimeoutError,
  isOutboundTimeoutError,
  RedirectRefusedError,
  RunLimitError,
  isRunLimitError,
  UnsupportedTargetError,
} from './errors';

export { wrapFetchOutbound } from './egress';
export type {
  BodyProgress,
  Egress,
  EgressAnswer,
  EgressOptions,
  EgressRequest,
  HttpCallRecord,
} from './egress';

export { bodyOfBytes, collectBody } from './body';
export { canonicalHost, DENY_HOSTS_DEFAULT, matchesDenyList } from './deny-hosts';
export { MAX_REDIRECT_HOPS, redirectTarget } from './redirect';
export { DEFAULT_OUTBOUND_MAX_BYTES } from './limits';
export type { VerifyLimits } from './limits';
