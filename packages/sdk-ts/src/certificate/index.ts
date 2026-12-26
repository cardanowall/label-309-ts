// Public `@cardanowall/sdk-ts/certificate` namespace.
//
// The inclusion certificate is a self-contained, standalone-verifiable proof
// that one or more content hashes were committed as leaves of an RFC 9162
// SHA-256 Merkle tree whose root was published on Cardano under metadata label
// 309. Building, reading and recomputing a certificate are pure and
// browser-safe: callers fetch any external bytes (e.g. the off-chain
// leaves-list) themselves and pass the decoded leaves in. Confirming one is
// the only step that reaches the network.
//
// Surface:
//   - `buildInclusionCertificate`: compute and self-verify per-target proofs
//     and emit the JSON certificate object.
//   - `readInclusionCertificate`: turn any JSON value into a typed certificate,
//     or name the first thing that keeps it from being one.
//   - `verifyInclusionCertificate`: read a certificate and recompute its
//     inclusion math; per-item verdicts, and the anchor as the file claims it.
//   - `confirmInclusionCertificate`: the same, and then the anchor is read
//     from the chain and held against the file.
//   - `encodeCoseInclusionProof` / `encodeIetfInclusionProof`: the per-item
//     COSE / RFC 9162 aligned CBOR proof, and the bare IETF inclusion-proof
//     byte string on its own.
//   - format / claim / verification string constants emitted verbatim.

export { buildInclusionCertificate } from './build';
export type { BuildInclusionCertificateArgs } from './build';

export { readInclusionCertificate } from './read';
export type { InclusionCertificateReading } from './read';

export { verifyInclusionCertificate } from './verify';

export { confirmInclusionCertificate } from './confirm';
export type { ConfirmInclusionCertificateOptions } from './confirm';

export { encodeCoseInclusionProof, encodeIetfInclusionProof } from './cose';

export {
  INCLUSION_CERTIFICATE_FORMAT_V1,
  CERTIFICATE_TREE_ALG,
  METADATA_LABEL_309,
  VDS_RFC9162_SHA256,
  CERTIFICATE_CLAIM,
  CERTIFICATE_VERIFICATION_METHOD,
  CERTIFICATE_INDEPENDENT_TOOLS,
  CERTIFICATE_TIME_ASSERTED_BY,
} from './constants';

export type {
  CertificateAnchor,
  CertificateMerkle,
  CertificateTarget,
  InclusionCertificateAnchor,
  InclusionCertificateMerkle,
  InclusionCertificateItem,
  InclusionCertificateVerification,
  InclusionCertificateV1,
  InclusionCertificateRejection,
  InclusionCertificateRejectionReason,
  InclusionCertificateItemReason,
  InclusionCertificateItemVerdict,
  InclusionCertificateVerifyResult,
  InclusionCertificateConfirmState,
  InclusionCertificateConfirmReason,
  InclusionCertificateChain,
  InclusionCertificateConfirmResult,
} from './types';
