// Issue construction and the normative issue ordering.
//
// The report's issue list merges the structural validator's output with every
// verifier-layer code the run raises. The combined list is sorted by the same
// rule the validator uses internally, so two implementations replaying the
// same run emit byte-identical issue order:
//
//   * paths compare segment-wise from the record root — two integer segments
//     numerically, two text segments by the bytewise order of their UTF-8
//     encodings, integer before text where the kinds differ, and a path that
//     is a strict prefix of another orders before it;
//   * issues carrying an identical path tie-break by the position of their
//     `code` in the error-code registry.
//
// Run-level verifier codes (TX_NOT_FOUND, PROVIDER_UNAVAILABLE, …) carry an
// empty path and therefore sort ahead of every record-located issue.

import {
  SEVERITY,
  errorCodeRegistryIndex,
  type ErrorCode,
  type Severity,
  type ValidationIssue,
} from '@cardanowall/poe-standard';

const UTF8 = new TextEncoder();

export type IssuePath = ReadonlyArray<string | number>;

// Build one issue with the registry's default severity for the code; pass
// `severity` to apply a context-promoted reading (dual-severity codes only —
// no code may ever be softened below its registry severity).
export function issueOf(
  code: ErrorCode,
  path: IssuePath,
  message: string,
  severity?: Severity,
): ValidationIssue {
  return { code, path, message, severity: severity ?? SEVERITY[code] };
}

function compareSegments(a: string | number, b: string | number): number {
  const aIsNumber = typeof a === 'number';
  const bIsNumber = typeof b === 'number';
  if (aIsNumber && bIsNumber) return (a as number) - (b as number);
  // Integer segments order before text segments where the kinds differ.
  if (aIsNumber !== bIsNumber) return aIsNumber ? -1 : 1;
  const aBytes = UTF8.encode(a as string);
  const bBytes = UTF8.encode(b as string);
  const n = Math.min(aBytes.length, bBytes.length);
  for (let i = 0; i < n; i++) {
    const d = aBytes[i]! - bBytes[i]!;
    if (d !== 0) return d;
  }
  return aBytes.length - bBytes.length;
}

export function compareIssuePaths(a: IssuePath, b: IssuePath): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = compareSegments(a[i]!, b[i]!);
    if (d !== 0) return d;
  }
  // A strict prefix orders before its extension.
  return a.length - b.length;
}

export function sortIssues(issues: ReadonlyArray<ValidationIssue>): ValidationIssue[] {
  return issues
    .slice()
    .sort(
      (a, b) =>
        compareIssuePaths(a.path, b.path) ||
        errorCodeRegistryIndex(a.code) - errorCodeRegistryIndex(b.code),
    );
}

// What an error-severity issue says, fixed where it is raised:
//
//   * `record`: the record is wrong, whoever verifies it. Verdict `failed`.
//   * `run`: this run could not establish something. Verdict `unverifiable`.
//
// Most codes always mean the same thing, so the class has a default by code.
// The exception is passed in at the place that knows better: a failure that
// cannot tell a wrong credential from tampered bytes is `run` there and
// `record` once another copy proved the credential right.
export type IssueClass = 'record' | 'run';

const RUN_CLASS_CODES: ReadonlySet<ErrorCode> = new Set<ErrorCode>([
  // The network, a provider, or a policy of this deployment.
  'TX_NOT_FOUND',
  'PROVIDER_UNAVAILABLE',
  'TX_INTEGRITY_MISMATCH',
  'CONTENT_UNAVAILABLE',
  'CONTENT_FETCH_LIMIT_EXCEEDED',
  'CIPHERTEXT_UNAVAILABLE',
  'MERKLE_LEAVES_UNAVAILABLE',
  'URI_TARGET_FORBIDDEN',
  // The credentials the caller brought.
  'WRONG_RECIPIENT_KEY',
  'WRONG_DECRYPTION_INPUT_SHAPE',
  'ENC_PASSPHRASE_EMPTY',
  'ENC_PASSPHRASE_UNNORMALIZABLE',
  'KDF_DERIVATION_FAILED',
]);

export function defaultIssueClass(code: ErrorCode): IssueClass {
  return RUN_CLASS_CODES.has(code) ? 'run' : 'record';
}

export interface IssueOptions {
  /** A context-promoted severity, for dual-severity codes only. */
  readonly severity?: Severity;
  readonly issueClass?: IssueClass;
}

// The issues of one run. Pipeline steps append; the report sorts once.
export class IssueSink {
  private readonly entries: Array<{ issue: ValidationIssue; issueClass: IssueClass }> = [];

  add(code: ErrorCode, path: IssuePath, message: string, options: IssueOptions = {}): void {
    this.entries.push({
      issue: issueOf(code, path, message, options.severity),
      issueClass: options.issueClass ?? defaultIssueClass(code),
    });
  }

  // A no-op when the sink already holds an issue with the same code, path and
  // severity: two steps may conclude the same fact about the same place, and
  // the report carries it once.
  addOnce(code: ErrorCode, path: IssuePath, message: string, options: IssueOptions = {}): void {
    const severity = options.severity ?? SEVERITY[code];
    const duplicate = this.entries.some(
      ({ issue }) =>
        issue.code === code &&
        issue.severity === severity &&
        compareIssuePaths(issue.path, path) === 0,
    );
    if (!duplicate) this.add(code, path, message, options);
  }

  /** Issues raised elsewhere (the structural validator), each of its code's default class. */
  pushAll(issues: ReadonlyArray<ValidationIssue>): void {
    for (const issue of issues) {
      this.entries.push({ issue, issueClass: defaultIssueClass(issue.code) });
    }
  }

  sorted(): ValidationIssue[] {
    return sortIssues(this.entries.map(({ issue }) => issue));
  }

  /**
   * The verdict the issues allow. Only error severity counts, and an error
   * about the record outweighs any number of errors about the run.
   */
  verdict(): 'valid' | 'unverifiable' | 'failed' {
    let sawRunError = false;
    for (const { issue, issueClass } of this.entries) {
      if (issue.severity !== 'error') continue;
      if (issueClass === 'record') return 'failed';
      sawRunError = true;
    }
    return sawRunError ? 'unverifiable' : 'valid';
  }
}
