// A report as the reference files hold it: the text every implementation
// must reproduce byte for byte from the same corpus record.

import { verifyReportToDict, type VerifyReport } from '@cardanowall/sdk-ts/verifier';

// Keys in the order of their UTF-16 code units, which for these ASCII keys is
// the order `json.dumps(sort_keys=True)` gives. Never a comparison that
// depends on a locale.
function sortedKeys(_key: string, value: unknown): unknown {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0,
      ),
    );
  }
  return value;
}

/**
 * The reference text of a report. The time a call took is measured, so it is
 * the one member that no two runs share: it is written as 0.
 */
export function referenceReportText(report: VerifyReport): string {
  const dict = verifyReportToDict(report) as { auditTrail: Array<Record<string, unknown>> };
  const timeless = {
    ...dict,
    auditTrail: dict.auditTrail.map((call) => ({ ...call, durationMs: 0 })),
  };
  return JSON.stringify(timeless, sortedKeys, 2) + '\n';
}
