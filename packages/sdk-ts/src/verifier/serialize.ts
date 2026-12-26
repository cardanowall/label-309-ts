// The JSON form of a report.
//
// The member names of a report are already those of the published
// verify-report schema, so what is left is to turn every value into one JSON
// can carry, the same way in every implementation:
//
//   * text, booleans: as they are;
//   * bytes: lower-case hex;
//   * an integer of at most 53 bits: a number; a larger one: its decimal
//     digits as text, because a JSON reader would round it;
//   * a map whose keys are all text: an object; any other map: a list of
//     `[key, value]` pairs in the order of the record;
//   * a member that is absent: left out, never written as null.
//
// The record is the one part of a report whose shape the verifier does not
// decide: its extension members hold whatever a producer put there. A null
// inside the record is a value of the record and stays; everywhere else in a
// report null would only mean "absent". The one member of the report that is
// null on purpose is the `status` of a request that got no answer.
//
// Serialising never fails: a report can always be shown.

import { bytesToHex } from '../hex';
import type { VerifyReport } from './types';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

function integer(value: bigint): number | string {
  return value >= -MAX_SAFE && value <= MAX_SAFE ? Number(value) : value.toString();
}

// The members of an object. `Object.fromEntries` defines each as an own
// property, so a member named `__proto__` is a member like any other.
function members(entries: ReadonlyArray<[string, unknown]>, keepNull: boolean): Json {
  return Object.fromEntries(
    entries
      .filter(([, value]) => value !== undefined && (keepNull || value !== null))
      .map(([key, value]) => [key, project(value, keepNull)]),
  );
}

function project(value: unknown, keepNull: boolean): Json {
  if (value === null || value === undefined) return null;
  switch (typeof value) {
    case 'string':
    case 'boolean':
      return value;
    case 'bigint':
      return integer(value);
    case 'number':
      if (Number.isInteger(value)) return integer(BigInt(value));
      // JSON has no NaN and no infinity.
      return Number.isFinite(value) ? value : String(value);
    case 'object':
      break;
    default:
      // Nothing a report is built from; shown rather than refused.
      return String(value);
  }
  if (value instanceof Uint8Array) return bytesToHex(value);
  if (Array.isArray(value)) return value.map((element) => project(element, keepNull));
  if (value instanceof Map) {
    const entries = [...(value as Map<unknown, unknown>)];
    return entries.every(([key]) => typeof key === 'string')
      ? members(entries as Array<[string, unknown]>, keepNull)
      : entries.map(([key, element]) => [project(key, keepNull), project(element, keepNull)]);
  }
  return members(Object.entries(value), keepNull);
}

export function verifyReportToDict(report: VerifyReport): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(report)
      .filter(([, value]) => value !== undefined && value !== null)
      .map(([key, value]) => [key, project(value, key === 'record' || key === 'auditTrail')]),
  );
}
