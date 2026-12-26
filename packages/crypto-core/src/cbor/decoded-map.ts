/**
 * The entries of a decoded map, whichever form the decoder gave it, or `null`
 * when `decoded` is not a map.
 */
export function decodedMapEntries(decoded: unknown): ReadonlyMap<unknown, unknown> | null {
  if (decoded instanceof Map) return decoded;
  if (
    typeof decoded !== 'object' ||
    decoded === null ||
    Array.isArray(decoded) ||
    decoded instanceof Uint8Array
  ) {
    return null;
  }
  return new Map(Object.entries(decoded));
}
