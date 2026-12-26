// Where a redirect answer may lead.
//
// Arweave gateways answer `{gateway}/{txid}` with a redirect to a sandbox
// subdomain of themselves, so a content fetch has to follow redirects to
// succeed at all. Every other call treats a redirect as an ordinary answer
// that is not the one it asked for.
//
// A redirect is followed only over https and only to the host the fetch
// STARTED from, or a subdomain of it. Anchoring on the first host, not on the
// previous hop, keeps the allowed set from drifting along a chain.

import { canonicalHost, matchesDenyList } from './deny-hosts';
import type { HttpPurpose } from './transport';

/** A redirect chain longer than this is refused. */
export const MAX_REDIRECT_HOPS = 5;

/** Whether a redirect answer to a call of this purpose is followed at all. */
export function followsRedirects(purpose: HttpPurpose): boolean {
  return purpose === 'arweave';
}

/**
 * The most requests one fetch of this purpose can come to: the first, and
 * every redirect that is followed.
 */
export function maxRequestsOfOneFetch(purpose: HttpPurpose): number {
  return followsRedirects(purpose) ? 1 + MAX_REDIRECT_HOPS : 1;
}

// A backslash, white space or a control character in a Location is read
// differently by different URL parsers: such a target is not followed.
// eslint-disable-next-line no-control-regex
const UNSAFE_IN_LOCATION = /[\\\s\u0000-\u001f\u007f-\u009f]/;

/**
 * The address of the next request after a redirect answer, or `null` when the
 * answer is not followed.
 */
export function redirectTarget(args: {
  readonly purpose: HttpPurpose;
  readonly denyHosts: ReadonlyArray<string>;
  /** The address the fetch started from. */
  readonly startUrl: string;
  /** The address that answered with the redirect. */
  readonly fromUrl: string;
  /** The Location header, `null` when the answer carried none. */
  readonly location: string | null;
}): string | null {
  if (!followsRedirects(args.purpose)) return null;
  const { location } = args;
  if (location === null || location === '' || UNSAFE_IN_LOCATION.test(location)) return null;

  let start: URL;
  let target: URL;
  try {
    start = new URL(args.startUrl);
    target = new URL(location, args.fromUrl);
  } catch {
    return null;
  }
  if (start.protocol !== 'https:' || target.protocol !== 'https:') return null;
  if (target.username !== '' || target.password !== '') return null;

  const startHost = canonicalHost(start.hostname);
  const targetHost = canonicalHost(target.hostname);
  if (targetHost !== startHost && !targetHost.endsWith(`.${startHost}`)) return null;
  if (matchesDenyList(targetHost, args.denyHosts)) return null;
  return target.toString();
}
