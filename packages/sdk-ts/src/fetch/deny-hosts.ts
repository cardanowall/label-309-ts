// The deny list: hosts a run must never contact.
//
// It is a filter on names and IP literals as they are written in a URL. It
// does not resolve names, so it cannot see where a name points: keeping a
// verifier away from an internal network takes a resolver-level control
// outside this package.
//
// Every spelling of a host is reduced to one canonical form before it is
// compared, so `2130706433`, `0x7f.1` and `[::ffff:7f00:1]` are all the host
// `127.0.0.1`, and a name is compared in its ASCII (punycode) form.

/**
 * The loopback entries every run should deny. A deployment adds the hosts it
 * must stay independent of (its own gateway, its own viewer).
 */
export const DENY_HOSTS_DEFAULT: ReadonlyArray<string> = ['localhost', '127.0.0.1'];

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/**
 * The canonical form of a host: lower case, without brackets and without one
 * trailing dot, an IPv4 address in dotted decimal whatever notation it was
 * written in, an IPv6 address compressed, an IPv4-mapped IPv6 address as the
 * IPv4 address it stands for. A text that is no host comes back lower-cased.
 */
export function canonicalHost(host: string): string {
  const bare = host.trim().replace(/^\[(.*)\]$/, '$1');
  let parsed: string;
  try {
    // The URL parser knows every notation of an address and the ASCII form of
    // an international name.
    parsed = new URL(`http://${bare.includes(':') ? `[${bare}]` : bare}/`).hostname;
  } catch {
    return bare.replace(/\.$/, '').toLowerCase();
  }
  const name = parsed.replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
  return name.includes(':') ? (ipv4FromMappedIpv6(name) ?? name) : name;
}

// `::ffff:7f00:1` as the URL parser writes an IPv4-mapped address.
function ipv4FromMappedIpv6(address: string): string | null {
  const match = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(address);
  if (match === null) return null;
  const high = parseInt(match[1]!, 16);
  const low = parseInt(match[2]!, 16);
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

function isLoopbackIpv4(host: string): boolean {
  const match = IPV4.exec(host);
  return match !== null && match[1] === '127';
}

// What an entry of `localhost` stands for besides the name itself: its
// subdomains, the loopback and unspecified addresses of both families, and the
// link-local address cloud platforms serve instance metadata on.
function isLocalTarget(host: string): boolean {
  return (
    host.endsWith('.localhost') ||
    isLoopbackIpv4(host) ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::' ||
    host === '169.254.169.254'
  );
}

/**
 * Whether `host` is on the deny list.
 *
 * An entry is a host name or an IP literal in any spelling, or `*.name` for
 * every subdomain of `name` (the name itself is a separate entry). The entry
 * `localhost` also covers `*.localhost`, 127.0.0.0/8, `0.0.0.0`, `::1`, `::`
 * and `169.254.169.254`; the entry `127.0.0.1` covers 127.0.0.0/8.
 */
export function matchesDenyList(host: string, denyHosts: ReadonlyArray<string>): boolean {
  const target = canonicalHost(host);
  for (const entry of denyHosts) {
    if (entry.startsWith('*.')) {
      if (target.endsWith(`.${canonicalHost(entry.slice(2))}`)) return true;
      continue;
    }
    const denied = canonicalHost(entry);
    if (target === denied) return true;
    if (denied === 'localhost' && isLocalTarget(target)) return true;
    if (denied === '127.0.0.1' && isLoopbackIpv4(target)) return true;
  }
  return false;
}

/** The host of `url` when it is on the deny list, otherwise `null`. */
export function deniedHostOf(url: string, denyHosts: ReadonlyArray<string>): string | null {
  if (denyHosts.length === 0) return null;
  const host = new URL(url).hostname;
  return matchesDenyList(host, denyHosts) ? canonicalHost(host) : null;
}
