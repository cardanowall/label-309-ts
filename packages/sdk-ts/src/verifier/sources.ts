// The sources of a claim: the places its bytes may be fetched from.
//
// The URIs of a claim are alternative sources for the same bytes. Planning
// turns them into requests: each address once, at every gateway of its scheme
// in the order of the chain, and sets aside the URIs this deployment does not
// fetch. Nothing here judges bytes or reports anything: the plan, the one
// request and the pass over denied gateways below are the parts every reader
// of content is built from.

import { parseCid } from '@cardanowall/poe-standard';

import { deniedHostOf } from '../fetch/deny-hosts';
import type { Egress, EgressAnswer } from '../fetch/egress';
import { isDenyHostError } from '../fetch/errors';
import { contentAddressOf, type ContentAddress } from './cid';
import { ipfsRequestPath } from './ipfs-path';

export interface Gateways {
  /** Base addresses of Arweave gateways, without a trailing slash, in the order they are asked. */
  readonly arweave: ReadonlyArray<string>;
  /** Base addresses of IPFS gateways, likewise. None means `ipfs://` is not fetched. */
  readonly ipfs: ReadonlyArray<string>;
}

export interface SourceRequest {
  readonly gateway: string;
  readonly url: string;
}

/** One address of a claim, and where to ask for it. */
export interface Source {
  /** The position of the URI in the claim's list. */
  readonly uriIndex: number;
  readonly uri: string;
  readonly purpose: 'arweave' | 'ipfs';
  /** One request per gateway, in the order of the chain. */
  readonly requests: ReadonlyArray<SourceRequest>;
  /**
   * The digest the address itself names over the bytes, when it names one:
   * fetched bytes that have it are provably the ones the URI points to.
   */
  readonly address: ContentAddress | null;
}

/** A URI this deployment does not fetch, and why. */
export interface DeclinedUri {
  readonly uriIndex: number;
  readonly uri: string;
  readonly why: string;
}

export interface SourcePlan {
  readonly sources: ReadonlyArray<Source>;
  readonly declined: ReadonlyArray<DeclinedUri>;
}

const ARWEAVE_TXID = /^[A-Za-z0-9_-]{43}$/;

/**
 * The sources of a claim, each address once: a later URI that names the same
 * scheme, address and path as an earlier one is left out. Only the scheme is
 * folded to lower case; the rest of a URI is a case-sensitive content address.
 */
export function planSources(uris: ReadonlyArray<string>, gateways: Gateways): SourcePlan {
  const sources: Source[] = [];
  const declined: DeclinedUri[] = [];
  const seen = new Set<string>();
  uris.forEach((uri, uriIndex) => {
    const decline = (why: string): void => {
      declined.push({ uriIndex, uri, why });
    };
    const match = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(uri);
    const scheme = match?.[1]!.toLowerCase();
    const rest = match ? uri.slice(match[0].length) : '';

    if (scheme === 'ar' && ARWEAVE_TXID.test(rest)) {
      if (seen.has(`ar ${rest}`)) return;
      seen.add(`ar ${rest}`);
      sources.push({
        uriIndex,
        uri,
        purpose: 'arweave',
        requests: gateways.arweave.map((gateway) => ({ gateway, url: `${gateway}/${rest}` })),
        address: null,
      });
      return;
    }
    if (scheme === 'ipfs') {
      const slash = rest.indexOf('/');
      const cid = slash === -1 ? rest : rest.slice(0, slash);
      const path = slash === -1 ? '' : rest.slice(slash);
      if (parseCid(cid) === null) {
        decline('it names no CID a record may carry');
        return;
      }
      if (seen.has(`ipfs ${cid} ${path}`)) return;
      seen.add(`ipfs ${cid} ${path}`);
      if (gateways.ipfs.length === 0) {
        decline('no IPFS gateway is configured');
        return;
      }
      const requestPath = ipfsRequestPath(path);
      if (requestPath === null) {
        decline('a gateway could read its path as a place outside the content the CID names');
        return;
      }
      sources.push({
        uriIndex,
        uri,
        purpose: 'ipfs',
        requests: gateways.ipfs.map((gateway) => ({
          gateway,
          url: `${gateway}/ipfs/${encodeURIComponent(cid)}${requestPath}`,
        })),
        address: contentAddressOf(cid, path),
      });
      return;
    }
    decline('it is not an ar:// or ipfs:// content address');
  });
  return { sources, declined };
}

/** How far the body of one request of a source has been read. */
export interface SourceProgress {
  /** The bytes of this answer so far. */
  readonly received: number;
  /** The size the answer announced, when it announced one. */
  readonly total?: number;
  /** The gateway that is being read. */
  readonly gateway: string;
}

/** How one request of a source is made. */
export interface AskOptions {
  /** Ask for the bytes from this offset on. */
  readonly from?: number;
  /** A lower byte ceiling than `limits.maxFetchBytes` for this request. */
  readonly maxBytes?: number;
  /** Hears of every piece of the body the reader takes; when it throws, the call fails with what it threw. */
  readonly onProgress?: (progress: SourceProgress) => void;
}

/**
 * One request of a source, through the egress of the run: its deny list, its
 * redirects, its limits and its audit rows apply. `read` receives the answer
 * and its result is the result of the call.
 */
export function askSource<T>(
  egress: Egress,
  source: Source,
  request: SourceRequest,
  read: (answer: EgressAnswer) => T | Promise<T>,
  options: AskOptions = {},
): Promise<T> {
  const { from, maxBytes, onProgress } = options;
  return egress(
    request.url,
    {
      method: 'GET',
      purpose: source.purpose,
      ...(from !== undefined ? { rangeFrom: from } : {}),
      ...(maxBytes !== undefined ? { maxBytes } : {}),
      ...(onProgress !== undefined
        ? { onPiece: (piece) => onProgress({ ...piece, gateway: request.gateway }) }
        : {}),
    },
    read,
  );
}

/** A request of a plan whose gateway is on the deny list. */
export interface DeniedRequest {
  readonly source: Source;
  readonly request: SourceRequest;
  /** The denied host, in its canonical spelling. */
  readonly host: string;
}

/**
 * The requests of a plan that would go to a host on the deny list. Each is
 * handed to the egress, which refuses it before anything is sent and writes
 * its audit row, so a run shows what it was set up to ask and did not.
 */
export async function refuseDeniedRequests(
  egress: Egress,
  sources: ReadonlyArray<Source>,
  denyHosts: ReadonlyArray<string>,
): Promise<DeniedRequest[]> {
  const denied: DeniedRequest[] = [];
  for (const source of sources) {
    for (const request of source.requests) {
      if (deniedHostOf(request.url, denyHosts) === null) continue;
      try {
        await askSource(egress, source, request, () => undefined);
      } catch (e) {
        if (!isDenyHostError(e)) throw e;
        denied.push({ source, request, host: e.host });
      }
    }
  }
  return denied;
}
