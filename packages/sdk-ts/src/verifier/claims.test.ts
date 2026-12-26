// What a run makes of the bytes behind a record's claims: item content and
// Merkle leaves lists, fetched from the record's URIs or supplied by the
// caller. Whose fault wrong bytes are, what an unreachable source means, and
// that none of it depends on the order sources are listed in.

import { describe, expect, it } from 'vitest';

import { merkleSha2256Root, sha256 } from '@cardanowall/crypto-core/hash';
import { encodeLeavesList } from '@cardanowall/crypto-core/merkle';

import {
  ARWEAVE,
  AR_TXID,
  AR_TXID_2,
  IPFS,
  answer,
  answerJson,
  answerStatus,
  at,
  carry,
  koios,
  network,
  permutations,
  rawCid,
  utf8,
  type Carried,
  type Route,
} from '../../tests/_support/records';
import type { VerifyReport, VerifyResolvedInput } from './types';
import { verifyResolved, verifyTx } from './verify';

const CONTENT = utf8('the content the record commits to');
const OTHER = utf8('some other bytes');
const HASHES = { 'sha2-256': sha256(CONTENT) };

const AR = `ar://${AR_TXID}`;
const AR_2 = `ar://${AR_TXID_2}`;
const AR_URL = `${ARWEAVE}/${AR_TXID}`;
const AR_2_URL = `${ARWEAVE}/${AR_TXID_2}`;
const ipfsUri = (content: Uint8Array) => `ipfs://${rawCid(content)}`;
const ipfsUrl = (content: Uint8Array) => `${IPFS}/ipfs/${rawCid(content)}`;

const itemWith = (...uris: string[]) => carry({ items: [{ hashes: HASHES, uris }] });

function run(
  carried: Carried,
  routes: Route[],
  options: Partial<VerifyResolvedInput> = {},
): Promise<VerifyReport> {
  return verifyResolved({
    txHash: carried.txHash,
    metadataCbor: carried.metadataCbor,
    confirmationDepth: 50,
    blockTime: 1700000000,
    arweaveGatewayChain: [ARWEAVE],
    ipfsGatewayChain: [IPFS],
    fetchOutbound: network(...routes).transport,
    ...options,
  });
}

const codesAt = (report: VerifyReport) =>
  report.issues.map((issue) => `${issue.code} ${issue.severity} ${issue.path.join('.')}`);

describe('item content', () => {
  it('bytes verified against their address that do not match condemn the record', async () => {
    const report = await run(itemWith(ipfsUri(OTHER)), [at(ipfsUrl(OTHER), OTHER)]);
    expect(report.verdict).toBe('failed');
    expect(report.items).toEqual([{ contentCheck: 'mismatched' }]);
    expect(codesAt(report)).toEqual(['URI_INTEGRITY_MISMATCH error items.0']);
  });

  it('bytes that cannot be attributed speak against the gateway, and the claim stays open', async () => {
    const report = await run(itemWith(AR), [at(AR_URL, OTHER)]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0',
    ]);
  });

  it('a gateway that serves other bytes for a content address is the one at fault', async () => {
    const report = await run(itemWith(ipfsUri(CONTENT)), [at(ipfsUrl(CONTENT), OTHER)]);
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0',
    ]);
  });

  it('gateways that do not answer leave the claim unchecked', async () => {
    const report = await run(itemWith(AR), [], {
      arweaveGatewayChain: ['https://one.example', 'https://two.example'],
    });
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'URI_FETCH_FAILED warning items.0.uris.0',
      'URI_FETCH_FAILED warning items.0.uris.0',
    ]);
  });

  it('asks an address once, however often the record lists it', async () => {
    const net = network(at(AR_URL, OTHER));
    await run(itemWith(AR, AR), [], { fetchOutbound: net.transport });
    expect(net.asked).toEqual([AR_URL]);
  });

  it('with fetching off, a claim is not looked at and nothing is said about it', async () => {
    const net = network(at(AR_URL, CONTENT));
    const report = await run(itemWith(AR), [], {
      fetchContent: false,
      fetchOutbound: net.transport,
    });
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(report.issues).toEqual([]);
    expect(net.asked).toEqual([]);
  });
});

// A source the run passes over for a reason of its own: what that is worth
// is known when the claim has ended, and never depends on where the source
// stands in the record.
describe('a fetch that is cut at the byte ceiling', () => {
  const tooLarge = new Uint8Array(64);
  const limits = { maxFetchBytes: 48 };

  // A source that is not needed any more is not asked, so the warning is
  // there only when the cut fetch came first.
  it('is one more failed attempt once another source satisfied the claim', async () => {
    for (const uris of permutations([AR, AR_2])) {
      const report = await run(itemWith(...uris), [at(AR_URL, tooLarge), at(AR_2_URL, CONTENT)], {
        limits,
      });
      expect(report.verdict).toBe('valid');
      expect(report.items).toEqual([{ contentCheck: 'checked' }]);
      expect(codesAt(report)).toEqual(
        uris[0] === AR ? ['URI_FETCH_FAILED warning items.0.uris.0'] : [],
      );
    }
  });

  it('is an error at its URI when it leaves the claim open, once for each gateway', async () => {
    const report = await run(itemWith(AR), [() => answer(tooLarge)], {
      limits,
      arweaveGatewayChain: ['https://one.example', 'https://two.example'],
    });
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([{ contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0',
      'CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0',
    ]);
    expect(report.issues.slice(1).map((issue) => issue.message)).toEqual([
      `the fetch of "${AR}" from https://one.example was aborted at the 48-byte ceiling (limits.maxFetchBytes)`,
      `the fetch of "${AR}" from https://two.example was aborted at the 48-byte ceiling (limits.maxFetchBytes)`,
    ]);
  });

  it('is an error beside copies that prove nothing, whichever comes first', async () => {
    for (const uris of permutations([AR, AR_2])) {
      const report = await run(itemWith(...uris), [at(AR_URL, tooLarge), at(AR_2_URL, OTHER)], {
        limits,
      });
      expect(report.verdict).toBe('unverifiable');
      const atUri: string[] = [];
      atUri[uris.indexOf(AR)] =
        `CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.${uris.indexOf(AR)}`;
      atUri[uris.indexOf(AR_2)] =
        `URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.${uris.indexOf(AR_2)}`;
      expect(codesAt(report)).toEqual(['CONTENT_UNAVAILABLE error items.0', ...atUri]);
    }
  });

  it('does not stand as an error beside a record that is condemned', async () => {
    for (const uris of permutations([AR, ipfsUri(OTHER)])) {
      const report = await run(
        itemWith(...uris),
        [at(AR_URL, tooLarge), at(ipfsUrl(OTHER), OTHER)],
        { limits },
      );
      expect(report.verdict).toBe('failed');
      expect(codesAt(report)).toEqual([
        'URI_INTEGRITY_MISMATCH error items.0',
        ...(uris[0] === AR ? ['URI_FETCH_FAILED warning items.0.uris.0'] : []),
      ]);
    }
  });
});

describe('limits of the whole run', () => {
  const two = carry({
    items: [
      { hashes: HASHES, uris: [AR] },
      { hashes: HASHES, uris: [AR_2] },
    ],
  });

  it('once the attempts are used up, every later claim ends on the limit without a request', async () => {
    const net = network(at(AR_URL, CONTENT), at(AR_2_URL, CONTENT));
    const report = await run(two, [], {
      limits: { maxFetchAttempts: 1 },
      fetchOutbound: net.transport,
    });
    expect(net.asked).toEqual([AR_URL]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.items).toEqual([{ contentCheck: 'checked' }, { contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual(['CONTENT_FETCH_LIMIT_EXCEEDED error items.1']);
  });

  it('the bytes of all fetches together are limited too', async () => {
    const net = network(at(AR_URL, CONTENT), at(AR_2_URL, CONTENT));
    const report = await run(two, [], {
      limits: { maxFetchBytes: CONTENT.length, maxTotalFetchBytes: CONTENT.length + 1 },
      fetchOutbound: net.transport,
    });
    expect(report.items).toEqual([{ contentCheck: 'checked' }, { contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual(['CONTENT_FETCH_LIMIT_EXCEEDED error items.1']);
  });
});

describe('sources this run declines', () => {
  it('an IPFS address without an IPFS gateway is reported when it leaves the claim open', async () => {
    const report = await run(itemWith(ipfsUri(CONTENT)), [], { ipfsGatewayChain: [] });
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual([
      'CONTENT_UNAVAILABLE error items.0',
      'URI_TARGET_FORBIDDEN error items.0.uris.0',
    ]);
  });

  it('and is of no interest once another source satisfies the claim, wherever it stands', async () => {
    for (const uris of permutations([AR, ipfsUri(CONTENT)])) {
      const report = await run(itemWith(...uris), [at(AR_URL, CONTENT)], { ipfsGatewayChain: [] });
      expect(report.verdict).toBe('valid');
      expect(report.issues).toEqual([]);
    }
  });

  it('a path a gateway could resolve outside the content is never requested', async () => {
    const net = network(() => answer(CONTENT));
    const report = await run(itemWith(`${ipfsUri(CONTENT)}/a/../../b`), [], {
      fetchOutbound: net.transport,
    });
    expect(net.asked).toEqual([]);
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toContain('URI_TARGET_FORBIDDEN error items.0.uris.0');
  });
});

describe('the deny list', () => {
  it('a denied explorer fails the run before anything is sent to it', async () => {
    const carried = itemWith(AR);
    const net = network(koios(carried, 50, 'https://denied.example/api/v1'));
    const report = await verifyTx({
      txHash: carried.txHash,
      cardanoGatewayChain: ['https://denied.example/api/v1'],
      denyHosts: ['denied.example'],
      fetchOutbound: net.transport,
    });
    expect(report.verdict).toBe('failed');
    expect(codesAt(report)).toEqual(['SERVICE_INDEPENDENCE_VIOLATION error ']);
    expect(net.asked).toEqual([]);
    expect(report.auditTrail).toMatchObject([
      { url: 'https://denied.example/api/v1/tx_cbor', status: null },
    ]);
  });

  it('a denied explorer is reported wherever it stands in the chain', async () => {
    const carried = itemWith(AR);
    for (const chain of permutations(['https://denied.example/api/v1', 'https://good.example'])) {
      const report = await verifyTx({
        txHash: carried.txHash,
        cardanoGatewayChain: chain,
        denyHosts: ['denied.example'],
        fetchOutbound: network(koios(carried, 50, 'https://good.example')).transport,
      });
      expect(report.verdict).toBe('failed');
      expect(codesAt(report)).toEqual(['SERVICE_INDEPENDENCE_VIOLATION error ']);
    }
  });

  it('a denied gateway is reported wherever it stands, and the claim is still checked elsewhere', async () => {
    for (const chain of permutations(['https://denied.example', ARWEAVE])) {
      const net = network(at(AR_URL, CONTENT), at(`https://denied.example/${AR_TXID}`, CONTENT));
      const report = await run(itemWith(AR), [], {
        arweaveGatewayChain: chain,
        denyHosts: ['*.example'],
        fetchOutbound: net.transport,
      });
      expect(net.asked).toEqual([AR_URL]);
      expect(report.verdict).toBe('failed');
      expect(report.items).toEqual([{ contentCheck: 'checked' }]);
      expect(codesAt(report)).toEqual(['SERVICE_INDEPENDENCE_VIOLATION error items.0.uris.0']);
      expect(report.auditTrail.filter((call) => call.status === null)).toMatchObject([
        { url: `https://denied.example/${AR_TXID}`, purpose: 'arweave' },
      ]);
    }
  });
});

describe('the verdict does not depend on order', () => {
  const verdictOf = (report: VerifyReport) => ({
    verdict: report.verdict,
    items: report.items,
    merkle: report.merkle,
    errors: report.issues.filter((issue) => issue.severity === 'error').map((issue) => issue.code),
  });

  it('of the URIs, when one satisfies the claim beside sources that fail', async () => {
    const routes = [at(AR_URL, CONTENT), at(AR_2_URL, OTHER)];
    const seen = new Set<string>();
    for (const uris of permutations([AR, AR_2, ipfsUri(CONTENT)])) {
      seen.add(JSON.stringify(verdictOf(await run(itemWith(...uris), routes))));
    }
    expect([...seen]).toEqual([
      JSON.stringify({
        verdict: 'valid',
        items: [{ contentCheck: 'checked' }],
        merkle: [],
        errors: [],
      }),
    ]);
  });

  it('of the URIs, when one of them provably names other content', async () => {
    const routes = [at(AR_URL, CONTENT), at(ipfsUrl(OTHER), OTHER)];
    const seen = new Set<string>();
    for (const uris of permutations([AR, AR_2, ipfsUri(OTHER)])) {
      seen.add(JSON.stringify(verdictOf(await run(itemWith(...uris), routes))));
    }
    expect([...seen]).toEqual([
      JSON.stringify({
        verdict: 'failed',
        items: [{ contentCheck: 'mismatched' }],
        merkle: [],
        errors: ['URI_INTEGRITY_MISMATCH'],
      }),
    ]);
  });

  it('of the gateways', async () => {
    const gateways = ['https://good.example', 'https://wrong.example', 'https://down.example'];
    const routes = [
      at(`https://good.example/${AR_TXID}`, CONTENT),
      at(`https://wrong.example/${AR_TXID}`, OTHER),
    ];
    for (const chain of permutations(gateways)) {
      const report = await run(itemWith(AR), routes, { arweaveGatewayChain: chain });
      expect(verdictOf(report)).toEqual({
        verdict: 'valid',
        items: [{ contentCheck: 'checked' }],
        merkle: [],
        errors: [],
      });
    }
  });

  it('of the gateways of an address that names other bytes than the record', async () => {
    // One gateway serves the content of the record for an address that names
    // something else, and one serves what the address names.
    const uri = ipfsUri(OTHER);
    const routes = [
      at(`https://kind.example/ipfs/${rawCid(OTHER)}`, CONTENT),
      at(`https://exact.example/ipfs/${rawCid(OTHER)}`, OTHER),
    ];
    for (const chain of permutations(['https://kind.example', 'https://exact.example'])) {
      const report = await run(itemWith(uri), routes, { ipfsGatewayChain: chain });
      expect(verdictOf(report)).toEqual({
        verdict: 'failed',
        items: [{ contentCheck: 'mismatched' }],
        merkle: [],
        errors: ['URI_INTEGRITY_MISMATCH'],
      });
    }
  });

  it('of the explorers', async () => {
    const carried = carry({ items: [{ hashes: HASHES }] });
    const other = carry({ items: [{ hashes: { 'sha2-256': sha256(OTHER) } }] });
    const serves = koios(carried, 50, 'https://serves.example');
    const lies = koios(
      { txHash: carried.txHash, txCbor: other.txCbor },
      50,
      'https://lies.example',
    );
    const unaware: Route = (url) =>
      url.startsWith('https://unaware.example') ? answerJson([]) : undefined;
    const down: Route = (url) =>
      url.startsWith('https://down.example') ? answerStatus(503) : undefined;

    const outcome = async (chain: string[]) => {
      const report = await verifyTx({
        txHash: carried.txHash,
        cardanoGatewayChain: chain,
        fetchOutbound: network(serves, lies, unaware, down).transport,
      });
      return [report.verdict, ...report.issues.map((issue) => issue.code)].join(' ');
    };
    const outcomes = async (chain: string[]) =>
      new Set(await Promise.all(permutations(chain).map(outcome)));

    const [S, L, U, D] = [
      'https://serves.example',
      'https://lies.example',
      'https://unaware.example',
      'https://down.example',
    ];
    expect(await outcomes([S, L, U, D])).toEqual(new Set(['valid']));
    expect(await outcomes([L, U, D])).toEqual(new Set(['unverifiable TX_INTEGRITY_MISMATCH']));
    expect(await outcomes([U, D])).toEqual(new Set(['unverifiable TX_NOT_FOUND']));
    expect(await outcomes([D])).toEqual(new Set(['unverifiable PROVIDER_UNAVAILABLE']));
  });
});

describe('Merkle commitments', () => {
  const leaves = [
    new Uint8Array(32).fill(1),
    new Uint8Array(32).fill(2),
    new Uint8Array(32).fill(3),
  ];
  const root = merkleSha2256Root(leaves);
  const document = encodeLeavesList({ leaves, root });
  const commit = (over: Record<string, unknown> = {}) => ({
    alg: 'rfc9162-sha256',
    root,
    leaf_count: leaves.length,
    ...over,
  });
  const merkleOnly = (over: Record<string, unknown> = {}) => carry({ merkle: [commit(over)] });

  it('a supplied leaves list that folds to the root on chain is checked', async () => {
    const report = await run(merkleOnly(), [], { merkleLeaves: { 0: document } });
    expect(report.verdict).toBe('valid');
    expect(report.merkle).toEqual([{ contentCheck: 'checked' }]);
  });

  it('a fetched one is, too', async () => {
    const report = await run(merkleOnly({ uris: [AR] }), [at(AR_URL, document)]);
    expect(report.verdict).toBe('valid');
    expect(report.merkle).toEqual([{ contentCheck: 'checked' }]);
  });

  it('a supplied list for other leaves condemns the record', async () => {
    const others = [
      new Uint8Array(32).fill(7),
      new Uint8Array(32).fill(8),
      new Uint8Array(32).fill(9),
    ];
    const report = await run(merkleOnly(), [], {
      merkleLeaves: { 0: encodeLeavesList({ leaves: others, root: merkleSha2256Root(others) }) },
    });
    expect(report.verdict).toBe('failed');
    expect(report.merkle).toEqual([{ contentCheck: 'mismatched' }]);
    expect(codesAt(report)).toEqual(['MERKLE_ROOT_MISMATCH error merkle.0']);
  });

  it('the number of leaves is compared with the chain before the root', async () => {
    const report = await run(merkleOnly({ leaf_count: 4, root: new Uint8Array(32) }), [], {
      merkleLeaves: { 0: document },
    });
    expect(report.verdict).toBe('failed');
    expect(codesAt(report)).toEqual(['SCHEMA_MERKLE_LEAF_COUNT_MISMATCH error merkle.0']);
  });

  it.each([
    ['bytes that are not CBOR', utf8('not a leaves list')],
    ['a list followed by one more byte', Uint8Array.from([...document, 0x00])],
  ])('%s are a malformed list', async (_what, supplied) => {
    const report = await run(merkleOnly(), [], { merkleLeaves: { 0: supplied } });
    expect(report.verdict).toBe('failed');
    expect(codesAt(report)).toEqual(['SCHEMA_MERKLE_LEAVES_MALFORMED error merkle.0']);
  });

  it('a malformed list from a gateway speaks against the gateway', async () => {
    const report = await run(merkleOnly({ uris: [AR] }), [at(AR_URL, utf8('an error page'))]);
    expect(report.verdict).toBe('unverifiable');
    expect(report.merkle).toEqual([{ contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual([
      'MERKLE_LEAVES_UNAVAILABLE error merkle.0',
      'URI_PROVIDER_INTEGRITY_MISMATCH warning merkle.0.uris.0',
    ]);
  });

  describe('a checkpoint of a tiled log instead of a leaves list', () => {
    const checkpoint = utf8(
      `log.example/tree\n${leaves.length}\n${btoa(String.fromCharCode(...root))}\n`,
    );

    it('cannot be read, which fails a record that commits to nothing else', async () => {
      const report = await run(merkleOnly(), [], { merkleLeaves: { 0: checkpoint } });
      expect(report.verdict).toBe('failed');
      expect(report.merkle).toEqual([{ contentCheck: 'not_checked' }]);
      expect(codesAt(report)).toEqual(['MERKLE_UNSUPPORTED error merkle.0']);
    });

    it('and is only noted beside an item claim', async () => {
      const both = carry({ items: [{ hashes: HASHES }], merkle: [commit()] });
      const report = await run(both, [], { merkleLeaves: { 0: checkpoint } });
      expect(report.verdict).toBe('valid');
      expect(codesAt(report)).toEqual(['MERKLE_UNSUPPORTED info merkle.0']);
    });
  });

  it('a list that cannot be obtained leaves a Merkle-only record unverifiable', async () => {
    const report = await run(merkleOnly({ uris: [AR] }), []);
    expect(report.verdict).toBe('unverifiable');
    expect(codesAt(report)).toEqual([
      'MERKLE_LEAVES_UNAVAILABLE error merkle.0',
      'URI_FETCH_FAILED warning merkle.0.uris.0',
    ]);
  });

  it('and is a warning beside a content claim that was verified', async () => {
    const both = carry({
      items: [{ hashes: HASHES, uris: [AR] }],
      merkle: [commit({ uris: [AR_2] })],
    });
    const report = await run(both, [at(AR_URL, CONTENT)]);
    expect(report.verdict).toBe('valid');
    expect(report.items).toEqual([{ contentCheck: 'checked' }]);
    expect(report.merkle).toEqual([{ contentCheck: 'not_checked' }]);
    expect(codesAt(report)).toEqual([
      'MERKLE_LEAVES_UNAVAILABLE warning merkle.0',
      'URI_FETCH_FAILED warning merkle.0.uris.0',
    ]);
  });

  it('with fetching off and nothing supplied, the commitment is not looked at', async () => {
    const report = await run(merkleOnly({ uris: [AR] }), [at(AR_URL, document)], {
      fetchContent: false,
    });
    expect(report.verdict).toBe('valid');
    expect(report.merkle).toEqual([{ contentCheck: 'not_checked' }]);
    expect(report.issues).toEqual([]);
  });

  it('a list supplied for a commitment the record does not have is reported as unused', async () => {
    const report = await run(merkleOnly(), [], { merkleLeaves: { 0: document, 3: document } });
    expect(report.verdict).toBe('valid');
    expect(codesAt(report)).toEqual(['OUT_OF_PROFILE_SKIPPED info merkle.3']);
  });
});

describe('what the run reports about its requests', () => {
  it('lists every request with its purpose, in the order made', async () => {
    const carried = itemWith(AR, ipfsUri(CONTENT));
    const report = await verifyTx({
      txHash: carried.txHash,
      arweaveGatewayChain: [ARWEAVE],
      ipfsGatewayChain: [IPFS],
      fetchOutbound: network(koios(carried), at(AR_URL, CONTENT), at(ipfsUrl(CONTENT), CONTENT))
        .transport,
    });
    expect(report.verdict).toBe('valid');
    expect(
      report.auditTrail.map((call) => `${call.purpose} ${call.method} ${call.status}`),
    ).toEqual([
      'cardano POST 200',
      'cardano POST 200',
      'cardano GET 200',
      'arweave GET 200',
      'ipfs GET 200',
    ]);
  });
});
