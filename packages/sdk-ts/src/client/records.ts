// `client.records.*` wraps the open-standard indexer read surface. The
// configured `baseUrl` carries the gateway version segment, so these methods
// append only the bare resource suffix:
//
//   GET  /records                   → records.list(input?)
//   GET  /records/count             → records.count(input)
//   GET  /records/{tx_hash}         → records.get(txHash)
//
// The PoE namespace owns the mutation methods (uploads, publish,
// publishBatch + the high-level publishContent/submitSealed/publishMerkle
// helpers); reads live here under Records — same tag grouping the OpenAPI
// registry uses (`tags: ['Records']` on these operationIds).
//
// Auth is optional: chain data is public. When an API key is configured the
// SDK forwards it as `Authorization: Bearer …`, and the gateway then also
// shows the caller its own rows that are not anchored yet, with the
// owner-only fields (`account_id`, `id`) filled in.
//
// The feed is recipient-blind: it has no idea whom a sealed record is
// addressed to. Finding the records one can open means listing sealed records
// and trying to decrypt each of them locally.

import type { GatewayReply, GatewayTransport, JsonObject } from './transport';
import type {
  RecordResource,
  RecordsCountInput,
  RecordsCountResponse,
  RecordsFilter,
  RecordsListInput,
  RecordsListResponse,
} from './types';

/**
 * Derive the chain tip from a record page as `max(block_height +
 * num_confirmations - 1)` over the rows that carry a block height. Returns
 * `null` for an empty page or one with no anchored rows.
 */
function deriveTipBlockHeight(records: ReadonlyArray<RecordResource>): number | null {
  let tip: number | null = null;
  for (const r of records) {
    if (r.block_height === null) continue;
    const candidate = r.block_height + r.num_confirmations - 1;
    tip = tip === null ? candidate : Math.max(tip, candidate);
  }
  return tip;
}

/** The narrowing filters `list` and `count` share, in the gateway's query grammar. */
function appendFilter(params: URLSearchParams, filter: RecordsFilter): void {
  if (filter.signer !== undefined) params.set('signer', filter.signer);
  if (filter.scheme !== undefined) params.set('scheme', String(filter.scheme));
  if (filter.sealed === true) params.set('sealed', 'true');
  if (filter.fromBlock !== undefined) params.set('from_block', String(filter.fromBlock));
  if (filter.toBlock !== undefined) params.set('to_block', String(filter.toBlock));
  if (filter.fromTime !== undefined) params.set('from_time', filter.fromTime);
  if (filter.toTime !== undefined) params.set('to_time', filter.toTime);
}

/**
 * A row of a page, with the members a page is walked by: the transaction hash
 * (a string, or an explicit `null` for a record not yet submitted in a
 * transaction) and the two numbers the chain tip is derived from.
 */
function checkRecord(reply: GatewayReply, value: unknown): RecordResource {
  const row: JsonObject = reply.asObject(value);
  const txHash = row['tx_hash'];
  const blockHeight = row['block_height'];
  if (txHash !== null && typeof txHash !== 'string') throw reply.malformed();
  if (blockHeight !== null && typeof blockHeight !== 'number') throw reply.malformed();
  if (typeof row['num_confirmations'] !== 'number') throw reply.malformed();
  return row as unknown as RecordResource;
}

export class RecordsNamespace {
  readonly #transport: GatewayTransport;

  constructor(transport: GatewayTransport) {
    this.#transport = transport;
  }

  /**
   * List records as a paginated `RecordsListResponse` whose `data[]` entries
   * are the same `RecordResource` projection `get()` returns.
   *
   * The filters narrow the page and combine freely: `signer` (records carrying
   * a verified signature of that key), `scheme`, the block and time windows,
   * and `sealed: true`, which keeps sealed records only. "Sealed" says how a
   * record is encrypted, not who can open it: the gateway does not know the
   * recipients. Page with `{ cursor: previous.next_cursor }` until `has_more`
   * is false. An answer that does not say whether more pages follow, or says
   * so without naming the next one, is a `MalformedResponseError`: the first
   * would end a scan early, the second would start it over.
   *
   * An authenticated caller also sees its own records that are still being
   * submitted; those rows have `tx_hash: null` and carry the record's `id`.
   */
  async list(input?: RecordsListInput): Promise<RecordsListResponse> {
    const query = new URLSearchParams();
    if (input !== undefined) appendFilter(query, input);
    if (input?.limit !== undefined) query.set('limit', String(input.limit));
    if (input?.cursor !== undefined && input.cursor !== null) query.set('cursor', input.cursor);

    const reply = await this.#transport.request({ method: 'GET', path: '/records', query });
    const body = reply.object();
    const data = reply.array(body, 'data').map((row) => checkRecord(reply, row));
    if (typeof body['has_more'] !== 'boolean') throw reply.malformed();
    if (body['has_more'] && reply.string(body, 'next_cursor') === '') throw reply.malformed();
    const page = { ...body, data } as unknown as RecordsListResponse;
    // A gateway that reports `tip_block_height` populates confirmation data
    // directly; otherwise derive it from the page rows so sealed-record sync
    // has a tip to compute confirmation depth against.
    if (typeof page.tip_block_height === 'number') return page;
    return { ...page, tip_block_height: deriveTipBlockHeight(data) };
  }

  /**
   * Count the records matching a filter — the counting counterpart to
   * `list()`. The paginated feed never carries a total, so a caller that needs
   * the cardinality of a filter (a profile's proof count, an explorer facet)
   * asks here.
   *
   * `signer` is REQUIRED: a count's cost is the size of the matching set, which
   * only a signer scope bounds, so a signer-less count is rejected with 422
   * (`ValidationFailedError`). The remaining filters (`scheme`, `sealed`, the
   * block/time windows) narrow the count on top of the signer scope and share
   * the exact query grammar `list()` uses. The count is over the public anchored
   * set only.
   */
  async count(input: RecordsCountInput): Promise<RecordsCountResponse> {
    const query = new URLSearchParams();
    appendFilter(query, input);
    const reply = await this.#transport.request({ method: 'GET', path: '/records/count', query });
    const body = reply.object();
    reply.count(body, 'count');
    return body as unknown as RecordsCountResponse;
  }

  /**
   * Fetch a record by Cardano transaction hash. Returns the JSON
   * `RecordResource` projection — same shape every `records.list` page entry
   * carries inside `data[]`.
   *
   * 404 (RecordNotFoundError) on tx_hashes the indexer has not seen, OR on
   * un-anchored rows when the caller is not their owner (the two cases are
   * deliberately indistinguishable, so the answer reveals nothing about
   * records that are not public yet).
   */
  async get(txHash: string): Promise<RecordResource> {
    const reply = await this.#transport.request({
      method: 'GET',
      path: `/records/${encodeURIComponent(txHash)}`,
    });
    return reply.object() as unknown as RecordResource;
  }
}
