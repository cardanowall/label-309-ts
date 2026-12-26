# @cardanowall/sdk-ts — the TypeScript SDK for Label 309 Proof-of-Existence

The browser + Node TypeScript SDK for [Label 309](https://github.com/cardanowall/label-309) Proof-of-Existence on Cardano: a **standalone verifier** (three roles), a **gateway-agnostic HTTP client**, **off-host signing** helpers, and **seed-derived identity** helpers.

## What it is

Label 309 anchors a content hash on Cardano under metadata label 309 so that anyone can later prove "this content existed on or before block time T" — without trusting any server, domain, or issuer identity. This package is the high-level TypeScript surface over that standard:

- **Verify** any Label 309 transaction from chain metadata alone — no issuer server in the trust path.
- **Publish, read, and decrypt** records against **any** Label 309 gateway (you supply the base URL and an opaque key).
- **Sign** records off-host (AWS KMS, GCP HSM, YubiHSM, air-gapped) — the private key never touches the SDK.
- **Derive identity** keypairs, recipient strings, signers, and sealed-PoE decryption from a single 32-byte seed.

It builds on two lower-level packages — [`@cardanowall/poe-standard`](../poe-standard) (the wire format) and [`@cardanowall/crypto-core`](../crypto-core) (the primitives) — and re-exports the parts a consumer needs. The verifier and sealed-PoE logic are **byte-identical** to the [Python](../sdk-py) and [Rust](../sdk-rs) twins, validated against shared canonical-CBOR test vectors. Runs in the browser, Node.js, Deno, and Bun.

## Install

```sh
npm install @cardanowall/sdk-ts
```

## Quick start

### Verify a record (standalone: no gateway, no issuer trust)

`verifyTx` reads the transaction from a public chain explorer, binds its bytes to the hash, takes the label 309 metadata out of it, runs the structural validator, compares the confirmation depth, verifies the record signatures, and fetches and checks the content the record points to. It contacts the explorers and storage gateways of the run and nothing else.

```ts
import { verifyTx } from '@cardanowall/sdk-ts';

const report = await verifyTx({ txHash: '<64 hex characters>' });

console.log(report.verdict); // 'valid' | 'pending' | 'unverifiable' | 'failed'
console.log(report.exitCode); // 0 valid, 1 failed, 2 unverifiable, 3 pending
console.log(report.record); // the decoded Label 309 record
console.log(report.issues); // every finding: { code, severity, path, message }
console.log(report.items, report.merkle); // one { contentCheck } per claim
console.log(report.auditTrail); // one row per network call of the run
```

`failed` says the record is wrong, whoever verifies it, with one exception: beside `SERVICE_INDEPENDENCE_VIOLATION` it speaks of the hosts this run was set up to use. `unverifiable` says this run could not establish something (an explorer or a gateway did not answer, a limit was reached, a key was not the right one) and another run may. `pending` says the transaction is not yet as deep as `confirmationDepthThreshold` (default 15).

Where the run goes is yours to say. Each list is asked in order:

| Option                | Default                                                                                     |
| --------------------- | ------------------------------------------------------------------------------------------- |
| `cardanoNetwork`      | `'mainnet'` (or `'preprod'`)                                                                |
| `cardanoGatewayChain` | the public Koios endpoint of the network                                                    |
| `blockfrostProjectId` | none; when given, Blockfrost is asked after the Koios chain                                 |
| `minExplorers`        | 1; that many explorers must serve the transaction and agree on its block                    |
| `arweaveGatewayChain` | `ARWEAVE_GATEWAY_DEFAULTS`                                                                  |
| `ipfsGatewayChain`    | none: without one, an `ipfs://` URI is declined                                             |
| `denyHosts`           | none; hosts the run must not contact (see below)                                            |
| `fetchContent`        | `true`; `false` fetches no content: a claim whose bytes you did not supply is `not_checked` |

Nothing is sent to a host of `denyHosts`, and a run that is set up to use one is `failed` with `SERVICE_INDEPENDENCE_VIOLATION`. A listed explorer ends the run before any explorer is asked. A listed storage gateway does not end it: it is reported at each URI it would have served, and the other gateways and claims are checked all the same. The list compares names and IP literals and does not resolve names.

When you already hold the record body and the facts of its block, for instance from an index, `verifyResolved({ txHash, metadataCbor, confirmationDepth, blockTime })` runs the same pipeline without asking an explorer. The report says that the chain facts are the caller's word (`chainFactSources`). Pass `txCbor` as well and the body is bound to the transaction.

#### Sealed records: reading what was sent to you

A sealed item is opened with a keyring. The keyring belongs to the run: every credential is tried on every sealed item, so there is no index to pair them. The plaintext reaches you through `onPlaintext`, and only there: it is called once for an item, after the item was decrypted and its plaintext matched the hashes of the record, and never for any other outcome. The run waits for it before it goes on, and when it throws, the run ends with that error.

```ts
const report = await verifyTx({
  txHash: '<tx hash>',
  decryption: [{ recipientSecretKey: mySecretKey }], // or { passphrase: '...' }
  onPlaintext: async (itemIndex, plaintext) => {
    await writeFile(`item-${itemIndex}.bin`, plaintext);
  },
});
// report.items[0] is { contentCheck: 'checked', decryption: { decrypted: true, plaintextHashOk: true } }
```

By then the transaction is bound to its hash and deep enough, the record is well formed, and the plaintext has the hashes the record names. The verdict is not in yet: a signature may not hold, and a later item may still fail. Where you rely on more than the content of that one item, keep the plaintext apart until the report says `valid`. The report never carries plaintext. Ciphertext you already hold goes in as `ciphertextBytes: { [itemIndex]: bytes }`, a leaves list as `merkleLeaves: { [merkleIndex]: bytes }`; supplied bytes are used instead of the URIs.

#### Limits, stopping a run, following it

```ts
const stop = new AbortController();
const report = await verifyTx({
  txHash,
  limits: { maxFetchBytes: 8 * 1024 ** 3, maxTotalFetchBytes: null, runTimeoutMs: null },
  signal: stop.signal,
  onProgress: ({ claim, index, received, total, gateway }) => {
    console.log(`${claim}[${index}] ${received}/${total ?? '?'} from ${gateway}`);
  },
});
```

| Limit                | Default             | What it bounds                                       |
| -------------------- | ------------------- | ---------------------------------------------------- |
| `connectTimeoutMs`   | 10 000              | reaching the server (see below)                      |
| `idleTimeoutMs`      | 30 000              | the longest silence inside one call                  |
| `explorerTimeoutMs`  | 30 000              | one whole call to an explorer                        |
| `runTimeoutMs`       | 600 000             | the whole run; `null` for no limit                   |
| `maxFetchBytes`      | 64 MiB              | one fetch                                            |
| `maxTotalFetchBytes` | 8 x `maxFetchBytes` | all content bytes of the run; `null` for no limit    |
| `maxFetchAttempts`   | 256                 | all content requests of the run; `null` for no limit |

`fetch` does not say when a connection stands, so the first two limits bound the wait for the headers of an answer together, 40 seconds by default. A server that stays silent longer has run into `connectTimeoutMs`.

A download has no time limit of its own: one that is slow and steady succeeds. The content of an item without `enc` is hashed while it arrives and is never held, so `maxFetchBytes` can be raised to any size for it without a cost in memory. A Merkle leaves list and the ciphertext of a sealed item are held in memory whole, each up to `maxFetchBytes`.

An answer that announces more than `maxFetchBytes` is not read, and one that turns out to have more is cut there. Neither ends the claim: the next gateway and the next URI are asked. When nothing else settles the claim, that fetch is reported at its URI as `CONTENT_FETCH_LIMIT_EXCEEDED`. A limit of the whole run ends that claim and every later one with the same code.

Aborting `signal` ends the run: it rejects with the reason of the signal and never with a report, every request in flight is closed, and no further one is made. `onProgress` is called after each piece of a content body (never for an explorer, a redirect or supplied bytes); `received` starts again when another source is read, and `total` is there when the source announced a size. A callback that throws ends the run with that error. Neither changes anything in the report.

### Download the content a record points to

`verifyTx` checks content and keeps none of it. `downloadContent` is for when you want the bytes. It asks the `uris` of a claim at the same gateways and under the same deny list, limits and audit trail as the verifier, writes what arrives into a target of yours, and checks it against the `hashes` of the record while it arrives. A connection that drops is continued where it stopped. A gateway that serves other bytes is passed over, and so is one that keeps breaking off after a few bytes: three requests in a row that each bring less than 64 KiB, or a request that the gateways still to be asked would have to pay for out of `limits.maxFetchAttempts`.

```ts
import { open } from 'node:fs/promises';
import { downloadContent, verifyTx } from '@cardanowall/sdk-ts';

const report = await verifyTx({ txHash: '<tx hash>', fetchContent: false });
const item = report.record?.items?.[0];
if (report.verdict !== 'valid' || item === undefined) throw new Error('nothing to download');

const file = await open('content.bin', 'w+');
const result = await downloadContent({
  uris: item.uris ?? [],
  expected: { hashes: item.hashes },
  target: {
    write: async (piece, position) => {
      // A write may take a part of the piece: the rest is given again.
      for (let done = 0; done < piece.byteLength;) {
        const { bytesWritten } = await file.write(piece, done, undefined, position + done);
        done += bytesWritten;
      }
    },
    truncate: (length) => file.truncate(length),
    read: async (position, length) => {
      const { buffer, bytesRead } = await file.read(new Uint8Array(length), 0, length, position);
      return buffer.subarray(0, bytesRead);
    },
  },
  limits: { maxFetchBytes: 8 * 1024 ** 3, maxTotalFetchBytes: null, runTimeoutMs: null },
  onProgress: ({ received, total, gateway }) => {
    console.log(`${received}/${total ?? '?'} from ${gateway}`);
  },
});
await file.close();

console.log(result.outcome, result.received);
```

The result is a value for everything you have to decide on:

| `outcome`        | What it says                                                                                                                                                                                                    | The target holds           |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `complete`       | The expected content arrived. `uri` and `gateway` name the source of its last byte.                                                                                                                             | the content                |
| `recordMismatch` | `uri` is an address that names its bytes (an `ipfs://` URI with a raw CID), a gateway delivered exactly those, and they do not have the `hashes` you passed. The record contradicts itself. Never with a judge. | nothing                    |
| `unavailable`    | No source delivered the content.                                                                                                                                                                                | the first `received` bytes |
| `limit`          | `limit` names it. `maxFetchBytes`: no source delivered the content and at least one had more bytes than are accepted. `runTimeoutMs`, `maxTotalFetchBytes`, `maxFetchAttempts`: the call ended.                 | the first `received` bytes |

Every result also carries `failures`, one `{ uri, gateway?, reason, host?, message }` for each source that did not deliver (`declined`: the URI is not fetched at all; `denied`: the gateway is on the deny list, `host` names it; `unreachable`; `refused`: complete content that is not the expected one; `tooLarge`), and the `auditTrail` of the call. After anything but `complete`, a later call with the same target and `resumeFrom: result.received` goes on from there. The bytes of the earlier call are read back and hashed with the rest, so nothing is taken on trust, and when they turn out to be wrong everything is fetched again.

What is your own to fix is thrown instead: `VerifierInputError` for an argument that cannot be used, the error of the target, of the judge or of `onProgress` as it was thrown, and the reason of `signal` when you cancelled. `limits.maxFetchBytes` is the largest content that is accepted, however many requests it arrives in. The content is never held in memory.

A target is three functions: `write(piece, position)` (stores the whole piece or throws; pieces come in order, `position` is always the size so far), `truncate(length)` and `read(position, length)` (at least one byte, at most `length`; asked only for the bytes `resumeFrom` names and for a judge). The Node file handle above is one. Open it with `'r+'` to go on in a file that exists. In a browser (call `close()` when the download has ended, however it ended, so in a `finally`):

```ts
// In a worker, on the origin private file system: reads back what it wrote.
async function accessHandleTarget(name: string): Promise<DownloadTarget & { close(): void }> {
  const directory = await navigator.storage.getDirectory();
  const handle = await directory.getFileHandle(name, { create: true });
  const access = await handle.createSyncAccessHandle();
  return {
    write: (piece, position) => {
      if (access.write(piece, { at: position }) < piece.byteLength) {
        throw new Error('the file did not take the whole piece');
      }
    },
    truncate: (length) => access.truncate(length),
    read: (position, length) => {
      const buffer = new Uint8Array(length);
      return buffer.subarray(0, access.read(buffer, { at: position }));
    },
    close: () => access.close(), // nobody else can open the file before
  };
}

// A file the user picked. What a writable stream wrote is in the file only
// after close(), so this target serves `hashes` and `resumeFrom` (with a new
// target for every call) and not a judge.
async function writableTarget(
  handle: FileSystemFileHandle,
): Promise<DownloadTarget & { close(): Promise<void> }> {
  const writable = await handle.createWritable({ keepExistingData: true });
  return {
    write: (piece, position) =>
      writable.write({ type: 'write', position, data: piece as Uint8Array<ArrayBuffer> }),
    truncate: (length) => writable.truncate(length),
    read: async (position, length) => {
      const file = await handle.getFile();
      return new Uint8Array(await file.slice(position, position + length).arrayBuffer());
    },
    close: () => writable.close(),
  };
}

// In memory, for content that is small enough to hold.
function memoryTarget(): DownloadTarget & { bytes(): Uint8Array } {
  let held = new Uint8Array(0);
  return {
    write(piece, position) {
      if (position + piece.byteLength > held.byteLength) {
        const longer = new Uint8Array(position + piece.byteLength);
        longer.set(held);
        held = longer;
      }
      held.set(piece, position);
    },
    truncate(length) {
      held = held.slice(0, length);
    },
    read: (position, length) => held.subarray(position, position + length),
    bytes: () => held,
  };
}
```

The ciphertext of a sealed item has no hash in the record. For it, pass a judge in place of the hashes. It is called with each complete content a source delivered, read back from the target, until it accepts one:

```ts
const sealed = await downloadContent({
  uris: item.uris ?? [],
  target: memoryTarget(),
  expected: {
    judge: async (content, length) => {
      // true: this is the ciphertext. false: other bytes, ask the next source.
      // Throw when you cannot tell, for instance for want of the right key:
      // the call ends with your error and the target keeps the content.
      return opensWithMyKey(await collectBody(content), length);
    },
  },
});
```

### Inclusion certificates

An inclusion certificate is a JSON file that proves that a content hash is a leaf of a Merkle tree whose root a Label 309 record committed on chain. Checking one takes two steps, and they answer different questions.

```ts
import { certificate } from '@cardanowall/sdk-ts';

const file: unknown = JSON.parse(text);

// 1. The file alone: is it a certificate, and does every proof fold to the root it names?
const math = certificate.verifyInclusionCertificate(file);
// { ok, items: [{ index, leaf, verified, reason? }], anchorClaim, rejection? }

// 2. The chain: does the transaction the file names carry that root, for a
//    tree of that size, in a block of that time, on that network?
const confirmation = await certificate.confirmInclusionCertificate(file, {
  cardanoNetwork: 'mainnet',
});
// { state: 'confirmed' | 'unconfirmed' | 'rejected', reason?, math, chain?, auditTrail }
if (confirmation.state === 'confirmed') {
  console.log(
    new Date(confirmation.chain!.blockTime * 1000),
    confirmation.chain!.confirmationDepth,
  );
}
```

`verifyInclusionCertificate` takes any JSON value, makes no network call and throws for nothing a file can contain: a value that is not a certificate comes back with `rejection: { reason, path }`. Every item is recomputed. `ok` speaks about the arithmetic alone. Whatever the file says about itself is the word of whoever produced it: the `verified` of an item, and `anchorClaim` with its transaction, its block time and its `explorerUrls`. Show these as claims, never as facts, and do not send anyone to the links of the file to confirm it.

`confirmInclusionCertificate` reads the transaction from explorers you choose, with the options of `verifyTx` (`cardanoNetwork`, `cardanoGatewayChain`, `blockfrostProjectId`, `minExplorers`, `confirmationDepthThreshold`, `denyHosts`, `limits`, `signal`, `fetchOutbound`). It binds the bytes of the transaction to its hash, validates the record it carries and looks for the commitment by root and algorithm.

| `state`       | What it says                                                 | `reason`                                                                                                                                         |
| ------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `confirmed`   | The math holds and the chain carries what the file names.    | none                                                                                                                                             |
| `rejected`    | The file is wrong: its math fails, or the chain contradicts. | none (see `math`), `NETWORK_MISMATCH`, `METADATA_NOT_FOUND`, `RECORD_INVALID`, `ROOT_NOT_IN_RECORD`, `TREE_SIZE_MISMATCH`, `BLOCK_TIME_MISMATCH` |
| `unconfirmed` | This run could not establish it. Another run may.            | `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`, `INSUFFICIENT_CONFIRMATIONS`                                                    |

A file whose math fails is rejected without a network call. The time to show is `chain.blockTime`: it is read from the chain in this run, like `chain.blockSlot`, `chain.confirmationDepth` and `chain.sources` (what each explorer said). `chain` is there once the commitment was found in the record.

A producer makes the file with `certificate.buildInclusionCertificate({ anchor, merkle, leaves, targets })`, which refuses an empty list of targets and a root the leaves do not hash to. A target with an `index` names one of several equal leaves. `certificate.encodeCoseInclusionProof(item, merkle, anchor)` gives the CBOR proof of one item; it recomputes the item first and refuses one that does not fold to the root.

### The conformance command

The package installs `cardanowall-sdk-conformance`, the verifier as a program: one transaction in, the report as JSON on standard output, the verdict as the exit code.

```sh
npx cardanowall-sdk-conformance <tx-hash> [--gateway <koios-url>]... [--threshold <blocks>]
```

| Exit code | Meaning                                                                                  |
| --------- | ---------------------------------------------------------------------------------------- |
| 0         | `valid`                                                                                  |
| 1         | `failed`                                                                                 |
| 2         | `unverifiable`                                                                           |
| 3         | `pending`                                                                                |
| 4         | the command itself failed: arguments it cannot use, or a run that ended without a report |

Exit code 4 is never a statement about a record, and nothing is written to standard output with it. `--gateway` names a Koios-compatible explorer and may be repeated; `--threshold` is the depth a transaction must have (default 15).

### Talk to a gateway (publish, read, balance)

`baseUrl` is **required** and must include the API version segment (e.g. `https://gateway.example.com/api/v1`) — the client binds to no particular deployment and appends only the bare resource suffix, so the version (and any proxy path prefix) lives entirely in this value. `apiKey`, when present, is an **opaque** bearer token forwarded verbatim as `Authorization: Bearer <apiKey>`; the SDK never parses or assumes its format. Omit it for anonymous read-only use.

```ts
import { Label309Client } from '@cardanowall/sdk-ts';

const client = new Label309Client({
  baseUrl: 'https://gateway.example.com/api/v1', // any Label 309 gateway; include the version segment
  apiKey: process.env.LABEL309_API_KEY, // opaque; omit for anonymous reads
});

// Read surface — no auth required for public records.
const record = await client.records.get('<tx hash>');
// To verify a record, run the standalone verifier (see above) — the gateway
// hosts no verify endpoint, so a verdict never depends on trusting a server.

// Authenticated read.
const { balanceUsdMicros } = await client.account.balance(); // decimal string, never coerced
```

PoE submissions debit the gateway's own balance model, so every publish needs a price lock. Request a quote first, then pass `quote_id` to the publish call:

```ts
const quote = await client.poe.quote({
  recordBytes: 256,
  recipientCount: 0,
  fileSizes: [], // the size of each file the publish stores
});

// Hash-only PoE: hash the content, build the record, submit. One HTTP call.
const result = await client.poe.publishContent({
  content: 'hello world', // string (UTF-8) or Uint8Array
  quoteId: quote.quote_id,
  // signer is optional; omit to publish unsigned (profile=core)
});
console.log(result.id, result.status, result.balance_after_usd_micros);
```

`publishContent` / `publishPrehashed` also co-hash the content under several algorithms (`hashAlgs: ['sha2-256', 'blake2b-256']`, bound into one item) and accept optional `uris` (already-pinned `ar://` / `ipfs://` content mirrors) and a `supersedes` link to an earlier record. `client.poe` further exposes the low-level `uploads` / `publish` / `publishBatch`, and `quote`, plus `uploadResumable` (one file of any size, chunked above ~48 MiB) and `wait` (follow a record until it is submitted or confirmed). `client.records.list({ sealed: true })` pages through sealed records. The feed does not know whom a sealed record is for: to find the ones you can open, list them and try to decrypt each locally.

Storing bytes costs money at the moment they are stored, whether or not a publish follows. That is why the upload helpers return receipts and why a failed sealed publish hands back everything needed to continue without storing anything twice (below).

The priced helpers quote internally, so they take a `maxUsdMicros` price cap instead of a `quoteId`. `publishMerkle({ leaves, leafAlg?, maxUsdMicros?, signer? })` commits N leaf hashes under one RFC 9162 root and returns the exact published `recordBytes`. The sealed flow is two-phase, so a failed publish never re-encrypts or re-pays storage:

```ts
import { sealPrepare, preparedSealToJson, preparedSealFromJson } from '@cardanowall/sdk-ts';

// Phase 1 — pure and offline: encrypt every item to the recipient set.
const prepared = sealPrepare({
  items: [{ content: fileBytes }],
  recipients: [recipientPublicKey], // 1216-byte X-Wing keys (or 32-byte x25519 with kem: 'x25519')
});
persist(preparedSealToJson(prepared)); // the portable prepared_seal_json_v1 artifact

// Optional price preview before committing to storage.
const quote = await client.poe.quotePreparedSeal({ prepared });

// Phase 2 — online: quote → upload ciphertexts → publish. A failure throws a
// `SubmitSealedError` holding what a retry needs: `uploads` (receipts of the
// ciphertexts already stored and paid for), `uploadSession` (a chunked upload
// that was cut short) and `recordBytes` (the record, once it was assembled).
// `onUploaded` hands out each receipt the moment its upload is final and is
// waited for, so the receipt is on disk before anything else is spent.
// `onUploadSession` does the same with the session of a ciphertext large enough
// to travel in chunks, before the first chunk.
import { SubmitSealedError, type SubmitSealedInput } from '@cardanowall/sdk-ts';

const input: SubmitSealedInput = {
  prepared: preparedSealFromJson(restore()),
  maxUsdMicros: 2_000_000n, // refuse to spend more than $2
  signer, // optional
  onUploaded: (receipt) => persistReceipt(receipt), // may return a promise
  onUploadSession: (session) => persistSession(session), // the same
};

let submission;
try {
  submission = await client.poe.submitSealed(input);
} catch (err) {
  if (!(err instanceof SubmitSealedError)) throw err;
  // The same input plus what the error holds. Now, or in a later run that
  // restored the three from disk.
  submission = await client.poe.submitSealed({
    ...input,
    uploaded: err.uploads,
    uploadSession: err.uploadSession,
    recordBytes: err.recordBytes,
  });
}
console.log(submission.response.id, submission.uris, submission.recordBytes);
```

Always pass all three. When it is not known whether a publish went through, `recordBytes` is what keeps the retry from paying twice: the gateway recognises a record it already has, and a record assembled again may have other bytes, because a signer need not sign the same way twice. Without `recordBytes` the retry runs with the same `signer`, `supersedes` and price cap as the first call.

A killed process leaves no error to read `recordBytes` from. The next run then assembles the record again, which gives the same bytes as long as the signer gives the same signature. If yours does not (a remote signer may randomise), let it store each signature before it returns it, and return the stored one when it is asked to sign the same bytes again.

The price is capped by `maxUsdMicros`. Without it, a `quote` you pass to `submitSealed` (the preview you showed the user) is the cap: if that quote has expired and the new price is higher, the call stops with a `MaxUsdExceededError` instead of spending more than was shown. The cap is checked against the quote before anything is stored, and then before each further upload and before the publish, against what storage was charged so far, plus a forecast for the files still to be stored, plus what the publish will charge. One upload can still cost more than was quoted for it, because the gateway names its charge afterwards; nothing further is spent then.

`client.poe.publishSealed({ items, recipients, ... })` is the one-shot form of the same flow (prepare + submit in one call). Its `SubmitSealedError` also carries the `prepared` seal it made, and the retry is the same call with that error added: `publishSealed({ ...input, retry: err })`. It never encrypts, stores or publishes twice. Nothing is persisted before the call, so a flow that must survive a crash uses the two phases.

To deliver to someone who has no Label 309 identity, seal to a **shared passphrase** instead of recipient keys — anyone who knows it opens the record, with no delivery address involved. The passphrase surface mirrors the recipient one: two-phase `passphraseSealPrepare` + `submitPassphraseSealed` (with `quotePreparedPassphraseSeal` for a preview, and the same receipts, upload session and record bytes on failure), plus a one-shot wrapper with the same `retry`. A prepared passphrase seal persists as `prepared_passphrase_seal_json_v1` (`preparedPassphraseSealToJson` / `preparedPassphraseSealFromJson`); the document holds the ciphertext and the public key-derivation parameters, never the passphrase, so a retry needs no second prompt. Read the passphrase from the environment or a prompt, never a source-embedded literal:

```ts
const passphrase = process.env.SEAL_PASSPHRASE!;

const submission = await client.poe.publishPassphraseSealed({
  items: [{ content: fileBytes }],
  passphrase,
  hashAlgs: ['sha2-256', 'blake2b-256'], // co-hash the item under both algorithms
  maxUsdMicros: 500_000n, // refuse to spend more than $0.50
});
console.log(submission.response.id, submission.uris);
```

A recipient opens it by passing the passphrase to `verifyTx` — a `{ passphrase }` entry in `decryption` joins the same keyring as any recipient key and is tried against every sealed item.

### Retries, idempotency keys, and time limits

`quote`, `uploads`, `publish`, and `publishBatch` send exactly one request. Each spends or reserves something, so repeating one is your decision. `uploads`, `publish`, and `publishBatch` take an `idempotencyKey`, with which the gateway treats a repeat as the same operation. The client never makes up a key of its own.

The upload helpers (`uploadResumable`, and the uploads inside the sealed and Merkle helpers) repeat only what cannot charge twice: a chunk, a status read, a session completion, and a single-file upload the storage backend refused as momentarily unavailable. A dropped connection, a timeout, and HTTP 408 / 429 / 5xx are retried up to `maxRetries` times (default 4) after 250 ms, 500 ms, 1 s, and 2 s, and never sooner than a `Retry-After` header asks (whole seconds, at most 300).

A chunked upload that runs out of retries is not thrown away. The `ResumableUploadError` (code `INTERRUPTED`) names the session (`sessionId`), and `uploadResumable({ source, sessionId })` continues it, sending only the missing chunks. The session is deleted only when you cancel or the gateway refuses the upload for good. A refusal about the account (HTTP 401, 402, 403) is not such a refusal: it is raised at once as its typed error (`InsufficientFundsError` for 402) and the session stays, so after a top-up the same session finishes without a second upload. From `uploadResumable` its id is the one `onSessionCreated` reported; from the sealed helpers it is `SubmitSealedError.uploadSession`.

The client sends through the `fetch` you give it, by default the platform's, and adds no proxy handling of its own. Node's built-in `fetch` ignores `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` unless the process opts in (`NODE_USE_ENV_PROXY=1` or `--use-env-proxy`); once it has, a request to `localhost` or `127.0.0.1` goes to the proxy like any other, so name a gateway on the same machine in `NO_PROXY`.

Every request has a time limit, enforced by the client even if the `fetch` you plug in ignores abort signals:

```ts
const client = new Label309Client({
  baseUrl: 'https://gateway.example.com/api/v1',
  timeouts: { requestMs: 60_000, uploadMs: 330_000 }, // the defaults
});
```

`requestMs` bounds an ordinary request, `uploadMs` a request the gateway answers only after storing bytes; requests that carry a body get extra time in proportion to its size. A limit that elapses rejects with `RequestTimeoutError`. A 2xx answer whose body is not what the call needs rejects with `MalformedResponseError`. `client.poe.wait` gives up after 30 minutes unless you pass `timeoutMs`, and replaces a connection that has been silent for 90 seconds.

### Sign off-host (key never enters the SDK)

The signing surface touches only public data — the canonical record bytes (in) and the 32-byte public key + 64-byte signature (out). Your signer callback owns the private key, whether that is AWS KMS, a YubiHSM, or an air-gapped workstation.

```ts
import { prepareSigStructure, assembleCoseSign1 } from '@cardanowall/sdk-ts';

// 1. Build the COSE Sig_structure bytes to be signed.
const { sigStructureBytes } = prepareSigStructure({ record, signerPubkey });

// 2. Sign those bytes anywhere — KMS, HSM, offline. Return 64 raw Ed25519 bytes.
const signature = await myExternalSigner(sigStructureBytes);

// 3. Assemble the COSE_Sign1 and the chunked sigs[] entry for the record.
const { sigEntry } = assembleCoseSign1({ record, signerPubkey, signature });
```

`assembleCoseSign1` (like its CIP-8 hashed-mode twin `assembleCoseSign1Hashed`) checks the signature against the record and the public key before it returns, and throws an `OffHostSignError` (`SIGNATURE_INVALID`) when they do not match, so a signer that answered for the wrong key or the wrong bytes is caught before anything is published.

### Identity from a 32-byte seed

A developer holding a raw seed derives every keypair, recipient string, signer, and sealed-PoE decryption — no web account envelope required.

```ts
import {
  deriveKeysFromSeed,
  recipientsFromSeed,
  signerFromSeed,
  decryptSealedFromSeed,
} from '@cardanowall/sdk-ts';

const keys = deriveKeysFromSeed(seed); // { ed25519, x25519, mlkem768x25519 }
const me = recipientsFromSeed(seed); // { age: 'age1…', age1pqc: 'age1pqc…' }
const signer = signerFromSeed(seed); // a path-1 Signer for the publish helpers

// Decrypt a sealed PoE addressed to this seed — works for both classical
// (x25519) and hybrid post-quantum (mlkem768x25519 / X-Wing) records.
// `hashes` are those of the item: the envelope is bound to them.
const result = decryptSealedFromSeed({ seed, envelope, ciphertext, hashes: item.hashes });
if (result.matched) {
  console.log(result.plaintext);
}
```

## API overview

Everything is reachable from the package root; submodule entry points (`/verifier`, `/client`, `/identity`, `/merkle`, `/hash`, `/certificate`, `/fetch`) exist for tree-shaking.

**Verifier** (`@cardanowall/sdk-ts` or `/verifier`)

- `verifyTx(input)` / `verifyResolved(input)`: the full pipeline; both return a `VerifyReport`, throw `VerifierInputError` for an argument they cannot work with, and reject with the reason of `signal` when it is aborted.
- `resolveCardanoTx`: steps 1 and 2 alone, the transaction from the explorers, bound to its hash, with its chain facts.
- `downloadContent(options)`: the bytes of a claim into a target of yours; returns a `DownloadResult` (`complete`, `recordMismatch`, `unavailable`, `limit`). Types: `DownloadContentOptions`, `DownloadTarget`, `DownloadJudge`, `DownloadProgress`, `DownloadFailure`.
- `verifyRecordSignatures`, `bindTransactionBytes`, `verifyIpfsCidBinding`, `parseCid`, `decodeTxWitnesses`, `decodeTxSummary`: single stages.
- `DEFAULT_PROFILE`, `detectConformanceProfile`, `profileImplements`, `planProfileSkips`: the four conformance profiles (`core`, `signed`, `sealed`, `recipient-sealed`).
- `CONFIRMATION_DEPTH_THRESHOLD_DEFAULT` (15), `ARWEAVE_GATEWAY_DEFAULTS`, `exitCodeForVerdict`, `verifyReportToDict` (the report as plain JSON values).
- Types: `VerifyTxInput`, `VerifyResolvedInput`, `VerifyReport`, `VerifyLimits`, `VerifyProgress`, `OnPlaintext`, `OnProgress`, `DecryptionCredential`.

**Certificates** (`certificate.*` from the root, or `/certificate`)

- `verifyInclusionCertificate(value)`: the file's own math, no network. `confirmInclusionCertificate(value, options?)`: the math and then the anchor on chain.
- `readInclusionCertificate`, `buildInclusionCertificate`, `encodeCoseInclusionProof`, `encodeIetfInclusionProof`, and the constants a certificate carries verbatim.

**Command**: `cardanowall-sdk-conformance <tx-hash>`, the verifier as a program with the verdict as its exit code.

**Client** (`/client`)

- `Label309Client({ baseUrl, apiKey?, fetch?, timeouts? })` — `baseUrl` required, key opaque.
- `client.poe.{quote, publishContent, publishPrehashed, quotePreparedSeal, submitSealed, publishSealed, quotePreparedPassphraseSeal, submitPassphraseSealed, publishPassphraseSealed, publishMerkle, uploads, uploadResumable, abandonUploadSession, publish, publishBatch, wait}`. `publishContent` co-hashes via `hashAlgs` and accepts `uris` + `supersedes`.
- Two-phase sealed publishing: `sealPrepare` (to recipients) / `passphraseSealPrepare` (to a shared passphrase), `preparedSealToJson` / `preparedSealFromJson` (the portable `prepared_seal_json_v1` artifact) and `preparedPassphraseSealToJson` / `preparedPassphraseSealFromJson` (`prepared_passphrase_seal_json_v1`), `sealedRecord` / `encodeSealedRecord` (air-gap assembly seams), plus `SubmitSealedError`, which carries the `prepared` seal, the `UploadReceipt`s, an unfinished `uploadSession`, and the `recordBytes`. `@cardanowall/sdk-ts/testing` prepares seals with a random generator you supply, for reproducible tests; never publish one of those.
- `priceAfterStoring({ uploadedUnder, toConsume, charges })`: the total price of a publish whose files you stored yourself with `uploadResumable`. Storage is charged when the bytes arrive, so compare this, not the total of a refreshed quote, with the price you agreed to.
- `priceWhileStoring({ quote, files })`: the total price of such a publish between two uploads. Each file is `{ bytes, chargedUsdMicros? }`; one that is not stored yet, or was stored before this publish, counts with its share of the quoted storage.
- `client.records.{list, count, get}`, `client.account.balance()`. `list` filters by `signer`, `scheme`, `sealed`, and block / time windows; a row not yet in a transaction has `tx_hash: null`. There is no server-side verify endpoint, so a verdict always runs through the standalone verifier.
- Off-host signing: `prepareSigStructure`, `assembleCoseSign1`, plus the CIP-8 hashed-mode pair `prepareSigStructureHashed` / `assembleCoseSign1Hashed`. All four refuse a record the structural validator rejects (`InvalidRecordError`); a record that lists a critical extension in `crit` is signed only when `supportedCriticalExtensions` names it.
- HTTP errors extending `Label309HttpError`: `InsufficientFundsError`, `AccountInArrearsError` (402, the account owes money and may publish nothing until a top-up clears the debt; carries the negative `balanceUsdMicros` and `topUpUrl`), `QuoteExpiredError`, `QuoteAlreadyConsumedError`, `ServiceUnavailableError` (503, e.g. no FX snapshot yet — retryable), `RateLimitedError`, `UnauthorizedError`, `ValidationFailedError`, `MalformedCborError`, and more. Client-side errors extend plain `Error`: `InvalidClientConfigError` (bad config), `MaxUsdExceededError` (a quote exceeded the price cap), `RequestTimeoutError`, `MalformedResponseError`, `PartialUploadError` (a file was refused), `ResumableUploadError` (an upload stopped; names the session to continue), and `PoeFailedError` (the record failed for good).

**Identity** (`/identity`)

- `deriveKeysFromSeed`, `recipientsFromSeed`, `signerFromSeed`, `recipientKeyBundleFromSeed`, `decryptSealedFromSeed`.
- Recipient codecs `encodeAgeX25519Recipient`, `encodeAgeXWingRecipient`, `parseAgeRecipient`.
- Low-level derive primitives `deriveEd25519KeypairFromSeed`, `deriveX25519KeypairFromSeed`, `deriveMlKem768X25519KeypairFromSeed`.

**Wire format & primitives** (re-exported for convenience)

- From `@cardanowall/poe-standard`: `validatePoeRecord`, `encodePoeRecord`, `encodeRecordBodyForSigning`, `encodeSignedRecordBody`, `InvalidRecordError`, the error-code catalogues (`STRUCTURAL_ERROR_CODES`, `VERIFIER_ERROR_CODES`, `ERROR_CODES`), `severityOf`, `PoeRecordSchema`.
- From `@cardanowall/crypto-core`: `eciesSealedPoeWrap` / `eciesSealedPoeUnwrap` (sealed PoE; both check the content against the item's `hashes`, and a seal names its `kem`), `hash.*` (digests), `merkle.*` (`merkleSha2256Root`, `merkleSha2256InclusionProof`, `merkleSha2256VerifyInclusion`, leaves-list codecs).

**Egress** (`/fetch`): the one way a run reaches the network.

- `wrapFetchOutbound(transport, auditTrail, { denyHosts?, limits?, signal? })` gives the egress of a run. It refuses a denied host before anything is sent, follows the redirects of an Arweave gateway (https only, to the host the fetch started from or a subdomain of it, at most `MAX_REDIRECT_HOPS`), reads the body, counts it, stops at the byte ceiling and at the time limits, closes what it does not read to the end, and writes one row `{ url, method, status, bytes, durationMs, purpose }` for every call, the failed ones included.
- A transport (`FetchOutbound`) makes exactly one request and follows no redirect: `(url, { method, purpose, headers?, body?, signal }) => { status, location?, contentRange?, contentLength?, body }`, where `body` is an `AsyncIterable<Uint8Array>` or, for a transport of your own, a `Uint8Array`. `defaultFetchOutbound` does this with the platform's `fetch`. Pass your own as `fetchOutbound` to decide how the run reaches the network; it needs no limits and no counting of its own.
- `collectBody(body)` gives a whole body in memory, `bodyOfBytes(bytes)` a body from bytes.
- Errors, told apart by `code`: `DenyHostError`, `BodyTooLargeError`, `OutboundTimeoutError`, `RunLimitError`, `RedirectRefusedError`, `OutboundFailedError`, `UnsupportedTargetError`, with `isDenyHostError`, `isBodyTooLargeError`, `isOutboundTimeoutError`, `isRunLimitError`.
- `DENY_HOSTS_DEFAULT`, `matchesDenyList`, `canonicalHost`: the deny list is a filter on names and IP literals. It does not resolve names, so it is no protection against a name that points at an internal address.

See the package source for the exhaustive list.

## The three verifier roles

A consumer picks how far down the trust chain to go:

- **Structural validator** — a pure function over the CBOR bytes (`validatePoeRecord`). No I/O, no signatures, no decryption.
- **Public verifier**: `verifyTx` without a keyring, or under a profile below `recipient-sealed`. It fetches the metadata, runs the structural validator, verifies record signatures and checks the content of items that are not sealed. It does not decrypt.
- **Recipient verifier**: `verifyTx` under the profile `recipient-sealed` (the default) with a `decryption` keyring: the public verifier, and it opens sealed items, checks their plaintext against the hashes of the record and hands it to `onPlaintext`.

## Sealed PoE & post-quantum

Sealed records wrap a content-encryption key to one or more recipient public keys (age-style sealed envelope). The default KEM is **X-Wing** (`mlkem768x25519`, hybrid ML-KEM-768 + X25519), addressed by `age1pqc…` recipient strings; the classical `x25519` path (`age1…`) remains available. Both open through `decryptSealedFromSeed` and through the keyring of the verifier, which take the right secret from the `kem` of the envelope.

## Cross-implementation parity

The verifier, the structural validator, the sealed-PoE construction, the off-host signing builder, and the seed-derivation are **byte-identical** across the TypeScript, [Python](../sdk-py), and [Rust](../sdk-rs) SDKs. Parity is enforced by shared known-answer-test corpora (canonical-CBOR record bodies, COSE_Sign1 build vectors, seed-derive vectors, recipient-string vectors). A record published or signed by one implementation verifies identically under the others.

## Standard & service independence

A Label 309 proof verifies from three inputs only: the **transaction metadata**, optionally the **content bytes**, and a **public blockchain explorer**. No issuer server sits in the trust path. `verifyTx` contacts only the explorers and gateways of the run, sends every request through one egress (every call is a row of `VerifyReport.auditTrail`), and refuses the hosts of `denyHosts`. So the standalone verifier can be pointed at any infrastructure and its verdict does not rest on the service that published the record.

## Relation to the other packages

- **`@cardanowall/crypto-core`** — closed-catalogue cryptographic primitives (hash, KDF, signature, KEM, AEAD, CBOR, COSE, sealed-PoE, Merkle, recipient encoding, seed derivation). The building blocks this SDK is built on.
- **`@cardanowall/poe-standard`** — the Label 309 wire-format library: record schema, canonical-CBOR encoder, pure structural validator, error-code catalogue.
- **`@cardanowall/sdk-py`** — the Python SDK: a byte-identical parity twin of this package, validated against the same canonical-CBOR vectors.
- **`cardanowall`** (Rust crate) — the Rust SDK: the byte-parity twin in Rust, blocking HTTP, secure-by-default egress. The `cardanowall` CLI is built on it.

## License

Apache-2.0.
