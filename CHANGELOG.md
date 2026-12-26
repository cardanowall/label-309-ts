# Changelog

All notable changes to the Label 309 TypeScript SDKs are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Pre-1.0 notice.** These packages are pre-1.0. The API, wire format, and
> conformance vectors may change in backward-incompatible ways until a 1.0
> release. Pre-1.0 versions do not carry the stability guarantees of
> [Semantic Versioning](https://semver.org/).

## [0.13.0] - 2026-12-26

### Security

- `crypto-core`: the canonical decoder accepts at most 64 levels of nested arrays and maps, the same bound in all three SDKs, and refuses semantic tags. It used to decode a tagged value into something else (a tag 1 integer became a `Date`), so two different byte strings could read as one record. Both are `MALFORMED_CBOR`. The encoder refuses a value nested deeper than the decoder would read back.
- `sdk-ts`: the transaction walk no longer recurses, so a hostile provider response cannot exhaust the stack.
- `crypto-core`: decryption no longer fails on a hybrid slot whose X25519 half is a small-order point. One such slot, which anybody can put into a record, made the whole call raise, so a recipient could not open a record that also held an honest slot for them. The slot is now an ordinary non-match.
- `sdk-ts`: `assembleCoseSign1` and `assembleCoseSign1Hashed` verify the signature against the record and the public key, and raise `OffHostSignError` with `SIGNATURE_INVALID` when it does not hold. A signer that answered for another key or other bytes used to produce a record signature nobody could verify.
- `sdk-ts`: a sealed publish compares the digest and the length the gateway names for a stored ciphertext with the ciphertext itself, and the place it names with the form of an Arweave URI. It refuses to publish a record that would point at other bytes or nowhere.
- An API key or an idempotency key with a space, a control character or a letter outside ASCII is refused by an error that does not contain it.
- `crypto-core`: sealing and opening hold the content against the item's `hashes` themselves. Sealing a content that is not the one the record names is refused with `CONTENT_HASH_MISMATCH` before anything is encrypted, and opening returns no plaintext for one. The comparison used to be left to the caller, so a sender could publish digests of one file and deliver another.
- `crypto-core`: a stream seal holds its last chunk back until the whole input was hashed. A file that changed while it was sealed gives a ciphertext without an end, which no reader accepts, and an error.
- `crypto-core`: the public sealing functions take no content key, nonce, salt or ephemeral secret any more: these are drawn fresh on every call. A repeated one reveals the sealed content. The variants that reproduce published vectors are in `@cardanowall/crypto-core/testing`.
- `crypto-core`: opening with a passphrase refuses Argon2id parameters above a ceiling (2 GiB of memory, 16 passes, 8 lanes) before it allocates anything, with `ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`. The record chooses these numbers, so a hostile one could exhaust the reader. `limits` changes the ceiling. A saved passphrase seal with such parameters is refused when it is read back.
- `sdk-ts`: a verification is bounded as a whole. `limits` names seven bounds (`connectTimeoutMs`, `idleTimeoutMs`, `explorerTimeoutMs`, `runTimeoutMs`, `maxFetchBytes`, `maxTotalFetchBytes` and `maxFetchAttempts`), each with a default. The record decides how many URIs it names, so it used to decide how long a run took and how much it read.
- `sdk-ts`: text that comes from a record, a certificate or a server is quoted in every message: control characters and marks that change the direction of text are written as escapes, and long text is cut. A record could rewrite the terminal or the log line that showed it. `quoteForMessage` is public.
- `sdk-ts`: the deny list compares hosts in one canonical form. An IPv4 address written as a number, in hex or octal, or as IPv6 (`::ffff:127.0.0.1`) is the address it stands for, and an entry `localhost` covers every loopback address and every name under it. The list judges names and IP literals: it does not resolve names.
- `crypto-core`: a Merkle leaves list with more values than a list of its size can hold is refused as `SCHEMA_MERKLE_LEAVES_MALFORMED` before it is decoded. A gateway could serve one made of one-byte values, and reading it took gigabytes of memory.

### Breaking

- `crypto-core`: `encodeCanonicalCbor` refuses what the decoder would not read back as the same value: fractions, `-0`, a `number` past 2^53 - 1 (pass a `bigint`), `undefined`, strings with a lone surrogate, and objects of any class. It used to write a float or a tag for some of these, or drop the value. `{ omitUndefined: true }` treats an `undefined` property or `Map` entry as absent.
- `crypto-core`: the COSE_Sign1 builders refuse a header label that is neither an integer nor a text string. The decoder never read one, so the result was a signature nobody could verify.
- `crypto-core`: sealing refuses a recipient key that fails validation with `INVALID_RECIPIENT_KEY` for both KEMs: an ML-KEM key outside the modulus, and an X25519 key that is a small-order point. The first used to be an untyped error, the second `X25519LowOrderPointError`.
- `crypto-core`: sealing refuses to produce two slots from the same encapsulation randomness, with `ENC_SLOTS_DUPLICATE_KEM_MATERIAL`. The result was a record every verifier rejects.
- `sdk-ts`: `publishSealed`, `submitSealed`, `quotePreparedSeal` and their passphrase twins are methods of `client.poe` only; the free functions of the same names are gone.
- `sdk-ts`: the sealed and Merkle helpers take no `idempotencyKey`, and `uploadIdempotencyKey` is gone. The SDK no longer invents idempotency keys: a key derived from the content made a gateway repeat its first answer for a day, a passing refusal included. The same bytes are stored and paid for once without a key.
- `sdk-ts`: `signatures` is gone from `publish` and `publishBatch`, with the `RecordSignature` type. A record carries its signatures itself; no gateway read the field.
- `sdk-ts`: `maxChunkRetries` of `uploadResumable` is now `maxRetries` and covers every step of the upload. A chunk that runs out of retries is reported as `INTERRUPTED`, no longer as `CHUNK_UPLOAD_FAILED`.
- `sdk-ts`: `tx_hash` of a record in the feed is `string | null`: a record that is not yet in a transaction has none.
- `sdk-ts`: an upload answer can be "accepted" as well as stored or refused (`UploadAcceptedEntry`). The helpers follow it to the end; code that calls `uploads` itself has to handle it.
- `sdk-ts`: `poe.wait` gives up after 30 minutes unless `timeoutMs` says otherwise.
- `QuoteInput` names the size of each file: `fileSizes` takes the place of `fileBytesTotal`. For one file write `[size]`, for a hash-only record `[]`. The total is worked out from the list.
- `crypto-core`: `kem` is required when sealing. It used to be `x25519` when left out.
- `crypto-core`: `unwrapStream` and `passphraseOpenStream` return `{ plaintext }` alone, without `outcome`. The iteration ends normally only when the whole item opened and matched its `hashes`, and otherwise throws `SealedStreamError` with the reason. Code that awaited `outcome` waits for the end of the iteration instead; an outcome nobody read can no longer be missed.
- `crypto-core`: `CONTENT_HASH_MISMATCH` is a new `reason` beside `WRONG_RECIPIENT_KEY`, `TAMPERED_HEADER` and `TAMPERED_CIPHERTEXT`.
- `crypto-core`: a name in `hashes` that the registry does not know (`UNSUPPORTED_HASH_ALG`), a digest of the wrong length (`HASH_DIGEST_LENGTH_MISMATCH`) and an empty map (`ENC_REQUIRES_CONTENT_HASH`) are refused on seal, open and trial decryption, before any key work.
- `poe-standard`: `encodePoeRecord` and `encodeRecordBodyForSigning` validate what they wrote and throw `InvalidRecordError`, with the validator's issues, for a record a verifier would reject. The signing helpers of `sdk-ts` do the same. A record with a critical extension is written when `supportedCriticalExtensions` names it.
- The three packages need Node.js 22.12 or later.
- The three packages import each other instead of carrying copies, and each has one copy of every class across its entry points, so `instanceof` holds whichever entry a class was imported from. The ES module and the CommonJS build are two copies still: do not mix `import` and `require` of one package.
- `sealPrepareWithRng`, `passphraseSealPrepareWithRng` and `DeterministicRng` moved to the new entry `@cardanowall/sdk-ts/testing`. A seal prepared with a given random generator can be opened by whoever can repeat it, so they serve tests and vectors only.
- `sdk-ts`: a key that does not open a sealed item no longer condemns the record. `WRONG_RECIPIENT_KEY`, a passphrase that does not fit, and a credential of the wrong shape end the run as `unverifiable`: they say something about the reader, not about the record. The verdict was `failed`.
- `sdk-ts`: the arguments of `verifyTx` and `verifyResolved` are checked before the first request, and one that cannot be used is a `VerifierInputError` that names the `field`. A `confirmationDepthThreshold` of `NaN` used to make every record `valid`.
- `sdk-ts`: the byte ceiling of one fetch is `limits.maxFetchBytes`; it was `maxFetchBytes` on the input.
- `sdk-ts`: a transport given as `fetchOutbound` performs one request and hands out the body as a stream. It never follows a redirect, never retries and enforces no byte limit: the verifier does all three around it, and records one audit row for each request, a followed or refused redirect included.
- `sdk-ts`: the object a transport answers with has another shape: `FetchOutboundResult` has a `status` and a `body`, which is bytes or an asynchronous iterable of pieces, and optionally `location`, `contentRange` and `contentLength`. It had `status`, `bytes` and `durationMs`. `FetchOutboundOptions` has a `signal`, and no longer `maxBytes` and `denyHosts`.
- `sdk-ts`: `resolveCardanoTx` takes the settings of the run (`cardanoNetwork`, `limits`, `fetchOutbound` and more) instead of `fetchFn`, and a `ResolvedTx` has `sources` instead of `provider` and `providerUrl`. The alias `HttpCall` is gone; the type is `HttpCallRecord`.
- `poe-standard`: `passphraseParamsCeiling` of the validator is a `PassphraseParams` of `crypto-core`, with the same members as the former `Argon2ParamsCeiling`. Its default is `PASSPHRASE_ARGON2_CEILING`, also from `crypto-core`; it was `DEFAULT_PASSPHRASE_PARAMS_CEILING`.
- `crypto-core`: `RecipientSecretKeys` is the one type for the keys of a recipient, in place of `UnwrapStreamKeys`, `UnwrapArgsSinglePriv`, `UnwrapArgsMultiPriv` and `UnwrapArgsBundle`. `UnwrapFailureReason` is `SealedOpenFailureReason`. The parts sealing is built from (`buildSealedEnvelope`, `EnvelopeArgs`, `SealedEnvelopeBuild`, `uniformIndexBelow`) are no longer exported.
- `sdk-ts`: `verifyInclusionCertificate` takes any JSON value and answers with a value for each: a file that is not a certificate has a `rejection` with a `reason` and a `path`, and a failed item has a `reason` from a closed list instead of free text. Fields the format calls optional may be absent. `anchorClaim` of the result is `null` when the file was rejected.
- `sdk-ts`: `encodeCoseInclusionProof` and `encodeIetfInclusionProof` recompute the item and refuse one that does not fold to the root. They believed the `verified` member of the file.
- `sdk-ts`: `buildInclusionCertificate` refuses an empty list of targets, a transaction hash that is not 64 lowercase hex characters, and a block height, slot or number of confirmations that is not a whole number from 0 to 2^53 - 1. It wrote certificates no reader accepts.
- `sdk-ts`: `add` and `addOnce` of an `IssueSink` take `{ severity }` as their fourth argument; a severity given as text is not read. `push` and `has` are gone: write `pushAll([issue])`, and look into `sorted()`.
- `sdk-ts`: in the JSON form of a report (`verifyReportToDict`) a map with a key that is not text is a list of `[key, value]` pairs, and an integer above 2^53 - 1 is its decimal digits as text, metadata labels and the bounds of the validity interval included.
- `sdk-ts`: `network` is gone from the input of `verifyResolved`: `cardanoNetwork` is the only one. `metadataLabels`, `invalid_before` and `invalid_hereafter` are `number | string`.
- `sdk-ts`: gone with the former transport: `fetchOutbound` as a function, `denyHostsFetch`, `RetryConfig`, `WrapFetchOutboundConfig`, `OutboundExhaustedError`, `UnsupportedMethodError`, `UnsupportedProtocolError`, `KOIOS_MAINNET_URL` and `BLOCKFROST_MAINNET_HOST`. `defaultFetchOutbound` stays and is a transport of the new shape. `wrapFetchOutbound` builds the recording and bounded egress the verifier uses.

### Changed

- A publish of several files tells the gateway the size of each one when it asks for a price. A gateway that stores small files free of charge applies that to every file, so a bare total, which counts as one file, was priced too high.
- The parts of a price are described as gateways compute them: `storage_usd_micros` is storage with the operator's margin on it, `service_usd_micros` is the margin on the network fee.
- `UploadAttemptReleaseReason` knows `sends_exhausted` and `closed_by_operator`.
- `sdk-ts`: the content of an item that is not sealed is hashed while it arrives and is not held, so `limits.maxFetchBytes` can be raised to any size. A download has no time limit of its own: a slow and steady one succeeds.
- `sdk-ts`: several copies of a passphrase-sealed item cost one key derivation for each passphrase, and none before a ciphertext that could be one is in hand.

### Added

- `crypto-core`: `MAX_CBOR_NESTING_DEPTH`, and the functions that walk a CBOR item without decoding it (`readCborHead`, `cborItemSpans`, `cborMapEntries`, `cborStringPayload`, `assertSingleCborItem`).
- `crypto-core`: `detachCoseSign1` turns the result of a CIP-30 `signData` call into a record signature. It sets the payload to `null` and keeps the signed header bytes exactly as the wallet wrote them.
- `poe-standard`: `parseCid` and the `ParsedCid` type, the parser behind the validator. `sdk-ts` exports the same function instead of a second parser with rules of its own.
- `sdk-ts`: `AccountInArrearsError`, raised when a gateway refuses a publish because the account owes money from a reversed payment. It carries the negative balance and the top-up URL.
- `sdk-ts`: `timeouts` on the client: `requestMs` (60 seconds) and `uploadMs` (330 seconds). Every request has a limit, and one that carries a body gets more time in proportion to its size. A limit that elapses is a `RequestTimeoutError`.
- `sdk-ts`: a failed sealed publish can be continued. `SubmitSealedError` carries the prepared seal, the receipts of what is stored, the unfinished upload session, and the record bytes; `submitSealed` takes the receipts, the session and the record bytes back, and `publishSealed` takes the error itself (`retry`). Bytes that were assembled once are published as they are, so a publish that got through and only lost its answer is not paid for twice. `onUploaded` hands out each receipt before anything else is spent.
- `sdk-ts`: `preparedPassphraseSealToJson` and `preparedPassphraseSealFromJson`: a passphrase seal can be saved between the two phases, as a recipient seal already could. The document never holds the passphrase.
- `sdk-ts`: filters of the record feed: signer, scheme, sealed, and block and time windows.
- `sdk-ts`: `onUploadSession` of `submitSealed` is told the upload session of a ciphertext that travels in chunks before its first chunk is sent, so a caller who stores it can go on with a long upload after the process was killed. It may return a promise, which is awaited; so may `onSessionCreated` of `uploadResumable`.
- `sdk-ts`: `CertificateTarget` takes an `index`: of several leaves with one hash, as files with the same content have, it names the one that is meant. Without it the first is certified, as before.
- `sdk-ts`: `MalformedResponseError`, raised when a gateway answers with success but without what the call needs.
- An upload takes `expectedSha256`. A new upload compares it with the bytes it is about to send, a resume with the digest the session was opened for, and a mismatch is refused with `SOURCE_MISMATCH` before any content is sent. A file that changed after the caller hashed it is therefore not stored and charged.
- Upload results carry the charge the gateway names, as `chargedUsdMicros`.
- `crypto-core`: `derivePassphraseCek` and `openWithPassphraseCek` split opening with a passphrase in two, so that several copies of one ciphertext cost one key derivation.
- `crypto-core`: `contentMatchesHashes`.
- `crypto-core`: an `INVALID_RECIPIENT_KEY` error has the `index` of the key in the list.
- `poe-standard`: `encodeSignedRecordBody`, the signed bytes of a record that was already validated.
- `sdk-ts`: the plaintext of a sealed item reaches the caller through `onPlaintext`: once, after the item was decrypted and matched the `hashes` of the record. It never stands in the report.
- `sdk-ts`: `downloadContent` fetches the content a record points to into storage of the caller. It checks the content while it arrives, goes on where a connection broke off or an earlier call ended, passes over a gateway that serves other bytes, and says how it ended. Content of any size is never held in memory.
- `sdk-ts`: `confirmInclusionCertificate` holds an inclusion certificate against the chain: the transaction it names must carry its root, for a tree of its size, in a block of its time, on the network of the run. `readInclusionCertificate` turns any JSON value into a typed certificate or names the first thing that keeps it from being one.
- `sdk-ts`: `minExplorers`: how many explorers must serve the transaction and agree on its block. `chainFactSources` in the report names everyone who stated the chain facts, or says that they are the caller's word.
- `sdk-ts`: `signal` ends a verification, a download or a confirmation: the call rejects with its reason, every request in flight is closed and no further one is made. `onProgress` is called for every piece of content that arrives.
- `sdk-ts`: the entry `@cardanowall/sdk-ts/fetch` has the parts of the verifier's network layer: `collectBody`, `bodyOfBytes`, `redirectTarget`, `canonicalHost`, and the errors of a request that failed.

### Fixed

- `crypto-core`: a record whose extension holds a map with `false` beside `0`, `true` beside `1`, a negative integer key, or a `__proto__` key encodes to its own bytes. The encoder put some of these keys in the wrong order or lost one, so an honest record signature over such a record failed.
- `crypto-core`: A record signature whose protected header is not in canonical form verifies. The standard signs the header bytes exactly as published, and some wallets and signing devices write them in another valid form; such an honest signature was reported as `MALFORMED_SIG_COSE_SIGN1`. Labels must still be unique integers or text strings.
- `crypto-core`: The leaves-list decoder refuses a document with a key the format does not define and a `leaf_count` outside 1 to 4294967295, both as `SCHEMA_MERKLE_LEAVES_MALFORMED`.
- `crypto-core`: A text string that starts with a byte-order mark is `MALFORMED_CBOR`, as the canonical profile requires, and the encoder refuses to write one.
- `poe-standard`: an algorithm named after a property every JavaScript object has, such as `constructor`, is an unknown algorithm. It used to pass as a known one.
- `poe-standard`: Structural validation reports every problem of a record at once. A field of the wrong type used to hide all problems with algorithms, lengths, URIs, and signatures anywhere else in the record. An entry or an envelope of the wrong shape is still reported for its shape alone.
- `poe-standard`: An `ipfs://` URI is held to the CID profile exactly. A base32 CID with padding, a spare character or set trailing bits, a CID whose numbers are not in their shortest form, and a path after a CIDv0 are `INVALID_URI`; they used to pass.
- `poe-standard`: The elements of the label 309 chunk array are judged in the order they stand, so all three SDKs report the same code for an array with more than one defect.
- `poe-standard`: A missing field and a value of the wrong type are reported with the same codes as in the Python and Rust SDKs, wherever in the record they stand. An absent `root` or `nonce` was a type mismatch instead of `SCHEMA_MISSING_REQUIRED`, and a map with integer keys in the place of another value hid the code of that place.
- `sdk-ts`: The transaction summary accepts the set tag only where the ledger defines a set, counts a map only for the redeemers, and leaves out a `network_id` that is neither 0 nor 1.
- `sdk-ts`: the verifier reads every transaction encoding the ledger accepts. A transaction carrying indefinite-length CBOR outside the record, which Plutus data and long lists commonly do, was reported as unreadable although its record was sound. The record itself must still be definite-length.
- `sdk-ts`: `tx_witnesses` and the script count understand sets tagged 258, so the signers of a Conway transaction are listed, and count redeemers in their map form.
- `sdk-ts`: The transaction summary and signers are read field by field. Deep Plutus data, or one malformed witness, no longer hides the rest.
- `sdk-ts`: Bytes after the transaction are refused as `MALFORMED_CBOR`, and so are bytes after its auxiliary data.
- `sdk-ts`: a transaction holding an integer above 2^53, such as a large token quantity, is read instead of being reported as unreadable.
- `sdk-ts`: a dropped connection, a timeout, and HTTP 408, 429, and 5xx no longer end an upload. The step is repeated with growing pauses that respect `Retry-After`, and an upload that still fails keeps its session, so it continues from the missing chunks. HTTP 401, 402, and 403 keep the session too.
- `sdk-ts`: a file whose storage the gateway finishes later is followed to its receipt instead of being reported as a failure.
- `sdk-ts`: a quote that expired is not replaced by a more expensive one behind the caller's back. The quote passed in is the price cap unless `maxUsdMicros` sets another. Before each upload of a sealed publish and again before the publish itself, the cap is compared with what storage was charged so far, plus a forecast for the files still to be stored, plus what the publish will charge; it used to be compared with the total of the new quote, which let the sum go over it. `priceWhileStoring` gives that sum to a caller who stores content himself, and `priceAfterStoring` the one after the last file.
- `sdk-ts`: a quote in another currency than USD is refused with `INVALID_QUOTE_AMOUNT` wherever its numbers are compared: with `maxUsdMicros`, with a quote passed in, in `priceWhileStoring` and in `priceAfterStoring`. Its amounts were read as micro-USD.
- `sdk-ts`: `poe.wait` replaces a connection that has been silent for 90 seconds and waits out a gateway that is briefly unavailable.
- An upload session is deleted only when the gateway says the session itself is over. Any other refusal, a reused idempotency key included, leaves it in place, and the failure names it.
- An upload session is used only when its chunks add up to the file. A session that names other chunks than its own size gives, a chunk above 1 GiB or more than 1 000 000 chunks is refused before anything is sent into it, and so is an answer about the session that lists a chunk it does not have.
- The answer that says an upload is stored must name the digest and the length of what was sent and, on Arweave, a valid address; otherwise the upload ends with `INVALID_RECEIPT` and returns no address. The caller of the upload helper used to get whatever the gateway named.
- `sdk-ts`: a page of the record feed that does not say whether more follow (`has_more`), or says so and gives no `next_cursor`, is a `MalformedResponseError`. It was read as the last page, which ended a scan early.
- `sdk-ts`: a time limit of more than about 24.8 days is kept. The timer of JavaScript fired at once for such a value, so `poe.wait` gave up immediately.
- A repeated upload request sends the bytes of the first attempt, even when the caller has changed the buffer.
- Content that the storage provider refuses (`storage-rejected`) ends the upload session: it is deleted and not offered for a resume, which could only end the same way.
- `crypto-core`: sealing refuses what a reader would refuse, more than 1024 slots or more than 65536 bytes of envelope, before anything is encrypted (`ENC_SLOTS_TOO_MANY`, `ENC_ENVELOPE_TOO_LARGE`).
- `crypto-core`: `coseSign1Label309Build` signs the hashed form when the unprotected header says `"hashed": true`. It signed the plain form, which no verifier accepts under that header.
- `crypto-core`: white space around a seed or a recipient string is the Unicode set, the same in all three SDKs. A string that begins with a byte-order mark is refused; it used to be accepted here alone.
- A saved prepared seal whose envelope goes beyond 1024 slots or 65536 bytes is refused when it is read back. It used to be refused only after its files had been stored and paid for.
- `crypto-core`: aborting a stream takes effect before its next chunk, also when one read of the source had filled several chunks. The stream could run to its normal end instead.
- `sdk-ts`: the order of `uris` and of gateways no longer changes the verdict. A URI the run declines, such as an `ipfs://` one without `ipfsGatewayChain`, used to make a record `unverifiable` although another URI had delivered the content.
- `sdk-ts`: with `cardanoNetwork` set to `preprod` the default explorers are those of preprod. They were those of mainnet, so a preprod record was not found and a mainnet one was reported as preprod. A transaction whose bytes belong to another network is `TX_NOT_FOUND`.
- `sdk-ts`: a record signature under an algorithm this verifier does not check is `SIGNATURE_UNSUPPORTED` (info) and takes nothing from the record. It was judged by its key first and failed the record.
- `sdk-ts`: `fetchContent: false` with a keyring leaves sealed items `not_checked`, without an error.
- `sdk-ts`: `verifyResolved` with `txCbor` binds the record body to that transaction. The transaction of another record could stand in the report beside `valid`.
- `sdk-ts`: a leaves list in the format of a transparency-log checkpoint is `MERKLE_UNSUPPORTED`, no longer a malformed list.
- `sdk-ts`: the path of an `ipfs://` URI is encoded segment by segment, and a path that would leave its CID is declined.
- `sdk-ts`: ciphertext, leaves or credentials that were supplied and not used are named in the report as `OUT_OF_PROFILE_SKIPPED` (info).
- `sdk-ts`: the confirmation depth is counted from the two heights an explorer states, as the standard defines it. A `num_confirmations` in the answer of a Koios endpoint used to take its place, and endpoints do not count it alike.
- `sdk-ts`: an explorer that answers with incomplete or contradictory facts, or with those of another transaction, is passed over and the next one is asked.
- `sdk-ts`: the status of a gateway error is the HTTP status of its answer. The `status` member of the error document was preferred, so a proxy that answered 503 with the document of a refusal made an outage look final.
- `sdk-ts`: turning a report into JSON never fails. A record with an integer key in an extension raised an error, and a `__proto__` key was lost.
- `sdk-ts`: the conformance command runs when it is started through the link a package manager installs, and `--version` prints the version of the package.
- `sdk-ts`: `cardanowall-sdk-conformance` exits with 4 when its output could not be written. It exited with the code of the verdict although nobody had received the report.

## [0.12.0] - 2026-07-28

### Breaking

- `sdk-ts`: the size estimator's `ItemShape` carries an explicit `enc` shape instead of a bare optional `kem`, because a passphrase envelope and a KEM envelope encode to very different widths. A recipient-sealed item is now `{ enc: { kind: 'kem', kem: 'x25519' | 'mlkem768x25519', recipientCount } }` and a passphrase-sealed item is `{ enc: { kind: 'passphrase' } }`; an unsealed item still omits `enc`.

### Added

- `crypto-core`: streaming passphrase sealing and opening — `passphraseSealStream` and `passphraseOpenStream`, the streaming twins of the buffered passphrase pair. They drive the same segmented-STREAM seam and the same KDF and commitment helpers as `passphraseSeal` / `passphraseOpen`, so their output is byte-identical to the buffered path at any read granularity, and a multi-gigabyte payload never has to be held in memory. The open stream fills a 48-byte lookahead before running Argon2id, preserving the buffered path's pre-KDF rejection of a too-short blob, and compares the commitment in constant time before opening any chunk.
- `sdk-ts`: the estimator prices the 4-key passphrase envelope, charged from crypto-core's authoritative Argon2id and salt floor constants rather than numbers pinned in the estimator.

### Fixed

- All three packages: the published `exports` no longer declare a `development` condition pointing at `./src/*.ts`, which the tarball does not contain. Export conditions are matched on key presence rather than file existence, so every tool that applies that condition — a Vite dev server does — failed to resolve the package, while a production build of the same application succeeded.
- All three packages: `require()` now resolves its own `.d.cts` declarations. The packages are `type: module`, so the single `types` entry was read as ESM and a CommonJS consumer under `node16` / `nodenext` resolution received declarations it could not use.

### Changed

- All three packages declare `sideEffects: false` (every built entry is self-contained) and `engines.node` >= 20.19.0, the floor their dependencies already require.

## [0.11.0] - 2026-07-06

### Added

- `sdk-ts`: passphrase two-phase sealed publishing on a dedicated surface — `passphraseSealPrepare` then `submitPassphraseSealed` (or the one-shot `publishPassphraseSealed`). Every item's content-encryption key is wrapped by an Argon2id-derived key (`PassphraseKdfParams`, `DEFAULT_PASSPHRASE_KDF_PARAMS = { m: 65536, t: 3, p: 4 }`) so anyone holding the passphrase can open the record. `quotePreparedPassphraseSeal`, `passphraseSealedRecord`, and `encodePassphraseSealedRecord` give the passphrase path the same quote-preview / offline-prepare / air-gap seams as the recipient path.
- `sdk-ts`: co-hash support. `resolveHashAlgs` accepts a plural set of hash algorithms so a prepared, content, or pre-hashed input can commit to the same content under more than one digest; the item record lists every co-hash. Sealed prepare accepts the same multi-hash set.
- `sdk-ts`: plural `uris` and `supersedes` on content and pre-hashed inputs (`resolveSupersedes`, `validateFetchSetUris`), mirroring the fields already available on the sealed and Merkle inputs.

### Changed

- `sdk-ts`: secret-bearing values now self-redact. A `RecipientKeyBundle` and the prepared-seal secrets render a count-only summary through `toString`, `JSON.stringify`, and Node's `util.inspect`, so a stray log line, a serialized error, or an interpolated string can no longer leak a recipient private key or a sealed plaintext; field access is untouched. Mirrors the Rust SDK's redacting `Debug`.
- `poe-standard`: the structural validator accepts co-hash item records (an item carrying more than one hash of the same content), and the fetch-set URI predicates (`isFetchSetUri`, `isArweaveTxUri`, `fetchSetUriRejection`) are exported so the SDKs and CLI share one URI-validation source.
- `crypto-core`: released with the coordinated 0.11.0 SDK minor; no functional changes.

## [0.10.0] - 2026-07-05

### Breaking

- `sdk-ts`: the sealed helper is now two-phase and the one-shot loses `quoteId`. `publishSealed(cfg, { items, recipients, maxUsdMicros })` seals a multi-item record and quotes the exact size internally under an optional USD cap; there is no separate `quote` step and no `quoteId`. `publishMerkle(cfg, { leaves, leafAlg?, maxUsdMicros? })` likewise quotes internally (no `quoteId`) and returns the published `recordBytes`.
- `sdk-ts`: the inclusion-certificate `verification.requires_trust_in_cardanowall` field is renamed `requires_issuer_trust`.

### Added

- `sdk-ts`: two-phase sealed publishing. `sealPrepare` encrypts every item offline and returns the portable, fingerprinted `prepared_seal_json_v1` artifact (`preparedSealToJson` / `preparedSealFromJson`); `submitSealed` runs the online half (internal exact-size quote, refresh-if-stale, upload, publish). A publish that fails after a paid upload throws `SubmitSealedError` carrying validated `UploadReceipt`s, so a retry resumes without re-encrypting or re-paying storage. `quotePreparedSeal` previews the price; `sealedRecord` / `encodeSealedRecord` are the air-gap seams. `SealedSubmission` returns the record bytes, URIs, receipts, and quote.
- `sdk-ts`: `publishMerkle` carries an optional `leafAlg` through to the leaves list.

### Changed

- `sdk-ts`: `preparedSealFromJson` accepts only the exact canonical serialization of `prepared_seal_json_v1` — non-canonical encodings (a null optional member, a non-integer `scheme`, a duplicate key, reordered keys) are rejected identically across the TypeScript, Python, and Rust SDKs.
- `crypto-core` and `poe-standard`: released with the coordinated 0.10.0 SDK minor; no functional changes.

## [0.9.0] - 2026-07-03

### Added

- `sdk-ts`: `client.poe.wait(poeId, { target, timeoutMs, signal })` — follows the gateway's `GET /poe/events/{poe_id}` SSE stream over the injected `fetch` until the record reaches the requested state. Spec-correct SSE parsing (buffered `id` commits, 64 KiB line / 256 KiB event caps), reconnect backoff with `last-event-id` resume, `Retry-After` on 429, and status normalization; a failed record rejects with `PoeFailedError`, a deadline rejects with `PoeWaitTimeoutError` carrying the last snapshot.
- `sdk-ts`: `estimate` module (`@cardanowall/sdk-ts/estimate`) — exact upper-bound record-size arithmetic for item, Merkle, and sealed record shapes, for quoting before the final record bytes exist. Strings are charged at UTF-8 byte length, the accumulation is precision-safe on absurd inputs, and the arithmetic is pinned to the same cross-SDK parity constants as the Python and Rust implementations.
- `sdk-ts`: `chunkBytes` option on `publishSealed` / `publishMerkle`, forwarded to the resumable upload session.

### Changed

- `crypto-core` and `poe-standard`: version alignment with the coordinated 0.9.0 release; no functional changes.

## [0.8.0] - 2026-07-02

### Changed

- `sdk-ts`: the `webhook` purpose rejection in `/fetch` now states the actual requirement. The error message and comments explain that a user-supplied URL needs a DNS-pinning SSRF guard, which this package deliberately does not provide, instead of pointing at a `fetchWebhook` function that does not exist in the published package. Behavior, error handling, and types are unchanged.
- `sdk-ts`: the README's `/fetch` export list is corrected; the package never exported `assertWebhookUrlSafe`.
- `crypto-core` and `poe-standard`: version alignment with the coordinated 0.8.0 release; no functional changes.

## [0.7.1] - 2026-06-18

### Fixed

- `sdk-ts`: Arweave content retrieval now fetches through the `turbo-gateway.com` fast-finality gateway and follows the gateway's same-domain sandbox-subdomain redirects. The redirect follow is SSRF-safe: it only targets the same registrable domain, re-checks the deny-host list on every hop, requires `https`, and caps the chain at three hops. The dead default gateways `ar-io.net` and `g8way.io` are removed.

### Changed

- `crypto-core` and `poe-standard`: version alignment with the coordinated 0.7.1 release; no functional changes.

## [0.7.0] - 2026-06-16

### Added

- `sdk-ts`: a new `@cardanowall/sdk-ts/certificate` namespace (also re-exported as `certificate` from the package root) for Label 309 **inclusion certificates** — a self-contained, standalone-verifiable proof that one or more content hashes were committed as leaves of an RFC 9162 SHA-256 Merkle tree whose root was published on Cardano under metadata label 309. `buildInclusionCertificate` computes and self-verifies per-target proofs and emits the JSON certificate; `verifyInclusionCertificate` re-verifies a certificate purely from its own bytes; `encodeCoseInclusionProof` / `encodeIetfInclusionProof` emit the COSE / RFC 9162-aligned CBOR proof and the bare IETF inclusion-proof byte string. The CBOR proof is byte-identical across the TypeScript, Python, and Rust SDKs.
- `crypto-core`: streaming sealed-PoE construction — `sealStream` encrypts content as a segmented `chacha20-poly1305-stream64k` ciphertext while reporting progress, and `unwrapStream` performs the matching streaming open, so large payloads no longer need to be held in memory whole.

### Breaking

- `sdk-ts`: `Label309Client` no longer hardcodes the `/api/v1` path segment. The configured `baseUrl` now carries the full versioned API root (e.g. `https://gateway.example.com/api/v1`) and the client appends only bare resource suffixes. Update your client configuration to include the version segment.
- `sdk-ts`: `records.verify()` has been removed. A Label 309 verdict must never require trusting a gateway, so the hosted server-side verify call is gone; run this SDK's standalone verifier — it fetches the transaction metadata from a public explorer and verifies locally — instead.

### Changed

- `poe-standard`: version alignment with the coordinated 0.7.0 release; no functional changes.

## [0.6.0] - 2026-06-13

### Added

- `crypto-core`: `streamSealedLength(plaintextLength)` returns the exact sealed-PoE STREAM ciphertext length — the plaintext length plus one 16-byte tag per 64 KiB chunk — without performing the seal, so a producer can size and quote an upload before the content-encryption key exists.

### Security

- `sdk-ts`: `records.verify()` builds the request body field by field and transmits only `fetch_content`. An untyped call site can no longer pass extra properties — including decryption credentials — through to the gateway.

### Fixed

- `poe-standard`: mixed-case CIDv1 URIs are rejected. The multibase body is decoded verbatim against the case its prefix advertises (`b`/`B` base32, `f`/`F` base16) instead of being case-folded, so a non-canonical CID no longer validates.

## [0.5.0] - 2026-06-12

### Breaking

- `records.verify()` no longer accepts `decryption` entries. Recipient verification — decrypting sealed items and re-checking plaintext hashes — is a local operation of the verifier; the HTTP client never transmits decryption credentials to any gateway. Hosted verify endpoints act as public verifiers only.

### Fixed

- `verify_uris` was never accepted by conforming gateways; the verify request now carries the correct `fetch_content` flag.

### Changed

- `crypto-core` and `poe-standard`: version alignment with the coordinated 0.5.0 release; no functional changes.

## [0.4.0] - 2026-06-11

### Changed

- **BREAKING (wire format):** The sealed-PoE construction is finalized: nonce-salted key derivation, a content-hash-bound slot transcript, segmented STREAM content encryption (`chacha20-poly1305-stream64k`), an in-ciphertext passphrase commitment, and passphrase normalization pinned to Unicode 16.0 NFKC. Records sealed by earlier releases do not decrypt or verify under 0.4.0, and vice versa.
- **BREAKING (wire format):** Record fields are de-chunked: `kem_ct` is a single byte string, URIs are plain text strings, and COSE fields are single byte strings. The only remaining chunking is the ledger-imposed ≤64-byte segmentation of the whole record body for transport.
- **BREAKING (verifier):** `sdk-ts`'s verifier returns a four-state verdict (`valid` | `pending` | `unverifiable` | `failed`) and a reworked report schema (camelCase fields, positional `items`/`merkle` results, severity-tagged issues). It enforces transaction-hash and auxiliary-data binding, never fabricates confirmation depth, never follows redirects, and treats a deny-host violation as terminal on the resolve path and per-attempt on the content path. Bytes that fail a URI's own content address are attributed to the provider as `URI_PROVIDER_INTEGRITY_MISMATCH`, distinct from a content-hash failure.
- `poe-standard`'s structural validator accepts options — supported critical extensions, verifier role, resource bounds, and a passphrase-parameter ceiling — and its error-code registry now holds 76 codes.
- Conformance vectors regenerated under the finalized wire format; transaction vectors are fully bound (transaction hash and auxiliary-data hash).

### Added

- Identity-seed string encoding in `crypto-core` (re-exported by `sdk-ts`): `encodeIdentitySeed` / `parseIdentitySeed` for the checksummed `L309-SEED-1…` form (HRP `l309-seed-`, rendered uppercase), with raw-hex input accepted; pinned by a cross-SDK conformance vector.
- New conformance families: carriage, Cardano, KDF, Unicode normalization, seed encoding, and recipient-scan negatives.

## [0.3.0] - 2026-06-06

### Changed

- **BREAKING (wire format):** Implemented the finalized sealed-PoE scheme-1 construction: `slots_mac` now authenticates a header-bound slots transcript hash, content is encrypted under an HKDF-derived `payload_key` (never the CEK directly) with structured AAD on both the recipient-slots and passphrase paths, and the X-Wing per-slot KEK salt binds the reassembled `kem_ct` and the recipient public key. Envelopes sealed under 0.2.0 do not decrypt under 0.3.0.
- **BREAKING:** `crypto-core`'s `slotsToMacCbor()` is replaced by the new `transcript` module (`canonicalizeSlots`, `computeSlotsHash`, `adContentSlots`, `adContentPassphrase`, `slotsPayloadKey`, `passphrasePayloadKey`, `xwingKekSalt`).
- Hardened recipient decryption: explicit all-zero X25519 shared-secret rejection folded into a constant-time `kem_ok` bit, CEK-conflict detection across matching slots, per-slot KEK-uniqueness checks, and slot-count / envelope-size bounds enforced before any cryptographic work.
- Passphrase decryption pins the `cardano-poe-pw-norm-v1` normalization profile (NFKC, Unicode 16.0 `White_Space` collapse, trim) and enforces a 4096-byte pre-KDF input cap.

### Added

- `poe-standard` error codes `ENC_SLOTS_DUPLICATE_KEM_MATERIAL`, `ENC_SLOTS_TOO_MANY`, and `ENC_ENVELOPE_TOO_LARGE`, with structural-validator checks that mirror the decrypt-layer bounds.
- Conformance coverage for the finalized construction: transcript, hybrid-KEK-salt, and passphrase-path KATs plus duplicate-KEM-material negatives, shared with the Python and Rust SDKs.

## [0.2.0] - 2026-06-04

### Changed

- **BREAKING:** Public API symbols renamed `Cip309*` → `Label309*` (e.g. `Cip309Client` → `Label309Client`, `buildCip309SigStructure` → `buildLabel309SigStructure`), matching the standard's rename to **Label 309**. Update imports accordingly. No wire-format or cryptographic changes — records remain byte-identical and verify unchanged.

## [0.1.0] - 2026-06-02

### Added

- Initial public release of the Label 309 TypeScript SDKs: `@cardanowall/crypto-core`, `@cardanowall/poe-standard`, and `@cardanowall/sdk-ts`.
- Byte-parity with the Python and Rust SDKs against the shared conformance vectors.
