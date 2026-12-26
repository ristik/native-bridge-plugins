# Native bridge v2 wallet journal, format version 1

The TypeScript plug-in (`packages/native-bridge-plugin`, `src/nb2/journal.ts`, NB2-07 bft-core#1103) writes this format, and the
Rust plug-in (NB2-08, bft-core#1104) must read and write it unchanged. With a common format, a wallet can move between the two
implementations. This document is the format's definition: when the code and this document disagree, the code is wrong.
`tests/nb2-journal/` holds a journal written by each plug-in, with a snapshot of the offline test world it refers to; each
plug-in's tests continue the other's (`test/nb2/journal-interop.test.ts`, `crates/native-bridge-sdk-ext/tests/nb2_journal_interop.rs`).

The journal holds the only state that cannot be rebuilt from public data:

- the deposit secret's intent counter;
- each deposit's evidence and token;
- each split;
- each certified burn.

Everything else is a cache: segment logs, gap trees, proofs, fee estimates. A wallet that loses the cache and keeps the journal still
redeems.

## Store

The store is a key-value store of UTF-8 JSON documents, one record per key. Records are written whole.

Every write is a compare-and-swap (`putIf(key, expected, value)`), against the exact text the writer last read or wrote. `putIf` MUST
be atomic (no other write can land between its comparison and its write) and durable (it resolves only once the value survives a
crash); a store that cannot give both is not a journal store. The plug-in reads every record back, and does not take the step the record enables until the read-back
matches. A writer that loses the compare-and-swap stops with `JournalConflict`, so two processes sharing one store never both advance
a record. Within one process, calls on the same record are serialized.

| Key | Record |
|---|---|
| `nb2/v1/<D>/intents` | the intent counter |
| `nb2/v1/<D>/deposit/<i>` | the deposit of intent `i` (decimal) |
| `nb2/v1/<D>/split/<id>` | one split; `<id>` is the split ID in hex without `0x` |
| `nb2/v1/<D>/transfer/<id>` | one TypeScript ordinary transfer; `<id>` is `H_U(source)` in hex without `0x` |
| `nb2/v1/<D>/return/<id>` | one return; `<id>` is the return ID in hex without `0x` |

`<D>` is the deployment domain `D = H_U(Γ)`, in lowercase hex without `0x`. A record whose `domain` differs from its key's is refused.

ERC20 returns also use `nb2/payer/v1/<chainId>/<payer>`, with a decimal chain ID and lowercase payer address without `0x`. Its value is the full return record key, optionally followed by `#burn:<attempt>,<attempt>,…` for outstanding holder attempts or `#nonce:<decimal>` for the greatest intended EVM nonce. The empty value marks a released slot. Both SDKs claim the payer with the store's durable compare-and-swap before signing. Each holder attempt can remove its own fence after a failed pre-sign check or an explicit `SigningDeclined`. The final cancellation releases an unsigned claim. A signature or an ambiguous response makes that holder claim durable.

`nb2/domain-chain/v1/<D>` associates an ERC20 vault domain with its authenticated chain. Fresh ERC20 return records carry `erc20PayerState: 1`. This marks a new plan or a return created from independently verified portable evidence before a local fee index exists. An unpaid local holder burn must keep its payer slot before its first EVM signature. A funded return without the flag must already have its payer slot or signed fee state. Nonces and fees for competing funded returns on the same chain remain reserved until those returns can drain in deadline order.

Bridge journals from pre-release wallet versions are unsupported. The wallet directs the user to start a fresh wallet with the current version. Opening in ERC20 mode checks returns and EVM signing fences across the entire store, including foreign domains and chains. Signed sends identify their chain and payer even if the domain has no registration. A foreign record without ERC20 metadata is excluded only when its root mint receipt identifies a native UCT deposit for that domain. The reference wallet checks its separate recovery packets in every ERC20 domain at startup and checks the selected return's packets at the ordinary and recovery signing gates. Signing and rebroadcast enforce the same checks. Before refusing on a status-dependent mismatch, validation rereads the return. It retries changed records up to three times and reports a journal conflict if the record keeps changing. A Paid handoff may move the payer slot and advance the previous return’s watermark to a finalized intended nonce with no signed fee at that nonce. A stable unpaid holder burn must still own its slot before its first EVM signature, and a stable unpaid return with a recorded execution payer must have a fee at its watermark. A signed packet must already have its scoped fee index, signed nonce watermark, and sufficient fee recorded for that nonce. Missing payer history is never reconstructed from raw packets or old watermarks. Native UCT uses its existing journal format and recovery workflow.

`nb2/payer-progress/v2/<chainId>/<D>/<id>/<generation>/<calls>/<ordinaryCalls>/<advanceGaps>/<runCuts>/<session>/<blockNumber>/<blockHash>` (`session` is `0` until the record has a [`recoverySession`](#return), then the SHA-256 of the burned token in use) records the completed continuation calls and, when the original bid is available, the calibrated gas for the remaining continuation. The value contains the decimal string `completed` and optional decimal strings `sequence`, `continuationGas` and `covered`. `completed` credits calls from the admitted schedule for fee and nonce accounting. `sequence` records the authenticated recovery event sequence. A portable Complete can use a different number of Runs from the admitted schedule. A continuation verifies the predecessor against `sequence` when present. For older entries the default is `completed`, and replaying the checkpoint fills in its authenticated sequence. `covered` is the exclusive segment endpoint reached by a verified Advance checkpoint. Run cuts are comma-separated decimal counts. Generation and block hash omit `0x`. The reference wallet verifies and indexes each checkpoint as it arrives and when it replays a recovery session. Rust relayers can use `index_erc20_recovery_progress` with the certified receipts and Advance witnesses. A competing drain credits progress after the exact checkpoint block is canonical and finalized, and it retains the independent signed-packet nonce barrier. An unpaid return reserves at least one settlement call. Ordinary retries retain their gas and nonce allowance until their nonces are consumed.

Contested ordinary signing reprices the remaining Run cuts, Advances, and every settlement suffix using the current payer limits and the authenticated recovery calibration. Replay matches the calibration pins and both runtime hashes before it publishes gas. The TypeScript caller supplies a positive bigint fee ceiling and the signing limits in `RedeemOptions.erc20Policy`, plus the deployment and calibration in `erc20Recovery`. The admission callback inspects detached copies of the EVM request and prior sends. The SDK's private request supplies the nonce fence and the exact request passed to signing.

`nb2/payer-fees/v1/<chainId>/<payer>/<D>/<id>/<nonce>` records the maximum locally signed fee across both routes for a payer nonce. `nb2/payer-fee-index/v2/<chainId>/<payer>/<D>/<id>` records completion for that exact chain, payer, and return. The authenticated deployment registers its chain before this history can be read or marked complete. A recorded execution payer requires the scoped marker even without a nonce watermark. The signing gate can initialize the index for a payer with no recorded execution history. Exact rebroadcast requires the same scoped index and retains the packet's fee before submission to an RPC. Competing returns wait for the execution payer's index and finalized nonce.

`nb2/payer-reservations/v1/<chainId>/<payer>/<D>/<id>/<nonce>` records the maximum fee, as a decimal string, that a qualified payout can cost at this nonce. Both SDKs write it before asking the payer to sign, and it only ever increases. It stays after a refused or interrupted signature. Budgets count the higher of the reserved and the signed fee at each nonce. Replacement and outstanding-nonce checks use signed packets only, so a reservation without a packet doesn't block a retry.

`nb2/b1-payer/v1/<chainId>/<payer>` holds the original journal's payer claim, `nb2/v1/<D>/return/<id>#sign:<fence>`, from the qualified burn signature until Paid. `nb2/restored/v1/<D>/<id>` holds a random lowercase `0x`-prefixed 32-byte name for a copy of the return that lacks its earlier attempts. Both SDKs create the name when a qualified payout finds neither this name nor the payer claim, and the import of a backup (`restoreReturn` in TypeScript, `restore_return` in Rust) writes it just before the record. It stays the same while the return is present. If an import finds a name but no signed return, it replaces the name with `lost-history`, because the fees charged to that name are gone. This value is final: every qualified payout signature and broadcast is refused, and the payer imports into a fresh wallet directory. Certified Paid can still be reconciled. With a name present, each payout signature and broadcast needs a renewal with matching `restored` consent.

The fee scope is initialized before the journal persists the first EVM nonce fence for an eligible ERC20 return. An existing EVM nonce fence requires that scoped index. A bare holder reservation can still initialize its first fee scope. Each new signed packet is indexed before it can reach an RPC. A rebroadcast checks the existing entry and preserves the fee and nonce watermarks.

The authorized budget covers the sum of prior per-nonce maxima and the remaining schedule. An ordinary replacement charges the maximum of the proposed allowance and the highest signed fee at that nonce. A replacement at the same nonce may change only the fee fields. A saved stale call can be replayed byte for byte under the applicable payer authorization. Once its failure is certified, the next nonce becomes available and the failed packet still counts against the fee budget. Recovery quotes use the current certified backlog and verified checkpoint coverage.

Signing and exact broadcasts use the recorded execution payer or the first signed ordinary sender. The wallet also checks the first retained recovery sender and preserves the local binding when importing peer evidence.

An EVM signing attempt records its intended nonce in the slot before invoking the signer. The slot keeps that nonce through ambiguous signing and certified peer Paid. Payer reuse waits for the finalized account nonce to pass every local signing commitment. `nb2/payer-sends/v1/<chainId>/<payer>/<D>/<id>` records the greatest locally signed or finalized intended nonce for a return. Retaining the finalized nonce in that index carries the finalized nonce and balance checks forward after the slot changes hands.

## Encodings

- Byte strings: `0x` followed by lowercase hex.
- Integers: decimal strings with no leading zeros (`"0"` is zero). Amounts, nonces and indices exceed 2^53, so they are never JSON
  numbers.
- `format` is `"unicity-nb2-journal"` and `version` is the number `1`. A reader refuses any other format, version or `kind`.
- Unknown fields: a version 1 reader keeps them on rewrite and does not interpret them. A field this document marks optional may be
  absent.
- The lineage ID of a token is `H_U` of its signed lineage: the token encoded with empty paths and certificates in its aggregator
  proofs and without a block history witness (`lineageId`, Rust `lineage_id`). Those parts can be replaced, so an operation is found
  again with the renewed bytes of its token.

Every record carries `format`, `version`, `kind` and `domain`. The tables below list the remaining fields.

## `intents`

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"intents"` | |
| `keyScheme` | string | the wallet-versioned derivation of `k_w` from the seed; the plug-in's default is `nb2-hmac-sha256-v1`: `k_w = HMAC-SHA256(key = seed, "unicity-nb2/wallet-bridge-key/v1")` |
| `next` | dec | the next unused intent `i`; the high-water mark is `next - 1` |

The counter is written before the deposit record of the intent it allocates. A crash therefore wastes an intent but never reuses one.
This record is what the wallet backs up with the seed (spec section 5.1). To recover from the seed alone, scan intents `0 .. next-1`
and match each `rho` against the certified `Deposited` events (`recoverDeposits`). A look-ahead past the mark does not replace it.

## `deposit`

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"deposit"` | |
| `keyScheme` | string | as in `intents` |
| `intent` | dec | `i` |
| `amount` | dec | the value to deposit, in wei |
| `ownerKey` | hex | the first owner's compressed secp256k1 key (33 bytes) |
| `firstOwner` | hex | `tag(39032, [1, b(0x01), b(key33)])`, 42 bytes |
| `rho` | hex | `H_E(DEPOSIT_SECRET \|\| D \|\| r)` with `r = HMAC-SHA256(k_w, C(b("UNICITY_NB2_DEPOSIT_INTENT"), b(D), i))` |
| `status` | string | `planned`, `submitted`, `deposited`, `proven` or `minted` |
| `backedUp` | bool | the high-water mark covering `i` has been handed to the backup |
| `sends` | array | every signed deposit transaction, in order (see below) |
| `depositTx` | hex, optional | the transaction that executed the deposit |
| `blockNumber` | dec, optional | its block |
| `depositNumber` | dec, optional | the vault's `n` |
| `receiptProof` | hex, optional | the `DepositProof` container |
| `reason` | hex, optional | `J = tag(39051, [1, b(D), n, b(r), DepositProof])` |
| `token` | hex, optional | the certified minted token |
| `mintProof` | hex, optional | exact aggregator proof retained while the record is `proven`; verify before installing `token` |
| `secret` | hex, optional | `r` itself, only when the wallet backs up secrets instead of the high-water mark |
| `plannedBlock` | dec, optional | the head block at planning; before the first send, the vault's `Deposited` events from here on are searched for this `rho` |
| `seenDeposits` | array, optional | every `Deposited` event carrying this `rho`, as `{tx, depositNumber, blockNumber, amount, firstOwner, token?}` (the entry's own 42-byte first owner, which its mint goes to); merged, never replaced; the first is the record's own; each further one (a reused secret, or two devices) is a separate root token, minted with `mintExtraDeposit` |

The status moves only forwards:

| Status | Entered when |
|---|---|
| `planned` | the record and the advanced counter are durable (`backedUp` may still be false) |
| `submitted` | a signed transaction has been added to `sends`; this happens before it is broadcast |
| `deposited` | a successful receipt has a `Deposited` log with this `rho` |
| `proven` | J is verified offline and stored |
| `minted` | the certified token is verified offline and stored |

A `proven` deposit with `mintProof` is certified and awaiting offline verification. It resumes from the saved proof.
An extra deposit may hold `reason` and `mintProof` under its `seenDeposits` entry until its verified token is installed.
If an ahead proof cannot be verified, `mint(intent, { recoverProof: true })` or the CLI's `mint NAME --recover-proof`
asks for one alternative for the same request. It replaces the saved proof only after verification under held authority.
If verification definitively rejects the saved proof, an alternative waiting for the origin or a UTB epoch becomes the new
pending candidate. The wallet refreshes trust and verifies those same bytes before the token becomes usable.

The plug-in sends no value for a record that is not `planned` or `submitted`, is not backed up (unless the deployment opts out), or
whose `rho` does not derive from this wallet's `k_w`.

## `split`

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"split"` | |
| `splitId` | hex | 32 bytes; by default `H_U(C(b("UNICITY_NB2_WALLET_SPLIT"), b(lineageId)))` with the source's lineage ID |
| `source` | hex | the held token being split |
| `outputs` | array of `{ownerKey, amount, salt, token}` | each child's owner key (33 bytes), amount (dec), mint salt (32 bytes) and certified token (hex or `null`) |
| `mask` | hex | the state mask of the manifest burn |
| `status` | string | `planned`, `burn-requested`, `burned` or `minted` |
| `burnTx` | hex, optional | the exact manifest burn transfer |
| `burnRequest` | hex, optional | its certification data (CD), written before the first submission |
| `burnProof` | hex, optional | exact aggregator proof retained while the split is `burn-requested` |
| `burned` | hex, optional | the certified burned parent |

The plan (`source`, `outputs` with salts, `mask`) fixes the manifest and every child mint. A resumed split rebuilds the same bytes.
Each output may retain `mintProof` until its verified `token` is installed.

## `transfer`

The TypeScript plug-in journals `transferId` (the lineage ID of the source), the recipient key (`recipient`), the signed `tx`, and its exact `request` before
certification. It saves the returned `proof` before offline verification. Repeating the same source and recipient resumes this
record. A different recipient for the same source is refused. Readers of the shared deposit, split and return records can
leave this separate key alone.

The CLI keeps its own pending transfer files keyed by destination name. `transfer NAME NEW --recover-proof` can request
one alternative for its existing signed request. An ahead proof is replaced only after verifying the alternative. After a
definitive refusal, a replacement waiting on the origin or a UTB epoch is saved as pending and retried through trust refresh.
The journal writer checks the protocol framing before saving a proof. A mint proof can occupy up to 40,952 bytes.
The complete transfer pair, including its array header and signed transaction, can occupy up to 40,960 bytes.

The plug-in's `mintExtraDeposit`, `transfer`, `split` and `burn` methods also accept a final `{ recoverProof: true }`
argument. Supply the earlier arguments as usual, including `undefined` for unused optional positions. For a split, the
option applies to the pending manifest burn or child mint. A return reuses the signed burn and still runs its certification
hook and full burn verification before it can be used to redeem.

## `return`

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"return"` | |
| `returnId` | hex | the lineage ID of `source` |
| `source` | hex | the held part before its burn |
| `amount` | dec | its whole amount |
| `recipient` | hex | the EVM recipient (20 bytes) |
| `a` | dec | the signed minimum segment index |
| `startHead` | hex | `H_a`: `headAfter` of the seal receipt that gave `a`, or `H_0` when `a = 0` |
| `fromBlock` | dec | the block of that seal receipt, or the deployment block; history and `Paid` logs are read from here |
| `sealReceipt` | hex, optional | the verified seal receipt (`DepositProof` container); absent when `a = 0` |
| `status` | string | `planned`, `burn-requested`, `burned`, `submitted` or `paid` |
| `burnTx` | hex, optional | the exact return burn transfer, data `R` |
| `burnProof` | hex, optional | exact aggregator proof awaiting verification of the return burn |
| `burnRequest` | hex, optional | its CD, written before certification |
| `burned` | hex, optional | the certified burned part: the redeem evidence is `C(1, burned)` |
| `eta` | hex, optional | the redemption ID, from the offline verdict |
| `sends` | array | every signed redeem transaction |
| `payer` | hex, optional | the EVM account that pays the redeem's gas; `burn` re-checks its funds |
| `firstSendBlock` | dec, optional | the head block at the first broadcast |
| `paid` | `{txHash, blockNumber}`, optional | the transaction that emitted `Paid(eta)` |

Once a record holds `burnTx`, its burn never changes. Neither does `a`, so a refreshed witness only rebuilds the history. A record in
`burn-requested` resubmits exactly `burnRequest`.

The optional `recovery` record carries the signing schedule. On test releases, `progressEnd` stores the highest segment already priced during sequential Run certification and any covered restore or fallback delay. `envelope` carries the nonce, fee, gas and byte ceilings used to price the schedule.

A payout send's `renewals` array names the payer authorizations under which its
signed bytes were offered. Both SDKs write the lowercase `0x`-prefixed SHA-256
digest of compact UTF-8 JSON with keys sorted lexicographically. The object contains
`returnId`, `maxFeePerGas`, `maxPriorityFeePerGas`, `maxNonce`, `feeBudget`,
`maxTransactionFee` and `maxReplacementsPerNonce`. The return ID is lowercase
`0x`-prefixed hex. Numbers are unsigned decimal strings, with the replacement count
as a JSON integer and an absent transaction cap as an empty string. Consent on a
restored journal includes the `restored` object with the `journal` name and
`earlierFees`, a decimal string in wei or `unknown`.
A renewal's `feeBudget` covers every attempt in the journal, including attempts signed
under other authorizations.

Replacements at one payer nonce contribute their maximum fee.

A qualified return has a `recovery.admission` object. Its `schema` is
`unicity-nb2-admission-v2`, and `binding` is the canonical SHA-256 of the release's
admission binding. `block` and `startingNonce` are decimal strings: the certified block
of the quote and the payer's certified nonce there. The certified `blockHash` is hex.
`receiptBytes` and `maxReplacementsPerNonce` are JSON integers.
The burn mask commits to SHA-256 of the compact JSON object containing
`returnId`, `domain`, `recipient`, `a`, `anchor` (the `startHead`) and
`recovery`. Sort object keys recursively and omit absent optional fields.
Hash the ASCII label `NB2 private B1 admission commitment v1`, the 32-byte
private `b1Opening` and that digest in order. A restore opens the certified burn
before reusing its original schedule.

`recoverySession` is optional. Both SDKs write it when the proofs of the burned token were replaced after the admission, together with the
new bytes and before the first Run of the new session is signed:

| Field | Type | Meaning |
|---|---|---|
| `id` | hex, no 0x | SHA-256 of the burned token this session is bound to |
| `runCuts` | JSON integers | the operations of each Run, planned with the admitted calibration and transaction limits |
| `calls` | dec | the calls of the whole route with these Runs |
| `totalFee` | dec | the fee reserve of the whole route with these Runs |

The values stay the same while the session goes on. They count only while `id` is the SHA-256 of `burned`: an ordinary payout attempt in
TypeScript can replace the proofs again. Then the plan of `recovery` is in use until the next session is planned. `recovery` is never
rewritten, because the burn commits to it: its `totalFee` remains the budget the payer allowed. Progress is stored under the session's
`id`, so the Runs of an earlier session never count for a later one.

## Send records

The `sends` arrays of deposits and returns hold objects of this shape:

| Field | Type | Meaning |
|---|---|---|
| `hash` | hex | `keccak256(raw)` |
| `raw` | hex | the signed EIP-1559 transaction |
| `nonce` | dec | its account nonce |
| `gas` | dec | its gas limit |
| `at` | dec | wall-clock milliseconds when it was signed (informational) |
| `nonceUsedAt` | dec, optional | the head block when a mined transaction of the account was first seen past this nonce without this send's success receipt |

A send is journaled before it is broadcast. The plug-in signs it through an `EvmSigner`, decodes the signed bytes, and refuses them unless they
are exactly the requested transaction (chain ID, nonce, fees, gas, target, value, data) from the signer's own address. The journaled
nonce comes from the signed bytes.

Before signing a new transaction, the plug-in checks the record's earlier sends, in this order:

1. It reads the account's **mined** (`latest`) nonce, then the receipt of every send. A successful receipt is the answer whenever it is
   seen, and nothing new is signed.
2. If the mined nonce has not reached the newest send's nonce, that send is still alive. The same raw bytes are broadcast again, and the
   step reports pending.
3. If a mined transaction has used the nonce and no successful receipt is visible, the send is not yet dead. The plug-in records
   `nonceUsedAt` and reports pending.
4. Only when the head has advanced `deadAfterBlocks` (6 by default) beyond `nonceUsedAt`, the block at `nonceUsedAt` has a certificate
   (a found companion, spec section 12.7), and every receipt has been read again without a success, is the send dead. Then a new transaction may be signed.

The order covers a send mined between two reads, and backends of a load-balanced gateway that sit at different heights.

## Example

```json
{"format":"unicity-nb2-journal","version":1,"domain":"0x5c…","kind":"deposit","keyScheme":"nb2-hmac-sha256-v1","intent":"0",
 "amount":"100","ownerKey":"0x02…","firstOwner":"0xd9987883014101582102…","rho":"0x9a…","status":"submitted","backedUp":true,
 "sends":[{"hash":"0x4f…","raw":"0x02f8…","nonce":"0","gas":"147516","at":"1763200000000"}],"plannedBlock":"1204"}
```

Both SDKs store the highest certified execution block of a qualified release under
`nb2/v1/<D>/certified-head` as `{"number":"<dec>","hash":"0x…"}`. The value only moves
forward, by compare-and-swap. A lower head is missing evidence. A head up to 32 blocks
higher must lead back to the saved hash through its parents. A head further ahead is saved
directly once its certificate verifies from the trust pin. This assumes that the chain has one
finalized execution history, so every later certified block descends from the saved one.
