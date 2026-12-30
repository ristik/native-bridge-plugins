# Native bridge v2 wallet integration guide

For deploying and bridging ERC20 tokens on the public testnet, see the [issuer guide](nb2-issuer-guide.md).

The wallet verifies each certificate under the pinned Unicity Trust Base history. An epoch is valid from its start round through the round before the next installed epoch starts. The latest installed epoch has an open upper bound. Weighted quorum verification applies in every epoch.

The wallet requires the paired imported-tip profile and defaults to a 7-day UTB freshness window. Set `trustFreshnessMs` (Rust: `trust_freshness_ms`) to 15 minutes on testnet, and configure a trusted live UTB source. The wallet synchronizes at the first acceptance after start or expiry, and when a seal needs a newer epoch. Successful synchronized history is authenticated and saved before the refresh returns. A partial fetch may save verified entries. A failed or partial sync suspends acceptance until the saved history is installed through a successful sync. The durable tip remains a lower bound across restart. A replayed certificate gives no freshness credit. The wallet requires a new sync after restart.

On the paired profile, Mint binds the receipt UC to the canonical child's committed root input before saving the mint reason. During D4, an existing child can supply the original in-term witness. A deposit in the frozen parent with no certified child waits for the successor acknowledgement and its authenticated recertification. A later same-input-record certificate cannot replace the certificate selected by an existing child.

Before broadcasting a return, the wallet checks the destination's imported epoch and simulates the exact transaction at the same canonical finalized block. A delayed import leaves the signed request and burn pending. Ship this wallet with the paired imported-tip verifier and generation from #1296.

A certificate counts only in the newest root epoch or the one before (bft-core#1702). The wallet handles this itself:

- A deposit or seal receipt with an older certificate is proven by its block's place in the chain's block history. This needs a node that has every block since the genesis. A node that started from a checkpoint can never answer (`EvidencePruned`), one that has just started can't yet (`HistoryPending`: ask again).
- To collect a deposit, the node also has to serve the certificate of its block, however old: the mint reason always holds it, so every device builds the same mint from the seed. Without it the wallet reports `EvidencePruned` and writes nothing.
- Before a return the wallet replaces every older aggregator proof. It asks for all proofs in one request, so a deposit that is returned at once pays with a single aggregator certificate. In Rust, `SdkAggregator::with_batch_proofs()` turns the common request on; the aggregator has to support it. `SdkAggregator::new` takes two functions that tell it which client errors mean "not certified yet" and "not reachable". The TypeScript client falls back to single reads by itself.
- A return through the recovery contract keeps its session over one change of the epoch. When two epochs have passed, and claims are still open, the wallet starts a new session with new proofs. The redemption ID stays the same, so nothing is paid twice.
- A token handed over needs fresh proofs too. The receiver refuses older ones as `StaleSeal`. Replace them and send the token again.
- `verifyToken` returns the token with its renewed proofs. A transfer, split or return started with the earlier bytes is found again with these.

A recovery session is bound to the certificates its lineage had when it was opened. The reference wallet replaces an expired session itself. An integrator that builds the packets with `RecoverySession` does this:

1. Before each packet, compare its oldest seal with the epoch the vault's chain has imported: `checkReturnImport(cfg, { epoch: requiredSignerEpoch, oldest })`, in Rust `check_return_import`. For a Run, `oldest` is the older one of the packet's `oldestSignerEpoch` and `session.oldestSeal(from)`, because the later Runs have to open their certificates too. Rust's `holder_recovery_bid` makes this check and reports `SealsExpired`.
2. When a certificate of a Run has expired, call `settleReturnSeals(returnId, { calibration })` (`settle_return_seals(&return_id)`). Open a new session on the `burned` bytes it returns and start again with the first Run. The redemption ID stays. The new proofs can be longer, so the call also plans the Runs again and stores them: take the cuts from `sessionPlan(record).runCuts` (`recovery_session_cuts`), not from `recovery`. They don't change until the next new session.
3. When it returns the same bytes, or all Runs are done, only the predecessor receipt is too old. Give it its path with `currentReceipt` (`current_receipt`) and build the packet again.
4. A packet that is already signed still has to use its nonce. Replace its fee, or let it fail.
5. The Runs are paid for again. When the new session and everything already spent need more than the payer allowed, nothing is signed and the wallet throws `FeeBudgetError` with `needed` and `allowed` in wei (`Error::fee_budget()`). Ask the payer, then repeat the same call with a renewed authorization whose `feeBudget` is at least `needed`. The budget never grows by itself.

This guide is for a wallet developer. It shows how to move native UCT between the EVM chain and Unicity with the TypeScript plug-in
(`packages/native-bridge-plugin`, entry point `./nb2`). You don't handle segments, gap proofs or receipt tries yourself: the plug-in builds and
checks them. The guide walks through the reference command-line wallet in [`wallet/`](../wallet), which runs every step, and you can follow it
on a test deployment.

The rules behind each step are in bft-core
[`docs/design/native-bridge-v2.md`](https://github.com/ristik/bft-core/blob/integration/enshrined-evm/docs/design/native-bridge-v2.md) (the
spec; section numbers below refer to it), [`protocol/interop.md`](../protocol/interop.md) (the bytes) and [`nb2-journal.md`](nb2-journal.md)
(the journal format).

> **Test value only.** A release must qualify recovery capacity, peak archive growth and end-to-end payout before funding a production generation.

- [What a user can do](#what-a-user-can-do)
- [Try it: the reference wallet](#try-it-the-reference-wallet)
- [Continuation v1.1 and relayers](#continuation-v11-and-relayers)
- [The two flows](#the-two-flows)
- [Using the plug-in](#using-the-plug-in)
- [What to persist, and when](#what-to-persist-and-when)
- [What can go wrong](#what-can-go-wrong)
- [What it costs](#what-it-costs)
- [Limits](#limits)
- [RPC requirements](#rpc-requirements)

## What a user can do

- **Deposit.** Lock UCT in the vault contract on the EVM chain. The user gets the same amount as an ordinary Unicity token.
- **Spend it on Unicity.** Transfer and split the token like any other token. Nothing touches the EVM.
- **Return.** Burn a whole token part. The vault pays that part's amount to the EVM address the burn names.

A part is returned whole. To return 40 of a 100 token, split it into 40 and 60 first, then return the 40.

## Try it: the reference wallet

The reference wallet is a small command-line program on the plug-in, with one command per bridge step. Its core
([`wallet/core.ts`](../wallet/core.ts)) is also what the bft-core testnet lane drives, so the commands below are the ones the lane tests on
every run.

Finish pending wallet operations before updating the wallet.

### Connect the CLI to the public testnet

For chain 435413691, use Bash, Node.js 22 or later, Git, curl, jq and shasum. Compare the chain ID, block-zero hash,
trust-base genesis EntryID, RPC and SHA-256 of `SHA256SUMS` with the [release announcement](https://github.com/ristik/bft-core/blob/85079f1d024ac20ba2cba47aeeacc8a4a0b9bead/docs/operations/testnet/RELEASE.md).
The commands check the network API and release files before using the RPC. Stop on any mismatch.
Use fresh directories and disposable test keys.

The root round is 800 ms. The roots verify a consistency proof each round that the aggregator only added entries
to its tree. The aggregator can still delay requests. The EVM interval is 8 s, so allow about 9 s per block
and longer during a handoff. A deposit needs a child block for its certificate. Allow a few blocks for minting
and for the seal registry to import a burn.

```bash
set -euo pipefail
SITE=https://pos.staging.unicity.network
CHAIN_ID=435413691
GENESIS=0x58d7005b6d9bd95513a372a4d54d9af23fb307ecd36ec3b0251bed2ccdc2e1f0
TRUST_PIN=0xd6b4de659e58707018fb638993ebdfd5e136c41af60e19be617060cfd264cb7e
WALLET_REV=4e5a00fd50bfe18027dbef0de3c6a07083f033f9
RELEASE_URL="$SITE/release"
SUMS_SHA256=197bef8eed020aab7f19f739c2a49968b360f903e83299b60a7058c94cac2e00
RELEASE_SHA256=d44e8b2ab75b6c0da890be4ee09d609fd775b49bfd3382f43bbb52e3fb743302

NETWORK=$(curl -fsS "$SITE/api/network")
RPC=$(jq -er --argjson chain "$CHAIN_ID" --arg genesis "$GENESIS" --arg expected "$SITE/rpc/$CHAIN_ID" '
  select(.chain_id == $chain and .genesis_hash == $genesis) | .rpc_url | select(. == $expected)
' <<<"$NETWORK")

git clone https://github.com/ristik/native-bridge-plugins.git wallet-cli
cd wallet-cli
git checkout --detach "$WALLET_REV"
mkdir release
(
  cd release
  curl -fsS "$RELEASE_URL/SHA256SUMS" -o SHA256SUMS
  printf '%s  SHA256SUMS\n' "$SUMS_SHA256" | shasum -a 256 -c -
  for f in nb2-release.json trust-base.bundle.cbor trust-base.genesis.entryid b1-profile.json; do
    curl -fsS "$RELEASE_URL/$f" -o "$f"
    awk -v file="$f" '$2 == file' SHA256SUMS | shasum -a 256 -c -
  done
  printf '%s  nb2-release.json\n' "$RELEASE_SHA256" | shasum -a 256 -c -
)
DOWNLOADED_PIN=$(cat release/trust-base.genesis.entryid)
test "0x${DOWNLOADED_PIN#0x}" = "$TRUST_PIN"
jq -e --argjson chain "$CHAIN_ID" --arg genesis "$GENESIS" --arg rpc "$RPC" \
  --arg pin "$TRUST_PIN" --arg rev "$WALLET_REV" '
    .package.chainId == $chain and .package.rpcUrl == $rpc and
    .package.genesisHash == $genesis and .trust.genesisEntryId == $pin and
    .trust.bundle == "trust-base.bundle.cbor" and .realValueAuthorized == false and
    .bridge.sources["native-bridge-plugins"] == $rev
  ' release/nb2-release.json >/dev/null
npm ci
npx tsx wallet/nb2-wallet.ts --wallet ./testnet-wallet init \
  --release release/nb2-release.json --release-sha256 "$RELEASE_SHA256" \
  --trust-pin release/trust-base.genesis.entryid --rpc "$RPC"
```

Fund the printed EVM address at the [testnet faucet](https://pos.staging.unicity.network/faucet/) or send it test UCT
from another funded account on this chain. The faucet requires a human CAPTCHA. Keep `--wallet ./testnet-wallet` on
later commands so they use the saved pins. The release manifest also records the vault, runtime hash and operating limits.
Keep `b1-profile.json` and both trust files beside `nb2-release.json`. Chain 435413691 uses the test-only release with unqualified admission.
The CLI uses `/aggregator` on the RPC origin and refreshes signed history from `/api/v1/trustbases`. The release sets a 15-minute freshness window.

Every command is `npx tsx wallet/nb2-wallet.ts [--wallet DIR] COMMAND ...`, written `nb2-wallet` below. The wallet stores
an unencrypted test key. Keep the wallet directory private. For another deployment, use its operator-published pins and CLI revision.

### Restore a browser backup

Use the [pinned CLI and release for the public testnet](#connect-the-cli-to-the-public-testnet) when they match the
generation that produced the backup. For an older backup, use its original release, trust-base pin and network endpoint.
Keep `nb2-return.private.json` and your `relay-payer.json` private. Use the [payer policy example](#walkthrough-on-the-public-testnet)
to set limits for a test UCT payer funded on that chain. The payout goes to the recipient named in the backup.

From the CLI checkout, with the variables from setup, set `RELAY_PAYER` to the funded payer's private key and run:

```bash
: "${RELAY_PAYER:?Set the funded testnet payer key}"
export RELAY_PAYER
npx tsx wallet/nb2-wallet.ts --wallet ./restore-wallet resume "$HOME/Downloads/nb2-return.private.json" \
  --release release/nb2-release.json --release-sha256 "$RELEASE_SHA256" \
  --trust-pin release/trust-base.genesis.entryid --rpc "$RPC" --payer-env RELAY_PAYER \
  --return-policy "$HOME/Downloads/relay-payer.json" --recover
```

If the CLI asks you to retry while a checkpoint or payout awaits certification, repeat the command with the same wallet directory.

### Receive and inspect return headroom

Give the sender the compressed Unicity owner key printed by `address`. Import the resulting
flat token with `receive NAME TOKEN_FILE`. Use `--owner INDEX` when the destination key is one
of the wallet's other local owner keys. The wallet verifies the full ancestry, selected split
allocation and owner before storing the token. With a qualified release, `receive`, `transfer`,
`split` and `tokens` show the measured Run count and remaining circulation capacity.
Each transfer uses one operation, and each split uses two on the selected part. The original
mint and the future burn also use one operation each. A native Run can group up to 16 operations
when the measured page, opening and gas limits allow it.

The wallet refuses a transfer or split that would take a part outside the release's return limits.
Use `--allow-unreturnable` to accept or create such a holding for continued use on Unicity.
`plan-return` prices the current payer policy and vault state. It offers ordinary payout when
the evidence and the reserved gap history fit the ordinary calibration, and always prices the
recovery path for a qualified burn.

## Continuation v1.1 and relayers

Use the operator-authenticated v1.1 release. The release's `recovery` object contains
the hex `salt`, `address`, `runtimeHash` and `pins`; measured `ranges` for each funded entry point,
operation count, gap count and supported receipt interval; and a `backlog` object. Each range has
`minReceiptBytes`, the T5 `RecoveryShape` as `max`, and the measured upper bound `execution` as a
decimal string. The optional `ordinaryRanges` qualify the ordinary route under the same graph.
Each range specifies integer `maxEvidenceBytes` and `maxOperations`, plus `maxGaps` and
`execution` as decimal strings. Its execution bound covers all smaller eligible shapes before
the wallet adds intrinsic gas, forwarding margin and the seal reserve. The backlog has decimal strings `duringProgress`, `peakSeals`, `elapsedMs`,
`receiptP99Ms`, `advancePeakSeals`, `finalInclusionMs`, `finalPeakSeals` and `qualifiedForMs`.
The advance and final peaks are measured over their respective windows. The wallet reads the
current endpoint and independently authenticates the signed start. [Continuation specification, §§7–9](https://github.com/ristik/bft-core/blob/integration/enshrined-evm/docs/design/nb2-continuation-v1.1.md)

Supply a separate payer policy with `--return-policy FILE`. Use JSON integers for `signedBytes`
and `calldataBytes`, and decimal strings for `gas`, `maxNonce`, `maxFeePerGas`,
`maxPriorityFeePerGas`, optional `maxTransactionFee` and total `feeBudget`. Values are ceilings,
with fees in wei. Set `archives` to an array of independent archive RPC URLs. The wallet applies
the stricter local and release limits, checks the payer's live balance and nonce, and accounts
for pending and completed attempts. Ordinary and recovered attempts from the same payer
share a total fee budget in the local return journal. Use a dedicated payer account while
this flow is active.

A return on a release with qualified admission has no payout deadline. The vault pays each burn at
most once, so the wallet can settle whenever the payer's fee caps allow it. The payer's fees are
bounded by one durable `feeBudget` for the return.

Your return competes with other EVM transactions at market fees. Before the burn is signed, the
wallet prices the whole route at the payer's fee cap. The price covers every Run, the gap advances
for the seals certified so far plus the release's `reserveSegments`, the settlement with its
`settlementRetries`, and the admitted ordinary attempts. The CLI first shows the expected transaction count,
the gas limit for that route and its cost at the current base fee plus tip. It then shows the
maximum reserve. The estimate assumes no new seals or failed payments. Actual gas use can be lower.
The wallet refuses the burn if the balance, the budget or the nonce limit
doesn't cover the reserve. Fees can use up the budget while the principal is still in the vault. The
principal stays there for this return until the return is paid, and the CLI says so before the burn.
Rust wallets show `HolderAdmissionPrice`, including its
`market_fee_disclosure`, in the `show_holder_price` callback before the holder signs.

Each transaction bids twice the certified base fee plus the tip, within the payer's caps. The wallet
pauses in two cases, and the burn stays valid in both:

- **The market is above the caps.** Wait for fees to fall, or raise the caps.
- **The budget or balance no longer covers the rest of the route.** Fund the payer or approve a
  higher budget. The seal reserve also covers seals that arrive while a failed payout is waiting
  for certification. Before signing again, the wallet prices from the latest certified vault state.
  If arrivals exceed the reserve, continuing can require more nonces and a renewed budget.

To raise the caps or the budget after the burn, put new limits in the payer policy together with a
`renewal` object. Only this return and its replacement count are named there. The policy's
`maxNonce`, `maxFeePerGas`, `maxPriorityFeePerGas`, `feeBudget` and optional `maxTransactionFee` are
the new limits, and the budget counts everything already spent or signed in this journal.

The earlier deadline-based release could require a fresh-terms rescue with a base-fee cap of
`2^62` wei per gas, plus the tip. Current qualified releases use the payer's chosen market caps
for renewals. A stale qualified settlement that has yet to consume its nonce is rebuilt at that
nonce, where the replacement still has to meet the market and replacement fee rules.

```json
"feeBudget": "90000000000000",
"renewal": { "returnId": "0x<return ID>", "maxReplacementsPerNonce": 2 }
```

Immediately before every payout signature, and again before the broadcast, the wallet proves these facts at one
certified block:

- The payer's nonce is the one the transaction uses. A retry therefore waits until the earlier
  transaction is certified.
- The return is unpaid, from its signed start through all sealed segments and the live one.
- A settlement carries the certified vault history, up to a segment the vault still accepts. A saved
  ordinary settlement that was overtaken is rebuilt at the same nonce.
- For a native return, before the burn only, the recipient has no code and has already sent a
  transaction. Such an account can't become a contract.

The wallet verifies blocks and authority changes from the pinned trust base. It saves the highest
certified block and refuses an answer that goes back behind it. It waits when evidence is missing.

The chain has one finalized execution history, so a later certified block descends from the saved
one. The wallet checks the parent links over up to 32 blocks. After a longer absence it continues
from the newest certified block and needs none of the headers in between.

The reader must serve `eth_getProof` by block hash for the vault's head slots, the vault's live ID
slots and the payer account. If the primary RPC doesn't, include one that does in `archives`.

A payout that would close a segment before the vault's seal spacing has passed is refused with
`SealTooSoon` and the first block at which it can land. This check is free. Run `redeem` again after
that block. The wallet rebuilds the packet for the same burn.

Rust recovery callers price each packet with `holder_recovery_bid`, keep the signed bytes with
`retain_payer_send`, and broadcast them with `offer_holder_recovery`, which repeats the checks. Use
`submit_redeem_with_renewal` or `reconcile_with_renewal` for renewed ordinary payouts.

```sh
nb2-wallet plan-return coin --recipient "$RECIPIENT" --return-policy payer.json
nb2-wallet burn coin --recipient "$RECIPIENT" --return-policy payer.json --backup coin.private.json
nb2-wallet redeem coin --return-policy payer.json
```

The ordinary route is used when its measured reserve, byte and funding bounds fit. Otherwise,
cold admission prices the bounded terminal operation, Progress, certified gap advances and
final settlement. The wallet repeats admission before authorizing the burn. Repeat `burn` after
an interruption to reconcile the same signed request. An authorized backup destination is
durable before signing, and its private copy is published before submitting the request. The
backup holds the complete provenance and signed request. Keep it private and hand it only to
the chosen relayer before starting payout. Use `backup-return coin FILE` to save a signed return
or a certified Complete or Paid handoff to a new path.

On another device, verify the release and configure a funded relayer EVM key in `RELAY_PAYER`.
Use a private local directory for the resumed journal. The payout address and amount come from
the holder's signed burn.

```sh
nb2-wallet --wallet ./relay-state resume coin.private.json --release /release/nb2-release.json \
  --release-sha256 "$RELEASE_SHA256" --rpc "$RPC" --payer-env RELAY_PAYER --return-policy relay-payer.json
```

#### Continue a return from a backup

A portable backup carries the signed burn and certified proofs, without the signed payout
transactions or their fees. A signed transaction that never landed can't be found on chain
either. A journal restored from a backup therefore can't tell how much of the approved budget
is already committed. On a release with qualified admission, such a journal refuses to sign or
rebroadcast a payout under the original budget. This applies to a relayer's first import as
well, because an import looks the same each time. Reconciling a certified payment and continuing
on the journal that signed the burn need no extra consent.

The refusal names the restored journal and the original total. To continue, put a `renewal` in the
payer policy with the usual terms and a `restored` object:

```json
"restored": { "journal": "0x<journal from the refusal>", "earlierFees": "unknown" }
```

`earlierFees` is the most that attempts outside this journal can cost, as a decimal string in wei.
It must be at least the original total. Include every renewal approved on another device. Use
`"unknown"` if you can't bound them. The policy's `feeBudget` is a new budget for this journal.
It covers all attempts signed here, across later renewals. The CLI prints the consent before it
continues. Your figure for outside attempts is your own statement, which the wallet can't check:
the printed combined maximum holds only if the figure does. With `"unknown"`, you approve an
additional local budget, and the combined total has no guaranteed limit. Each restore gets a new journal name, so consent for one
copy can't be reused on another.

SDK callers read the journal name and original total with `restoredConsent` in TypeScript or
`restored_consent` in Rust, and show them before asking for consent. Rust callers import a record
from a backup with `journal.restore_return`. It marks the journal as restored before the record can
be used, and it never replaces a return the journal already holds. There is no public way to write a
return record directly. A caller that signs recovery payouts keeps each packet with
`journal.retain_payer_send` and can then record its payer with the bridge's `bind_execution_payer`,
which accepts only such a retained packet for this deployment's chain.

A wallet directory can keep a journal name although the return and the fees charged to that name are
gone. Importing the backup there only serves to read a certified payment. The wallet refuses to sign or
broadcast, whatever the policy says. Import the backup into a fresh wallet directory and approve fresh
terms there. The same happens if the wallet stops exactly between writing the name and the return during
a first import. Restarting a wallet with intact history keeps the name and its approved terms.

Use one durable writer per wallet directory, and move a return to another device with a portable
backup. Copying a whole wallet directory, or rolling one back to an earlier state, isn't supported.
Such a copy includes the original journal's state, so the wallet can't detect it and can exceed the
approved budget.

The wallet reserves a payout's nonce and maximum fee in its journal before it asks the payer to sign.
The reservation stays if the signer refuses or the wallet stops before storing the signed packet,
because the signer may have produced a usable transaction. A retry at the same nonce isn't counted
twice: each nonce costs its highest fee once. If another transaction uses the nonce, the reserved fee
still counts, and continuing can need a renewal with a higher budget.

If someone else's payout lands after this wallet signed but before it broadcast, the wallet keeps
the signed packet to itself. Its nonce stays reserved. Use that nonce for any other transaction
before the same account funds another qualified return.

Returns from releases without the `unicity-nb2-admission-v2` schema can't be signed or broadcast
any more. Their certified payment can still be read and reconciled. Releases with
`disposableTestnet` work as before.

Another payer can settle the same burn from a backup at any time, with its own funded account and
its own consent. The payout still goes to the recipient named in the signed burn.

Repeat the same command if inclusion or certification is pending. Supply an alternate archive
when a reader reports `EvidencePruned` and the backup lacks the needed proof. A certified backup
can restore the burn and its Complete or Paid evidence with the certifier offline. Keep the journal
when moving between routes. It records this payer's signed attempts and their fee reservations.
When authorizing a new settlement nonce, set a budget that accounts for any fees the payer
already spent.

### Return journal reconciliation

Use one active payer per burn. Hand the initial signed backup to the selected payer before any
EVM send. The first payout send binds the payer's address for the life of that journal.
Resume with that key after Progress, after a certified failure and when switching resolved routes. Hand off at certified
Complete or Paid. This lets the next payer settle a completed lineage under its own limits.
Progress, Gap and packet schedules stay in the originating journal. A backup made while a send
is unresolved or a run is incomplete identifies an active payer handoff and refuses import into
a fresh journal. Ask the active payer to resume or produce a resolved Complete or Paid backup.

Before signing a settlement, both payout routes check for certified Paid and for known
settlement transactions for the same redemption ID in the readers' pending views. A visible
pending settlement defers signing. Each reader's scan checks up to 1,024 calls to the vault.
Wallet copies use separate journals, and a gateway may hide its pending transactions. Two concurrent payers can therefore sign settlements from
the same backup. The vault pays the return once and rejects the second settlement. With two
competing payers, the second payer can lose one transaction fee.

Redeem, redeem with recovery, resume, import and restore check for certified Paid before
qualifying or signing a payout. Import authenticates the source, return ID, recipient, amount
and start anchor. Import and restore read EVM receipts without broadcasting transactions.

| Local state | Signed request or certified burn | Peer Progress or Gap | Certified Complete | Certified Paid, either route |
| --- | --- | --- | --- | --- |
| Absent or planned | Adopt matching request and certify, or attach supplied terminal | Refuse active payer handoff | Store terminal proof independently of funding | Adopt with matching signed request |
| Signed burn, no local recovery journal | Reconcile the exact request | Refuse an active payer handoff and identify the original payer | Store Complete independently of funding | Record Paid |
| Local recovery journal, including zero cuts | Reconcile the exact send | Keep local progress and reconcile its send | Reconcile local send first, then store Complete and clear the obsolete plan | Record Paid, retain local signed bytes |
| Local Complete or later local Gap | Keep local checkpoint | Keep local checkpoint | Keep local checkpoint | Record Paid and close continuation |
| Ordinary send unresolved | Keep exact send | Keep exact send | Require ordinary send resolution before activating recovery | Record Paid and keep the send and its fees |
| Paid | Report Paid and attach a matching burn terminal if missing | Report Paid | Report Paid | Keep Paid |

A Complete receipt is verified against its own burn and redemption ID. The receiver stores
the receipt directly and clears any obsolete plan. The payer qualifies remaining gap and
settlement work from Complete and current limits when executing the next packet. It keeps any local signed nonce obligation until reconciliation. The operator may
switch routes only after the other route's send has resolved. **Route blocked** identifies the
transaction and route to resume with the active payer. Pool eviction alone leaves a signed
transaction unresolved. A verified ordinary failure is recorded against the exact signed hash
before permitting another send. Restore and import keep the proof-read count and report the
same archive requirement as redeem. Fee history survives either route.

| Receipt outcome | Transition |
| --- | --- |
| Send outcome unresolved | Keep the exact bytes on the active route |
| Certified local Run or Advance | Record the local checkpoint and keep fee history |
| Certified exact failure | Record the failure and keep fee history. The wallet can retry |
| Certified Paid | Verify the pinned vault event, redemption ID, recipient and amount. Close both routes |
| A node answers that it no longer holds part of the proof of a mined Paid or exact failure | Report **needs archive** with the exact transaction hash and the missing component, and retain signed bytes |

Wallets can verify Paid from a portable receipt or by exact settlement hash. An indexed
`Paid` log can supply a hash for discovery. Readers can supply individual proof components. The wallet checks the transaction receipt,
block header, child header, seal companion and block receipts across readers. Exact failure
also requires the certified transaction body and raw transactions. A block's certificate is in
the seal companion of its child, so a just-mined payout is **pending** until the child is out,
however often it is read: no count of reads ever escalates it. **Needs archive** is reported
only when, in the current read, a node answers that it no longer holds a component (a pruned
answer, a companion below its horizon, a null header, receipts or body, or a missing child or
companion although its head is `CERTIFICATION_DEPTH` (16) blocks past it). The report names
the transaction and the missing component, and the next read recovers once a reader serves it.
A claim seen before can also leave the chain: its block is replaced by a repeat certificate and
the transaction is not mined again, or its receipt is served only in a block that is not
canonical. Once every reader's own head is `CERTIFICATION_DEPTH` past the block it was seen in,
the wallet's own send or continuation settle packet (its nonce unused) is offered again as the identical signed bytes, which
cannot compete with anything; a failed receipt that left the chain clears its marker the same
way. Another party's payment is reported as **vanished**: nothing is signed while it is held,
and it is paid if that transaction lands again. Once every reader's own head is
`VANISHED_CLAIM_HORIZON` (64) blocks past the first unproven peer claim this return saw, a peer
claim that no reader holds canonically is dropped and the wallet proceeds with its own payout.
A provider that invents a Paid can delay a redemption, never stop it, and the vault's
`AlreadyPaid` refuses a second payout if the claim was real after all.

Every height-driven loop (log scans, depth and horizon checks) runs to `EvmReader.saneHead()`:
the reader's `eth_blockNumber`, checked against the header it serves at that height. If the
header is missing, the wallet checks its cached height with the current reader and uses expanding
probes and bisection to find a served height. If every probe misses, the head is unknown. A holder who learned of Paid before
burn certification can attach the matching burn terminal by import or retrieve it with
`burn` using the same signed request.

Indexed logs and remembered hints identify transactions for proof retrieval. A matching
certified vault receipt establishes Paid on either route. The wallet tries every eligible
child header with the companion sources. A verified exact failure clears any older Paid hint
for that transaction and the wallet continues looking for a certified payout on the same
redemption ID. An indexed peer payment without available proof stays pending until a reader
serves its proof, or reports **needs archive** with the peer transaction hash when a node says
the proof is gone.

Use `redeem --recover` or `resume --recover` to select recovery once outstanding ordinary sends
are resolved. Use `--ordinary` to select ordinary after any recovery send resolves. Both routes
settle the same redemption ID.

### Walkthrough on the public testnet

The historical walkthrough ran on generation `tn-public-20261128` on 2026-11-26, from a clean checkout with a fresh wallet and public
URLs. Its transaction hashes and output are recorded in [`nb2-public-testnet-transcript.md`](nb2-public-testnet-transcript.md).
For the current network, start with [the pinned setup](#connect-the-cli-to-the-public-testnet). It runs `init` with the required release digest and saves both pins. Continue from `address` with the same wallet directory.
The public deployment uses a production-build vault with a 24,000,000 gas limit per call.

In a run on chain 435413691 on 30 December 2026, the deposit took roughly 15–20 s, mint 5 s, split 10 s,
planning 2 s, burn 5 s and redemption 29 s. These are elapsed times for individual commands, excluding
time between commands. Allow a few blocks for a deposit or payout. If you start minting immediately, the
wallet may need to wait for the next block before it can verify the deposit.

- **`plan-return`, `burn` and `redeem` need a payer policy** (`--return-policy FILE`): the production build refuses to plan a return without
  explicit payer limits. Use `pins.userGasLimit`, `limits.maxEncodedTxBytes.value`
  and `limits.calldataBytes.value` from your release when choosing ceilings. Check the gateway's `eth_gasPrice` when setting fee limits in
  wei. The wallet bids twice the base fee plus the tip. Check both against the caps before burning.
  Save the example as `payer.json` in the CLI checkout. Its fee budget is 0.5 test UCT.

  ```json
  {
    "gas": "24000000",
    "signedBytes": 524288,
    "calldataBytes": 393216,
    "maxNonce": "100",
    "maxFeePerGas": "10000000",
    "maxPriorityFeePerGas": "1000000",
    "maxTransactionFee": "240000000000000",
    "feeBudget": "500000000000000000",
    "archives": []
  }
  ```

```bash
nb2-wallet() { npx tsx wallet/nb2-wallet.ts --wallet ./testnet-wallet "$@"; }
nb2-wallet address
```

Fund the printed EVM address with 1 test UCT for this example and wait until `address` shows the balance.
The deposit sends a transaction from that address, so it can also receive the return.

```bash
nb2-wallet deposit coin 0.1
nb2-wallet mint coin                     # retries while the child certificate is pending
nb2-wallet split coin keep=0.06 back=0.04
nb2-wallet plan-return back --return-policy payer.json
```

Check that the plan shows 0.04 UCT, your EVM address and a passing preflight. Review the fee limits before
running the next commands. The burn fixes the recipient. Keep `back.private.json` private.

```bash
nb2-wallet burn back --return-policy payer.json --backup back.private.json
nb2-wallet redeem back --return-policy payer.json   # repeat after a timeout until it prints "paid"
nb2-wallet status
```

The example paid 0.04 UCT in one transaction. Check that `status` shows `back` as paid. The `keep` part still holds 0.06 UCT.

### Earlier ordinary-only walkthrough

The transcript below (with a test vault, which needs no payer policy) is the `walkthrough` stage of the bft-core testnet lane (`deploy/testnet/bridge/nb2/rehearse_nb2.py`). It comes from
a full lane run on a throwaway four-validator package generation on the dev server, 2026-11-17, where every stage passed. The vault is the
K = 4 test build (see [Limits](#limits)), and the walkthrough ran after the lane's other stages, so the vault had already sealed seven
segments and taken 32 deposits.

The lane runs the wallet inside the package's own network, so the gateway is `http://rpc:8545`, and it passes the key through the
environment (`--key-env`). Without `--key-env`, `init` makes a new secret in the wallet directory. On a public deployment, pass the
deployment's public gateway URL. The lane runs this stage on every run and keeps the transcript (`nb2/walkthrough.txt` in its evidence), so a
change that breaks this flow fails the lane.

```console
$ nb2-wallet init --release /work/nb2/public/nb2-release.json --rpc http://rpc:8545 --key-env NB2_KEY_WALK
wallet /work/nb2/walkthrough/nb2-wallet for the test vault 0x13a1eef867cdffa571dedd236320aaac4abe6d53 on chain 31337
installation check passed: chain ID, config() = the pinned Γ, the vault's runtime code hash
fund this EVM address with UCT for deposits and gas: 0x12a2094927c3be88f8858dead12f0bd6742156bb

$ nb2-wallet address
EVM address 0x12a2094927c3be88f8858dead12f0bd6742156bb: 5 UCT
Unicity owner key 0x035ecdec73f548463023c6fb2bef483b0da5963a3966ccb5da0c0f551ef4553000

$ nb2-wallet deposit coin 0.1
planned deposit intent 0 of 0.1 UCT as coin; the intent high-water mark is backed up
deposit 33 in block 906 (tx 0xb669381c743b33d1b0469ebc4be0293b6e488fa041f91f3ee8ed0082008b05b7)
next: mint coin

$ nb2-wallet mint coin
the deposit proof: CompanionUnknown, retrying
minted coin: 0.1 UCT from deposit 33, token 0x0d63035708ec9872.., J 2150 bytes

$ nb2-wallet split coin keep=0.06 back=0.04
split coin into keep (0.06 UCT) + back (0.04 UCT)

$ nb2-wallet status
vault 0x13a1eef867cdffa571dedd236320aaac4abe6d53: segment 7, 33 deposits, 0.111 UCT outstanding
coin: deposit intent 0 of 100000000000000000: minted (deposit 33, block 906)

$ nb2-wallet plan-return back
the preflight passes: back (0.04 UCT) to 0x12a2094927c3be88f8858dead12f0bd6742156bb at index a = 7, vault at segment 7
  gas limit 7643951 of userGasLimit 60000000; room for 3748 historical proofs, 3684 beyond the reserve
nothing is burned. Run burn back to return it: the preflight runs again on fresh state first

$ nb2-wallet burn back
the preflight passes again: gas limit 7643951, index a = 7
burned back for 0x12a2094927c3be88f8858dead12f0bd6742156bb: 0.04 UCT, redemption ID 0x6babec4a295de75b.., 8594 evidence bytes
next: redeem back

$ nb2-wallet redeem back
the verifier answers QuorumNotMet: waiting for possible seal registry lag (#1125)
paid 0.04 UCT to 0x12a2094927c3be88f8858dead12f0bd6742156bb in block 924 (tx 0x87d5006988a76a404fb0561f679596851a15153336e0eccf440cd7e41f248350); 1 redeem transaction sent

$ nb2-wallet redeem back
paid 0.04 UCT to 0x12a2094927c3be88f8858dead12f0bd6742156bb in block 924 (tx 0x87d5006988a76a404fb0561f679596851a15153336e0eccf440cd7e41f248350); 1 redeem transaction sent

$ nb2-wallet status
vault 0x13a1eef867cdffa571dedd236320aaac4abe6d53: segment 7, 33 deposits, 0.071 UCT outstanding
coin: deposit intent 0 of 100000000000000000: minted (deposit 33, block 906)
back: return 0x161ec535f33bfdfe of 40000000000000000 to 0x12a2094927c3be88f8858dead12f0bd6742156bb (a = 7): paid

$ nb2-wallet tokens
keep: 0.06 UCT
```

What each step did:

1. **`init`** read the manifest and ran the installation check: the RPC serves the manifest's chain, the vault's `config()` is exactly the
   pinned Γ, and the vault's runtime code hash is the pinned one. It printed the EVM address to fund.
2. **`deposit coin 0.1`** derived the deposit secret from the wallet key and a fresh intent number, journaled it, handed the intent
   high-water mark to the backup, and only then sent `deposit` to the vault. The vault numbered the deposit (`Deposited` event).
3. **`mint coin`** waited for the deposit block's certificate. It is served once the next block exists; until then the node answers
   `CompanionUnknown`, and the wallet retries. It then built the receipt proof `J`, checked it offline, and minted an ordinary Unicity token
   with `J` as its reason.
4. **`split`** made two whole parts, 0.06 and 0.04. This is the ordinary token split; the vault is not involved.
5. **`plan-return back`** ran the capacity preflight and burned nothing.
   - It verified the part's whole provenance.
   - It chose the burn index from the newest verified `SegmentSealed` receipt: segment 6 was the newest sealed, so `a = 7`.
   - It checked that the complete future redemption fits the transaction-size limit and `userGasLimit` with 64 segments of reserve. The
     part has room for 3,748 historical proofs; the gas limit printed is the preflight's conservative bound, not the spend.
   - It checked that the paying address can fund the worst-case gas.
6. **`burn back`** ran the preflight again on fresh chain state, then certified the burn. The burn signs the recipient, the amount and the
   index, and its redemption ID `eta` is fixed from here on.
7. **`redeem back`** read one `SegmentSealed` log per segment since the index, built the gap proofs, sent the redeem transaction and waited
   for its block's certificate. No segment had sealed since `a`, so no gap proof was needed. The deployed verifier first answered
   `QuorumNotMet`: the EVM chain's seal registry had not imported the burn's root round yet (bft-core#1125). The wallet waited and built it
   again (nothing is sent while the simulation refuses), and the vault paid. The second `redeem` found the payment: the same
   transaction, and still one redeem transaction sent.
8. **`status`** says where every deposit, transfer and return stands, and which command moves it on (`next: ...`). After a crash or a
   timeout, run that command again: every step resumes from the journal and never repeats an irreversible action.
9. **`tokens`** lists what the wallet holds: the split parent and the burned part are spent (`tokens --all` lists them too).

The other commands:

- `address` prints the EVM address, its balance and the wallet's Unicity owner key.
- `transfer NAME NEW [--to-key KEY]` is an ordinary Unicity transfer, to another of the wallet's keys or to another wallet's key. The
  plug-in does not journal transfers, so the wallet does: it checks the new name, writes the exact request to
  `tokens/NEW.pending.json`, and only then submits it. Run it again after a crash and it certifies the same request.
- `plan-return` and `burn` take `--recipient ADDR` to pay an address other than the wallet's own. A mixed-case address must carry its EIP-55
  checksum. Without `--recipient`, `burn` uses the holder authorization saved by `plan-return`.
  If that authorization is missing, provide the address explicitly before signing.
- `deposit NAME` without an amount resumes a planned deposit. It never sends a second one, and it refuses a different amount.

Use the independently published `--release-sha256` for native setup and new deposits. To add it to an older native wallet,
run `npx tsx wallet/nb2-wallet.ts --wallet DIR pin-release --release-sha256 "$RELEASE_SHA256"`. This checks the
exact file and refuses to replace an existing pin. Without the digest you can still receive after the certified bridge
check, finish a return under its original terms, or run `deposit NAME` and `mint NAME` to finish an earlier send.
Without verified bridge evidence, the wallet refuses incoming payments and sends no deposit transactions.
A relayer should supply the pin with `resume`. Test releases
that require a pin for cold recovery still require it. A supplied digest must always match the exact file.
The release sets the gas and return limits. The chain identifies the bridge. On first open, the wallet checks a certified
EVM header for partition 8, shard `0x80`. It matches the immutable table’s storage root against the three addresses and
their roles, then checks the vault code against its certified account and looks for SHA-256 of Γ in that code.

Keep `bridge-evidence-*.json` with the wallet. Reopening verifies the saved proofs under the same trust pin and exact
release without contacting the gateway. A different release needs its own check. New deposits also check the live
endpoint before sending. A damaged or incomplete file prompts a full live check. The wallet replaces it only after
that check succeeds. With intact evidence you can reopen an existing burn offline. Sending and confirming payment still need connectivity.

The wallet holds an exclusive filesystem lock on `lock` until it closes or the process exits. Keep this file in place.
The wallet uses `flock` on Linux and Python 3 with `fcntl` on macOS. Stop older wallets before upgrading a shared directory.

## The two flows

```mermaid
sequenceDiagram
    autonumber
    title EVM to Unicity: deposit, proof, mint
    participant W as Wallet (plug-in)
    participant J as Journal and backup
    participant V as Vault (EVM)
    participant A as Aggregator
    W->>J: planDeposit: intent i, rho (the secret r is derived from k_w and i, never stored)
    W->>J: backup(intent high-water mark), before any value is sent
    W->>J: the signed deposit transaction
    W->>V: submitDeposit: deposit(firstOwner, rho) with the value
    V-->>W: Deposited(n, D, value, rho, firstOwner)
    Note over W,V: one block later the child block carries this block's certificate
    W->>V: collectDepositProof: header, certificate, block receipts
    W->>W: build the receipt proof, verify it offline
    W->>J: J = (D, n, r, receipt proof)
    W->>A: mint with reason J
    A-->>W: inclusion proof
    W->>J: the token, verified offline
```

```mermaid
sequenceDiagram
    autonumber
    title Unicity to EVM: plan, burn, redeem
    participant W as Wallet (plug-in)
    participant J as Journal
    participant V as Vault (EVM)
    participant A as Aggregator
    W->>V: planReturn: the newest SegmentSealed receipt, state()
    W->>W: verify the part and the receipt offline, a = j + 1, capacity preflight
    W->>J: the plan (nothing irreversible yet)
    W->>V: burn: the preflight again, on fresh state
    W->>J: the exact burn request
    W->>A: certify the burn (R = D, asset, recipient, amount, a)
    A-->>W: inclusion proof
    W->>J: the certified burn and eta
    W->>V: buildRedeem: one SegmentSealed log per segment a .. c-1
    W->>W: check every log, build the gap proofs
    W->>J: the signed redeem transaction
    W->>V: submitRedeem: redeem(evidence, eta, a, history)
    V-->>W: Paid(eta, recipient, amount), the value to the recipient
```

## Using the plug-in

```ts
import { NativeBridgeV2, deriveBridgeKey, HttpJsonRpc, SdkAggregator, LocalKeySigner, localOwner, TESTNET_TRUST_FRESHNESS_MS } from '@unicitylabs/native-bridge-plugin/nb2';

const bridge = await NativeBridgeV2.open({
  pins,                                  // the manifest's pins (nb2-release.json "pins"; wallet/core.ts pinsOf reads them)
  trust,                                 // the pinned UTB history
  rpc: new HttpJsonRpc(gatewayUrl),      // the deployment's public gateway: nothing bridge-specific
  aggregator: new SdkAggregator(`${new URL(gatewayUrl).origin}/aggregator`), // a sibling of the gateway path, e.g. /rpc and /aggregator
  journal: store,                        // your key-value store; its putIf MUST be atomic and durable (nb2-journal.md)
  bridgeKey: deriveBridgeKey(seed),      // k_w, from the wallet seed
  backup: async (intents) => { /* store the intent high-water mark with the seed backup */ },
  trustFreshnessMs: TESTNET_TRUST_FRESHNESS_MS, // omit for the production default of 7 days
  refreshTrust: async () => {
    const refreshed = await syncPinnedHistory(); // your bounded live sync, including durable storage
    return refreshed;                          // the complete authenticated TrustInput, even when unchanged
  },
  // gas: optional; the default is MeasuredGasModel (the redeem gas estimate, docs/nb2-gas-model.md), applied only to the deployment it is
  // calibrated for: its verifier, helper and vault code and the manifest's nativeGasSchedule (any other refuses the burn until you supply a
  // GasModel)
});
```

`open` runs the installation check (the chain ID, `config()` against the pinned Γ, the runtime code hash) unless its second argument is
`false`. The two flows in code:

```ts
const plan = await bridge.planDeposit(100n, ownerKey);            // reads only the block number; journals the intent and calls backup
await bridge.submitDeposit(plan, evmSigner);                       // EVM; reconciles an earlier send instead of sending twice
await bridge.collectDepositProof(plan.intent);                     // EVM RPC; CompanionUnknown until the next block exists: retry
const token = await bridge.mint(plan.intent);                      // aggregator

const parts = await bridge.split(token, owner, [{ ownerKey, amount: 60n }, { ownerKey, amount: 40n }]);

const r = await bridge.planReturn(parts[1], evmRecipient, evmSigner.address);  // refuses before anything is burned
await bridge.burn(r.returnId, owner);                              // repeats the preflight, then certifies the burn
await bridge.submitRedeem(r.returnId, evmSigner);                  // builds the witness, sends, reconciles
```

`wallet/core.ts` wraps exactly these calls, one function per CLI command, with a file journal and a token store. Every journaled call
(`submitDeposit`, `collectDepositProof`, `mint`, `split`, `planReturn`, `burn`, `submitRedeem`) can be repeated with the same identifier
after a crash, and resumes where it stopped. `bridge.status()` describes every journaled deposit and return in words.

`transfer` is the exception: the plug-in certifies it with a fresh random mask and keeps no record. A crash after certification, or a
failure to save the result, loses the token, and a retry builds a different request that the aggregator refuses for the spent state. So a
wallet persists the exact request before it certifies it: `transferRequest`, then a durable write, then `certifyChecked` and
`appendTransfer`. That is what `wallet/core.ts` `transfer` does.

## What to persist, and when

| What | When | Why |
|---|---|---|
| The intent counter, and a **backup** of its high-water mark with the seed | before any deposit is sent | the deposit secret `r` derives from the seed and the intent number. Without the mark, a restored wallet can't find its deposits, and a lost secret is a lost deposit: there is no refund. `submitDeposit` refuses (`JournalNotPersisted`) until the backup has been taken. |
| Each deposit's record, then every signed deposit transaction | before broadcast | a retry reconciles the earlier send instead of depositing twice |
| `J`, the deposit evidence | as soon as the block is certified | minting later never depends on a provider |
| The token | after the offline check | it is the asset |
| A transfer's exact request (the wallet's own record) | before certification | the plug-in does not journal transfers; the request carries a random mask, so only the same bytes can be certified again |
| The return plan | before the burn | it fixes the index `a` and the recipient |
| The burn request, then the certified burn | before certification, and before you report success | the burn is irreversible. Its index and recipient never change; only the witness is rebuilt. |
| Every signed redeem transaction | before broadcast | an ambiguous broadcast is resolved by that transaction's receipt |

The plug-in writes all of these through `JournalStore.putIf`, a compare-and-swap. It must be atomic and durable: it resolves only once the
value survives a crash, and no other write can land between its comparison and its write. Run one writer per journal.

What can be rebuilt: segment logs, gap trees, gap proofs, held witnesses, fee estimates and the trust-base history (refetched from the gateway
and checked from the pinned genesis entry). A wallet that deletes them and keeps the journal and its tokens still redeems; the lane's `cold`
stage does exactly that.

The reference wallet keeps `journal.json`, `tokens.json` with `tokens/*.cbor` and any `tokens/*.pending.json`, and
`trust-history.cbor` in its directory. Each `backup-<D>.json` holds the issuance high-water mark for one redemption domain.
Keep those files with the seed backup off the device. On open, the wallet migrates a legacy `backup.json` using the domain
stored in the backup itself. After journal loss, `Wallet.recoverDeposits()` scans to the current domain's backed-up counter.

Copy the whole wallet directory to preserve local recovery. Large journals also use `journal.json.d/`. Large recovery files
refer to exact signed packets and certified proofs in `recovery-<id>.json.d/`. Keep both the JSON files and their directories.
The wallet still opens earlier journals with inline packet and proof bytes.

`redeem` with a return policy waits for certification and continues through each recovery checkpoint. You can interrupt it
at any time and run the same command to continue from its saved transaction and receipts.

The wallet refuses a second receipt of the same certified token state, including under a different label or after local
spending. A certified spend found through the aggregator also prevents receipt on a second device. When the wallet has no
such proof, it reports verified ownership and unknown spend status elsewhere.

**How the reference store meets the contract.** Every file is written durably:

1. write a temporary file and `fsync` it;
2. rename it over the old file;
3. `fsync` the directory.

The write returns only after step 3, so a power loss leaves the old content or the new, never a torn file, and a returned `putIf` survives.
The `lock` file keeps every other process out of the directory, which is what makes the compare-and-swap atomic. The wallet's tests check
the burn's case: after a power loss right after the burn is certified, the journal still holds the exact burn request, and `burn` resumes
with it.

## What can go wrong

Refusals carry a rule name (`Nb2Error.rule`, spec section 14) or a wallet reason (`WalletError.reason`). The vault's errors come back
from a simulation or from a reverted transaction, and `classifyRedeemError` maps each one to an action. The plug-in applies some of those
actions itself and throws the rest to you:

- **Before anything is signed.** `buildRedeem` simulates the redeem with `eth_estimateGas`.
  - On `StaleEndpoint` it rebuilds the witness, up to twice.
  - It turns `AlreadyPaid` into the wallet refusal `AlreadyPaid`: reconcile.
  - Any other vault error is thrown as an `Nb2Error` named after the vault's rule, with the revert data in `args`. Nothing was sent, and the
    burn is intact. This covers `FutureIndex`, `BadGapProof`, `ChainMismatch`, `BadHistoryLength`, `VerifierRefused` and the rest.
- **After a send that reverted.** `submitRedeem` simulates the same call again and then acts on the result.
  - It reconciles on `AlreadyPaid`.
  - It rebuilds the witness and sends again on `StaleEndpoint`, `BadGapProof`, `ChainMismatch` and `BadHistoryLength`.
  - It sends once more with twice the gas after an out-of-gas, `PayoutFailed` or `Reentrancy`.
  - It throws on everything else, `FutureIndex` included.
  - After four attempts it answers `not-paid`.

The table says what each error means and what your wallet does when it reaches you.

| Error | Where | Meaning | What the wallet does |
|---|---|---|---|
| `BadDeployment` | `NativeBridgeV2.open` (the installation check) | the RPC serves another chain, the vault's `config()` is not the pinned Γ, or its runtime code hash is not the pinned one | stop: the manifest and the node are not the same deployment (a reset network, a wrong URL or a stale manifest). Send nothing. |
| `TrustInput` | `NativeBridgeV2.open` | the required trust history is missing, stale or mismatched | use the authenticated bundle and genesis pin, and synchronize with the configured live UTB source |
| `BadInput` | any call | an argument outside the API's contract (a malformed key or address, a zero amount, a split with one output, a `k_w` that is not 32 bytes) | fix the call; nothing happened |
| `NotPending` | mint, collectDepositProof, burn, buildRedeem, planReturn | the step doesn't apply to the record's state: minting a deposit that has not landed, burning or redeeming out of order, planning a part that is already burned | run the step the journal is at (`status`); not retryable as is |
| `JournalNotPersisted` | submitDeposit | the plan or its backup is not durable | write and back up, then retry; nothing was sent |
| `JournalConflict` | any journaled step | another process advanced the same record | reload; the record that won is the truth. Run one writer per journal. |
| `CompanionUnknown` | collectDepositProof, planReturn | the block's certificate is not served yet (no child block), or the node is on another chain | retry after a block |
| `CompanionProvider` | any certificate read | the companion's witnesses are not exactly `[certificate, technical record]` | use another provider |
| `StaleSeal` | verification | a proof is of an epoch before the last two | have the sender replace the proofs, or replace them yourself; the token is not invalid |
| `HistoryPending` | any receipt with an old certificate | the node is still computing its block history | ask again shortly |
| `AggregatorUnavailable` | replacing old proofs | the aggregator, or one shard, did not answer in time or is busy | ask again shortly |
| `BlockHistory` | verification | the block isn't in the chain's history, or its path names an epoch the wallet doesn't know | refuse the token |
| `SealsExpired` | submitting a return | the destination has moved two epochs past a proof of the packet | submit again: the wallet replaces the proofs and builds the packet again. For your own recovery session, see the top of this guide. |
| `EvidencePruned` | any evidence read | this node no longer serves the companion, block or receipts | use another provider or an archive |
| `ProviderFault` | any evidence read | the provider served data that contradicts itself (a wrong hash or root), or an answer over the gateway's 8 MiB cap (HTTP 413) | use another provider; for a 413 on logs the plug-in narrows the window itself |
| `EvidenceMissing` | buildRedeem, replacing old proofs | a segment log was not served, or the aggregator refused to prove a transaction again | use another provider. A missing log is never read as "not paid". |
| `SegmentLog` | buildRedeem | a served log has the wrong length, order or chain link | use another provider |
| `NoEntryForEpoch` (also inside `SealReceipt`) | verification | a certificate's epoch is newer than the held trust history | extend the history (`refreshTrust`) and retry; the evidence is not invalid |
| `SealReceipt` (other inner rules) | planReturn | the newest seal receipt does not verify | use another provider; nothing is burned |
| `CapacityPreflight` | planReturn, burn | the return would not fit the transaction-size limit or `userGasLimit`, with the history already owed plus the reserve, or its gas can't be estimated (a UC it cannot read, or a deployment the default estimate is not calibrated for) | **don't burn**. The token stays spendable on Unicity. See [Limits](#limits). |
| `CapacityPreflight` as `FeeBudgetError` | recovery Runs, payout | the rest of the route needs a larger fee budget than the payer allowed. `needed` and `allowed` are in wei | nothing was signed. Repeat the call with a renewed authorization and a `feeBudget` of at least `needed` |
| `InsufficientFunds` | planReturn, burn | the paying EVM address can't fund the worst-case gas limit | fund it; nothing is burned |
| `RecipientRefused` | planReturn | the zero address or the vault | choose another recipient |
| `StateReadNotAdmitted` / `ImplausibleIndex` | planReturn with `useStateRead` | a plain `state()` read is evidence only on a deployment whose manifest says `stateReadOnly`, and only within `maxJump` | use the seal receipt (the default) |
| `Unconfirmed` | submitDeposit, the aggregator | a send has no receipt yet, or its nonce was used by a transaction seen too recently to call the send dead; or no inclusion proof yet | call again later; it reconciles, and signs a new transaction only after the old one is dead at depth |
| `Reverted` | submitDeposit, the aggregator | the deposit transaction was mined and reverted (the vault's own error says why), or the aggregator refused the certification request | for a deposit, read the vault error below; nothing was locked. For the aggregator, check the request; a spent state is refused for good. |
| `CapacityExceeded` | buildRedeem | the claim grew past the limits after the burn | requalify the signed burn with `redeem --recover` on a qualified v1.1 release |
| `AlreadyPaid` | buildRedeem | the vault reports the identifier in a recent buffer, or the wallet found `eta` in a sealed segment while building the history | reconcile: look for `Paid(eta)`; `submitRedeem` does it first |
| `StaleEndpoint` (vault) | simulation | two seals since the witness was built | rebuild the witness (automatic); never a new burn |
| `FutureIndex` (vault) | simulation | the vault has not reached `a` | wait; can't arise from a verified seal receipt |
| `BadGapProof`, `ChainMismatch`, `BadHistoryLength` (vault) | simulation | a wrong proof or start head | rebuild the witness; the burn stays |
| `PayoutFailed`, `Reentrancy` (vault) | transaction | the recipient refused the value, or re-entered | retry once; a recipient that always refuses strands the burn |
| `VerifierRefused` with `QuorumNotMet` inside (vault) | buildRedeem's simulation, right after a burn | the root round may still be awaiting import (bft-core#1125). The plug-in marks the refusal retryable. | wait and rebuild the same redemption within a bounded window. See [the registry lag](#the-registry-lag-right-after-a-burn). |
| `VerifierRefused(<other rule>)` (vault) | simulation | the token verifier refused the evidence with `<rule>` | stop and report. Retry only if the inner rule is `NoEntryForEpoch`. |
| `VerifierBadReturn` (vault) | simulation | the verifier's answer is not a well-formed verdict | stop and report: a deployment fault |
| `DomainMismatch`, `AssetMismatch`, `ClaimMismatch`, `BadRecipient`, `ZeroAmount`, `LiabilityUnderflow`, `SegmentCounterExhausted` (vault) | simulation | the evidence is not for this vault, or the vault is exhausted | stop and report |
| `ZeroValue`, `BadFirstOwner`, `LiabilityCap`, `DepositCounterExhausted` (vault) | deposit | the deposit itself is refused | fix the amount or owner; nothing was locked |
| `BadConfig` (vault) | the vault's constructor | the configuration is not one this build accepts (wrong K or B) | an operator's error at deployment; a wallet never meets it from a deployed vault |
| `UnlockRecovery` | verification | an unlock in the lineage uses recovery ID 2 or 3 | the token is still valid on Unicity but can't be returned; refuse to accept it for a return |
| Token verification rules (spec sections 14.1 to 14.4: `Truncated`, `NonCanonical`, `Shape`, ..., `MintSalt`, `SecretOpening`, `CDMismatch`, `InclusionProof`, `SealEpoch`, `SealRoot`, `QuorumNotMet`, `SplitSum` and the rest) | verifyToken, planReturn, and the verification of any token you receive | the token or its lineage is invalid: a malformed encoding, a mint that doesn't open its deposit, a bad inclusion proof or certificate | refuse the token; don't try to return it. The plug-in's own `QuorumNotMet` here means a certificate really lacks its quorum under the held trust history. It is not the vault's registry lag. |
| HTTP 429, or 503 "busy" | known reads | rate limit, or both large-body slots in use | back off and retry within the transport budget |
| HTTP 400, connection closed | `eth_sendRawTransaction`, `eth_call`, `eth_estimateGas` | the body is over the gateway's large-body bound; it is refused on its declared length, unread | a transaction within `maxEncodedTxBytes` never hits this; the preflight keeps a return within it |
| HTTP 502, 503, 504, or no usable reply | `eth_sendRawTransaction` | ambiguous. The transaction may still be included. | poll the receipt of the locally computed hash and look for `Paid(eta)` before resending (automatic) |

### The registry lag right after a burn

A burn is certified by the aggregator under a root round. The EVM chain's seal registry imports that round a few blocks later. Until it
does, the deployed verifier cannot find the round's seal, and it answers `QuorumNotMet`, the same answer it gives a certificate with a bad
quorum (bft-core#1125). The plug-in and the Go reference accept the same bytes.
On chain 435413691, allow tens of seconds for a few blocks. Check the imported round before diagnosing a quorum failure.

The plug-in reports it from `buildRedeem`'s simulation as a retryable `Nb2Error` with rule `VerifierRefused` and inner rule `QuorumNotMet`.
It keeps the original revert argument and classifies the refusal as `retry-later`. A failed preflight spends no gas. On each retry
`submitRedeem` reconciles earlier sends and simulates against current chain state before signing.

The reference wallet starts retries within two minutes of its first submission attempt. An attempt already in progress can finish
after that window. If the refusal persists when the window expires, `redeem` reports that the burn is intact and can be redeemed later.
A refusal that persists after the registry imports the round may indicate an invalid quorum.

## What it costs

Gas prices are the deployment's; on the package's test network a gas unit cost 10^6 wei. The figures are gas units.

**Measured live** on the K = 4 test vault. The returns are from the NB2-09 lane run (bft-core CI run 44037100193); the dev-server run above
measured the same within 2%. The deposit and the walkthrough's `back` are from the transcript above.

| Operation | Gas used |
|---|---:|
| Deposit (the walkthrough's `deposit`) | 31,739 |
| Return of an origin-only token (no transfer) | 882,230 |
| Return after one transfer | 1,056,450 |
| Return of a part one split level down (the walkthrough's `back`) | 1,394,583 |
| Return after one transfer and one split (`p60`) | 1,582,088 |
| Return of a part three split levels down | 2,411,141 |
| Return after 13 transfers, one certificate each | 3,554,807 |
| Return after 40 transfers in 4 certificates | 7,179,054 |
| Return after 204 transfers (the largest the preflight admitted in that run) | 36,951,383 |
| Return after 300 transfers in 41 certificates (bft-core#1179's dev-server run; burned past the preflight, for the measurement) | 55,673,867 |
| The same, 300 transfers consolidated to 2 certificates | 52,801,263 |
| Return after 261 transfers to 261 distinct owner keys (burned past the preflight) | 58,506,740 |

**What the user has to hold.** The redeem transaction's gas limit is the estimate plus `gasReserve` = 500,000 (spec section 12.4): other
users' payments can make any return the sealing one (the K-th payment of a segment seals it, up to about 230,000 gas more) or the worst scan
of the recent buffers (up to about 283,000 more). The reserve is limit, not spend: only the return that seals pays the sealing gas. The preflight before the burn uses
a larger, conservative estimate: the burn is counted at the decoder's bounds (about 3.4M gas) and 64 segments of future history are added. The
walkthrough's 0.04 part was planned at 7,643,951 gas (that transcript was recorded under the earlier model, measured-nb2-05), sent with a limit of 1,906,818, and used 1,394,583 (8,804 bytes of calldata). The paying address must be able to
fund the preflight's limit at twice the base fee plus the tip, or the preflight refuses with `InsufficientFunds` and nothing is burned.

**How cost grows with the token's history.** The token verifier's gas grows with every transfer and split level in the part's lineage.
The plug-in's estimate (`MeasuredGasModel`, [`nb2-gas-model.md`](nb2-gas-model.md)) prices each thing the verifier does from the token
itself: every inclusion proof, its UC and path, every distinct certificate, every CBOR item each of the verifier's walks visits (an item
above a split is walked three times, one in the part twice), the receipt, the keys, split edges, and the verifier's memory.

**The estimate is measured, not proven.** It is a measured conservative estimate with an explicit safety margin (1/32 of its measured
terms), not a proven upper bound for every token: the native schedules, the counts and the memory copies follow the code, but most
per-unit prices are measured and raised above every measurement. [`nb2-gas-model.md`](nb2-gas-model.md) lists which terms are derived
and which are measured. It applies only to the deployment it was calibrated on, and the plug-in checks that before every burn. That memory grows quadratically with the token's length, so each transfer costs a little more than the last: about 180,000 gas a
transfer at 100 transfers, about 210,000 at 300. A transfer certified alone costs more than one certified in a batch with others, because
each distinct certificate is verified once. A token consolidated with the SDK (one or two certificates for its whole history) is credited
for that. At redemption the estimate is about 9% above the gas the chain spends on a 300-transfer return (55.7M gas paid live, 61.6M
estimated), and the safety margin is added on top. Before the burn, the burn itself is counted at its bounds.

**How cost grows with waiting.** A burn's redemption proves that `eta` was not paid in any segment sealed since its index: one gap proof
per segment, `65 + 32 log2 K` bytes, about 5,950 gas each at K = 64 (257 bytes; 129 bytes at the test vault's K = 4). A segment seals every K
payments to the vault, so at K = 64 and one payment a second the history grows by about one proof a minute. The NB2-02 bake-off
(unicity-pos-contracts#80 `bench/nb2/RESULTS.md`, K = 64, the vault alone, without the token verifier) measured a return with 1 / 10 / 100
segments of history at 72,852 / 126,393 / 661,926 gas, and the sealing return (the 64th payment of a segment) at up to 342,766.

## Limits

**Bridge receipt limit.** The public testnet enforces `bridge-receipt-limit-v2` from genesis. A transaction that emits a protected event from a vault or recovery emitter must fit its entire canonical receipt, including extra logs, within 4,083 bytes. The emitter table at `0xff000000000000000000000000000000000000e1` identifies the native emitters and the ERC20 factory. Rule v2 also protects the ERC20 vault and recovery emitters registered by the factory on activation. [Genesis configuration](https://github.com/ristik/bft-core/pull/1459) · [Execution enforcement](https://github.com/ristik/ureth/pull/129)

**Known limitation on unrestricted host chains.** A deposit with a receipt above the verifier's proof limits cannot be recovered offline. For an oversized shared segment seal, the continuation wallet can reconstruct the history from archived segment IDs and authenticate it against a certified vault head. A separate remedy for unrestricted host chains remains open. [bft-core #1355](https://github.com/ristik/bft-core/issues/1355)

**The test vault.** The package deploys two vaults: the test build (K = 4, B = 2), whose manifest the lanes and the walkthrough use, and
the production build (K = 64, B = 16) beside it. A segment seals every K payments, so at K = 4 the lane can rotate segments in a few
returns. Wallets read K from Γ; nothing in a wallet depends on which build it is.

**The operating envelope.** The manifest pins the limits a wallet plans against (`pins`, with their sources under `limits`).
These values describe the earlier lane deployment in the transcript.

| Limit | Value |
|---|---|
| `maxEncodedTxBytes` (L_max), the largest redeem transaction a wallet may build | 512 KiB (524,288 bytes) |
| `userGasLimit`, the gas of one transaction | 60,000,000 |
| `gasReserve`, added to every redeem's gas limit | 500,000 |
| `returnReserveSegments`, the future history the preflight provisions for | 64 segments (256 payments on the package's K = 4 test vault; 4,096 at the production K = 64) |

In that lane, gas binds before bytes: the largest unsplit return that passes the preflight carries about 430 KB of evidence, and L_max binds at
about 310 transfers. The lane manifest's `envelope` gives the estimate on its template: about 270 transfers in 16 certificates for an
unsplit token, and about 230 at one or two split levels when the whole history lies above the splits. For a reference part it also says
how long a burn may wait before its history no longer fits. Consolidating a token before its plan (one or two certificates for the whole
history) saves about 3M gas at 300 transfers against 41 certificates. In the dev-server boundary run on the current estimate
(bft-core#1179, round 2) the preflight admitted 268 transfers in 16 certificate groups and refused 270 on a fresh generation's tree, and
every verdict was confirmed against the chain: each admitted token was burned and paid within `userGasLimit` (49.2M gas used at 268
transfers), and each refused token's state was shown unspent by a verified non-inclusion proof from the aggregator after the refusal.

On chain 435413691, use the public release's 24,000,000 gas limit and 393,216-byte calldata cap. The vault
requires 11 blocks between seals, about 88 s at the configured interval. Use `plan-return` for the current part.

**The boundary drifts, so plan right before you burn.** A return's gas depends on the token's own history and on the aggregator's tree,
which keeps growing: in one live session, fresh probes of the same length carried about 991 more evidence bytes each, and the boundary moved
by about 2 transfers within that session. So:

- run `planReturn` right before `burn` (the reference wallet's `burn` does, and the plug-in repeats the preflight once more before it signs);
- never reuse a limit measured earlier, by you or by anyone else;
- treat the envelope as guidance, not admission.

**The preflight is the safety gate.** It refuses before the burn: a refused return never burns, and the token stays spendable on Unicity.
The lane asserts this on every boundary probe against the chain.

**An oversized ordinary history needs continuation.** Each child carries its parent's history.
A qualified v1.1 release can return that lineage in bounded packets. For an already-signed
ordinary burn, use `redeem --recover` with a fresh payer policy.

**Freshness of the index.** The burn index comes from the newest seal receipt the provider serves, and the endpoint estimate from its
`state()` view. A provider that hides newer seals can't push the index into the future; it can only anchor it lower, which means more history
to prove. `planReturn` warns when the newest receipt is older than `maxSealAgeBlocks` (7,200 by default, about 16 hours at an 8 s interval). Neither check guarantees redemption
against an indefinitely stale view or arbitrary later traffic.

**The recipient.** The burn signs one EVM address, and only that address is paid. Use an address you control that accepts plain value
transfers. A contract recipient gets a warning: if it ever refuses the payment, the burn is stuck.

**A reused deposit secret** (two devices restored from one backup, or a faulty wallet) gives two deposits with one `rho`. Each is its own
root token: `recoverDeposits` journals both, and `mintExtraDeposit` mints the second.

**Unlock recovery IDs.** Every unlock in a returnable token's lineage must use recovery ID 0 or 1. The plug-in's own signatures always do.

**Mint admission.** The current trust model assumes trusted aggregators and wallets that keep their secrets private. Under those assumptions,
#1039 was closed as impractical. The certified-origin design in #1257 would remove the mint transaction and strengthen the model with a future
token-format change. [bft-core #1039](https://github.com/ristik/bft-core/issues/1039) · [bft-core #1257](https://github.com/ristik/bft-core/issues/1257)

**Test value only.** Use the bridge with test value until the real-value gates in section 3 of the launch tracker pass. [bft-core #1256 §3](https://github.com/ristik/bft-core/issues/1256#3-bridge-before-real-value)

## RPC requirements

Use the operator’s paired RPC for canonical-child selection when minting or receiving. This is the same operator trust as the former origin feed. The wallet checks that the child commits to the receipt UC’s origin and verifies the receipt trie, UC and lineage independently of the operator’s claim. An operator that lies about the canonical child can make a frozen-parent Mint fail later historical verification. The account, amount and payout still depend on verified evidence. Other evidence readers may supply the independently verifiable components in section 12.7.

| Need | Method |
|---|---|
| The certificate of block N, including the receive check | `eth_getBlockByNumber(N+1, false)`, then `unicity_getSealCompanionV1(hash(N+1))`: `{"status":"found"}`, witness 0 |
| The header of block N | `eth_getBlockByHash(hash, false)` |
| The receipt-trie path | `eth_getTransactionReceipt`, `eth_getBlockReceipts(hash)` |
| Segment logs, the newest seal, `Paid(eta)` | `eth_getLogs` with exactly one address and explicit windows of at most 10,000 blocks |
| Vault views | `eth_call` of `config()`, `state()`, `domain()` |
| Simulation and submission | `eth_call`, `eth_estimateGas`, `eth_sendRawTransaction` |
| The place of a block in the chain's history, for receipts with an old certificate | `unicity_getBlockHistoryProofV1(number)`, and `eth_getProof` of the seal registry's record |
| Retention | `unicity_sealCompanionHorizonV1` answers `null`: nothing is pruned |
| Trust-base history | `GET /api/v1/trustbases` on the same host (the SDK's trust-base path) |

What the package's public gateway enforces, and what the plug-in does about it:

- Bodies are at most 16 KiB, except `eth_call`, `eth_estimateGas` and `eth_sendRawTransaction`, which take up to 4.5 MiB (room for a
  512 KiB transaction hex-encoded). A body declared larger is refused with HTTP 400 and the connection is closed, unread. At most two large
  bodies are read at once (503 "busy": retry).
- `HttpJsonRpc` allows four read requests in flight per transport. It retries allow-listed reads on HTTP 429 and 503 with jittered
  backoff, up to two retries and five seconds of total wait by default. A `Retry-After` header (delta-seconds or HTTP date) sets the
  delay when it fits the remaining budget. A browser reading a cross-origin RPC needs that header exposed by CORS. The reference
  CLI can continue waiting for a known read within its outer retry budget. HTTP errors carry the gateway's JSON envelope message
  when present.
- One answer is at most 8 MiB (HTTP 413 above it). The plug-in halves a log window for an answer-size, result-count or explicit
  block-range limit. It handles throttling by backing off on the original window.
- The plug-in uses a 1 gwei priority fee fallback only for a successful HTTP response with JSON-RPC `-32601` from
  `eth_maxPriorityFeePerGas`. Transport failures and other RPC errors surface to the caller.
- `eth_sendRawTransaction` is relayed to every validator. HTTP 502, 503, 504, a timeout, or a reply without the expected hash can leave
  the transaction in flight. The wallet reconciles the receipt by its local hash and checks `Paid(eta)` for redemption. When the
  journal offers a pending send again, it uses the same signed bytes.
- Retention: the nodes behind the gateway are proof sources, so companions, receipts and logs are served for the life of the deployment.
  Deposit evidence can be fetched at any time after the deposit's child block exists, and segment logs from the deployment block on. The
  wallet still builds `J` right away and keeps it with the token, so minting never depends on a provider.

Another node meets the contract if it serves these methods with the same answers: an execution client of the deployment's chain that
serves the `unicity_` methods (ureth) and runs as a proof source, its default.
