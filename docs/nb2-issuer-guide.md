# Bridge an issuer’s ERC20 on the public testnet

The wallet accepts `FixedSupplyToken` and `CappedMintToken` from the published [template artifact](../protocol/issuer/templates-v1.json). Both use 18 decimals. The capped template fixes a cap and one mint authority at creation. Inspect a token to see its cap, minter and vault liability limit. ERC20 CLI amounts are integers in base units.

## Set up the wallet

For regen12, use Bash, Node.js 22 or later, Git, curl, jq and shasum. Confirm the network identity, wallet revision and
issuer profile digest against the [published pins](https://github.com/ristik/unicity-pos-demo#public-testnet).
The example uses `https://pos.staging.unicity.network/rpc/1451541132` and the default `/aggregator` on the same origin.
It checks the network API and the [wallet index](https://pos.staging.unicity.network/release/wallet/index.json) before setup.
Stop if either check fails. Use new wallet directories and disposable test keys for this generation.
For a different deployment, use its operator’s pins and add `--aggregator URL` to `net` if the aggregator uses a different address.

Use [`issuer-network.json`](https://pos.staging.unicity.network/release/issuer-network.json) for the commands below.
The optional [`issuer-network-batches.json`](https://pos.staging.unicity.network/release/issuer-network-batches.json) profile has SHA-256
`4f6c127eaa0ca5ba5f218d95ae683b28916b7b9efe47a0914fc2e179becc2dd5`.
Keep the original file and digest with each wallet and return backup. Keep [`nb2-release.json`](nb2-wallet-guide.md#connect-the-cli-to-the-public-testnet) beside the profile.
The current reference wallet uses its two native addresses to reconstruct the genesis table with the profile’s factory.
The wallet verifies the table against certified state before activation or import. Keep the saved `bridge-evidence-*.json`
with the wallet so a return can reopen without repeating those network reads.

**Upgrading an existing issuer wallet.** Without the native file you can still finish a return using your pinned
issuer profile or reconcile a deposit already sent. Accepting payments requires verified table evidence.
To enable new deposits, set `RELEASE_URL` to the operator’s release directory for the same generation,
then run this command in the directory containing the profile and reopen the wallet.

```bash
curl -fsS "$RELEASE_URL/nb2-release.json" -o nb2-release.json
```

For a fresh installation use the following steps.

```bash
set -euo pipefail
SITE=https://pos.staging.unicity.network
CHAIN_ID=1451541132
GENESIS=0x750fe4c6e92e067101d428d1a753b9bf027e76dd78c556d7b3052f85e49bba4b
TRUST_PIN=0xeccee8b870b02a78a8fb24f4e71e51a74b95cb6e55e51a39e086577485fd6d69
WALLET_REV=72fda6d09f9b0ce74f44a1711f7091393e68c675
RELEASE_URL="$SITE/release/"
ISSUER_NETWORK_SHA256=782a20fe52399e848724960b4c19ebe9a255035f8c679c6f72d622b83128591c

NETWORK=$(curl -fsS "$SITE/api/network")
RPC=$(jq -er --argjson chain "$CHAIN_ID" --arg genesis "$GENESIS" --arg expected "$SITE/rpc/$CHAIN_ID" '
  select(.chain_id == $chain and .genesis_hash == $genesis) | .rpc_url | select(. == $expected)
' <<<"$NETWORK")
curl -fsS "$SITE/release/wallet/index.json" | jq -e --arg rev "$WALLET_REV" \
  '.revision == $rev' >/dev/null

git clone https://github.com/ristik/native-bridge-plugins.git issuer-cli
cd issuer-cli
git checkout --detach "$WALLET_REV"
npm ci
mkdir -p issuer-release
for f in issuer-network.json nb2-release.json b1-profile.json trust-base.bundle.cbor trust-base.genesis.entryid \
  erc20-vault.initcode erc20-recovery.initcode; do
  curl -fsS "${RELEASE_URL%/}/$f" -o "issuer-release/$f"
done
printf '%s  issuer-release/issuer-network.json\n' "$ISSUER_NETWORK_SHA256" | shasum -a 256 -c -
DOWNLOADED_PIN=$(cat issuer-release/trust-base.genesis.entryid)
test "0x${DOWNLOADED_PIN#0x}" = "$TRUST_PIN"
jq -e --arg chain "$CHAIN_ID" --arg genesis "$GENESIS" --arg pin "$TRUST_PIN" '
  .chainId == $chain and .executionGenesis == $genesis and
  .rootGenesis == $pin and .realValueAuthorized == false
' issuer-release/issuer-network.json >/dev/null
wallet=(node --import tsx wallet/nb2-wallet.ts)
net=(--network ./issuer-release/issuer-network.json --network-sha256 "$ISSUER_NETWORK_SHA256" --rpc "$RPC")
```

## Deploy, activate, and publish

Fund a testnet EVM account with test UCT from the [faucet](https://pos.staging.unicity.network/faucet/) or from another
funded account on the same chain. With the defaults, 0.1 test UCT covers the combined fee ceilings of deployment and activation.
Enter the funded account’s test key locally. Use `--signer-env NAME` on either signing command if you keep it in another environment variable.

Set `ISSUER_HOLDER` to the EVM address that should receive the initial supply. It can be the funded issuer’s address. The example creates 1,000 whole tokens because one token is `1000000000000000000` base units. Names are 1–64 UTF-8 bytes and symbols are 1–16 UTF-8 bytes.

```bash
read -rsp 'Funded issuer EVM private key (32 bytes in hex): ' ISSUER_KEY; printf '\n'
export ISSUER_KEY
"${wallet[@]}" issuer-deploy "${net[@]}" \
  --template FixedSupplyToken --name 'Example Token' --symbol EXM \
  --holder "$ISSUER_HOLDER" --supply 1000000000000000000000
```

To deploy `CappedMintToken`, use that template name and pass `--cap` in base units and `--minter` with the fixed mint authority’s EVM address. The cap must cover the initial supply. Both signing commands wait up to one minute for finality. If a transaction is still pending, keep the printed details and continue with the next command once it finalizes.

On HTTP 429 or 503, the issuer checks the receipt and retries the same signed transaction after the gateway’s requested delay if no receipt is available. The retry window lasts up to two minutes. If it expires, check the printed transaction hash before starting another transaction.

Copy the printed `--token` address into `TOKEN` and the `--creation-tx` hash into `CREATION_TX`. Activation verifies the certified creation, loads both activation files from the release directory, and checks them against the network profile and the certified factory’s configured hashes.
If the creation has finalized and its certificate is still pending, the CLI waits up to one minute for an authenticated head covering it before signing activation.

```bash
"${wallet[@]}" issuer-activate "${net[@]}" --token "$TOKEN" --creation-tx "$CREATION_TX"
```

After activation finalizes, export the token’s public details. Export, import, and inspection wait up to one minute for an authenticated head covering the activation and verify its original certificate.

```bash
"${wallet[@]}" issuer-export "${net[@]}" --token "$TOKEN" --creation-tx "$CREATION_TX" > issuer-token.json
```

Publish `issuer-token.json` together with the operator’s release location. Holders identify the token by its chain ID, execution genesis, and token address. The export includes the original creation and activation hashes, which holders can supply as `--creation-tx` and `--activation-tx` when using an archive gateway. The wallet verifies the same certified data whether it finds the transactions by address or receives the hashes as hints.

Deploy and activate each default to a fee cap of `5000000000` wei/gas (5 gwei), a tip cap of `2000000000` wei/gas (2 gwei), and a maximum total fee of `50000000000000000` wei (0.05 test UCT) per transaction. The wallet prints the RPC-derived bid and maximum total before signing. If network fees exceed a cap, wait for fees to fall or override the relevant ceiling in wei with `--max-fee-per-gas`, `--max-priority-fee-per-gas`, or `--max-total-fee`.

## Import, deposit and return

```bash
"${wallet[@]}" issuer-inspect "${net[@]}" --token "$TOKEN"
"${wallet[@]}" --wallet ./holder issuer-import "${net[@]}" --token "$TOKEN"
```

Import refuses a template without measured recovery limits on that network. Token symbols are display labels. Use separate wallet directories for different token addresses, including tokens with the same symbol.

`tokens`, `receive`, `transfer` and `split` report the issuer token’s recovery capacity under the pinned network profile. A return reserves one operation for the original mint and one for the burn. Each transfer uses one operation, and each split along that part’s history uses two. Both the operation count and the measured proof widths affect the available capacity. The wallet checks the whole route and the payer’s current funding before burning.

If the next transfer or split would put a part outside the measured return class, the wallet stops before signing. An incoming holding already outside that class requires explicit acceptance. Use `--allow-unreturnable` with `receive`, `transfer`, or `split` only when you intend to keep using the result on Unicity. The wallet verifies the token in either case. Existing holdings stay in the wallet and show their return status in `tokens`.

Copy the `payer` EVM address printed by `issuer-import`. Use the [testnet faucet](https://pos.staging.unicity.network/faucet/)
or a native UCT transfer from a funded EVM account on this chain to give the payer test UCT for approval, deposit and return fees.
From the issuer’s initial holder or another funded token holder, send an ordinary ERC20 transfer of the imported token to the same payer
address. Use the published token contract address in your EVM wallet. For this example send at least one whole token.
Wait for both transfers to finalize before depositing. The exact-credit deposit uses the same amount in both arguments.

```bash
"${wallet[@]}" --wallet ./holder deposit coin 1000000000000000000 --min-credit 1000000000000000000
"${wallet[@]}" --wallet ./holder mint coin
"${wallet[@]}" --wallet ./holder plan-return coin --recipient "$RECIPIENT" --return-policy "$PAYER_POLICY"
"${wallet[@]}" --wallet ./holder burn coin --recipient "$RECIPIENT" --return-policy "$PAYER_POLICY" --backup "$RETURN_BACKUP"
"${wallet[@]}" --wallet ./holder redeem coin --recover --return-policy "$PAYER_POLICY"
```

Prepare the fee and nonce caps as described in the [wallet guide](nb2-wallet-guide.md). Review the priced calls and fee reserve before accepting the burn. An issuer profile with one ordinary attempt prices the current sealed history against its measured range. The wallet also reserves the full recovery schedule. If the packet grows beyond its quote before signing, the wallet continues with the same burn through recovery. Profiles with zero ordinary attempts use recovery directly.

The payer signs one Run transaction per history operation, plus any Advances and settlement. A return near the 604-operation limit takes about 600 signatures. Keep about 0.0015 test UCT available for the return after one transfer on the test network. Use `plan-return` for the actual reserve, which depends on the fee cap, the history and the seals already owed.

After a restart, reopen the same wallet directory and run `status`, then repeat `redeem coin --recover --return-policy "$PAYER_POLICY"`. Keep the wallet journal, private backup and original operator profile. A fresh burn requires the profile’s planner identifier to match the SDK. It can still recover a return signed under the original profile. On a replacement journal, use the private return backup, the locally derived `issuer-deployment.json`, the original pinned network profile and the authorized payer. Use the restored-fee consent procedure in the [wallet guide](nb2-wallet-guide.md) when earlier payer attempts are missing.

```bash
"${wallet[@]}" --wallet ./relayer resume "$RETURN_BACKUP" "${net[@]}" \
  --release ./holder/issuer-deployment.json --payer-env RELAYER_KEY --recover --return-policy "$PAYER_POLICY"
```

## Network profile for operators

Publish the reviewed issuer profile as `issuer-network.json` in the deployment’s public wallet directory. The VR release exporter includes that profile and both activation files with the block profile and trust-base files. Announce the profile SHA-256, release and RPC URLs, and compatible wallet version through the operator’s trusted channel.

Use `schema: "unicity-nb2-issuer-network-v1"` and `realValueAuthorized: false`. Pin `receiptRule` to `0x2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94`. Use the verified rule-v2 deployment for `chainId`, `executionGenesis`, `rootGenesis`, `semanticProfileHash`, `factory`, `factoryRuntimeHash`, `factoryBlock`, `vaultInitcodeHash`, `recoveryInitcodeHash`, `emitterDigest` and `sealSpacingBlocks`. Encode `chainId` and `factoryBlock` as decimal strings and binary fields as lowercase `0x` hex. Set `planner` to the identifier in the SDK used to measure the rows. Set `blockProfileSha256` to the lowercase SHA-256 of the original `b1-profile.json`. Set `ingress` with the generation’s `gas`, `calldataBytes`, `signedBytes`, `peerSignedBytes` and `frameBytes` limits.

Map each measured template name to its B1 `bounds`, `ranges` and `payoutLogs` in `measurements`. Each recovery row carries `minReceiptBytes`, `max`, `execution`, `maxGas` and `maxSignedBytes`. Encode the two gas fields as decimal strings. The supported templates each emit a single token Transfer on payout. Measure the recovery route and the receipt envelope for each template on this generation before adding its entry. Distribute the profile digest through the network operator’s trusted channel.
