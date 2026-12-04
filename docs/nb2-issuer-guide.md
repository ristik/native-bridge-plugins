# Bridge an issuer’s ERC20 on a private testnet

The wallet accepts `FixedSupplyToken` and `CappedMintToken` from the published [template artifact](../protocol/issuer/templates-v1.json). Both use 18 decimals. The capped template fixes a cap and one mint authority at creation. Inspect a token to see its cap, minter and vault liability limit. ERC20 CLI amounts are integers in base units.

## Set up the wallet

Use the operator’s wallet version with issuer support, Node.js 22 or later, and `npm ci` in the wallet checkout. Ask the testnet operator for the public release URL, the SHA-256 of `issuer-network.json`, and the RPC gateway URL. Use the operator’s authenticated announcement for the digest. The public gateway serves the certified receipts, raw transactions, historical logs, and state proofs the wallet needs.

Run the examples below from the wallet checkout in Bash. Set `RELEASE_URL` to the operator’s release directory URL, `ISSUER_NETWORK_SHA256` to the announced 64 hex digits, and `RPC` to the operator’s JSON-RPC endpoint. If the aggregator has a separate URL, add `--aggregator URL` to `net`. Otherwise the wallet uses `/aggregator` on the RPC origin.

```bash
set -euo pipefail
mkdir -p ./issuer-release
for f in issuer-network.json b1-profile.json trust-base.bundle.cbor trust-base.genesis.entryid \
  erc20-vault.initcode erc20-recovery.initcode; do
  curl -fsS "${RELEASE_URL%/}/$f" -o "./issuer-release/$f"
done
read -rsp 'Funded issuer EVM private key (32 bytes in hex): ' ISSUER_KEY; printf '\n'
export ISSUER_KEY
wallet=(node --import tsx wallet/nb2-wallet.ts)
net=(--network ./issuer-release/issuer-network.json --network-sha256 "$ISSUER_NETWORK_SHA256" --rpc "$RPC")
```

Use a testnet account with test UCT on this EVM network. With the defaults, 0.1 test UCT covers the combined fee ceilings of deployment and activation. Use `--signer-env NAME` on either signing command if you keep the key in another environment variable.

## Deploy, activate, and publish

Set `ISSUER_HOLDER` to the EVM address that should receive the initial supply. It can be the funded issuer’s address. The example creates 1,000 whole tokens because one token is `1000000000000000000` base units. Names are 1–64 UTF-8 bytes and symbols are 1–16 UTF-8 bytes.

```bash
"${wallet[@]}" issuer-deploy "${net[@]}" \
  --template FixedSupplyToken --name 'Example Token' --symbol EXM \
  --holder "$ISSUER_HOLDER" --supply 1000000000000000000000
```

To deploy `CappedMintToken`, use that template name and pass `--cap` in base units and `--minter` with the fixed mint authority’s EVM address. The cap must cover the initial supply. Both signing commands wait up to one minute for finality. If a transaction is still pending, keep the printed details and continue with the next command once it finalizes.

Copy the printed `--token` address into `TOKEN` and the `--creation-tx` hash into `CREATION_TX`. Activation verifies the certified creation, loads both activation files from the release directory, and checks them against the network profile and the certified factory’s configured hashes.

```bash
"${wallet[@]}" issuer-activate "${net[@]}" --token "$TOKEN" --creation-tx "$CREATION_TX"
```

After activation finalizes, export the token’s public details. The wallet verifies the original activation certificate.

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

Fund the printed payer address with the issuer token and enough test UCT for fees. The exact-credit deposit uses the same amount in both arguments.

```bash
"${wallet[@]}" --wallet ./holder deposit coin 1000000000000000000 --min-credit 1000000000000000000
"${wallet[@]}" --wallet ./holder mint coin
"${wallet[@]}" --wallet ./holder plan-return coin --recipient "$RECIPIENT" --return-policy "$PAYER_POLICY"
"${wallet[@]}" --wallet ./holder burn coin --recipient "$RECIPIENT" --return-policy "$PAYER_POLICY" --backup "$RETURN_BACKUP"
"${wallet[@]}" --wallet ./holder redeem coin --recover --return-policy "$PAYER_POLICY"
```

Prepare the fee and nonce caps as described in the [wallet guide](nb2-wallet-guide.md). Review the priced calls and fee reserve before accepting the burn. The issuer profile admits recovery settlement with zero ordinary attempts.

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
