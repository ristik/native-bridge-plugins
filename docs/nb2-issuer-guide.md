# Bridge an issuer’s ERC20 on a private testnet

The wallet accepts `FixedSupplyToken` and `CappedMintToken` from the published [template artifact](../protocol/issuer/templates-v1.json). Both use 18 decimals. The capped template fixes a cap and one mint authority at creation. Inspect a token to see its cap, minter and vault liability limit. ERC20 CLI amounts are integers in base units.

Get the issuer network profile and its SHA-256 from the testnet operator. Keep the profile next to the operator’s `trust-base.bundle.cbor`, `trust-base.genesis.entryid` and `b1-profile.json`. Use a gateway that serves certified receipts, raw transactions by block and index, historical logs, and state proofs. The issuer may publish the two transaction hashes as lookup hints. The wallet verifies those transactions the same way it verifies ones it finds by address.

## Deploy and activate

From the wallet checkout, put the issuer’s EVM key in an environment variable, here `ISSUER_KEY`. Fund the issuer with test UCT for gas. Set these shell variables from the operator’s package.

```bash
wallet=(node --import tsx wallet/nb2-wallet.ts)
net=(--network "$ISSUER_NETWORK" --network-sha256 "$ISSUER_NETWORK_SHA256" --rpc "$RPC")
fees=(--max-fee-per-gas "$FEE_CAP_WEI" --max-priority-fee-per-gas "$TIP_CAP_WEI" --max-total-fee "$TOTAL_FEE_CAP_WEI")
"${wallet[@]}" issuer-deploy "${net[@]}" "${fees[@]}" --signer-env ISSUER_KEY \
  --template FixedSupplyToken --name 'Example Token' --symbol EXM \
  --holder "$ISSUER_HOLDER" --supply 1000000000000000000000
```

Set the three fee ceilings in wei. Before signing, the wallet prints the proposed fee, tip and maximum total and refuses a bid that exceeds any ceiling.

For `CappedMintToken`, also pass `--cap` in base units and `--minter` with the fixed mint authority’s address. Save the printed creation hash and token address. After certification, activate with the raw hex vault and recovery initcodes supplied by the operator.

```bash
"${wallet[@]}" issuer-activate "${net[@]}" "${fees[@]}" --signer-env ISSUER_KEY --token "$TOKEN" \
  --creation-tx "$CREATION_TX" --vault-initcode "$VAULT_INITCODE" --recovery-initcode "$RECOVERY_INITCODE"
"${wallet[@]}" issuer-export "${net[@]}" --token "$TOKEN" --creation-tx "$CREATION_TX" > issuer-token.json
```

Run export after the activation is certified. Publish the chain ID, execution genesis and token address. The export also contains the original creation and activation hashes, the predicted vault and recovery pair, and authenticated token details. A holder can give those hashes as `--creation-tx` and `--activation-tx` to an archive gateway.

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

After a restart, reopen the same wallet directory and run `status`, then repeat `redeem coin --recover --return-policy "$PAYER_POLICY"`. Keep the wallet journal, private backup and original operator profile. A fresh burn requires the profile’s planner identifier to match the SDK. It can still recover a return signed under the original profile. On a replacement journal, use the private return backup, the locally derived `issuer-deployment.json`, the original pinned network profile and the authorized payer. Use the restored-fee consent procedure in the [wallet guide](nb2-wallet-guide.md) when earlier payer attempts are missing.

```bash
"${wallet[@]}" --wallet ./relayer resume "$RETURN_BACKUP" "${net[@]}" \
  --release ./holder/issuer-deployment.json --payer-env RELAYER_KEY --recover --return-policy "$PAYER_POLICY"
```

## Network profile for operators

Use `schema: "unicity-nb2-issuer-network-v1"` and `realValueAuthorized: false`. Pin `receiptRule` to `0x2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94`. Use the verified rule-v2 deployment for `chainId`, `executionGenesis`, `rootGenesis`, `semanticProfileHash`, `factory`, `factoryRuntimeHash`, `factoryBlock`, `vaultInitcodeHash`, `recoveryInitcodeHash`, `emitterDigest` and `sealSpacingBlocks`. Encode `chainId` and `factoryBlock` as decimal strings and binary fields as lowercase `0x` hex. Set `planner` to the identifier in the SDK used to measure the rows. Set `blockProfileSha256` to the lowercase SHA-256 of the original `b1-profile.json`. Set `ingress` with the generation’s `gas`, `calldataBytes`, `signedBytes`, `peerSignedBytes` and `frameBytes` limits.

Map each measured template name to its B1 `bounds`, `ranges` and `payoutLogs` in `measurements`. Each recovery row carries `minReceiptBytes`, `max`, `execution`, `maxGas` and `maxSignedBytes`. Encode the two gas fields as decimal strings. The supported templates each emit a single token Transfer on payout. Measure the recovery route and the receipt envelope for each template on this generation before adding its entry. Distribute the profile digest through the network operator’s trusted channel.
