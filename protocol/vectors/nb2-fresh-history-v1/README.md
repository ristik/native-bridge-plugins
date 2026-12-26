# Fresh seals and block-hash history: vectors

The formats are in [the specification](../../docs/design/nb2-fresh-seals-block-history.md). `MANIFEST` lists the SHA-256 of every other file here.

| File | Content |
|---|---|
| `flag.json` | `CERT_BATCH_V2` requests with the fresh flag, most with an unflagged twin of the same charge. The layout is that of `b1-vectors-anyage.json` and three more fields: `loadedEpochs` (the only epochs whose entry words the call reads), `sameGasAs` and `supersedes`. |
| `tree.json` | The registry's block-hash tree: storage keys, whole chains from block 1 with every history word after each `open`, the state at sizes 2^k−1, 2^k and 2^k+1, appends and their reverts on a given state, `blockInHistory` and `historyOf` calls with calldata and output. |
| `open.json` | Golden calldata of the full `open`: a genesis state and the calls of six blocks, with one block that installs one epoch and one that installs two, and the client's check of the count. |
| `lineage.json` | Bridge evidence of protocol 11 for the ordinary verifier, and the same lineage as one `run` packet: each seal of a lineage made old in turn, and the deposit receipt by certificate and by path, native and ERC20. |
| `recovery.json` | Sessions of `run` across epoch switches, single `run` calls (opcodes against the root allocation, missing pages, predecessor receipts, the largest root operation), `advanceGaps`, and `redeemRecovered` with the vault's state before and after. |
| `wallet.json` | Section 5: epoch records proven from EVM state, tokens received, what a wallet does with a return around a switch, and replaced proofs in partitions of one, eight and nine shards. |
| `trust-bases.json` | The signed trust-base history behind the registries of the three files above, one release bundle a tip. A wallet verifies the certificates of a case against the bundle of its tip. |
| `transcripts/` | The cases of the [v1.1 transcripts](../nb2-continuation-v1.1/transcripts) once more, with version 0x0102 and in the same layout: long lineages, split siblings, shared claims, the refusals, gap runs and settlements. Every receipt is by certificate and every seal of the two newest epochs. |

Hex has no `0x` prefix. Words are 32-byte storage words at the registry's address, and a word that isn't listed is zero.

In the three bridge files a case names a context (the configuration and the recovery deployment), a tip and a history. Its registry holds the words of `registries` for that tip, and from the history the records of the epochs up to that tip. `refusal` is the contract's error; `reason` tells the reader what is wrong and isn't something the contract reports. The configuration encoding, the token rules and the event names are those of the [v1.1 vectors](../nb2-continuation-v1.1).

**One earlier vector changes.** `enc.header.flags` in `b1-vectors-anyage.json` sends flags 1 on a good request and expects a malformed-input failure. With the flag the same request is valid; `flag.supersedes.enc-header-flags` has the new result. Every other earlier vector keeps its result.

## Reproduce

The generators don't call the verifiers they are checked against. `reference/sealregistry/b1gen` takes the tree's values from the whole tree over all leaves and not from the append loop. The bridge files (`reference/nativebridge/fresh_*_test.go`) take verdicts, events and states from the signed recipe through the lineage model in `flat_expect_test.go`, and the witnesses from the `b1gen` tree; which cases are refused, and why, is written down with each case. `transcripts/` comes from the generators of the v1.1 transcripts, with only the version changed. They use the reference's encoders to build tokens and packets. This command writes everything again in memory, compares it byte for byte with the files here, and runs the vectors through the Go reference:

```sh
go test -count=1 -p 1 ./reference/sealregistry ./reference/nativebridge -run '^TestFreshHistory'
```

`-update` rewrites the files and `MANIFEST`.
