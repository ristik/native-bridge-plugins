# ERC20 B1 publisher fixture

`erc20-b1-publisher.json` is the output of bft-core's
`deploy/testnet/bridge/nb2/publish_admission.py` at commit
`7228e45e2` (ristik/bft-core#1453), from its candidate and qualification
commands. Its SHA-256 is
`c1a766322dc008e235734eb25cfb8ddc712e9ab2f2bf57cf0badb05b03914106`. The inputs
start from the synthetic WUCT deployment in this fixture at commit `f6e81bb`.
The build indices, Gamma pins and activation evidence were derived again with
the v1.2 holder terms. Both funding flags are false. Gas bounds, call
counts and supporting evidence inputs are test values. The Advance and settlement
calldata caps fit a 26,489-byte predecessor and reject a 65,536-byte predecessor.

The test checks the exact fixture bytes during staging, then enables funding
with a detached review signed by a test-only key.
