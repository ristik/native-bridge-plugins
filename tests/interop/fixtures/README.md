# ERC20 B1 publisher fixture

`erc20-b1-publisher.json` started as the output of bft-core's
`deploy/testnet/bridge/nb2/publish_admission.py` at commit
`3f63b716197e1642e4242f3eadf3d0b8d5bba77f`. Its fee and peak-window envelopes
were later replaced by hand with one `admissionEnvelope`
(`unicity-nb2-admission-v2`), and `admissionBoundsSha256` was recomputed. Regenerate
it once bft-core publishes that schema. The inputs use the protected WUCT
smoke deployment as a template. The build indices and Gamma pins were derived
for a synthetic deployment adopting the holder commitment. Gas bounds, call
counts and supporting evidence inputs are test values. The Advance and settlement
calldata caps fit a 26,489-byte predecessor and reject a 65,536-byte predecessor.

The test checks the exact fixture bytes during staging, then enables funding
with a detached review signed by a test-only key.
