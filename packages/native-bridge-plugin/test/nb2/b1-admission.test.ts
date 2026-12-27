import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { eq, toHex } from '../../src/bytes.js';
import {
  B1_ADMISSION_SCHEMA, b1Advances, b1CalibrationDigest, b1PayerRenewalId, b1PayoutBid, B1_RECEIPT_BYTES, checkB1Lineage, checkB1Market, forwardReserve, formatUctFee, returnFeeText,
  DEADLINE_TERMS_SPECIFICATION, HOLDER_TERMS_SPECIFICATION, requireB1Envelope, requirePayerBudget, wholePathPrice, type AdmissionBinding, type AdmissionBounds, type AdmissionEnvelope,
} from '../../src/nb2/admission.js';
import { addressWord, redeemCalldataLength } from '../../src/nb2/abi.js';
import { burnPairBound, NativeBridgeV2, type ReturnAdmission } from '../../src/nb2/bridge.js';
import { ascii, u256 } from '../../src/nb2/cbor.js';
import { configIdentities, MAX_SEGMENT, PRODUCTION_PARAMS, QMAX_LIMIT } from '../../src/nb2/config.js';
import { TOPIC } from '../../src/nb2/deposit.js';
import { Journal, MemoryJournalStore, unhex, type ReturnRecord } from '../../src/nb2/journal.js';
import { fail } from '../../src/nb2/errors.js';
import { signTx } from '../../src/nb2/evm.js';
import { encodeHeader, type Header } from '../../src/nb2/header.js';
import { HE } from '../../src/nb2/crypto.js';
import { recoveryGeneration } from '../../src/nb2/recovery.js';
import { quoteB1Recovery, quoteRecovery, type RecoveryCalibrationRange, type RecoveryLimits } from '../../src/nb2/recovery-cost.js';
import { GapTree, gapProofLen, nextHead, segmentSealedData } from '../../src/nb2/segment.js';
import { decodeToken, encodeToken, MAX_MINT_PROOF } from '../../src/nb2/token.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { encodeReturnData } from '../../src/nb2/verify.js';
import { FakeAggregator, FakeChain, evmAccount, key, makeConfig, makeRoot } from './world.js';
import { worldOf } from './snapshot.js';

const hex = (b: Uint8Array) => '0x' + toHex(b);
const digest = hex(new Uint8Array(32).fill(7));
const generationProfile = readFileSync(new URL('../../../../tests/nb2-journal/b1-profile.json', import.meta.url));
const release: AdmissionBounds = {
  evidenceSha256: digest, assetClass: 'native-eoa', ordinaryAttempts: 0, maxRunCalls: 32, advanceBatch: 3, reserveSegments: 2,
  settlementRetries: 1, maxCalls: 200, maxReplacementsPerNonce: 1,
};
const bounds = { signedBytes: 524_288, calldataBytes: 393_216, gas: 24_000_000n, chainId: 3n, maxNonce: 1000n,
  maxFeePerGas: 100n, maxPriorityFeePerGas: 2n, maxTransactionFee: 10n ** 18n, balance: 10n ** 24n, feeBudget: 10n ** 24n };
const refusal = { rule: 'CapacityPreflight' };

test('the immediate return comes before the maximum reserve, in UCT', () => {
  const text = returnFeeText({ calls: 1n, gas: 5_196_642n, fee: 5_196_642n * 1_000_000_000n },
    { calls: 91n, fee: 631_267_988_000_000_000n }, 4_000_000_000n);
  const [expected, reserve] = text.split('\n');
  assert.equal(expected, 'Expect 1 transaction using up to 5,196,642 gas. At current fees, that costs about 0.00519665 UCT.');
  assert.equal(reserve, 'Keep 0.631268 UCT available for up to 91 transactions. Your fee cap is 0.004 UCT per million gas.');
  assert.match(text, /64th payment.*Higher market fees/);
  assert.match(text, /vault for this return until it is paid. There is no deadline/);
  assert.doesNotMatch(text, /wei/);
  assert.equal(formatUctFee(1n), '0.000000000000000001 UCT');
  assert.equal(formatUctFee(999_999_999_999_999_999n), '1 UCT');
});

test('a payout bid covers two doublings of the certified base fee within the payer caps', () => {
  const caps = { maxFeePerGas: 100n, maxPriorityFeePerGas: 5n };
  assert.deepEqual(b1PayoutBid(caps, 2, { baseFee: 10n, priority: 0n }), { maxFeePerGas: 21n, maxPriorityFeePerGas: 1n });
  // Near the cap, the bid is the cap as long as it can pay for the next block.
  assert.deepEqual(b1PayoutBid(caps, 2, { baseFee: 98n, priority: 2n }), { maxFeePerGas: 100n, maxPriorityFeePerGas: 2n });
  for (const live of [{ baseFee: 99n, priority: 2n }, { baseFee: 1n, priority: 6n }]) {
    assert.throws(() => b1PayoutBid(caps, 2, live), { rule: 'CapacityPreflight', message: /Wait for fees to fall or raise the caps/ });
  }
  assert.throws(() => b1PayoutBid({ maxFeePerGas: 4_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n }, 0,
    { baseFee: 4_000_000_000n, priority: 1_000_000_000n }), {
    message: /base fee is 0\.004 UCT and the tip is 0\.001 UCT\. Your caps are 0\.004 UCT total and 0\.002 UCT for the tip\. Wait for fees to fall or raise the caps/,
  });
  const first = { maxFeePerGas: 21n, maxPriorityFeePerGas: 1n };
  const second = b1PayoutBid(caps, 2, { baseFee: 1n, priority: 0n }, [first]);
  assert.deepEqual(second, { maxFeePerGas: 24n, maxPriorityFeePerGas: 2n });
  assert.deepEqual(b1PayoutBid(caps, 2, { baseFee: 1n, priority: 0n }, [second, first]), { maxFeePerGas: 27n, maxPriorityFeePerGas: 3n });
  assert.throws(() => b1PayoutBid(caps, 1, { baseFee: 1n, priority: 0n }, [second, first]), /replacement count exceeds/);
  assert.throws(() => b1PayoutBid({ ...caps, maxFeePerGas: 23n }, 2, { baseFee: 1n, priority: 0n }, [first]), /Wait for fees/);
  assert.doesNotThrow(() => checkB1Market(first, caps, { baseFee: 20n, priority: 1n }));
  assert.throws(() => checkB1Market(first, caps, { baseFee: 21n, priority: 1n }), /Wait for fees/);
});

function row(entry: RecoveryCalibrationRange['max']['entry'], operations: number, gaps: number): RecoveryCalibrationRange {
  return { minReceiptBytes: 0, max: { entry, operations, gaps, receiptBytes: B1_RECEIPT_BYTES, calldataBytes: 393_216,
    pages: 32, openingBytes: 393_216 }, execution: 1_000_000n, maxGas: 24_000_000n, maxSignedBytes: 524_288 };
}
const rows = [row('run', 1, 0), row('run', 2, 0), ...[1, 2, 3].map((n) => row('advanceGaps', 0, n)), ...[0, 1, 2].map((n) => row('redeemRecovered', 0, n))];

async function minted() {
  const root = await makeRoot();
  const cfg = makeConfig(root, 64n, 16n);
  const genesis = await FakeChain.create(root, cfg, PRODUCTION_PARAMS);
  cfg.executionGenesis = genesis.blocks[0].hash;
  Object.assign(cfg, configIdentities(cfg));
  const chain = await FakeChain.create(root, cfg, PRODUCTION_PARAMS);
  const agg = new FakeAggregator(root);
  const world = worldOf(root, chain, agg);
  const payer = evmAccount(chain, 'B1 payer');
  const owner = localOwner(key('B1 owner'));
  const opts = world.options('B1');
  opts.pins = { ...opts.pins, build: 'production' };
  const bridge = await NativeBridgeV2.open(opts);
  const deposit = await bridge.planDeposit(1n, owner.publicKey);
  await bridge.submitDeposit(deposit, payer);
  await bridge.collectDepositProof(deposit.intent);
  const token = await bridge.mint(deposit.intent);
  return { chain, cfg, opts, owner, token, payer, agg, deposit: (await bridge.journal.deposit(deposit.intent))! };
}

test('the reserve counts every Run, Advance, settlement retry and ordinary attempt', () => {
  assert.deepEqual([0n, 2n, 3n, 5n, 6n].map((owed) => b1Advances(owed, 3)), [0n, 0n, 1n, 1n, 2n]);
  const a = MAX_SEGMENT - 100n;
  // Ten sealed segments and two reserved ones need four Advances of three.
  const reserve = forwardReserve(a, a + 10n, 5, release);
  assert.deepEqual(reserve, { advances: 4n, settlements: 2n, calls: 11n });
  assert.equal(forwardReserve(a, a + 10n, 5, { ...release, ordinaryAttempts: 2 }).calls, 13n);
  assert.doesNotThrow(() => forwardReserve(a, a + 10n, 5, { ...release, maxCalls: 11 }));
  assert.throws(() => forwardReserve(a, a + 10n, 5, { ...release, maxCalls: 10 }), /release call bound/);
  assert.doesNotThrow(() => forwardReserve(a, MAX_SEGMENT - 2n, 5, release));
  assert.throws(() => forwardReserve(a, MAX_SEGMENT - 1n, 5, release), refusal);
  assert.throws(() => forwardReserve(a, a - 1n, 5, release), refusal);
  assert.throws(() => forwardReserve(a, a, 33, release), refusal);

  const quote = { shape: row('run', 1, 0).max, gas: 1n, signedBytes: 1, fee: 10n };
  const priced = { ...release, ordinaryAttempts: 2 };
  const payable = forwardReserve(a, a + 10n, 1, priced);
  const total = 10n * (1n + 4n + 2n) + 60n;
  const funds = { ...bounds, feeBudget: total, balance: total, maxNonce: payable.calls - 1n };
  const price = (l: RecoveryLimits) => wholePathPrice([quote], quote, quote, 30n, payable, priced, l, 0n);
  assert.equal(price(funds), total);
  for (const bad of [{ ...funds, balance: total - 1n }, { ...funds, feeBudget: total - 1n }, { ...funds, maxNonce: funds.maxNonce - 1n }]) {
    assert.throws(() => price(bad), refusal);
  }
});

test('a release admits only its exact schema, class limits and bound digest', () => {
  const envelope = (change: Partial<AdmissionBounds>, top: Partial<AdmissionEnvelope> = {}): AdmissionEnvelope => {
    const changed = { ...release, ...change };
    return { schema: B1_ADMISSION_SCHEMA, qualification: 'qualified', bounds: changed,
      binding: { specification: HOLDER_TERMS_SPECIFICATION, admissionBoundsSha256: b1CalibrationDigest(changed) } as unknown as AdmissionBinding, ...top };
  };
  assert.deepEqual(requireB1Envelope(envelope({})), release);
  const erc20 = { assetClass: 'erc20-exact' } as const;
  assert.deepEqual(requireB1Envelope(envelope(erc20)), { ...release, ...erc20 });
  assert.equal(requireB1Envelope(envelope({ ...erc20, ordinaryAttempts: 1 })).ordinaryAttempts, 1);
  assert.equal(requireB1Envelope(envelope({ ...erc20, advanceBatch: 64 })).advanceBatch, 64);
  assert.throws(() => requireB1Envelope(envelope({ ...erc20, advanceBatch: 65 })), refusal);
  assert.equal(requireB1Envelope(envelope({ ...erc20, maxRunCalls: 604, maxCalls: 1024 })).maxRunCalls, 604);
  for (const change of [{ assetClass: 'other' as never }, { evidenceSha256: '0x' + '00'.repeat(32) }, { ordinaryAttempts: 65 }, { maxRunCalls: 0 },
    { maxRunCalls: 605 }, { advanceBatch: 0 }, { advanceBatch: 1025 }, { reserveSegments: 0 }, { reserveSegments: 1025 }, { settlementRetries: -1 }, { settlementRetries: 65 },
    { maxCalls: 0 }, { maxReplacementsPerNonce: 65 }, { ...erc20, ordinaryAttempts: 2 }, { ...erc20, advanceBatch: 2 }, { ...erc20, maxRunCalls: 605 }]) {
    assert.throws(() => requireB1Envelope(envelope(change)), /invalid B1 admission bounds/, JSON.stringify(change));
  }
  for (const top of [{ schema: 'unicity-nb2-fee-v1' as never }, { qualification: 'unqualified' as const }, { bounds: null }]) {
    assert.throws(() => requireB1Envelope(envelope({}, top)), /no qualified B1 admission bounds/);
  }
  assert.throws(() => requireB1Envelope(undefined), /no qualified B1 admission bounds/);
  const drifted = envelope({});
  drifted.bounds = { ...release, settlementRetries: 2 };
  assert.throws(() => requireB1Envelope(drifted), /bounds differ from the release binding/);
  for (const schema of [undefined, 'd2-deployment-bound']) assert.throws(() => requirePayerBudget(schema), /predates the payer budget/);
});

test('a payer authorization is named by its terms and caps, without any time', () => {
  const caps = { ...bounds, maxTransactionFee: undefined };
  const renewal = { returnId: digest, maxReplacementsPerNonce: 1 };
  const id = b1PayerRenewalId(renewal, caps);
  assert.equal(b1PayerRenewalId({ ...renewal, expiresMs: 5n } as typeof renewal, caps), id);
  const others = [b1PayerRenewalId({ ...renewal, maxReplacementsPerNonce: 2 }, caps), b1PayerRenewalId(renewal, { ...caps, feeBudget: 1n }),
    b1PayerRenewalId(renewal, bounds), b1PayerRenewalId({ ...renewal, restored: { journal: digest, earlierFees: 'unknown' } }, caps),
    b1PayerRenewalId({ ...renewal, restored: { journal: digest, earlierFees: 4n } }, caps)];
  assert.equal(new Set([id, ...others]).size, 6);
});

test('B1 class limits, complete cut selection and every Advance and settlement suffix', async () => {
  const { token } = await minted();
  const held = decodeToken(token);
  const transfer = { recipient: held.mint.recipient, mask: new Uint8Array(32), data: null, deadline: null };
  const withCounts = (transfers: number, splits: number) => ({ ...held, transfers: Array.from({ length: transfers }, () => transfer),
    ancestors: Array.from({ length: splits }, () => ({ ...held, transfers: [transfer] })) });
  assert.equal(checkB1Lineage(withCounts(600, 1), false), 604);
  assert.equal(checkB1Lineage(withCounts(0, 20), false), 42);
  assert.equal(checkB1Lineage(withCounts(562, 20), true), 604);
  for (const [t, d, erc20] of [[601, 0, false], [0, 21, false], [599, 2, false], [563, 20, true]] as const) {
    assert.throws(() => checkB1Lineage(withCounts(t, d), erc20), refusal);
  }
  const calibration = { pins: new Uint8Array(32), runtimeHash: new Uint8Array(32), ranges: rows };
  const quote = (erc20: boolean, ranges = rows, maxCalls = 32) => quoteB1Recovery(token, held, 64n, 3, { ...calibration, ranges }, bounds, erc20, maxCalls);
  const wide = [...rows.slice(0, 2), ...Array.from({ length: 64 }, (_, n) => row('advanceGaps', 0, n + 1)),
    ...Array.from({ length: 64 }, (_, n) => row('redeemRecovered', 0, n))];
  const issuer = (batch: number, ranges = wide) => quoteB1Recovery(token, held, 64n, batch, { ...calibration, ranges }, bounds, true, 32, true);
  assert.equal(issuer(64).advance.shape.gaps, 64);
  assert.throws(() => issuer(65), refusal);
  for (const missing of wide.slice(2)) {
    assert.throws(() => issuer(64, wide.filter((r) => r !== missing)), /unqualified full or short Advance or settlement suffix/);
  }
  assert.deepEqual(quote(false).run.map((q) => q.shape.operations), [2]);
  const narrowRun = (operations: number, receipt: boolean, openingBytes: number): RecoveryCalibrationRange => ({
    ...row('run', operations, 0), minReceiptBytes: receipt ? 1 : 0,
    max: { ...row('run', operations, 0).max, receiptBytes: receipt ? B1_RECEIPT_BYTES : 0, openingBytes },
  });
  const start = narrowRun(1, false, 132);
  const resume = narrowRun(1, true, 162);
  const combined = narrowRun(2, false, 294);
  const gaps = rows.filter(({ max }) => max.entry !== 'run');
  assert.deepEqual(quote(false, [start, resume, combined, ...gaps]).run.map((q) => q.shape.openingBytes), [294]);
  assert.deepEqual(quote(false, [start, resume, ...gaps]).run.map((q) => q.shape.openingBytes), [132, 162]);
  assert.throws(() => quote(false, [start, narrowRun(1, true, 161), combined, ...gaps]), refusal);
  assert.deepEqual(quote(true).run.map((q) => q.shape.operations), [1, 1]);
  assert.throws(() => quote(true, rows, 1), refusal);
  for (const entry of rows.filter((x) => x.max.entry !== 'run' || x.max.operations === 1)) {
    assert.throws(() => quote(true, rows.filter((x) => x !== entry)), refusal);
  }
  const maxShape = { ...row('redeemRecovered', 0, 2).max, calldataBytes: 393_216 };
  const priced = quoteRecovery(maxShape, calibration, bounds)!;
  assert.equal(priced.gas, 6_312_456n + 1_200_000n + 500_000n);
  assert.ok(quoteRecovery(maxShape, calibration, { ...bounds, gas: priced.gas, signedBytes: priced.signedBytes }));
  assert.equal(quoteRecovery(maxShape, calibration, { ...bounds, signedBytes: priced.signedBytes - 1 }), null);
  assert.equal(quoteRecovery(maxShape, calibration, { ...bounds, gas: priced.gas - 1n }), null);
  assert.equal(quoteRecovery({ ...maxShape, calldataBytes: 393_217 }, calibration, bounds), null);
  assert.equal(quoteRecovery({ ...maxShape, receiptBytes: B1_RECEIPT_BYTES + 1 }, calibration, bounds), null);
  assert.equal(quoteRecovery({ ...maxShape, pages: 33 }, calibration, bounds), null);
  const atGasCap = { ...row('redeemRecovered', 0, 2), execution: 14_322_953n };
  assert.equal(quoteRecovery(maxShape, { ...calibration, ranges: [atGasCap] }, bounds)?.gas, 24_000_000n);
  assert.equal(quoteRecovery(maxShape, { ...calibration, ranges: [{ ...atGasCap, execution: atGasCap.execution + 1n }] }, bounds), null);
});

// The first record fits into 12 pages with the longest proof, and into 13 with the block history witness too. A later record needs 12.
test('a return is only priced when each record fits into a Run of its own at its largest size', async () => {
  const minting = decodeToken((await minted()).token);
  // only the length of the record counts here
  const held = { ...minting, allocation: new Uint8Array(), mintRaw: new Uint8Array(12 * 4096 - 34 - MAX_MINT_PROOF - 500) };
  const run = (receipt: boolean, pages: number): RecoveryCalibrationRange => ({ ...row('run', 1, 0), minReceiptBytes: receipt ? 1 : 0,
    max: { ...row('run', 1, 0).max, receiptBytes: receipt ? B1_RECEIPT_BYTES : 0, pages } });
  const quote = (first: number, later: number) => quoteB1Recovery(encodeToken(held), held, 64n, 3, { pins: new Uint8Array(32), runtimeHash: new Uint8Array(32),
    ranges: [run(false, first), run(true, later), ...rows.filter(({ max }) => max.entry !== 'run')] }, bounds, false, 32);
  assert.equal(quote(13, 12).run.length, 2);
  for (const [first, later] of [[12, 12], [13, 11]]) assert.throws(() => quote(first, later), { ...refusal, message: /outgrow a Run of its own/ });
});

for (const spacing of [0, 11]) test(`native planReturn and burn admit a vault with seal spacing ${spacing}`, async () => {
  const walletRevision = 'a'.repeat(40);
  const { chain, cfg, opts, owner, token, payer, agg, deposit } = await minted();
  const recovery = new Uint8Array(20).fill(0x71);
  const helpers = [new Uint8Array(20).fill(0x72), new Uint8Array(20).fill(0x73), Uint8Array.from(Buffer.from('ff' + '00'.repeat(18) + '02', 'hex'))];
  const code = Uint8Array.of(0x60, 1);
  const runtimeHash = HE(code);
  const pins = new Uint8Array(32).fill(0x59);
  const binding: AdmissionBinding = {
    genesis: hex(cfg.executionGenesis), gammaSha256: hex(sha256(chain.gamma)), vaultRuntime: hex(opts.pins.vaultRuntimeCodeHash),
    sealSpacingBlocks: spacing, admissionBoundsSha256: b1CalibrationDigest(release),
    verifierRuntime: hex(cfg.verifierCodeHash), recoveryRuntime: hex(runtimeHash), recoveryPins: hex(pins), profileSha256: hex(cfg.semanticProfileHash),
    receiptRule: digest, emitterDigest: digest, blockPolicySha256: hex(sha256(generationProfile)), calibrationSha256: b1CalibrationDigest({ ranges: rows, ordinaryRanges: [] }),
    specification: HOLDER_TERMS_SPECIFICATION,
    token: null, tokenRuntime: null, walletRevision, receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, calldataBytes: 393_216, signedBytes: 524_288, peerSignedBytes: 524_288, frameBytes: 1_048_576 },
  };
  type Policy = NonNullable<Parameters<typeof NativeBridgeV2.open>[0]['pins']['b1Admission']>;
  const policy: Policy = { walletRevision, generationProfile, expectedBinding: b1CalibrationDigest(binding),
    envelope: { schema: B1_ADMISSION_SCHEMA, qualification: 'qualified', binding, bounds: release } };
  const calls = new Map(Object.entries({ 'RECOVERY()': addressWord(recovery), 'RECOVERY_RUNTIME()': runtimeHash, 'RECOVERY_PINS()': pins, 'RECOVERY_GENERATION()': recoveryGeneration(pins, chain.domain),
    'RECEIPTS()': addressWord(helpers[0]), 'LINEAGE()': addressWord(helpers[1]), 'RECEIPTS_HASH()': runtimeHash,
    'LINEAGE_HASH()': runtimeHash, 'REGISTRY_HASH()': runtimeHash }).map(([selector, value]) => [hex(HE(ascii(selector)).slice(0, 4)), value]));
  for (const addr of [recovery, ...helpers]) chain.code.set(toHex(addr), code);
  /** Open the wallet with a changed release. Its binding digest follows the change unless `rebind` is false. */
  const openWith = async (mutate: (policy: Policy) => void = () => {}, { pinned = { sealSpacingBlocks: spacing } as { sealSpacingBlocks?: number }, rebind = true, journal = opts.journal } = {}) => {
    const changed = structuredClone(policy);
    mutate(changed);
    if (rebind) {
      changed.envelope!.binding.admissionBoundsSha256 = b1CalibrationDigest(changed.envelope!.bounds);
      changed.expectedBinding = b1CalibrationDigest(changed.envelope!.binding);
    }
    const bridge = await NativeBridgeV2.open({ ...opts, journal, pins: { ...opts.pins, ...pinned, b1Admission: changed } });
    const call = bridge.evm.call.bind(bridge.evm);
    bridge.evm.call = (to, data, ...rest) => Promise.resolve(calls.get(hex(data)) ?? call(to, data, ...rest));
    return bridge;
  };
  const strict = await openWith();
  const settle = async () => { for (let i = 0; i < 2; i++) await chain.mine([]); };
  const setBalance = async (balance: bigint) => { chain.balances.set(toHex(payer.address), balance); await settle(); };
  await setBalance(10n ** 29n);
  const admission: NonNullable<ReturnAdmission['b1']> = { deployment: { salt: pins, recovery, pins, runtimeHash, vaultRuntimeHash: opts.pins.vaultRuntimeCodeHash },
    calibration: { pins, runtimeHash, vaultRuntimeHash: opts.pins.vaultRuntimeCodeHash, ranges: rows },
    limits: { ...bounds, feeBudget: 10n ** 29n, balance: 10n ** 29n }, ordinaryAttempts: 0n };
  const planOn = (bridge: NativeBridgeV2) => bridge.planReturn(token, payer.address, payer.address, { admission: { b1: admission } });
  const plan = () => planOn(strict);
  let signed = 0;
  const signer = { publicKey: owner.publicKey, signUnlock: async (bytes: Uint8Array) => { signed++; return owner.signUnlock(bytes); } };
  const burned = agg.calls;

  const foreign = new Journal(opts.journal, new Uint8Array(32).fill(0x75));
  const nonce = await strict.evm.nonce(payer.address);
  const makeSend = async (chainId: bigint) => {
    const tx = await signTx(payer, { chainId, nonce, to: new Uint8Array(20).fill(0x76), data: new Uint8Array(), value: 0n,
      gas: 21_000n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n });
    return { hash: hex(tx.hash), raw: hex(tx.raw), nonce: String(nonce), gas: '21000', at: '0' };
  };
  const otherChain = await makeSend(cfg.chainId + 1n);
  await foreign.putDeposit({ ...deposit, ...foreign.base(), sends: [otherChain] });
  await foreign.registerPayerChain(cfg.chainId + 1n);
  const foreignReturn = (await plan()).record;
  await foreign.putReturn({ ...foreignReturn, ...foreign.base(), status: 'burned', recovery: undefined });
  await plan();
  const pending = await makeSend(cfg.chainId);
  await foreign.putDeposit({ ...deposit, ...foreign.base(), sends: [otherChain, pending] });
  await assert.rejects(plan(), { rule: 'CapacityPreflight', message: /outstanding nonces/ });
  await chain.mine([Uint8Array.from(Buffer.from(pending.raw.slice(2), 'hex'))]);
  await assert.rejects(plan(), { rule: 'CapacityPreflight', message: /not certified yet/ });
  await chain.mine([]);

  const admitted = await plan();
  const price = admitted.price!;
  assert.equal(price.calls, BigInt(admitted.record.recovery!.runCuts.length) + 2n, 'two reserved seals fit the settlement itself');
  assert.equal(price.baseFeePerGas, chain.blocks.at(-2)!.header.baseFeePerGas);
  const { recovery: saved } = admitted.record;
  assert.deepEqual(saved!.admission, { schema: B1_ADMISSION_SCHEMA, binding: policy.expectedBinding, receiptBytes: B1_RECEIPT_BYTES, maxReplacementsPerNonce: 1,
    block: String(chain.blocks.at(-2)!.header.number), blockHash: hex(chain.blocks.at(-2)!.hash), startingNonce: String(nonce + 1n) });
  const maxReturnData = encodeReturnData({ d: chain.domain, asset: cfg.asset, recipient: payer.address,
    amount: QMAX_LIMIT, minIndex: MAX_SEGMENT });
  const ordinaryRanges = [{ maxEvidenceBytes: token.length + burnPairBound(maxReturnData.length), maxOperations: 2,
    maxGaps: 8n, execution: 1_000_000n, maxGas: 24_000_000n, maxSignedBytes: 524_288 }];
  const ordinary = await openWith(({ envelope }) => {
    envelope!.bounds!.ordinaryAttempts = 1;
    envelope!.binding.calibrationSha256 = b1CalibrationDigest({ ranges: rows, ordinaryRanges });
  }, { journal: new MemoryJournalStore() });
  const ordinaryPlan = await ordinary.planReturn(token, payer.address, payer.address, {
    admission: { b1: { ...admission, ordinaryRanges, ordinaryAttempts: 1n } },
  });
  const r = encodeReturnData({ d: chain.domain, asset: cfg.asset, recipient: payer.address,
    amount: ordinaryPlan.amount, minIndex: ordinaryPlan.a });
  assert.equal(ordinaryPlan.price!.estimatedFee, ordinaryPlan.gasLimit * (ordinaryPlan.price!.baseFeePerGas + 1n));
  assert.match(ordinaryPlan.price!.marketFeeDisclosure, /^Expect 1 transaction /);
  const proofs = ordinaryPlan.pNow + BigInt(release.reserveSegments);
  assert.equal(ordinaryPlan.record.recovery?.ordinary?.calldataBytes,
    redeemCalldataLength(token.length + burnPairBound(r.length), 32 + Number(proofs) * gapProofLen(cfg.K)));

  const refusedBy = async (bridge: NativeBridgeV2, message: RegExp) => {
    const expected = { rule: 'CapacityPreflight', message };
    await assert.rejects(planOn(bridge), expected);
    await assert.rejects(bridge.burn(admitted.returnId, signer, { b1: admission, showPrice: () => assert.fail('refused price') }), expected);
    assert.equal(signed, 0);
    assert.equal(agg.calls, burned);
  };

  const profile = (value: object) => (changed: Policy) => {
    changed.generationProfile = Buffer.from(JSON.stringify(value));
    changed.envelope!.binding.blockPolicySha256 = hex(sha256(changed.generationProfile));
  };
  const forcedProfile = { maxGas: 184_832_739, systemGas: 124_732_739, forcedGas: 100_000, ordinaryCapacity: 60_000_000 };
  const mutations: [RegExp, (policy: Policy) => void, boolean?][] = [
    [/no qualified B1 admission bounds/, ({ envelope }) => { envelope!.qualification = 'unqualified'; }],
    [/no qualified B1 admission bounds/, (changed) => { changed.envelope = undefined; }, false],
    [/bounds differ from the release binding/, ({ envelope }) => { envelope!.bounds!.settlementRetries++; }, false],
    [/does not bind/, ({ envelope }) => { envelope!.binding.receiptRule = '0x' + '66'.repeat(32); }, false],
    [/does not bind/, ({ envelope }) => { envelope!.binding.genesis = digest; }],
    [/does not bind/, ({ envelope }) => { envelope!.binding.walletRevision = 'b'.repeat(40); }],
    [/bind the v1\.2 holder terms/, ({ envelope }) => { envelope!.binding.specification = {}; }],
    [/bind the v1\.2 holder terms/, ({ envelope }) => { envelope!.binding.specification = DEADLINE_TERMS_SPECIFICATION; }],
    [/bind the v1\.2 holder terms/, ({ envelope }) => { envelope!.binding.specification = { ...DEADLINE_TERMS_SPECIFICATION, ...HOLDER_TERMS_SPECIFICATION }; }],
    [/mismatched B1 generation profile/, (changed) => { changed.generationProfile = Buffer.from('{}'); }],
    [/ordinary gas capacity differs/, profile({ maxGas: 182_732_739, systemGas: 124_732_739, forcedGas: 0, ordinaryCapacity: 58_000_000 })],
    [/ordinary gas capacity differs/, profile({ ...forcedProfile, maxGas: 184_732_739 })],
  ];
  for (const [message, mutate, rebind] of mutations) await refusedBy(await openWith(mutate, { rebind }), message);
  assert.ok((await planOn(await openWith(profile(forcedProfile)))).price);
  // The release, the deployment record and the vault have to agree on the spacing.
  for (const pinned of [{ sealSpacingBlocks: 11 - spacing }, {}]) {
    await refusedBy(await openWith(undefined, { pinned }), /lacks matching authenticated deployment seal spacing/);
  }
  await assert.rejects(strict.planReturn(token, payer.address, payer.address), refusal);
  // Only the certified state decides whether the recipient can have code. The RPC's own nonce and code reads are never asked.
  const contract = new Uint8Array(20).fill(0x77);
  const unused = new Uint8Array(20).fill(0x78);
  const other = new Uint8Array(20).fill(0x79);
  chain.code.set(toHex(contract), code);
  for (const address of [contract, other]) chain.nonces.set(toHex(address), 1n);
  chain.fund(unused, 1n);
  await settle();
  const planTo = (recipient: Uint8Array) => strict.planReturn(token, recipient, payer.address, { admission: { b1: admission } });
  const { code: codeOf, nonce: nonceOf } = strict.evm;
  strict.evm.code = async (address) => eq(address, contract) ? new Uint8Array() : codeOf.call(strict.evm, address);
  strict.evm.nonce = async (address, tag) => eq(address, payer.address) ? nonceOf.call(strict.evm, address, tag) : 1n;
  for (const recipient of [contract, unused, new Uint8Array(20).fill(0x7a)]) {
    await assert.rejects(planTo(recipient), { rule: 'CapacityPreflight', message: /an account without code that has already sent a transaction/ });
  }
  assert.equal((await planTo(other)).price!.totalFee, price.totalFee);
  Object.assign(strict.evm, { code: codeOf, nonce: nonceOf });
  // The total budget applies with or without a limit on each transaction.
  const { maxTransactionFee, ...uncapped } = admission.limits;
  const planCapped = (limits: typeof uncapped) => strict.planReturn(token, payer.address, payer.address, { admission: { b1: { ...admission, limits } } });
  assert.equal((await planCapped(uncapped)).price!.totalFee, price.totalFee);
  await assert.rejects(planCapped({ ...uncapped, feeBudget: price.totalFee - 1n }), refusal);
  await assert.rejects(planCapped({ ...uncapped, maxTransactionFee: 1n } as typeof uncapped), refusal);
  assert.ok(maxTransactionFee! > 1n);

  const noBudget = structuredClone(admission);
  Reflect.deleteProperty(noBudget.limits, 'feeBudget');
  await assert.rejects(strict.planReturn(token, payer.address, payer.address, { admission: { b1: noBudget } }), refusal);

  await setBalance(price.totalFee - 1n);
  await refusedBy(strict, /insufficient payer balance/);
  await setBalance(10n ** 29n);
  chain.baseFeePerGas = admission.limits.maxFeePerGas;
  await settle();
  await refusedBy(strict, /Wait for fees to fall or raise the caps/);
  chain.baseFeePerGas = 7n;
  await settle();
  assert.equal((await strict.journal.ret(hex(admitted.returnId)))!.status, 'planned');

  // The quote has no expiry, but it must still fit when the holder approves it.
  for (const [change, restore, message] of [
    [() => setBalance(price.totalFee - 1n), () => setBalance(price.totalFee), /balance/],
    [async () => { chain.baseFeePerGas = admission.limits.maxFeePerGas; await settle(); }, async () => { chain.baseFeePerGas = 7n; await settle(); }, /Wait for fees to fall/],
  ] as const) {
    await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: change }), { message });
    await restore();
    assert.equal(signed, 0);
    assert.equal(agg.calls, burned);
  }
  admission.limits.feeBudget = price.totalFee;
  const result = await strict.burn(admitted.returnId, signer, { b1: admission, showPrice: async (shown) => {
    assert.equal(signed, 0);
    assert.equal(shown.totalFee, price.totalFee);
    assert.equal(shown.marketFeeDisclosure, price.marketFeeDisclosure);
    assert.match(shown.marketFeeDisclosure, /Wait for fees to fall or raise the cap or budget/);
    for (let i = 0; i < 300; i++) await chain.mine([]);
  } });
  assert.ok(result.burned.length > token.length);
  assert.equal(signed, 1);
  assert.equal(agg.calls, burned + 1);
});

test('native planReturn and burn refuse a vault whose certified seal height contradicts the release spacing', async () => {
  for (const spacing of [0, 11]) {
    const { chain, cfg, opts, payer } = await minted();
    // The certified seal height in slot 5 exists exactly on a paced vault.
    if (spacing === 0) chain.lastSealHeight = BigInt(chain.blocks.length);
    const tx = await signTx(payer, { chainId: cfg.chainId, nonce: await (await NativeBridgeV2.open(opts)).evm.nonce(payer.address), to: new Uint8Array(20).fill(0x71),
      data: new Uint8Array(), value: 0n, gas: 1_000_000n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n });
    chain.coldCall = async (vault) => {
      const { deposits, outstanding, head: before } = vault.state();
      const ids = Array.from({ length: Number(cfg.K) }, (_, i) => u256(BigInt(i + 1)));
      const after = nextHead(chain.domain, 0n, before, GapTree.build(ids)!.root);
      vault.setState(deposits, 1n, 0n, outstanding, after, before, [], ids);
      return [{ address: cfg.vault, topics: [TOPIC.SegmentSealed, u256(0n)], data: segmentSealedData(before, after, ids) }];
    };
    await chain.mine([tx.raw]);
    await chain.mine([]);
    const bridge = await NativeBridgeV2.open(opts);
    const block = await bridge.certifiedHead();
    assert.ok(await bridge.evm.vaultHeadAt(cfg, block, opts.pins.vaultRuntimeCodeHash, 11 - spacing));
    await assert.rejects(bridge.evm.vaultHeadAt(cfg, block, opts.pins.vaultRuntimeCodeHash, spacing), /spacing|seal height/);
  }
});

test('B1 an unsigned abandoned claim is replaceable and a signing claim is fenced', async () => {
  const store = new MemoryJournalStore();
  const first = new Journal(store, new Uint8Array(32).fill(1));
  const second = new Journal(store, new Uint8Array(32).fill(2));
  const payer = new Uint8Array(20).fill(3);
  const id = hex(new Uint8Array(32).fill(4));
  const old = await first.claimB1Payer(3n, payer, id, 'old');
  const current = await second.claimB1Payer(3n, payer, id, 'current');
  await assert.rejects(old.beginSigning(), refusal);
  await current.beginSigning();
  await assert.rejects(first.claimB1Payer(3n, payer, id, 'blocked'), /reservation|disappeared/);
  await current.cancel();
  await (await first.claimB1Payer(3n, payer, id, 'released')).beginSigning();
});

test('only the journal that signed the burn counts as complete, and each copy has its own stable name', async () => {
  const record = { recipient: hex(new Uint8Array(20).fill(3)), returnId: hex(new Uint8Array(32).fill(4)) } as ReturnRecord;
  const copy = () => new Journal(new MemoryJournalStore(), new Uint8Array(32).fill(1));
  const original = copy();
  const claim = await original.claimB1Payer(3n, unhex(record.recipient), record.returnId, 'burn');
  await claim.beginSigning();
  assert.equal(await original.restoredJournal(3n, record), undefined);

  // An older SDK version restored this copy without a marker. It has no claim on the payer either.
  const restored = copy();
  const name = await restored.restoredJournal(3n, record);
  assert.match(name!, /^0x[0-9a-f]{64}$/);
  assert.equal(await restored.restoredJournal(3n, record), name);
  assert.equal(await restored.markRestored(record.returnId), name);
  assert.notEqual(await copy().restoredJournal(3n, record), name);

  // An import names a fresh store once. With a name but no return, this copy lost what was charged to that name.
  const imported = copy();
  await imported.markImported(record.returnId);
  const first = await imported.restoredJournal(3n, record);
  assert.match(first!, /^0x[0-9a-f]{64}$/);
  assert.equal(await imported.restoredJournal(3n, record), first);
  for (let i = 0; i < 2; i++) {
    await imported.markImported(record.returnId);
    await assert.rejects(imported.restoredJournal(3n, record), /Import the backup into a fresh wallet directory/);
  }

  // A device that signed another burn of the same token and then imported this one lacks its attempts.
  await original.markRestored(record.returnId);
  assert.match((await original.restoredJournal(3n, record))!, /^0x[0-9a-f]{64}$/);
});

test('a restart after a long gap saves the verified head without its ancestors, and a short gap checks its parents', async () => {
  const { opts } = await minted();
  const open = () => NativeBridgeV2.open(opts);
  const first = await (await open()).certifiedHead();
  type Block = { header: Header; hash: Uint8Array };
  const extend = (from: Block, count: number, seed: number): Block[] => {
    const blocks = [from];
    for (let i = 1; i <= count; i++) {
      const header = { ...first.header, number: from.header.number + BigInt(i), parentHash: blocks[i - 1].hash, extraData: Uint8Array.of(seed) };
      blocks.push({ header, hash: HE(encodeHeader(header)) });
    }
    return blocks;
  };
  let reads = 0;
  const connect = async (blocks: Block[], pruned = false) => {
    const bridge = await open();
    Object.assign(bridge.evm, {
      certifiedExecutionHead: async () => blocks.at(-1)!,
      headerByHash: async (hash: Uint8Array) => {
        reads++;
        return (pruned ? undefined : blocks.find((block) => eq(block.hash, hash))) ?? fail('EvidencePruned', 'no such header');
      },
    });
    return bridge;
  };
  const saved = async () => (await (await open()).journal.certifiedHead())!;
  const conflict = { reason: 'ProviderFault', message: /conflicting certified execution heads/ };
  const before = first.header.number;

  const other = { header: { ...first.header, extraData: Uint8Array.of(9) }, hash: new Uint8Array(32).fill(9) };
  for (const ahead of [0, 1, 32]) await assert.rejects((await connect(extend(other, ahead, 2))).certifiedHead(), conflict);
  await assert.rejects((await connect(extend(first, 32, 1), true)).certifiedHead(), { rule: 'EvidencePruned' });
  assert.equal((await saved()).number, before, 'a refused head is never saved');
  const near = extend(first, 32, 1);
  await (await connect(near)).certifiedHead();
  assert.deepEqual((await saved()).hash, near.at(-1)!.hash);

  // One day offline at 2.5 seconds a block. The RPC serves none of the headers in between.
  reads = 0;
  const gap = extend({ header: { ...near.at(-1)!.header, number: before + 34_000n }, hash: new Uint8Array(32).fill(7) }, 40, 1);
  for (const blocks of [gap.slice(0, 2), gap]) {
    assert.equal((await (await connect(blocks, true)).certifiedHead()).hash, blocks.at(-1)!.hash);
    assert.deepEqual((await saved()).hash, blocks.at(-1)!.hash);
  }
  assert.equal(reads, 0);
  await assert.rejects((await connect(gap.slice(0, 2))).certifiedHead(), { reason: 'EvidenceMissing', message: /behind the highest verified block/ });

  // Another process moves the head while this one saves. The new distance decides.
  const tip = extend(gap.at(-1)!, 40, 1);
  const race = async (winner: Block) => {
    const bridge = await connect(tip);
    const put = bridge.journal.putCertifiedHead.bind(bridge.journal);
    let raced = false;
    bridge.journal.putCertifiedHead = async (previous, number, hash) => {
      if (!raced) {
        raced = true;
        assert.ok(await put(previous, winner.header.number, winner.hash));
      }
      return put(previous, number, hash);
    };
    return bridge;
  };
  const restore = async () => {
    const { journal } = await open();
    assert.ok(await journal.putCertifiedHead((await journal.certifiedHead())!.raw, gap.at(-1)!.header.number, gap.at(-1)!.hash));
  };
  await assert.rejects((await race({ ...tip[20], hash: new Uint8Array(32).fill(6) })).certifiedHead(), conflict);
  await restore();
  await (await race(tip[20])).certifiedHead();
  assert.deepEqual((await saved()).hash, tip.at(-1)!.hash);
});
