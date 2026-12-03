import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, toHex } from '../../src/bytes.js';
import {
  arrivals, b1CalibrationDigest, b1RecoveryBid, B1_RECEIPT_BYTES, checkB1Lineage, forwardReserve, HOLDER_COMMITMENT_SPECIFICATION, maxBaseFeeThrough, qualifiedB1Fees, settlementHeights, wholePathPrice,
  type AdmissionBinding, type BlockRate, type FeeEnvelope, type PeakWindowEnvelope,
} from '../../src/nb2/admission.js';
import { addressWord } from '../../src/nb2/abi.js';
import { NativeBridgeV2, type ReturnAdmission } from '../../src/nb2/bridge.js';
import { ascii, u64, u256 } from '../../src/nb2/cbor.js';
import { configIdentities, MAX_SEGMENT, PRODUCTION_PARAMS } from '../../src/nb2/config.js';
import { TOPIC } from '../../src/nb2/deposit.js';
import { Journal, MemoryJournalStore, unhex, type ReturnRecord } from '../../src/nb2/journal.js';
import { signTx } from '../../src/nb2/evm.js';
import { HE, HU } from '../../src/nb2/crypto.js';
import { recoveryGeneration } from '../../src/nb2/recovery.js';
import { quoteB1Recovery, quoteRecovery, type RecoveryCalibrationRange, type RecoveryLimits } from '../../src/nb2/recovery-cost.js';
import { GapTree, nextHead, segmentSealedData } from '../../src/nb2/segment.js';
import { decodeToken } from '../../src/nb2/token.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { FakeAggregator, FakeChain, evmAccount, key, makeConfig, makeRoot } from './world.js';
import { worldOf } from './snapshot.js';

const hex = (b: Uint8Array) => '0x' + toHex(b);
const digest = hex(new Uint8Array(32).fill(7));
const generationProfile = readFileSync(new URL('../../../../tests/nb2-journal/b1-profile.json', import.meta.url));
const fee: NonNullable<FeeEnvelope['bounds']> = {
  evidenceSha256: digest, baseFeeRule: 'd2-deployment-bound',
  baseFeeCeilingWei: '2000000', inclusionTipWei: '1', replacementFeeCapWei: '0', maxReplacementsPerNonce: 0,
  maxCalls: 200, maxBlocks: 200, maxTimeMs: 2000, maxBlocksInWindow: { burst: 0, periodMs: 1, perPeriod: 1 },
  ordinaryAttempts: 0, assetClass: 'native-eoa',
};
const peak: NonNullable<PeakWindowEnvelope['bounds']> = {
  evidenceSha256: digest, holderWindowMs: 10, observationAgeMs: 2000, serviceHorizonMs: 2000, arrivals: { burst: 0, periodMs: 100, perPeriod: 1 },
  restoreMs: 0, burnMs: 1, importMs: 0, ordinaryMs: 0, runMs: 1, advanceMs: 1, finalMs: 1, refreshMs: 0, maxRunCalls: 32, advanceBatch: 3,
};
const bounds = { signedBytes: 524_288, calldataBytes: 393_216, gas: 24_000_000n, chainId: 3n, maxNonce: 1000n,
  maxFeePerGas: 1_000_000_001n, maxPriorityFeePerGas: 1n, maxTransactionFee: 10n ** 18n, balance: 10n ** 24n, feeBudget: 10n ** 24n };
const refusal = { rule: 'CapacityPreflight' };

test('deployment-bound pricing covers the D2 gas boundary and a scheduled child floor', () => {
  const sample = JSON.parse(readFileSync(new URL('../../../../tests/nb2-journal/d2-deployment-bound.json', import.meta.url), 'utf8'));
  const early = { throughBlock: 5, maxOrdinaryGas: sample.ordinaryGasCapacity, floorWei: sample.referenceBaseFeeWei, denominator: sample.denominator };
  const late = { ...early, throughBlock: 1579, maxOrdinaryGas: sample.ordinaryGasCapacity / 2, floorWei: sample.baseFeeCeilingWei };
  const reference = { block: 0, blockHash: digest, baseFeeWei: sample.referenceBaseFeeWei, throughBlock: 1579,
    ordinaryGasCapacity: sample.ordinaryGasCapacity, liveFeeWei: '0', liveTipWei: '0' };
  const price = (d2: NonNullable<NonNullable<FeeEnvelope['bounds']>['erc20Reference']>['d2'],
    observed?: { number: bigint; baseFeePerGas: bigint }) =>
    qualifiedB1Fees({ ...fee, assetClass: 'erc20-exact', baseFeeCeilingWei: sample.baseFeeCeilingWei,
      inclusionTipWei: sample.inclusionTipWei, replacementFeeCapWei: sample.replacementFeeCapWei,
      maxReplacementsPerNonce: sample.maxReplacementsPerNonce, erc20Reference: { ...reference, d2 } }, observed);
  const { first, maximum, ceiling, tip } = price([early, late]);
  assert.equal(first.maxFeePerGas, BigInt(sample.firstFeeWei));
  assert.equal(maximum.maxFeePerGas, BigInt(sample.replacementFeeCapWei));
  assert.equal(maximum.maxPriorityFeePerGas, BigInt(sample.replacementTipWei));
  assert.equal(BigInt(sample.gas) * maximum.maxFeePerGas, BigInt(sample.maximumExposureWei));
  assert.throws(() => price([{ ...early, throughBlock: 6 }, late]), refusal);
  assert.throws(() => price([early, { ...late, floorWei: String(ceiling + 1n) }]), refusal);
  assert.throws(() => price([early, { ...late, denominator: 1_000_000_000 }]), /D2 denominator must be 8/);
  assert.throws(() => price([early]), refusal);
  assert.doesNotThrow(() => price([early, late], { number: 1n, baseFeePerGas: 1_125_000n }));
  assert.throws(() => price([early, late], { number: 1n, baseFeePerGas: 1_125_001n }), /certified parent exceeds the D2 projection/);
  assert.throws(() => b1RecoveryBid(first, maximum, 1, { baseFee: ceiling + 1n, priority: tip }, [first]), refusal);
  assert.throws(() => b1RecoveryBid(first, maximum, 1, { baseFee: ceiling, priority: tip }, [first, maximum]), refusal);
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

test('B1 exact horizons, forward net progress and whole-path fee boundaries', () => {
  assert.equal(arrivals({ burst: 63, periodMs: 10, perPeriod: 1 }, 10n), 64n);
  assert.equal(arrivals({ burst: 63, periodMs: 10, perPeriod: 1 }, 11n), 65n);
  const a = MAX_SEGMENT - 100n;
  const p = { ...peak, holderWindowMs: 64, arrivals: { burst: 0, periodMs: 1, perPeriod: 1 } };
  // 64 new seals, two during progress and 33 while advancing at net two, then one during inclusion.
  const reserve = forwardReserve(a, a, 1, fee, p);
  assert.equal(reserve.advances, 33n);
  assert.equal(reserve.durationMs, 100n);
  assert.equal(reserve.calls, 35n);
  assert.doesNotThrow(() => forwardReserve(a, a, 1, { ...fee, maxTimeMs: 100, maxCalls: 35, maxBlocks: 100 }, { ...p, serviceHorizonMs: 100 }));
  for (const f of [{ ...fee, maxTimeMs: 99 }, { ...fee, maxCalls: 34 }, { ...fee, maxBlocks: 99 }]) {
    assert.throws(() => forwardReserve(a, a, 1, f, p), refusal);
  }
  for (const b of [{ ...p, holderWindowMs: 65 }, { ...p, advanceMs: 3 }, { ...p, finalMs: 2 }, { ...p, serviceHorizonMs: 99 }]) {
    assert.throws(() => forwardReserve(a, a, 1, fee, b), refusal);
  }
  assert.throws(() => forwardReserve(MAX_SEGMENT - 98n, MAX_SEGMENT - 98n, 1, fee, p), refusal);
  assert.throws(() => forwardReserve(0n, 0n, 33, fee, p), refusal);
  // At least one wei on a full block and saturation at the exact protocol cap.
  assert.equal(maxBaseFeeThrough(7n, 1n, 8, 2), 9n);
  assert.equal(maxBaseFeeThrough((1n << 62n) - 1n, 1n, 8, 2), 1n << 62n);
  const quote = { shape: row('run', 1, 0).max, gas: 1n, signedBytes: 1, fee: 10n };
  const payable = { ...reserve, calls: reserve.calls + 2n };
  const total = 10n * (reserve.advances + 2n) + 60n;
  const funds = { ...bounds, feeBudget: total, balance: total, maxNonce: payable.calls - 1n };
  const price = (l: RecoveryLimits) => wholePathPrice([quote], quote, quote, 30n, payable, { ...fee, ordinaryAttempts: 2 }, l, 0n);
  assert.equal(price(funds), total);
  for (const bad of [{ ...funds, balance: total - 1n }, { ...funds, feeBudget: total - 1n }, { ...funds, maxNonce: funds.maxNonce - 1n }]) {
    assert.throws(() => price(bad), refusal);
  }
});

test('B1 class limits, complete cut selection and every Advance and settlement suffix', async () => {
  const { token } = await minted();
  const held = decodeToken(token);
  const transfer = { recipient: held.mint.recipient, mask: new Uint8Array(32), data: null, deadline: null };
  const withCounts = (transfers: number, splits: number) => ({ ...held, transfers: Array.from({ length: transfers }, () => transfer),
    ancestors: Array.from({ length: splits }, () => ({ ...held, transfers: [transfer] })) });
  assert.equal(checkB1Lineage(withCounts(600, 1), false), 604);
  assert.equal(checkB1Lineage(withCounts(0, 20), false), 42);
  assert.equal(checkB1Lineage(withCounts(30, 0), true), 32);
  for (const [t, d, erc20] of [[601, 0, false], [0, 21, false], [599, 2, false], [31, 0, true]] as const) {
    assert.throws(() => checkB1Lineage(withCounts(t, d), erc20), refusal);
  }
  const calibration = { pins: new Uint8Array(32), runtimeHash: new Uint8Array(32), ranges: rows };
  const quote = (erc20: boolean, ranges = rows, maxCalls = 32) => quoteB1Recovery(token, held, 64n, 3, { ...calibration, ranges }, bounds, erc20, maxCalls);
  assert.deepEqual(quote(false).run.map((q) => q.shape.operations), [2]);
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

for (const [policy, pacingMismatch] of [
  ['deployment', false], ['paced-d0', false], ['paced-d1', false],
  ['deployment', true], ['paced-d0', true],
] as const) {
test(pacingMismatch ? `native planReturn and burn refuse vault pacing inconsistent with ${policy} admission`
  : `native planReturn and burn enforce ${policy} admission`, async (t) => {
  const paced = policy.startsWith('paced');
  const tipLag = Number(policy.endsWith('d1'));
  const tipSecret = key('independent B1 tip signer');
  const walletRevision = 'a'.repeat(40);
  const tipKey = secp256k1.getPublicKey(tipSecret);
  const blockRate: BlockRate | undefined = paced ? {
    sealSpacingBlocks: 11,
    certifiedBlockInterval: { policy: 'v1', minimumMs: 1000 },
    observationLagBlocks: 1,
    observationFreshness: { tipSourcePolicySha256: b1CalibrationDigest({ publicKey: hex(tipKey) }),
      maxTipLagBlocks: tipLag, walletCheck: 'certified-tip-ancestry-v1', walletRevision },
    finalSettlement: { inclusionBlocksAfterEligibility: 1, paidBlocksAfterEligibility: 2, maxCertifiedBlockIntervalMs: 5000 },
    sealArrivals: { burst: 0, periodMs: 10_000, perPeriod: 1 },
  } : undefined;
  const checkedPeak = paced ? { ...peak, finalMs: 65_000, serviceHorizonMs: 120_000,
    holderWindowMs: 1000, advanceMs: 1000, arrivals: blockRate!.sealArrivals! } : peak;
  const { chain, cfg, opts, owner, token, payer, agg, deposit } = await minted();
  const recovery = new Uint8Array(20).fill(0x71);
  const helpers = [new Uint8Array(20).fill(0x72), new Uint8Array(20).fill(0x73), Uint8Array.from(Buffer.from('ff' + '00'.repeat(18) + '02', 'hex'))];
  const code = Uint8Array.of(0x60, 1);
  const runtimeHash = HE(code);
  const pins = new Uint8Array(32).fill(0x59);
  const binding: AdmissionBinding = {
    genesis: hex(cfg.executionGenesis), gammaSha256: hex(sha256(chain.gamma)), vaultRuntime: hex(opts.pins.vaultRuntimeCodeHash),
    sealSpacingBlocks: blockRate?.sealSpacingBlocks ?? 0,
    verifierRuntime: hex(cfg.verifierCodeHash), recoveryRuntime: hex(runtimeHash), recoveryPins: hex(pins), profileSha256: hex(cfg.semanticProfileHash),
    receiptRule: digest, emitterDigest: digest, blockPolicySha256: hex(sha256(generationProfile)), calibrationSha256: b1CalibrationDigest({ ranges: rows, ordinaryRanges: [] }),
    specification: HOLDER_COMMITMENT_SPECIFICATION,
    token: null, tokenRuntime: null, walletRevision, receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, calldataBytes: 393_216, signedBytes: 524_288, peerSignedBytes: 524_288, frameBytes: 1_048_576 },
  };
  const sample = JSON.parse(readFileSync(new URL('../../../../tests/nb2-journal/d2-deployment-bound.json', import.meta.url), 'utf8'));
  const reference = chain.blocks.at(-2)!;
  const throughBlock = reference.header.number + BigInt(fee.maxBlocks);
  const checkedFee: NonNullable<FeeEnvelope['bounds']> = {
    ...fee, ...(paced && { maxTimeMs: 120_000, maxBlocksInWindow: { burst: 1, periodMs: 1000, perPeriod: 1 } }),
    baseFeeCeilingWei: sample.baseFeeCeilingWei, inclusionTipWei: sample.inclusionTipWei,
    maxReplacementsPerNonce: sample.maxReplacementsPerNonce, replacementFeeCapWei: sample.replacementFeeCapWei,
    erc20Reference: { block: Number(reference.header.number), blockHash: hex(reference.hash), baseFeeWei: String(reference.header.baseFeePerGas),
      throughBlock: Number(throughBlock), ordinaryGasCapacity: sample.ordinaryGasCapacity, liveFeeWei: '0', liveTipWei: '0',
      d2: [{ throughBlock: Number(throughBlock), maxOrdinaryGas: sample.ordinaryGasCapacity / 2,
        floorWei: sample.baseFeeCeilingWei, denominator: sample.denominator }] },
  };
  binding.admissionBoundsSha256 = b1CalibrationDigest({ fee: checkedFee, peak: checkedPeak });
  if (blockRate) binding.blockRateSha256 = b1CalibrationDigest(blockRate);
  let delay = 0;
  const now = () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 + delay;
  let observedGap = () => 1 - tipLag;
  let served = chain;
  let expired = false;
  let wrongSigner = false;
  const certifiedTipRpc = {
    async call<T>(method: string, params: unknown[]): Promise<T> {
      if (method !== 'unicity_getCertifiedTipV1') return served.call<T>(method, params);
      assert.deepEqual(params, [hex(cfg.executionGenesis)]);
      served = chain.fork();
      for (let i = 0, gap = observedGap(); i < gap; i++) await served.mine([]);
      const tip = served.blocks.at(-2)!;
      const until = now() + (expired ? 0 : 500);
      const digest = HU(ascii('nb2/certified-tip/v1'), cfg.executionGenesis, u64(tip.header.number), tip.hash, u64(tipLag), u64(until));
      const sig = secp256k1.sign(digest, wrongSigner ? key('different tip signer') : tipSecret, { prehash: false, format: 'recovered' });
      return { number: '0x' + tip.header.number.toString(16), hash: hex(tip.hash), validUntilMs: '0x' + until.toString(16),
        signature: hex(concat(sig.subarray(1), sig.subarray(0, 1))) } as T;
    },
  };
  const strictOptions: Parameters<typeof NativeBridgeV2.open>[0] = { ...opts, now, ...(paced && { certifiedTipRpc, certifiedTipPublicKey: tipKey }), pins: { ...opts.pins, sealSpacingBlocks: binding.sealSpacingBlocks, b1Admission: {
    walletRevision, blockRate, generationProfile, expectedBinding: b1CalibrationDigest(binding), fee: { schema: 'unicity-nb2-fee-v1', binding, qualification: 'qualified', bounds: checkedFee },
    peak: { schema: 'unicity-nb2-peak-v1', binding, qualification: 'qualified', bounds: checkedPeak },
  } } };
  const strict = await NativeBridgeV2.open(strictOptions);
  const originalCall = strict.evm.call.bind(strict.evm);
  const calls = new Map(Object.entries({ 'RECOVERY()': addressWord(recovery), 'RECOVERY_RUNTIME()': runtimeHash, 'RECOVERY_PINS()': pins, 'RECOVERY_GENERATION()': recoveryGeneration(pins, strict.domain),
    'RECEIPTS()': addressWord(helpers[0]), 'LINEAGE()': addressWord(helpers[1]), 'RECEIPTS_HASH()': runtimeHash,
    'LINEAGE_HASH()': runtimeHash, 'REGISTRY_HASH()': runtimeHash }).map(([selector, value]) => [hex(HE(ascii(selector)).slice(0, 4)), value]));
  strict.evm.call = (to, data, ...rest) => Promise.resolve(calls.get(hex(data)) ?? originalCall(to, data, ...rest));
  for (const addr of [recovery, ...helpers]) chain.code.set(toHex(addr), code);
  strict.evm.fees = async () => ({ baseFee: 1n, priority: 1n });
  const live = 10n ** 29n;
  chain.fund(payer.address, live);
  const admission: NonNullable<ReturnAdmission['b1']> = { deployment: { salt: pins, recovery, pins, runtimeHash, vaultRuntimeHash: opts.pins.vaultRuntimeCodeHash },
    calibration: { pins, runtimeHash, vaultRuntimeHash: opts.pins.vaultRuntimeCodeHash, ranges: rows },
    limits: { ...bounds, maxFeePerGas: BigInt(sample.replacementFeeCapWei),
      maxPriorityFeePerGas: BigInt(sample.replacementTipWei),
      maxTransactionFee: 10n ** 27n, feeBudget: 10n ** 29n, balance: 10n ** 29n }, feeWindowMs: paced ? 120_000n : 2000n, ordinaryAttempts: 0n };
  if (pacingMismatch) {
    const plan = () => strict.planReturn(token, payer.address, payer.address, { admission: { b1: admission } });
    const admitted = await plan();
    const tx = await signTx(payer, { chainId: cfg.chainId, nonce: await strict.evm.nonce(payer.address), to: recovery,
      data: new Uint8Array(), value: 0n, gas: 1_000_000n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n });
    // The certified seal appears between planning and burn. Its slot 5 disagrees with the policy.
    if (!paced) chain.lastSealHeight = BigInt(chain.blocks.length);
    chain.coldCall = async (vault) => {
      const { deposits, outstanding, head: before } = vault.state();
      const ids = Array.from({ length: Number(cfg.K) }, (_, i) => u256(BigInt(i + 1)));
      const after = nextHead(chain.domain, 0n, before, GapTree.build(ids)!.root);
      vault.setState(deposits, 1n, 0n, outstanding, after, before, [], ids);
      return [{ address: cfg.vault, topics: [TOPIC.SegmentSealed, u256(0n)], data: segmentSealedData(before, after, ids) }];
    };
    await chain.mine([tx.raw]);
    await chain.mine([]);
    chain.coldCall = undefined;
    const expected = { rule: 'CapacityPreflight', message: paced ? /no paced last-seal height/ : /requires paced settlement terms/ };
    let signed = 0;
    const signer = { publicKey: owner.publicKey, signUnlock: async (bytes: Uint8Array) => { signed++; return owner.signUnlock(bytes); } };
    const before = agg.calls;
    await assert.rejects(plan(), expected);
    await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: () => {} }), expected);
    assert.equal(signed, 0);
    assert.equal(agg.calls, before);
    assert.equal((await strict.journal.ret(hex(admitted.returnId)))!.status, 'planned');
    return;
  }
  if (paced) {
    const plan = () => strict.planReturn(token, payer.address, payer.address, { admission: { b1: admission } });
    const modified = structuredClone(strictOptions.pins.b1Admission!);
    modified.blockRate!.finalSettlement!.paidBlocksAfterEligibility++;
    const wrongRelease = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: modified } });
    await assert.rejects(wrongRelease.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }),
      /invalid paced settlement or certified tip policy/);
    const admitted = await plan();
    const height = chain.blocks.at(-2)!.header.number;
    assert.deepEqual(admitted.price?.finalSettlement, { inclusionBlock: height + 10n, paidBlock: height + 11n });
    assert.equal(admitted.record.recovery?.finalInclusionMs, '65000');
    assert.equal(admitted.record.recovery?.admission?.finalArrivals, '1');
    assert.equal(admitted.record.recovery?.admission?.settlementWindowVersion, 1);
    const before = agg.calls;
    let signed = 0;
    const signer = { publicKey: owner.publicKey, signUnlock: async (bytes: Uint8Array) => { signed++; return owner.signUnlock(bytes); } };
    for (const spacing of [2, tipLag + 4, tipLag + 5]) {
      const adjusted = structuredClone(strictOptions.pins.b1Admission!);
      adjusted.blockRate!.sealSpacingBlocks = spacing;
      adjusted.blockRate!.sealArrivals!.periodMs = (spacing - 1) * 1000;
      adjusted.peak!.bounds!.arrivals.periodMs = (spacing - 1) * 1000;
      const adjustedBinding = { ...binding, sealSpacingBlocks: spacing, blockRateSha256: b1CalibrationDigest(adjusted.blockRate),
        admissionBoundsSha256: b1CalibrationDigest({ fee: adjusted.fee!.bounds, peak: adjusted.peak!.bounds }) };
      adjusted.fee!.binding = adjustedBinding;
      adjusted.peak!.binding = adjustedBinding;
      adjusted.expectedBinding = b1CalibrationDigest(adjustedBinding);
      const shortSpacing = await NativeBridgeV2.open({
        ...strictOptions, pins: { ...strictOptions.pins, sealSpacingBlocks: spacing, b1Admission: adjusted },
      });
      const quote = () => shortSpacing.planReturn(token, payer.address, payer.address, { admission: { b1: admission } });
      if (spacing === tipLag + 4) {
        const endpoint = (await shortSpacing.certifiedSettlementEndpoint())!;
        assert.equal(endpoint.block.header.number, height);
      }
      if (spacing === tipLag + 5) {
        shortSpacing.evm.call = strict.evm.call;
        shortSpacing.evm.fees = strict.evm.fees;
        assert.deepEqual((await quote()).price?.finalSettlement,
          { inclusionBlock: height + BigInt(spacing - 1), paidBlock: height + BigInt(spacing) });
      } else {
        const expected = { rule: 'CapacityPreflight', message: /no usable payout height/ };
        await assert.rejects(quote(), expected);
        await assert.rejects(shortSpacing.burn(admitted.returnId, signer, { b1: admission, showPrice: () => assert.fail('unusable quote') }), expected);
        assert.equal(signed, 0);
        assert.equal(agg.calls, before);
      }
    }
    observedGap = () => 2 - tipLag;
    await assert.rejects(plan(), /observation is stale; request a fresh quote/);
    await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: () => assert.fail('stale quote') }), /request a fresh quote/);
    assert.equal(signed, 0);
    assert.equal(agg.calls, before);
    observedGap = () => 1 - tipLag;
    expired = true;
    await assert.rejects(plan(), /certified tip is expired/);
    expired = false;
    wrongSigner = true;
    await assert.rejects(plan(), /could not verify live certified tip/);
    wrongSigner = false;
    await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: () => {
      let reads = 0;
      observedGap = () => ++reads === 1 ? 1 - tipLag : 2 - tipLag;
    } }), /request a fresh quote/);
    assert.equal(signed, 0);
    assert.equal(agg.calls, before);
    observedGap = () => 1 - tipLag;
    await strict.burn(admitted.returnId, signer, { b1: admission, showPrice: () => {} });
    assert.equal(signed, 1);

    // Refill immediately after a certified seal. Feed the slot-5 proof from the simulated vault.
    chain.lastSealHeight = BigInt(chain.blocks.length);
    const state = chain.vault.state();
    chain.vault.setState(state.deposits, 1n, 63n, state.outstanding, state.head, state.previousHead, [], []);
    await chain.mine([]);
    await chain.mine([]);
    observedGap = () => 0;
    const { inclusionBlock, paidBlock } = settlementHeights(chain.lastSealHeight, chain.lastSealHeight, blockRate!);
    assert.equal(inclusionBlock - chain.lastSealHeight, 12n);
    assert.equal(paidBlock - chain.lastSealHeight, 13n);
    const id = hex(admitted.returnId);
    const endpoint = (await strict.certifiedSettlementEndpoint())!;
    const calldata = HE(ascii('redeemRecovered(bytes)')).slice(0, 4);
    await strict.bindFinalSettlement((await strict.journal.ret(id))!, {
      calldata, head: endpoint.head, next: endpoint.segment, requiredSignerEpoch: 0n, event: null,
      shape: { ...row('redeemRecovered', 0, 0).max, calldataBytes: calldata.length },
    }, endpoint);
    const opened = await strict.checkFinalSettlement(id, calldata);
    assert.deepEqual(opened, { inclusionBlock, paidBlock, durationMs: 65_000n });
    while (chain.blocks.at(-1)!.header.number < inclusionBlock - 2n - BigInt(tipLag)) await chain.mine([]);
    assert.equal((await strict.checkFinalSettlement(id, calldata))?.inclusionBlock, inclusionBlock);
    await chain.mine([]);
    await assert.rejects(strict.checkFinalSettlement(id, calldata), /last qualified settlement inclusion block has closed/);
    while (chain.blocks.at(-2)!.header.number < paidBlock - 1n) await chain.mine([]);
    assert.equal((await strict.checkFinalSettlement(id, calldata, undefined, true))?.paidBlock, paidBlock);
    await chain.mine([]);
    await assert.rejects(strict.checkFinalSettlement(id, calldata, undefined, true), /certified Paid was not observable/);
    return;
  }
  const altered = structuredClone(strictOptions.pins.b1Admission!);
  const modified = structuredClone(altered);
  modified.fee!.bounds!.maxTimeMs++;
  const other = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: modified } });
  await assert.rejects(other.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }),
    /fee bounds differ from the release binding/);
  for (const baseFeeRule of [undefined, 'd2-protocol-maximum']) {
    const old = structuredClone(altered);
    Object.assign(old.fee!.bounds!, { baseFeeRule });
    const refused = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: old } });
    await assert.rejects(refused.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }),
      { rule: 'CapacityPreflight', message: /predates deployment-bound fees/ });
  }
  for (const specification of [{}, { ...HOLDER_COMMITMENT_SPECIFICATION,
    'docs/design/nb2-continuation-v1.1-holder-commitment.md': '9'.repeat(64) }]) {
    const fee = { ...altered.fee!, binding: { ...binding, specification } };
    const peak = { ...altered.peak!, binding: { ...binding, specification } };
    const unbound = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: {
      ...altered, fee, peak, expectedBinding: b1CalibrationDigest(fee.binding),
    } } });
    await assert.rejects(unbound.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }),
      { rule: 'CapacityPreflight', message: /bind the approved holder commitment/ });
  }
  altered.fee!.binding.blockPolicySha256 = '0x' + '66'.repeat(32);
  altered.peak!.binding.blockPolicySha256 = altered.fee!.binding.blockPolicySha256;
  const mismatched = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: altered } });
  await assert.rejects(mismatched.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }),
    { rule: 'CapacityPreflight', message: /does not bind/ });
  const burned = agg.calls;
  const plan = () => strict.planReturn(token, payer.address, payer.address, { admission: { b1: admission } });
  await assert.rejects(strict.planReturn(token, payer.address, payer.address), refusal);
  const noBudget = structuredClone(admission);
  Reflect.deleteProperty(noBudget.limits, 'feeBudget');
  await assert.rejects(strict.planReturn(token, payer.address, payer.address, { admission: { b1: noBudget } }), refusal);
  const foreign = new Journal(opts.journal, new Uint8Array(32).fill(0x75));
  const nonce = await strict.evm.nonce(payer.address);
  const destination = new Uint8Array(20).fill(0x76);
  const makeSend = async (chainId: bigint) => {
    const tx = await signTx(payer, { chainId, nonce, to: destination, data: new Uint8Array(), value: 0n,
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
  await assert.rejects(plan(), { rule: 'CapacityPreflight', message: /local signed nonces/ });
  await chain.mine([Uint8Array.from(Buffer.from(pending.raw.slice(2), 'hex'))]);
  await chain.mine([]);
  const admitted = await plan();
  assert.ok(admitted.price);
  const gasBudget = admitted.price.totalFee;
  chain.balances.set(toHex(payer.address), gasBudget - 1n);
  let signed = 0;
  const signer = { publicKey: owner.publicKey, signUnlock: async (bytes: Uint8Array) => { signed++; return owner.signUnlock(bytes); } };
  await t.test('checks D2 intervals and the authenticated forced-gas reservation before signing', async () => {
    const release = strictOptions.pins.b1Admission!;
    const wrongProfile = Buffer.from(JSON.stringify({ maxGas: 182_732_739, systemGas: 124_732_739, forcedGas: 0, ordinaryCapacity: 58_000_000 }));
    const forcedProfile = { maxGas: 184_832_739, systemGas: 124_732_739, forcedGas: 100_000, ordinaryCapacity: 60_000_000 };
    type Policy = NonNullable<Parameters<typeof NativeBridgeV2.open>[0]['pins']['b1Admission']>;
    const openWithPolicy = async (mutate: (policy: Policy) => void) => {
      const policy = structuredClone(release);
      mutate(policy);
      policy.fee!.binding.admissionBoundsSha256 = b1CalibrationDigest({ fee: policy.fee!.bounds, peak: policy.peak!.bounds });
      policy.peak!.binding = policy.fee!.binding;
      policy.expectedBinding = b1CalibrationDigest(policy.fee!.binding);
      const other = await NativeBridgeV2.open({ ...strictOptions, pins: { ...strictOptions.pins, b1Admission: policy } });
      other.evm.call = strict.evm.call;
      other.evm.fees = strict.evm.fees;
      return other;
    };
    const pinProfile = (policy: Policy, profile: Uint8Array) => {
      policy.generationProfile = profile;
      policy.fee!.binding.blockPolicySha256 = hex(sha256(profile));
    };
    const mutations: [string, (policy: Policy) => void][] = [
      ['D2 denominator must be 8', ({ fee }) => {
        const [range] = fee!.bounds!.erc20Reference!.d2!;
        fee!.bounds!.erc20Reference!.d2 = [{ ...range, throughBlock: Number(throughBlock) - 1 }, { ...range, denominator: 9 }];
      }],
      ['ordinary gas capacity differs', ({ fee }) => { fee!.bounds!.erc20Reference!.ordinaryGasCapacity = 58_000_000; }],
      ['ordinary gas capacity differs', (policy) => {
        pinProfile(policy, wrongProfile);
        policy.fee!.bounds!.erc20Reference!.ordinaryGasCapacity = 58_000_000;
      }],
      ['ordinary gas capacity differs', (policy) => {
        pinProfile(policy, Buffer.from(JSON.stringify({ ...forcedProfile, maxGas: 184_732_739 })));
      }],
      ['mismatched B1 generation profile', (policy) => { policy.generationProfile = wrongProfile; }],
      ['D2 fee policy exceeds', ({ fee }) => { fee!.bounds!.erc20Reference!.d2![0].floorWei = '2000001'; }],
      ['D2 fee policy ends before', ({ fee }) => { fee!.bounds!.erc20Reference!.d2![0].throughBlock--; }],
    ];
    chain.balances.set(toHex(payer.address), live);
    for (const [message, mutate] of mutations) {
      const other = await openWithPolicy(mutate);
      const expected = { rule: 'CapacityPreflight', message: new RegExp(message) };
      await assert.rejects(other.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }), expected);
      await assert.rejects(other.burn(admitted.returnId, signer, { b1: admission }), expected);
      assert.equal(signed, 0);
    }
    chain.baseFeePerGas = 2_000_001n;
    await chain.mine([]);
    await chain.mine([]);
    await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission }), /certified parent exceeds the D2 projection/);
    assert.equal(signed, 0);
    assert.equal(agg.calls, burned);
    chain.baseFeePerGas = 2_000_000n;
    await chain.mine([]);
    await chain.mine([]);
    const forced = await openWithPolicy((policy) => pinProfile(policy, Buffer.from(JSON.stringify(forcedProfile))));
    assert.ok((await forced.planReturn(token, payer.address, payer.address, { admission: { b1: admission } })).price);
    assert.ok((await plan()).price);
    chain.balances.set(toHex(payer.address), gasBudget - 1n);
  });
  await t.test('requires authenticated zero spacing before the first seal', async () => {
    assert.equal(chain.vault.state().segment, 0n);
    const release = strictOptions.pins.b1Admission!;
    const pacedBinding = { ...binding, sealSpacingBlocks: 11 };
    chain.balances.set(toHex(payer.address), live);
    for (const sealSpacingBlocks of [11, 0, undefined]) {
      const other = await NativeBridgeV2.open({ ...strictOptions, pins: {
        ...strictOptions.pins, sealSpacingBlocks, b1Admission: {
          ...release, expectedBinding: b1CalibrationDigest(pacedBinding),
          fee: { ...release.fee!, binding: pacedBinding }, peak: { ...release.peak!, binding: pacedBinding },
        },
      } });
      other.evm.call = strict.evm.call;
      other.evm.fees = strict.evm.fees;
      const expected = { rule: 'CapacityPreflight', message: sealSpacingBlocks === 11
        ? /holder policy seal spacing differs/ : /lacks matching authenticated deployment seal spacing/ };
      await assert.rejects(other.planReturn(token, payer.address, payer.address, { admission: { b1: admission } }), expected);
      await assert.rejects(other.burn(admitted.returnId, signer, { b1: admission, showPrice: () => {} }), expected);
      assert.equal(signed, 0);
      assert.equal(agg.calls, burned);
    }
    chain.balances.set(toHex(payer.address), gasBudget - 1n);
  });
  await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: () => assert.fail('refused price') }), refusal);
  assert.equal(signed, 0);
  assert.equal(agg.calls, burned);
  assert.equal((await strict.journal.ret(hex(admitted.returnId)))!.status, 'planned');
  await strict.verifyToken(token);
  chain.balances.set(toHex(payer.address), live);
  await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: (price) => {
    assert.equal(price.sealDeadline, 64n);
    delay = price.holderWindowMs;
  } }), { rule: 'CapacityPreflight', message: /quote expired/ });
  delay = 0;
  const saneHead = await strict.evm.saneHead();
  let head = saneHead;
  const liveHead = t.mock.method(strict.evm, 'saneHead', async () => head);
  await assert.rejects(strict.burn(admitted.returnId, signer, { b1: admission, showPrice: (price) => {
    head = throughBlock - BigInt(price.blocks) + 1n;
  } }), /does not cover the remaining time or blocks/);
  liveHead.mock.restore();
  chain.balances.set(toHex(payer.address), gasBudget);
  admission.limits.feeBudget = gasBudget;
  assert.equal(signed, 0);
  assert.equal(agg.calls, burned);
  const result = await strict.burn(admitted.returnId, signer, { b1: admission, showPrice: (price) => {
    assert.equal(signed, 0);
    assert.equal(price.totalFee, gasBudget);
    assert.match(price.marketFeeDisclosure, /competes with other EVM transactions at market fees/);
    assert.ok(price.marketFeeDisclosure.includes(`${price.blocks} blocks at a base fee up to ${checkedFee.baseFeeCeilingWei} wei/gas`));
    assert.match(price.marketFeeDisclosure, /Wait for fees to fall or explicitly fund new terms after the quote expires/);
    assert.equal(price.marketFeeDisclosure, admitted.price!.marketFeeDisclosure);
  } });
  assert.ok(result.burned.length > token.length);
  assert.equal(signed, 1);
  assert.equal(agg.calls, burned + 1);
});
}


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
