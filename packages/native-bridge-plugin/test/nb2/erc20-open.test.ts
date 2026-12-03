import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { gunzipSync } from 'node:zlib';
import { sha256 } from '@noble/hashes/sha2.js';
import { b1CalibrationDigest, HOLDER_COMMITMENT_SPECIFICATION, MAX_BASE_FEE, type AdmissionBinding, type FeeEnvelope, type PeakWindowEnvelope } from '../../src/nb2/admission.js';
import { toHex } from '../../src/bytes.js';
import { addressWord, decodeBytesReturn } from '../../src/nb2/abi.js';
import { ERC20_PROFILE_HASH, IMPORTED_TIP_PROFILE_HASH, NativeBridgeV2, type RedeemOptions, type ReturnAdmission } from '../../src/nb2/bridge.js';
import { ascii, u256 } from '../../src/nb2/cbor.js';
import { decodeConfig, domainOf, PRODUCTION_PARAMS } from '../../src/nb2/config.js';
import { HE } from '../../src/nb2/crypto.js';
import { decodeReceiptBacking, depositedData, TOPIC } from '../../src/nb2/deposit.js';
import { LocalKeySigner, decodeSignedTx, replacementBid, signTx } from '../../src/nb2/evm.js';
import { Journal, MemoryJournalStore, continuationReserve, payerNonceLimit } from '../../src/nb2/journal.js';
import { WalletError } from '../../src/nb2/errors.js';
import { quoteErc20Call, quoteRecoveryGapBatch, quoteScheduledRecoveryFee, quoteScheduledRecoveryRuns,
  type RecoveryCalibrationRange, type RecoveryShape } from '../../src/nb2/recovery-cost.js';
import { RpcError, type JsonRpc } from '../../src/nb2/rpc.js';
import { recoveryGeneration, RecoverySession, RecoveryAuthority } from '../../src/nb2/recovery.js';
import { recoveryRpcSource } from '../../src/nb2/rpc.js';
import { evidenceOf } from '../../src/nb2/verify.js';
import { genesisHead } from '../../src/nb2/segment.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { decodeUc } from '../../src/nb2/trust.js';
import { nextEpoch } from '../rootfixture.js';
import { successor } from './certification-fixtures.js';
import { FakeAggregator, evmAccount, key, roundNow, setup } from './world.js';

const hex = (b: Uint8Array) => `0x${toHex(b)}`;
const bytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), 'hex'));
const selector = (s: string) => hex(HE(ascii(s)).subarray(0, 4));
type RpcLog = { address: string; topics: string[]; data: string };

/** Runtime code, config calls and the two activation logs captured from an Anvil deployment. */
const deployment = JSON.parse(gunzipSync(readFileSync(new URL(
  '../../../../protocol/vectors/erc20-nb2/sdk-deployment.json.gz', import.meta.url,
))).toString('utf8')) as {
  factory: string; generation: string; genesis: { hash: string }; code: Record<string, string>;
  vaultInitcodeHash: string; recoveryInitcodeHash: string;
  assets: { vault: string; token: string; recovery: string; config: string }[];
  activation: { logs: RpcLog[] };
};

async function world() {
  const w = await setup(bytes(`0x${IMPORTED_TIP_PROFILE_HASH}`));
  const a = deployment.assets[1];
  const gamma = decodeBytesReturn(bytes(a.config));
  const cfg = decodeConfig(gamma, PRODUCTION_PARAMS);
  assert.equal(toHex(cfg.semanticProfileHash), ERC20_PROFILE_HASH);
  assert.equal(hex(cfg.rootGenesis), hex(w.root.pin));
  assert.equal(hex(cfg.erc20!.token), a.token.toLowerCase());
  const payer = evmAccount(w.chain, 'ERC20 fixture payer');
  const factory = deployment.factory.toLowerCase();
  const call = async (logs: RpcLog[]) => {
    w.chain.coldCall = async () => logs.map((l) => ({
      address: bytes(l.address), topics: l.topics.map(bytes), data: bytes(l.data),
    }));
    const nonce = await w.chain.call<string>('eth_getTransactionCount', [hex(payer.address), 'pending']);
    const tx = await signTx(payer, { chainId: cfg.chainId, nonce: BigInt(nonce), to: bytes(factory), data: new Uint8Array(),
      value: 0n, gas: 150_000n, maxFeePerGas: 20n, maxPriorityFeePerGas: 1n });
    const number = BigInt(w.chain.blocks.length);
    await w.chain.mine([tx.raw]);
    await w.chain.mine([]);
    w.chain.coldCall = undefined;
    return { tx: tx.hash, number };
  };
  const tip = await successor(w.root, roundNow() + 1n);
  w.chain.certificateAuthority = { root: tip, epoch: 2n };
  const activation = await call(deployment.activation.logs);
  const activationRound = decodeUc(w.chain.blocks[Number(activation.number)].uc!).unicitySeal.rootChainRoundNumber;
  const agg = new FakeAggregator(tip, false, 2n);

  let preview: 'exact' | 'blocked' = 'exact';
  let badDependency = -1;
  let finalNonce = 0n;
  let pendingNonce: bigint | undefined;
  const dependencies = [new Uint8Array(20).fill(0x76), new Uint8Array(20).fill(0x77), bytes('0xff00000000000000000000000000000000000002')];
  const dependencyCode = dependencies.map((_, i) => Uint8Array.of(0x60, i));
  let probes = 0;
  const rpc: JsonRpc = {
    async call<T>(method: string, params: unknown[]): Promise<T> {
      if (method === 'eth_getCode' && typeof params[0] === 'string') {
        const helper = dependencies.findIndex((address) => hex(address) === params[0]);
        if (helper !== -1) return (helper === badDependency ? '0x600f' : hex(dependencyCode[helper])) as T;
        const runtime = deployment.code[params[0].toLowerCase()];
        if (runtime) return runtime as T;
      }
      if (method === 'eth_getTransactionCount' && params[1] === 'finalized') return ('0x' + finalNonce.toString(16)) as T;
      if (method === 'eth_getTransactionCount' && params[1] === 'pending' && pendingNonce !== undefined) return ('0x' + pendingNonce.toString(16)) as T;
      if (method === 'eth_getBlockByNumber' && params[0] === '0x0') return deployment.genesis as T;
      if (method === 'eth_call') {
        const { to, data, gas } = params[0] as { to: string; data: string; gas?: string };
        if (to === a.recovery.toLowerCase()) {
          if (data === selector('RECEIPTS()')) return hex(addressWord(dependencies[0])) as T;
          if (data === selector('LINEAGE()')) return hex(addressWord(dependencies[1])) as T;
          const helper = ['RECEIPTS_HASH()', 'LINEAGE_HASH()', 'REGISTRY_HASH()'].findIndex((getter) => data === selector(getter));
          if (helper !== -1) return hex(HE(dependencyCode[helper])) as T;
        }
        if (to === factory) {
          if (data === selector('config(address)') + toHex(addressWord(cfg.erc20!.token))) return a.config as T;
          if (data === selector('VAULT_INITCODE_HASH()')) return deployment.vaultInitcodeHash as T;
          if (data === selector('RECOVERY_INITCODE_HASH()')) return deployment.recoveryInitcodeHash as T;
          if (data === selector('GENERATION()')) return deployment.generation as T;
          if (data === selector('PINS()')) return hex(cfg.erc20!.pins) as T;
        }
        if (to === a.vault.toLowerCase()) {
          if (data === selector('config()')) return a.config as T;
          if (data === selector('state()')) return hex(new Uint8Array(192)) as T;
          if (data.startsWith(selector('previewPayout(address,uint256)'))) {
            assert.equal(gas, '0x55730');
            probes++;
            const result = selector(preview === 'exact' ? 'PayoutPreviewPassed()' : 'TokenCallFailed()');
            throw new RpcError(200, 3, 'execution reverted', result);
          }
        }
      }
      return w.chain.call<T>(method, params);
    },
  };
  const options = () => {
    const opts = w.options('ERC20 deployment fixture');
    return { ...opts, unsafeTestTrust: false, rpc, aggregator: agg, refreshTrust: async () => tip.trust, pins: { ...opts.pins,
      gamma, build: 'production' as const, disposableTestnet: true, deploymentBlock: activation.number,
      vaultRuntimeCodeHash: HE(bytes(deployment.code[a.vault.toLowerCase()])),
      erc20: { factory: bytes(factory), factoryRuntimeHash: HE(bytes(deployment.code[factory])),
        vaultInitcodeHash: bytes(deployment.vaultInitcodeHash), recoveryInitcodeHash: bytes(deployment.recoveryInitcodeHash),
        activationTx: activation.tx, fundingQualified: true, payoutLogs: [{ topics: 3, dataLength: 32 }] },
    } };
  };
  return { agg, a, cfg, call, chain: w.chain, payer, tip, activationRound, options, blockRecipient: () => { preview = 'blocked'; }, allowRecipient: () => { preview = 'exact'; }, probes: () => probes,
    setBadDependency: (value: number) => { badDependency = value; }, finalized: (nonce: bigint) => { finalNonce = nonce; },
    pending: (nonce?: bigint) => { pendingNonce = nonce; } };
}

test('normal ERC20 open authenticates the second deployed activation and refreshes genesis-only trust', async () => {
  const x = await world();
  const opts = x.options();
  assert.equal(opts.trust.history.tip?.epoch, 1n);
  let refreshed = 0;
  const bridge = await NativeBridgeV2.open({ ...opts, refreshTrust: async () => { refreshed++; return x.tip.trust; } });
  assert.equal(refreshed, 1);
  assert.equal(hex(bridge.cfg.vault), x.a.vault.toLowerCase());
  assert.equal(await bridge.verifyWithTrust(async (trust) => trust.history.tip?.epoch), 2n);

  const closed = await nextEpoch(x.tip, x.activationRound, 4, 56);
  await assert.rejects(NativeBridgeV2.open({ ...x.options(), refreshTrust: async () => closed.trust }), { rule: 'DepositUC' });
});

test('a rate-limited ERC20 approval is reconciled before the deposit can be sent', async () => {
  const x = await world();
  const opts = x.options();
  const journal = new MemoryJournalStore();
  const token = x.a.token.toLowerCase();
  const vault = x.a.vault.toLowerCase();
  const sends: string[] = [];
  const receiptReads: string[] = [];
  let allowance = 0n;
  const rpc: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_call') {
      const { to, data } = params[0] as { to: string; data: string };
      if (to === token && data.startsWith(selector('allowance(address,address)'))) return hex(u256(allowance)) as T;
    }
    if (method === 'eth_getTransactionReceipt') receiptReads.push(String(params[0]));
    if (method === 'eth_sendRawTransaction') {
      const raw = String(params[0]);
      sends.push(raw);
      if (sends.length <= 2) throw new RpcError(429, 0, 'rate limit');
      const result = await opts.rpc.call<T>(method, params);
      if (hex(decodeSignedTx(bytes(raw)).request.to) === token) allowance = 10n;
      return result;
    }
    return opts.rpc.call<T>(method, params);
  } };
  const open = () => NativeBridgeV2.open({ ...opts, journal, rpc });
  const first = await open();
  const plan = await first.planDeposit(10n, localOwner(key('rate-limited approval owner')).publicKey, 10n);
  x.chain.coldCall = async (_vault, to) => hex(to) === token ? [] : hex(to) === vault ? [{
    address: to, topics: [TOPIC.ERC20Deposited, u256(1n), addressWord(x.cfg.erc20!.token)],
    data: depositedData(first.domain, plan.amount, plan.rho, plan.firstOwner),
  }] : undefined;

  await assert.rejects(first.submitDeposit(plan, x.payer), { reason: 'Unconfirmed', message: /approval.*reconcile/ });
  const pending = (await first.journal.deposit(plan.intent))!;
  const approval = pending.approvalSends![0];
  assert.equal(hex(decodeSignedTx(bytes(approval.raw)).request.to), token);
  assert.deepEqual(pending.sends, []);
  assert.deepEqual(sends, [approval.raw]);

  const reopened = await open();
  receiptReads.length = 0;
  await assert.rejects(reopened.submitDeposit(plan, x.payer), { reason: 'Unconfirmed' });
  assert.ok(receiptReads.includes(approval.hash));
  assert.deepEqual(sends, [approval.raw, approval.raw]);
  assert.deepEqual(await reopened.journal.deposit(plan.intent), pending);

  await assert.rejects(reopened.submitDeposit(plan, x.payer), { reason: 'Unconfirmed' });
  assert.deepEqual(sends, [approval.raw, approval.raw, approval.raw]);
  assert.equal((await reopened.submitDeposit(plan, x.payer)).depositNumber, 1n);
  assert.equal(sends.length, 4);
  assert.equal(hex(decodeSignedTx(bytes(sends[3])).request.to), vault);
  assert.deepEqual((await reopened.journal.deposit(plan.intent))!.approvalSends, []);
});

async function heldPair(store = new MemoryJournalStore()) {
  const x = await world();
  const bridge = await NativeBridgeV2.open({ ...x.options(), journal: store });
  const owner = localOwner(key('ERC20 batch owner'));
  const first = await bridge.planDeposit(10n, owner.publicKey, 10n);
  const second = await bridge.planDeposit(20n, owner.publicKey, 20n);
  await x.call([first, second].map((plan, i) => ({
    address: x.a.vault.toLowerCase(), topics: [hex(TOPIC.ERC20Deposited), hex(u256(i + 1)), hex(addressWord(x.cfg.erc20!.token))],
    data: hex(depositedData(bridge.domain, plan.amount, plan.rho, plan.firstOwner)),
  })));
  assert.equal((await bridge.submitDeposit(second, x.payer)).depositNumber, 2n);
  const collected = await bridge.collectDepositProof(second.intent);
  assert.equal(decodeReceiptBacking(collected.reason).proof.logIndex, 1n);
  const held = await bridge.mint(second.intent);
  assert.equal((await bridge.verifyToken(held)).amount, 20n);

  await bridge.submitDeposit(first, x.payer);
  await bridge.collectDepositProof(first.intent);
  const firstHeld = await bridge.mint(first.intent);
  return { x, bridge, owner, held, firstHeld, store };
}

function admissionFor(x: Awaited<ReturnType<typeof world>>): NonNullable<ReturnAdmission['erc20Recovery']> {
  const graph = {
    salt: x.cfg.erc20!.generation, pins: x.cfg.erc20!.pins, recovery: bytes(x.a.recovery),
    runtimeHash: HE(bytes(deployment.code[x.a.recovery.toLowerCase()])),
    vaultRuntimeHash: x.options().pins.vaultRuntimeCodeHash,
  };
  const ranges: RecoveryCalibrationRange[] = [];
  const range = (entry: RecoveryShape['entry'], operations: number, gaps: number) => ranges.push({
    minReceiptBytes: entry === 'run' ? 0 : 1, execution: 1_000_000n,
    max: { entry, operations, gaps, receiptBytes: 65_536, calldataBytes: 393_216, pages: 32, openingBytes: 393_216 },
  });
  for (let operations = 1; operations <= 16; operations++) range('run', operations, 0);
  for (let gaps = 0; gaps <= 128; gaps++) {
    if (gaps !== 0) range('advanceGaps', 0, gaps);
    range('redeemRecovered', 0, gaps);
  }
  return { deployment: graph, calibration: { ...graph, ranges },
    limits: { signedBytes: 524_288, calldataBytes: 393_216, gas: 24_000_000n, maxNonce: 255n,
      maxFeePerGas: 30n, maxPriorityFeePerGas: 2n, balance: 10n ** 20n, feeBudget: 10n ** 20n },
    backlog: { duringProgress: 3n, peakSeals: 1n, elapsedMs: 1000n, receiptP99Ms: 1000n,
      advancePeakSeals: 1n, finalInclusionMs: 25n, finalPeakSeals: 1n, qualifiedForMs: 200_000n },
    signingBounds: { feeWindowMs: 400_000n, progressWindowMs: 100_000n, maxRunCalls: 2, advanceWindowMs: 2000n },
    ordinaryAttempts: { attemptsBeforeFallback: 1n, inclusionMs: 1000n },
    ordinaryRanges: [{ maxEvidenceBytes: 100_000, maxOperations: 16, maxGaps: 64n, execution: 4_000_000n }],
  };
}

const recipient = bytes('0x' + 'ab'.repeat(20));

test('the second deposit in one certified receipt mints and the bridge prices the ERC20 burn before calling the signer', async () => {
  const { x, bridge, owner, held } = await heldPair();
  const input = admissionFor(x);
  const admission = { erc20Recovery: input };
  await assert.rejects(bridge.planReturn(held, recipient, x.payer.address, { admission: {
    erc20Recovery: { ...input, limits: { ...input.limits, feeBudget: 16_000_000n } },
  } }), /insufficient authorized fee budget/);
  const planned = await bridge.planReturn(held, recipient, x.payer.address, { admission });
  assert.ok(planned.record.recovery?.ordinary);
  const capped = await bridge.planReturn(held, recipient, x.payer.address, { admission: {
    erc20Recovery: { ...input, limits: { ...input.limits, gas: 4_000_000n } },
  } });
  assert.equal(capped.gasLimit, 0n);
  assert.equal(capped.record.recovery?.ordinary, undefined);
  assert.equal(planned.record.recovery.progressEnd, '3');
  let signatures = 0;
  const signer = { ...owner, signUnlock: (hash: Uint8Array) => { signatures++; return owner.signUnlock(hash); } };
  let called = false;
  await assert.rejects(bridge.burn(planned.returnId, signer, {
    recover: async () => {
      called = true;
      return { ...planned.record.recovery!, runCuts: [], calls: '0', totalFee: '0' };
    },
  }), /bounded ERC20 continuation quote/);
  assert.equal(called, false);
  await assert.rejects(bridge.burn(planned.returnId, signer, { erc20Recovery: {
    ...input, calibration: { ...input.calibration, ranges: input.calibration.ranges.filter((r) => r.max.entry !== 'run') },
  } }), /indivisible run operation/);
  const singletonRuns = input.calibration.ranges.filter((r) => r.max.entry !== 'run' || r.max.operations === 1);
  await assert.rejects(bridge.burn(planned.returnId, signer, { erc20Recovery: {
    ...input, calibration: { ...input.calibration, ranges: singletonRuns }, signingBounds: { ...input.signingBounds!, maxRunCalls: 1 },
  } }), /Run schedule exceeds the qualified progress window/);
  for (let helper = 0; helper < 3; helper++) {
    x.setBadDependency(helper);
    await assert.rejects(bridge.burn(planned.returnId, signer, admission), /pinned hash/);
    assert.equal(signatures, 0);
  }
  x.setBadDependency(-1);
  const before = x.agg.calls;
  x.blockRecipient();
  await assert.rejects(bridge.burn(planned.returnId, signer, admission), { reason: 'RecipientRefused' });
  assert.equal(signatures, 0);
  assert.equal((await bridge.journal.ret(hex(planned.returnId)))?.status, 'planned');
  assert.equal(x.agg.calls, before);
});

for (const scenario of ['resume', 'replace', 'peer-complete'] as const) {
test({
  resume: 'B1 recoverStep resumes a signed Run after indexing with zero replacements',
  replace: 'deployment-bound WUCT pauses a pending Run above the ceiling, then resumes and certifies one payout',
  'peer-complete': 'B1 ERC20 lower Run after peer Complete requires indexed bids and a live tip before broadcasting',
}[scenario], async (t) => {
  const replace = scenario !== 'resume';
  const deploymentBound = scenario === 'replace';
  const sample = JSON.parse(readFileSync(new URL('../../../../tests/nb2-journal/d2-deployment-bound.json', import.meta.url), 'utf8'));
  const generationProfile = readFileSync(new URL('../../../../tests/nb2-journal/b1-profile.json', import.meta.url));
  const ceiling = deploymentBound ? BigInt(sample.baseFeeCeilingWei) : MAX_BASE_FEE;
  const firstTip = deploymentBound ? BigInt(sample.inclusionTipWei) : 1n;
  const firstFee = ceiling + firstTip;
  const replacementFee = replacementBid(firstFee);
  const replacementTip = replacementBid(firstTip);
  const store = new MemoryJournalStore();
  const { x, owner, held } = await heldPair(store);
  const input = admissionFor(x);
  const ranges = input.calibration.ranges.filter(({ max }) => max.entry === 'run' ? max.operations === 1 :
    max.gaps <= (max.entry === 'advanceGaps' ? 3 : 2)).map((row) => ({ ...row, max: { ...row.max, receiptBytes: 26_489 },
    maxGas: 24_000_000n, maxSignedBytes: 524_288 }));
  const opts = x.options();
  const tokenCode = Uint8Array.of(0x60, 7);
  x.chain.code.set(toHex(x.cfg.erc20!.token), tokenCode);
  const word = '0x' + '99'.repeat(32);
  const walletRevision = 'a'.repeat(40);
  const reference = x.chain.blocks[deploymentBound ? x.chain.blocks.length - 2 : 0];
  const throughBlock = reference.header.number + 1579n;
  const feeBounds: NonNullable<FeeEnvelope['bounds']> = {
    evidenceSha256: word, assetClass: 'erc20-exact', baseFeeRule: deploymentBound ? 'd2-deployment-bound' : 'd2-protocol-maximum',
    baseFeeCeilingWei: String(ceiling), inclusionTipWei: String(firstTip), replacementFeeCapWei: replace ? String(replacementFee) : '0',
    maxReplacementsPerNonce: replace ? 1 : 0, maxCalls: 200, maxBlocks: 1579, maxTimeMs: 200_000,
    maxBlocksInWindow: { burst: 40, periodMs: 1_000, perPeriod: 1 }, ordinaryAttempts: 0,
    erc20Reference: { block: Number(reference.header.number), blockHash: hex(deploymentBound ? reference.hash : x.cfg.executionGenesis),
      baseFeeWei: String(reference.header.baseFeePerGas), throughBlock: Number(throughBlock),
      ordinaryGasCapacity: sample.ordinaryGasCapacity, liveFeeWei: '0', liveTipWei: '0',
      ...(deploymentBound ? { d2: [{ throughBlock: Number(throughBlock), maxOrdinaryGas: sample.ordinaryGasCapacity / 2,
        floorWei: String(ceiling), denominator: sample.denominator }] } : {}) },
  };
  const peakBounds: NonNullable<PeakWindowEnvelope['bounds']> = {
    evidenceSha256: word, holderWindowMs: 10_000, observationAgeMs: 2000, serviceHorizonMs: 200_000, arrivals: { burst: 0, periodMs: 200, perPeriod: 1 },
    restoreMs: 1, burnMs: 1, importMs: 1, ordinaryMs: 0, runMs: 1, advanceMs: 1, finalMs: 1, refreshMs: 0, maxRunCalls: 32, advanceBatch: 3,
  };
  const binding: AdmissionBinding = {
    genesis: hex(x.cfg.executionGenesis), gammaSha256: hex(sha256(opts.pins.gamma)), vaultRuntime: hex(opts.pins.vaultRuntimeCodeHash),
    sealSpacingBlocks: 0,
    verifierRuntime: hex(x.cfg.verifierCodeHash), recoveryRuntime: hex(input.deployment.runtimeHash), recoveryPins: hex(input.deployment.pins),
    profileSha256: hex(x.cfg.semanticProfileHash), blockPolicySha256: hex(sha256(generationProfile)), receiptRule: word, emitterDigest: word, walletRevision,
    specification: HOLDER_COMMITMENT_SPECIFICATION,
    calibrationSha256: b1CalibrationDigest({ ranges, ordinaryRanges: [] }), token: hex(x.cfg.erc20!.token),
    tokenRuntime: hex(HE(tokenCode)),
    ...(deploymentBound ? { admissionBoundsSha256: b1CalibrationDigest({ fee: feeBounds, peak: peakBounds }) } : {}),
    receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, signedBytes: 524_288, calldataBytes: 393_216, peerSignedBytes: 524_288, frameBytes: 1_048_576 },
  };
  const bridgeOptions: Parameters<typeof NativeBridgeV2.open>[0] = { ...opts, now: () => Number(x.chain.blocks.at(-2)!.header.timestamp) * 1000, journal: store, pins: { ...opts.pins, sealSpacingBlocks: 0, b1Admission: {
    walletRevision, generationProfile, expectedBinding: b1CalibrationDigest(binding),
    fee: { schema: 'unicity-nb2-fee-v1', qualification: 'qualified', binding, bounds: feeBounds },
    peak: { schema: 'unicity-nb2-peak-v1', qualification: 'qualified', binding, bounds: peakBounds },
  } } };
  const bridge = await NativeBridgeV2.open(bridgeOptions);
  const header = bridge.evm.headerByNumber.bind(bridge.evm);
  bridge.evm.headerByNumber = (n) => n === 0n ? Promise.resolve({ header: x.chain.blocks[0].header, hash: x.cfg.executionGenesis }) : header(n);
  bridge.evm.vaultHeadAt = async () => ({ segment: 0n, population: 0n, head: genesisHead(bridge.domain, 64n) });
  x.finalized(await bridge.evm.nonce(x.payer.address, 'latest'));
  x.chain.fund(x.payer.address, 10n ** 29n);
  const b1 = { ...input, calibration: { ...input.calibration, ranges }, ordinaryRanges: [], feeWindowMs: 200_000n, ordinaryAttempts: 0n,
    limits: { ...input.limits, maxFeePerGas: replace ? replacementFee : firstFee, maxPriorityFeePerGas: replace ? replacementTip : firstTip,
      maxTransactionFee: 10n ** 27n, feeBudget: 10n ** 29n, balance: 10n ** 29n } };
  const plan = await bridge.planReturn(held, recipient, x.payer.address, { admission: { b1 } });
  assert.deepEqual(plan.record.recovery?.runCuts, [1, 1]);
  assert.equal(plan.record.recovery?.advanceGaps, 3);
  assert.equal(plan.record.recovery?.ordinary, undefined);
  assert.equal(plan.price?.maxFeePerGas, replace ? replacementFee : firstFee);
  assert.equal(plan.price?.maxPriorityFeePerGas, replace ? replacementTip : firstTip);
  if (deploymentBound) b1.limits.feeBudget = plan.price!.totalFee;
  const before = x.agg.calls;
  await assert.rejects(bridge.burn(plan.returnId, owner, { b1: { ...b1, limits: { ...b1.limits, feeBudget: plan.price!.totalFee - 1n } } }), { rule: 'CapacityPreflight' });
  if (deploymentBound) {
    x.chain.balances.set(toHex(x.payer.address), plan.price!.totalFee - 1n);
    await assert.rejects(bridge.burn(plan.returnId, owner, { b1, showPrice: () => assert.fail('refused price') }), { rule: 'CapacityPreflight' });
    x.chain.balances.set(toHex(x.payer.address), plan.price!.totalFee);
  }
  x.blockRecipient();
  await assert.rejects(bridge.burn(plan.returnId, owner, { b1 }), { rule: 'CapacityPreflight' });
  assert.equal(x.agg.calls, before);
  assert.equal((await bridge.journal.ret(hex(plan.returnId)))?.status, 'planned');
  x.allowRecipient();
  const b1Slot = `nb2/b1-payer/v1/${x.cfg.chainId}/${toHex(x.payer.address)}`;
  const checkPayer = bridge.checkErc20Payer.bind(bridge);
  let intercepted = false;
  const prep = t.mock.method(bridge, 'checkErc20Payer', async (...args: Parameters<typeof checkPayer>) => {
    if (!intercepted && (await store.get(b1Slot))?.includes('#prepare:')) {
      intercepted = true;
      assert.equal(args[2], undefined);
      assert.deepEqual(await store.list('nb2/payer/v1/'), []);
      await bridge.journal.claimB1Payer(x.cfg.chainId, x.payer.address, hex(plan.returnId), 'restarted wallet');
    }
    return checkPayer(...args);
  });
  let signerCalls = 0;
  const watched = { publicKey: owner.publicKey, signUnlock: async (bytes: Uint8Array) => {
    signerCalls++;
    return owner.signUnlock(bytes);
  } };
  await assert.rejects(bridge.burn(plan.returnId, watched, { b1, showPrice: () => undefined }), /took the unsigned payer claim/);
  assert.ok(intercepted);
  assert.equal(signerCalls, 0);
  assert.equal(x.agg.calls, before);
  prep.mock.restore();

  const saneHead = bridge.evm.saneHead.bind(bridge.evm);
  let head = await saneHead();
  let marketTip = firstTip + 1n;
  const mockHead = t.mock.method(bridge.evm, 'saneHead', async () => head);
  const mockFees = t.mock.method(bridge.evm, 'fees', async () => ({ baseFee: ceiling, priority: marketTip }));
  await assert.rejects(bridge.burn(plan.returnId, watched, { b1, showPrice: () => undefined }), { rule: 'CapacityPreflight' });
  marketTip = firstTip;
  await assert.rejects(bridge.burn(plan.returnId, watched, {
    b1, showPrice: ({ blocks }) => { head = throughBlock - BigInt(blocks) + 1n; },
  }), { rule: 'CapacityPreflight' });
  assert.equal(signerCalls, 0);
  assert.equal(x.agg.calls, before);
  head = await saneHead();
  const burned = await bridge.burn(plan.returnId, watched, { b1, showPrice: ({ blocks }) => { head = throughBlock - BigInt(blocks); } });
  assert.equal(signerCalls, 1);
  const saved = (await bridge.journal.ret(hex(plan.returnId)))!;
  if (deploymentBound) {
    const window = saved.recovery!.admission!.feeWindow!;
    const omitted = { returnId: saved.returnId, throughBlock: BigInt(window.throughBlock),
      expiresMs: BigInt(window.expiresMs), firstTip, maxReplacementsPerNonce: 1 };
    const loose = { maxFeePerGas: replacementFee + 1n, maxPriorityFeePerGas: replacementTip + 1n };
    head = await saneHead();
    await bridge.checkB1PayoutWindow(saved, true, omitted);
    await bridge.checkErc20FeeWindow(saved, false, { maxFeePerGas: firstFee, maxPriorityFeePerGas: firstTip }, omitted, loose);
    await assert.rejects(bridge.checkErc20FeeWindow(saved, false, loose, omitted, loose), { rule: 'CapacityPreflight' });
    for (const invalid of [{ ...omitted, maxReplacementsPerNonce: 2 }, { ...omitted, firstTip: firstTip + 1n },
      { ...omitted, throughBlock: omitted.throughBlock + 1n }, { ...omitted, expiresMs: omitted.expiresMs + 1n }]) {
      await assert.rejects(bridge.checkB1PayoutWindow(saved, true, invalid), /outside the authenticated deployment fee policy/);
    }
    const fresh = { ...omitted, freshTerms: true as const, baseFeeCeilingWei: ceiling,
      inclusionTipWei: firstTip, replacementFeeCapWei: replacementFee, throughBlock: throughBlock + 10n };
    await assert.rejects(bridge.checkB1PayoutWindow(saved, true, fresh), /require an expired deployment-bound authorization/);
    head = throughBlock;
    await assert.rejects(bridge.checkB1PayoutWindow(saved, true, omitted), /require an expired deployment-bound authorization/);
    await bridge.checkB1PayoutWindow(saved, true, fresh);
    for (const invalid of [{ ...fresh, baseFeeCeilingWei: MAX_BASE_FEE },
      { ...fresh, inclusionTipWei: undefined }, { ...fresh, replacementFeeCapWei: undefined },
      { ...fresh, replacementFeeCapWei: firstFee - 1n }]) {
      await assert.rejects(bridge.checkB1PayoutWindow(saved, true, invalid), /require explicit market fee bounds/);
    }
    await bridge.checkErc20FeeWindow(saved, false, { maxFeePerGas: firstFee, maxPriorityFeePerGas: firstTip }, fresh, loose);
    await assert.rejects(bridge.checkErc20FeeWindow(saved, false, { ...loose, maxPriorityFeePerGas: firstTip }, fresh, loose),
      { rule: 'CapacityPreflight' });
  }
  head = throughBlock - 1n;
  await bridge.checkErc20FeeWindow(saved, false, { maxFeePerGas: firstFee, maxPriorityFeePerGas: firstTip });
  head = throughBlock;
  const bid = { maxFeePerGas: firstFee, maxPriorityFeePerGas: firstTip };
  await assert.rejects(bridge.checkErc20FeeWindow(saved, false, bid), { rule: 'CapacityPreflight' });
  if (!deploymentBound) {
    const renewal = { returnId: saved.returnId, throughBlock: throughBlock + 1n,
      expiresMs: BigInt(saved.recovery!.admission!.feeWindow!.expiresMs), firstTip, maxReplacementsPerNonce: 0 };
    await bridge.checkErc20FeeWindow(saved, false, bid, renewal, bid);
    await assert.rejects(bridge.checkErc20FeeWindow(saved, false, bid, renewal, { ...bid, maxFeePerGas: firstFee - 1n }),
      { rule: 'CapacityPreflight' });
  }
  mockHead.mock.restore();
  mockFees.mock.restore();
  // The certified curve allows the clamp even when the second (under-lock) check sees a live fee this high.
  bridge.evm.fees = async () => ({ baseFee: ceiling - 1n, priority: firstTip });
  assert.ok(2n * (ceiling - 1n) + firstTip > BigInt(saved.recovery!.envelope!.maxFeePerGas));
  const readCall = bridge.evm.call.bind(bridge.evm);
  const vaultViews = new Map([
    [selector('RECOVERY()'), addressWord(input.deployment.recovery)],
    [selector('RECOVERY_RUNTIME()'), input.deployment.runtimeHash],
    [selector('RECOVERY_GENERATION()'), recoveryGeneration(input.deployment.salt, bridge.domain)],
    [selector('RECOVERY_PINS()'), input.deployment.pins],
  ]);
  bridge.evm.call = (to, data, ...rest) => {
    const reply = hex(to) === hex(bridge.cfg.vault) && vaultViews.get(hex(data));
    return reply ? Promise.resolve(reply) : readCall(to, data, ...rest);
  };
  // The world uses the captured ERC20 activation but its EVM storage model belongs to the native vault.
  x.chain.importedTipEpoch = 2n;
  const dir = mkdtempSync(join(tmpdir(), 'b1-live-bid-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const wallet = { bridge, signer: x.payer, trust: x.tip.trust, dir, pins: opts.pins, release: { recovery: {
    salt: hex(input.deployment.salt), address: hex(input.deployment.recovery), runtimeHash: hex(input.deployment.runtimeHash), pins: hex(input.deployment.pins),
    ranges: ranges.map((row) => ({ ...row, execution: String(row.execution), maxGas: String(row.maxGas) })),
    backlog: Object.fromEntries(Object.entries(input.backlog).map(([k, v]) => [k, String(v)])),
  } } };
  const { hasPeerComplete, publishReturnBackup, recoverStep, restoreReturn } = await import(new URL('../../../../wallet/recovery.ts', import.meta.url).href);
  const policy = { ...b1.limits, archives: [] };
  const session = await RecoverySession.create(opts.pins.gamma, evidenceOf(burned.burned),
    new RecoveryAuthority(x.tip.trust, async () => undefined), PRODUCTION_PARAMS, input.deployment);
  if (scenario === 'peer-complete') {
    const backup = join(dir, 'peer-complete.json');
    await publishReturnBackup(wallet, saved, backup);
    const originalRun = await session.run(0, 1, x.tip.trust);
    const runLogs = (packet: typeof originalRun) => [{ address: input.deployment.recovery, topics: packet.event.topics, data: packet.event.data }];
    x.chain.coldCall = async () => runLogs(originalRun);
    const sent = t.mock.method(bridge.evm, 'sendRaw');
    sent.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted send'); });
    assert.equal((await recoverStep(wallet, saved, policy)).state, 'pending');
    const original = decodeSignedTx(sent.mock.calls[0].arguments[0]);
    assert.deepEqual(original.request.data, originalRun.calldata);

    // Certify both Run cuts from another payer while the original nonce stays unused.
    const peer = evmAccount(x.chain, 'ERC20 peer Complete');
    x.chain.fund(peer.address, 10n ** 29n);
    const minePeerRun = async (packet: typeof originalRun, nonce: bigint) => {
      x.chain.coldCall = async () => runLogs(packet);
      const tx = await signTx(peer, { ...original.request, nonce, data: packet.calldata });
      await x.chain.mine([tx.raw]);
      await x.chain.mine([]);
      return { hash: tx.hash, proof: await recoveryRpcSource(bridge.evm, tx.hash)(input.deployment.recovery, packet.event) };
    };
    const progress = await minePeerRun(originalRun, 0n);
    const terminalRun = await session.run(1, 1, x.tip.trust, { seq: 1n, receipt: progress.proof });
    const complete = await minePeerRun(terminalRun, 1n);
    const receipt = await session.verifyComplete(x.tip.trust, complete.proof, 2n);
    const portable = JSON.parse(readFileSync(backup, 'utf8'));
    portable.complete = { seq: '2', location: { txHash: hex(complete.hash), blockNumber: String(receipt.blockNumber),
      blockHash: hex(receipt.blockHash), txIndex: String(receipt.txIndex), logIndex: String(receipt.logIndex), proof: hex(receipt.encoded) } };
    writeFileSync(backup, JSON.stringify(portable));
    const restored = await restoreReturn(wallet, backup, policy);
    assert.ok(hasPeerComplete(wallet, restored));
    assert.equal(await bridge.evm.nonce(x.payer.address, 'latest'), original.request.nonce);

    let priority = 2n;
    bridge.evm.fees = async () => ({ baseFee: MAX_BASE_FEE - 1n, priority });
    x.chain.coldCall = async () => runLogs(originalRun);
    const signer = t.mock.method(x.payer, 'signTransaction');
    const bidPrefix = `nb2/payer-bids/v1/${x.cfg.chainId}/${toHex(x.payer.address)}/${restored.domain.slice(2)}/${restored.returnId.slice(2)}/${original.request.nonce}/`;
    const bidKeys = await store.list(bidPrefix);
    assert.deepEqual(bidKeys, [bidPrefix + toHex(original.hash)]);
    const [bidKey] = bidKeys;
    const bid = store.map.get(bidKey)!;
    store.map.delete(bidKey);
    await assert.rejects(recoverStep(wallet, restored, policy), /qualified replacement lacks the signed bid history/);
    assert.equal(signer.mock.callCount(), 0, 'incomplete indexed bids stop pricing before signing');
    assert.equal(sent.mock.callCount(), 1);
    store.map.set(bidKey, bid);

    const preflightReceiptLimit = bridge.preflightReceiptLimit.bind(bridge);
    const preflight = t.mock.method(bridge, 'preflightReceiptLimit', async (...args: Parameters<typeof preflightReceiptLimit>) => {
      await preflightReceiptLimit(...args);
      store.map.delete(bidKey);
    });
    await assert.rejects(recoverStep(wallet, restored, policy), /qualified replacement lacks the signed bid history/);
    assert.equal(signer.mock.callCount(), 0, 'the signer rechecks the index after preflight');
    assert.equal(sent.mock.callCount(), 1);
    preflight.mock.restore();
    store.map.set(bidKey, bid);

    const checkImport = bridge.evm.checkReturnImport.bind(bridge.evm);
    const imported = t.mock.method(bridge.evm, 'checkReturnImport', async (...args: Parameters<typeof checkImport>) => {
      await checkImport(...args);
      priority = 3n;
    });
    await assert.rejects(recoverStep(wallet, restored, policy), /B1 bid is outside the authorized limits or cannot cover inclusion/);
    assert.equal(imported.mock.callCount(), 1);
    assert.equal(signer.mock.callCount(), 1, 'the replacement was signed while the tip still covered inclusion');
    assert.deepEqual(signer.mock.calls[0].arguments[0],
      { ...original.request, maxFeePerGas: replacementFee, maxPriorityFeePerGas: 2n });
    assert.equal((await store.list(bidPrefix)).length, 2, 'the replacement bid was indexed with its signed bytes');
    assert.equal(sent.mock.callCount(), 1, 'the fee check refused to broadcast the underpriced replacement');
    return;
  }
  const sign = t.mock.method(x.payer, 'signTransaction');
  const initialSend = t.mock.method(bridge.evm, 'sendRaw');
  let priority = firstTip;
  let baseFee = ceiling - 1n;
  bridge.evm.fees = async () => ({ baseFee, priority });
  let prior: { seq: bigint; receipt: Uint8Array } | undefined;
  for (let from = 0; from < 2; from++) {
    const packet = await session.run(from, 1, x.tip.trust, prior);
    x.chain.coldCall = async (_vault, to, data) => hex(to) === hex(input.deployment.recovery) && hex(data) === hex(packet.calldata)
      ? [{ address: to, topics: packet.event.topics, data: packet.event.data }] : undefined;
    if (from === 0) {
      const index = bridge.journal.indexDurableSend.bind(bridge.journal);
      const stop = t.mock.method(bridge.journal, 'indexDurableSend', async (raw: Uint8Array) => {
        await index(raw);
        throw new Error('interrupted after indexing');
      });
      await assert.rejects(recoverStep(wallet, saved, policy), /interrupted after indexing/);
      const staged = await bridge.journal.stagedB1Payout(saved.returnId);
      assert.equal(staged?.route, 'recovery');
      if (staged?.route !== 'recovery') assert.fail('missing recoverable signed Run');
      const original = decodeSignedTx(bytes(staged.raw)).request;
      assert.equal(original.maxFeePerGas, firstFee);
      assert.equal(original.maxPriorityFeePerGas, firstTip);
      assert.equal(initialSend.mock.callCount(), 0);
      assert.equal(sign.mock.callCount(), 1);
      const indexed = await bridge.journal.indexedPayerSends(bridge.cfg.chainId, x.payer.address);
      assert.equal(indexed.get(original.nonce), original.gas * original.maxFeePerGas);
      stop.mock.restore();
      const restarted = await NativeBridgeV2.open(bridgeOptions);
      restarted.evm.headerByNumber = bridge.evm.headerByNumber;
      restarted.evm.vaultHeadAt = bridge.evm.vaultHeadAt;
      restarted.evm.call = bridge.evm.call;
      restarted.evm.fees = bridge.evm.fees;
      wallet.bridge = restarted;
      const sent = t.mock.method(restarted.evm, 'sendRaw');
      if (deploymentBound) {
        baseFee = ceiling + 1n;
        await assert.rejects(recoverStep(wallet, saved, policy), /base fee exceeds the authorized B1 ceiling/);
        assert.equal(sign.mock.callCount(), 1);
        assert.equal(sent.mock.callCount(), 0);
        const breach = await store.get(`nb2/b1-fee-breach/v1/${toHex(bridge.domain)}/${saved.returnId.slice(2)}`);
        assert.equal(JSON.parse(breach!).baseFeeWei, String(ceiling + 1n));
        baseFee = ceiling;
      }
      priority = firstTip + 1n;
      const nonce = restarted.evm.nonce.bind(restarted.evm);
      const consumed = t.mock.method(restarted.evm, 'nonce', async (...[payer, at]: Parameters<typeof nonce>) =>
        at === 'latest' ? original.nonce + 1n : nonce(payer, at));
      assert.equal((await recoverStep(wallet, saved, policy)).state, 'pending');
      assert.equal(sign.mock.callCount(), 1);
      assert.equal(sent.mock.callCount(), 0);
      consumed.mock.restore();
      if (!replace) {
        await assert.rejects(recoverStep(wallet, saved, policy), { rule: 'CapacityPreflight' });
        assert.equal(sign.mock.callCount(), 1);
        assert.equal(sent.mock.callCount(), 0);
        priority = firstTip;
      }
      if (deploymentBound) {
        sent.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted replacement'); });
        assert.equal((await recoverStep(wallet, saved, policy)).state, 'pending');
        assert.equal(sign.mock.callCount(), 2);
        priority = replacementTip + 1n;
        await assert.rejects(recoverStep(wallet, saved, policy), /replacement count exceeds the admitted limit/);
        assert.equal(sign.mock.callCount(), 2);
        assert.equal(sent.mock.callCount(), 1);
        priority = replacementTip;
      }
      const result = await recoverStep(wallet, saved, policy);
      assert.equal(result.state, 'checkpoint');
      assert.equal(sign.mock.callCount(), replace ? 2 : 1);
      assert.equal(sent.mock.callCount(), deploymentBound ? 2 : 1);
      const raw = sent.mock.calls.at(-1)!.arguments[0];
      if (replace) assert.deepEqual(decodeSignedTx(raw).request,
        { ...original, maxFeePerGas: replacementFee, maxPriorityFeePerGas: replacementTip });
      else assert.equal(hex(raw), staged.raw);
      priority = firstTip;
      assert.equal((await bridge.evm.receipt(result.txHash))?.logs.filter(({ address }) => address === hex(input.deployment.recovery)).length, 1);
      prior = { seq: 1n, receipt: await recoveryRpcSource(bridge.evm, result.txHash)(input.deployment.recovery, packet.event) };
      x.finalized(await bridge.evm.nonce(x.payer.address, 'latest'));
      continue;
    }
    const result = await recoverStep(wallet, saved, policy);
    assert.equal(result.state, 'checkpoint');
    prior = { seq: BigInt(from + 1), receipt: await recoveryRpcSource(bridge.evm, result.txHash)(input.deployment.recovery, packet.event) };
    x.finalized(await bridge.evm.nonce(x.payer.address, 'latest'));
  }
  x.chain.coldCall = async (_vault, to) => hex(to) === hex(bridge.cfg.vault) ? [{ address: to,
    topics: [TOPIC.Paid, burned.eta, addressWord(recipient)], data: u256(20n) }] : undefined;
  assert.equal((await recoverStep(wallet, saved, policy)).state, 'paid');
  assert.equal((await bridge.journal.ret(saved.returnId))?.status, 'paid');
  if (deploymentBound) {
    assert.equal((await recoverStep(wallet, saved, policy)).state, 'paid');
    const paid = x.chain.blocks.flatMap(({ receipts }) => receipts.flatMap(({ logs }) => logs))
      .filter(({ topics }) => topics.length >= 2 && hex(topics[0]) === hex(TOPIC.Paid) && hex(topics[1]) === hex(burned.eta));
    assert.equal(paid.length, 1);
  }
});
}

test('separate ERC20 SDK instances sharing a store reserve the payer before either signer can commit', async () => {
  class RacingStore extends MemoryJournalStore {
    private attempts = 0;
    private release!: () => void;
    private readonly bothReady = new Promise<void>((resolve) => { this.release = resolve; });
    override async putIf(key: string, expected: string | null, value: string): Promise<boolean> {
      if (key.startsWith('nb2/payer/v1/') && expected === null) {
        if (++this.attempts === 2) this.release();
        await this.bothReady;
      }
      return super.putIf(key, expected, value);
    }
  }
  const store = new RacingStore();
  const { x, bridge, owner, firstHeld, held } = await heldPair(store);
  const peer = await NativeBridgeV2.open({ ...x.options(), journal: store });
  const erc20Recovery = admissionFor(x);
  const admission = { erc20Recovery };
  const a = await bridge.planReturn(firstHeld, recipient, x.payer.address, { admission });
  const b = await peer.planReturn(held, recipient, x.payer.address, { admission });
  const calls = BigInt(a.record.recovery!.calls);
  assert.equal(BigInt(b.record.recovery!.calls), calls);
  erc20Recovery.limits.maxNonce = (await bridge.evm.nonce(x.payer.address)) + calls - 1n;
  let signed = 0;
  const signer = { ...owner, signUnlock: (hash: Uint8Array) => { signed++; return owner.signUnlock(hash); } };
  const outcomes = await Promise.allSettled([bridge.burn(a.returnId, signer, admission), peer.burn(b.returnId, signer, admission)]);
  assert.equal(signed, 1);
  assert.equal(outcomes.filter((value) => value.status === 'fulfilled').length, 1);
  const refused = outcomes.find((value) => value.status === 'rejected')!;
  assert.match(String(refused.reason), /payer already has an outstanding ERC20 return/);
  const loser = outcomes[0].status === 'rejected' ? a : b;
  const winner = loser === a ? b : a;
  await assert.rejects(bridge.burn(loser.returnId, signer, admission), /payer already has an outstanding ERC20 return/);
  assert.equal(signed, 1);
  const paid = (await bridge.journal.retForUpdate(hex(winner.returnId)))!;
  await bridge.journal.putReturn({ ...paid, status: 'paid', paid: { txHash: hex(key('paid')), blockNumber: '1' } });
  erc20Recovery.limits.maxNonce--;
  await assert.rejects(bridge.burn(loser.returnId, signer, admission), /declared nonce horizon/);
  assert.equal(signed, 1);
  erc20Recovery.limits.maxNonce++;
  await bridge.burn(loser.returnId, signer, admission);
  assert.equal(signed, 2);
});

test('peer Paid keeps the payer unavailable while a local recovery nonce can still be included', async () => {
  const { x, bridge, owner, firstHeld, held } = await heldPair();
  const admission = { erc20Recovery: admissionFor(x) };
  const first = await bridge.planReturn(firstHeld, recipient, x.payer.address, { admission });
  await bridge.burn(first.returnId, owner, admission);
  const raw = await signTx(x.payer, { chainId: x.cfg.chainId, nonce: 7n, gas: 2_000_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: bytes(x.a.recovery), value: 0n, data: new Uint8Array() });
  const paid = (await bridge.journal.retForUpdate(hex(first.returnId)))!;
  await bridge.journal.preparePayerSigning(paid, x.cfg.chainId, x.payer.address);
  await bridge.journal.retainPayerSend(paid, raw.raw);
  await bridge.journal.putReturn({ ...paid, status: 'paid', paid: { txHash: hex(key('peer-paid')), blockNumber: '190' } });
  x.finalized(7n);
  await assert.rejects(bridge.planReturn(held, recipient, x.payer.address, { admission }), /signed nonce awaiting finalization/);
  x.finalized(8n);
  await bridge.planReturn(held, recipient, x.payer.address, { admission });
});

test('an unsigned refusal releases the payer and an ambiguous signer response keeps its claim', async () => {
  class Store extends MemoryJournalStore {
    onClaim?: () => void;
    override async putIf(key: string, expected: string | null, value: string): Promise<boolean> {
      const written = await super.putIf(key, expected, value);
      if (written && key.startsWith('nb2/payer/v1/') && value.includes('#')) this.onClaim?.();
      return written;
    }
  }
  const store = new Store();
  const { x, bridge, owner, firstHeld, held } = await heldPair(store);
  const admission = { erc20Recovery: admissionFor(x) };
  const a = await bridge.planReturn(firstHeld, recipient, x.payer.address, { admission });
  const b = await bridge.planReturn(held, recipient, x.payer.address, { admission });
  store.onClaim = () => x.pending(256n);
  await assert.rejects(bridge.burn(a.returnId, { ...owner, signUnlock: async () => assert.fail('nonce recheck must precede signing') }, admission), /declared nonce horizon/);
  store.onClaim = undefined;
  x.pending();
  await bridge.planReturn(held, recipient, x.payer.address, { admission });
  await assert.rejects(bridge.burn(a.returnId, { ...owner, signUnlock: async () => { throw new WalletError('SigningDeclined'); } }, admission), { reason: 'SigningDeclined' });
  await assert.rejects(bridge.burn(b.returnId, { ...owner, signUnlock: async () => { throw new Error('signer disconnected'); } }, admission), /signer disconnected/);
  assert.equal((await bridge.journal.ret(hex(b.returnId)))?.status, 'planned');
  await assert.rejects(bridge.burn(a.returnId, owner, admission), /outstanding ERC20 return/);
});

test('funded returns across domains keep their budgets and can claim the payer in sequence', async () => {
  const { x, bridge, held, store } = await heldPair();
  const chainId = x.cfg.chainId;
  const payer = x.payer.address;
  const admission = { erc20Recovery: admissionFor(x) };
  const planned = await bridge.planReturn(held, recipient, payer, { admission });
  const a = new Journal(store, key('old vault a'));
  const b = new Journal(store, key('old vault b'));
  const another = new Journal(store, key('known different chain'));
  const old = (journal: Journal, tag: string, calls: string, totalFee: string) => ({
    ...planned.record, ...journal.base(), returnId: hex(key(tag)), status: 'burned' as const,
    recovery: { ...planned.record.recovery!, calls, totalFee },
  });
  const first = old(a, 'legacy return a', '6', '60');
  const second = old(b, 'legacy return b', '7', '70');
  const offChain = old(another, 'unrelated chain return', '80', '800');
  await another.checkReturnPayer(chainId + 1n, payer, offChain.returnId);
  await another.putReturn(offChain);
  await a.registerPayerChain(chainId);
  await b.registerPayerChain(chainId);
  await a.putReturn(first);
  await b.putReturn(second);

  await assert.rejects(bridge.planReturn(held, recipient, payer, { admission }), /outstanding ERC20 return/);
  const drain = { mode: 'drain' as const, signingNonce: 0n, finalizedNonce: async () => 1n };
  const other = await a.checkReturnPayer(chainId, payer, first.returnId, true, drain);
  assert.equal(other.fees, 70n);
  assert.equal(other.calls, 7n);
  assert.equal(payerNonceLimit(255n, other), 248n);
  assert.equal(payerNonceLimit(245n, other), 245n, 'the current return may have an earlier deadline');
  await assert.rejects(b.checkReturnPayer(chainId, payer, second.returnId, true, { mode: 'drain' }), /outstanding ERC20 return/);
  await a.retForUpdate(first.returnId);
  await a.putReturn({ ...first, status: 'paid', paid: { txHash: hex(key('legacy paid a')), blockNumber: '21' } });
  assert.equal((await b.checkReturnPayer(chainId, payer, second.returnId, true, { ...drain, signingNonce: 1n })).calls, 0n);
  await b.retForUpdate(second.returnId);
  await b.putReturn({ ...second, status: 'paid', paid: { txHash: hex(key('legacy paid b')), blockNumber: '22' } });
  x.finalized(2n);
  await bridge.planReturn(held, recipient, payer, { admission });
});

test('ERC20 startup, signing and rebroadcast refuse pre-release records without changing the journal', async () => {
  const { x, bridge, owner, held, store } = await heldPair();
  const { chainId } = x.cfg;
  const payer = x.payer.address;
  const admission = { erc20Recovery: admissionFor(x) };
  const { record } = await bridge.planReturn(held, recipient, payer, { admission });
  await NativeBridgeV2.open({ ...x.options(), journal: store });
  const old = { ...record, erc20PayerState: undefined, recovery: undefined };
  const refused = /journal is from an unsupported pre-release wallet version/;
  const reopen = () => NativeBridgeV2.open({ ...x.options(), journal: store });
  await bridge.journal.putReturn(old);
  await assert.rejects(reopen(), refused);
  await assert.rejects(bridge.burn(bytes(old.returnId), { ...owner, signUnlock: async () => assert.fail('holder signer reached') }, admission), refused);

  // A current-format local holder burn also requires the durable payer slot.
  await bridge.journal.putReturn({ ...record, status: 'burn-requested', burnRequest: hex(key('unreserved holder burn')) });
  await assert.rejects(reopen(), refused);

  const tx = await signTx(x.payer, { chainId, nonce: 7n, gas: 100_000n, maxFeePerGas: 10n,
    maxPriorityFeePerGas: 1n, to: x.cfg.vault, value: 0n, data: new Uint8Array() });
  const pending = { ...old, status: 'submitted' as const, executionPayer: hex(payer), sends: [bridge['sendRecord'](tx)] };
  const scope = `${chainId}/${toHex(payer)}/${record.domain.slice(2)}/${record.returnId.slice(2)}`;
  const watermark = `nb2/payer-sends/v1/${scope}`;
  // The old journal knew about a lower signed nonce but had no signed fee for it.
  await store.putIf(watermark, null, '2');
  await bridge.journal.putReturn(pending);
  for (let i = 0; i < 2; i++) {
    await assert.rejects(reopen(), refused);
    await assert.rejects(bridge.submitRedeem(bytes(old.returnId), { address: payer, signTransaction: async () => assert.fail('EVM signer reached') }), refused);
    await assert.rejects(bridge.journal.preparePayerBroadcast(pending, chainId, tx.raw), refused);
    assert.equal(await store.get(watermark), '2');
    assert.equal(await store.get(`nb2/payer-fee-index/v2/${scope}`), null);
    assert.deepEqual(await store.list(`nb2/payer-fees/v1/${scope}/`), []);
  }
  await bridge.journal.putReturn({ ...pending, status: 'paid', paid: { txHash: hex(tx.hash), blockNumber: '21' } });
  x.finalized(8n);
  await assert.rejects(reopen(), refused);
  await assert.rejects(bridge.journal.checkReturnPayer(chainId, payer, hex(key('new return after unsupported Paid'))), refused);
});

test('ERC20 open rejects an unregistered foreign pending send on any chain', async () => {
  const { x, bridge, held, store } = await heldPair();
  const payer = x.payer.address;
  const chain = x.cfg.chainId;
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery: admissionFor(x) } });
  const native = JSON.parse(readFileSync(new URL('../../../../tests/nb2-journal/rust-written.json', import.meta.url), 'utf8'));
  for (const [key, value] of Object.entries(native.journal)) {
    if (key.includes('/return/')) await store.putIf(key, null, value as string);
  }
  await NativeBridgeV2.open({ ...x.options(), journal: store });
  const { Assets } = JSON.parse(readFileSync(new URL('../../../../protocol/vectors/erc20-nb2/vectors.json', import.meta.url), 'utf8'));
  const foreign = new Journal(store, domainOf(bytes('0x' + Assets[0].Gamma.replace(/^0x/, ''))));
  assert.notDeepEqual(foreign.domain, bridge.domain);
  const returnId = hex(key('foreign pre-release pending'));
  const refused = /journal is from an unsupported pre-release wallet version/;
  for (const chainId of [chain, chain + 1n]) {
    const tx = await signTx(x.payer, { chainId, nonce: 7n, gas: 100_000n, maxFeePerGas: 10n,
      maxPriorityFeePerGas: 1n, to: bytes(deployment.assets[0].vault), value: 0n, data: new Uint8Array() });
    const pending = { ...record, ...foreign.base(), returnId, status: 'submitted' as const,
      source: `0x${Assets[0].Held.replace(/^0x/, '')}` as const, recovery: undefined, erc20PayerState: undefined,
      executionPayer: hex(payer), sends: [bridge['sendRecord'](tx)] };
    await foreign.putReturn(pending);
    const payerState = () => JSON.stringify([...store.map].filter(([key]) => !key.endsWith('/trust-sync')));
    const before = payerState();
    await assert.rejects(NativeBridgeV2.open({ ...x.options(), journal: store }), refused);
    await assert.rejects(bridge.journal.checkReturnPayer(chain, payer, record.returnId, true), refused);
    assert.ok(payerState() === before, 'refusal leaves the foreign record and payer state intact');
  }
  await foreign.registerPayerChain(chain + 1n);
  await assert.rejects(NativeBridgeV2.open({ ...x.options(), journal: store }), refused);
});

async function assertOpenDuringPayerHandoff(withSignedSend: boolean) {
  class PausingStore extends MemoryJournalStore {
    pauseKey?: string;
    private markRead!: () => void;
    private resumeRead!: () => void;
    readonly read = new Promise<void>((resolve) => { this.markRead = resolve; });
    private readonly resumed = new Promise<void>((resolve) => { this.resumeRead = resolve; });
    resume() { this.resumeRead(); }

    override async get(key: string): Promise<string | null> {
      const value = await super.get(key);
      if (this.pauseKey === key) {
        this.pauseKey = undefined;
        this.markRead();
        await this.resumed;
      }
      return value;
    }
  }
  const store = new PausingStore();
  const { x, bridge, owner, firstHeld, held } = await heldPair(store);
  const payer = x.payer.address;
  const { chainId } = x.cfg;
  const admission = { erc20Recovery: admissionFor(x) };
  const first = await bridge.planReturn(firstHeld, recipient, payer, { admission });
  const nextPlan = await bridge.planReturn(held, recipient, payer, { admission });
  await bridge.burn(first.returnId, owner, admission);
  assert.equal((await bridge.journal.ret(hex(first.returnId)))?.status, 'burned');

  const writer = new Journal(store, bridge.domain);
  const claimant = new Journal(store, key('next payer domain'));
  const next = { ...nextPlan.record, ...claimant.base(), returnId: hex(key('next return in the other domain')) };
  await claimant.registerPayerChain(chainId);
  await claimant.putReturn(next);
  const firstKey = `${writer.prefix}return/${toHex(first.returnId)}`;
  const nextKey = `${claimant.prefix}return/${next.returnId.slice(2)}`;
  const scope = `${chainId}/${toHex(payer)}`;
  const slot = `nb2/payer/v1/${scope}`;
  const history = `${scope}/${toHex(bridge.domain)}/${toHex(first.returnId)}`;
  const watermark = `nb2/payer-sends/v1/${history}`;
  const fees = `nb2/payer-fees/v1/${history}/`;
  if (withSignedSend) {
    await writer.checkReturnPayer(chainId, payer, hex(first.returnId), true, { signingNonce: 0n });
    const tx = await signTx(x.payer, { chainId, nonce: 0n, gas: 100_000n, maxFeePerGas: 10n,
      maxPriorityFeePerGas: 1n, to: bytes(x.a.vault), value: 0n, data: new Uint8Array() });
    const burned = (await writer.retForUpdate(hex(first.returnId)))!;
    await writer.retainPayerSend(burned, tx.raw);
    await writer.putReturn({ ...burned, status: 'submitted', executionPayer: hex(payer), sends: [bridge['sendRecord'](tx)] });
    await writer.checkReturnPayer(chainId, payer, hex(first.returnId), true, { signingNonce: 1n });
    assert.equal(await store.get(watermark), '0');
  }
  assert.equal(await store.get(slot), firstKey + (withSignedSend ? '#nonce:1' : ''));
  store.pauseKey = firstKey;
  const reopen = () => NativeBridgeV2.open({ ...x.options(), journal: store });
  const opening = reopen();
  try {
    await Promise.race([store.read, opening.then(() => assert.fail('open skipped the holder burn'))]);
    const saved = (await writer.retForUpdate(hex(first.returnId)))!;
    await writer.putReturn({ ...saved, status: 'paid', paid: { txHash: hex(key('concurrent Paid')), blockNumber: '21' } });
    x.finalized(2n);
    await claimant.checkReturnPayer(chainId, payer, next.returnId, true, { finalizedNonce: () => bridge.evm.nonce(payer, 'finalized') });
    assert.equal(await store.get(slot), nextKey);
    if (withSignedSend) {
      assert.equal(await store.get(watermark), '1');
      assert.deepEqual(await store.list(fees), [fees + '0']);
    }
  } finally {
    store.resume();
  }
  assert.equal((await (await opening).journal.ret(hex(first.returnId)))?.status, 'paid');
  if (withSignedSend) {
    const paid = (await writer.retForUpdate(hex(first.returnId)))!;
    await writer.putReturn({ ...paid, status: 'submitted', paid: undefined });
    await assert.rejects(reopen(), /journal is from an unsupported pre-release wallet version/);
  }
}

test('ERC20 open rereads a holder burn when Paid and a payer handoff follow the scan read', async () => {
  await assertOpenDuringPayerHandoff(false);
});

test('ERC20 open rereads a signed return when handoff advances its watermark past the last fee', async () => {
  await assertOpenDuringPayerHandoff(true);
});

test('ERC20 slot validation bounds retries when the return keeps changing', async () => {
  class ChangingStore extends MemoryJournalStore {
    changingKey?: string;
    reads = 0;
    override async get(key: string): Promise<string | null> {
      const value = await super.get(key);
      if (key !== this.changingKey || value === null) return value;
      return JSON.stringify({ ...JSON.parse(value), peerClaimSince: String(++this.reads) });
    }
  }
  const store = new ChangingStore();
  const { x, bridge, held } = await heldPair(store);
  const { chainId } = x.cfg;
  const { record } = await bridge.planReturn(held, recipient, x.payer.address, { admission: { erc20Recovery: admissionFor(x) } });
  await bridge.journal.putReturn({ ...record, status: 'burned', burnRequest: hex(key('holder burn without slot')) });
  store.changingKey = `${bridge.journal.prefix}return/${record.returnId.slice(2)}`;
  await assert.rejects(bridge.journal.openErc20PayerJournal(chainId), { reason: 'JournalConflict' });
  assert.equal(store.reads, 5, 'one initial read, three retries and one final mismatch check');
  store.changingKey = undefined;
  await assert.rejects(bridge.journal.openErc20PayerJournal(chainId), /journal is from an unsupported pre-release wallet version/);
});

test('an EVM nonce fence requires its existing scoped fee index', async () => {
  const { x, bridge, held, store } = await heldPair();
  const payer = x.payer.address;
  const { chainId } = x.cfg;
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery: admissionFor(x) } });
  const burned = { ...record, status: 'burned' as const, burnRequest: hex(key('confirmed holder burn')) };
  await bridge.journal.putReturn(burned);
  const scope = `${chainId}/${toHex(payer)}`;
  const slot = `nb2/payer/v1/${scope}`;
  const owner = `${bridge.journal.prefix}return/${record.returnId.slice(2)}`;
  const index = `nb2/payer-fee-index/v2/${scope}/${record.domain.slice(2)}/${record.returnId.slice(2)}`;
  const fence = owner + '#nonce:7';
  await store.putIf(slot, null, fence);
  const reopen = () => NativeBridgeV2.open({ ...x.options(), journal: store });
  const refused = /journal is from an unsupported pre-release wallet version/;
  const claim = () => bridge.journal.checkReturnPayer(chainId, payer, record.returnId, true, { signingNonce: 7n });
  await assert.rejects(reopen(), refused);
  await assert.rejects(bridge.journal.preparePayerSigning(burned, chainId, payer), refused);
  await assert.rejects(claim(), refused);
  assert.equal(await store.get(index), null);
  assert.equal(await store.get(slot), fence);
  await store.putIf(slot, fence, owner);
  await reopen();
  assert.equal(await store.get(index), null);
  await claim();
  assert.equal(await store.get(index), '1');
  assert.equal(await store.get(slot), fence);
  await reopen();
});

test('a claimant must leave a feasible full schedule for the earlier nonce deadline', async () => {
  const store = new MemoryJournalStore();
  const { x, bridge, held } = await heldPair(store);
  const payer = x.payer.address;
  const chainId = x.cfg.chainId;
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery: admissionFor(x) } });
  const a = new Journal(store, key('later deadline'));
  const b = new Journal(store, key('earlier deadline'));
  const legacy = (journal: Journal, maxNonce: string) => ({
    ...record, ...journal.base(), returnId: hex(key(maxNonce)), status: 'burned' as const,
    recovery: { ...record.recovery!, calls: '8', envelope: { ...record.recovery!.envelope!, maxNonce } },
  });
  const later = legacy(a, '15');
  const earlier = legacy(b, '8');
  await a.registerPayerChain(chainId);
  await b.registerPayerChain(chainId);
  await a.putReturn(later);
  await b.putReturn(earlier);
  const drain = { mode: 'drain' as const, signingNonce: 0n, finalizedNonce: async () => 8n };
  await assert.rejects(a.checkReturnPayer(chainId, payer, later.returnId, true, drain), /remaining continuation schedule/);
  for (let nonce = 0n; nonce < 8n; nonce++) {
    await b.checkReturnPayer(chainId, payer, earlier.returnId, true, { ...drain, signingNonce: nonce });
  }
  await b.putReturn({ ...earlier, status: 'paid', paid: { txHash: hex(key('earlier payout')), blockNumber: '21' } });
  for (let nonce = 8n; nonce < 16n; nonce++) {
    await a.checkReturnPayer(chainId, payer, later.returnId, true, { ...drain, signingNonce: nonce });
  }
});

test('finalized Runs let both funded returns drain at the exact 15/8 nonce and balance boundary', async () => {
  const { x, bridge, held, store } = await heldPair();
  const payer = x.payer.address;
  const { chainId } = x.cfg;
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery: admissionFor(x) } });
  const a = new Journal(store, key('partial later domain'));
  const b = new Journal(store, key('partial earlier domain'));
  const legacy = (journal: Journal, maxNonce: string) => ({
    ...record, ...journal.base(), returnId: hex(key('partial ' + maxNonce)), status: 'burned' as const, executionPayer: hex(payer),
    recovery: { ...record.recovery!, calls: '8', totalFee: '100', ordinary: undefined,
      envelope: { ...record.recovery!.envelope!, maxNonce, maxFeePerGas: '1' } },
  });
  const later = legacy(a, '15');
  const earlier = legacy(b, '8');
  const checkpoints = [key('later checkpoint'), key('earlier checkpoint')];
  for (const [index, journal, legacy] of [[0, a, later], [1, b, earlier]] as const) {
    const raw = await signTx(x.payer, { chainId, nonce: BigInt(index), gas: 100_000n, maxFeePerGas: 10n,
      maxPriorityFeePerGas: 1n, to: bytes(x.a.recovery), value: 0n, data: new Uint8Array() });
    await journal.registerPayerChain(chainId);
    await journal.preparePayerSigning({ ...legacy, executionPayer: undefined }, chainId, payer);
    await journal.retainPayerSend(legacy, raw.raw);
    await journal.putReturn(legacy);
    await journal.indexRecoveryProgress(chainId, legacy, 1n, { blockNumber: BigInt(index + 20), blockHash: checkpoints[index] }, 80n);
  }
  let finalizedNonce = 2n;
  let finalizedHeight = 19n;
  let balance = 159n;
  bridge.evm.balance = async () => balance;
  const claim = (journal: Journal, legacy: typeof later, signingNonce: bigint) => journal.checkReturnPayer(chainId, payer, legacy.returnId, true, {
    mode: 'drain', signingNonce, finalizedNonce: async () => finalizedNonce,
    finalizedBlock: async (number, hash) => number <= finalizedHeight && hex(hash) === hex(checkpoints[Number(number) - 20]),
    beforeSigning: async (other) => { if (await bridge['freeErc20PayerBalance'](payer, other) < 80n) throw new Error('insufficient free balance'); },
  });
  await assert.rejects(claim(b, earlier, 2n), /remaining continuation schedule/);
  finalizedHeight = 21n;
  await assert.rejects(claim(a, later, 2n), /remaining continuation schedule/);
  finalizedNonce = 0n;
  await assert.rejects(claim(b, earlier, 2n), /signed nonce awaiting finalization/);
  finalizedNonce = 2n;
  await assert.rejects(claim(b, earlier, 2n), /insufficient free balance/);
  balance = 160n;
  const other = await claim(b, earlier, 2n);
  assert.equal(other.calls, 7n);
  assert.equal(other.fees, 80n);
  for (let nonce = 3n; nonce <= 8n; nonce++) await claim(b, earlier, nonce);
  await b.putReturn({ ...earlier, status: 'paid', paid: { txHash: hex(key('earlier settled')), blockNumber: '22' } });
  finalizedNonce = 9n;
  for (let nonce = 9n; nonce <= 15n; nonce++) await claim(a, later, nonce);
});

test('an ordinary claimant must authorize the full legacy suffix before reserving the payer', async () => {
  const { x, bridge, held } = await heldPair();
  const payer = x.payer.address;
  const erc20Recovery = admissionFor(x);
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery } });
  const a = { ...record, status: 'burned' as const };
  const b = { ...a, returnId: hex(key('second ordinary legacy return')) };
  await bridge.journal.putReturn(a);
  await bridge.journal.putReturn(b);
  const request = { chainId: x.cfg.chainId, nonce: 1n, gas: 100_000n, maxFeePerGas: 10n,
    maxPriorityFeePerGas: 1n, to: x.cfg.vault, value: 0n, data: new Uint8Array(68) };
  let admitted = 0;
  const admit = async () => { admitted++; };
  const feeBudget = BigInt(a.recovery!.totalFee);
  const policy = erc20Recovery.limits;
  await assert.rejects(bridge['reserveOrdinaryPayer'](a, payer, request, {
    admit, erc20Recovery, erc20Policy: { maxNonce: 255n, feeBudget } as RedeemOptions['erc20Policy'],
  }), /authorized payer fee ceiling/);
  for (const maxFeePerGas of [undefined, 0n, '30', 30]) {
    await assert.rejects(bridge['reserveOrdinaryPayer'](a, payer, request, {
      admit, erc20Recovery, erc20Policy: { ...policy, maxFeePerGas, feeBudget } as RedeemOptions['erc20Policy'],
    }), /authorized payer fee ceiling/);
  }
  await assert.rejects(bridge['reserveOrdinaryPayer'](a, payer, request, {
    admit, erc20Recovery, erc20Policy: { ...policy, feeBudget: request.gas * request.maxFeePerGas },
  }), /authorized payer fee budget/);
  await assert.rejects(bridge['reserveOrdinaryPayer'](a, payer, request, {
    admit, erc20Recovery, erc20Policy: { ...policy, maxNonce: request.nonce, feeBudget },
  }), /remaining continuation schedule/);
  await assert.rejects(bridge['reserveOrdinaryPayer'](a, payer, request, {
    admit, erc20Recovery, erc20Policy: { ...policy, maxFeePerGas: 60n, feeBudget },
  }), /authorized payer fee budget/);
  assert.equal(admitted, 0);
  await bridge['reserveOrdinaryPayer'](b, payer, request, { admit, erc20Recovery, erc20Policy: { ...policy, maxFeePerGas: 60n, feeBudget: 2n * feeBudget } });
  assert.equal(admitted, 1);
  await assert.rejects(bridge.checkErc20Payer(a, payer), /outstanding ERC20 return/);
});

test('contested ordinary signing checks fallback signed bytes and per-packet fee limits', async () => {
  const { x, bridge, held } = await heldPair();
  const payer = x.payer.address;
  const { chainId, K } = x.cfg;
  const erc20Recovery = admissionFor(x);
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery } });
  const first = { ...record, status: 'burned' as const };
  const second = { ...first, returnId: hex(key('other legacy signing envelope')) };
  await bridge.journal.putReturn(first);
  await bridge.journal.putReturn(second);
  const plan = first.recovery!;
  const policy = { ...erc20Recovery.limits, chainId, maxFeePerGas: 127n };
  const { calibration } = erc20Recovery;
  const { advance, settle } = quoteRecoveryGapBatch(K, plan.advanceGaps, calibration, policy)!;
  const run = quoteScheduledRecoveryRuns(held, plan.runCuts, 0, calibration, policy, true);
  const signedBytes = Math.max(advance.signedBytes, settle.signedBytes, ...run.map((quote) => quote.signedBytes));
  const request = { chainId, nonce: 1n, gas: 100_000n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
    to: x.cfg.vault, value: 0n, data: new Uint8Array(68) };
  const maxTransactionFee = 2_000_000n;
  assert.ok(quoteErc20Call(request.data.length, request.gas, { ...policy, maxFeePerGas: request.maxFeePerGas, maxTransactionFee }));
  const blocked = { erc20Recovery, admit: async () => assert.fail('fallback refusal must precede admission') };
  await assert.rejects(bridge['reserveOrdinaryPayer'](first, payer, request, {
    ...blocked, erc20Policy: { ...policy, maxFeePerGas: 254n, signedBytes },
  }), /outside the release limits/);
  await assert.rejects(bridge['reserveOrdinaryPayer'](first, payer, request, {
    ...blocked, erc20Policy: { ...policy, maxFeePerGas: request.maxFeePerGas, maxTransactionFee },
  }), /outside the release limits/);
  await bridge['reserveOrdinaryPayer'](second, payer, request, {
    erc20Recovery, admit: async () => {}, erc20Policy: { ...policy, maxFeePerGas: 254n, signedBytes: signedBytes + 1 },
  });
});

test('ordinary takeover counts indexed Run fees and preserves the higher replacement fee', async () => {
  const { x, bridge, held } = await heldPair();
  const payer = x.payer.address;
  const { chainId, K } = x.cfg;
  const erc20Recovery = admissionFor(x);
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery } });
  const first = { ...record, status: 'burned' as const, executionPayer: hex(payer) };
  const other = { ...record, status: 'burned' as const, returnId: hex(key('other legacy return waits during fee reconciliation')) };
  const journal = bridge.journal;
  await journal.putReturn(other);
  const request = { chainId, nonce: 1n, gas: 100_000n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
    to: x.cfg.vault, value: 0n, data: new Uint8Array(68) };
  const raw = (signer: typeof x.payer, gas: bigint, chain = chainId, nonce = 0n, maxFeePerGas = 10n) =>
    signTx(signer, { ...request, gas, chainId: chain, nonce, maxFeePerGas, to: bytes(x.a.recovery) }).then((signed) => signed.raw);
  await journal.preparePayerSigning(record, chainId, payer);
  await journal.retainPayerSend(first, await raw(x.payer, 2n));
  await journal.retainPayerSend(first, await raw(x.payer, 1n));
  await journal.retainPayerSend(first, await raw(x.payer, 200n, chainId, request.nonce));
  await journal.putReturn(first);
  const second = new LocalKeySigner(key('other scoped execution payer'));
  await assert.rejects(journal.preparePayerSigning(record, chainId, second.address), /bound to execution payer/);
  await assert.rejects(journal.preparePayerBroadcast(first, chainId, await raw(second, 200n)), /bound to execution payer/);
  const plan = first.recovery!;
  const policy = { ...erc20Recovery.limits, chainId, maxFeePerGas: 20n };
  const attempts = BigInt(plan.ordinary!.attemptsBeforeFallback);
  const fallback = quoteScheduledRecoveryFee(held, K, {
    cuts: plan.runCuts, completedRuns: 1, batch: plan.advanceGaps,
    advances: BigInt(plan.calls) - BigInt(plan.runCuts.length) - attempts - 1n,
  }, erc20Recovery.calibration, policy);
  const ordinaryGas = BigInt(plan.ordinary!.gas);
  const allowance = ordinaryGas * policy.maxFeePerGas;
  const suffix = continuationReserve(fallback, allowance, attempts);
  await journal.indexRecoveryProgress(chainId, first, 1n, { blockNumber: 20n, blockHash: key('finalized local Run') });
  bridge.evm.isFinalizedBlock = async () => true;
  x.finalized(1n);
  const opts = { erc20Recovery, admit: async () => assert.fail('budget refusal must precede admission') };
  assert.deepEqual(await journal.payerFees(first, chainId, payer, request.nonce), { prior: 20n, atNonce: 2000n });
  await assert.rejects(bridge['reserveOrdinaryPayer'](first, payer, request, {
    ...opts, erc20Policy: { ...policy, feeBudget: suffix + 19n },
  }), /authorized payer fee budget/);
  const higherBid = 30n;
  const oldFee = ordinaryGas * higherBid;
  await journal.retainPayerSend(first, await raw(x.payer, ordinaryGas, chainId, request.nonce, higherBid));
  const required = suffix - allowance + oldFee;
  await assert.rejects(bridge['reserveOrdinaryPayer'](first, payer, request, {
    ...opts, erc20Policy: { ...policy, feeBudget: suffix + 20n },
  }), /authorized payer fee budget/);
  await assert.rejects(bridge['reserveOrdinaryPayer'](first, payer, request, {
    ...opts, erc20Policy: { ...policy, feeBudget: required + 19n },
  }), /authorized payer fee budget/);
  await bridge['reserveOrdinaryPayer'](first, payer, request, {
    erc20Recovery, admit: async (_req, _prior, fee) => assert.equal(fee, required),
    erc20Policy: { ...policy, feeBudget: required + 20n },
  });
});

test('a finalized Run retains unused ordinary retry nonces and fees', async () => {
  const { x, bridge, held } = await heldPair();
  const payer = x.payer.address;
  const chainId = x.cfg.chainId;
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery: admissionFor(x) } });
  const plan = { ...record.recovery!, calls: '10', totalFee: '120',
    envelope: { ...record.recovery!.envelope!, maxFeePerGas: '1' },
    ordinary: { ...record.recovery!.ordinary!, gas: '10', maxFeePerGas: '1', attemptsBeforeFallback: '2' } };
  const a = { ...record, status: 'burned' as const, recovery: plan };
  const b = { ...a, returnId: hex(key('other return retains ordinary retries')) };
  const journal = bridge.journal;
  await journal.putReturn(a);
  await journal.putReturn(b);
  await journal.indexRecoveryProgress(chainId, b, 1n, { blockNumber: 20n, blockHash: key('run checkpoint') }, 80n);
  const other = () => journal.checkReturnPayer(chainId, payer, a.returnId, false, {
    mode: 'drain', finalizedBlock: async () => true, finalizedNonce: async () => 2n,
  });
  assert.equal((await other()).calls, 9n);
  assert.equal((await other()).fees, 100n);
  const send = await signTx(x.payer, { chainId, nonce: 1n, gas: 10n, maxFeePerGas: 1n, maxPriorityFeePerGas: 0n,
    to: x.cfg.vault, value: 0n, data: new Uint8Array(68) });
  await journal.preparePayerSigning(b, chainId, payer);
  await journal.retainPayerSend(b, send.raw);
  await journal.putReturn({ ...b, sends: [bridge['sendRecord'](send)] });
  assert.equal((await other()).calls, 8n);
  assert.equal((await other()).fees, 90n);
});

test('ordinary admission cannot mutate the request that the payer journal fences and signs', async () => {
  const { x, bridge, held, store } = await heldPair();
  const payer = x.payer.address;
  const erc20Recovery = admissionFor(x);
  const { record } = await bridge.planReturn(held, recipient, payer, { admission: { erc20Recovery } });
  const a = { ...record, status: 'burned' as const };
  const b = { ...a, returnId: hex(key('contested ordinary request')) };
  await bridge.journal.putReturn(a);
  await bridge.journal.putReturn(b);
  const data = new Uint8Array(68).fill(17);
  const nonce = await bridge.evm.nonce(payer);
  const fees = await bridge.evm.fees();
  const bid = 2n * fees.baseFee + fees.priority;
  let admitted = 0;
  const signer = { address: payer, signTransaction: async (request: Parameters<typeof x.payer.signTransaction>[0]) => {
    assert.equal(request.nonce, nonce);
    assert.equal(request.maxFeePerGas, bid);
    assert.deepEqual(request.data, data);
    assert.deepEqual(request.to, x.cfg.vault);
    const reservation = await store.get(`nb2/payer/v1/${x.cfg.chainId}/${toHex(payer)}`);
    assert.ok(reservation?.endsWith(`#nonce:${nonce}`));
    return x.payer.signTransaction(request);
  } };
  const tx = await bridge['signed'](signer, x.cfg.vault, data, 0n, 100_000n, (request) =>
    bridge['reserveOrdinaryPayer'](a, payer, request, {
      erc20Recovery, erc20Policy: { ...erc20Recovery.limits, feeBudget: BigInt(a.recovery!.totalFee) },
      admit: async (copy) => {
        admitted++;
        copy.nonce += 1n;
        copy.maxFeePerGas *= 2n;
        copy.maxPriorityFeePerGas += 1n;
        copy.data.fill(0);
        copy.to.fill(0);
      },
    }));
  assert.equal(admitted, 1);
  assert.equal(tx.request.nonce, nonce);
  assert.equal(tx.request.maxFeePerGas, bid);
  assert.deepEqual(tx.request.data, data);
});

test('two SDK attempts can both decline without releasing the payer while either still owns it', async () => {
  const { x, bridge, owner, firstHeld, held, store } = await heldPair();
  const peer = await NativeBridgeV2.open({ ...x.options(), journal: store });
  const admission = { erc20Recovery: admissionFor(x) };
  const a = await bridge.planReturn(firstHeld, recipient, x.payer.address, { admission });
  const b = await peer.planReturn(held, recipient, x.payer.address, { admission });
  function decliningSigner() {
    let entered!: () => void;
    let release!: () => void;
    const signing = new Promise<void>((resolve) => { entered = resolve; });
    const wait = new Promise<void>((resolve) => { release = resolve; });
    const signer = { ...owner, signUnlock: async () => {
      entered();
      await wait;
      throw new WalletError('SigningDeclined');
    } };
    return { signer, signing, release };
  }
  const first = decliningSigner();
  const retry = decliningSigner();
  const initial = assert.rejects(bridge.burn(a.returnId, first.signer, admission), { reason: 'SigningDeclined' });
  await first.signing;
  const second = assert.rejects(peer.burn(a.returnId, retry.signer, admission), { reason: 'SigningDeclined' });
  await retry.signing;
  first.release();
  await initial;
  await assert.rejects(bridge.burn(b.returnId, owner, admission), /outstanding ERC20 return/);
  retry.release();
  await second;
  assert.equal((await bridge.journal.ret(a.record.returnId))!.status, 'planned');
  await bridge.burn(b.returnId, owner, admission);
});

test('a qualified ERC20 release without a pinned payout log policy refuses the burn before signing (bft-core#1355)', async (t) => {
  const store = new MemoryJournalStore();
  const { x, bridge, owner, firstHeld } = await heldPair(store);
  const admission = { erc20Recovery: admissionFor(x) };
  const first = await bridge.planReturn(firstHeld, recipient, x.payer.address, { admission });
  const opts = x.options();
  const unbounded = await NativeBridgeV2.open({ ...opts, journal: store,
    pins: { ...opts.pins, erc20: { ...opts.pins.erc20!, payoutLogs: undefined } } });
  const unlock = t.mock.method(owner, 'signUnlock');
  await assert.rejects(unbounded.burn(first.returnId, owner, admission),
    (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit' && /payout log policy/.test(e.message));
  assert.equal(unlock.mock.callCount(), 0);
});
