import { b1CalibrationDigest, HOLDER_COMMITMENT_SPECIFICATION, MAX_BASE_FEE, type AdmissionPrice } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { addressWord } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import type { ReturnAdmission } from '../packages/native-bridge-plugin/src/nb2/bridge.js';
import { ASSET_UCT, configIdentities, PRODUCTION_PARAMS, type Config } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { erc20Create2 } from '../packages/native-bridge-plugin/src/nb2/erc20.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { ITrustBaseSource } from '@unicitylabs/state-transition-sdk/lib/api/ITrustBaseSource.js';
import { encodeTrustBaseResponse } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseResponseWire.js';
import { TrustBaseStatus } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseRange.js';
import { concat, eq } from '../packages/native-bridge-plugin/src/bytes.js';
import {
  CERTIFICATION_DEPTH, EvmReader, GapTree, IMPORTED_TIP_PROFILE_HASH, Journal, NativeBridgeV2, Nb2Error, SELECTOR, TOPIC, RecoveryAuthority, RecoverySession, RpcError, TEST_PARAMS, WalletError, appendTransfer, buildHistory, decodeSignedTx, domainOf, foldHistory,
  evidenceOf, firstOwnerOf, nextHead, quoteRecovery, quoteRecoveryGapBatch, quoteScheduledRecoveryFee, recoveryGeneration, recoveryRpcSource, replacementBid, signTx, transferRequest, verifyReturn, verdictAbi,
  type Aggregator, type GasModel, type JsonRpc, type ReturnRecord, type RecoveryCalibration, type RecoveryEvent,
} from '../packages/native-bridge-plugin/src/nb2/index.js';
import { HE, HU } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { ascii, u64, u256 } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import { LIMITS, encodeReceiptBacking } from '../packages/native-bridge-plugin/src/nb2/deposit.js';
import { segmentSealedData } from '../packages/native-bridge-plugin/src/nb2/segment.js';
import { signaturePredicate } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { FakeChain, FakeAggregator, evmAccount, key, makeConfig, makeRoot, roundNow, roundAtLeast } from '../packages/native-bridge-plugin/test/nb2/world.js';
import { nextEpoch } from '../packages/native-bridge-plugin/test/rootfixture.js';
import { Wallet, burn, connectionOf, readRetrying, retry, transportRetry, hx, io, mint, planDeposit, planReturn, receive, redeem, resumePayout, sendDeposit, transfer, unhex } from './core.js';
import { importReturn, checkLocalRecoverySends, ordinaryPayout, publishReturnBackup, readPayerPolicy, reconcileReturn, qualifyExistingRecovery, recoverStep, restoredFeeConsent, restoreReturn, walletAdmission, type PayerPolicy } from './recovery.js';

const caps: PayerPolicy = { signedBytes: 524_288, calldataBytes: 524_288, gas: 24_000_000n, maxNonce: 10_000n,
  maxFeePerGas: 30n, maxPriorityFeePerGas: 2n, maxTransactionFee: 10n ** 9n, feeBudget: 10n ** 12n, archives: [] };
const gas: GasModel = { name: 'fixture without ordinary admission', depositGasLimit: () => 1_000_000n, redeemGasLimit: () => null };
const selector = (name: string) => hx(HE(ascii(name)).subarray(0, 4));
const generationProfile = readFileSync(new URL('../tests/nb2-journal/b1-profile.json', import.meta.url));

async function setup(t: TestContext, includeOrdinaryRange = false, production = false, wuct = false, importedTip = false) {
  const dir = mkdtempSync(join(tmpdir(), 'nb2-recovery-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = await makeRoot(1);
  const code = ascii('simulated ordinary');
  const cfg: Config = { ...makeConfig(root, production ? 64n : 4n, production ? 16n : 2n), verifierCodeHash: HE(code) };
  if (importedTip) cfg.semanticProfileHash = unhex(IMPORTED_TIP_PROFILE_HASH);
  const factory = key('WUCT factory').slice(0, 20);
  const token = key('WUCT token').slice(0, 20);
  const vaultInitcodeHash = key('WUCT vault template');
  const recoveryInitcodeHash = key('WUCT recovery template');
  const salt = key('salt');
  const pins = key('pins');
  if (wuct) {
    cfg.erc20 = { token, generation: salt, pins };
    cfg.vault = erc20Create2(factory, addressWord(token), vaultInitcodeHash);
    Object.assign(cfg, configIdentities(cfg));
  }
  if (production) {
    cfg.executionGenesis = (await FakeChain.create(root, cfg, PRODUCTION_PARAMS)).blocks[0].hash;
    Object.assign(cfg, configIdentities(cfg));
  }
  const chain = await FakeChain.create(root, cfg, production ? PRODUCTION_PARAMS : TEST_PARAMS);
  const aggregator = new FakeAggregator(root);
  const recovery = wuct ? erc20Create2(factory, HE(addressWord(token)), recoveryInitcodeHash) : new Uint8Array(20).fill(7);
  const recoveryCode = ascii('simulated recovery');
  const deployment = { recovery, salt, pins, runtimeHash: HE(recoveryCode), vaultRuntimeHash: HE(chain.vaultCode) };
  const generation = recoveryGeneration(deployment.salt, chain.domain);
  const receiptHelper = new Uint8Array(20).fill(8);
  const lineageHelper = new Uint8Array(20).fill(9);
  const registry = unhex('0xff00000000000000000000000000000000000002');
  const word = (a: Uint8Array) => hx(Uint8Array.from([...new Uint8Array(12), ...a]));
  const views = new Map([
    [selector('RECOVERY()'), word(recovery)],
    [selector('RECOVERY_RUNTIME()'), hx(deployment.runtimeHash)],
    [selector('RECOVERY_PINS()'), hx(deployment.pins)],
    [selector('RECOVERY_GENERATION()'), hx(generation)],
  ]);
  const recoveryViews = new Map([[selector('RECEIPTS()'), word(receiptHelper)], [selector('LINEAGE()'), word(lineageHelper)]]);
  for (const [getter, address] of [['RECEIPTS_HASH()', receiptHelper], ['LINEAGE_HASH()', lineageHelper], ['REGISTRY_HASH()', registry]] as const) {
    const runtime = ascii(getter);
    chain.code.set(hx(address).slice(2), runtime);
    recoveryViews.set(selector(getter), hx(HE(runtime)));
  }
  const range = (entry: string, operations: number, gaps: number) => ({
    minReceiptBytes: entry === 'run' ? 0 : 1,
    max: { entry, operations, gaps, calldataBytes: 393216, pages: 32, receiptBytes: 65536, openingBytes: 393216 },
    execution: '1000000',
  });
  chain.code.set(hx(cfg.verifier).slice(2), code);
  chain.code.set(hx(recovery).slice(2), recoveryCode);
  let activation: { block: number; tx: string } | undefined;
  const factoryViews = new Map([
    [selector('config(address)') + hx(addressWord(token)).slice(2),
      hx(concat(u256(32), u256(chain.gamma.length), chain.gamma, new Uint8Array((32 - chain.gamma.length % 32) % 32)))],
    [selector('VAULT_INITCODE_HASH()'), hx(vaultInitcodeHash)],
    [selector('RECOVERY_INITCODE_HASH()'), hx(recoveryInitcodeHash)],
    [selector('GENERATION()'), hx(salt)],
    [selector('PINS()'), hx(pins)],
  ]);
  if (wuct) {
    chain.code.set(hx(factory).slice(2), code);
    chain.code.set(hx(token).slice(2), code);
    const activator = evmAccount(chain, 'WUCT factory deployer');
    chain.coldCall = async () => [{ address: factory, topics: [TOPIC.ERC20Activated, addressWord(token), addressWord(cfg.vault), addressWord(recovery)],
      data: concat(chain.domain, deployment.vaultRuntimeHash, deployment.runtimeHash) }];
    const tx = await signTx(activator, { chainId: cfg.chainId, nonce: 0n, to: factory, data: new Uint8Array(), value: 0n,
      gas: 150_000n, maxFeePerGas: 20n, maxPriorityFeePerGas: 1n });
    activation = { block: chain.blocks.length, tx: hx(tx.hash) };
    await chain.call('eth_sendRawTransaction', [hx(tx.raw)]);
    chain.coldCall = undefined;
  }
  const rpcOn = (view: FakeChain): JsonRpc => ({ call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_call') {
      const { to, data } = params[0] as { to: string; data: string };
      const result = to === hx(cfg.vault) ? views.get(data) : to === hx(recovery) ? recoveryViews.get(data) : undefined;
      if (result) return result as T;
      if (wuct) {
        if (to === hx(factory) && factoryViews.has(data)) return factoryViews.get(data) as T;
        if (to === hx(token) && data.startsWith(hx(SELECTOR.allowance))) return hx(u256(19n)) as T;
        if (to === hx(cfg.vault) && data.startsWith(selector('previewPayout(address,uint256)'))) {
          throw new RpcError(200, 3, 'execution reverted', selector('PayoutPreviewPassed()'));
        }
      }
      // The coldCall hook scripts mined events and late reverts. Keep finalized
      // simulation from changing that script or consuming an injected failure.
      if (view.coldCall && typeof params[1] === 'object' &&
        (to === hx(recovery) || (to === hx(cfg.vault) &&
          [hx(SELECTOR.redeem), selector('redeemRecovered(bytes)')].includes(data.slice(0, 10))))) {
        return '0x' as T;
      }
    }
    return view.call<T>(method, params);
  } });
  const rpc = rpcOn(chain);
  const manifest = join(dir, 'release.json');
  writeFileSync(manifest, JSON.stringify({
    status: 'testnet-provisional', realValueAuthorized: false,
    pins: { gamma: hx(chain.gamma), build: production ? 'production' : 'test', vaultRuntimeCodeHash: hx(deployment.vaultRuntimeHash), sealSpacingBlocks: 0,
      maxEncodedTxBytes: 524288, userGasLimit: '24000000', gasReserve: '500000', returnReserveSegments: 64,
      deploymentBlock: activation?.block ?? 1, stateReadOnly: false,
      ...(activation && { erc20: { factory: hx(factory), factoryRuntimeHash: hx(HE(code)), vaultInitcodeHash: hx(vaultInitcodeHash),
        recoveryInitcodeHash: hx(recoveryInitcodeHash), activationTx: activation.tx, payoutLogs: [{ topics: 3, dataLength: 32 }] } }) },
    trust: {},
    recovery: { salt: hx(deployment.salt), address: hx(recovery), runtimeHash: hx(deployment.runtimeHash), pins: hx(deployment.pins),
      ...(includeOrdinaryRange ? { ordinaryRanges: [{ maxEvidenceBytes: 100_000, maxOperations: 10, maxGaps: '64', execution: '1000000' }] } : {}),
      ranges: [
        ...Array.from({ length: 16 }, (_, i) => range('run', i + 1, 0)),
        ...Array.from({ length: 65 }, (_, i) => range('advanceGaps', 0, i + 1)),
        ...Array.from({ length: 65 }, (_, i) => range('redeemRecovered', 0, i)),
      ],
      backlog: { duringProgress: '0', peakSeals: '0', elapsedMs: '1000', receiptP99Ms: '1000',
        advancePeakSeals: '0', finalInclusionMs: '25', finalPeakSeals: '0', qualifiedForMs: '100000' },
    },
  }));
  writeFileSync(join(dir, 'trust-base.bundle.cbor'), root.bundle);
  writeFileSync(join(dir, 'trust-base.genesis.entryid'), hx(root.pin));
  const conn = connectionOf({ release: manifest, rpc: 'http://127.0.0.1:9' });
  const open = (name: string, override: JsonRpc = rpc, opts: { aggregator?: Aggregator; trustSource?: ITrustBaseSource; seed?: Uint8Array; now?: () => number; certifiedTipRpc?: JsonRpc; certifiedTipPublicKey?: Uint8Array } = {}) => {
    const wallet = new Wallet(join(dir, name), opts.seed ?? key(name), conn);
    const envelope = wallet.pins.b1Admission;
    if (production && envelope?.fee) {
      envelope.walletRevision = 'a'.repeat(40);
      envelope.expectedBinding = b1CalibrationDigest(envelope.fee.binding);
    }
    return wallet.open({ lock: false, rpc: override, aggregator: opts.aggregator ?? aggregator, gas, trustSource: opts.trustSource,
      certifiedTipRpc: opts.certifiedTipRpc, certifiedTipPublicKey: opts.certifiedTipPublicKey,
      now: opts.now ?? (production ? () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 : undefined) });
  };
  const w = await open('holder');
  chain.fund(w.signer.address, 10n ** 18n);
  await planDeposit(w, 'coin', 19n, wuct ? 19n : undefined);
  await sendDeposit(w, 'coin');
  await mint(w, 'coin');
  return { w, open, root, cfg, chain, deployment, aggregator, dir, rpc, rpcOn, views, manifest };
}

async function sealTestSegments(chain: FakeChain, payer: Wallet, count: number, ...oversizedIndices: bigint[]) {
  const cfg = payer.bridge.cfg;
  const owner = firstOwnerOf(payer.owner(0).publicKey);
  const marker = new Uint8Array(20).fill(0x62);
  const previous = chain.coldCall;
  chain.fund(payer.signer.address, 10n ** 18n);
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, marker)) return previous?.(vault, to, data);
    const index = vault.c;
    for (let i = 0n; i < cfg.K; i++) {
      const id = HE(u256(index * cfg.K + i + 1n));
      vault.deposit(1n, owner, id);
      vault.redeem(id, index, new Uint8Array(), { ret: verdictAbi({
        domain: chain.domain, eta: id, minSegment: index, asset: ASSET_UCT, recipient: payer.signer.address, amount: 1n,
      }) });
    }
    return oversizedIndices.includes(index) ? [{ address: marker, topics: [], data: new Uint8Array(LIMITS.receiptLeafNodeBytes) }] : [];
  };
  try {
    for (let i = 0; i < count; i++) {
      const nonce = await payer.bridge.evm.nonce(payer.signer.address);
      const tx = await signTx(payer.signer, { chainId: cfg.chainId, nonce, maxFeePerGas: 15n,
        maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: marker, value: 0n, data: new Uint8Array() });
      await payer.bridge.evm.sendRaw(tx.raw);
    }
  } finally {
    chain.coldCall = previous;
  }
}

/** The explicit payer consent a copied journal needs, with the original terms and the smallest earlier total it accepts. */
async function restoredTerms(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, change: Partial<NonNullable<PayerPolicy['renewal']>> = {}): Promise<PayerPolicy> {
  const { journal, originalFees } = (await w.bridge.restoredConsent(unhex(rec.returnId)))!;
  const { feeWindow, firstTip, maxReplacementsPerNonce } = rec.recovery!.admission!;
  return { ...policy, renewal: { returnId: rec.returnId, expiresMs: BigInt(feeWindow!.expiresMs), throughBlock: BigInt(feeWindow!.throughBlock),
    firstTip: BigInt(firstTip), maxReplacementsPerNonce, restored: { journal, earlierFees: originalFees }, ...change } };
}

for (const scenario of ['original', 'renewed', 'ordinary', 'deployment-bound', 'old-form', 'deployment-recovery', 'mixed-routes', 'tranches', 'peer', 'stale-bid',
  'lost-before-signing', 'lost-after-signing', 'lost-after-broadcast'] as const) {
test({
  'lost-before-signing': 'a restore made while the original device was about to sign stays within the approved fee budget',
  'lost-after-signing': 'a restore that omits a signed Run which lands later stays within the approved fee budget',
  'lost-after-broadcast': 'a restore that omits a mined failed Run stays within the approved fee budget',
  original: 'B1 late second-device restore pays at the original balance and nonce caps after fresh consent',
  renewed: 'a copied journal pays the same burn exactly once across renewed authorizations',
  'mixed-routes': 'an ordinary payout after a failed Run stays within one fee budget at signing and at replay',
  tranches: 'B1 recovers a suffix one call beyond its window in successive payer tranches',
  peer: 'B1 after peer Complete rebids the exact lower Run and reads every signed hash',
  'stale-bid': 'deployment-bound stale replay reserves arrivals and pays under fresh terms with the higher market tip',
  ordinary: 'B1 ordinary payout replays the indexed attempt after restart with zero replacements',
  'old-form': 'a qualified return without deployment-bound fees only reconciles its certified payment',
  'deployment-bound': 'deployment-bound native payout restarts with a pending packet and pays once when fees return',
  'deployment-recovery': 'deployment-bound recovery enforces the final holder deadline and cumulative budget across renewals',
}[scenario], { timeout: 90_000 }, async (t) => {
  const cumulative = scenario === 'deployment-recovery' || scenario === 'mixed-routes';
  const staleBid = scenario === 'stale-bid';
  const oldForm = scenario === 'old-form';
  const ordinary = scenario === 'ordinary' || scenario === 'deployment-bound' || oldForm || cumulative;
  const lost = scenario.startsWith('lost-');
  const { open, chain, cfg, dir, deployment, manifest, rpc } = await setup(t, ordinary, true);
  const doc = JSON.parse(readFileSync(manifest, 'utf8'));
  const q = 64;
  const horizon = scenario === 'tranches' ? 400 : 200;
  const seals = cumulative ? 0 : scenario === 'tranches' ? 128 : 64;
  const canReplace = scenario !== 'ordinary' && scenario !== 'tranches';
  const sample = JSON.parse(readFileSync(new URL('../tests/nb2-journal/d2-deployment-bound.json', import.meta.url), 'utf8'));
  const ceiling = BigInt(sample.baseFeeCeilingWei);
  const tip = BigInt(sample.inclusionTipWei);
  const firstFee = ceiling + tip;
  const lastFee = canReplace ? replacementBid(firstFee) : firstFee;
  doc.recovery.ranges = doc.recovery.ranges.filter(({ max }: { max: { entry: string; gaps: number } }) =>
    max.entry === 'run' || max.gaps < q || max.entry === 'advanceGaps' && max.gaps === q).map((range: any) => ({
    ...range, max: { ...range.max, receiptBytes: 26_489 }, maxSignedBytes: 524_288, maxGas: '24000000',
  }));
  if (ordinary) Object.assign(doc.recovery.ordinaryRanges[0],
    { maxGaps: '65', maxSignedBytes: 524_288, maxGas: '24000000' });
  const word = '0x' + '99'.repeat(32);
  const binding: Record<string, unknown> = { genesis: hx(cfg.executionGenesis), gammaSha256: hx(sha256(chain.gamma)), vaultRuntime: hx(deployment.vaultRuntimeHash), sealSpacingBlocks: 0,
    verifierRuntime: hx(cfg.verifierCodeHash), recoveryRuntime: hx(deployment.runtimeHash), recoveryPins: hx(deployment.pins),
    profileSha256: hx(cfg.semanticProfileHash), blockPolicySha256: hx(sha256(generationProfile)), receiptRule: word, emitterDigest: word, walletRevision: 'a'.repeat(40),
    specification: HOLDER_COMMITMENT_SPECIFICATION,
    calibrationSha256: b1CalibrationDigest({ ranges: doc.recovery.ranges, ordinaryRanges: doc.recovery.ordinaryRanges ?? [] }), token: null, tokenRuntime: null,
    receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, calldataBytes: 393_216, signedBytes: 524_288, peerSignedBytes: 524_288, frameBytes: 1_048_576 } };
  doc.feeEnvelope = { schema: 'unicity-nb2-fee-v1', qualification: 'qualified', binding, bounds: {
    evidenceSha256: word, assetClass: 'native-eoa', baseFeeRule: 'd2-deployment-bound',
    baseFeeCeilingWei: String(ceiling), inclusionTipWei: String(tip), replacementFeeCapWei: canReplace ? String(lastFee) : '0',
    maxReplacementsPerNonce: canReplace ? 1 : 0, maxCalls: scenario === 'tranches' ? 4 : 200, maxBlocks: horizon,
    maxTimeMs: horizon * 1000, maxBlocksInWindow: { burst: 5, periodMs: 1000, perPeriod: 1 }, ordinaryAttempts: ordinary ? 1 : 0 } };
  writeFileSync(join(dir, 'b1-profile.json'), generationProfile);
  const reference = chain.blocks.at(-2)!;
  const throughBlock = Number(reference.header.number) + horizon;
  doc.feeEnvelope.bounds.erc20Reference = { block: Number(reference.header.number), blockHash: hx(reference.hash),
    baseFeeWei: String(reference.header.baseFeePerGas), throughBlock, ordinaryGasCapacity: sample.ordinaryGasCapacity,
    liveFeeWei: '0', liveTipWei: '0', d2: [{ throughBlock, maxOrdinaryGas: sample.ordinaryGasCapacity / 2,
      floorWei: String(ceiling), denominator: sample.denominator }] };
  doc.peakWindowEnvelope = { schema: 'unicity-nb2-peak-v1', qualification: 'qualified', binding, bounds: {
    evidenceSha256: word, holderWindowMs: cumulative ? 128_000 : lost ? 160_000 : 128_001,
    observationAgeMs: cumulative ? 200_000 : 2000, serviceHorizonMs: horizon * 1000,
    arrivals: { burst: 0, periodMs: lost ? 2600 : 2001, perPeriod: cumulative ? 0 : 1 }, restoreMs: 0, burnMs: 1, importMs: 0, ordinaryMs: ordinary ? 1 : 0,
    runMs: 1, advanceMs: 1, finalMs: 1, refreshMs: 0, maxRunCalls: 32, advanceBatch: q } };
  binding.admissionBoundsSha256 = b1CalibrationDigest({ fee: doc.feeEnvelope.bounds, peak: doc.peakWindowEnvelope.bounds });
  doc.profile = { specification: HOLDER_COMMITMENT_SPECIFICATION };
  writeFileSync(manifest, JSON.stringify(doc));
  const holder = await open('holder');
  chain.fund(holder.signer.address, 10n ** 29n);
  const policy = { ...caps, ordinaryAttemptsBeforeFallback: ordinary ? 1n : 0n, maxFeePerGas: lastFee,
    maxPriorityFeePerGas: canReplace ? replacementBid(tip) : tip, maxTransactionFee: 10n ** 28n, feeBudget: 10n ** 29n, feeWindowMs: BigInt(horizon) * 1000n };
  const proposed = await planReturn(holder, 'coin', undefined, undefined, policy);
  const nonce = await holder.bridge.evm.nonce(holder.signer.address);
  const original = { ...policy, feeBudget: proposed.price!.totalFee, maxNonce: lost ? policy.maxNonce : nonce + proposed.price!.calls - 1n };
  const file = join(dir, 'b1-private.json');
  // Another device of the same holder: it holds the token and the planned return, and never signed the burn.
  if (scenario === 'original') cpSync(holder.dir, join(dir, 'planned-device'), { recursive: true });
  const { eta } = await burn(holder, 'coin', undefined, undefined, original, file, () => undefined);
  if (!ordinary) {
    await sealTestSegments(chain, await open('seals'), seals);
    assert.equal(chain.vault.c, BigInt(seals));
  }
  const tampered = JSON.parse(readFileSync(file, 'utf8'));
  const admittedBlock = '0x' + BigInt(tampered.pending.recovery.admission.block).toString(16);
  const primary: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method === 'eth_getBlockByNumber' && params[0] === admittedBlock) return null as T;
    return rpc.call<T>(method, params);
  } };
  let reopenedObservation = false;
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url: string, opts: RequestInit) => {
    if (url !== 'http://archive.invalid') return fetch(url, opts);
    const body = JSON.parse(String(opts.body));
    if (body.method === 'eth_getBlockByNumber' && body.params[0] === admittedBlock) reopenedObservation = true;
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: await rpc.call(body.method, body.params) }));
  });
  let clockOffset = scenario === 'renewed' ? 1000 : 0;
  const clock = () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 + clockOffset;
  // The backup predates this attempt, so a second device cannot know about its nonce or fee.
  const exposure = new Map<bigint, bigint>();
  const authorize = (raw: Uint8Array) => {
    const { request } = decodeSignedTx(raw);
    const fee = request.gas * request.maxFeePerGas;
    if (fee > (exposure.get(request.nonce) ?? 0n)) exposure.set(request.nonce, fee);
  };
  const authorized = () => [...exposure.values()].reduce((sum, fee) => sum + fee, 0n);
  let unseen: Uint8Array | undefined;
  let unseenFees = 0n;
  if (lost) {
    const first = (await holder.bridge.journal.returns())[0];
    chain.coldCall = async (_vault, to) => {
      if (!eq(to, deployment.recovery)) return;
      if (!chain.simulating) throw new Nb2Error('PayoutFailed');
      return [];
    };
    const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
    // Spend on failed Runs while the original journal still funds the rest of the route.
    const failures = 5;
    for (let i = 0; i < failures; i++) assert.equal((await recoverStep(holder, first, original)).state, 'retry');
    for (const call of sent.mock.calls) authorize(call.arguments[0]);
    if (scenario === 'lost-before-signing') {
      const sign = t.mock.method(holder.signer, 'signTransaction', async () => { throw new Error('interrupted before signing'); });
      await assert.rejects(recoverStep(holder, first, original), /interrupted before signing/);
      assert.equal(sign.mock.callCount(), 1);
      assert.equal(sent.mock.callCount(), failures);
    } else {
      if (scenario === 'lost-after-signing') sent.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted after signing'); });
      assert.equal((await recoverStep(holder, first, original)).state, scenario === 'lost-after-signing' ? 'pending' : 'retry');
      unseen = sent.mock.calls.at(-1)!.arguments[0];
      authorize(unseen);
    }
    unseenFees = authorized();
    assert.ok(unseenFees > 0n && unseenFees <= original.feeBudget);
  }
  // The other scenarios continue on the journal that signed the burn. Restoring its own backup there needs no consent.
  const copied = lost || scenario === 'original' || scenario === 'renewed' || scenario === 'ordinary';
  const device = copied ? 'late-device' : 'holder';
  const relay = await open(device, ordinary || cumulative ? rpc : primary, { seed: key('holder'), now: clock });
  chain.fund(relay.signer.address, scenario === 'tranches' ? policy.feeBudget : original.feeBudget);
  tampered.pending.recovery.admission.admittedAtMs = '1';
  const changed = join(dir, 'b1-tampered.json');
  writeFileSync(changed, JSON.stringify(tampered));
  await assert.rejects(restoreReturn(relay, changed, original), /committed original B1 admission/);
  const restored = await restoreReturn(relay, file, { ...original, archives: ['http://archive.invalid'] });
  if (!ordinary && !cumulative) assert.ok(reopenedObservation);
  assert.equal(restored.recovery?.observed, '0');
  assert.equal(restored.recovery?.calls, String(proposed.price!.calls));
  const evidence = evidenceOf(unhex(restored.burned!));
  if (ordinary && !cumulative) {
    const verdict = await verifyReturn(chain.gamma, evidence, relay.trust, PRODUCTION_PARAMS);
    chain.coldCall = async (vault, to) => {
      if (!eq(to, cfg.vault)) return;
      vault.redeem(verdict.eta, verdict.minSegment, new Uint8Array(), { ret: verdictAbi(verdict) });
      return [];
    };
    const index = relay.bridge.journal.indexDurableSend.bind(relay.bridge.journal);
    const stop = t.mock.method(relay.bridge.journal, 'indexDurableSend', async (raw: Uint8Array) => {
      await index(raw);
      throw new Error('interrupted after indexing');
    });
    const sign = t.mock.method(relay.signer, 'signTransaction');
    const initialSend = t.mock.method(relay.bridge.evm, 'sendRaw');
    if (scenario === 'deployment-bound' || oldForm) {
      // The SDK enforces the original budget on its own, without the wallet's admission callback.
      const options = (w: Wallet) => ({ ...ordinaryPayout(w, restored, original), admit: undefined });
      const id = unhex(restored.returnId);
      // The original budget funds this attempt and the whole fallback, with nothing left for a fee on the other route.
      const overspend = (w: Wallet) => {
        const maxima = w.bridge.journal.holderFeeMaxima.bind(w.bridge.journal);
        return t.mock.method(w.bridge.journal, 'holderFeeMaxima', async (...args: Parameters<typeof maxima>) =>
          (await maxima(...args)).set(BigInt(restored.recovery!.admission!.startingNonce!) - 1n, 1n));
      };
      const rule = async (baseFeeRule?: 'd2-deployment-bound') => {
        const saved = (await relay.bridge.journal.retForUpdate(restored.returnId))!;
        if (baseFeeRule) saved.recovery!.admission!.baseFeeRule = baseFeeRule;
        else delete saved.recovery!.admission!.baseFeeRule;
        await relay.bridge.journal.putReturn(saved);
      };
      const refused = async (w: Wallet) => {
        await assert.rejects(w.bridge.submitRedeem(id, w.signer, options(w)), /predates deployment-bound fees/);
      };
      if (oldForm) {
        await rule();
        await refused(relay);
        await assert.rejects(recoverStep(relay, (await relay.bridge.journal.ret(restored.returnId))!, original), /predates deployment-bound fees/);
        assert.equal(sign.mock.callCount() + initialSend.mock.callCount(), 0);
        await rule('d2-deployment-bound');
      }
      let extra = overspend(relay);
      await assert.rejects(relay.bridge.submitRedeem(id, relay.signer, options(relay)), /exceeds the remaining original B1 fee budget/);
      assert.equal(sign.mock.callCount(), 0);
      extra.mock.restore();
      await assert.rejects(relay.bridge.submitRedeem(id, relay.signer, options(relay)), /interrupted after indexing/);
      assert.equal(sign.mock.callCount(), 1);
      assert.equal(initialSend.mock.callCount(), 0);
      const staged = await relay.bridge.journal.stagedB1Payout(restored.returnId);
      if (staged?.route !== 'ordinary') assert.fail('missing recoverable ordinary payout');
      assert.equal(decodeSignedTx(unhex(staged.send.raw)).request.maxFeePerGas, firstFee);
      const { store } = relay.bridge.journal;
      const scope = `${cfg.chainId}/${hx(relay.signer.address).slice(2)}/${restored.domain.slice(2)}/${restored.returnId.slice(2)}`;
      const marker = `nb2/payer-fee-index/v2/${scope}`;
      assert.equal(await store.get(marker), '1');
      if (process.env.NB2_WRITE_B1_NATIVE_SEND_FIXTURE === '1') {
        const keys = [marker, `nb2/payer-sends/v1/${scope}`,
          ...await store.list(`nb2/payer-bids/v1/${scope}/`), ...await store.list(`nb2/payer-fees/v1/${scope}/`)];
        const rows = Object.fromEntries(await Promise.all(keys.map(async (k) => [k, await store.get(k)])));
        writeFileSync(new URL('../tests/nb2-journal/b1-ts-native-send.json', import.meta.url),
          JSON.stringify({ record: restored, raw: staged.send.raw, rows }, null, 2) + '\n');
      }
      stop.mock.restore();
      const restarted = await open(device, rpc, { seed: key('holder'), now: clock });
      t.mock.method(restarted.signer, 'signTransaction', async () => assert.fail('must use the pending payout'));
      const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
      if (oldForm) {
        await rule();
        await refused(restarted);
        assert.equal((await recoverStep(restarted, (await restarted.bridge.journal.ret(restored.returnId))!, original)).state, 'route-blocked');
        assert.equal(send.mock.callCount(), 0);
        await chain.call('eth_sendRawTransaction', [staged.send.raw]);
        assert.equal((await restarted.bridge.reconcile(id)).state, 'paid');
        assert.equal(send.mock.callCount(), 0);
        return;
      }
      let baseFee = ceiling + 1n;
      restarted.bridge.evm.fees = async () => ({ baseFee, priority: tip });
      await assert.rejects(restarted.bridge.submitRedeem(id, restarted.signer, options(restarted)), /base fee exceeds the authorized B1 ceiling/);
      assert.equal(send.mock.callCount(), 0);
      baseFee = ceiling;
      extra = overspend(restarted);
      await assert.rejects(restarted.bridge.submitRedeem(id, restarted.signer, options(restarted)), /exceeds the remaining original B1 fee budget/);
      assert.equal(send.mock.callCount(), 0);
      extra.mock.restore();
      await restarted.bridge.submitRedeem(id, restarted.signer, options(restarted));
      assert.equal((await restarted.bridge.reconcile(id)).state, 'paid');
      assert.equal(send.mock.callCount(), 1);
      assert.equal(hx(send.mock.calls[0].arguments[0]), staged.send.raw);
      assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
      return;
    }
    let liveHead = await relay.bridge.evm.saneHead();
    const { journal } = (await relay.bridge.restoredConsent(unhex(restored.returnId)))!;
    const termsAt = (throughBlock: bigint) => ({ ...original, renewal: {
      returnId: restored.returnId, expiresMs: BigInt(clock()) + 100_000n, throughBlock,
      firstTip: tip, maxReplacementsPerNonce: 0, restored: { journal, earlierFees: 'unknown' as const },
    } });
    await assert.rejects(relay.bridge.submitRedeem(unhex(restored.returnId), relay.signer, ordinaryPayout(relay, restored, original)),
      /restored without the return's earlier attempts/);
    for (const through of [liveHead - 1n, liveHead, liveHead + 1n]) {
      await assert.rejects(relay.bridge.submitRedeem(unhex(restored.returnId), relay.signer, ordinaryPayout(relay, restored, termsAt(through))),
        /remaining time or blocks/);
    }
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(initialSend.mock.callCount(), 0);
    const expiring = termsAt(liveHead + 6n);
    const payout = ordinaryPayout(relay, restored, expiring);
    await assert.rejects(relay.bridge.submitRedeem(unhex(restored.returnId), relay.signer, { ...payout, admit: async (...args) => {
      await payout.admit!(...args);
      await chain.mine([]);
    } }), /remaining time or blocks/);
    liveHead = await relay.bridge.evm.saneHead();
    assert.equal(liveHead, expiring.renewal.throughBlock - 5n);
    assert.equal(sign.mock.callCount(), 0, 'admission completed after the last inclusion block was occupied');
    assert.equal(initialSend.mock.callCount(), 0);
    await assert.rejects(relay.bridge.submitRedeem(unhex(restored.returnId), relay.signer, ordinaryPayout(relay, restored, termsAt(liveHead + 6n))),
      /interrupted after indexing/);
    const staged = await relay.bridge.journal.stagedB1Payout(restored.returnId);
    if (staged?.route !== 'ordinary') assert.fail('missing recoverable ordinary payout');
    assert.equal(sign.mock.callCount(), 1);
    const tx = decodeSignedTx(unhex(staged.send.raw));
    assert.equal(tx.request.maxFeePerGas, firstFee);
    assert.equal(await relay.bridge.evm.receipt(tx.hash), null);
    stop.mock.restore();
    const restarted = await open(device, rpc, { seed: key('holder'), now: clock });
    t.mock.method(restarted.signer, 'signTransaction', async () => assert.fail('must replay the indexed payout'));
    const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
    for (const through of [liveHead - 1n, liveHead, liveHead + 1n]) {
      await assert.rejects(restarted.bridge.submitRedeem(unhex(restored.returnId), restarted.signer, ordinaryPayout(restarted, restored, termsAt(through))),
        /remaining time or blocks/);
    }
    assert.equal(send.mock.callCount(), 0);
    const beforeDeadline = termsAt(liveHead + 6n);
    await assert.rejects(restarted.bridge.submitRedeem(unhex(restored.returnId), restarted.signer, ordinaryPayout(restarted, restored, original)),
      /this saved payout requires renewed B1 payer authorization/);
    const resume = (terms: PayerPolicy) =>
      restarted.bridge.submitRedeem(unhex(restored.returnId), restarted.signer, ordinaryPayout(restarted, restored, terms));
    await assert.rejects(resume({ ...beforeDeadline, feeBudget: tx.request.gas * tx.request.maxFeePerGas }),
      /ordinary payout exceeds the remaining renewed B1 fee budget/);
    send.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted broadcast'); });
    assert.equal((await resume(beforeDeadline)).state, 'pending');
    assert.equal(send.mock.callCount(), 1);
    assert.equal(hx(send.mock.calls[0].arguments[0]), staged.send.raw);
    const nonce = restarted.bridge.evm.nonce.bind(restarted.bridge.evm);
    const advanceOnNonce = t.mock.method(restarted.bridge.evm, 'nonce', async (...args: Parameters<EvmReader['nonce']>) => {
      const current = await nonce(...args);
      if (args[1] === 'pending') await chain.mine([]);
      return current;
    });
    await assert.rejects(resume(beforeDeadline), /remaining time or blocks/);
    advanceOnNonce.mock.restore();
    assert.equal(await restarted.bridge.evm.saneHead(), beforeDeadline.renewal.throughBlock - 5n);
    assert.equal(send.mock.callCount(), 1, 'the head advanced while reconciling the payer nonce');
    assert.equal((await resume(termsAt(liveHead + 7n))).state, 'pending');
    assert.equal(hx(send.mock.calls[1].arguments[0]), staged.send.raw);
    assert.equal((await restarted.bridge.reconcile(unhex(restored.returnId))).state, 'paid');
    assert.equal(send.mock.callCount(), 2);
    assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
    return;
  }
  let terms: PayerPolicy = original;
  const feeWindow = restored.recovery!.admission!.feeWindow!;
  const windowEnd = { expiresMs: BigInt(feeWindow.expiresMs), throughBlock: BigInt(feeWindow.throughBlock) };
  if (copied && scenario !== 'renewed') {
    const signed = t.mock.method(relay.signer, 'signTransaction');
    const offered = t.mock.method(relay.bridge.evm, 'sendRaw');
    await assert.rejects(recoverStep(relay, restored, original), { rule: 'CapacityPreflight', message: /restored without the return's earlier attempts/ });
    terms = await restoredTerms(relay, restored, original);
    const consent = terms.renewal!.restored!;
    assert.equal(restoredFeeConsent(original), undefined);
    assert.ok(restoredFeeConsent(terms)!.includes(`at most ${BigInt(restored.recovery!.totalFee)} wei, which the wallet cannot check`) &&
      restoredFeeConsent(terms)!.endsWith(`the combined maximum is ${BigInt(restored.recovery!.totalFee) + original.feeBudget} wei`));
    const changed = (change: Partial<typeof consent>) => ({ ...terms, renewal: { ...terms.renewal!, restored: { ...consent, ...change } } });
    await assert.rejects(recoverStep(relay, restored, { ...terms, renewal: { ...terms.renewal!, restored: undefined } }), /restored without the return's earlier attempts/);
    await assert.rejects(recoverStep(relay, restored, changed({ earlierFees: original.feeBudget - 1n })), /must state at least that or "unknown"/);
    await assert.rejects(recoverStep(relay, restored, changed({ journal: hx(key('another restore')) })), /belongs to another copy of this return/);
    assert.equal(signed.mock.callCount() + offered.mock.callCount(), 0);
    signed.mock.restore();
    offered.mock.restore();
  }
  if (lost) {
    if (scenario === 'lost-after-signing') await chain.call('eth_sendRawTransaction', [hx(unseen!)]);
    const sign = relay.signer.signTransaction.bind(relay.signer);
    t.mock.method(relay.signer, 'signTransaction', async (request: Parameters<typeof sign>[0]) => {
      const raw = await sign(request);
      authorize(raw);
      return raw;
    });
  }
  if (scenario === 'tranches') {
    // At 128 seals, the qualified curve budgets one Run, three Advances and settlement.
    assert.equal(proposed.price!.calls, 4n);
    const renewal = { returnId: restored.returnId, ...windowEnd, firstTip: tip, maxReplacementsPerNonce: 0 };
    const full = { ...policy, renewal };
    assert.equal(await relay.bridge.restoredConsent(unhex(restored.returnId)), undefined);
    await assert.rejects(recoverStep(relay, restored, { ...full, renewal: { ...renewal, restored: { journal: hx(key('copy')), earlierFees: 'unknown' } } }),
      /this journal holds every attempt/);
    const sign = t.mock.method(relay.signer, 'signTransaction');
    await assert.rejects(recoverStep(relay, restored, full), /remaining time or blocks/);
    assert.equal(sign.mock.callCount(), 0);
    terms = { ...full, renewal: { ...renewal, checkpointNonce: await relay.bridge.evm.nonce(relay.signer.address) } };
  }
  if (scenario === 'renewed') {
    const sign = t.mock.method(relay.signer, 'signTransaction');
    await assert.rejects(recoverStep(relay, restored, original), /restored without the return's earlier attempts/);
    terms = await restoredTerms(relay, restored, original, { expiresMs: windowEnd.expiresMs - 1n });
    const nonce = relay.bridge.evm.nonce.bind(relay.bridge.evm);
    const pending = t.mock.method(relay.bridge.evm, 'nonce', async (...[payer, at]: Parameters<EvmReader['nonce']>) =>
      at === 'pending' ? (await nonce(payer, 'latest')) + 1n : nonce(payer, at));
    await assert.rejects(recoverStep(relay, restored, terms), /reconcile outstanding payer nonces/);
    pending.mock.restore();
    assert.equal(sign.mock.callCount(), 0);
  }
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(relay.trust, async () => undefined), PRODUCTION_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, relay.trust);
  const main = await verifyReturn(chain.gamma, evidence, relay.trust, PRODUCTION_PARAMS);
  let output: { state: string; txHash?: Uint8Array };
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return;
    assert.deepEqual(data, complete.calldata);
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  if (cumulative) {
    const admission = restored.recovery!.admission!;
    const holderExpiry = Number(admission.admittedAtMs) + admission.holderWindowMs;
    const check = relay.bridge.checkB1PayoutWindow.bind(relay.bridge);
    const market = relay.bridge.evm.fees.bind(relay.bridge.evm);
    const sign = t.mock.method(relay.signer, 'signTransaction');
    let finalMarket = false;
    const handoff = t.mock.method(relay.bridge, 'checkB1PayoutWindow', async (...args: Parameters<typeof check>) => {
      finalMarket = args[4] !== undefined;
      try { await check(...args); } finally { finalMarket = false; }
    });
    let advanceHead = false;
    const expire = t.mock.method(relay.bridge.evm, 'fees', async () => {
      if (finalMarket && advanceHead) await chain.mine([]);
      else if (finalMarket) clockOffset += holderExpiry - clock();
      return market();
    });
    await assert.rejects(recoverStep(relay, restored, original), /original holder window expired/);
    assert.equal(clock(), holderExpiry);
    assert.equal(sign.mock.callCount(), 0);
    clockOffset = 0;
    const first = { ...policy, renewal: { returnId: restored.returnId, firstTip: tip, maxReplacementsPerNonce: 1,
      throughBlock: BigInt(admission.feeWindow!.throughBlock), expiresMs: BigInt(admission.feeWindow!.expiresMs) - 1n } };
    const head = await relay.bridge.evm.saneHead();
    advanceHead = true;
    await assert.rejects(recoverStep(relay, restored, { ...first, renewal: { ...first.renewal, throughBlock: head + 6n } }),
      /does not cover the remaining time or blocks/);
    assert.equal(await relay.bridge.evm.saneHead(), head + 1n);
    assert.equal(sign.mock.callCount(), 0);
    handoff.mock.restore();
    expire.mock.restore();

    const offer = t.mock.method(relay.bridge.evm, 'sendRaw');
    /** Stop after the signer returned a usable packet and before the wallet stores it. */
    const loseSignature = async (): Promise<Uint8Array> => {
      const staging = t.mock.method(relay.bridge.journal, 'stageB1Payout', async () => { throw new Error('interrupted before staging'); });
      await assert.rejects(recoverStep(relay, restored, first), /interrupted before staging/);
      staging.mock.restore();
      assert.equal(await relay.bridge.journal.stagedB1Payout(restored.returnId), undefined);
      const raw = await sign.mock.calls.at(-1)!.result!;
      const { request } = decodeSignedTx(raw);
      const fees = await relay.bridge.journal.holderFeeMaxima(restored, cfg.chainId, relay.signer.address, false);
      assert.equal(fees.get(request.nonce), request.gas * request.maxFeePerGas);
      return raw;
    };
    // The retry below uses the same nonce, so the exact budgets that follow count it once.
    await loseSignature();
    assert.equal(offer.mock.callCount(), 0);
    offer.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'leave first bid pending'); });
    assert.equal((await recoverStep(relay, restored, first)).state, 'pending');
    const lower = decodeSignedTx(offer.mock.calls[0].arguments[0]);
    const { store } = relay.bridge.journal;
    const scope = `${cfg.chainId}/${hx(lower.from).slice(2)}/${restored.domain.slice(2)}/${restored.returnId.slice(2)}`;
    const marker = `nb2/payer-fee-index/v2/${scope}`;
    assert.ok(await store.putIf(marker, '1', ''));
    await assert.rejects(open(device, rpc, { seed: key('holder'), now: clock }),
      /journal is from an unsupported pre-release wallet version\. Start a fresh wallet with the current version/);
    assert.ok(await store.putIf(marker, '', '1'));
    const raisedBid = t.mock.method(relay.bridge.evm, 'fees', async () => ({ ...await market(), priority: tip + 1n }));
    const executeRun = chain.coldCall;
    chain.coldCall = async (...args) => {
      if (eq(args[1], deployment.recovery) && !chain.simulating) throw new Nb2Error('PayoutFailed');
      return executeRun(...args);
    };
    assert.equal((await recoverStep(relay, restored, first)).state, 'retry');
    raisedBid.mock.restore();
    const failed = decodeSignedTx(offer.mock.calls[1].arguments[0]);
    assert.equal(failed.request.nonce, lower.request.nonce);
    assert.ok(failed.request.maxFeePerGas > lower.request.maxFeePerGas);
    let spent = failed.request.gas * failed.request.maxFeePerGas;
    if (scenario === 'mixed-routes') {
      // The signer's lost packet lands anyway. Only its reservation records the fee.
      const raw = await loseSignature();
      await chain.call('eth_sendRawTransaction', [hx(raw)]);
      const { request } = decodeSignedTx(raw);
      assert.equal(await relay.bridge.evm.nonce(relay.signer.address), request.nonce + 1n);
      spent += request.gas * request.maxFeePerGas;
    }
    chain.coldCall = executeRun;

    const restarted = await open(device, rpc, { seed: key('holder'), now: clock });
    chain.fund(restarted.signer.address, policy.feeBudget);
    const plan = restored.recovery!;
    const calibration = { pins: deployment.pins, runtimeHash: deployment.runtimeHash, vaultRuntimeHash: deployment.vaultRuntimeHash,
      ranges: doc.recovery.ranges.map((range: { execution: string }) => ({ ...range, execution: BigInt(range.execution) })) };
    const remaining = quoteScheduledRecoveryFee(unhex(restored.source), cfg.K, {
      cuts: plan.runCuts, completedRuns: 0, batch: plan.advanceGaps, advances: 0n, receiptBytes: admission.receiptBytes,
    }, calibration, { ...policy, chainId: cfg.chainId, worstCaseEnvelope: true, balance: policy.feeBudget });
    const fallback = remaining + BigInt(plan.ordinary!.gas) * lastFee;
    let replacement = { ...first, feeBudget: spent + fallback, renewal: { ...first.renewal, expiresMs: first.renewal.expiresMs + 1n } };
    // Exercise the SDK's own ordinary renewal gate after the recovery failure from the earlier authorization.
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, cfg.vault)) return executeRun(vault, to, data);
      vault.redeem(main.eta, main.minSegment, new Uint8Array(), { ret: verdictAbi(main) });
      return [];
    };
    const id = unhex(restored.returnId);
    const ordinaryOptions = { ...ordinaryPayout(restarted, restored, replacement), admit: undefined };
    const { gasLimit } = await restarted.bridge.buildRedeem(id, ordinaryOptions.envelope);
    const ordinaryBudget = spent + BigInt(plan.totalFee);
    const stop = t.mock.method(restarted.signer, 'signTransaction', async () => {
      throw new WalletError('SigningDeclined', 'ordinary exact budget reached the signer');
    });
    const submit = (feeBudget: bigint) => restarted.bridge.submitRedeem(id, restarted.signer,
      { ...ordinaryOptions, erc20Policy: { ...ordinaryOptions.erc20Policy!, feeBudget } });
    for (const budget of [spent + gasLimit * firstFee, ordinaryBudget - 1n]) {
      await assert.rejects(submit(budget), /ordinary payout exceeds the remaining renewed B1 fee budget/);
    }
    assert.equal(stop.mock.callCount(), 0);
    await assert.rejects(submit(ordinaryBudget), /ordinary exact budget reached the signer/);
    assert.equal(stop.mock.callCount(), 1);
    stop.mock.restore();
    if (scenario === 'mixed-routes') {
      // The refused request reserved this nonce at the same fee, so each retry still fits the exact budget.
      for (const [step, message] of [['stageB1Payout', 'interrupted after signing'], ['retainPayerSend', 'interrupted after staging']] as const) {
        const interrupted = t.mock.method(restarted.bridge.journal, step, async () => { throw new Error(message); });
        await assert.rejects(submit(ordinaryBudget), new RegExp(message));
        interrupted.mock.restore();
        assert.equal(!!await restarted.bridge.journal.stagedB1Payout(restored.returnId), step === 'retainPayerSend');
      }
      const replaying = await open(device, rpc, { seed: key('holder'), now: clock });
      t.mock.method(replaying.signer, 'signTransaction', async () => assert.fail('must replay the saved payout'));
      const sent = t.mock.method(replaying.bridge.evm, 'sendRaw');
      const replay = (feeBudget: bigint) => replaying.bridge.submitRedeem(id, replaying.signer,
        { ...ordinaryOptions, erc20Policy: { ...ordinaryOptions.erc20Policy!, feeBudget } });
      await assert.rejects(replay(ordinaryBudget - 1n), /ordinary payout exceeds the remaining renewed B1 fee budget/);
      assert.equal(sent.mock.callCount(), 0);
      await replay(ordinaryBudget);
      assert.equal((await replaying.bridge.reconcile(id)).state, 'paid');
      assert.equal(sent.mock.callCount(), 1);
      return;
    }
    chain.coldCall = executeRun;
    // The refused ordinary request keeps its nonce reserved at its own maximum fee.
    const declined = gasLimit * firstFee;
    const runSlot = failed.request.gas * lastFee;
    assert.ok(declined > runSlot);
    replacement = { ...replacement, feeBudget: replacement.feeBudget + declined - runSlot };

    const signAgain = t.mock.method(restarted.signer, 'signTransaction');
    await assert.rejects(recoverStep(restarted, restored, { ...replacement, feeBudget: replacement.feeBudget - 1n }), /does not fund the remaining recovery/);
    assert.equal(signAgain.mock.callCount(), 0);
    const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
    send.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'leave exact-funded bid pending'); });
    assert.equal((await recoverStep(restarted, restored, replacement)).state, 'pending');
    const packet = decodeSignedTx(send.mock.calls[0].arguments[0]);
    assert.ok(packet.request.gas * packet.request.maxFeePerGas < declined);
    const packetBudget = spent + declined;
    const resumed = await open(device, rpc, { seed: key('holder'), now: clock });
    const replay = t.mock.method(resumed.bridge.evm, 'sendRaw');
    for (const budget of [packetBudget, replacement.feeBudget - 1n]) {
      await assert.rejects(recoverStep(resumed, restored, { ...replacement, feeBudget: budget }), /does not fund the remaining recovery/);
    }
    assert.equal(replay.mock.callCount(), 0);
    const checkpoint = { ...replacement, feeBudget: packetBudget,
      renewal: { ...replacement.renewal, checkpointNonce: packet.request.nonce } };
    replay.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'leave checkpoint pending'); });
    assert.equal((await recoverStep(resumed, restored, checkpoint)).state, 'pending');
    assert.equal((await recoverStep(resumed, restored, replacement)).state, 'checkpoint');
    assert.equal(replay.mock.callCount(), 2);
    for (const call of replay.mock.calls) assert.deepEqual(call.arguments[0], send.mock.calls[0].arguments[0]);
    return;
  } else if (scenario === 'peer') {
    const offer = t.mock.method(relay.bridge.evm, 'sendRaw');
    offer.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted send'); });
    const first = await recoverStep(relay, restored, terms);
    assert.equal(first.state, 'pending');
    const originalRaw = offer.mock.calls[0].arguments[0];
    const originalTx = decodeSignedTx(originalRaw);
    // An earlier SDK version could sign on a copied journal. Its saved packet needs consent before it is offered again.
    await relay.bridge.journal.markRestored(restored.returnId as `0x${string}`);
    const unapproved = async () => {
      await assert.rejects(recoverStep(relay, restored, original), /restored without the return's earlier attempts/);
      assert.equal(offer.mock.callCount(), 1);
    };
    await unapproved();
    const peer = await open('peer-device');
    chain.fund(peer.signer.address, policy.feeBudget);
    const peerRecord = await restoreReturn(peer, file, original);
    await assert.rejects(recoverStep(peer, peerRecord, original), /restored without the return's earlier attempts/);
    output = await recoverStep(peer, peerRecord, await restoredTerms(peer, peerRecord, original));
    assert.equal(output.state, 'checkpoint');
    const portable = join(dir, 'peer-complete.json');
    await publishReturnBackup(peer, peerRecord, portable);
    await restoreReturn(relay, portable, { ...original, archives: ['http://archive.invalid'] });
    let priority = tip + 1n;
    t.mock.method(relay.bridge.evm, 'fees', async () => ({ baseFee: 7n, priority }));
    const nonce = relay.bridge.evm.nonce.bind(relay.bridge.evm);
    const pending = relay.bridge.evm.pendingCalls.bind(relay.bridge.evm);
    let pooled = true;
    let advanceBeforeSigning = false;
    let advanceBeforeBroadcast = false;
    let importChecked = false;
    t.mock.method(relay.bridge.evm, 'nonce', async (...[payer, at]: Parameters<EvmReader['nonce']>) => {
      const samePayer = eq(payer, relay.signer.address);
      const current = pooled && at === 'pending' && samePayer ? originalTx.request.nonce + 1n : await nonce(payer, at);
      if (samePayer && ((advanceBeforeSigning && at === undefined) || (advanceBeforeBroadcast && importChecked && at === 'latest'))) {
        advanceBeforeSigning = advanceBeforeBroadcast = false;
        await chain.mine([]);
      }
      return current;
    });
    const poolReads = t.mock.method(relay.bridge.evm, 'pendingCalls', async (to: Uint8Array) =>
      pooled && eq(to, originalTx.request.to) ? [{ hash: originalTx.hash, calldata: originalTx.request.data }] : pending(to));
    const { journal } = (await relay.bridge.restoredConsent(unhex(restored.returnId)))!;
    const renewFor = async (blocks?: bigint) => ({ ...original, renewal: {
      returnId: restored.returnId, expiresMs: windowEnd.expiresMs,
      throughBlock: blocks === undefined ? windowEnd.throughBlock : (await relay.bridge.evm.saneHead()) + blocks, firstTip: tip, maxReplacementsPerNonce: 1,
      restored: { journal, earlierFees: 'unknown' as const },
    } });
    const reads = t.mock.method(relay.bridge.evm, 'receipt');
    const sign = t.mock.method(relay.signer, 'signTransaction');
    // The saved bid is now too low, so this would sign a replacement.
    await unapproved();
    assert.equal(sign.mock.callCount(), 0);
    const signingTerms = await renewFor(6n);
    advanceBeforeSigning = true;
    await assert.rejects(recoverStep(relay, restored, signingTerms), /remaining time or blocks/);
    assert.equal(await relay.bridge.evm.saneHead(), signingTerms.renewal.throughBlock - 5n);
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(offer.mock.callCount(), 1);

    const broadcastingTerms = await renewFor(6n);
    const checkImport = relay.bridge.evm.checkReturnImport.bind(relay.bridge.evm);
    const checked = t.mock.method(relay.bridge.evm, 'checkReturnImport', async (...args: Parameters<EvmReader['checkReturnImport']>) => {
      await checkImport(...args);
      importChecked = true;
    });
    advanceBeforeBroadcast = true;
    await assert.rejects(recoverStep(relay, restored, broadcastingTerms), /remaining time or blocks/);
    checked.mock.restore();
    assert.equal(await relay.bridge.evm.saneHead(), broadcastingTerms.renewal.throughBlock - 5n);
    assert.equal(sign.mock.callCount(), 1, 'the rebid was signed while the window was open');
    assert.equal(offer.mock.callCount(), 1, 'the final nonce read expired the rebid before broadcast');

    terms = await renewFor();
    offer.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'interrupted replacement'); });
    const rebid = await recoverStep(relay, restored, terms);
    assert.equal(rebid.state, 'pending');
    const replacement = decodeSignedTx(offer.mock.calls[1].arguments[0]);
    assert.deepEqual(replacement.request, { ...originalTx.request, maxFeePerGas: lastFee, maxPriorityFeePerGas: replacementBid(tip) });
    priority = tip;
    const poolReadCount = poolReads.mock.callCount();
    assert.equal((await recoverStep(relay, restored, terms)).state, 'pending');
    assert.ok(poolReads.mock.callCount() > poolReadCount, 'replay recognized the original hash in the pool');
    assert.deepEqual(offer.mock.calls[2].arguments[0], offer.mock.calls[1].arguments[0]);
    assert.equal(sign.mock.callCount(), 1, 'the interrupted replacement is replayed without another signature');
    pooled = false;
    for (const hash of [originalTx.hash, replacement.hash]) {
      assert.ok(reads.mock.calls.some((call) => eq(call.arguments[0], hash)));
    }
  } else {
    output = await recoverStep(relay, restored, terms);
    assert.equal(output.state, 'checkpoint');
  }
  // The copy has spent part of its budget. Only its name survives in this wallet, without the return and its fees.
  let emptied: Wallet | undefined;
  if (scenario === 'original') {
    const name = terms.renewal!.restored!.journal as `0x${string}`;
    const marker = `nb2/restored/v1/${restored.domain.slice(2)}/${restored.returnId.slice(2)}`;
    assert.equal(await relay.bridge.journal.store.get(marker), name);
    const restarted = await open(device, rpc, { seed: key('holder'), now: clock });
    assert.equal((await restarted.bridge.restoredConsent(unhex(restored.returnId)))!.journal, name, 'a restart keeps the name');
    emptied = await open('emptied', rpc, { seed: key('holder'), now: clock });
    assert.ok(await emptied.bridge.journal.store.putIf(marker, null, name));
    const record = await restoreReturn(emptied, file, original);
    const signed = t.mock.method(emptied.signer, 'signTransaction');
    const offered = t.mock.method(emptied.bridge.evm, 'sendRaw');
    const lostHistory = { rule: 'CapacityPreflight', message: /Import the backup into a fresh wallet directory and approve fresh terms/ };
    for (const approved of [terms, original]) await assert.rejects(recoverStep(emptied, record, approved), lostHistory);
    await assert.rejects(emptied.bridge.restoredConsent(unhex(restored.returnId)), lostHistory);
    // Importing again does not bring the name back.
    await restoreReturn(emptied, file, original);
    await assert.rejects(recoverStep(emptied, record, terms), lostHistory);
    assert.equal(signed.mock.callCount() + offered.mock.callCount(), 0);

    // An import stopped after any durable write never gains the original journal's authority, whether `burn` or another
    // import continues it.
    // The surviving claim is the one that marks the original journal.
    const claimKey = `nb2/b1-payer/v1/${cfg.chainId}/${hx(holder.signer.address).slice(2)}`;
    const claim = (await holder.bridge.journal.store.get(claimKey))!;
    assert.match(claim, /#sign:/);
    let finishedBurns = 0;
    for (const [token, next, claimed] of [[true, 'burn', false], [true, 'burn', true], [false, 'import', true]] as const) {
      for (let writes = 1; ; writes++) {
        const copy = `stopped-${token}-${claimed}-${writes}`;
        if (token) cpSync(join(dir, 'planned-device'), join(dir, copy), { recursive: true });
        const reopen = () => open(copy, rpc, { seed: key('holder'), now: clock });
        const stopping = await reopen();
        const { store } = stopping.bridge.journal;
        if (claimed) assert.ok(await store.putIf(claimKey, await store.get(claimKey), claim));
        const put = store.putIf.bind(store);
        let left = writes;
        t.mock.method(store, 'putIf', async (...args: Parameters<typeof put>) => {
          if (left <= 0) throw new Error('stopped import');
          const written = await put(...args);
          if (--left === 0) throw new Error('stopped import');
          return written;
        });
        const stopped = await restoreReturn(stopping, file, original).then(() => false, (e: Error) => /stopped import/.test(e.message) || assert.fail(e));
        if (!stopped) break;
        const reopened = await reopen();
        const signed = t.mock.method(reopened.signer, 'signTransaction');
        const held = await reopened.bridge.journal.ret(restored.returnId);
        const imported = held?.burnRequest === restored.burnRequest;
        if (next === 'burn') {
          const finished = burn(reopened, 'coin', undefined, undefined, original);
          if (imported) { await finished; finishedBurns++; }
          else await assert.rejects(finished);
        }
        else await restoreReturn(reopened, file, original);
        const record = (await reopened.bridge.journal.ret(restored.returnId))!;
        const refusal = { rule: 'CapacityPreflight', message: /restored without the return's earlier attempts|Import the backup into a fresh wallet directory/ };
        if (record.burned) await assert.rejects(recoverStep(reopened, record, original), refusal);
        else assert.equal(record.status, 'planned');
        // Whatever the record says, this journal never counts as the one that signed the burn.
        const origin = await reopened.bridge.journal.restoredJournal(cfg.chainId, record).catch((e: Error) => e.message);
        assert.match(origin!, /^0x[0-9a-f]{64}$|Import the backup into a fresh wallet directory/);
        assert.equal(signed.mock.callCount(), 0);
      }
    }
    assert.ok(finishedBurns >= 2, `burn finished ${finishedBurns} interrupted imports`);

    // A first import that fails before it stores the return leaves no name behind, so it can be repeated.
    const retried = await open('retried', rpc, { now: clock });
    const interrupted = t.mock.method(retried.bridge.journal, 'markImported', async () => { throw new Error('interrupted import'); });
    await assert.rejects(restoreReturn(retried, file, original), /interrupted import/);
    interrupted.mock.restore();
    assert.equal(await retried.bridge.journal.store.get(marker), null);
    await restoreReturn(retried, file, original);
    assert.match((await retried.bridge.restoredConsent(unhex(restored.returnId)))!.journal, /^0x[0-9a-f]{64}$/);
  }
  if (scenario === 'tranches') {
    await assert.rejects(recoverStep(relay, restored, terms), /specified nonce/);
    terms = { ...terms, renewal: { ...terms.renewal!, checkpointNonce: await relay.bridge.evm.nonce(relay.signer.address) } };
  }
  if (scenario === 'renewed') {
    await assert.rejects(recoverStep(relay, restored, original), /restored without the return's earlier attempts/);
  }
  const rootProof = await recoveryRpcSource(relay.bridge.evm, output.txHash!)(deployment.recovery, complete.event);
  const logs = await relay.bridge.evm.segmentLogs(cfg.vault, BigInt(restored.fromBlock), 0n, BigInt(seals));
  const proofs = await Promise.all(logs.map((seal) => relay.bridge.evm.receiptProof(seal.transactionHash, cfg.vault, TOPIC.SegmentSealed, false, seal)));
  const gaps = await session.certifiedGaps(relay.trust, 0n, unhex(restored.startHead), proofs.map((p) => p.encoded));
  let prior: { seq: bigint; cursor?: { next: bigint; head: Uint8Array } } = { seq: 1n };
  let evidenceOfPrior = rootProof;
  for (let from = 0; from < seals; from += q) {
    const advance = await session.gaps('advanceGaps', relay.trust, evidenceOfPrior, prior, gaps.slice(from, from + q), from === 0 ? unhex(restored.startHead) : undefined);
    chain.coldCall = async (_vault, to, data) => {
      if (!eq(to, deployment.recovery)) return;
      assert.deepEqual(data, advance.calldata);
      return [{ address: to, topics: advance.event!.topics, data: advance.event!.data }];
    };
    if (scenario === 'renewed' && from === 0) {
      // Another authorization does not reset the budget of a copied journal, as the consent states one combined maximum.
      const { request } = decodeSignedTx(unhex(JSON.parse(readFileSync(join(relay.dir, `recovery-${restored.returnId.slice(2)}.json`), 'utf8')).attempts.at(-1)));
      const next = { ...terms, renewal: { ...terms.renewal!, expiresMs: terms.renewal!.expiresMs + 1n } };
      await assert.rejects(recoverStep(relay, restored, { ...next, feeBudget: request.gas * request.maxFeePerGas - 1n }),
        /remaining budget exceed the declared limits/);
      terms = next;
    }
    output = await recoverStep(relay, restored, terms);
    assert.equal(output.state, 'checkpoint');
    evidenceOfPrior = await recoveryRpcSource(relay.bridge.evm, output.txHash!)(deployment.recovery, advance.event!);
    prior = { seq: prior.seq + 1n, cursor: { next: BigInt(from + q), head: unhex(restored.startHead) } };
    if (from + q < seals) {
      prior.cursor!.head = foldHistory(relay.bridge.domain, cfg.K, main.eta, BigInt(from),
        from === 0 ? unhex(restored.startHead) : prior.cursor!.head, gaps.slice(from, from + q));
    }
    if (scenario === 'tranches') terms = { ...terms, renewal: { ...terms.renewal!,
      checkpointNonce: from + q < seals ? await relay.bridge.evm.nonce(relay.signer.address) : undefined } };
  }
  chain.coldCall = async (vault, to) => {
    if (!eq(to, cfg.vault)) return;
    vault.redeem(main.eta, BigInt(seals), new Uint8Array(), { ret: verdictAbi({ ...main, minSegment: BigInt(seals) }) });
    return [];
  };
  if (staleBid) {
    chain.fund(relay.signer.address, policy.feeBudget);
    const sent = t.mock.method(relay.bridge.evm, 'sendRaw');
    sent.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'leave settlement pending'); });
    assert.equal((await resumePayout(relay, restored, original)).state, 'pending');
    const saved = decodeSignedTx(sent.mock.calls[0].arguments[0]);
    assert.equal(saved.request.nonce + 1n, BigInt(restored.recovery!.envelope!.maxNonce));
    const rollover = await open('rollover');
    await sealTestSegments(chain, rollover, 2);
    const start = BigInt(seals);
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, cfg.vault)) return;
      const segments = chain.vault.events.flatMap((event) => event.name === 'SegmentSealed' && event.segment >= start ?
        [{ index: event.segment, before: event.before, after: event.after, z: event.ids, root: GapTree.build(event.ids)!.root }] : []);
      const history = eq(data, saved.request.data) ? new Uint8Array() : buildHistory(segments, eta, start, vault.c, segments[0].before).history;
      vault.redeem(main.eta, start, history, { ret: verdictAbi({ ...main, minSegment: start }) });
      return [];
    };
    const sign = t.mock.method(relay.signer, 'signTransaction');
    const balance = await relay.bridge.evm.balance(relay.signer.address);
    await assert.rejects(resumePayout(relay, restored, policy), /Use renewed B1 payer authorization/);
    assert.equal(sent.mock.callCount(), 1);
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(await relay.bridge.evm.balance(relay.signer.address), balance);
    assert.equal(await relay.bridge.evm.nonce(relay.signer.address, 'latest'), saved.request.nonce);

    const window = restored.recovery!.admission!.feeWindow!;
    const inWindow = { ...policy, renewal: {
      returnId: restored.returnId, firstTip: tip, maxReplacementsPerNonce: 1,
      throughBlock: BigInt(window.throughBlock), expiresMs: BigInt(window.expiresMs),
    } };
    const marketTip = tip + 1n;
    t.mock.method(relay.bridge.evm, 'fees', async () => ({ baseFee: 7n, priority: marketTip }));
    await assert.rejects(resumePayout(relay, restored, inWindow), /cannot cover inclusion/);
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 1);
    assert.equal(await relay.bridge.evm.balance(relay.signer.address), balance);

    await sealTestSegments(chain, rollover, q - 3);
    const head = await relay.bridge.evm.saneHead();
    assert.ok(head >= BigInt(window.throughBlock));
    assert.equal(chain.vault.c - start, BigInt(q - 1));
    assert.equal(restored.recovery!.admission!.finalArrivals, '1');
    assert.equal(restored.recovery!.admission!.advanceArrivals, '1');
    // One Advance can cover the current 63 seals. An arrival during replay
    // requires two Advances, as well as a slot each for the replay and payout.
    const renewedMaxNonce = saved.request.nonce + 3n;
    const ceiling = 2_000_000n;
    const replacementFeeCapWei = replacementBid(ceiling + marketTip);
    terms = { ...policy, maxNonce: renewedMaxNonce, maxFeePerGas: replacementFeeCapWei, renewal: {
      ...inWindow.renewal, freshTerms: true, baseFeeCeilingWei: ceiling, firstTip: undefined,
      inclusionTipWei: marketTip, replacementFeeCapWei, settlementNonce: saved.request.nonce,
      throughBlock: head + 50n, expiresMs: BigInt(clock()) + 50_000n,
    } };
    await assert.rejects(resumePayout(relay, restored, { ...terms, maxNonce: renewedMaxNonce - 1n }),
      /renewed payer authorization does not fund the remaining recovery/);
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 1);
    sent.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'leave fee-only replacement pending'); });
    assert.equal((await resumePayout(relay, restored, terms)).state, 'pending');
    const replacement = decodeSignedTx(sent.mock.calls[1].arguments[0]);
    assert.deepEqual(replacement.request, { ...saved.request, maxFeePerGas: replacementBid(saved.request.maxFeePerGas), maxPriorityFeePerGas: replacementBid(tip) });
    await assert.rejects(resumePayout(relay, restored, { ...terms, renewal: { ...terms.renewal!, inclusionTipWei: tip } }), /cannot cover inclusion/);
    assert.equal(sent.mock.callCount(), 2);
    assert.equal(sign.mock.callCount(), 1);
    assert.equal((await resumePayout(relay, restored, terms)).state, 'retry');
    assert.deepEqual(sent.mock.calls[2].arguments[0], sent.mock.calls[1].arguments[0]);
    assert.equal((await relay.bridge.evm.receipt(replacement.hash))?.status, '0x0');
    assert.equal(sign.mock.callCount(), 1);
    const paid = await resumePayout(relay, restored, { ...terms, renewal: {
      ...terms.renewal!, settlementNonce: replacement.request.nonce + 1n,
    } });
    assert.equal(sent.mock.callCount(), 4);
    const payout = decodeSignedTx(sent.mock.calls[3].arguments[0]);
    assert.equal(payout.request.nonce, replacement.request.nonce + 1n);
    assert.equal(payout.request.maxPriorityFeePerGas, marketTip);
    assert.ok(!eq(payout.request.data, replacement.request.data));
    const mined = chain.blocks.flatMap((block) => block.receipts).find(({ tx }) => eq(tx, payout.hash));
    assert.equal(paid.state, 'paid', mined?.revert ? hx(mined.revert) : undefined);
    assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
    return;
  }
  output = await recoverStep(relay, restored, terms);
  assert.equal(output.state, 'paid');
  if (lost) {
    const { earlierFees } = terms.renewal!.restored!;
    assert.ok(typeof earlierFees === 'bigint' && unseenFees <= earlierFees);
    assert.ok(authorized() - unseenFees <= terms.feeBudget, `authorized ${authorized() - unseenFees} wei of the approved ${terms.feeBudget}`);
  }
  const paid = (await relay.bridge.journal.ret(restored.returnId))!;
  assert.deepEqual(unhex(paid.eta!), eta);
  assert.deepEqual(paid.recovery, restored.recovery);
  assert.equal(paid.burned, restored.burned);
  assert.equal((await recoverStep(relay, restored, terms)).state, 'paid');
  if (copied) {
    // A certified payment needs no payer terms, here or on another fresh copy.
    assert.equal((await recoverStep(relay, restored, original)).state, 'paid');
    assert.equal(await relay.bridge.restoredConsent(unhex(restored.returnId)), undefined);
    const late = await open('after payment', rpc, { now: clock });
    assert.equal((await restoreReturn(late, file, original)).status, 'paid');
  }
  if (emptied) assert.equal((await restoreReturn(emptied, file, original)).status, 'paid');
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
});
}

for (const scenario of ['next-block', 'late-send', 'failed-settlement', 'legacy-unprepared', 'idle-boundary-d0', 'idle-boundary-d1', 'funded-native', 'funded-wuct', 'portable', 'fresh-failure', 'rebid', 'stale', 'stale-wuct', 'stale-tranches'] as const) {
test({
  'next-block': 'paced recovery releases a closing settlement at S+10 and certifies Paid by E+2',
  'late-send': 'paced recovery explicitly refuses broadcast if the head reaches E after signing',
  'failed-settlement': 'paced recovery refuses another original-terms signature after a different mined failure, including a reopened base-version journal',
  'legacy-unprepared': 'paced recovery refuses a new window for an unversioned burn after its original cutoff',
  'idle-boundary-d0': 'paced recovery broadcasts before the first seal at the minimum spacing with zero tip lag',
  'idle-boundary-d1': 'paced recovery broadcasts before the first seal at the minimum spacing with one-block tip lag',
  'funded-native': 'paced recovery resumes the exactly funded native idle packet from 630 to 632',
  'funded-wuct': 'paced WUCT recovery resumes the exactly funded idle packet from 811 to 813',
  portable: 'paced recovery signs under the prepared endpoint and carries fresh limits through portable Complete',
  'fresh-failure': 'a certified fresh settlement failure consumes the authorized nonce on both devices',
  rebid: 'paced recovery resumes a durable settlement at the same nonce after restart',
  stale: 'paced recovery pays after a delayed restart with a stale settlement and no new seal',
  'stale-wuct': 'paced WUCT recovery pays after a delayed restart with a stale settlement and 16 uncovered segments',
  'stale-tranches': 'paced WUCT recovery drains a stale nonce and pays across windows with 120 uncovered segments',
}[scenario], async (t) => {
  const idleBoundary = scenario.startsWith('idle-boundary-');
  const tipLag = scenario === 'idle-boundary-d1' ? 1 : 0;
  const spacing = idleBoundary ? tipLag + 5 : 11;
  const fundingHeight = scenario === 'funded-native' ? 630n : scenario === 'funded-wuct' ? 811n : undefined;
  const tranches = scenario === 'stale-tranches';
  const wuct = scenario === 'stale-wuct' || scenario === 'funded-wuct' || tranches;
  const stale = scenario === 'stale' || scenario === 'stale-wuct' || tranches;
  const uncovered = tranches ? 120 : wuct ? 16 : 2;
  const { open, chain, cfg, deployment, manifest, dir, rpc } = await setup(t, false, true, wuct);
  const doc = JSON.parse(readFileSync(manifest, 'utf8'));
  const tipKey = key('paced wallet tip');
  const publicKey = secp256k1.getPublicKey(tipKey);
  let clockOffset = 0;
  const now = () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 + clockOffset;
  const quantity = (n: bigint | number) => '0x' + n.toString(16);
  const tipRpc: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method !== 'unicity_getCertifiedTipV1') return rpc.call<T>(method, params);
    const block = chain.blocks.at(-2)!;
    const validUntil = now() + 500;
    const digest = HU(ascii('nb2/certified-tip/v1'), cfg.executionGenesis, u64(block.header.number), block.hash, u64(tipLag), u64(validUntil));
    const signature = secp256k1.sign(digest, tipKey, { prehash: false, format: 'recovered' });
    return { number: quantity(block.header.number), hash: hx(block.hash), validUntilMs: quantity(validUntil),
      signature: hx(concat(signature.subarray(1), signature.subarray(0, 1))) } as T;
  } };
  const tip = { now, certifiedTipRpc: tipRpc, certifiedTipPublicKey: publicKey };
  const walletRevision = 'a'.repeat(40);
  const word = '0x' + '99'.repeat(32);
  doc.recovery.ranges = doc.recovery.ranges.filter(({ max }: { max: { entry: string; gaps: number } }) =>
    max.entry === 'run' || max.gaps <= 3).map((range: any) => ({
    ...range, max: { ...range.max, receiptBytes: 26_489 }, maxSignedBytes: 524_288, maxGas: '24000000',
  }));
  doc.pins.sealSpacingBlocks = spacing;
  doc.blockRate = { sealSpacingBlocks: spacing, certifiedBlockInterval: { policy: 'v1', minimumMs: 1000 }, observationLagBlocks: 1,
    observationFreshness: { tipSourcePolicySha256: b1CalibrationDigest({ publicKey: hx(publicKey) }), maxTipLagBlocks: tipLag,
      walletCheck: 'certified-tip-ancestry-v1', walletRevision },
    finalSettlement: { inclusionBlocksAfterEligibility: 1, paidBlocksAfterEligibility: 2, maxCertifiedBlockIntervalMs: 5000 },
    sealArrivals: { burst: 0, periodMs: (spacing - 1) * 1000, perPeriod: 1 } };
  if (fundingHeight !== undefined) {
    while (chain.blocks.at(-2)!.header.number < fundingHeight - 20n) await chain.mine([]);
  }
  const reference = chain.blocks.at(-2)!;
  const throughBlock = Number(reference.header.number) + (wuct ? 1579 : 200);
  const binding: Record<string, unknown> = {
    genesis: hx(cfg.executionGenesis), gammaSha256: hx(sha256(chain.gamma)), vaultRuntime: hx(deployment.vaultRuntimeHash), sealSpacingBlocks: spacing,
    verifierRuntime: hx(cfg.verifierCodeHash), recoveryRuntime: hx(deployment.runtimeHash), recoveryPins: hx(deployment.pins),
    profileSha256: hx(cfg.semanticProfileHash), blockPolicySha256: hx(sha256(generationProfile)), receiptRule: word, emitterDigest: word, walletRevision,
    specification: HOLDER_COMMITMENT_SPECIFICATION, blockRateSha256: b1CalibrationDigest(doc.blockRate),
    calibrationSha256: b1CalibrationDigest({ ranges: doc.recovery.ranges, ordinaryRanges: [] }),
    token: cfg.erc20 ? hx(cfg.erc20.token) : null,
    tokenRuntime: cfg.erc20 ? hx(HE(chain.code.get(hx(cfg.erc20.token).slice(2))!)) : null,
    receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, calldataBytes: 393_216, signedBytes: 524_288, peerSignedBytes: 524_288, frameBytes: 1_048_576 },
  };
  doc.feeEnvelope = { schema: 'unicity-nb2-fee-v1', qualification: 'qualified', binding, bounds: {
    evidenceSha256: word, assetClass: wuct ? 'erc20-exact' : 'native-eoa', baseFeeRule: 'd2-deployment-bound',
    baseFeeCeilingWei: '2000000', inclusionTipWei: '1', replacementFeeCapWei: '0',
    maxReplacementsPerNonce: 0, maxCalls: 200, maxBlocks: 200, maxTimeMs: 120_000,
    maxBlocksInWindow: { burst: 1, periodMs: 1000, perPeriod: 1 }, ordinaryAttempts: 0,
    erc20Reference: { block: Number(reference.header.number), blockHash: hx(reference.hash), baseFeeWei: '7',
      throughBlock, ordinaryGasCapacity: 60_000_000, liveFeeWei: '0', liveTipWei: '0',
      d2: [{ throughBlock, maxOrdinaryGas: 30_000_000, floorWei: '7', denominator: 8 }] },
  } };
  doc.peakWindowEnvelope = { schema: 'unicity-nb2-peak-v1', qualification: 'qualified', binding, bounds: {
    evidenceSha256: word, holderWindowMs: 10_000, observationAgeMs: 300_000, serviceHorizonMs: 120_000,
    arrivals: doc.blockRate.sealArrivals, restoreMs: 0, burnMs: 1, importMs: 0, ordinaryMs: 0,
    runMs: 1, advanceMs: 1000, finalMs: 65_000, refreshMs: 0, maxRunCalls: 32, advanceBatch: 3,
  } };
  binding.admissionBoundsSha256 = b1CalibrationDigest({ fee: doc.feeEnvelope.bounds, peak: doc.peakWindowEnvelope.bounds });
  doc.profile = { specification: HOLDER_COMMITMENT_SPECIFICATION };
  writeFileSync(join(dir, 'b1-profile.json'), generationProfile);
  writeFileSync(manifest, JSON.stringify(doc));
  const holder = await open('holder', rpc, tip);
  chain.fund(holder.signer.address, 10n ** 29n);
  const policy = { ...caps, maxFeePerGas: 2_000_001n, maxPriorityFeePerGas: 1n, feeBudget: 10n ** 29n,
    maxTransactionFee: 10n ** 28n, feeWindowMs: 120_000n };
  if (scenario === 'failed-settlement' || fundingHeight !== undefined) {
    policy.feeBudget = (await planReturn(holder, 'coin', undefined, undefined, policy)).price!.totalFee;
    if (fundingHeight !== undefined) chain.balances.set(hx(holder.signer.address).slice(2), policy.feeBudget);
  }
  const file = join(dir, 'paced-burn.json');
  if (scenario === 'legacy-unprepared') {
    // Produce a certified burn whose signed admission uses the pre-upgrade quote.
    const bridge = holder.bridge as unknown as {
      admitB1Return(record: ReturnRecord, amount: bigint, input?: ReturnAdmission): Promise<{ price: AdmissionPrice }>;
    };
    const admit = bridge.admitB1Return.bind(bridge);
    const legacy = t.mock.method(bridge, 'admitB1Return', async (...args: Parameters<typeof admit>) => {
      const result = await admit(...args);
      const admission = args[0].recovery!.admission!;
      delete admission.settlementWindowVersion;
      const height = BigInt(admission.block);
      result.price.finalSettlement = { inclusionBlock: height + 3n, paidBlock: height + 4n };
      admission.finalSettlement = { inclusionBlock: String(height + 3n), paidBlock: String(height + 4n) };
      return result;
    });
    await burn(holder, 'coin', undefined, undefined, policy, file, () => undefined);
    legacy.mock.restore();
  } else {
    await burn(holder, 'coin', undefined, undefined, policy, file, () => undefined);
  }
  const [rec] = await holder.bridge.journal.returns();
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(holder.trust, async () => {}), PRODUCTION_PARAMS, deployment);
  const verdict = await verifyReturn(chain.gamma, evidence, holder.trust, PRODUCTION_PARAMS);
  const answer = { ret: verdictAbi({ ...verdict, asset: ASSET_UCT }) };
  const payWithoutGaps: typeof chain.coldCall = async (vault, to) => {
    if (!eq(to, cfg.vault)) return;
    vault.redeem(verdict.eta, verdict.minSegment, new Uint8Array(), answer);
    return [];
  };
  let prior: { seq: bigint; receipt: Uint8Array } | undefined;
  let from = 0;
  for (const count of rec.recovery!.runCuts) {
    const run = await session.run(from, count, holder.trust, prior);
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, deployment.recovery)) return payWithoutGaps(vault, to, data);
      assert.deepEqual(data, run.calldata);
      return [{ address: to, topics: run.event.topics, data: run.event.data }];
    };
    const result = await recoverStep(holder, rec, policy);
    assert.equal(result.state, 'checkpoint');
    const receipt = await recoveryRpcSource(holder.bridge.evm, result.txHash!)(deployment.recovery, run.event);
    prior = { seq: (prior?.seq ?? 0n) + 1n, receipt };
    from = run.end;
  }
  assert.ok(prior);
  if (scenario === 'legacy-unprepared') {
    const reopened = await open('holder', rpc, tip);
    const [old] = await reopened.bridge.journal.returns();
    assert.equal(old.recovery!.admission!.settlementWindowVersion, undefined);
    assert.ok(BigInt(now()) < BigInt(old.recovery!.admission!.feeWindow!.expiresMs));
    const key = `nb2/v1/${hx(reopened.bridge.domain).slice(2)}/settlement-window/${old.returnId.slice(2)}`;
    assert.equal(await reopened.bridge.journal.store.get(key), null);
    chain.coldCall = payWithoutGaps;
    chain.simulateExact = true;
    const signer = t.mock.method(reopened.signer, 'signTransaction');
    const sent = t.mock.method(reopened.bridge.evm, 'sendRaw');
    const bind = reopened.bridge.bindFinalSettlement.bind(reopened.bridge);
    t.mock.method(reopened.bridge, 'bindFinalSettlement', async (...args: Parameters<typeof bind>) => {
      const built = args[2]!.block.header.number;
      await chain.mine([]);
      assert.equal(chain.blocks.at(-1)!.header.number, built + 2n);
      // The certified build height allowed inclusion only through H+3 in the old wallet.
      return bind(...args);
    });
    await assert.rejects(recoverStep(reopened, old, policy),
      /lacks an authorized idle settlement window; fresh payer terms are required/);
    assert.equal(signer.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 0);
    assert.equal(await reopened.bridge.journal.store.get(key), null);
    return;
  }
  if (fundingHeight !== undefined) {
    chain.coldCall = payWithoutGaps;
    chain.simulateExact = true;
    while (chain.blocks.at(-2)!.header.number < fundingHeight) await chain.mine([]);
    const bind = holder.bridge.bindFinalSettlement.bind(holder.bridge);
    const sign = t.mock.method(holder.signer, 'signTransaction');
    const interrupted = t.mock.method(holder.bridge.evm, 'sendRaw', async (_raw: Uint8Array) => {
      assert.equal(chain.blocks.at(-1)!.header.number, fundingHeight + 2n);
      throw new RpcError(429, 0, 'restart after preparing and signing');
    });
    t.mock.method(holder.bridge, 'bindFinalSettlement', async (...args: Parameters<typeof bind>) => {
      assert.equal(args[2]!.block.header.number, fundingHeight);
      await chain.mine([]); // The next block arrives while preparing, before the first durable bind.
      return bind(...args);
    });
    const startingNonce = await holder.bridge.evm.nonce(holder.signer.address);
    const observed = BigInt(now());
    assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
    assert.equal(sign.mock.callCount(), 1);
    assert.equal(interrupted.mock.callCount(), 1);
    const raw = interrupted.mock.calls[0].arguments[0];
    const saved = decodeSignedTx(raw);
    assert.equal(saved.request.nonce, startingNonce);

    const reopened = await open('holder', rpc, tip);
    const signed = t.mock.method(reopened.signer, 'signTransaction');
    const send = reopened.bridge.evm.sendRaw.bind(reopened.bridge.evm);
    const sent = t.mock.method(reopened.bridge.evm, 'sendRaw', async (offered: Uint8Array) => {
      assert.deepEqual(offered, raw);
      assert.equal(chain.blocks.at(-1)!.header.number, fundingHeight + 8n);
      await chain.mine([]); // The next payload is already fixed.
      return send(offered);
    });
    const windowKey = `nb2/v1/${hx(holder.bridge.domain).slice(2)}/settlement-window/${rec.returnId.slice(2)}`;
    const retained = (await reopened.bridge.journal.store.get(windowKey))!;
    const window = JSON.parse(retained);
    assert.equal(window.height, String(fundingHeight));
    assert.equal(window.inclusionBlock, String(fundingHeight + 10n));
    assert.equal(window.paidBlock, String(fundingHeight + 11n));
    assert.equal(window.expiresMs, String(observed + 55_000n));
    assert.equal(window.callHash, hx(HE(saved.request.data)));
    assert.equal(window.payer, hx(reopened.signer.address));
    assert.equal(window.nonce, String(startingNonce));
    const endpoint = (await reopened.bridge.certifiedSettlementEndpoint())!;
    const packet = await session.gaps('redeemRecovered', reopened.trust, prior.receipt, { seq: prior.seq }, []);
    await assert.rejects(reopened.bridge.bindFinalSettlement(rec, {
      ...packet, calldata: concat(packet.calldata, Uint8Array.of(0)),
    }, endpoint), /another settlement call requires fresh payer terms/);

    const fee = reopened.bridge.evm.fees.bind(reopened.bridge.evm);
    const market = t.mock.method(reopened.bridge.evm, 'fees', async () => ({ ...await fee(), baseFee: 2_000_001n }));
    await assert.rejects(recoverStep(reopened, rec, policy), /base fee exceeds the authorized B1 ceiling/);
    market.mock.restore();
    clockOffset = 55_000;
    await assert.rejects(recoverStep(reopened, rec, policy), /last qualified settlement inclusion block has closed/);
    clockOffset = 0;
    assert.equal(signed.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 0);

    while (chain.blocks.at(-1)!.header.number < fundingHeight + 8n) await chain.mine([]);
    assert.equal((await reopened.bridge.checkFinalSettlement(rec.returnId, saved.request.data))?.inclusionBlock, fundingHeight + 10n);
    const lateHead = t.mock.method(reopened.bridge.evm, 'saneHead', async () => fundingHeight + 9n);
    await assert.rejects(reopened.bridge.checkFinalSettlement(rec.returnId, saved.request.data),
      /last qualified settlement inclusion block has closed/);
    lateHead.mock.restore();
    const paid = await recoverStep(reopened, rec, policy);
    assert.equal(paid.state, 'paid');
    assert.equal(hx(paid.txHash!), hx(saved.hash));
    assert.equal((await reopened.bridge.evm.receipt(saved.hash))!.blockNumber, quantity(fundingHeight + 10n));
    assert.equal(chain.blocks.at(-1)!.header.number, fundingHeight + 11n);
    assert.equal(await reopened.bridge.evm.nonce(reopened.signer.address, 'finalized'), startingNonce + 1n);
    assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' &&
      eq(event.eta, verdict.eta) && eq(event.recipient, verdict.recipient)).length, 1);
    assert.equal(signed.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 1);
    assert.equal(await reopened.bridge.journal.store.get(windowKey), retained);

    const sealer = await open('funding sealer', rpc, tip);
    for (let i = 0; i < 2; i++) {
      if (i !== 0) while (BigInt(chain.blocks.length) < chain.lastSealHeight + 11n) await chain.mine([]);
      chain.lastSealHeight = BigInt(chain.blocks.length);
      await sealTestSegments(chain, sealer, 1);
    }
    await assert.rejects(reopened.bridge.checkFinalSettlement(rec.returnId, saved.request.data),
      /settlement packet no longer matches the certified endpoint/);
    return;
  }
  if (idleBoundary) {
    chain.coldCall = payWithoutGaps;
    chain.simulateExact = true;
    const h = chain.blocks.at(-2)!.header.number;
    const bind = holder.bridge.bindFinalSettlement.bind(holder.bridge);
    t.mock.method(holder.bridge, 'bindFinalSettlement', async (...args: Parameters<typeof bind>) => {
      await chain.mine([]);
      return bind(...args);
    });
    const send = holder.bridge.evm.sendRaw.bind(holder.bridge.evm);
    const sent = t.mock.method(holder.bridge.evm, 'sendRaw', async (raw: Uint8Array) => {
      assert.equal(chain.blocks.at(-1)!.header.number, h + 2n);
      await chain.mine([]);
      return send(raw);
    });
    const paid = await recoverStep(holder, rec, policy);
    assert.equal(paid.state, 'paid');
    assert.equal(sent.mock.callCount(), 1);
    const receipt = (await holder.bridge.evm.receipt(paid.txHash!))!;
    assert.equal(BigInt(receipt.blockNumber), h + 4n);
    assert.equal(chain.blocks.at(-2)!.header.number, h + 4n);
    return;
  }
  if (scenario === 'next-block' || scenario === 'late-send' || scenario === 'failed-settlement') {
    const seal = BigInt(chain.blocks.length);
    chain.lastSealHeight = seal;
    await sealTestSegments(chain, holder, 1);
    const { deposits, segment, outstanding, head, previousHead } = chain.vault.state();
    const refill = Array.from({ length: Number(cfg.K - 1n) }, (_, i) => HE(u256(1000n + BigInt(i))));
    const refillSegment = () => chain.vault.setState(deposits, segment, cfg.K - 1n, outstanding, head, previousHead, refill, []);
    if (scenario !== 'failed-settlement') refillSegment();
    const sealed = chain.vault.events.find((event) => event.name === 'SegmentSealed')!;
    const tree = GapTree.build(sealed.ids)!;
    const gaps = [tree.prove(verdict.eta)!];
    const startHead = unhex(rec.startHead);
    const packet = await session.gaps('redeemRecovered', holder.trust, prior.receipt, { seq: prior.seq }, gaps, startHead);
    const history = buildHistory([{ index: sealed.segment, before: sealed.before, after: sealed.after, z: sealed.ids, root: tree.root }],
      verdict.eta, verdict.minSegment, segment, startHead).history;
    const eligible = seal + 11n;
    const tooSoon = () => new RpcError(200, 3, `SealTooSoon(${eligible})`, selector('SealTooSoon(uint256)') + hx(u256(eligible)).slice(2));
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, cfg.vault)) return;
      assert.deepEqual(data, packet.calldata);
      if (!chain.simulating && scenario === 'failed-settlement') {
        assert.equal(vault.state().population, cfg.K - 1n);
        throw new Nb2Error('LiabilityUnderflow', undefined, ['0', '1']);
      }
      vault.redeem(verdict.eta, verdict.minSegment, history, answer);
      return [];
    };
    chain.simulateExact = true;

    const liveHead = () => chain.blocks.at(-1)!.header.number;
    const heights: { state: bigint; simulated: bigint }[] = [];
    let historicalReplays = 0;
    const provider = holder.bridge.evm.rpc;
    const call = provider.call.bind(provider);
    t.mock.method(provider, 'call', async <T>(method: string, params: unknown[]): Promise<T> => {
      const lastCertified = chain.blocks.at(-2)!;
      if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
        return call<T>(method, [quantity(lastCertified.header.number), false]);
      }
      const tx = params[0] as { type?: string; to?: string; data?: string } | undefined;
      if (method === 'eth_call' && tx?.type === '0x2' && tx.to === hx(cfg.vault) && tx.data === hx(packet.calldata)) {
        const tag = params[1];
        const finalized = typeof tag === 'object';
        const block = params[3] as { number: string } | undefined;
        const base = finalized ? chain.blocks.find(({ hash }) => hx(hash) === (tag as { blockHash: string }).blockHash)! :
          tag === 'latest' ? chain.blocks.at(-1)! : chain.blocks[Number(BigInt(tag as string))];
        const state = base.header.number;
        if (block) {
          if (finalized) assert.deepEqual(tag, { blockHash: hx(lastCertified.hash), requireCanonical: true });
          assert.equal(params[2], null);
          assert.deepEqual(block, { number: quantity(liveHead() + 1n) });
        }
        if (finalized && !block) historicalReplays++;
        heights.push({ state, simulated: block ? BigInt(block.number) : state });
        const closing = scenario !== 'failed-settlement' || (base.slots[0] >> 144n & 255n) === cfg.K - 1n;
        if (closing && heights.at(-1)!.simulated < eligible) throw tooSoon();
        return chain.call<T>(method, params);
      }
      return call<T>(method, params);
    });
    const signTxRequest = holder.signer.signTransaction.bind(holder.signer);
    const sign = t.mock.method(holder.signer, 'signTransaction', async (request: Parameters<typeof signTxRequest>[0]) => {
      const signed = await signTxRequest(request);
      if (scenario === 'late-send') await chain.mine([]);
      return signed;
    });
    const send = holder.bridge.evm.sendRaw.bind(holder.bridge.evm);
    const failure = scenario === 'failed-settlement';
    const windowKey = `nb2/v1/${hx(holder.bridge.domain).slice(2)}/settlement-window/${rec.returnId.slice(2)}`;
    let originalWindow: string | null = null;
    const sent = t.mock.method(holder.bridge.evm, 'sendRaw', async (raw: Uint8Array) => {
      assert.equal(liveHead(), eligible - (failure ? 4n : 1n));
      originalWindow = await holder.bridge.journal.store.get(windowKey);
      if (failure) refillSegment();
      // The next payload is already fixed. The submitted packet can enter its child.
      await chain.mine([]);
      return send(raw);
    });
    if (failure) {
      // Leave enough time for a second bid under the original cutoff, if the wallet allowed it.
      while (liveHead() < eligible - 4n) await chain.mine([]);
      assert.equal((await holder.bridge.certifiedSettlementEndpoint())!.population, 0n);
      const failed = await recoverStep(holder, rec, policy);
      assert.equal(failed.state, 'retry');
      const receipt = (await holder.bridge.evm.receipt(failed.txHash!))!;
      assert.equal(receipt.status, '0x0');
      assert.equal(BigInt(receipt.blockNumber), eligible - 2n);
      const [mined] = chain.blocks[Number(BigInt(receipt.blockNumber))].receipts;
      assert.equal(hx(mined.revert!.subarray(0, 4)), selector('LiabilityUnderflow(uint256,uint256)'));
      assert.equal(liveHead(), eligible - 1n);
      const endpoint = (await holder.bridge.certifiedSettlementEndpoint())!;
      assert.equal(endpoint.population, cfg.K - 1n);
      assert.equal(endpoint.lastSeal, seal);
      assert.equal((await holder.bridge.checkFinalSettlement(rec.returnId, packet.calldata))?.inclusionBlock, eligible + 1n);
      await assert.rejects(recoverStep(holder, rec, policy), {
        rule: 'CapacityPreflight', message: /another settlement nonce requires fresh payer terms/,
      });
      assert.ok(originalWindow);
      assert.equal(await holder.bridge.journal.store.get(windowKey), originalWindow);
      assert.equal(historicalReplays, 0);
      assert.equal(sign.mock.callCount(), 1);
      assert.equal(sent.mock.callCount(), 1);
      assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, verdict.eta)).length, 0);

      // The base version retired the failure into attempts and stored the window without a nonce.
      const recoveryPath = join(holder.dir, `recovery-${rec.returnId.slice(2)}.json`);
      const retired = JSON.parse(readFileSync(recoveryPath, 'utf8'));
      assert.equal(retired.pending, undefined);
      const earlier = retired.attempts.find((raw: string) => hx(decodeSignedTx(unhex(raw)).hash) === hx(failed.txHash!));
      assert.ok(earlier);
      const { nonce, inclusionBlock, paidBlock, expiresMs, segment, height, blockHash, observedAtMs } = JSON.parse(originalWindow);
      const firstNonce = decodeSignedTx(unhex(earlier)).request.nonce;
      assert.equal(nonce, String(firstNonce));
      const base = JSON.stringify({ inclusionBlock, paidBlock, expiresMs });
      const basePacket = JSON.stringify({ inclusionBlock, paidBlock, expiresMs, segment, height, blockHash, observedAtMs });
      assert.equal(await holder.bridge.journal.store.putIf(`${windowKey}/original/${hx(HE(packet.calldata)).slice(2)}`, null, basePacket), true);
      assert.equal(await holder.bridge.journal.store.putIf(windowKey, originalWindow, base), true);

      const reopened = await open('holder', provider, tip);
      const signAfterUpgrade = t.mock.method(reopened.signer, 'signTransaction');
      const sendAfterUpgrade = t.mock.method(reopened.bridge.evm, 'sendRaw');
      assert.equal(await reopened.bridge.evm.nonce(reopened.signer.address), firstNonce + 1n);
      await assert.rejects(reopened.bridge.checkFinalSettlement(rec.returnId, packet.calldata, undefined, false, firstNonce + 1n),
        /original settlement nonce is unknown; fresh payer terms/);
      assert.equal((await reopened.bridge.checkFinalSettlement(rec.returnId, packet.calldata, undefined, false,
        firstNonce, undefined, () => [unhex(earlier)]))?.inclusionBlock, eligible + 1n);
      await assert.rejects(recoverStep(reopened, rec, policy),
        { rule: 'CapacityPreflight', message: /another settlement nonce requires fresh payer terms/ });
      assert.equal(signAfterUpgrade.mock.callCount(), 0);
      assert.equal(sendAfterUpgrade.mock.callCount(), 0);
      assert.equal(await reopened.bridge.journal.store.get(windowKey), base);
      return;
    }
    while (liveHead() < eligible - 2n) await chain.mine([]);
    await assert.rejects(recoverStep(holder, rec, policy), /SealTooSoon/);
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(sent.mock.callCount(), 0);
    await chain.mine([]);
    if (scenario === 'late-send') {
      await assert.rejects(recoverStep(holder, rec, policy), /last qualified settlement inclusion block has closed/);
      assert.equal(liveHead(), eligible);
      assert.equal(sign.mock.callCount(), 1);
      assert.equal(sent.mock.callCount(), 0);
      await chain.mine([]);
      const late = await holder.bridge.certifiedSettlementEndpoint();
      assert.equal(late!.population, cfg.K - 1n);
      await assert.rejects(holder.bridge.bindFinalSettlement(rec, packet, late), /closing settlement cannot be placed/);
      return;
    }
    const paid = await recoverStep(holder, rec, policy);
    assert.equal(paid.state, 'paid');
    assert.equal(sign.mock.callCount(), 1);
    assert.equal(sent.mock.callCount(), 1);
    assert.deepEqual(heights.slice(-2), [
      { state: eligible - 1n, simulated: eligible },
      { state: eligible - 2n, simulated: eligible },
    ]);
    assert.equal(BigInt((await holder.bridge.evm.receipt(paid.txHash!))!.blockNumber), eligible + 1n);
    assert.equal(liveHead(), eligible + 2n);
    return;
  }
  const rescue = (settlementNonce: bigint): PayerPolicy => {
    const height = chain.blocks.at(-2)!.header.number;
    const blocks = stale ? 40n : 3n;
    const ceiling = 2_000_000n;
    const inclusionTipWei = (scenario === 'portable' || scenario === 'fresh-failure') ? 100_000n : 1n;
    const replacementFeeCapWei = replacementBid(ceiling + inclusionTipWei);
    return { ...policy, maxFeePerGas: replacementFeeCapWei, maxPriorityFeePerGas: replacementBid(inclusionTipWei), renewal: {
      returnId: rec.returnId, freshTerms: true, baseFeeCeilingWei: ceiling, inclusionTipWei, replacementFeeCapWei, settlementNonce,
      expiresMs: BigInt(now()) + 125_000n, throughBlock: height + 200n, maxReplacementsPerNonce: 1,
      settlement: { inclusionBlock: height + blocks, paidBlock: height + blocks + 1n, expiresMs: BigInt(now()) + (stale ? 120_000n : 15_000n) },
    } };
  };
  if (scenario !== 'portable' && scenario !== 'fresh-failure') {
    const interrupted = t.mock.method(holder.bridge.evm, 'sendRaw', async (_raw: Uint8Array) => { throw new RpcError(429, 0, 'interrupt after journaling'); });
    assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
    assert.equal(interrupted.mock.callCount(), 1);
    const saved = decodeSignedTx(interrupted.mock.calls[0].arguments[0]);
    const journal = JSON.parse(readFileSync(join(holder.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
    assert.equal(journal.pending.raw, hx(interrupted.mock.calls[0].arguments[0]));
    assert.equal(await holder.bridge.evm.receipt(saved.hash), null);
    if (tranches) {
      await assert.rejects(recoverStep(holder, rec, { ...policy, renewal: {
        ...rescue(saved.request.nonce).renewal!, settlement: undefined, settlementNonce: undefined, baseFeeCeilingWei: 2_000_000n,
        drain: { nonce: saved.request.nonce, txHash: hx(saved.hash) },
      } }), /requires a proven-stale settlement/);
      assert.equal(interrupted.mock.callCount(), 1);
    }
    let gaps: Uint8Array[] = [];
    if (stale) {
      const rollover = await open('paced rollover', rpc, tip);
      for (let i = 0; i < uncovered; i++) {
        chain.lastSealHeight = BigInt(chain.blocks.length);
        await sealTestSegments(chain, rollover, 1);
        if (i + 1 < uncovered) for (let block = 0; block < 9; block++) await chain.mine([]);
      }
      // Move past the seal spacing with empty blocks while the old packet remains offline.
      for (let block = 0; block < 11; block++) await chain.mine([]);
      const segments = chain.vault.events.flatMap((event) => event.name === 'SegmentSealed' ?
        [{ index: event.segment, before: event.before, after: event.after, z: event.ids, root: GapTree.build(event.ids)!.root }] : []);
      gaps = segments.map((segment) => GapTree.build(segment.z)!.prove(verdict.eta)!);
      chain.coldCall = async (vault, to, data) => {
        if (!eq(to, cfg.vault)) return;
        const history = eq(data, saved.request.data) ? new Uint8Array() :
          buildHistory(segments, verdict.eta, verdict.minSegment, vault.c, segments[0].before).history;
        vault.redeem(verdict.eta, verdict.minSegment, history, answer);
        return [];
      };
    }
    clockOffset = 120_000;
    const reopened = await open('holder', rpc, tip);
    if (scenario === 'rebid') t.mock.method(reopened.bridge.evm, 'fees', async () => ({ baseFee: 7n, priority: 2n }));
    const signed = t.mock.method(reopened.signer, 'signTransaction');
    const send = reopened.bridge.evm.sendRaw.bind(reopened.bridge.evm);
    const sent = t.mock.method(reopened.bridge.evm, 'sendRaw');
    if (stale) {
      assert.equal((await reopened.bridge.certifiedSettlementEndpoint())!.segment, verdict.minSegment + BigInt(uncovered));
      assert.equal(await reopened.bridge.evm.receipt(saved.hash), null);
      assert.equal(await reopened.bridge.evm.nonce(reopened.signer.address, 'pending'), saved.request.nonce);
      const terms = rescue(saved.request.nonce);
      const { renewal } = terms;
      const limits = renewal!.settlement!;
      const height = chain.blocks.at(-2)!.header.number;
      for (const settlement of tranches ? [] : [
        { ...limits, inclusionBlock: height + 1n, paidBlock: height + 2n },
        { ...limits, inclusionBlock: height + 5n, paidBlock: height + 6n },
        { ...limits, expiresMs: BigInt(now()) + 25_000n },
      ]) {
        await assert.rejects(recoverStep(reopened, rec, { ...terms, renewal: { ...renewal!, settlement } }),
          /stale settlement leaves too little time or too few blocks for certified Paid/);
        assert.equal(sent.mock.callCount(), 0);
        assert.equal(signed.mock.callCount(), 0);
      }
      let drain = terms;
      if (tranches) {
        await assert.rejects(recoverStep(reopened, rec, terms), /unqualified catch-up horizon/);
        const checkpoint = { ...renewal!, settlement: undefined, settlementNonce: undefined, checkpointNonce: saved.request.nonce };
        await assert.rejects(recoverStep(reopened, rec, { ...terms, renewal: checkpoint }), /checkpoint authorization only covers a checkpoint/);
        drain = { ...terms, maxNonce: saved.request.nonce, maxFeePerGas: saved.request.maxFeePerGas,
          maxPriorityFeePerGas: saved.request.maxPriorityFeePerGas, feeBudget: saved.request.gas * saved.request.maxFeePerGas,
          renewal: { ...renewal!, settlement: undefined, settlementNonce: undefined, baseFeeCeilingWei: 2_000_000n,
            throughBlock: height + 4n, expiresMs: BigInt(now()) + 15_000n,
            drain: { nonce: saved.request.nonce, txHash: hx(saved.hash) } } };
        await assert.rejects(recoverStep(reopened, rec, { ...drain, renewal: { ...drain.renewal!,
          drain: { nonce: saved.request.nonce, txHash: hx(key('different persisted settlement')) } } }), /exact saved settlement/);
        await assert.rejects(recoverStep(reopened, rec, { ...drain, renewal: { ...drain.renewal!,
          expiresMs: BigInt(now()) + 14_999n } }), /drain authorization does not cover certified failure/);
        await assert.rejects(recoverStep(reopened, rec, { ...drain, feeBudget: drain.feeBudget - 1n }),
          /exceeds the renewed B1 payer limits/);
        const policyFile = join(dir, 'drain-policy.json');
        writeFileSync(policyFile, JSON.stringify(drain, (_key, value) => typeof value === 'bigint' ? String(value) : value));
        drain = readPayerPolicy(policyFile);
        // On a restored copy, the drain shares the consented budget with everything else that copy signed.
        cpSync(reopened.dir, join(dir, 'restored-drain'), { recursive: true });
        const copy = await open('restored-drain', rpc, { ...tip, seed: key('holder') });
        await copy.bridge.journal.markRestored(rec.returnId);
        const fees = await copy.bridge.journal.holderFeeMaxima(rec, cfg.chainId, copy.signer.address, true);
        assert.equal(fees.get(saved.request.nonce), drain.feeBudget);
        const both = [...fees.values()].reduce((sum, fee) => sum + fee, 0n);
        assert.ok(both > drain.feeBudget);
        const { journal: name } = (await copy.bridge.restoredConsent(unhex(rec.returnId)))!;
        const copied = (feeBudget: bigint): PayerPolicy => ({ ...drain, feeBudget,
          renewal: { ...drain.renewal!, restored: { journal: name, earlierFees: 'unknown' } } });
        const offered = t.mock.method(copy.bridge.evm, 'sendRaw', async () => { throw new RpcError(429, 0, 'leave drain pending'); });
        for (const budget of [drain.feeBudget, both - 1n]) {
          await assert.rejects(recoverStep(copy, rec, copied(budget)), /remaining budget exceed|does not fund the remaining recovery/);
        }
        assert.equal(offered.mock.callCount(), 0);
        assert.equal((await recoverStep(copy, rec, copied(both))).state, 'pending');
        assert.equal(offered.mock.callCount(), 1);
      } else {
        await assert.rejects(recoverStep(reopened, rec, { ...terms, maxNonce: saved.request.nonce + 2n }),
          /renewed payer authorization does not fund the remaining recovery/);
      }
      assert.equal(sent.mock.callCount(), 0);
      assert.equal(signed.mock.callCount(), 0);
      assert.equal((await recoverStep(reopened, rec, drain)).state, 'retry');
      assert.equal(sent.mock.callCount(), 1);
      assert.equal(signed.mock.callCount(), 0);
      assert.deepEqual(sent.mock.calls[0].arguments[0], unhex(journal.pending.raw));
      const failure = (await reopened.bridge.evm.receipt(saved.hash))!;
      assert.equal(failure.status, '0x0');
      await reopened.bridge.verifyWithTrust((trust) => reopened.bridge.evm.verifyFailedReceipt(
        saved.hash, cfg, trust, failure, [reopened.bridge.evm]));
      assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, verdict.eta)).length, 0);
      if (tranches) await assert.rejects(recoverStep(reopened, rec, drain), /requires its exact proven-stale saved settlement/);
      const settle = chain.coldCall!;
      let predecessor: { seq: bigint; cursor?: { next: bigint; head: Uint8Array } } = { seq: prior.seq };
      let receipt = prior.receipt;
      const batch = rec.recovery!.advanceGaps;
      const advances = Math.floor(uncovered / batch);
      for (let index = 0; index < advances; index++) {
        const start = index * batch;
        const advance = await session.gaps('advanceGaps', reopened.trust, receipt, predecessor, gaps.slice(start, start + batch),
          start === 0 ? unhex(rec.startHead) : undefined);
        chain.coldCall = async (vault, to, data) => {
          if (!eq(to, deployment.recovery)) return settle(vault, to, data);
          assert.deepEqual(data, advance.calldata);
          return [{ address: to, topics: advance.event!.topics, data: advance.event!.data }];
        };
        const nonce = saved.request.nonce + BigInt(index) + 1n;
        const tranche = { ...terms, maxNonce: nonce, renewal: { ...rescue(nonce).renewal!,
          settlement: undefined, settlementNonce: undefined, checkpointNonce: nonce, expiresMs: BigInt(now()) + 10_000n } };
        const step = await recoverStep(reopened, rec, tranche);
        assert.equal(step.state, 'checkpoint');
        receipt = await recoveryRpcSource(reopened.bridge.evm, step.txHash!)(deployment.recovery, advance.event!);
        predecessor = { seq: predecessor.seq + 1n, cursor: { next: advance.next, head: advance.head! } };
      }
      const preparedAt = chain.blocks.at(-2)!.header.number;
      const final = { ...terms, renewal: { ...rescue(saved.request.nonce + BigInt(advances) + 1n).renewal!, settlement: tranches ? {
        inclusionBlock: preparedAt + 3n, paidBlock: preparedAt + 4n, expiresMs: BigInt(now()) + 15_000n,
      } : {
        inclusionBlock: preparedAt + 10n, paidBlock: preparedAt + 11n, expiresMs: BigInt(now()) + 55_000n,
      } } };
      sent.mock.mockImplementationOnce(async (raw: Uint8Array) => {
        const { request } = decodeSignedTx(raw);
        const preparedAt = chain.blocks.at(-2)!.header.number;
        assert.deepEqual(await reopened.bridge.checkFinalSettlement(rec.returnId, request.data, final.renewal),
          tranches ? { inclusionBlock: preparedAt + 3n, paidBlock: preparedAt + 4n, durationMs: 15_000n } :
            { inclusionBlock: preparedAt + 10n, paidBlock: preparedAt + 11n, durationMs: 55_000n });
        return send(raw);
      });
      const paid = await recoverStep(reopened, rec, final);
      assert.equal(paid.state, 'paid');
      assert.equal(sent.mock.callCount(), advances + 2);
      assert.equal(signed.mock.callCount(), advances + 1);
      const updated = decodeSignedTx(sent.mock.calls.at(-1)!.arguments[0]);
      assert.equal(updated.request.nonce, saved.request.nonce + BigInt(advances) + 1n);
      assert.ok(!eq(updated.request.data, saved.request.data));
      assert.deepEqual(paid.txHash, updated.hash);
      assert.equal(chain.vault.c, verdict.minSegment + BigInt(uncovered));
      assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, verdict.eta)).length, 1);
      return;
    }
    assert.equal((await recoverStep(reopened, rec, rescue(saved.request.nonce))).state, 'paid');
    assert.equal(signed.mock.callCount(), 1);
    assert.equal(sent.mock.callCount(), 1);
    const replacement = decodeSignedTx(sent.mock.calls[0].arguments[0]).request;
    assert.deepEqual(replacement, { ...saved.request, maxFeePerGas: 2_200_002n, maxPriorityFeePerGas: 2n });
    return;
  }
  const sign = t.mock.method(holder.signer, 'signTransaction');
  const preparedAt = chain.blocks.at(-2)!.header.number;
  const prepare = RecoverySession.prototype.gaps;
  const advance = t.mock.method(RecoverySession.prototype, 'gaps', async function (this: RecoverySession, ...args: Parameters<RecoverySession['gaps']>) {
    if (args[0] === 'redeemRecovered') {
      for (let i = 0; i < spacing - 3; i++) await chain.mine([]);
    }
    return prepare.apply(this, args);
  });
  await assert.rejects(recoverStep(holder, rec, policy), /last qualified settlement inclusion block has closed/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(chain.blocks.at(-2)!.header.number, preparedAt + BigInt(spacing - 3));
  advance.mock.restore();
  const original = rec.recovery!.admission!.feeWindow!;
  const inWindow = { ...policy, renewal: { returnId: rec.returnId, firstTip: 1n, maxReplacementsPerNonce: 0,
    expiresMs: BigInt(original.expiresMs), throughBlock: BigInt(original.throughBlock) } };
  await assert.rejects(recoverStep(holder, rec, inWindow), /last qualified settlement inclusion block has closed/);
  assert.equal(sign.mock.callCount(), 0);

  const completeFile = join(dir, 'paced-complete.json');
  await publishReturnBackup(holder, (await holder.bridge.journal.ret(rec.returnId))!, completeFile);
  assert.ok(JSON.parse(readFileSync(completeFile, 'utf8')).complete);
  const relay = await open('portable paced relay', rpc, tip);
  const relayBalance = 1_000_000_000_000_000n;
  chain.fund(relay.signer.address, relayBalance);
  const restored = await restoreReturn(relay, completeFile, policy);
  const withConsent = async (w: Wallet, terms: PayerPolicy): Promise<PayerPolicy> => ({ ...terms, renewal: { ...terms.renewal!,
    restored: { journal: (await w.bridge.restoredConsent(unhex(rec.returnId)))!.journal, earlierFees: 'unknown' } } });
  const relaySign = t.mock.method(relay.signer, 'signTransaction');
  const sent = t.mock.method(relay.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(relay, restored, inWindow), /restored without the return's earlier attempts/);
  await assert.rejects(recoverStep(relay, restored, await withConsent(relay, inWindow)), /another settlement payer requires fresh payer terms/);
  const nonce = await relay.bridge.evm.nonce(relay.signer.address);
  await assert.rejects(recoverStep(relay, restored, await withConsent(relay, rescue(nonce))), /require an expired deployment-bound authorization/);
  assert.equal(relaySign.mock.callCount(), 0);
  assert.equal(sent.mock.callCount(), 0);

  const holderNonce = await holder.bridge.evm.nonce(holder.signer.address);
  await assert.rejects(recoverStep(holder, rec, rescue(holderNonce)), /require an expired deployment-bound authorization/);
  clockOffset = 120_000;
  if (scenario === 'fresh-failure') {
    const height = chain.blocks.at(-2)!.header.number;
    const terms = await withConsent(relay, rescue(nonce));
    terms.maxNonce = nonce + 5n;
    terms.feeBudget = relayBalance / 2n;
    terms.renewal!.settlement = {
      inclusionBlock: height + 10n, paidBlock: height + 11n, expiresMs: BigInt(now()) + 55_000n,
    };
    const refusal = /another settlement nonce requires fresh payer terms/;
    await assert.rejects(recoverStep(relay, restored, { ...terms, renewal: { ...terms.renewal!, settlementNonce: undefined } }),
      /fresh settlement requires an explicitly authorized nonce/);
    await assert.rejects(recoverStep(relay, restored, { ...terms, renewal: { ...terms.renewal!, settlementNonce: nonce + 1n } }), refusal);
    assert.equal(relaySign.mock.callCount(), 0);

    chain.coldCall = async (vault, to, data) => {
      if (!chain.simulating && eq(to, cfg.vault)) throw new Nb2Error('LiabilityUnderflow', undefined, ['0', '1']);
      return payWithoutGaps(vault, to, data);
    };
    const failed = await recoverStep(relay, restored, terms);
    assert.equal(failed.state, 'retry');
    const receipt = (await relay.bridge.evm.receipt(failed.txHash!))!;
    assert.equal(receipt.status, '0x0');
    await relay.bridge.verifyWithTrust((trust) => relay.bridge.evm.verifyFailedReceipt(
      failed.txHash!, cfg, trust, receipt, [relay.bridge.evm]));
    chain.coldCall = payWithoutGaps;
    assert.equal(relaySign.mock.callCount(), 1);
    assert.equal(sent.mock.callCount(), 1);
    assert.equal(await relay.bridge.evm.nonce(relay.signer.address, 'finalized'), nonce + 1n);
    assert.ok(nonce + 1n < terms.maxNonce);
    assert.ok(await relay.bridge.evm.balance(relay.signer.address) > terms.feeBudget);
    assert.ok(chain.blocks.at(-1)!.header.number + 2n < terms.renewal!.settlement!.inclusionBlock);
    assert.ok(BigInt(now()) + 15_000n < terms.renewal!.settlement!.expiresMs);

    const afterFailure = join(dir, 'failed-settlement-complete.json');
    await publishReturnBackup(relay, (await relay.bridge.journal.ret(rec.returnId))!, afterFailure);
    assert.equal(JSON.parse(readFileSync(afterFailure, 'utf8')).complete.settlement.settlementNonce, String(nonce));
    const anotherDevice = await open('fresh failure handoff', rpc, { ...tip, seed: key('portable paced relay') });
    const copied = await restoreReturn(anotherDevice, afterFailure, terms);
    assert.deepEqual(anotherDevice.signer.address, relay.signer.address);
    const secondSign = t.mock.method(anotherDevice.signer, 'signTransaction');
    const secondSend = t.mock.method(anotherDevice.bridge.evm, 'sendRaw');
    await assert.rejects(recoverStep(relay, restored, terms), refusal);
    await assert.rejects(recoverStep(anotherDevice, copied, terms), /belongs to another copy of this return/);
    await assert.rejects(recoverStep(anotherDevice, copied, await withConsent(anotherDevice, terms)), refusal);
    assert.equal(relaySign.mock.callCount(), 1);
    assert.equal(sent.mock.callCount(), 1);
    assert.equal(secondSign.mock.callCount(), 0);
    assert.equal(secondSend.mock.callCount(), 0);
    assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, verdict.eta)).length, 0);
    return;
  }
  const first = rescue(holderNonce);
  const freshHead = chain.blocks.at(-2)!.header.number;
  for (const settlement of [
    { ...first.renewal!.settlement!, inclusionBlock: freshHead + 11n, paidBlock: freshHead + 12n },
    { ...first.renewal!.settlement!, expiresMs: BigInt(now()) + 55_001n },
  ]) {
    await assert.rejects(recoverStep(holder, rec, { ...first, renewal: { ...first.renewal!, settlement } }),
      /rescue settlement limits exceed the certified packet window/);
    assert.equal(await holder.bridge.retainedSettlementRescue(rec.returnId), undefined);
    assert.equal(sign.mock.callCount(), 0);
  }
  const stopped = t.mock.method(holder.bridge, 'preflightReceiptLimit', async () => { throw new Error('stop before rescue signature'); });
  await assert.rejects(recoverStep(holder, rec, first), /stop before rescue signature/);
  stopped.mock.restore();
  assert.equal(sign.mock.callCount(), 0);
  const rescueBackup = join(dir, 'paced-rescue-complete.json');
  await publishReturnBackup(holder, (await holder.bridge.journal.ret(rec.returnId))!, rescueBackup);
  const exported = JSON.parse(readFileSync(rescueBackup, 'utf8')).complete.settlement;
  assert.deepEqual(exported, {
    ...Object.fromEntries(Object.entries(first.renewal!.settlement!).map(([k, v]) => [k, String(v)])),
    settlementNonce: String(holderNonce),
  });
  await chain.mine([]);
  await chain.mine([]);
  assert.ok(BigInt(now()) < first.renewal!.expiresMs);
  assert.ok(BigInt(now()) < first.renewal!.settlement!.expiresMs);
  await assert.rejects(recoverStep(holder, rec, first), /last qualified settlement inclusion block has closed/);
  assert.equal(sign.mock.callCount(), 0);
  const consentFile = join(dir, 'first-rescue-policy.json');
  writeFileSync(consentFile, JSON.stringify(first, (_key, value) => typeof value === 'bigint' ? String(value) : value));
  const carried = readPayerPolicy(consentFile);
  assert.deepEqual(carried.renewal!.settlement, first.renewal!.settlement);
  const second = await open('second rescue device', rpc, { ...tip, seed: key('holder') });
  const returned = await restoreReturn(second, rescueBackup, carried);
  const secondSign = t.mock.method(second.signer, 'signTransaction');
  await assert.rejects(recoverStep(second, returned, carried), /restored without the return's earlier attempts/);
  await assert.rejects(recoverStep(second, returned, await withConsent(second, carried)), /last qualified settlement inclusion block has closed/);
  assert.equal(secondSign.mock.callCount(), 0);
  const terms = { ...await withConsent(relay, rescue(nonce)), feeBudget: relayBalance, maxNonce: nonce };
  const path = join(dir, 'h1-market-policy.json');
  writeFileSync(path, JSON.stringify(terms, (_key, value) => typeof value === 'bigint' ? String(value) : value));
  const funded = readPayerPolicy(path);
  assert.deepEqual(funded.renewal!.restored, terms.renewal!.restored);
  assert.match(restoredFeeConsent(funded)!, /additional local budget of up to .* wei\. The combined total has no guaranteed limit$/);
  const live = relay.bridge.evm.fees.bind(relay.bridge.evm);
  const breach = t.mock.method(relay.bridge.evm, 'fees', async () => ({ ...await live(), baseFee: 2_000_001n }));
  await assert.rejects(recoverStep(relay, restored, funded), /base fee exceeds the authorized B1 ceiling/);
  breach.mock.restore();
  assert.equal(relaySign.mock.callCount(), 0);
  assert.equal(sent.mock.callCount(), 0);

  const paid = await recoverStep(relay, restored, funded);
  assert.equal(paid.state, 'paid');
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(relaySign.mock.callCount(), 1);
  assert.equal(sent.mock.callCount(), 1);
  const signed = decodeSignedTx(sent.mock.calls[0].arguments[0]);
  assert.deepEqual(signed.from, relay.signer.address);
  assert.equal(signed.request.nonce, nonce);
  assert.equal(signed.request.maxFeePerGas, 2_100_000n);
  assert.equal(signed.request.maxPriorityFeePerGas, 100_000n);
  assert.equal(await relay.bridge.evm.nonce(relay.signer.address, 'finalized'), nonce + 1n);
  assert.equal((await recoverStep(relay, restored, funded)).state, 'paid');
  assert.equal(relaySign.mock.callCount(), 1);
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' &&
    eq(event.eta, verdict.eta) && eq(event.recipient, verdict.recipient)).length, 1);
});
}

test('a deposit with an oversized certified receipt cannot mint offline', async (t) => {
  const { w, chain, cfg, aggregator } = await setup(t);
  const plan = await planDeposit(w, 'wide-deposit', 1n);
  const padding = { address: new Uint8Array(20).fill(0x61), topics: [], data: new Uint8Array(LIMITS.receiptLeafNodeBytes) };
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault) || !eq(data, plan.calldata)) return undefined;
    vault.deposit(plan.amount, plan.firstOwner, plan.rho);
    return [padding];
  };
  const { txHash, depositNumber } = await sendDeposit(w, 'wide-deposit');
  const receipt = await w.bridge.evm.mintReceiptProof(txHash, cfg.vault, false, TOPIC.Deposited, [TOPIC.Deposited, u256(depositNumber)]);
  assert.ok(receipt.proof.nodes.at(-1)!.length > LIMITS.receiptLeafNodeBytes);
  assert.ok(receipt.encoded.length < LIMITS.justificationBytes);
  const calls = aggregator.calls;
  await assert.rejects(mint(w, 'wide-deposit'), { rule: 'InputTooLarge', message: /deposit receipt exceeds the offline proof limits/ });
  const pending = (await w.bridge.journal.deposit(plan.intent))!;
  assert.equal(pending.status, 'deposited');
  assert.equal(pending.reason, undefined);
  assert.equal(aggregator.calls, calls);
  // Emulate a journal written before the framing check was applied during collection.
  await w.bridge.journal.putDeposit({ ...pending, status: 'proven', receiptProof: hx(receipt.encoded),
    reason: hx(encodeReceiptBacking({ d: chain.domain, n: depositNumber, r: key('old cached secret'), proof: receipt.proof })) });
  const diagnostic = { rule: 'InputTooLarge', message: /deposit receipt exceeds the offline proof limits/ };
  await assert.rejects(w.bridge.collectDepositProof(plan.intent), diagnostic);
  await assert.rejects(w.bridge.mint(plan.intent), diagnostic);
  assert.equal((await w.bridge.journal.deposit(plan.intent))?.status, 'proven');
  assert.equal(aggregator.calls, calls);
});

for (const oversizedIndex of [0, 2]) test(`continuation authenticates the whole archived suffix and settles with oversized seal ${oversizedIndex}`, async (t) => {
  const { w, open, chain, cfg, deployment } = await setup(t);
  const release = w.release.recovery as { ranges: { max: { entry: string; gaps: number } }[] };
  release.ranges = release.ranges.filter(({ max }) => max.entry === 'run' || max.gaps <= 2);
  const { eta } = await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const verdict = await verifyReturn(chain.gamma, evidence, w.trust, TEST_PARAMS);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return;
    assert.deepEqual(data, complete.calldata);
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  const checkpoint = await recoverStep(w, rec, caps);
  assert.equal(checkpoint.state, 'checkpoint');
  assert.ok('txHash' in checkpoint);
  const completion = await recoveryRpcSource(w.bridge.evm, checkpoint.txHash)(deployment.recovery, complete.event);

  await sealTestSegments(chain, await open('shared-seal-producer'), 3, BigInt(oversizedIndex));
  assert.equal(chain.vault.c, 3n);
  const before = unhex(rec.startHead);
  const seals = await w.bridge.evm.segmentLogs(cfg.vault, BigInt(rec.fromBlock), 0n, 3n);
  const oversized = await w.bridge.evm.receiptProof(seals[oversizedIndex].transactionHash, cfg.vault, TOPIC.SegmentSealed, true, seals[oversizedIndex]);
  assert.ok(oversized.proof.nodes.at(-1)!.length > LIMITS.receiptLeafNodeBytes);
  assert.ok(oversized.encoded.length < LIMITS.justificationBytes);
  await assert.rejects(session.certifiedGaps(w.trust, BigInt(oversizedIndex), before, [oversized.encoded]),
    (e: unknown) => e instanceof Nb2Error && e.rule === 'SealReceipt' && e.innermost === 'InputTooLarge');

  const segments = chain.vault.events.flatMap((e) => e.name === 'SegmentSealed'
    ? [{ index: e.segment, before: e.before, after: e.after, z: e.ids, root: GapTree.build(e.ids)!.root }] : []);
  if (oversizedIndex === 0) {
    const fetchLogs = w.bridge.evm.segmentLogs.bind(w.bridge.evm);
    const counterfeitIds = [1n, 2n, 3n, 4n].map(u256);
    const tail = segments[2];
    const wrongData = segmentSealedData(tail.before, nextHead(chain.domain, tail.index, tail.before, GapTree.build(counterfeitIds)!.root), counterfeitIds);
    const sign = t.mock.method(w.signer, 'signTransaction', async () => { throw new Error('signer reached'); });
    const send = t.mock.method(w.bridge.evm, 'sendRaw', async () => { throw new Error('sender reached'); });
    const payerBefore = chain.balanceOf(w.signer.address);
    for (const [change, error] of [
      [(rows: typeof seals) => rows.map((l) => eq(l.topics[1], u256(2)) ? { ...l, data: wrongData } : l), /do not fold to the certified vault head/],
      [(rows: typeof seals) => rows.map((l) => eq(l.topics[1], u256(2)) ? { ...l, data: l.data.slice(0, -32) } : l), /SegmentLog: length/],
      [(rows: typeof seals) => rows.filter((l) => !eq(l.topics[1], u256(2))), /archived segment range is incomplete/],
    ] as const) {
      w.bridge.evm.segmentLogs = async (...args) => change(await fetchLogs(...args));
      await assert.rejects(recoverStep(w, rec, caps), error);
      assert.equal(sign.mock.callCount(), 0);
      assert.equal(send.mock.callCount(), 0);
      assert.equal(chain.balanceOf(w.signer.address), payerBefore);
    }
    sign.mock.restore();
    send.mock.restore();
    w.bridge.evm.segmentLogs = fetchLogs;
  } else {
    const sign = t.mock.method(w.signer, 'signTransaction', async () => { throw new Error('signer reached'); });
    const send = t.mock.method(w.bridge.evm, 'sendRaw', async () => { throw new Error('sender reached'); });
    chain.faults.hideSegments.add(2n);
    await assert.rejects(recoverStep(w, rec, caps), /no SegmentSealed log of segment 2/);
    chain.faults.hideSegments.clear();
    const call = w.bridge.evm.rpc.call.bind(w.bridge.evm.rpc);
    const corrupt = t.mock.method(w.bridge.evm.rpc, 'call', async (method: string, params: unknown[]) => {
      const answer = await call(method, params);
      if (method !== 'eth_getProof') return answer;
      const proof = answer as { accountProof: string[] };
      return { ...proof, accountProof: ['0xc0'] };
    });
    await assert.rejects(recoverStep(w, rec, caps), /vault state proof does not verify/);
    corrupt.mock.restore();
    const state = await w.bridge.evm.vaultState(cfg.vault);
    const ahead = t.mock.method(w.bridge.evm, 'vaultState', async () => ({ ...state, segment: state.segment + 1n }));
    await assert.rejects(recoverStep(w, rec, caps), { reason: 'CompanionUnknown' });
    ahead.mock.restore();
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(send.mock.callCount(), 0);
    sign.mock.restore();
    send.mock.restore();
  }

  const paths = segments.map((e) => GapTree.build(e.z)!.prove(eta)!);
  const advance = await session.gaps('advanceGaps', w.trust, completion, { seq: 1n }, paths.slice(0, 2), before);
  assert.ok(advance.event && advance.head);
  const gapEvent = advance.event;
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return;
    assert.deepEqual(data, advance.calldata);
    return [{ address: to, topics: gapEvent.topics, data: gapEvent.data }];
  };
  const advanced = await recoverStep(w, rec, caps);
  assert.equal(advanced.state, 'checkpoint');
  assert.ok('txHash' in advanced);
  const gapReceipt = await recoveryRpcSource(w.bridge.evm, advanced.txHash)(deployment.recovery, gapEvent);
  const endpoint = oversizedIndex === 2 ? 2n : 3n;
  const settle = await session.gaps('redeemRecovered', w.trust, gapReceipt,
    { seq: 2n, cursor: { next: 2n, head: advance.head } }, paths.slice(2, Number(endpoint)));
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault) || hx(data.subarray(0, 4)) !== selector('redeemRecovered(bytes)')) return;
    assert.deepEqual(data, settle.calldata);
    const history = buildHistory(segments, eta, 0n, endpoint, before);
    vault.redeem(eta, 0n, history.history, { ret: verdictAbi(verdict) });
    return [];
  };
  assert.equal((await recoverStep(w, rec, caps)).state, 'paid');
  assert.equal(chain.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, eta)).length, 1);
  assert.equal(chain.vault.q, 0n);
});

for (const empty of [false, true]) test(
  empty ? 'certified state proof settles an empty suffix from a newer burn cursor' : 'two wide terminal receipts settle a short suffix authenticated by the certified state proof', async (t) => {
  const { w, open, chain, cfg, deployment } = await setup(t);
  if (empty) await sealTestSegments(chain, await open('before-burn'), 1);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  assert.ok(rec.recovery!.advanceGaps > 2);
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: complete.event.topics, data: complete.event.data }] : undefined;
  const step = await recoverStep(w, rec, caps);
  assert.equal(step.state, 'checkpoint');
  assert.ok('txHash' in step);
  const proof = await recoveryRpcSource(w.bridge.evm, step.txHash)(deployment.recovery, complete.event);

  const start = BigInt(rec.a);
  const endpoint = start + (empty ? 0n : 2n);
  if (empty) {
    assert.ok(start > 0n);
    const state = await w.bridge.evm.vaultState(cfg.vault);
    t.mock.method(w.bridge.evm, 'vaultState', async () => ({ ...state, segment: start - 1n }));
  } else {
    await sealTestSegments(chain, await open('two-wide-seals'), 2, 0n, 1n);
    const seals = await w.bridge.evm.segmentLogs(cfg.vault, BigInt(rec.fromBlock), start, endpoint);
    assert.equal(seals.length, 2);
    for (const seal of seals) {
      const receipt = await w.bridge.evm.receiptProof(seal.transactionHash, cfg.vault, TOPIC.SegmentSealed, true, seal);
      assert.ok(receipt.proof.nodes.at(-1)!.length > LIMITS.receiptLeafNodeBytes);
    }
  }
  const before = unhex(rec.startHead);
  const segments = chain.vault.events.filter((e) => e.name === 'SegmentSealed').filter((e) => e.segment >= start).map((e) =>
    ({ index: e.segment, z: e.ids, before: e.before, after: e.after, root: GapTree.build(e.ids)!.root }));
  const eta = session.redemptionId;
  const gaps = segments.map((e) => GapTree.build(e.z)!.prove(eta)!);
  const settle = await session.gaps('redeemRecovered', w.trust, proof, { seq: 1n }, gaps, empty ? undefined : before);
  const verdict = await verifyReturn(chain.gamma, evidence, w.trust, TEST_PARAMS);
  chain.coldCall = async (vault, to, data) => {
    assert.deepEqual(to, cfg.vault);
    assert.deepEqual(data, settle.calldata);
    vault.redeem(eta, start, buildHistory(segments, eta, start, endpoint, before).history, { ret: verdictAbi(verdict) });
    return [];
  };
  const stateProof = t.mock.method(w.bridge.evm, 'vaultHeadAt');
  assert.equal((await recoverStep(w, rec, caps)).state, 'paid');
  assert.equal(stateProof.mock.callCount(), 1);
  assert.equal(chain.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, eta)).length, 1);
});

test('reopen refuses an older certified checkpoint anchor before signing or broadcasting', async (t) => {
  const { w, open, chain, rpcOn } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const older = chain.fork();
  const oldHead = await new EvmReader(rpcOn(older)).certifiedExecutionHead(w.bridge.cfg, w.trust);
  await sealTestSegments(chain, await open('anchor-seal-producer'), 1);
  const newHead = await w.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  assert.ok(newHead.header.number > oldHead.header.number);
  const unavailable = t.mock.method(w.bridge.evm, 'vaultHeadAt', async () => { throw new Error('proof unavailable'); });
  await assert.rejects(recoverStep(w, rec, caps), /proof unavailable/);
  unavailable.mock.restore();

  const reopened = await open('holder', rpcOn(older));
  const sign = t.mock.method(reopened.signer, 'signTransaction');
  const send = t.mock.method(reopened.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(reopened, rec, caps), /behind the retained checkpoint anchor/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);

  // A different certified hash at the retained height must also refuse.
  while (BigInt(older.blocks.length) <= newHead.header.number + 1n) await older.mine([]);
  const conflict = await reopened.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  assert.equal(conflict.header.number, newHead.header.number);
  assert.notDeepEqual(conflict.hash, newHead.hash);
  await assert.rejects(recoverStep(reopened, rec, caps), /conflicting certified execution heads at the retained checkpoint anchor/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

for (const conflictFirst of [true, false]) test(`reopen refuses a retained checkpoint conflict from the ${conflictFirst ? 'first' : 'second'} reader despite a newer head`, async (t) => {
  const { w, open, chain, rpc, rpcOn } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const fork = chain.fork();
  await sealTestSegments(chain, await open('anchor-seal-producer'), 1);
  const retained = await w.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  const unavailable = t.mock.method(w.bridge.evm, 'vaultHeadAt', async () => { throw new Error('proof unavailable'); });
  await assert.rejects(recoverStep(w, rec, caps), /proof unavailable/);
  unavailable.mock.restore();

  const path = join(w.dir, `checkpoint-anchor-${hx(w.bridge.domain).slice(2)}.json`);
  const saved = readFileSync(path, 'utf8');
  assert.deepEqual(JSON.parse(saved), { height: String(retained.header.number), hash: hx(retained.hash) });
  while (BigInt(fork.blocks.length) <= retained.header.number + 1n) await fork.mine([]);
  const forkRpc = rpcOn(fork);
  const conflict = await new EvmReader(forkRpc).certifiedExecutionHead(w.bridge.cfg, w.trust);
  assert.equal(conflict.header.number, retained.header.number);
  assert.notDeepEqual(conflict.hash, retained.hash);
  await chain.mine([]);
  const newer = await w.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  assert.ok(newer.header.number > retained.header.number);

  const reopened = await open('holder', conflictFirst ? forkRpc : rpc);
  const alternate = conflictFirst ? rpc : forkRpc;
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url: string, opts: RequestInit) => {
    if (url !== 'http://archive.invalid') return fetch(url, opts);
    const body = JSON.parse(String(opts.body));
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: await alternate.call(body.method, body.params) }));
  });
  const sign = t.mock.method(reopened.signer, 'signTransaction');
  const send = t.mock.method(reopened.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(reopened, rec, { ...caps, archives: ['http://archive.invalid'] }), {
    reason: 'ProviderFault', message: /conflicting certified execution heads at the retained checkpoint anchor/,
  });
  assert.equal(readFileSync(path, 'utf8'), saved);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

test('Run uses the certified endpoint when the unsigned vault read omits an oversized seal', async (t) => {
  const { w, open, chain, cfg } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  await sealTestSegments(chain, await open('run-seal-producer'), 1, 0n);
  chain.faults.hideSegments.add(0n);
  const state = await w.bridge.evm.vaultState(cfg.vault);
  t.mock.method(w.bridge.evm, 'vaultState', async () => ({ ...state, segment: 0n }));
  const sign = t.mock.method(w.signer, 'signTransaction');
  const send = t.mock.method(w.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(w, rec, caps), /no SegmentSealed log of segment 0/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

for (const badFirst of [true, false]) test(`terminal previous-buffer settlement tolerates a malformed ${badFirst ? 'first' : 'second'} reader`, async (t) => {
  const { w, open, chain, cfg, deployment, rpc } = await setup(t);
  const faulty: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    const answer = await rpc.call<T>(method, params);
    if (method !== 'eth_getLogs') return answer;
    return (answer as { topics: string[]; data: string }[]).map((row) =>
      row.topics[0] === hx(TOPIC.SegmentSealed) && row.topics[1] === hx(u256(1)) ? { ...row, data: row.data.slice(0, -64) } : row) as T;
  } };
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const session = await RecoverySession.create(chain.gamma, evidenceOf(unhex(rec.burned!)), new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: complete.event.topics, data: complete.event.data }] : undefined;
  const step = await recoverStep(w, rec, caps);
  assert.equal(step.state, 'checkpoint');
  assert.ok('txHash' in step);
  // Reopen the same journal for the faulty primary order.
  const relay = badFirst ? await open('holder', faulty) : w;
  await sealTestSegments(chain, await open('previous-buffer-producer'), 2, 1n);
  const [first] = chain.vault.events.filter((e) => e.name === 'SegmentSealed');
  const gap = GapTree.build(first.ids)!.prove(session.redemptionId)!;
  const proof = await recoveryRpcSource(w.bridge.evm, step.txHash)(deployment.recovery, complete.event);
  const settle = await session.gaps('redeemRecovered', w.trust, proof, { seq: 1n }, [gap], unhex(rec.startHead));
  const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault) || hx(data.subarray(0, 4)) !== selector('redeemRecovered(bytes)')) return;
    assert.deepEqual(data, settle.calldata);
    const history = buildHistory([{ index: first.segment, z: first.ids, before: first.before, after: first.after, root: GapTree.build(first.ids)!.root }],
      session.redemptionId, 0n, 1n, unhex(rec.startHead));
    vault.redeem(session.redemptionId, 0n, history.history, { ret: verdictAbi(verdict) });
    return [];
  };
  const alternate = badFirst ? rpc : faulty;
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url: string, opts: RequestInit) => {
    if (url !== 'http://archive.invalid') return fetch(url, opts);
    const body = JSON.parse(String(opts.body));
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: await alternate.call(body.method, body.params) }));
  });
  assert.equal((await recoverStep(relay, rec, { ...caps, archives: ['http://archive.invalid'] })).state, 'paid');
  assert.equal(chain.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, session.redemptionId)).length, 1);
});

test('refused preflight never certifies a spend, and receive verifies the full path and owner', async (t) => {
  const { w, open, aggregator, views } = await setup(t);
  const before = aggregator.calls;
  await assert.rejects(burn(w, 'coin', undefined, undefined, { ...caps, gas: 1n }), { rule: 'CapacityPreflight' });
  assert.equal(aggregator.calls, before);
  assert.equal(w.entry('coin').spent, undefined);
  const original = views.get(selector('RECOVERY_PINS()'))!;
  views.set(selector('RECOVERY_PINS()'), hx(key('different release')));
  await assert.rejects(burn(w, 'coin', undefined, undefined, caps), { reason: 'BadDeployment' });
  assert.equal(aggregator.calls, before);
  views.set(selector('RECOVERY_PINS()'), original);
  const other = await open('receiver');
  await assert.rejects(receive(other, 'coin', w.token('coin'), 0), /another owner/);
  const token = await transfer(w, 'coin', 'sent', 0, other.ownerPub(0));
  assert.match(await receive(other, 'coin', token, 0), /ordinary gap proofs.*minimum recovery packets/);
  assert.equal(other.entry('coin').amount, '19');
});

test('Run replay consumes signed arrivals and preserves the other return’s payer reserve', async (t) => {
  const { w, open, chain, deployment, cfg } = await setup(t);
  const raw = w.release.recovery as { ranges: { max: { entry: string; operations: number; gaps: number } }[]; backlog: Record<string, string> };
  raw.ranges = raw.ranges.filter(({ max }) => max.entry === 'run' ? max.operations === 1 : max.gaps <= 3);
  Object.assign(raw.backlog, { duringProgress: '2', advancePeakSeals: '1', qualifiedForMs: '33025' });
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  assert.deepEqual(rec.recovery!.runCuts, [1, 1]);
  assert.equal(rec.recovery!.advanceGaps, 3);
  assert.equal(rec.recovery!.progressEnd, '2');
  assert.equal(rec.recovery!.calls, '36'); // two Runs, 33 Advances and settlement
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  let packet = await session.run(0, 1, w.trust);
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return;
    assert.deepEqual(data, packet.calldata);
    return [{ address: to, topics: packet.event.topics, data: packet.event.data }];
  };
  // Use UCT receipt fixtures with the current ERC20 payer journal.
  w.bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  rec.erc20PayerState = 1;
  delete rec.payer;
  rec.recovery!.envelope = { gas: String(caps.gas), signedBytes: caps.signedBytes, calldataBytes: caps.calldataBytes,
    maxNonce: String(caps.maxNonce), maxFeePerGas: String(caps.maxFeePerGas), maxPriorityFeePerGas: String(caps.maxPriorityFeePerGas) };
  await w.bridge.journal.putReturn(rec);
  await w.bridge.journal.registerPayerChain(cfg.chainId);
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  const path = join(w.dir, `recovery-${rec.returnId.slice(2)}.json`);
  const { cuts, attempts } = JSON.parse(readFileSync(path, 'utf8'));
  packet = await session.run(1, 1, w.trust, { seq: 1n, receipt: unhex(cuts[0].location.proof) });

  await checkLocalRecoverySends(w);
  const signed = decodeSignedTx(unhex(attempts[0])).request;
  assert.deepEqual(await w.bridge.journal.payerFees(rec, cfg.chainId, w.signer.address, signed.nonce + 1n),
    { prior: signed.gas * signed.maxFeePerGas, atNonce: 0n });
  const progress = await w.bridge.journal.store.list(`nb2/payer-progress/v2/${cfg.chainId}/`);
  assert.equal(progress.length, 1);
  const checkpoint = JSON.parse((await w.bridge.journal.store.get(progress[0]))!);
  assert.equal(checkpoint.completed, '1');
  assert.ok(BigInt(checkpoint.continuationGas) * caps.maxFeePerGas < BigInt(rec.recovery!.totalFee));
  const other = { ...rec, returnId: hx(key('other payout reserve')), status: 'burned' as const,
    executionPayer: undefined };
  const store = w.bridge.journal;
  await store.putReturn(other);
  chain.fund(w.signer.address, BigInt(other.recovery!.totalFee) - chain.balanceOf(w.signer.address));
  const state = w.bridge.evm.vaultState.bind(w.bridge.evm);
  let segment = 2n;
  w.bridge.evm.vaultState = async (vault) => ({ ...await state(vault), segment });
  await assert.rejects(recoverStep(w, rec, caps), /packet exceeds the remaining payer limits/);
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).cuts.length, 1);
  await store.retForUpdate(other.returnId);
  await store.putReturn({ ...other, status: 'paid' });
  chain.fund(w.signer.address, 10n ** 18n);
  segment = 3n;
  await assert.rejects(recoverStep(w, rec, caps), /observed arrivals exceed the admitted Run endpoint/);
  w.bridge.evm.vaultState = state;
  // The admitted two arrivals now need real, certified archived segments.
  await sealTestSegments(chain, await open('run-replay-seal-producer'), 2);
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).cuts.length, 2);

  const current = (await store.ret(rec.returnId))!;
  const saved = JSON.parse(readFileSync(path, 'utf8'));
  const [earlier, latest] = (saved.attempts as string[]).map((raw) => decodeSignedTx(unhex(raw)).request);
  assert.ok(earlier.nonce < latest.nonce);
  const scope = `${cfg.chainId}/${current.executionPayer!.slice(2)}/${current.domain.slice(2)}/${current.returnId.slice(2)}`;
  const feePrefix = `nb2/payer-fees/v1/${scope}/`;
  const journalPath = join(w.dir, 'journal.json');
  const complete = readFileSync(journalPath, 'utf8');
  const refused = /journal is from an unsupported pre-release wallet version/;
  const signer = t.mock.method(w.signer, 'signTransaction', async () => { throw new Error('signer reached'); });
  const ordinary = { ...latest, nonce: latest.nonce + 1n };
  for (const earlierFee of [undefined, String(earlier.gas * earlier.maxFeePerGas - 1n)]) {
    const damaged = JSON.parse(complete);
    if (earlierFee === undefined) delete damaged[feePrefix + earlier.nonce];
    else damaged[feePrefix + earlier.nonce] = earlierFee;
    writeFileSync(journalPath, JSON.stringify(damaged));
    const shared = await store.payerFeeMaxima(current, cfg.chainId, w.signer.address);
    assert.equal(shared.get(latest.nonce), latest.gas * latest.maxFeePerGas);
    assert.ok((shared.get(earlier.nonce) ?? 0n) < earlier.gas * earlier.maxFeePerGas);
    await assert.rejects(checkLocalRecoverySends(w), refused);
    await assert.rejects(w.bridge['reserveOrdinaryPayer'](current, w.signer.address, ordinary, ordinaryPayout(w, current, caps)), refused);
    await assert.rejects(recoverStep(w, current, caps), refused);
    assert.equal(signer.mock.callCount(), 0);
    assert.equal(await store.store.get(feePrefix + earlier.nonce), earlierFee ?? null);
  }
  writeFileSync(journalPath, complete);
});

test('a Run with only its first fee authorized leaves the payer free for another return', async (t) => {
  const { w, chain, deployment, cfg } = await setup(t);
  await planDeposit(w, 'second', 21n);
  await sendDeposit(w, 'second');
  await mint(w, 'second');
  await burn(w, 'coin', undefined, undefined, caps);
  await burn(w, 'second', undefined, undefined, caps);
  const first = await w.returnRecord('coin');
  const second = await w.returnRecord('second');
  const coldCalls = BigInt(first.recovery!.calls);
  first.recovery!.calls = String(coldCalls + 2n);
  first.recovery!.ordinary = { gas: '500000', calldataBytes: 393216, maxFeePerGas: String(caps.maxFeePerGas), attemptsBeforeFallback: '2' };
  second.recovery!.envelope = { gas: String(caps.gas), signedBytes: caps.signedBytes, calldataBytes: caps.calldataBytes,
    maxNonce: String(caps.maxNonce), maxFeePerGas: String(caps.maxFeePerGas), maxPriorityFeePerGas: String(caps.maxPriorityFeePerGas) };
  first.erc20PayerState = 1;
  second.erc20PayerState = 1;
  delete first.payer;
  delete second.payer;
  await w.bridge.journal.putReturn(first);
  await w.bridge.journal.putReturn(second);
  const session = await RecoverySession.create(chain.gamma, unhex(first.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const run = await session.run(0, first.recovery!.runCuts[0], w.trust);
  const firstFee = (1_221_000n + 16n * BigInt(run.calldata.length)) * caps.maxFeePerGas;
  assert.ok(firstFee < BigInt(first.recovery!.totalFee));
  const secondSession = await RecoverySession.create(chain.gamma, unhex(second.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const secondRun = await secondSession.run(0, second.recovery!.runCuts[0], w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: secondRun.event.topics, data: secondRun.event.data }] : undefined;
  w.bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  await w.bridge.journal.registerPayerChain(cfg.chainId);
  const signer = w.signer.signTransaction.bind(w.signer);
  let signed = 0;
  w.signer.signTransaction = (request) => { signed++; return signer(request); };
  await assert.rejects(recoverStep(w, first, { ...caps, feeBudget: firstFee }), /recovery payer balance or nonce changed before signing/);
  const nonce = await w.bridge.evm.nonce(w.signer.address);
  await assert.rejects(recoverStep(w, first, { ...caps, maxNonce: nonce + coldCalls - 1n }), /remaining continuation schedule exceeds the payer nonce horizon/);
  assert.equal(signed, 0);
  assert.equal((await recoverStep(w, second, caps)).state, 'checkpoint');
  assert.equal(signed, 1);
  await assert.rejects(recoverStep(w, first, caps), /outstanding ERC20 return/);
});

test('a live signed ordinary send blocks recovery at the same nonce even with headroom', async (t) => {
  const { w, cfg, chain, deployment } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const payer = w.signer.address;
  const nonce = await w.bridge.evm.nonce(payer);
  const old = await signTx(w.signer, { chainId: cfg.chainId, nonce, gas: 100_000n, maxFeePerGas: caps.maxFeePerGas,
    maxPriorityFeePerGas: 1n, to: cfg.vault, value: 0n, data: (await w.bridge.buildRedeem(unhex(rec.returnId))).calldata });
  rec.erc20PayerState = 1;
  delete rec.payer;
  const journal = w.bridge.journal;
  await journal.putReturn(rec);
  await journal.registerPayerChain(cfg.chainId);
  await journal.preparePayerSigning(rec, cfg.chainId, payer);
  await journal.retainPayerSend(rec, old.raw);
  rec.sends.push({ raw: hx(old.raw), hash: hx(old.hash), nonce: String(nonce), gas: String(old.request.gas), at: '0' });
  await journal.putReturn(rec);
  w.bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  chain.fund(payer, 10n ** 25n);
  t.mock.method(w.bridge, 'expiredOrdinaryNonce', async () => undefined);
  const sign = t.mock.method(w.signer, 'signTransaction');
  const fees = t.mock.method(w.bridge.evm, 'fees');
  assert.equal((await recoverStep(w, rec, { ...caps, feeBudget: 10n ** 25n })).state, 'route-blocked');
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(fees.mock.callCount(), 0);
  assert.deepEqual(await journal.store.list('nb2/payer/v1/'), []);
});

test('wallet startup refuses pre-release ERC20 pending and Paid records while UCT still resends', async (t) => {
  const { w, open, chain, cfg, deployment, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const id = (await w.returnRecord('coin')).returnId;
  const sidecar = join(w.dir, `recovery-${id.slice(2)}.json`);
  assert.equal(existsSync(sidecar), false);
  const send = t.mock.method(w.bridge.evm, 'sendRaw', async () => { throw new Error('old SDK send lost'); });
  await assert.rejects(w.bridge.submitRedeem(unhex(id), w.signer), /old SDK send lost/);
  assert.equal(send.mock.callCount(), 1);
  const record = (await w.bridge.journal.ret(id))!;
  assert.equal(record.recovery, undefined);
  assert.equal(record.erc20PayerState, undefined);
  assert.equal(record.executionPayer, hx(w.signer.address));
  const [ordinary] = record.sends;
  const sendNonce = decodeSignedTx(unhex(ordinary.raw)).request.nonce;
  const scope = `${cfg.chainId}/${record.executionPayer!.slice(2)}/${record.domain.slice(2)}/${id.slice(2)}`;
  await w.bridge.journal.registerPayerChain(cfg.chainId);
  const watermark = `nb2/payer-sends/v1/${scope}`;
  assert.ok(await w.bridge.journal.store.putIf(watermark, null, String(sendNonce - 1n)));
  const storePath = join(w.dir, 'journal.json');
  const before = readFileSync(storePath, 'utf8');
  let erc20 = true;
  const openSdk = NativeBridgeV2.open.bind(NativeBridgeV2);
  t.mock.method(NativeBridgeV2, 'open', async (...args: Parameters<typeof openSdk>) => {
    const bridge = await openSdk(...args);
    if (erc20) bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
    return bridge;
  });
  const offered: string[] = [];
  const recordingRpc: JsonRpc = { call: async <T>(method: string, args: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') offered.push(args[0] as string);
    return rpc.call<T>(method, args);
  } };
  const refused = /journal is from an unsupported pre-release wallet version/;
  for (let i = 0; i < 2; i++) {
    await assert.rejects(open('holder', recordingRpc), refused);
    assert.deepEqual(offered, []);
    assert.equal(readFileSync(storePath, 'utf8'), before);
    assert.equal(existsSync(sidecar), false);
  }

  erc20 = false;
  const native = await open('holder', recordingRpc);
  const first = await reconcileReturn(native, record);
  assert.deepEqual(offered, [ordinary.raw]);
  await chain.mine([]);
  const paid = first.result.state === 'paid' ? first : await reconcileReturn(native, record);
  assert.equal(paid.result.state, 'paid');
  assert.equal((await native.bridge.evm.nonce(w.signer.address, 'finalized')), sendNonce + 1n);
  const after = readFileSync(storePath, 'utf8');
  erc20 = true;
  await assert.rejects(open('holder', recordingRpc), refused);
  assert.equal(readFileSync(storePath, 'utf8'), after);
});

test('wallet startup refuses ERC20 mode for an unregistered foreign pending return', async (t) => {
  const { w, open, cfg, deployment } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const record = await w.returnRecord('coin');
  record.erc20PayerState = 1;
  delete record.payer;
  await w.bridge.journal.putReturn(record);
  await w.bridge.journal.registerPayerChain(cfg.chainId);
  const openSdk = NativeBridgeV2.open.bind(NativeBridgeV2);
  t.mock.method(NativeBridgeV2, 'open', async (...args: Parameters<typeof openSdk>) => {
    const bridge = await openSdk(...args);
    bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
    return bridge;
  });
  await open('holder');

  const { Assets } = JSON.parse(readFileSync(new URL('../protocol/vectors/erc20-nb2/vectors.json', import.meta.url), 'utf8'));
  const { Gamma, Held } = Assets[0] as { Gamma: string; Held: string };
  const foreign = new Journal(w.bridge.journal.store, domainOf(unhex('0x' + Gamma.replace(/^0x/, ''))));
  const tx = await signTx(w.signer, { chainId: cfg.chainId, nonce: 7n, gas: 100_000n, maxFeePerGas: 10n,
    maxPriorityFeePerGas: 1n, to: cfg.vault, value: 0n, data: new Uint8Array() });
  await foreign.putReturn({ ...record, ...foreign.base(), returnId: hx(key('foreign ERC20 pending')), status: 'submitted',
    source: `0x${Held.replace(/^0x/, '')}`, erc20PayerState: undefined, recovery: undefined, executionPayer: hx(w.signer.address),
    sends: [{ raw: hx(tx.raw), hash: hx(tx.hash), nonce: '7', gas: '100000', at: '0' }] });
  const file = join(w.dir, 'journal.json');
  const before = readFileSync(file, 'utf8');
  await assert.rejects(open('holder'), /journal is from an unsupported pre-release wallet version/);
  assert.equal(readFileSync(file, 'utf8'), before);
});

test('a peer payout keeps the wallet packet reserved after it drops out of the mempool', async (t) => {
  const { w, open, chain, deployment, cfg } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: packet.event.topics, data: packet.event.data }] : undefined;
  const peer = await open('peer settling first');
  chain.fund(peer.signer.address, 10n ** 18n);
  const ordinary = await w.bridge.buildRedeem(unhex(rec.returnId));
  const other = await signTx(peer.signer, { chainId: cfg.chainId, nonce: 0n, gas: ordinary.gasLimit,
    maxFeePerGas: 23n, maxPriorityFeePerGas: 1n, to: cfg.vault, value: 0n, data: ordinary.calldata });
  const journal = w.bridge.journal;
  const erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  rec.erc20PayerState = 1;
  delete rec.payer;
  await journal.putReturn(rec);
  await journal.registerPayerChain(cfg.chainId);
  w.bridge.cfg.erc20 = erc20;
  await journal.checkReturnPayer(cfg.chainId, w.signer.address, rec.returnId, true);
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  chain.autoMine = false;
  assert.equal((await recoverStep(w, rec, caps)).state, 'pending');
  const file = join(w.dir, 'recovery-' + rec.returnId.slice(2) + '.json');
  const pending = unhex(JSON.parse(readFileSync(file, 'utf8')).pending.raw);
  chain.dropPool();
  const signed = decodeSignedTx(pending).request;
  const payerPath = `${cfg.chainId}/${hx(w.signer.address).slice(2)}/${rec.domain.slice(2)}/${rec.returnId.slice(2)}`;
  const index = `nb2/payer-fees/v1/${payerPath}/${signed.nonce}`;
  const journalFile = join(w.dir, 'journal.json');
  const complete = readFileSync(journalFile, 'utf8');
  const incomplete = JSON.parse(complete);
  delete incomplete[index];
  writeFileSync(journalFile, JSON.stringify(incomplete));
  const refused = /journal is from an unsupported pre-release wallet version/;
  const broadcast = t.mock.method(w.bridge.evm, 'sendRaw', async () => { throw new Error('unexpected RPC send'); });
  await assert.rejects(checkLocalRecoverySends(w), refused);
  await assert.rejects(recoverStep(w, rec, caps), refused);
  assert.equal(broadcast.mock.callCount(), 0);
  assert.equal(await journal.store.get(index), null);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pending.raw, hx(pending));
  broadcast.mock.restore();
  writeFileSync(journalFile, complete);
  await checkLocalRecoverySends(w);
  w.bridge.cfg.erc20 = undefined;

  await chain.mine([other.raw]);
  await chain.mine([]);
  const paid = await recoverStep(w, rec, caps);
  assert.equal(paid.state, 'paid');
  assert.equal(hx(paid.txHash), hx(other.hash));
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).settled.submitted.raw, hx(pending));
  const next = { ...rec, returnId: hx(key('new return after peer payout')), status: 'planned' as const };
  w.bridge.cfg.erc20 = erc20;
  await checkLocalRecoverySends(w);
  const nonce = decodeSignedTx(pending).request.nonce;
  assert.equal(await w.bridge.evm.nonce(w.signer.address, 'pending'), nonce);
  await assert.rejects(w.bridge.checkErc20Payer(next, w.signer.address), /signed nonce awaiting finalization/);
  await chain.mine([pending]);
  await chain.mine([]);
  assert.equal((await w.bridge.checkErc20Payer(next, w.signer.address)).finalizedNonce, nonce + 1n);
});

test('a peer payout cannot release the payer while the recovery signer is outstanding or ambiguous', async (t) => {
  const { w, open, chain, deployment, cfg } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const peer = await open('peer pays while the signer is waiting');
  chain.fund(peer.signer.address, 10n ** 18n);
  const ordinary = await w.bridge.buildRedeem(unhex(rec.returnId));
  const payment = await signTx(peer.signer, { chainId: cfg.chainId, nonce: 0n, gas: ordinary.gasLimit,
    maxFeePerGas: 23n, maxPriorityFeePerGas: 1n, to: cfg.vault, value: 0n, data: ordinary.calldata });
  // Use receipt fixtures for proof verification and the ERC20 guard for local execution.
  const erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  rec.erc20PayerState = 1;
  delete rec.payer;
  await w.bridge.journal.putReturn(rec);
  await w.bridge.journal.registerPayerChain(cfg.chainId);
  w.bridge.cfg.erc20 = erc20;
  await w.bridge.checkErc20Payer(rec, w.signer.address, true);
  let enter!: () => void;
  let release!: () => void;
  const entered = new Promise<void>((resolve) => { enter = resolve; });
  const waiting = new Promise<void>((resolve) => { release = resolve; });
  const localSign = w.signer.signTransaction.bind(w.signer);
  const next = { ...rec, returnId: hx(key('next burn after the signer race')), status: 'planned' as const };
  let raw!: Uint8Array;
  w.signer.signTransaction = async (request) => {
    raw = await localSign(request);
    enter();
    await waiting;
    throw new Error('recovery signer disconnected');
  };
  const attempting = assert.rejects(recoverStep(w, rec, caps), /recovery signer disconnected/);
  await Promise.race([entered, attempting.then(() => assert.fail('recovery did not enter the signer'))]);
  try {
    await chain.mine([payment.raw]);
    await chain.mine([]);
    w.bridge.cfg.erc20 = undefined;
    const { result: paid } = await reconcileReturn(w, rec, caps);
    assert.equal(paid.state, 'paid');
    assert.equal(hx(paid.txHash), hx(payment.hash));
    w.bridge.cfg.erc20 = erc20;
    await assert.rejects(w.bridge.checkErc20Payer(next, w.signer.address, true), /signing nonce awaiting finalization/);
  } finally {
    release();
  }
  await attempting;
  await assert.rejects(w.bridge.checkErc20Payer(next, w.signer.address, true), /signing nonce awaiting finalization/);
  await chain.mine([raw]);
  await chain.mine([]);
  const nonce = decodeSignedTx(raw).request.nonce;
  assert.equal((await w.bridge.checkErc20Payer(next, w.signer.address, true)).finalizedNonce, nonce + 1n);
});

test('a qualified ordinary envelope takes precedence over the cold route', async (t) => {
  const { w } = await setup(t, true);
  const plan = await planReturn(w, 'coin', undefined, undefined, { ...caps, calldataBytes: 393_216 });
  assert.equal(plan.record.recovery, undefined);
  assert.equal(plan.a, 0n);
  assert.ok(plan.gasLimit > 1_700_000n && plan.gasLimit < caps.gas);
  assert.equal(w.entry('coin').spent, undefined);
});

test('ordinary release gas bound survives missing and smaller estimates with positive history', async (t) => {
  const { w, chain, cfg } = await setup(t, true);
  const background = await planDeposit(w, 'background', cfg.K);
  await sendDeposit(w, 'background');
  assert.equal(background.amount, cfg.K);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  assert.equal(rec.recovery, undefined);
  assert.equal(rec.a, '0');
  const marker = key('segment producer').slice(0, 20);
  chain.coldCall = async (vault, to) => {
    if (!eq(to, marker)) return undefined;
    for (let i = 0n; i < cfg.K; i++) {
      const eta = key(`background-eta-${i}`);
      vault.redeem(eta, 0n, new Uint8Array(), { ret: verdictAbi({
        domain: chain.domain, eta, minSegment: 0n, asset: cfg.asset, recipient: marker, amount: 1n,
      }) });
    }
    return [];
  };
  const submit = await signTx(w.signer, { chainId: cfg.chainId, nonce: await w.bridge.evm.nonce(w.signer.address),
    maxFeePerGas: 15n, maxPriorityFeePerGas: 1n, gas: 2_000_000n, to: marker, value: 0n, data: new Uint8Array() });
  await w.bridge.evm.sendRaw(submit.raw);
  assert.equal(chain.vault.c, 1n);
  const call = chain.call.bind(chain);
  let unsupported = false;
  chain.call = async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_estimateGas') {
      if (unsupported) throw new RpcError(200, -32601, 'no estimator');
      return '0x5208' as T;
    }
    return call<T>(method, params);
  };
  const opts = ordinaryPayout(w, rec, caps);
  const smallEstimate = await w.bridge.buildRedeem(unhex(rec.returnId), opts.envelope);
  assert.equal(smallEstimate.P, 1n);
  assert.equal(smallEstimate.gasLimit, 1_721_000n + 16n * BigInt(smallEstimate.calldata.length));
  unsupported = true;
  assert.equal((await resumePayout(w, rec, caps)).state, 'paid');
  const paid = (await w.bridge.journal.ret(rec.returnId))!;
  assert.equal(BigInt(paid.sends[0].gas), smallEstimate.gasLimit);
});

test('the signing gate binds the source, amount, IDs and authorized recipient on both routes', async (t) => {
  for (const ordinary of [false, true]) {
    const { w, aggregator } = await setup(t, ordinary);
    const plan = await planReturn(w, 'coin', undefined, undefined, caps);
    assert.equal(plan.record.recovery === undefined, ordinary);
    const keyOfRecord = `${w.bridge.journal.prefix}return/${plan.record.returnId.slice(2)}`;
    const store = w.bridge.journal.store;
    const before = (await store.get(keyOfRecord))!;
    const other = await transfer(w, 'coin', 'alternate', 0);
    const certifications = aggregator.calls;
    let signatures = 0;
    const owner = w.owner(0);
    const signer = { ...owner, signUnlock: (hash: Uint8Array) => { signatures++; return owner.signUnlock(hash); } };
    const cases = [
      { patch: { amount: '20' } }, { patch: { returnId: hx(key('different-record-id')) } }, { patch: { source: hx(other) } },
      { patch: { recipient: hx(new Uint8Array(19)) } },
      { patch: { recipient: hx(new Uint8Array(20)) }, reason: 'RecipientRefused' },
      { patch: { recipient: hx(w.bridge.cfg.vault) }, reason: 'RecipientRefused' },
      { patch: { recipient: hx(key('different authorized address').slice(0, 20)) } },
    ];
    for (const { patch, reason = 'BadInput' } of cases) {
      const corrupt = JSON.stringify({ ...JSON.parse(before), ...patch });
      assert.ok(await store.putIf(keyOfRecord, before, corrupt));
      await assert.rejects(w.bridge.burn(plan.returnId, signer, walletAdmission(w, caps), plan.recipient), { reason });
      assert.ok(await store.putIf(keyOfRecord, corrupt, before));
    }
    assert.equal(signatures, 0);
    assert.equal(aggregator.calls, certifications);
  }
});

test('a reopened wallet refuses an altered planned recipient and keeps the original authorization', async (t) => {
  for (const ordinary of [true, false]) {
    const { w, open, aggregator } = await setup(t, ordinary);
    const address = key('original holder authorization').slice(0, 20);
    const plan = await planReturn(w, 'coin', address, undefined, caps);
    assert.equal(plan.record.recovery === undefined, ordinary);
    const path = `${w.bridge.journal.prefix}return/${plan.record.returnId.slice(2)}`;
    const store = w.bridge.journal.store;
    const original = (await store.get(path))!;
    const altered = JSON.stringify({ ...JSON.parse(original), recipient: hx(key('recipient substitution').slice(0, 20)) });
    assert.ok(await store.putIf(path, original, altered));
    const reopened = await open('holder');
    const certifications = aggregator.calls;
    await assert.rejects(burn(reopened, 'coin', undefined, undefined, caps), /saved holder authorization/);
    assert.equal(aggregator.calls, certifications);
    assert.equal(reopened.entry('coin').spent, undefined);
    assert.ok(await store.putIf(path, altered, original));
    await burn(reopened, 'coin', undefined, undefined, caps);
    assert.equal((await reopened.returnRecord('coin')).recipient, hx(address));
  }
});

test('ordinary wallet admission budgets the higher signed fee at the replacement nonce once', async (t) => {
  const { w, cfg } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const nonce = await w.bridge.evm.nonce(w.signer.address);
  const request = { chainId: cfg.chainId, nonce, gas: 100_000n, maxFeePerGas: 15n, maxPriorityFeePerGas: 1n,
    to: cfg.vault, value: 0n, data: new Uint8Array(68) };
  const older = await signTx(w.signer, { ...request, maxFeePerGas: 30n });
  const prior = [{ raw: hx(older.raw), hash: hx(older.hash), nonce: String(nonce), gas: String(request.gas), at: '0' }];
  const oldFee = older.request.gas * older.request.maxFeePerGas;
  const policy = { ...caps, maxFeePerGas: 20n, feeBudget: oldFee };
  await assert.rejects(ordinaryPayout(w, rec, { ...policy, feeBudget: oldFee - 1n }).admit!(request, prior), /remaining payer limits/);
  await ordinaryPayout(w, rec, policy).admit!(request, prior);
});

test('ordinary signing re-prices the reserve against the newest bid inside the payer cap', async (t) => {
  const { w, chain, aggregator } = await setup(t, true);
  const p = await planReturn(w, 'coin', undefined, undefined, caps);
  const call = chain.call.bind(chain);
  let finalGate = false;
  chain.call = async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') {
      const block = await call<Record<string, string>>(method, params);
      return { ...block, baseFeePerGas: finalGate ? '0xa' : '0x7' } as T;
    }
    return call<T>(method, params);
  };
  const before = aggregator.calls;
  const policy = { ...caps, feeBudget: p.gasLimit * 21n - 1n };
  // The preview observed 15 wei. The final gate must use the newly observed 21 wei.
  assert.equal((await w.bridge.evm.fees()).baseFee, 7n);
  const admission = walletAdmission(w, policy);
  const check = admission.checkOrdinary!;
  await assert.rejects(w.bridge.burn(p.returnId, w.owner(0), {
    ...admission, recover: undefined, checkOrdinary: (...args) => {
      finalGate = true;
      return check(...args);
    },
  }), { rule: 'CapacityPreflight' });
  assert.equal(aggregator.calls, before);
  assert.equal((await w.returnRecord('coin')).status, 'planned');
  const exact = { ...policy, feeBudget: policy.feeBudget + 1n };
  await w.bridge.burn(p.returnId, w.owner(0), { ...walletAdmission(w, exact), recover: undefined });
  assert.equal(aggregator.calls, before + 1);
});

test('a pinned native test release at f153a9914 lets a fresh CLI wallet finish a cold backup', async (t) => {
  const { chain, cfg, dir, deployment, manifest, rpc, aggregator } = await setup(t, false, true, false, true);
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  const specification = HOLDER_COMMITMENT_SPECIFICATION;
  const envelope = { qualification: 'unqualified', bounds: null, binding: { specification } };
  const raw = Buffer.from(JSON.stringify({ ...release, status: 'testnet-provisional', realValueAuthorized: false,
    bridge: { sources: { 'native-bridge-plugins': 'f153a9914c12d12382bef8de5a6da62908b86a3c' } },
    deployment: { fundingQualified: false }, profile: { specification }, feeEnvelope: envelope, peakWindowEnvelope: envelope,
    pins: { ...release.pins, sealSpacingBlocks: 11 } }));
  writeFileSync(manifest, raw);
  const connection = { release: manifest, rpc: 'http://127.0.0.1:9' };
  const conn = connectionOf({ ...connection, releaseSha256: hx(sha256(raw)).slice(2) });
  const trustPage = (fromEpoch: bigint) => encodeTrustBaseResponse({ effectiveEnd: 1n, endEntryId: null, entries: [], fromEpoch,
    network: cfg.network, nextEpoch: null, status: BigInt(TrustBaseStatus.NOT_YET_AVAILABLE) });
  const trustSource: ITrustBaseSource = { async getTrustBasePage({ fromEpoch }) { return trustPage(fromEpoch); } };
  const open = (name: string, c = conn) => new Wallet(join(dir, name), key(name), c).open({ lock: false,
    wrapRpc: () => rpc, aggregator, trustSource, gas, now: () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 });
  const holder = await open('holder');
  const backup = join(dir, 'browser-return.private.json');
  await burn(holder, 'coin', undefined, undefined, caps, backup);
  const exported = JSON.parse(readFileSync(backup, 'utf8'));
  assert.equal(exported.recover, true);
  assert.equal(exported.pending.status, 'burn-requested');
  assert.equal(exported.pending.b1Opening, undefined);
  assert.equal(exported.terminal, undefined);
  assert.deepEqual(exported.pending.sends, []);

  const relay = await open('backup fixture device');
  assert.equal(relay.pins.disposableTestnet, true);
  assert.equal(relay.pins.b1Admission, undefined);
  chain.fund(relay.signer.address, 10n ** 18n);
  const restored = await restoreReturn(relay, backup, caps);
  assert.equal(restored.burnRequest, exported.pending.burnRequest);
  assert.ok(restored.recovery && restored.burned);
  assert.notEqual(hx(relay.signer.address), restored.recipient);

  const unmarked = join(dir, 'unmarked-release.json');
  writeFileSync(unmarked, JSON.stringify({ ...release, status: undefined }));
  const readOnly = await open('read-only device', connectionOf({ ...connection, release: unmarked }));
  chain.fund(readOnly.signer.address, 10n ** 18n);
  assert.equal(readOnly.pins.disposableTestnet, undefined);
  assert.equal(readOnly.pins.b1Admission, undefined);
  const readOnlyReturn = await restoreReturn(readOnly, backup, caps);
  const sign = t.mock.method(readOnly.signer, 'signTransaction');
  const send = t.mock.method(readOnly.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(readOnly, readOnlyReturn, caps), /native cold recovery requires disposable test admission/);

  const evidence = evidenceOf(unhex(restored.burned));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(relay.trust, async () => {}), PRODUCTION_PARAMS, deployment);
  const verdict = await verifyReturn(chain.gamma, evidence, relay.trust, PRODUCTION_PARAMS);
  const run = await session.run(0, session.operationCount, relay.trust);
  let runHash: Uint8Array | undefined;
  chain.coldCall = async (vault, to, data) => {
    if (eq(to, deployment.recovery)) {
      assert.deepEqual(data, run.calldata);
      return [{ address: to, topics: run.event.topics, data: run.event.data }];
    }
    if (eq(to, cfg.vault) && hx(data.subarray(0, 4)) === selector('redeemRecovered(bytes)')) {
      const prior = await recoveryRpcSource(new EvmReader(rpc), runHash!)(deployment.recovery, run.event);
      const settle = await session.gaps('redeemRecovered', relay.trust, prior, { seq: 1n }, []);
      assert.deepEqual(data, settle.calldata);
      vault.redeem(verdict.eta, verdict.minSegment, new Uint8Array(), { ret: verdictAbi(verdict) });
      return [];
    }
  };
  // Use a certified burn export at the HTTP command boundary. The pending browser
  // backup above has already exercised certification with the fixture aggregator.
  const certified = join(dir, 'certified-return.private.json');
  await publishReturnBackup(relay, restored, certified);
  const pin = conn.releaseSha256!;
  writeFileSync(join(dir, 'SHA256SUMS'), `${pin}  release.json\n`);
  const policyFile = join(dir, 'payer.json');
  writeFileSync(policyFile, JSON.stringify(caps, (_key, value) => typeof value === 'bigint' ? String(value) : value));
  const { createServer } = await import('node:http');
  let submissions = 0;
  const server = createServer(async (req, res) => {
    const url = new URL(req.url!, 'http://localhost');
    if (url.pathname === '/api/v1/trustbases') {
      res.setHeader('content-type', 'application/cbor');
      res.end(trustPage(BigInt(url.searchParams.get('from')!)));
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString());
    try {
      if (method === 'eth_sendRawTransaction') {
        submissions++;
        const tx = decodeSignedTx(unhex(params[0]));
        if (eq(tx.request.to, deployment.recovery)) runHash = tx.hash;
      }
      const result = await rpc.call(method, params);
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    } catch (e) {
      const data = e instanceof RpcError ? e.data : undefined;
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: e instanceof RpcError ? e.code : -32000, message: String(e), data } }));
    }
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const rpcUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const payer = key('fresh CLI payer');
  const cli = (device: string, args: string[]) => promisify(execFile)(process.execPath, ['--import', 'tsx',
    fileURLToPath(new URL('./nb2-wallet.ts', import.meta.url)), '--wallet', join(dir, device), ...args, '--release', manifest, '--rpc', rpcUrl],
  { env: { ...process.env, FIXTURE_RELAY_PAYER: hx(payer) }, timeout: 45_000 });
  const command = (device: string, flags: string[]) => cli(device, ['resume', certified,
    '--payer-env', 'FIXTURE_RELAY_PAYER', '--return-policy', policyFile, '--recover', ...flags]);
  const fresh = new Wallet(join(dir, 'CLI payer address'), payer, conn);
  chain.fund(fresh.signer.address, 10n ** 18n);
  await assert.rejects(command('CLI without pin', []), { stderr: /qualified recovery and payer bounds are required|native cold recovery requires/ });
  assert.equal(submissions, 0, 'a neighboring checksum must not authorize recovery');
  const result = await command('fresh CLI wallet', ['--release-sha256', pin]);
  assert.match(result.stdout, /certified recovery checkpoint/);
  assert.match(result.stdout, /paid .* in block .* tx 0x/);
  assert.equal(submissions, 2);
  const paid = chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, verdict.eta));
  assert.equal(paid.length, 1);
  assert.equal((await recoverStep(readOnly, readOnlyReturn, caps)).state, 'paid');
  assert.ok((await readOnly.bridge.journal.ret(restored.returnId))?.paid?.receipt);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
  for (const [device, sha256] of [['init with pin', pin], ['init without pin', undefined]] as const) {
    await cli(device, ['init', '--key-env', 'FIXTURE_RELAY_PAYER', ...(sha256 ? ['--release-sha256', sha256] : [])]);
    const config = JSON.parse(readFileSync(join(dir, device, 'config.json'), 'utf8'));
    assert.equal(config.releaseSha256, sha256);
  }
});

test('a private backup made before submission restores the exact signed burn without the holder key', async (t) => {
  const { w, open, dir, aggregator } = await setup(t);
  const backup = join(dir, 'relayer-private.json');
  const old = io.durable;
  const before = aggregator.calls;
  io.durable = (file, data) => {
    old(file, data);
    if (file.includes('.nb2-backup-')) throw new Error('power lost while publishing holder-authorized backup');
  };
  try {
    await assert.rejects(burn(w, 'coin', undefined, undefined, caps, backup), /power lost/);
  } finally { io.durable = old; }
  assert.equal(aggregator.calls, before);
  const rec = await w.returnRecord('coin');
  assert.equal(rec.status, 'burn-requested');
  assert.ok(rec.burnTx && rec.burnRequest && rec.certificationLocator);
  assert.equal(existsSync(backup), false);
  const reopened = await open('holder');
  // Publish the pending authorization from disk without making another signed request.
  await publishReturnBackup(reopened, rec, backup);
  assert.equal(statSync(backup).mode & 0o777, 0o600);
  const relay = await open('second-device');
  const copy = JSON.parse(readFileSync(backup, 'utf8'));
  const bad = join(dir, 'tampered.json');
  writeFileSync(bad, JSON.stringify({ ...copy, pending: { ...copy.pending, recipient: hx(relay.signer.address) } }));
  await assert.rejects(restoreReturn(relay, bad), { reason: 'BadInput' });
  assert.equal(aggregator.calls, before);
  const restored = await restoreReturn(relay, backup);
  assert.equal(restored.burnRequest, rec.burnRequest);
  assert.equal(restored.recipient, hx(w.signer.address));
  assert.notEqual(hx(relay.signer.address), restored.recipient);
  assert.ok(restored.eta);
  const result = await burn(reopened, 'coin', undefined, undefined, caps);
  assert.equal(hx(result.eta), restored.eta);
  const terminal = JSON.parse(readFileSync(join(reopened.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  assert.equal(terminal.evidenceBytes, result.evidenceBytes);
  assert.equal(terminal.generation, rec.recovery!.generation);
  assert.match(terminal.session, /^0x[0-9a-f]{64}$/);
  assert.match(terminal.pageRoot, /^0x[0-9a-f]{64}$/);
});

test('large lineage relays exact pending bytes across submission and checkpoint crashes, then reconciles competing Paid', { timeout: 420_000 }, async (t) => {
  const { w, open, chain, dir, deployment, aggregator, cfg, rpc } = await setup(t);
  let token = w.token('coin');
  const owner = w.owner(0);
  for (let i = 0; i < 304; i++) {
    const signed = await transferRequest(token, owner, {
      recipient: signaturePredicate(owner.publicKey), mask: key(`transfer-${i}`), data: null, deadline: null,
    });
    token = appendTransfer(token, signed.tx, await aggregator.certify(signed.cd));
  }
  w.keep('coin', token, 0, { amount: '19', intent: w.entry('coin').intent });
  const backup = join(dir, 'durable-backup.json');
  await burn(w, 'coin', undefined, undefined, caps, backup);
  let loseSubmission = true;
  let rawSendCount = 0;
  const relayRpc: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      rawSendCount++;
      const value = await rpc.call<T>(method, params);
      if (loseSubmission) {
        loseSubmission = false;
        throw new Error('power lost after network submission');
      }
      return value;
    }
    return rpc.call<T>(method, params);
  } };
  let relay = await open('relay', relayRpc);
  chain.fund(relay.signer.address, 10n ** 18n);
  const rec = await restoreReturn(relay, backup, caps);
  assert.ok(rec.burned && rec.recovery && rec.eta);
  assert.notEqual(hx(relay.signer.address), rec.recipient);
  const evidence = evidenceOf(unhex(rec.burned));
  const session = await RecoverySession.create(chain.gamma, evidence,
    new RecoveryAuthority(relay.trust, async () => undefined), TEST_PARAMS, deployment);
  assert.equal(session.operationCount, 306);
  const verdict = await verifyReturn(chain.gamma, evidence, relay.trust, TEST_PARAMS);
  const file = join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`);
  const journal = () => JSON.parse(readFileSync(file, 'utf8'));
  const expected: { hash: Uint8Array; event: RecoveryEvent; end: number }[] = [];
  const reader = new EvmReader(rpc);
  chain.coldCall = async (vault, to, data) => {
    const last = expected.at(-1);
    const seq = BigInt(expected.length);
    const previous = last ? await recoveryRpcSource(reader, last.hash)(deployment.recovery, last.event) : undefined;
    if (eq(to, deployment.recovery)) {
      const pending = journal().pending;
      const count = rec.recovery!.runCuts[expected.length];
      const packet = await session.run(last?.end ?? 0, count, relay.trust, previous ? { seq, receipt: previous } : undefined);
      assert.deepEqual(data, packet.calldata);
      const { hash } = decodeSignedTx(unhex(pending.raw));
      expected.push({ hash, event: packet.event, end: packet.end });
      return [{ address: deployment.recovery, topics: packet.event.topics, data: packet.event.data }];
    }
    if (eq(to, cfg.vault) && hx(data.subarray(0, 4)) === selector('redeemRecovered(bytes)')) {
      assert.ok(previous);
      const packet = await session.gaps('redeemRecovered', relay.trust, previous, { seq }, []);
      assert.deepEqual(data, packet.calldata);
      const history = buildHistory([], verdict.eta, verdict.minSegment, verdict.minSegment, unhex(rec.startHead));
      vault.redeem(verdict.eta, verdict.minSegment, history.history, { ret: verdictAbi(verdict) });
      return [];
    }
    return undefined;
  };
  await assert.rejects(recoverStep(relay, rec, caps), /power lost after network submission/);
  const signed = journal().pending;
  assert.equal(journal().cuts.length, 0);
  assert.equal(rawSendCount, 1);
  relay = await open('relay', relayRpc);
  const savedFsync = io.fsync;
  try {
    io.fsync = () => { throw new Error('power lost before the checkpoint rename'); };
    await assert.rejects(recoverStep(relay, rec, caps), /before the checkpoint rename/);
  } finally { io.fsync = savedFsync; }
  assert.deepEqual(journal().pending, signed);
  assert.equal(journal().cuts.length, 0);
  const savedDurable = io.durable;
  try {
    io.durable = (path) => { if (path === file) throw new Error('power lost after the checkpoint commit'); };
    await assert.rejects(recoverStep(relay, rec, caps), /after the checkpoint commit/);
  } finally { io.durable = savedDurable; }
  assert.equal(journal().cuts.length, 1);
  assert.equal(journal().pending, undefined);
  assert.equal(rawSendCount, 1, 'the same certified transaction was reconciled, never sent again');
  relay = await open('relay', relayRpc);
  while (journal().cuts.length < rec.recovery.runCuts.length) {
    assert.equal((await recoverStep(relay, rec, caps)).state, 'checkpoint');
  }
  assert.equal(expected.at(-1)!.end, 306);
  assert.equal(journal().cuts.at(-1).state, undefined);
  assert.ok(journal().cuts.at(-1).location.blockHash);

  const competing = await open('ordinary-payer');
  chain.fund(competing.signer.address, 10n ** 18n);
  const other: ReturnRecord = await restoreReturn(competing, backup);
  const ordinary = await competing.bridge.buildRedeem(unhex(other.returnId));
  const bid = await signTx(competing.signer, { chainId: cfg.chainId, nonce: 0n, maxFeePerGas: 23n, maxPriorityFeePerGas: 1n,
    gas: ordinary.gasLimit, to: cfg.vault, value: 0n, data: ordinary.calldata });
  chain.autoMine = false;
  assert.equal((await recoverStep(relay, rec, caps)).state, 'pending');
  const pending = unhex(journal().pending.raw);
  assert.notEqual(decodeSignedTx(pending).request.maxFeePerGas, bid.request.maxFeePerGas);
  const before = chain.balanceOf(w.signer.address);
  chain.dropPool();
  await chain.mine([bid.raw, pending]);
  await chain.mine([]);
  const paid = await recoverStep(relay, rec, caps);
  assert.equal(paid.state, 'paid');
  assert.equal(hx(paid.txHash), hx(bid.hash));
  assert.equal(chain.balanceOf(w.signer.address) - before, 19n);
  assert.equal(chain.vault.q, 0n);
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid').length, 1);
  const saved = (await relay.bridge.journal.ret(rec.returnId))!;
  assert.ok(saved.paid!.receipt);
  assert.equal(journal().pending, undefined);
  assert.equal(journal().settled.paidTx, hx(bid.hash));
});

test('a certified alternate archive carries a recovered payment through a pruned primary', async (t) => {
  const { createServer } = await import('node:http');
  const { w, open, chain, dir, deployment, cfg, rpc, manifest } = await setup(t);
  const backup = join(dir, 'alternate-private.json');
  await burn(w, 'coin', undefined, undefined, caps, backup);
  let preferred: string | undefined;
  let alternateReads = 0;
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    try {
      const result = await rpc.call(body.method, body.params);
      if (body.method === 'eth_getTransactionReceipt') alternateReads++;
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
    } catch (e) {
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: String(e) } }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const alternate = { ...caps, archives: [`http://127.0.0.1:${(server.address() as { port: number }).port}`] };
  const primary: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_getTransactionReceipt' && preferred === params[0]) return null as T;
    if (method === 'eth_getRawTransactionByBlockHashAndIndex') throw new RpcError(200, -32601, 'raw transactions pruned');
    return rpc.call<T>(method, params);
  } };
  const relay = await open('archive-relay', primary);
  chain.fund(relay.signer.address, 10n ** 18n);
  const rec = await restoreReturn(relay, backup);
  const E = evidenceOf(unhex(rec.burned!));
  const verdict = await verifyReturn(chain.gamma, E, relay.trust, TEST_PARAMS);
  const session = await RecoverySession.create(chain.gamma, E, new RecoveryAuthority(relay.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, relay.trust);
  let completeTx: Uint8Array | undefined;
  let failFirst = true;
  const reader = new EvmReader(rpc);
  chain.coldCall = async (vault, to, data) => {
    if (eq(to, deployment.recovery)) {
      assert.deepEqual(data, packet.calldata);
      if (failFirst && !chain.simulating) {
        failFirst = false;
        throw new Nb2Error('PayoutFailed');
      }
      const file = join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`);
      const pending = JSON.parse(readFileSync(file, 'utf8')).pending;
      preferred = pending.txHash;
      completeTx = unhex(preferred!);
      return [{ address: deployment.recovery, topics: packet.event.topics, data: packet.event.data }];
    }
    if (eq(to, cfg.vault) && hx(data.subarray(0, 4)) === selector('redeemRecovered(bytes)')) {
      const proof = await recoveryRpcSource(reader, completeTx!)(deployment.recovery, packet.event);
      const settle = await session.gaps('redeemRecovered', relay.trust, proof, { seq: 1n }, []);
      assert.deepEqual(data, settle.calldata);
      const hist = buildHistory([], verdict.eta, verdict.minSegment, verdict.minSegment, unhex(rec.startHead));
      vault.redeem(verdict.eta, verdict.minSegment, hist.history, { ret: verdictAbi(verdict) });
      return [];
    }
    return undefined;
  };
  assert.equal((await recoverStep(relay, rec, alternate)).state, 'retry');
  assert.equal((await recoverStep(relay, rec, alternate)).state, 'checkpoint');
  assert.ok(alternateReads > 0);
  const portable = join(dir, 'certified-cut.private.json');
  await publishReturnBackup(relay, rec, portable);
  const offline = { certify: async () => { throw new Error('certification service offline'); } };
  // The certified Complete remains usable even if its old run class is no longer priced.
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = release.recovery.ranges.filter((r: { max: { entry: string } }) => r.max.entry !== 'run');
  writeFileSync(manifest, JSON.stringify(release));
  const other = await open('archive-relay-device-two', primary, { aggregator: offline });
  const broken = join(dir, 'bad-certified-cut.json');
  const doc = JSON.parse(readFileSync(portable, 'utf8'));
  assert.equal(doc.pending.recovery, undefined);
  doc.complete.location.logIndex = '99';
  writeFileSync(broken, JSON.stringify(doc));
  await assert.rejects(restoreReturn(other, broken), /locator/);
  assert.equal(await other.bridge.journal.ret(rec.returnId), null);
  writeFileSync(broken, JSON.stringify({ ...doc, terminal: hx(key('different terminal')) }));
  await assert.rejects(restoreReturn(other, broken));
  assert.equal(await other.bridge.journal.ret(rec.returnId), null);
  chain.fund(other.signer.address, 10n ** 18n);
  const restored = await restoreReturn(other, portable);
  const settlementJournal = join(other.dir, `recovery-${restored.returnId.slice(2)}.json`);
  const balance = chain.balanceOf(w.signer.address);
  chain.importedTipEpoch = 0n;
  await assert.rejects(recoverStep(other, restored, alternate), { reason: 'ImportLag', retryable: true });
  assert.equal(JSON.parse(readFileSync(settlementJournal, 'utf8')).pending, undefined);
  assert.equal(chain.balanceOf(w.signer.address), balance);
  chain.importedTipEpoch = 1n;
  assert.equal((await recoverStep(other, restored, alternate)).state, 'paid');
  assert.equal(chain.balanceOf(w.signer.address) - balance, 19n);
  assert.equal(chain.vault.q, 0n);
  assert.equal((await recoverStep(relay, rec, alternate)).state, 'paid');
  assert.equal(chain.balanceOf(w.signer.address) - balance, 19n);
});

test('admission and restore use the same maximum-width signed envelope at a tight byte cap', async (t) => {
  const { w, dir, manifest, open, deployment, cfg, rpc } = await setup(t);
  const doc = JSON.parse(readFileSync(manifest, 'utf8'));
  for (const entry of ['advanceGaps', 'redeemRecovered']) {
    const template = doc.recovery.ranges.find((range: { max: { entry: string } }) => range.max.entry === entry);
    for (let gaps = entry === 'advanceGaps' ? 66 : 65; gaps <= 1024; gaps++) {
      doc.recovery.ranges.push({ ...template, max: { ...template.max, gaps } });
    }
  }
  const calibration = {
    pins: deployment.pins, runtimeHash: deployment.runtimeHash, vaultRuntimeHash: deployment.vaultRuntimeHash,
    ranges: doc.recovery.ranges.map((range: { execution: string }) => ({ ...range, execution: BigInt(range.execution) })),
  };
  const limits = { ...caps, chainId: cfg.chainId, balance: 10n ** 18n };
  const narrow = quoteRecoveryGapBatch(cfg.K, 1024, calibration, limits)!;
  const wide = quoteRecoveryGapBatch(cfg.K, 1024, calibration, { ...limits, worstCaseEnvelope: true })!;
  assert.ok(narrow.advance.signedBytes < wide.advance.signedBytes);
  doc.pins.maxEncodedTxBytes = narrow.advance.signedBytes;
  writeFileSync(manifest, JSON.stringify(doc));
  // The wallet prices the observed backlog even when the latest certified start is zero.
  const backlog: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const result = await rpc.call<T>(method, params);
    if (method !== 'eth_call' || (params[0] as { data: string }).data !== hx(SELECTOR.state)) return result;
    const state = unhex(result as string);
    state.set(u256(960n), 32);
    return hx(state) as T;
  } };
  const holder = await open('holder', backlog);
  const { plan } = await burn(holder, 'coin', undefined, undefined, caps);
  assert.equal(plan!.record.recovery!.advanceGaps, 1023, 'the next smaller batch fits the portable envelope');
  const file = join(dir, 'width-boundary.json');
  const rec = await holder.returnRecord('coin');
  await publishReturnBackup(holder, rec, file);
  const relay = await open('width-relayer', backlog);
  assert.equal((await restoreReturn(relay, file)).recovery, undefined);
  assert.equal((await restoreReturn(holder, file, caps)).recovery!.advanceGaps, 1023);
  assert.equal(w.pins.maxEncodedTxBytes, 524_288n);
});

test('restore qualifies the receiving payer without using a legacy unsigned schedule', async (t) => {
  const { w, chain, dir, manifest, open } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const file = join(dir, 'legacy-peer-plan.json');
  await publishReturnBackup(w, rec, file);
  const backup = JSON.parse(readFileSync(file, 'utf8'));
  backup.pending.recovery = { ...rec.recovery, runCuts: [2], advanceGaps: 1 };
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = release.recovery.ranges.filter(({ max }: { max: { operations: number } }) => max.operations <= 1);
  writeFileSync(manifest, JSON.stringify(release));
  const relay = await open('local-qualification');
  chain.fund(relay.signer.address, 10n ** 18n);
  const adopted = await importReturn(relay, backup, caps);
  assert.deepEqual(adopted.recovery!.runCuts, [1, 1]);
  assert.equal(adopted.recovery!.advanceGaps, rec.recovery!.advanceGaps);
});

test('portable replay refreshes for later certified cuts and reopening preserves the merged authority', async (t) => {
  const { w, open, rpc, root, chain, deployment, dir, manifest } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const oldRelease = readFileSync(manifest);
  const bundleFile = join(dir, 'trust-base.bundle.cbor');
  const next = await nextEpoch({ ...root, entries: [root.trust.history.tip!.encode()] }, roundNow() + 1n, 1, 55);
  const offline = { certify: async () => { throw new Error('certifier is offline'); } };
  let requests = 0;
  const source: ITrustBaseSource = { getTrustBasePage: async (r) => {
    requests++;
    assert.equal(r.fromEpoch, 2n);
    return encodeTrustBaseResponse({ effectiveEnd: 2n, endEntryId: await next.trust.history.tip!.entryId(),
      entries: [next.entries[1]], fromEpoch: 2n, network: w.bridge.cfg.network, nextEpoch: null, status: BigInt(TrustBaseStatus.OK) });
  } };
  const relay = await open('epoch-relay', rpc, { aggregator: offline, trustSource: source });
  const originallyHeld = readFileSync(join(relay.dir, 'recovery-authority.json'));

  // Accept the newer shipped bundle, then restart against the original deployment files.
  writeFileSync(bundleFile, next.bundle);
  const changed = JSON.parse(oldRelease.toString());
  writeFileSync(manifest, JSON.stringify(changed));
  const advanced = await open('holder');
  assert.equal(advanced.trust.history.tip?.epoch, 2n);
  writeFileSync(bundleFile, root.bundle);
  writeFileSync(manifest, oldRelease);
  const author = await open('holder');
  assert.equal(author.trust.history.tip?.epoch, 2n);

  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!), new RecoveryAuthority(author.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, author.trust);
  roundAtLeast(next.trust.history.tip!.epochStartRound);
  chain.certificateAuthority = { root: next, epoch: 2n };
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: deployment.recovery, topics: packet.event.topics, data: packet.event.data }] : undefined;
  assert.equal((await recoverStep(author, rec, caps)).state, 'checkpoint');

  const backup = join(dir, 'epoch-portable.json');
  await publishReturnBackup(author, rec, backup);
  const restored = await restoreReturn(relay, backup);
  assert.equal(restored.eta, rec.eta);
  assert.equal(requests, 1, 'the later cut fetched the successor during restore');
  const restarted = await open('epoch-relay', rpc, { aggregator: offline });
  assert.equal(restarted.trust.history.tip?.epoch, 2n);

  // The local cut survives on its own as well, with an older authority copied alongside it.
  writeFileSync(join(relay.dir, 'recovery-authority.json'), originallyHeld);
  const local = await open('epoch-relay', rpc, { aggregator: offline, trustSource: source });
  chain.fund(local.signer.address, 10n ** 18n);
  chain.autoMine = false;
  assert.equal((await recoverStep(local, restored, caps)).state, 'pending');
  assert.equal(requests, 2, 'local replay fetched and installed the successor before signing');
  assert.equal((await open('epoch-relay', rpc, { aggregator: offline })).trust.history.tip?.epoch, 2n);
});

test('recovery waits for a stale ordinary nonce to finalize and then pays once', async (t) => {
  const { w, open, chain, deployment, cfg, rpc, manifest, dir } = await setup(t, true);
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  for (const entry of ['advanceGaps', 'redeemRecovered']) {
    const last = release.recovery.ranges.filter((range: { max: { entry: string } }) => range.max.entry === entry).at(-1);
    for (const gaps of [65, 66]) release.recovery.ranges.push({ ...last, max: { ...last.max, gaps } });
  }
  writeFileSync(manifest, JSON.stringify(release));
  const { eta } = await burn(w, 'coin', undefined, undefined, caps);
  const [rec] = await w.bridge.journal.returns();
  const evidence = evidenceOf(unhex(rec.burned!));
  const verdict = await verifyReturn(chain.gamma, evidence, w.trust, TEST_PARAMS);
  const other = await open('gap-producer');
  chain.fund(other.signer.address, 10n ** 18n);
  const owner = firstOwnerOf(w.owner(0).publicKey);
  const roll = async (count: number) => {
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, deployment.recovery) || data.length !== 0) return undefined;
      const segment = vault.c;
      for (let j = 0n; j < cfg.K; j++) {
        const id = HE(u256(segment * cfg.K + j + 1n));
        vault.deposit(1n, owner, id);
        vault.redeem(id, segment, new Uint8Array(), { ret: verdictAbi({
          ...verdict, eta: id, minSegment: segment, amount: 1n, recipient: other.signer.address,
        }) });
      }
      return [];
    };
    for (let i = 0; i < count; i++) {
      const tx = await signTx(other.signer, { chainId: cfg.chainId, nonce: chain.vault.c, maxFeePerGas: 15n,
        maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: deployment.recovery, value: 0n, data: new Uint8Array() });
      await rpc.call('eth_sendRawTransaction', [hx(tx.raw)]);
    }
    chain.coldCall = undefined;
  };
  await roll(63);
  let drop = true;
  let pooled = false;
  const sent: string[] = [];
  const interrupted: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method === 'eth_sendRawTransaction') {
      if (drop) {
        drop = false;
        throw new Error('ordinary transport failed before delivery');
      }
      sent.push(params[0] as string);
    }
    if (method === 'eth_getTransactionCount' && params[1] === 'pending' && pooled) {
      return ('0x' + (BigInt(await rpc.call<string>(method, params)) + 1n).toString(16)) as T;
    }
    if (method === 'eth_call' && (params[0] as { data: string }).data.startsWith(hx(SELECTOR.redeem))) {
      return chain.call<T>(method, params);
    }
    return rpc.call<T>(method, params);
  } };
  let payer = await open('holder', interrupted);
  await assert.rejects(resumePayout(payer, rec, caps, true), /ordinary transport failed before delivery/);
  const original = (await payer.bridge.journal.ret(rec.returnId))!.sends[0];
  await roll(2);
  payer = await open('holder', interrupted);
  assert.equal(await payer.bridge.evm.nonce(payer.signer.address), BigInt(original.nonce));
  pooled = true;
  assert.equal((await resumePayout(payer, rec, caps, false, true)).state, 'route-blocked');
  pooled = false;
  assert.equal((await resumePayout(payer, rec, caps, false, true)).state, 'pending');
  assert.deepEqual(sent, [original.raw]);
  assert.equal((await payer.bridge.evm.receipt(unhex(original.hash)))?.status, '0x0');
  await chain.mine([]);
  const journal = () => JSON.parse(readFileSync(join(payer.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(payer.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, payer.trust);
  const segments = chain.vault.events.flatMap((event) => event.name === 'SegmentSealed' ?
    [{ index: event.segment, before: event.before, after: event.after, z: event.ids, root: GapTree.build(event.ids)!.root }] : []);
  let completion: Uint8Array | undefined;
  chain.coldCall = async (vault, to, data) => {
    if (eq(to, deployment.recovery)) {
      assert.deepEqual(data, complete.calldata);
      const pending = journal().pending;
      assert.equal(BigInt(pending.nonce), BigInt(original.nonce) + 1n);
      completion = unhex(pending.txHash);
      return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
    }
    if (eq(to, cfg.vault) && hx(data.subarray(0, 4)) === selector('redeemRecovered(bytes)')) {
      assert.ok(completion);
      const proof = await recoveryRpcSource(new EvmReader(rpc), completion)(deployment.recovery, complete.event);
      const gaps = journal().pending.cut.gaps.map((gap: string) => unhex(gap));
      const settlement = await session.gaps('redeemRecovered', payer.trust, proof, { seq: 1n }, gaps, unhex(rec.startHead));
      assert.deepEqual(data, settlement.calldata);
      const history = buildHistory(segments, eta, verdict.minSegment, vault.c, unhex(rec.startHead));
      vault.redeem(eta, verdict.minSegment, history.history, { ret: verdictAbi(verdict) });
      return [];
    }
    return undefined;
  };
  assert.equal((await resumePayout(payer, rec, caps, false, true)).state, 'checkpoint');
  payer = await open('holder', interrupted);
  const holder = payer;
  const saved = (await holder.bridge.journal.ret(rec.returnId))!;
  const backup = join(dir, 'resolved-complete.json');
  await publishReturnBackup(holder, saved, backup);
  assert.equal(JSON.parse(readFileSync(backup, 'utf8')).handoff, undefined);
  assert.equal((await holder.bridge.journal.ret(rec.returnId))?.sends[0].raw, original.raw);

  payer = await open('fresh relayer', interrupted);
  chain.fund(payer.signer.address, 10n ** 18n);
  const restored = await restoreReturn(payer, backup, caps);
  assert.equal((await resumePayout(payer, restored, caps)).state, 'paid');
  const paid = (await payer.bridge.journal.ret(rec.returnId))!;
  assert.ok(paid.paid?.receipt);
  assert.equal(paid.burned, rec.burned);
  assert.equal((await new EvmReader(rpc).receipt(unhex(original.hash)))?.status, '0x0');
  assert.equal(chain.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, eta)).length, 1);
});

test('a deliberate retry cannot replace a receipt-refused ordinary payout with different calldata', async (t) => {
  const { w, open, chain, deployment, cfg, rpc, manifest, dir } = await setup(t, true);
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  for (const entry of ['advanceGaps', 'redeemRecovered']) {
    const last = release.recovery.ranges.filter((range: { max: { entry: string } }) => range.max.entry === entry).at(-1);
    for (const gaps of [65, 66]) release.recovery.ranges.push({ ...last, max: { ...last.max, gaps } });
  }
  writeFileSync(manifest, JSON.stringify(release));
  await burn(w, 'coin', undefined, undefined, caps);
  const [rec] = await w.bridge.journal.returns();
  const evidence = evidenceOf(unhex(rec.burned!));
  const verdict = await verifyReturn(chain.gamma, evidence, w.trust, TEST_PARAMS);
  const other = await open('gap-producer');
  chain.fund(other.signer.address, 10n ** 18n);
  const owner = firstOwnerOf(w.owner(0).publicKey);
  const roll = async (count: number) => {
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, deployment.recovery) || data.length !== 0) return undefined;
      const segment = vault.c;
      for (let j = 0n; j < cfg.K; j++) {
        const id = HE(u256(segment * cfg.K + j + 1n));
        vault.deposit(1n, owner, id);
        vault.redeem(id, segment, new Uint8Array(), { ret: verdictAbi({
          ...verdict, eta: id, minSegment: segment, amount: 1n, recipient: other.signer.address,
        }) });
      }
      return [];
    };
    for (let i = 0; i < count; i++) {
      const tx = await signTx(other.signer, { chainId: cfg.chainId, nonce: chain.vault.c, maxFeePerGas: 15n,
        maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: deployment.recovery, value: 0n, data: new Uint8Array() });
      await rpc.call('eth_sendRawTransaction', [hx(tx.raw)]);
    }
    chain.coldCall = undefined;
  };
  await roll(63);
  let drop = true;
  let pooled = false;
  let refuseFinal = false;
  const interrupted: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method === 'eth_sendRawTransaction' && drop) {
      drop = false;
      throw new Error('ordinary transport failed before delivery');
    }
    if (method === 'eth_getTransactionCount' && params[1] === 'pending' && pooled) {
      return ('0x' + (BigInt(await rpc.call<string>(method, params)) + 1n).toString(16)) as T;
    }
    const call = params[0] as { type?: string; data?: string };
    if (method === 'eth_call' && refuseFinal && call?.type === '0x2' && typeof params[1] === 'object' && call.data?.startsWith(hx(SELECTOR.redeem))) {
      throw new RpcError(200, -32055, 'bridge receipt limit exceeded: the receipt would be 4300 bytes, the limit is 4083', { length: 4300, limit: 4083 });
    }
    if (method === 'eth_call' && (params[0] as { data: string }).data.startsWith(hx(SELECTOR.redeem))) {
      return chain.call<T>(method, params);
    }
    return rpc.call<T>(method, params);
  } };
  let payer = await open('holder', interrupted);
  await assert.rejects(resumePayout(payer, rec, caps, true), /ordinary transport failed before delivery/);
  const original = (await payer.bridge.journal.ret(rec.returnId))!.sends[0];
  // the node refuses the signed ordinary send at the finalized head: recorded, nothing rebroadcast
  refuseFinal = true;
  payer = await open('holder', interrupted);
  await assert.rejects(resumePayout(payer, rec, caps, true), { reason: 'ReceiptLimit' });
  assert.equal((await payer.bridge.journal.ret(rec.returnId))!.receiptLimit?.length, 4300);
  refuseFinal = false;
  await roll(2);
  // A default recovery attempt repeats the recorded refusal locally.
  payer = await open('holder', interrupted);
  assert.equal((await payer.bridge.journal.ret(rec.returnId))!.receiptLimit?.length, 4300);
  await assert.rejects(resumePayout(payer, rec, caps, false, true), { reason: 'ReceiptLimit' });
  // A deliberate retry may broadcast the saved packet once the refusal clears.
  payer = await open('holder', interrupted);
  payer.retryReceiptLimit = true;
  pooled = true;
  assert.equal((await resumePayout(payer, rec, caps, false, true)).state, 'route-blocked');
  pooled = false;
  const sign = t.mock.method(payer.signer, 'signTransaction');
  assert.equal((await resumePayout(payer, rec, caps, false, true)).state, 'pending');
  assert.equal(sign.mock.callCount(), 0);
  assert.equal((await payer.bridge.journal.ret(rec.returnId))!.sends[0].raw, original.raw);
  assert.equal((await payer.bridge.evm.receipt(unhex(original.hash)))?.status, '0x0');
});

test('route switching refuses unresolved signed sends in either direction after pool eviction', async (t) => {
  for (const active of ['recovery', 'ordinary'] as const) {
    await t.test(active, async (t) => {
      const { w, chain, rpc, open } = await setup(t, active === 'ordinary');
      await burn(w, 'coin', undefined, undefined, caps);
      const rec = await w.returnRecord('coin');
      const sends: Uint8Array[] = [];
      const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_sendRawTransaction') {
          sends.push(unhex(params[0] as string));
          // Leave the exact request durable before any inclusion.
          throw new Error('interrupted submission');
        }
        return rpc.call<T>(method, params);
      } };
      const initial = await open('holder', transport);
      await assert.rejects(resumePayout(initial, rec, caps, active === 'ordinary'), /interrupted submission/);
      chain.dropPool();
      const restarted = await open('holder', transport);
      const hash = decodeSignedTx(sends[0]).hash;
      if (active === 'ordinary') {
        await assert.rejects(qualifyExistingRecovery(restarted, rec, caps), /route blocked by ordinary transaction/);
        assert.equal((await restarted.returnRecord('coin')).recovery, undefined);
        assert.deepEqual(await recoverStep(restarted, rec, caps), { state: 'route-blocked', route: active, txHash: hash });
      } else {
        assert.deepEqual(await resumePayout(restarted, rec, caps, true), { state: 'route-blocked', route: active, txHash: hash });
        assert.equal((await restarted.returnRecord('coin')).sends.length, 0);
      }
      const otherPayer = await open('holder', transport, { seed: key('different active payer') });
      assert.deepEqual(await resumePayout(otherPayer, rec, caps, active === 'ordinary'),
        { state: 'route-blocked', route: active, txHash: hash, payer: restarted.signer.address });
      assert.equal(sends.length, 1, 'a blocked switch neither signs nor reoffers a send');
    });
  }
});

test('ordinary settlement refuses to re-sign a failed receipt until its exact transaction is certified', async (t) => {
  const { w, chain, cfg, rpc, open, deployment } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  let sends = 0;
  chain.coldCall = async (_vault, to, data) => {
    if (sends === 1 && eq(to, cfg.vault) && eq(data.subarray(0, 4), SELECTOR.redeem)) {
      throw new Nb2Error('PayoutFailed');
    }
    return undefined;
  };
  const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_estimateGas') return '0x1d4c0' as T;
    if (method === 'eth_sendRawTransaction' && ++sends === 1) {
      const raw = unhex(params[0] as string);
      await chain.mine([raw]); // no resulting-block certificate yet
      return hx(decodeSignedTx(raw).hash) as T;
    }
    return rpc.call<T>(method, params);
  } };
  const uncertain = await open('holder', transport);
  assert.equal((await resumePayout(uncertain, rec, caps)).state, 'pending');
  const pending = (await uncertain.bridge.journal.ret(rec.returnId))!.sends[0];
  assert.equal((await uncertain.bridge.evm.receipt(unhex(pending.hash)))!.status, '0x0');
  const restarted = await open('holder', transport);
  assert.equal((await resumePayout(restarted, rec, caps)).state, 'pending');
  assert.equal(sends, 1);
  assert.deepEqual((await restarted.bridge.journal.ret(rec.returnId))!.sends, [{ ...pending, failureProofReads: 2 }]);
  await chain.mine([]);
  const cold = await qualifyExistingRecovery(restarted, rec, caps);
  const session = await RecoverySession.create(chain.gamma, unhex(cold.burned!),
    new RecoveryAuthority(restarted.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, cold.recovery!.runCuts[0], restarted.trust);
  const ordinaryTx = decodeSignedTx(unhex(pending.raw)).request;
  const combined = ordinaryTx.gas * ordinaryTx.maxFeePerGas +
    (1_221_000n + 16n * BigInt(packet.calldata.length)) * caps.maxFeePerGas;
  await assert.rejects(recoverStep(restarted, cold, { ...caps, feeBudget: combined - 1n }), { rule: 'CapacityPreflight' });
  assert.equal(sends, 1);
  // The balance already reflects the mined failure. Only the next attempt needs funds here.
  chain.balances.set(hx(restarted.signer.address).slice(2), ordinaryTx.gas * ordinaryTx.maxFeePerGas);
  assert.equal((await resumePayout(restarted, cold, caps, true)).state, 'paid');
  assert.equal(sends, 2);
});

test('ordinary restart refuses an unrelated certified failure hash in the send journal', async (t) => {
  const { w, chain, cfg, rpc, open } = await setup(t, true);
  const marker = key('unrelated certified failure').slice(0, 20);
  chain.coldCall = async (_vault, to, data) => {
    if (eq(to, marker) || (eq(to, cfg.vault) && eq(data.subarray(0, 4), SELECTOR.redeem))) {
      throw new Nb2Error('PayoutFailed');
    }
    return undefined;
  };
  const unrelated = await signTx(w.signer, { chainId: cfg.chainId, nonce: await w.bridge.evm.nonce(w.signer.address),
    maxFeePerGas: 15n, maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: marker, value: 0n, data: new Uint8Array() });
  await w.bridge.evm.sendRaw(unrelated.raw);
  const failed = (await w.bridge.evm.receipt(unrelated.hash))!;
  await w.bridge.evm.verifyFailedReceipt(unrelated.hash, cfg, w.trust, failed);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  let sends = 0;
  const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_estimateGas') return '0x1d4c0' as T;
    if (method === 'eth_sendRawTransaction') {
      sends++;
      const raw = unhex(params[0] as string);
      await chain.mine([raw]);
      return hx(decodeSignedTx(raw).hash) as T;
    }
    return rpc.call<T>(method, params);
  } };
  const first = await open('holder', transport);
  assert.equal((await resumePayout(first, rec, caps)).state, 'pending');
  const path = `${first.bridge.journal.prefix}return/${rec.returnId.slice(2)}`;
  const original = (await first.bridge.journal.store.get(path))!;
  const unrelatedFailure = JSON.parse(original);
  unrelatedFailure.sends[0].hash = hx(unrelated.hash);
  assert.ok(await first.bridge.journal.store.putIf(path, original, JSON.stringify(unrelatedFailure)));
  const restarted = await open('holder', transport);
  await assert.rejects(resumePayout(restarted, rec, caps), /hash does not match its signed transaction/);
  assert.equal(sends, 1);
});

test('restore qualifies and keeps the same checkpoint that will execute across both orderings', async (t) => {
  const { w, dir, manifest, open, rpc, chain, deployment } = await setup(t);
  const original = join(dir, 'original-return.json');
  await burn(w, 'coin', undefined, undefined, caps, original);
  const rec = await w.returnRecord('coin');
  const old = await open('older-local');
  const oldRec = await restoreReturn(old, original);
  chain.fund(old.signer.address, 10n ** 18n);
  const localFile = (wallet: Wallet) => join(wallet.dir, `recovery-${rec.returnId.slice(2)}.json`);
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, w.trust);
  let refuseProgress = true;
  chain.coldCall = async (_vault, to) => {
    if (!eq(to, deployment.recovery)) return undefined;
    if (refuseProgress) throw new Nb2Error('PayoutFailed');
    return [{ address: deployment.recovery, topics: packet.event.topics, data: packet.event.data }];
  };
  assert.equal((await recoverStep(old, oldRec, caps)).state, 'retry');
  const oldAttempts = JSON.parse(readFileSync(localFile(old), 'utf8')).attempts;
  assert.equal(oldAttempts.length, 1);

  const withPending = await open('pending-local');
  const pendingRec = await restoreReturn(withPending, original);
  chain.fund(withPending.signer.address, 10n ** 18n);
  chain.autoMine = false;
  assert.equal((await recoverStep(withPending, pendingRec, caps)).state, 'pending');
  const pending = readFileSync(localFile(withPending), 'utf8');
  chain.dropPool();
  chain.autoMine = true;
  refuseProgress = false;
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  const portable = join(dir, 'certified-complete.json');
  await publishReturnBackup(w, rec, portable);
  await restoreReturn(withPending, original);
  assert.equal(readFileSync(localFile(withPending), 'utf8'), pending, 'a signing backup keeps the pending packet at its exact predecessor');

  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = release.recovery.ranges.filter((r: { max: { entry: string } }) => r.max.entry !== 'run');
  writeFileSync(manifest, JSON.stringify(release));
  // The local send receives certification while the relayer is down and still records it as pending.
  const raw = JSON.parse(pending).pending.raw;
  cpSync(withPending.dir, join(dir, 'pruned-local'), { recursive: true });
  await chain.mine([unhex(raw)]);
  await chain.mine([]);
  const receipt = (await w.bridge.evm.receipt(decodeSignedTx(unhex(raw)).hash))!;
  const prunedReader: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> =>
    method === 'eth_getBlockByHash' && params[0] === receipt.blockHash ? Promise.resolve(null as T) : rpc.call<T>(method, params) };
  const pruned = await open('pruned-local', prunedReader, { seed: key('pending-local') });
  await assert.rejects(restoreReturn(pruned, original), { rule: 'EvidencePruned' });
  assert.equal(readFileSync(localFile(pruned), 'utf8'), pending);
  const staleHint = join(dir, 'complete-stale-hint.json');
  const copy = JSON.parse(readFileSync(portable, 'utf8'));
  copy.complete.location.txHash = hx(key('unrelated transaction hint'));
  writeFileSync(staleHint, JSON.stringify(copy));
  await restoreReturn(pruned, staleHint);
  const fromPortable = JSON.parse(readFileSync(localFile(pruned), 'utf8'));
  assert.equal(fromPortable.pending, undefined);
  assert.ok(fromPortable.complete);
  assert.equal(fromPortable.cuts.length, 0);
  assert.deepEqual(fromPortable.superseded, [raw]);
  chain.fund(pruned.signer.address, 10n ** 18n);
  chain.autoMine = false;
  assert.equal((await recoverStep(pruned, (await pruned.bridge.journal.ret(rec.returnId))!, caps)).state, 'pending');
  assert.equal(JSON.parse(readFileSync(localFile(pruned), 'utf8')).pending.cut.kind, 'settle');
  chain.dropPool();
  chain.autoMine = true;

  const restartedPending = await open('pending-local', rpc);
  await restoreReturn(restartedPending, original);
  const reconciled = readFileSync(localFile(restartedPending), 'utf8');
  assert.equal(JSON.parse(reconciled).cuts.length, 1);
  assert.equal(JSON.parse(reconciled).pending, undefined);
  assert.deepEqual(JSON.parse(reconciled).attempts, [raw]);
  await restoreReturn(restartedPending, original);
  assert.equal(readFileSync(localFile(restartedPending), 'utf8'), reconciled);

  const ahead = await open('holder', rpc);
  const newest = readFileSync(localFile(ahead), 'utf8');
  await restoreReturn(ahead, original);
  assert.equal(readFileSync(localFile(ahead), 'utf8'), newest, 'the old file cannot roll back certified Complete');

  const behind = await open('older-local', rpc);
  const imported = await restoreReturn(behind, portable);
  const saved = readFileSync(localFile(behind), 'utf8');
  assert.ok(JSON.parse(saved).complete, 'the portable Complete becomes the execution checkpoint');
  assert.deepEqual(JSON.parse(saved).attempts, oldAttempts);
  await restoreReturn(behind, portable);
  assert.equal(readFileSync(localFile(behind), 'utf8'), saved, 'repeating the same import is a no-op');
  chain.autoMine = false;
  assert.equal((await recoverStep(behind, imported, caps)).state, 'pending');
  assert.equal(JSON.parse(readFileSync(localFile(behind), 'utf8')).pending.cut.kind, 'settle');
});

test('portable Complete restart checks archived history before rebroadcasting the lower nonce', async (t) => {
  const { w, dir, open, chain, deployment, manifest } = await setup(t);
  const original = join(dir, 'before-run.json');
  await burn(w, 'coin', undefined, undefined, caps, original);
  const rec = await w.returnRecord('coin');
  const relay = await open('unmined-run');
  const relayed = await restoreReturn(relay, original);
  chain.fund(relay.signer.address, 10n ** 18n);
  const session = await RecoverySession.create(chain.gamma, evidenceOf(unhex(rec.burned!)), new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: complete.event.topics, data: complete.event.data }] : undefined;
  chain.autoMine = false;
  assert.equal((await recoverStep(relay, relayed, caps)).state, 'pending');
  const journal = join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`);
  const raw = JSON.parse(readFileSync(journal, 'utf8')).pending.raw;
  chain.dropPool();
  chain.autoMine = true;
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  const portable = join(dir, 'external-complete.json');
  await publishReturnBackup(w, rec, portable);
  await restoreReturn(relay, portable);
  const saved = JSON.parse(readFileSync(journal, 'utf8'));
  assert.ok(saved.complete);
  assert.deepEqual(saved.superseded, [raw]);
  await sealTestSegments(chain, await open('restart-seal-producer'), 1);
  chain.faults.hideSegments.add(0n);
  const installed = readFileSync(manifest, 'utf8');
  const stale = JSON.parse(installed);
  stale.recovery.address = hx(new Uint8Array(20).fill(0x61));
  writeFileSync(manifest, JSON.stringify(stale));
  const staleWallet = await open('unmined-run');
  const staleSend = t.mock.method(staleWallet.bridge.evm, 'sendRaw');
  const staleSimulation = t.mock.method(staleWallet.bridge.evm, 'checkReturnImport');
  await assert.rejects(recoverStep(staleWallet, relayed, caps), { reason: 'BadDeployment' });
  assert.equal(staleSimulation.mock.callCount(), 0);
  assert.equal(staleSend.mock.callCount(), 0);
  assert.deepEqual(JSON.parse(readFileSync(journal, 'utf8')).superseded, [raw]);
  writeFileSync(manifest, installed);
  const restarted = await open('unmined-run');
  const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
  const originalTx = decodeSignedTx(unhex(raw));
  const unknown = await signTx(restarted.signer, { ...originalTx.request, data: unhex(selector('unrecognized(bytes)')) });
  writeFileSync(journal, JSON.stringify({ ...saved, superseded: [hx(unknown.raw)],
    signerEpochs: { [hx(unknown.hash)]: saved.signerEpochs[hx(originalTx.hash)] } }));
  await assert.rejects(recoverStep(restarted, relayed, caps), /saved recovery packet does not call the installed recovery graph/);
  assert.equal(send.mock.callCount(), 0);
  writeFileSync(journal, JSON.stringify(saved));
  const payerBefore = chain.balanceOf(restarted.signer.address);
  await assert.rejects(recoverStep(restarted, relayed, caps), /no SegmentSealed log of segment 0/);
  assert.equal(send.mock.callCount(), 0);
  assert.equal(chain.balanceOf(restarted.signer.address), payerBefore);
  assert.deepEqual(JSON.parse(readFileSync(journal, 'utf8')).superseded, [raw]);
  chain.faults.hideSegments.clear();
  chain.autoMine = false;
  const receipt = t.mock.method(restarted.bridge.evm, 'receipt');
  send.mock.mockImplementationOnce(async () => { throw new RpcError(429, 0, 'rate limit'); });
  assert.deepEqual(await recoverStep(restarted, relayed, caps), { state: 'pending', txHash: originalTx.hash });
  assert.equal(send.mock.callCount(), 1);
  assert.ok(receipt.mock.calls.some(({ arguments: [hash] }) => eq(hash, originalTx.hash)));
  assert.deepEqual(send.mock.calls[0].arguments[0], unhex(raw), 'replay preserves the exact transaction and nonce');
  assert.deepEqual(JSON.parse(readFileSync(journal, 'utf8')), saved);

  const reopened = await open('unmined-run');
  t.mock.method(reopened.signer, 'signTransaction', async () => assert.fail('must reuse the saved lower nonce'));
  const offered = t.mock.method(reopened.bridge.evm, 'sendRaw');
  assert.deepEqual(await recoverStep(reopened, relayed, caps), { state: 'pending', txHash: originalTx.hash });
  assert.equal(offered.mock.callCount(), 1);
  assert.deepEqual(offered.mock.calls[0].arguments[0], unhex(raw));
});

test('restore reconciles certified Paid before qualifying future packets', async (t) => {
  const { w, dir, manifest, open, rpc } = await setup(t);
  const original = join(dir, 'paid-from-signing-backup.json');
  await burn(w, 'coin', undefined, undefined, caps, original);
  const rec = await w.returnRecord('coin');
  const relayer = await open('paid-relayer');
  await restoreReturn(relayer, original);
  const signed = await open('signed-relayer');
  const pending = JSON.parse(readFileSync(original, 'utf8')).pending;
  assert.equal((await signed.bridge.importPendingReturn(pending)).status, 'burn-requested');
  const certified = join(dir, 'paid-from-certified-backup.json');
  await publishReturnBackup(w, rec, certified);

  const paid = await resumePayout(w, rec, caps, true);
  assert.equal(paid.state, 'paid');
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = [];
  release.recovery.backlog.qualifiedForMs = '1';
  writeFileSync(manifest, JSON.stringify(release));

  const offline = { certify: async () => { throw new Error('certifier offline after payout'); } };
  for (const [name, backup] of [
    ['signed-relayer', original], ['paid-relayer', original], ['fresh-paid', certified], ['fresh-signing-time', original],
  ]) {
    const device = await open(name, undefined, { aggregator: offline });
    const reconciled = await restoreReturn(device, backup, caps);
    assert.equal(reconciled.status, 'paid', name);
    assert.equal(reconciled.paid!.txHash, hx(paid.txHash!), name);
    assert.ok(reconciled.paid!.receipt, name);
    assert.equal((await resumePayout(device, reconciled, caps)).state, 'paid', name);
  }
  const noSearch: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_getLogs') throw new Error('archive disabled after payout');
    return rpc.call<T>(method, params);
  } };
  const reopened = await open('paid-relayer', noSearch);
  const reconciled = await restoreReturn(reopened, original);
  assert.equal((await resumePayout(reopened, reconciled, caps)).state, 'paid');
});

test('an ordinary relayer adopts a later portable Complete and keeps its own fee reservations', async (t) => {
  const { w, chain, deployment, cfg, dir, open, rpc } = await setup(t, true);
  const original = join(dir, 'ordinary-signing.json');
  await burn(w, 'coin', undefined, undefined, caps, original);
  const rec = await w.returnRecord('coin');
  assert.equal(rec.recovery, undefined);
  const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_estimateGas') return '0x1d4c0' as T;
    if (method === 'eth_sendRawTransaction') {
      const raw = unhex(params[0] as string);
      await chain.mine([raw]);
      return hx(decodeSignedTx(raw).hash) as T;
    }
    return rpc.call<T>(method, params);
  } };
  const relay = await open('ordinary-relayer', transport);
  chain.fund(relay.signer.address, 10n ** 18n);
  const ordinary = await restoreReturn(relay, original);
  ordinary.erc20PayerState = 1;
  await relay.bridge.journal.putReturn(ordinary);
  await relay.bridge.journal.registerPayerChain(cfg.chainId);
  await relay.bridge.journal.preparePayerSigning(ordinary, cfg.chainId, relay.signer.address);
  chain.coldCall = async (_vault, to, data) => {
    if (eq(to, cfg.vault) && eq(data.subarray(0, 4), SELECTOR.redeem)) throw new Nb2Error('PayoutFailed');
    return undefined;
  };
  assert.equal((await resumePayout(relay, ordinary, caps)).state, 'pending');
  await chain.mine([]);
  const sends = (await relay.bridge.journal.ret(rec.returnId))!.sends;
  assert.equal(sends.length, 1);
  await relay.bridge.journal.retainPayerSend(ordinary, unhex(sends[0].raw));

  const cold = await qualifyExistingRecovery(w, rec, caps);
  const session = await RecoverySession.create(chain.gamma, unhex(cold.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: deployment.recovery, topics: packet.event.topics, data: packet.event.data }] : undefined;
  const complete = await recoverStep(w, cold, caps);
  assert.equal(complete.state, 'checkpoint');
  const portable = join(dir, 'ordinary-later-complete.json');
  await publishReturnBackup(w, cold, portable);

  const restarted = await open('ordinary-relayer', rpc);
  const file = join(restarted.dir, `recovery-${rec.returnId.slice(2)}.json`);
  const savedDurable = io.durable;
  try {
    io.durable = (path) => { if (path === file) throw new Error('power lost after staging portable Complete'); };
    await assert.rejects(restoreReturn(restarted, portable), /power lost/);
  } finally { io.durable = savedDurable; }
  assert.equal((await restarted.bridge.journal.ret(rec.returnId))!.recovery, undefined);
  const reopened = await open('ordinary-relayer', rpc);
  const adopted = await restoreReturn(reopened, portable);
  assert.equal(adopted.recovery, undefined, 'a restore without policy retains only certified evidence');
  assert.deepEqual(adopted.sends.map(({ raw }) => raw), sends.map(({ raw }) => raw));
  const journal = JSON.parse(readFileSync(file, 'utf8'));
  assert.ok(journal.complete);
  assert.equal(journal.cuts.length, 0);
  assert.equal(journal.attempts, undefined, 'the holder’s cold fees are outside the relayer’s ledger');
  const proof = unhex(journal.complete.location.proof);
  const settlement = await session.gaps('redeemRecovered', reopened.trust, proof, { seq: 1n }, []);
  const { request } = decodeSignedTx(unhex(sends[0].raw));
  const cost = request.gas * request.maxFeePerGas + (1_721_000n + 16n * BigInt(settlement.calldata.length)) * caps.maxFeePerGas;
  assert.deepEqual((await restoreReturn(reopened, portable)).sends, adopted.sends);
  const localPlan = await qualifyExistingRecovery(reopened, adopted, caps);
  assert.equal(localPlan.recovery, undefined);
  // An imported Complete can only use funds left after the payer's outstanding ERC20 return.
  const journalStore = reopened.bridge.journal;
  reopened.bridge.cfg.erc20 = { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins };
  const pledged = { ...localPlan, returnId: hx(key('pledged payer balance')), status: 'burned' as const,
    payer: hx(reopened.signer.address), burnRequest: undefined, executionPayer: undefined, sends: [], recovery: { ...cold.recovery!, totalFee: String(cost) } };
  await journalStore.putReturn(pledged);
  await checkLocalRecoverySends(reopened);

  await reopened.bridge.checkErc20Payer(pledged, reopened.signer.address, true);
  chain.fund(reopened.signer.address, cost - chain.balanceOf(reopened.signer.address));
  await assert.rejects(recoverStep(reopened, localPlan, caps), /payer already has an outstanding ERC20 return/);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pending, undefined);
  await journalStore.retForUpdate(pledged.returnId);
  await journalStore.putReturn({ ...pledged, status: 'paid', paid: { txHash: hx(key('pledged return paid')), blockNumber: '1' } });
  reopened.bridge.cfg.erc20 = undefined;
  chain.fund(reopened.signer.address, 10n ** 18n);
  await assert.rejects(recoverStep(reopened, localPlan, { ...caps, feeBudget: cost - 1n }), { rule: 'CapacityPreflight' });
  chain.autoMine = false;
  assert.equal((await recoverStep(reopened, localPlan, { ...caps, feeBudget: cost })).state, 'pending');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pending.cut.kind, 'settle');
});

test('holder burn resume repairs a missing token-index return ID without another signature', async (t) => {
  const { w, open, dir } = await setup(t);
  const offline = { certify: async () => { throw new Error('certifier paused before submission'); } };
  const interrupted = await open('holder', undefined, { aggregator: offline });
  await assert.rejects(burn(interrupted, 'coin', undefined, undefined, caps), /certifier paused/);
  const signed = await interrupted.returnRecord('coin');
  assert.equal(signed.status, 'burn-requested');
  interrupted.update('coin', { returnId: undefined });
  const reopened = await open('holder');
  assert.equal(reopened.entry('coin').returnId, undefined);
  const owner = reopened.owner(0);
  reopened.owner = () => ({ ...owner, signUnlock: async () => { throw new Error('second signature'); } });
  assert.equal((await burn(reopened, 'coin', undefined, undefined, caps)).plan, null);
  assert.equal(reopened.entry('coin').returnId, signed.returnId);
  const certified = await reopened.returnRecord('coin');
  assert.equal(certified.burnRequest, signed.burnRequest);
  assert.equal(certified.status, 'burned');
  reopened.update('coin', { returnId: undefined });
  const certifiedOnly = await open('holder', undefined, { aggregator: offline });
  assert.equal((await burn(certifiedOnly, 'coin', undefined, undefined, caps)).plan, null);
  assert.equal(certifiedOnly.entry('coin').returnId, signed.returnId);
  assert.ok(existsSync(join(dir, 'holder', 'tokens.json')));
});


test('a holder reopens its burn after learning Paid before certification', async (t) => {
  const { chain, dir, open, aggregator } = await setup(t, true);
  const signed = join(dir, 'holder-signing-time.json');
  const offline = { certify: async () => { throw new Error('certifier offline'); } };
  const holder = await open('holder', undefined, { aggregator: offline });
  await assert.rejects(burn(holder, 'coin', undefined, undefined, caps, signed), /certifier offline/);
  const pending = await holder.returnRecord('coin');
  assert.equal(pending.status, 'burn-requested');
  for (const name of ['terminal-first', 'exact-request']) cpSync(holder.dir, join(dir, name), { recursive: true });

  const relayer = await open('receipt-relayer');
  const certified = await restoreReturn(relayer, signed);
  const terminal = join(dir, 'relayer-certified.json');
  await publishReturnBackup(relayer, certified, terminal);
  const payer = await open('receipt-payer');
  chain.fund(payer.signer.address, 10n ** 18n);
  await restoreReturn(payer, terminal);
  const payout = await resumePayout(payer, certified, caps, true);
  assert.equal(payout.state, 'paid');

  const paid = await restoreReturn(holder, signed);
  assert.equal(paid.status, 'paid');
  assert.equal(paid.burned, undefined);
  assert.equal((await resumePayout(holder, paid, caps)).state, 'paid');
  await assert.rejects(burn(holder, 'coin'), /certifier offline/);
  assert.deepEqual(await holder.returnRecord('coin'), paid);
  const attached = await restoreReturn(holder, terminal);
  assert.equal(attached.burned, certified.burned);
  assert.deepEqual(attached.paid, paid.paid);
  assert.deepEqual(await restoreReturn(holder, terminal), attached);

  const terminalFirst = await open('terminal-first', undefined, { aggregator: offline, seed: key('holder') });
  const both = await restoreReturn(terminalFirst, terminal);
  assert.equal(both.status, 'paid');
  assert.equal(both.burned, certified.burned);
  for (const device of [holder, terminalFirst]) {
    const reopened = await burn(device, 'coin');
    assert.equal(hx(reopened.burned), certified.burned);
    assert.equal(device.entry('coin').note, 'paid');
  }

  const requestOnly = await open('exact-request', undefined, { seed: key('holder') });
  await restoreReturn(requestOnly, signed);
  const before = aggregator.calls;
  assert.equal(hx((await burn(requestOnly, 'coin')).burned), certified.burned);
  const recovered = await requestOnly.returnRecord('coin');
  assert.equal(recovered.burnRequest, pending.burnRequest);
  assert.equal(recovered.status, 'paid');
  assert.deepEqual(recovered.paid, paid.paid);
  await burn(requestOnly, 'coin');
  assert.equal(aggregator.calls, before + 1);
});

test('wallet-backup reconciliation matrix, in both holder and relayer orderings', { timeout: 420_000 }, async (t) => {
  for (const order of ['holder to relayer', 'relayer to holder'] as const) {
    await t.test(order, async (t) => {
      const { chain, cfg, deployment, dir, manifest, open, rpc, rpcOn } = await setup(t);
      const release = JSON.parse(readFileSync(manifest, 'utf8'));
      release.recovery.ranges = release.recovery.ranges.filter(({ max }: { max: { operations: number; gaps: number } }) =>
        max.operations <= 1 && max.gaps <= 1);
      writeFileSync(manifest, JSON.stringify(release));
      const offline = { certify: async () => { throw new Error('certifier offline'); } };
      const holder = await open('holder', rpc, { aggregator: offline });
      const plan = await planReturn(holder, 'coin', undefined, undefined, caps);
      assert.deepEqual(plan.record.recovery!.runCuts, [1, 1]);
      assert.equal(plan.record.recovery!.advanceGaps, 1);
      const id = hx(plan.returnId);
      const recoveryName = `recovery-${id.slice(2)}.json`;
      const journal = (w: Wallet) => {
        const file = join(w.dir, recoveryName);
        return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : undefined;
      };
      const backup = (name: string) => join(dir, `matrix-${name}.json`);
      const snapshot = (name: string, w: Wallet) => cpSync(w.dir, join(dir, `snapshot-${name}`), { recursive: true });
      snapshot('planned', holder);
      await assert.rejects(burn(holder, 'coin', undefined, undefined, caps, backup('signed')), /certifier offline/);
      snapshot('signed', holder);

      const holderFirst = order === 'holder to relayer';
      const producer = await open(holderFirst ? 'holder' : 'matrix-relayer');
      chain.fund(producer.signer.address, 10n ** 18n);
      if (holderFirst) await burn(producer, 'coin');
      else await restoreReturn(producer, backup('signed'), caps);
      const rec = (await producer.bridge.journal.ret(id))!;
      await publishReturnBackup(producer, rec, backup('terminal'));
      snapshot('terminal', producer);

      // Interrupt an ordinary send after its signed bytes are durable.
      const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_sendRawTransaction') throw new Error('interrupted before broadcast');
        return rpc.call<T>(method, params);
      } };
      const ordinary = await open('matrix-ordinary', interrupted);
      chain.fund(ordinary.signer.address, 10n ** 18n);
      await restoreReturn(ordinary, backup('terminal'));
      await assert.rejects(resumePayout(ordinary, rec, caps, true), /interrupted before broadcast/);
      assert.equal((await ordinary.bridge.journal.ret(id))!.status, 'submitted');
      snapshot('submitted', ordinary);

      const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
        new RecoveryAuthority(producer.trust, async () => undefined), TEST_PARAMS, deployment);
      const pruned = new Set<string>();
      const checkpoint = async (name: string, packet: Awaited<ReturnType<RecoverySession['run'] | RecoverySession['gaps']>>) => {
        const event = packet.event!;
        assert.equal(event.kind, name);
        chain.coldCall = async (_vault, to, data) => {
          if (!eq(to, deployment.recovery)) return undefined;
          assert.deepEqual(data, packet.calldata);
          return [{ address: deployment.recovery, topics: event.topics, data: event.data }];
        };
        chain.autoMine = false;
        assert.equal((await recoverStep(producer, rec, caps)).state, 'pending');
        snapshot(`pending-${name}`, producer);
        const pending = journal(producer).pending;
        chain.dropPool();
        await chain.mine([unhex(pending.raw)]);
        await chain.mine([]);
        chain.autoMine = true;
        assert.equal((await recoverStep(producer, rec, caps)).state, 'checkpoint');
        const certified = journal(producer).cuts.at(-1);
        pruned.add(certified.location.blockHash);
        await publishReturnBackup(producer, rec, backup(name));
        snapshot(name, producer);
        return { seq: BigInt(certified.seq), receipt: unhex(certified.location.proof) };
      };
      const progress = await checkpoint('progress', await session.run(0, 1, producer.trust));
      const complete = await checkpoint('complete', await session.run(1, 1, producer.trust, progress));

      // Create one genuine certified vault segment after the burn's signed start.
      await planDeposit(producer, 'background', cfg.K);
      await sendDeposit(producer, 'background');
      const marker = key('matrix segment producer').slice(0, 20);
      chain.coldCall = async (vault, to) => {
        if (!eq(to, marker)) return undefined;
        for (let i = 0n; i < cfg.K; i++) {
          const eta = key(`matrix background-${i}`);
          vault.redeem(eta, 0n, new Uint8Array(), { ret: verdictAbi({
            domain: chain.domain, eta, minSegment: 0n, asset: cfg.asset, recipient: marker, amount: 1n,
          }) });
        }
        return [];
      };
      const markerTx = await signTx(producer.signer, { chainId: cfg.chainId, nonce: await producer.bridge.evm.nonce(producer.signer.address),
        maxFeePerGas: 15n, maxPriorityFeePerGas: 1n, gas: 2_000_000n, to: marker, value: 0n, data: new Uint8Array() });
      await producer.bridge.evm.sendRaw(markerTx.raw);
      const logs = await producer.bridge.evm.segmentLogs(cfg.vault, BigInt(rec.fromBlock), 0n, 1n);
      assert.equal(logs.length, 1);
      const seal = await producer.bridge.evm.receiptProof(markerTx.hash, cfg.vault, logs[0].topics[0], true, logs[0]);
      const gaps = await session.certifiedGaps(producer.trust, 0n, unhex(rec.startHead), [seal.encoded]);
      const advance = await session.gaps('advanceGaps', producer.trust, complete.receipt, { seq: complete.seq }, gaps, unhex(rec.startHead));
      const gap = await checkpoint('gap', advance);
      chain.autoMine = false;
      assert.equal((await recoverStep(producer, rec, caps)).state, 'pending');
      snapshot('pending-settle', producer);
      const settling = journal(producer).pending;
      chain.dropPool();
      chain.autoMine = true;

      const prunedReader = (transport: JsonRpc): JsonRpc => ({ call: <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_getBlockByHash' && pruned.has(String(params[0]))) return Promise.resolve(null as T);
        if (method === 'eth_sendRawTransaction') throw new Error('import must never broadcast an EVM transaction');
        return transport.call<T>(method, params);
      } });
      const evidence = ['none', 'signed', 'terminal', 'progress', 'complete'] as const;
      // Each cell is the local cut count. An imported Complete lives separately.
      const unpaid = {
        absent:             [0, 0, 0, 'blocked', 0],
        planned:            [0, 0, 0, 'blocked', 0],
        signed:             [0, 0, 0, 'blocked', 0],
        terminal:           [0, 0, 0, 0, 0],
        submitted:          [0, 0, 0, 0, 'blocked'],
        progress:           [1, 1, 1, 1, 0],
        complete:           [2, 2, 2, 2, 2],
        gap:                [3, 3, 3, 3, 3],
        'pending-progress': [0, 'pruned', 'pruned', 'pruned', 0],
        'pending-complete': [1, 'pruned', 'pruned', 'pruned', 0],
        'pending-gap':      [2, 'pruned', 'pruned', 'pruned', 2],
        'pending-settle':   [3, 3, 3, 3, 3],
      } as const;
      const rows = Object.keys(unpaid) as (keyof typeof unpaid)[];
      const localStatus: Partial<Record<keyof typeof unpaid, ReturnRecord['status']>> = {
        planned: 'planned', signed: 'burn-requested', submitted: 'submitted',
      };
      const clone = async (row: string, name: string, service?: Aggregator, transport = rpc) => {
        const from = join(dir, `snapshot-${row}`);
        if (existsSync(from)) cpSync(from, join(dir, name), { recursive: true });
        return open(name, prunedReader(transport), { aggregator: service, seed: key(holderFirst ? 'matrix-relayer' : 'holder') });
      };

      const bad = JSON.parse(readFileSync(backup('signed'), 'utf8'));
      bad.pending.amount = '20';
      writeFileSync(backup('conflict'), JSON.stringify(bad));
      const refuseConflict = async (device: Wallet, label: string) => {
        const before = await device.bridge.journal.ret(id);
        const local = journal(device);
        await assert.rejects(restoreReturn(device, backup('conflict')), { reason: 'BadInput' }, label);
        assert.deepEqual(await device.bridge.journal.ret(id), before, label);
        assert.deepEqual(journal(device), local, label);
      };
      for (const row of rows) {
        await refuseConflict(await clone(row, `conflict-${row}`, offline), row);
        for (const [i, proof] of evidence.entries()) {
          const label = `${row} × ${proof}`;
          const device = await clone(row, `unpaid-${row}-${proof}`, proof === 'signed' ? undefined : offline);
          const before = await device.bridge.journal.ret(id);
          const local = journal(device);
          const expected = unpaid[row][i];
          if (proof === 'none') {
            if (before) assert.notEqual((await reconcileReturn(device, before, caps, undefined, false)).result.state, 'paid', label);
            assert.equal(journal(device)?.cuts.length ?? 0, expected, label);
            assert.equal(before?.status, row === 'absent' ? undefined : localStatus[row] ?? 'burned', label);
          } else if (expected === 'blocked') {
            await assert.rejects(restoreReturn(device, backup(proof)), /active payer handoff is blocked|route blocked by ordinary/);
            assert.deepEqual(journal(device), local, label);
          } else if (expected === 'pruned') {
            await assert.rejects(restoreReturn(device, backup(proof)), { rule: 'EvidencePruned' }, label);
            assert.deepEqual(journal(device), local, label);
            assert.deepEqual(await device.bridge.journal.ret(id), before, label);
          } else {
            const restored = await restoreReturn(device, backup(proof));
            assert.equal(restored.status, row === 'submitted' ? 'submitted' : 'burned', label);
            assert.equal(restored.burnRequest, rec.burnRequest, label);
            assert.equal(journal(device)?.cuts.length ?? 0, expected, label);
            assert.deepEqual(restored.sends, before?.sends ?? [], label);
            assert.deepEqual(journal(device)?.attempts, local?.attempts, label);
            const imported = proof === 'complete' && ['absent', 'planned', 'signed', 'terminal', 'progress', 'pending-progress', 'pending-complete'].includes(row);
            assert.equal(Boolean(journal(device)?.complete), imported, label);
            assert.deepEqual(journal(device)?.superseded, local?.pending && imported ? [local.pending.raw] : undefined, label);
            assert.deepEqual(journal(device)?.pending, imported ? undefined : local?.pending, label);
            const confirmed = journal(device);
            assert.deepEqual(await restoreReturn(device, backup(proof)), restored, label);
            assert.deepEqual(journal(device), confirmed, label);
          }
        }
      }

      // Branch the simulator at the common certified history to exercise both Paid routes in each ordering.
      const recovered = chain.fork();
      const recoveredRpc = rpcOn(recovered);
      const recoveryPayer = await clone('pending-settle', 'recovered-payer', offline, recoveredRpc);
      const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), producer.trust, TEST_PARAMS);
      const settle = await session.gaps('redeemRecovered', producer.trust, gap.receipt,
        { seq: gap.seq, cursor: { next: advance.next, head: advance.head! } }, []);
      recovered.coldCall = async (vault, to, data) => {
        if (!eq(to, cfg.vault) || hx(data.subarray(0, 4)) !== selector('redeemRecovered(bytes)')) return undefined;
        assert.deepEqual(data, settle.calldata);
        const history = new Uint8Array(32 + gaps[0].length);
        history.set(unhex(rec.startHead));
        history.set(gaps[0], 32);
        vault.redeem(verdict.eta, verdict.minSegment, history, { ret: verdictAbi(verdict) });
        return [];
      };
      await recovered.mine([unhex(settling.raw)]);
      await recovered.mine([]);
      assert.equal((await recoverStep(recoveryPayer, rec, caps)).state, 'paid');
      chain.coldCall = undefined;
      cpSync(join(dir, 'snapshot-gap'), join(dir, 'ordinary-payer'), { recursive: true });
      const ordinaryPayer = await open('ordinary-payer', rpc, { seed: key(holderFirst ? 'holder' : 'matrix-relayer') });
      assert.equal((await resumePayout(ordinaryPayer, rec, caps, true)).state, 'paid');
      const payouts = [
        { route: 'ordinary', transport: rpc, payer: ordinaryPayer },
        { route: 'recovered', transport: recoveredRpc, payer: recoveryPayer },
      ];
      for (const { route, transport, payer } of payouts) {
        const paid = (await payer.bridge.journal.ret(id))!.paid;
        assert.ok(paid?.receipt);
        for (const proof of ['signed', 'terminal'] as const) {
          const name = `paid-${route}-${proof}`;
          const device = await clone('signed', name, offline, transport);
          await restoreReturn(device, backup(proof));
          await refuseConflict(device, name);
          snapshot(name, device);
        }
        for (const row of [...rows, `paid-${route}-signed`, `paid-${route}-terminal`]) {
          for (const proof of evidence) {
            const label = `${row} × ${route} Paid and ${proof}`;
            const device = await clone(row, `paid-${route}-${row}-${proof}`, offline, transport);
            const before = await device.bridge.journal.ret(id);
            const local = journal(device);
            if (proof === 'none' && !before?.burnRequest) {
              if (before) assert.equal((await reconcileReturn(device, before, caps)).result.state, 'not-paid', label);
              assert.deepEqual(await device.bridge.journal.ret(id), before, label);
              continue;
            }
            // A durable signed request binds a discovered Paid even when no portable file was supplied.
            if (proof === 'none') {
              assert.equal((await reconcileReturn(device, before!, caps)).result.state, 'paid', label);
            } else {
              await restoreReturn(device, backup(proof));
            }
            const restored = (await device.bridge.journal.ret(id))!;
            assert.equal(restored.status, 'paid', label);
            assert.deepEqual(restored.paid, paid, label);
            assert.equal(Boolean(restored.burned), Boolean(before?.burned) || !['none', 'signed'].includes(proof), label);
            assert.deepEqual(restored.sends, before?.sends ?? [], label);
            assert.deepEqual(journal(device)?.cuts, local?.cuts, label);
            if (local?.pending) {
              assert.equal(journal(device).pending, undefined, label);
              assert.equal(journal(device).settled.submitted.raw, local.pending.raw, label);
            }
          }
        }
      }
    });
  }
});

test('local Complete wins over peer Progress and peer Complete installs no unsigned suffix', async (t) => {
  const { w, chain, dir, open, rpc, deployment, manifest } = await setup(t);
  const signed = join(dir, 'original-signed.json');
  await burn(w, 'coin', undefined, undefined, caps, signed);
  const original = await w.returnRecord('coin');
  assert.deepEqual(original.recovery!.runCuts, [2]);
  const session = await RecoverySession.create(chain.gamma, unhex(original.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const whole = await session.run(0, 2, w.trust);
  const prefix = await session.run(0, 1, w.trust);
  const events = new Map([[hx(whole.calldata), whole.event], [hx(prefix.calldata), prefix.event]]);
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return undefined;
    const event = events.get(hx(data));
    assert.ok(event);
    return [{ address: to, topics: event.topics, data: event.data }];
  };
  const saved = (device: Wallet) => join(device.dir, `recovery-${original.returnId.slice(2)}.json`);
  const journal = (device: Wallet) => JSON.parse(readFileSync(saved(device), 'utf8'));
  chain.autoMine = false;
  assert.equal((await recoverStep(w, original, caps)).state, 'pending');
  const raw = journal(w).pending.raw;
  chain.dropPool();
  await chain.mine([unhex(raw)]);
  await chain.mine([]);
  chain.autoMine = true;

  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = release.recovery.ranges.filter(({ max }: { max: { operations: number } }) => max.operations <= 1);
  writeFileSync(manifest, JSON.stringify(release));
  const peer = await open('prefix-peer');
  chain.fund(peer.signer.address, 10n ** 18n);
  const split = await restoreReturn(peer, signed, caps);
  assert.deepEqual(split.recovery!.runCuts, [1, 1]);
  assert.equal((await recoverStep(peer, split, caps)).state, 'checkpoint');
  const replacement = await open('prefix-peer', rpc, { seed: key('replacement payer after certified Progress') });
  chain.fund(replacement.signer.address, 10n ** 18n);
  const heldProgress = readFileSync(saved(peer), 'utf8');
  const refusal = await resumePayout(replacement, split, caps);
  assert.equal(refusal.state, 'route-blocked');
  assert.deepEqual(refusal.payer, peer.signer.address);
  assert.equal(readFileSync(saved(peer), 'utf8'), heldProgress);
  const file = join(dir, 'peer-incomplete.json');
  await publishReturnBackup(peer, split, file);
  const incomplete = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(incomplete.handoff, 'active');
  assert.equal(incomplete.complete, undefined);
  assert.equal(incomplete.pending.recovery, undefined);
  const legacy = { ...incomplete, checkpoint: { ...journal(peer), attempts: undefined } };
  const fresh = await open('fresh-incomplete');
  await assert.rejects(importReturn(fresh, legacy, caps), /active payer handoff is blocked/);

  const local = await open('holder', rpc);
  const localRec = await importReturn(local, legacy, caps);
  assert.deepEqual(localRec.recovery!.runCuts, [2]);
  assert.equal(journal(local).cuts.length, 1);
  assert.equal(journal(local).cuts[0].state, undefined);
  assert.equal(journal(local).pending, undefined);
  assert.deepEqual(journal(local).attempts, [raw]);

  const first = journal(peer).cuts[0];
  const tail = await session.run(1, 1, peer.trust, { seq: 1n, receipt: unhex(first.location.proof) });
  events.set(hx(tail.calldata), tail.event);
  assert.equal((await recoverStep(peer, split, caps)).state, 'checkpoint');
  const terminal = join(dir, 'peer-complete.json');
  await publishReturnBackup(peer, split, terminal);
  const offered = JSON.parse(readFileSync(terminal, 'utf8'));
  assert.equal(offered.handoff, undefined);
  assert.equal(offered.pending.recovery, undefined);
  offered.pending.recovery = { ...split.recovery, runCuts: [16], advanceGaps: 1 };
  const stale = await open('complete-obsolete-plan');
  chain.fund(stale.signer.address, 10n ** 18n);
  const staged = await restoreReturn(stale, signed, caps);
  assert.ok(staged.recovery!.advanceGaps > 1);
  release.recovery.ranges = release.recovery.ranges.filter(({ max }: { max: { entry: string; gaps: number } }) =>
    max.entry === 'advanceGaps' && max.gaps === 1 || max.entry === 'redeemRecovered' && max.gaps === 0);
  writeFileSync(manifest, JSON.stringify(release));
  const recipient = await open('complete-recipient');
  const adopted = await importReturn(recipient, offered, caps);
  assert.equal(adopted.recovery, undefined, 'an unfunded recipient journals Complete before settlement qualification');
  assert.equal(journal(recipient).cuts.length, 0);
  assert.equal(journal(recipient).complete.seq, '2');
  const oldReceiver = await open('complete-obsolete-plan');
  assert.equal((await importReturn(oldReceiver, offered, caps)).recovery, undefined, 'the obsolete plan was removed');
  assert.equal((await restoreReturn(oldReceiver, signed, caps)).recovery, undefined, 'an older backup cannot restart the lineage');
  chain.fund(recipient.signer.address, 10n ** 18n);
  chain.autoMine = false;
  assert.equal((await resumePayout(recipient, adopted, caps)).state, 'pending');
  assert.equal(journal(recipient).pending.cut.kind, 'settle');
  chain.dropPool(); // Exercise the second receiver's independent quote without a visible competing settlement.
  assert.equal((await resumePayout(oldReceiver, staged, caps)).state, 'pending');
  assert.equal(journal(oldReceiver).pending.cut.kind, 'settle');
  chain.dropPool();
  chain.autoMine = true;
  const before = readFileSync(saved(local), 'utf8');
  await importReturn(local, offered, caps);
  assert.equal(readFileSync(saved(local), 'utf8'), before, 'local Complete also wins over an equivalent terminal');
});

test('Paid proof matrix closes every wallet entry point with a lagging log index', async (t) => {
  const { w, chain, cfg, dir, open, rpc, deployment, manifest } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const initial = join(dir, 'paid-proof-terminal.json');
  await publishReturnBackup(w, rec, initial);
  const id = rec.returnId;
  const file = (device: Wallet) => join(device.dir, `recovery-${id.slice(2)}.json`);
  const journal = (device: Wallet) => JSON.parse(readFileSync(file(device), 'utf8'));
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, 2, w.trust);
  const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
  chain.coldCall = async (vault, to) => {
    if (eq(to, deployment.recovery)) return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
    if (eq(to, cfg.vault)) {
      vault.redeem(verdict.eta, 0n, new Uint8Array(), { ret: verdictAbi(verdict) });
      return [];
    }
    return undefined;
  };
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  chain.autoMine = false;
  assert.equal((await recoverStep(w, rec, caps)).state, 'pending');
  const exact = journal(w).pending;
  const names = ['redeem', 'redeem-recover', 'resume', 'import', 'restore'];
  for (const name of names) cpSync(w.dir, join(dir, `entry-${name}`), { recursive: true });
  chain.dropPool();
  await chain.mine([unhex(exact.raw)]);
  await chain.mine([]);
  const lagging: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_getLogs') return Promise.resolve([] as T);
    if (method === 'eth_sendRawTransaction') throw new Error('Paid must close before signing or broadcasting');
    return rpc.call<T>(method, params);
  } };
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = [];
  writeFileSync(manifest, JSON.stringify(release));
  const offline = { certify: async () => { throw new Error('Paid must not require certification'); } };

  for (const name of names) {
    const device = await open(`entry-${name}`, lagging, { aggregator: offline, seed: key('holder') });
    switch (name) {
      case 'redeem': assert.equal((await redeem(device, 'coin', 0, 0, undefined, undefined, caps)).state, 'paid'); break;
      case 'redeem-recover': assert.equal((await resumePayout(device, rec, caps, false, true)).state, 'paid'); break;
      case 'resume': assert.equal((await resumePayout(device, rec, caps)).state, 'paid'); break;
      case 'import': assert.equal((await importReturn(device, JSON.parse(readFileSync(initial, 'utf8')), caps)).status, 'paid'); break;
      case 'restore': assert.equal((await restoreReturn(device, initial, caps)).status, 'paid'); break;
    }
    const paid = await device.returnRecord('coin');
    assert.equal(paid.paid!.txHash, exact.txHash, name);
    assert.ok(paid.paid!.receipt, name);
    assert.equal(journal(device).pending, undefined, name);
    assert.equal(journal(device).settled.submitted.raw, exact.raw, name);
    if (name === 'restore') {
      const portable = join(dir, 'portable-paid.json');
      await publishReturnBackup(device, paid, portable);
      const unavailable: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
        if (/eth_getLogs|eth_getTransactionReceipt|eth_getBlockByHash/.test(method)) throw new Error('no archive');
        return lagging.call<T>(method, params);
      } };
      const other = await open('offline-paid', unavailable, { aggregator: offline });
      assert.deepEqual((await restoreReturn(other, portable, caps)).paid, paid.paid);
      const wrong = JSON.parse(readFileSync(portable, 'utf8'));
      wrong.paid.receipt = JSON.parse(readFileSync(initial, 'utf8')).terminal;
      await assert.rejects(importReturn(await open('bad-portable-paid', unavailable), wrong, caps));
    }
  }
});

test('cold and ordinary sends stay pending on an incomplete failure proof, report needs-archive on a pruned answer, and recover with a complete reader', async (t) => {
  for (const route of ['cold', 'ordinary'] as const) {
    await t.test(route, async (t) => {
      const { w, chain, cfg, deployment, dir, open, rpc } = await setup(t, route === 'ordinary');
      await burn(w, 'coin', undefined, undefined, caps);
      const rec = await w.returnRecord('coin');
      const destination = route === 'cold' ? deployment.recovery : cfg.vault;
      chain.coldCall = async (_vault, to) => {
        if (eq(to, destination)) throw new Nb2Error('PayoutFailed');
        return undefined;
      };
      const sentRaws: string[] = [];
      const archive: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_estimateGas') return '0x1d4c0' as T;
        if (method === 'eth_sendRawTransaction') {
          const raw = unhex(params[0] as string);
          sentRaws.push(params[0] as string);
          await chain.mine([raw]);
          return hx(decodeSignedTx(raw).hash) as T;
        }
        return rpc.call<T>(method, params);
      } };
      const first = await open('holder', archive);
      const run = (device: Wallet) => route === 'cold' ? recoverStep(device, rec, caps) :
        reconcileReturn(device, rec, caps).then(({ result }) => result);
      const submitted = await resumePayout(first, rec, caps, route === 'ordinary');
      assert.equal(submitted.state, 'pending', route);
      const activeBackup = join(dir, 'active-return.json');
      await publishReturnBackup(first, await first.returnRecord('coin'), activeBackup);
      const exported = JSON.parse(readFileSync(activeBackup, 'utf8'));
      await chain.mine([]);
      cpSync(first.dir, join(dir, 'missing-raw'), { recursive: true });
      let rawReads = 0;
      const incomplete: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_getRawTransactionByBlockHashAndIndex') { rawReads++; return Promise.resolve('0x01' as T); }
        if (method === 'eth_sendRawTransaction') throw new Error('do not replace an unproved failure');
        return archive.call<T>(method, params);
      } };
      // a corrupt raw transaction is no pruned answer: the failure stays pending (no blind resend), however often it is read
      for (let i = 0; i < 4; i++) {
        const restart = await open('holder', incomplete);
        if (route === 'ordinary') {
          if (i === 1) await importReturn(restart, exported, caps);
          else await restoreReturn(restart, activeBackup, caps);
          assert.equal((await restart.returnRecord('coin')).sends.at(-1)!.failureProofReads, Math.min(i + 2, 3));
          assert.equal((await run(restart)).state, 'pending');
        } else {
          const outcome = await run(restart);
          assert.equal(outcome.state, 'pending');
        }
      }
      assert.ok(rawReads >= 3);
      const lagging: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> =>
        method === 'eth_getTransactionReceipt' ? Promise.resolve(null as T) : incomplete.call<T>(method, params) };
      assert.equal((await run(await open('holder', lagging))).state, 'pending', 'a reader that lost the failure metadata proves nothing');
      {
        // the failed receipt's block is rolled back (review P2-1): 20 blocks on, the send is gone and its nonce unused, so the identical
        // signed bytes are offered again; nothing new is signed
        const failedRaw = sentRaws.at(-1)!;
        const failed = decodeSignedTx(unhex(failedRaw));
        cpSync(first.dir, join(dir, 'rolled-back'), { recursive: true });
        const offered: string[] = [];
        const rolled: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
          if (method === 'eth_getTransactionReceipt' && params[0] === hx(failed.hash)) return null as T;
          if (method === 'eth_getTransactionCount' && params[1] === 'latest' && params[0] === hx(failed.from)) return `0x${failed.request.nonce.toString(16)}` as T;
          if (method === 'eth_call' && (params[0] as { data?: string }).data === hx(failed.request.data)) return '0x' as T;
          if (method === 'eth_sendRawTransaction') { offered.push(params[0] as string); return hx(HE(unhex(params[0] as string))) as T; }
          return incomplete.call<T>(method, params);
        } };
        const early = await open('rolled-back', rolled, { seed: key('holder') });
        assert.equal((await run(early)).state, 'pending');
        assert.deepEqual(offered, [], 'near the head nothing is offered again');
        for (let i = 0; i < 20; i++) await chain.mine([]);
        const late = await open('rolled-back', rolled, { seed: key('holder') });
        assert.equal((await run(late)).state, 'pending');
        assert.ok(offered.length >= 1 && offered.every((raw) => raw === failedRaw), 'only the identical signed bytes');
        if (route === 'ordinary') assert.equal((await late.returnRecord('coin')).sends.length, (await first.returnRecord('coin')).sends.length);
      }
      const missing: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> =>
        method === 'eth_getRawTransactionByBlockHashAndIndex' ? Promise.resolve(null as T) : incomplete.call<T>(method, params) };
      const pruned = await open('missing-raw', missing, { seed: key('holder') });
      const archived = await run(pruned);
      assert.equal(archived.state, 'needs-archive');
      assert.match(archived.state === 'needs-archive' ? archived.missing ?? '' : '', /raw transaction/);
      if (route === 'ordinary') await assert.rejects(restoreReturn(pruned, activeBackup, caps), /needs archive.*raw transaction/);
      const restored = await open('holder', archive);
      if (route === 'ordinary') assert.ok((await restoreReturn(restored, activeBackup, caps)).sends.at(-1)!.failed);
      else assert.equal((await run(restored)).state, 'retry');
      const failureExport = join(dir, 'verified-failure.json');
      await publishReturnBackup(restored, await restored.returnRecord('coin'), failureExport);
      const failed = JSON.parse(readFileSync(failureExport, 'utf8'));
      assert.equal(failed.handoff, 'active');
      assert.equal(failed.activePayer, hx(restored.signer.address));
      await assert.rejects(restoreReturn(await open('premature-handoff'), failureExport), /active payer handoff is blocked.*with payer 0x/);
      if (route === 'ordinary') {
        const last = (await restored.returnRecord('coin')).sends.at(-1)!;
        assert.equal(last.failed!.txHash, hx(decodeSignedTx(unhex(last.raw)).hash));
        assert.equal(last.failureProofReads, undefined);
        assert.equal((await run(await open('holder', missing))).state, 'not-paid', 'verified failure survives an archive downgrade');
      }
    });
  }
});

test('peer ordinary Paid crosses reader capabilities and preempts cold admission', async (t) => {
  const { createServer } = await import('node:http');
  const { w, chain, dir, open, rpc, manifest } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const ordinary = await w.returnRecord('coin');
  const backup = join(dir, 'paid-by-ordinary-peer.json');
  await publishReturnBackup(w, ordinary, backup);
  assert.equal(ordinary.recovery, undefined);
  const peer = await open('ordinary-peer');
  chain.fund(peer.signer.address, 10n ** 18n);
  const peerRec = await restoreReturn(peer, backup);
  const paid = await resumePayout(peer, peerRec, caps, true);
  assert.equal(paid.state, 'paid');
  const release = JSON.parse(readFileSync(manifest, 'utf8'));
  release.recovery.ranges = [];
  writeFileSync(manifest, JSON.stringify(release));

  let proofs = 0;
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString());
    try {
      const result = method === 'eth_getLogs' ? [] : await rpc.call(method, params);
      if (method === 'eth_getTransactionReceipt' && params[0] === hx(paid.txHash)) proofs++;
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    } catch (e) {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: String(e) } }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const archive = { ...caps, archives: [`http://127.0.0.1:${(server.address() as { port: number }).port}`] };
  const discoveryOnly: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_getTransactionReceipt') throw new Error('no receipt archive');
    if (method === 'eth_sendRawTransaction') throw new Error('certified peer payment takes priority');
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', discoveryOnly);
  // a reader that indexes the peer's Paid but serves no receipt proves nothing: pending, never escalated by a count of reads
  for (let i = 0; i < 4; i++) {
    const reopened = await open('holder', discoveryOnly);
    assert.deepEqual((await reconcileReturn(reopened, ordinary, caps, undefined, false)).result,
      { state: 'pending', txHash: paid.txHash });
  }
  const result = await resumePayout(holder, ordinary, archive, false, true);
  assert.equal(result.state, 'paid');
  assert.ok(proofs > 0, 'the reader with the proof need not index the event');
  const held = await holder.returnRecord('coin');
  assert.equal(held.recovery, undefined);
  assert.deepEqual(held.paid, (await peer.bridge.journal.ret(ordinary.returnId))!.paid);
});

async function partialProofReader(t: TestContext, read: (method: string, params: unknown[]) => Promise<unknown>) {
  const { createServer } = await import('node:http');
  let requests = 0;
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString());
    requests++;
    try {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: await read(method, params) }));
    } catch (error) {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: String(error) } }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  return { policy: { ...caps, archives: [`http://127.0.0.1:${(server.address() as { port: number }).port}`] }, requests: () => requests };
}

test('the wallet\'s own cold-route settle packet whose seen Paid block is replaced is offered again as the same bytes, never vanished', async (t) => {
  const { w, chain, cfg, deployment, open, rpc } = await setup(t, false);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, 2, w.trust);
  const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
  chain.coldCall = async (vault, to) => {
    if (eq(to, deployment.recovery)) return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
    if (!eq(to, cfg.vault)) return undefined;
    vault.redeem(verdict.eta, 0n, new Uint8Array(), { ret: verdictAbi(verdict) });
    return [];
  };
  assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
  let raw!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      raw = unhex(params[0] as string);
      throw new Error('offline after signing payout');
    }
    return rpc.call<T>(method, params);
  } };
  await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, false), /offline after signing payout/);
  const settle = decodeSignedTx(raw);
  await chain.mineUncertified(); // nothing pooled: the packet was never broadcast
  await chain.mine([raw]); // the settle packet pays, in a block not certified yet
  const state = { rollback: false, offered: [] as string[] };
  const rolled: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (!state.rollback) {
      if (method === 'eth_sendRawTransaction') throw new Error('nothing is sent before the rollback');
      return rpc.call<T>(method, params);
    }
    if (method === 'eth_getTransactionReceipt' && params[0] === hx(settle.hash)) return null as T;
    if (method === 'eth_getLogs') return (await rpc.call<{ transactionHash: string }[]>(method, params)).filter((l) => l.transactionHash !== hx(settle.hash)) as T;
    if (method === 'eth_getTransactionCount' && params[1] === 'latest' && params[0] === hx(settle.from)) return `0x${settle.request.nonce.toString(16)}` as T;
    if (method === 'eth_call' && (params[0] as { data?: string }).data === hx(settle.request.data)) return '0x' as T;
    if (method === 'eth_estimateGas') return '0x1d4c0' as T;
    if (method === 'eth_sendRawTransaction') { state.offered.push(params[0] as string); return hx(settle.hash) as T; }
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', rolled);
  assert.deepEqual(await resumePayout(holder, rec, caps, false), { state: 'pending', txHash: settle.hash });
  const seen = await holder.returnRecord('coin');
  assert.equal(seen.paidProof?.txHash, hx(settle.hash));
  assert.ok(seen.paidProof?.block, 'the block the packet paid in is remembered');
  state.rollback = true;
  for (let i = 0; i < 5; i++) await chain.mine([]);
  assert.equal((await resumePayout(await open('holder', rolled), rec, caps, false)).state, 'pending');
  assert.deepEqual(state.offered, [], 'near the head nothing is offered again');
  for (let i = 5; i < 20; i++) await chain.mine([]);
  const late = await resumePayout(await open('holder', rolled), rec, caps, false);
  assert.notEqual(late.state, 'vanished', 'the wallet\'s own packet is never another party\'s payment');
  assert.equal(late.state, 'pending');
  assert.ok(state.offered.length >= 1 && state.offered.every((sent) => sent === hx(raw)), 'only the identical settle bytes');
  assert.equal((await holder.returnRecord('coin')).paidProof, undefined);
  state.rollback = false; // it lands again (the original block is still the fake chain's)
  assert.equal((await resumePayout(await open('holder', rolled), rec, caps, false)).state, 'paid');
});

test('a mined Paid proof component is needs-archive only on the node\'s own answer, and works with split readers', async (t) => {
  for (const route of ['ordinary', 'recovery'] as const) {
    await t.test(route, async (t) => {
      const { w, chain, dir, cfg, deployment, open, rpc } = await setup(t, route === 'ordinary');
      await burn(w, 'coin', undefined, undefined, caps);
      const rec = await w.returnRecord('coin');
      if (route === 'recovery') {
        const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
          new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
        const complete = await session.run(0, 2, w.trust);
        const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
        chain.coldCall = async (vault, to) => {
          if (eq(to, deployment.recovery)) return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
          if (!eq(to, cfg.vault)) return undefined;
          vault.redeem(verdict.eta, 0n, new Uint8Array(), { ret: verdictAbi(verdict) });
          return [];
        };
        assert.equal((await recoverStep(w, rec, caps)).state, 'checkpoint');
      }
      const backup = join(dir, 'before-payout.json');
      await publishReturnBackup(w, rec, backup);
      let raw!: Uint8Array;
      const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
        if (method === 'eth_sendRawTransaction') {
          raw = unhex(params[0] as string);
          throw new Error('offline after signing payout');
        }
        return rpc.call<T>(method, params);
      } };
      await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, route === 'ordinary'), /offline after signing payout/);
      const tx = decodeSignedTx(raw).hash;
      await chain.mine([raw]);
      await chain.mine([]);
      const receipt = (await w.bridge.evm.receipt(tx))!;
      const childNumber = `0x${(BigInt(receipt.blockNumber) + 1n).toString(16)}`;
      const child = await rpc.call<{ hash: string }>('eth_getBlockByNumber', [childNumber, false]);
      // hard: a pruned answer (needs-archive at once); deep: a missing child or companion, pending until the head is
      // CERTIFICATION_DEPTH past it; neither: a missing receipt proves nothing (pending)
      const kinds = [
        { name: 'transaction receipt', method: 'eth_getTransactionReceipt', arg: hx(tx), hard: false, deep: false },
        { name: 'block header', method: 'eth_getBlockByHash', arg: receipt.blockHash, hard: true, deep: false },
        { name: 'child header', method: 'eth_getBlockByNumber', arg: childNumber, hard: false, deep: true },
        { name: 'seal companion', method: 'unicity_getSealCompanionV1', arg: child.hash, hard: false, deep: true },
        { name: 'block receipts', method: 'eth_getBlockReceipts', arg: receipt.blockHash, hard: true, deep: false },
      ];
      let settled = false;
      for (const kind of kinds) {
        await t.test(kind.name, async (t) => {
          const name = kind.method;
          cpSync(w.dir, join(dir, name), { recursive: true });
          const matches = (method: string, params: unknown[]) => method === kind.method && params[0] === kind.arg;
          const absent: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
            if (matches(method, params)) {
              if (kind.method === 'eth_getBlockReceipts') return Promise.reject(new RpcError(413, 0, 'answer too large'));
              if (kind.method === 'eth_getBlockByHash') return Promise.reject(new RpcError(200, -32000, 'unknown block'));
              return Promise.resolve(null as T);
            }
            if (method === 'eth_sendRawTransaction') throw new Error('must reconcile before sending');
            return rpc.call<T>(method, params);
          } };
          const reopened = () => open(name, absent, { seed: key('holder') });
          const strip = (r: unknown) => { const { missing: _m, ...rest } = r as { missing?: string }; return rest; };
          for (let i = 0; i < 4; i++) {
            const rejoined = await reopened();
            const expected = kind.hard || kind.deep && settled ? 'needs-archive' : 'pending';
            assert.deepEqual(strip(await resumePayout(rejoined, rec, caps, route === 'ordinary')), { state: expected, txHash: tx });
            assert.equal((await rejoined.returnRecord('coin')).paidProof?.reads, Math.min(i + 1, 3));
          }
          if (kind.deep && !settled) {
            for (let i = 0n; i < CERTIFICATION_DEPTH; i++) await chain.mine([]);
            settled = true;
            assert.equal((await resumePayout(await reopened(), rec, caps, route === 'ordinary')).state, 'needs-archive');
          }
          if (kind.hard || kind.deep) await assert.rejects(restoreReturn(await reopened(), backup), /needs archive/);
          let componentReads = 0;
          const partial = await partialProofReader(t, async (method, params) => {
            if (!matches(method, params)) return null;
            componentReads++;
            return rpc.call(method, params);
          });
          const holder = await reopened();
          assert.equal((await resumePayout(holder, rec, partial.policy, route === 'ordinary')).state, 'paid');
          assert.ok(componentReads > 0);
          assert.equal((await holder.returnRecord('coin')).paid!.txHash, hx(tx));
          assert.equal((await holder.returnRecord('coin')).paidProof, undefined);
        });
      }
    });
  }
});

test('exact failed sends can combine a retained header with a body-only or raw-only reader', async (t) => {
  const { w, cfg, chain, dir, open, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  chain.coldCall = async (_vault, to) => {
    if (eq(to, cfg.vault)) throw new Nb2Error('PayoutFailed');
    return undefined;
  };
  let signed!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_estimateGas') return Promise.resolve('0x1d4c0' as T);
    if (method === 'eth_sendRawTransaction') {
      signed = unhex(params[0] as string);
      throw new Error('offline after signing');
    }
    return rpc.call<T>(method, params);
  } };
  await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, true), /offline after signing/);
  const hash = decodeSignedTx(signed).hash;
  await chain.mine([signed]);
  await chain.mine([]);
  const receipt = (await w.bridge.evm.receipt(hash))!;
  for (const method of ['eth_getBlockByHash', 'eth_getRawTransactionByBlockHashAndIndex']) {
    await t.test(method, async (t) => {
      cpSync(w.dir, join(dir, method), { recursive: true });
      const matches = (query: string, params: unknown[]) => query === method && params[0] === receipt.blockHash;
      const primary: JsonRpc = { call: async <T>(query: string, params: unknown[]): Promise<T> => {
        if (!matches(query, params)) return rpc.call<T>(query, params);
        if (method !== 'eth_getBlockByHash') return null as T;
        const { transactions: _body, ...header } = await rpc.call<Record<string, unknown>>(query, params);
        return header as T;
      } };
      const holder = await open(method, primary, { seed: key('holder') });
      const archived = (await reconcileReturn(holder, rec, caps)).result;
      assert.deepEqual({ state: archived.state, txHash: 'txHash' in archived ? archived.txHash : undefined }, { state: 'needs-archive', txHash: hash });
      assert.ok(archived.state === 'needs-archive' && archived.missing, 'names the missing component');
      const partial = await partialProofReader(t, async (query, params) => {
        if (!matches(query, params)) return null;
        const value = await rpc.call(query, params);
        return method === 'eth_getBlockByHash' ? { transactions: (value as { transactions: string[] }).transactions } : value;
      });
      assert.equal((await reconcileReturn(holder, rec, partial.policy)).result.state, 'not-paid');
      assert.ok((await holder.returnRecord('coin')).sends.at(-1)!.failed);
      assert.ok(partial.requests() > 0);
    });
  }
});

async function pendingPeerSettlement(t: TestContext) {
  const world = await setup(t);
  const { w, chain, dir, cfg, deployment, open } = world;
  const signing = join(dir, 'one-payer-signing.json');
  await burn(w, 'coin', undefined, undefined, caps, signing);
  const rec = await w.returnRecord('coin');
  const relay = await open('settlement-peer');
  chain.fund(relay.signer.address, 10n ** 18n);
  const remote = await restoreReturn(relay, signing, caps);
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, 2, w.trust);
  const verdict = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
  chain.coldCall = async (vault, to, data) => {
    if (eq(to, deployment.recovery)) return [{ address: to, topics: packet.event.topics, data: packet.event.data }];
    if (eq(to, cfg.vault) && hx(data.subarray(0, 4)) === selector('redeemRecovered(bytes)')) {
      vault.redeem(verdict.eta, 0n, new Uint8Array(), { ret: verdictAbi(verdict) });
      return [];
    }
    return undefined;
  };
  assert.equal((await recoverStep(relay, remote, caps)).state, 'checkpoint');
  chain.autoMine = false;
  const other = await recoverStep(relay, remote, caps);
  assert.equal(other.state, 'pending');
  return { ...world, relay, remote, other };
}

test('a visible peer settlement stops both routes before signing, and hidden concurrent sends pay once', async (t) => {
  const { w, chain, dir, open, rpc, relay, remote, other } = await pendingPeerSettlement(t);
  const active = join(dir, 'peer-active.json');
  await publishReturnBackup(relay, remote, active);
  const held = await restoreReturn(w, active);
  const saved = () => JSON.parse(readFileSync(join(w.dir, `recovery-${held.returnId.slice(2)}.json`), 'utf8'));
  assert.ok(saved().complete);
  assert.equal(saved().pending, undefined);
  for (const ordinary of [false, true]) {
    assert.deepEqual(await resumePayout(w, held, caps, ordinary), { state: 'pending', txHash: other.txHash });
    assert.equal(saved().pending, undefined);
    assert.equal((await w.returnRecord('coin')).executionPayer, undefined);
    assert.deepEqual((await w.returnRecord('coin')).sends, []);
  }

  // Another gateway can keep its mempool private. This check cannot coordinate the two payers.
  const hidden: JsonRpc = { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending') return null as T;
    const result = await rpc.call<T>(method, params);
    if (method === 'eth_sendRawTransaction') await chain.flush();
    return result;
  } };
  const holder = await open('holder', hidden);
  assert.equal((await resumePayout(holder, held, caps, true)).state, 'paid');
  const ordinary = (await holder.returnRecord('coin')).sends.at(-1)!;
  const duplicate = decodeSignedTx(unhex(ordinary.raw));
  assert.notDeepEqual(duplicate.hash, other.txHash);
  assert.deepEqual(duplicate.from, holder.signer.address);
  assert.equal(BigInt((await holder.bridge.evm.receipt(duplicate.hash))!.status), 0n);
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid').length, 1);
  const reconciled = (await reconcileReturn(holder, held, caps)).result;
  assert.equal(reconciled.state, 'paid');
  assert.deepEqual(reconciled.txHash, other.txHash);
});

test('a certified exact failure retires a stale remembered Paid hint on reconcile and restore', async (t) => {
  const { w, chain, cfg, dir, open, rpc, rpcOn } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const original = join(dir, 'before-fork-payment.json');
  await publishReturnBackup(w, rec, original);
  let raw!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]) => {
    if (method === 'eth_sendRawTransaction') {
      raw = unhex(params[0] as string);
      throw new Error('after journal before send');
    }
    return rpc.call<T>(method, params);
  } };
  await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, true), /after journal before send/);
  const tx = decodeSignedTx(raw).hash;
  const successful = chain.fork();
  await successful.mine([raw]); // Receipt and log appear, but no child has certified them.
  const speculative = await open('holder', rpcOn(successful));
  assert.deepEqual((await reconcileReturn(speculative, rec, caps, undefined, false)).result, { state: 'pending', txHash: tx });
  assert.equal((await speculative.returnRecord('coin')).paidProof?.reads, 1);
  cpSync(w.dir, join(dir, 'restore-failed-branch'), { recursive: true });

  chain.coldCall = async (_vault, to) => {
    if (eq(to, cfg.vault)) throw new Nb2Error('PayoutFailed');
    return undefined;
  };
  await chain.mine([raw]);
  await chain.mine([]);
  const failed = await open('holder', rpc);
  assert.equal((await reconcileReturn(failed, rec, caps, undefined, false)).result.state, 'not-paid');
  assert.equal((await failed.returnRecord('coin')).paidProof, undefined);
  assert.equal((await failed.returnRecord('coin')).sends.at(-1)!.failed?.txHash, hx(tx));
  const restored = await open('restore-failed-branch', rpc, { seed: key('holder') });
  const recovered = await restoreReturn(restored, original);
  assert.equal(recovered.paidProof, undefined);
  assert.equal(recovered.sends.at(-1)!.failed?.txHash, hx(tx));
  assert.equal((await reconcileReturn(restored, recovered, caps)).result.state, 'not-paid');
});

test('Paid tries every eligible child header with every available companion source', async (t) => {
  const { w, chain, dir, open, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const backup = join(dir, 'child-branch.json');
  await publishReturnBackup(w, rec, backup);
  const relay = await open('child-branch-payer');
  chain.fund(relay.signer.address, 10n ** 18n);
  await restoreReturn(relay, backup);
  const paid = await resumePayout(relay, rec, caps, true);
  assert.equal(paid.state, 'paid');
  const childNumber = `0x${(paid.blockNumber + 1n).toString(16)}`;
  const child = await rpc.call<{ hash: string }>('eth_getBlockByNumber', [childNumber, false]);
  const asked = new Set<string>();
  const partial = await partialProofReader(t, async (method, params) => {
    if (method === 'eth_getBlockByNumber' && params[0] === childNumber) return child;
    if (method !== 'unicity_getSealCompanionV1') return null;
    asked.add(String(params[0]));
    if (params[0] === child.hash) return rpc.call(method, params);
    return { status: 'unknown' };
  });
  // The primary's child has the correct parent but a different hash and no companion.
  const primary: JsonRpc = { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getBlockByNumber' && params[0] === childNumber) return { ...child, extraData: '0x99' } as T;
    if (method === 'unicity_getSealCompanionV1') return { status: 'unknown' } as T;
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', primary);
  assert.equal((await restoreReturn(holder, backup, partial.policy)).status, 'paid');
  assert.ok(asked.has(child.hash));
  assert.equal(asked.size, 2, 'the archive saw both child candidates');
});

test('all pending settlement candidates are checked for certified Paid regardless of order', async (t) => {
  const { w, chain, dir, open, rpc, other } = await pendingPeerSettlement(t);
  const pooled = await rpc.call<{ transactions: { hash: string; input: string; to: string }[] }>('eth_getBlockByNumber', ['pending', true]);
  const winner = pooled.transactions[0];
  assert.equal(winner.hash, hx(other.txHash));
  const unresolved = { ...winner, hash: hx(key('unresolved settlement')) };
  await chain.flush();
  const archive = await partialProofReader(t, async (method, params) => method === 'eth_getLogs' ? [] : rpc.call(method, params));
  for (const transactions of [[unresolved, winner], [winner, unresolved]]) {
    const name = `candidate-${transactions[0].hash.slice(2)}`;
    cpSync(w.dir, join(dir, name), { recursive: true });
    const primary: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
      if (method === 'eth_getBlockByNumber' && params[0] === 'pending') return Promise.resolve({ transactions } as T);
      if (method === 'eth_getLogs') return Promise.resolve([] as T);
      if (method === 'eth_getTransactionReceipt') return Promise.resolve(null as T);
      if (method === 'eth_sendRawTransaction') throw new Error('must reconcile certified Paid before signing');
      return rpc.call<T>(method, params);
    } };
    const holder = await open(name, primary, { seed: key('holder') });
    const result = await redeem(holder, 'coin', 0, 0, undefined, undefined, archive.policy);
    assert.equal(result.state, 'paid');
    assert.deepEqual(result.txHash, other.txHash);
    assert.deepEqual((await holder.returnRecord('coin')).sends, []);
  }
});

test('ordinary redeem polls the peer hash while pending and after it leaves the pending block', async (t) => {
  const { w, chain, open, rpc, other } = await pendingPeerSettlement(t);
  const pending = await redeem(w, 'coin', 1, 0, undefined, undefined, caps);
  assert.deepEqual(pending, { state: 'pending', txHash: other.txHash });

  let pendingReads = 0;
  const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getLogs') return [] as T;
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending' && ++pendingReads === 2) await chain.flush();
    if (method === 'eth_sendRawTransaction') throw new Error('polling must not sign a new settlement');
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', transport);
  const paid = await redeem(holder, 'coin', 1, 0, undefined, undefined, caps);
  assert.equal(paid.state, 'paid');
  assert.deepEqual(paid.txHash, other.txHash);
  assert.deepEqual((await holder.returnRecord('coin')).sends, []);
});

test('unrelated pending transactions do not consume the vault scan limit', async (t) => {
  const { open, rpc, other } = await pendingPeerSettlement(t);
  const transport: JsonRpc = { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending') {
      const pending = await rpc.call<{ transactions: object[] }>(method, params);
      const unrelated = { to: hx(key('unrelated destination').slice(0, 20)), input: '0x', hash: hx(key('unrelated tx')) };
      return { transactions: [...Array(1024).fill(unrelated), ...pending.transactions] } as T;
    }
    if (method === 'eth_sendRawTransaction') throw new Error('the vault call is visible after unrelated traffic');
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', transport);
  assert.deepEqual(await redeem(holder, 'coin', 0, 0, undefined, undefined, caps), { state: 'pending', txHash: other.txHash });
  assert.deepEqual((await holder.returnRecord('coin')).sends, []);
});

test('ordinary redeem recognizes pending recovery with the pinned emitter and no payer policy', async (t) => {
  const { open, rpc, other } = await pendingPeerSettlement(t);
  const holder = await open('holder', { call: <T>(method: string, params: unknown[]) => {
    if (method === 'eth_sendRawTransaction') throw new Error('the visible recovery call must defer signing');
    return rpc.call<T>(method, params);
  } });
  assert.deepEqual(await redeem(holder, 'coin', 0), { state: 'pending', txHash: other.txHash });
  assert.deepEqual((await holder.returnRecord('coin')).sends, []);
});

test('ordinary submission preserves another SDK instance’s durable send at the same payer nonce', async (t) => {
  const { w, open, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const { returnId } = await w.returnRecord('coin');
  const id = unhex(returnId);
  let durable!: string;
  const second = await open('holder', { call: <T>(method: string, params: unknown[]) => {
    if (method === 'eth_maxPriorityFeePerGas') return Promise.resolve('0x2' as T);
    if (method === 'eth_sendRawTransaction') {
      durable = params[0] as string;
      throw new Error('second SDK stopped before broadcast');
    }
    return rpc.call<T>(method, params);
  } });
  let competed = false;
  const first = await open('holder', { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending' && !competed) {
      competed = true;
      await assert.rejects(second.bridge.submitRedeem(id, second.signer), /second SDK stopped before broadcast/);
      assert.equal((await second.returnRecord('coin')).sends[0].raw, durable);
    }
    if (method === 'eth_sendRawTransaction') throw new Error('conflicting send must not broadcast');
    return rpc.call<T>(method, params);
  } });
  await assert.rejects(first.bridge.submitRedeem(id, first.signer, { admit: async (request) => {
    const competing = decodeSignedTx(unhex(durable));
    assert.deepEqual(competing.from, first.signer.address);
    assert.equal(competing.request.nonce, request.nonce);
    assert.notEqual(competing.request.maxPriorityFeePerGas, request.maxPriorityFeePerGas);
  } }), (err: unknown) => err instanceof WalletError && err.reason === 'JournalConflict');
  assert.deepEqual((await first.returnRecord('coin')).sends.map((send) => send.raw), [durable]);
});

test('ordinary and recovery resume prefer a certified pending candidate over a saved payment hint', async (t) => {
  const { w, chain, cfg, rpc, rpcOn, open, dir, other } = await pendingPeerSettlement(t);
  const rec = await w.returnRecord('coin');
  assert.ok(rec.recovery);
  const pool = await rpc.call<{ transactions: { hash: string; input: string; to: string }[] }>('eth_getBlockByNumber', ['pending', true]);
  assert.equal(pool.transactions[0].hash, hx(other.txHash));
  const fork = chain.fork();
  fork.coldCall = chain.coldCall;
  const hint = await signTx(w.signer, { chainId: cfg.chainId, nonce: await w.bridge.evm.nonce(w.signer.address),
    maxFeePerGas: 23n, maxPriorityFeePerGas: 1n, gas: 2_000_000n, to: cfg.vault, value: 0n, data: unhex(pool.transactions[0].input) });
  await fork.mine([hint.raw]); // The payment receipt exists but has no certifying child.
  const speculative = await open('holder', rpcOn(fork));
  assert.deepEqual((await reconcileReturn(speculative, rec, caps, undefined, false)).result, { state: 'pending', txHash: hint.hash });
  assert.equal((await speculative.returnRecord('coin')).paidProof?.txHash, hx(hint.hash));
  await chain.flush();
  const certified: JsonRpc = { call: <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getLogs') return Promise.resolve([] as T);
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending') return Promise.resolve(pool as T);
    if (method === 'eth_sendRawTransaction') throw new Error('certified Paid must close the return before a send');
    return rpc.call<T>(method, params);
  } };
  for (const ordinary of [true, false]) {
    if (!ordinary) {
      // a receipt whose block has no certifying child yet is a wait, however often it is read (the demo's needs-archive of 2026-11-26)
      await reconcileReturn(speculative, rec, caps, undefined, false);
      assert.equal((await reconcileReturn(speculative, rec, caps, undefined, false)).result.state, 'pending');
    }
    const name = ordinary ? 'ordinary-hint' : 'recovery-hint';
    cpSync(w.dir, join(dir, name), { recursive: true });
    const resumed = await open(name, certified, { seed: key('holder') });
    const result = await resumePayout(resumed, rec, caps, ordinary);
    assert.equal(result.state, 'paid');
    assert.deepEqual(result.txHash, other.txHash);
    const row = await resumed.returnRecord('coin');
    assert.equal(row.paidProof, undefined);
    assert.deepEqual(row.sends, []);
  }
});

test('ordinary redeem refuses a planned return with NotPending before looking for settlements', async (t) => {
  const { w, open, rpc } = await setup(t, true);
  await planReturn(w, 'coin', undefined, undefined, caps);
  let pendingReads = 0;
  const holder = await open('holder', { call: <T>(method: string, params: unknown[]) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'pending') pendingReads++;
    if (method === 'eth_sendRawTransaction') throw new Error('a planned return must not broadcast');
    return rpc.call<T>(method, params);
  } });
  await assert.rejects(redeem(holder, 'coin', 0), (err: unknown) => err instanceof WalletError && err.reason === 'NotPending');
  assert.equal(pendingReads, 0);
  assert.equal((await holder.returnRecord('coin')).status, 'planned');
});

test('a 429 on the priority fee surfaces as a retryable RPC error, never as a preflight verdict', async (t) => {
  const { open, rpc } = await setup(t, true);
  const fail = { on: false };
  const limited: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (fail.on && method === 'eth_maxPriorityFeePerGas') throw new RpcError(429, 0, 'rate limited');
    return rpc.call<T>(method, params);
  } };
  const w = await open('holder', limited);
  fail.on = true;
  await assert.rejects(planReturn(w, 'coin', undefined, undefined, caps), (e: unknown) =>
    e instanceof RpcError && e.status === 429 && e.retryable && !(e instanceof Nb2Error));
  assert.equal(w.entry('coin').spent, undefined);
  fail.on = false;
  assert.equal((await planReturn(w, 'coin', undefined, undefined, caps)).record.recovery, undefined);
});

test('a missing payer policy is PolicyRequired, distinct from exceeded limits', async (t) => {
  const { w } = await setup(t, true);
  await assert.rejects(planReturn(w, 'coin', undefined, undefined, undefined), (e: unknown) =>
    e instanceof WalletError && e.reason === 'PolicyRequired' && /payer limits are required/.test(e.message));
  await assert.rejects(burn(w, 'coin', undefined, undefined, { ...caps, gas: 1n }), { rule: 'CapacityPreflight' });
});

test('readRetrying waits out 429/503 only on known reads', async () => {
  const calls: string[] = [];
  let busy = 2;
  const inner: JsonRpc = { call: async <T>(method: string): Promise<T> => {
    calls.push(method);
    if (method === 'eth_estimateGas' && busy-- > 0) throw new RpcError(429, 0, 'rate limit');
    if (method === 'eth_getProof' && calls.filter((m) => m === method).length === 1) throw new RpcError(429, 0, 'rate limit');
    if (method === 'eth_getTransactionReceipt' && calls.filter((m) => m === method).length === 1) throw new RpcError(503, 0, 'RPC unavailable');
    if (method === 'eth_sendRawTransaction') throw new RpcError(503, 0, 'No transaction acknowledgement');
    if (method === 'custom_getOrSubmit') throw new RpcError(429, 0, 'rate limit');
    if (method === 'eth_call') throw new RpcError(200, 3, 'execution reverted');
    return '0x1' as T;
  } };
  const sleeps: number[] = [];
  const rpc = readRetrying(inner, undefined, { sleep: async (ms) => { sleeps.push(ms); }, random: () => 0 });
  assert.equal(await rpc.call('eth_estimateGas', [{}]), '0x1');
  assert.equal(await rpc.call('eth_getProof', []), '0x1');
  assert.equal(await rpc.call('eth_getTransactionReceipt', ['0x00']), '0x1');
  await assert.rejects(rpc.call('eth_sendRawTransaction', ['0x00']), (e: unknown) => e instanceof RpcError && e.status === 503);
  await assert.rejects(rpc.call('custom_getOrSubmit', []), (e: unknown) => e instanceof RpcError && e.status === 429);
  await assert.rejects(rpc.call('eth_call', [{}, 'latest']), (e: unknown) => e instanceof RpcError && e.code === 3);
  assert.deepEqual(calls, ['eth_estimateGas', 'eth_estimateGas', 'eth_estimateGas', 'eth_getProof', 'eth_getProof',
    'eth_getTransactionReceipt', 'eth_getTransactionReceipt', 'eth_sendRawTransaction', 'custom_getOrSubmit', 'eth_call']);
  assert.deepEqual(sleeps, [1000, 2000, 1000, 1000]);
});

test('cold recovery keeps a rate-limited packet pending across restart', async (t) => {
  const { w, chain, open, deployment, rpc } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!),
    new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => eq(to, deployment.recovery)
    ? [{ address: to, topics: packet.event.topics, data: packet.event.data }] : undefined;

  const sends: string[] = [];
  const limited: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      sends.push(params[0] as string);
      if (sends.length <= 2) throw new RpcError(429, 0, 'rate limit');
    }
    return rpc.call<T>(method, params);
  } };
  const payer = await open('holder', limited);
  const first = await recoverStep(payer, rec, caps);
  assert.equal(sends.length, 1, 'one send in the first step');
  const raw = sends[0];
  const { hash } = decodeSignedTx(unhex(raw));
  assert.deepEqual(first, { state: 'pending', txHash: hash });
  const file = join(payer.dir, `recovery-${rec.returnId.slice(2)}.json`);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pending.raw, raw);

  const reopened = await open('holder', limited);
  t.mock.method(reopened.signer, 'signTransaction', async () => { throw new Error('pending packet must not be signed again'); });
  assert.deepEqual(await recoverStep(reopened, rec, caps), { state: 'pending', txHash: hash });
  assert.deepEqual(sends, [raw, raw], 'one send of the saved bytes on the next step');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pending.raw, raw);

  assert.deepEqual(await recoverStep(reopened, rec, caps), { state: 'checkpoint', txHash: hash });
  assert.deepEqual(sends, [raw, raw, raw]);
  const journal = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(journal.pending, undefined);
  assert.deepEqual(journal.attempts, [raw]);
});

test('a recovery archive reader rate-limited (HTTP 429) on the payout receipt is waited out, not thrown', async (t) => {
  const { createServer } = await import('node:http');
  const { w, chain, open, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  let raw!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      raw = unhex(params[0] as string);
      throw new Error('offline after signing payout');
    }
    return rpc.call<T>(method, params);
  } };
  await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, true), /offline after signing payout/);
  await chain.mine([raw]);
  await chain.mine([]);
  // the gateway's per-client limit: the archive's first receipt reads answer HTTP 429, more often than the transport retries itself
  let limited = 4;
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString());
    if (method === 'eth_getTransactionReceipt' && limited-- > 0) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '0' }).end(JSON.stringify({ error: 'rate limit' }));
      return;
    }
    try {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: await rpc.call(method, params) }));
    } catch (e) {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: String(e) } }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const archive = { ...caps, archives: [`http://127.0.0.1:${(server.address() as { port: number }).port}`] };
  // the primary has no receipts: only the archive can prove the payout
  const primary: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> =>
    method === 'eth_getTransactionReceipt' ? Promise.reject(new Error('no receipts here')) : rpc.call<T>(method, params) };
  const holder = await open('holder', primary);
  const { result } = await reconcileReturn(holder, rec, archive);
  assert.equal(result.state, 'paid');
  assert.ok(limited < 0, 'the archive was rate-limited and then answered');
});

test('a 429 burst on the mined Paid proof read propagates and never counts toward needs-archive', async (t) => {
  const { w, chain, open, rpc } = await setup(t, true);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  let raw!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      raw = unhex(params[0] as string);
      throw new Error('offline after signing payout');
    }
    return rpc.call<T>(method, params);
  } };
  await assert.rejects(resumePayout(await open('holder', interrupted), rec, caps, true), /offline after signing payout/);
  const tx = decodeSignedTx(raw).hash;
  await chain.mine([raw]);
  await chain.mine([]);
  const receipt = (await w.bridge.evm.receipt(tx))!;
  let limited = true;
  const burst: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (limited && method === 'eth_getBlockByHash' && params[0] === receipt.blockHash) return Promise.reject(new RpcError(429, 0, 'rate limit'));
    return rpc.call<T>(method, params);
  } };
  const holder = await open('holder', burst);
  for (let i = 0; i < 4; i++) {
    await assert.rejects(resumePayout(holder, rec, caps, true), (e: unknown) => e instanceof RpcError && e.retryable);
  }
  limited = false;
  const result = await resumePayout(holder, rec, caps, true);
  assert.notEqual(result.state, 'needs-archive');
});

test('transportRetry waits out a burst with backoff, fails fast on other errors, and gives up after its budget', async () => {
  const sleeps: number[] = [];
  const opts = { sleep: async (ms: number) => { sleeps.push(ms); }, random: () => 0 };
  let n = 0;
  assert.equal(await transportRetry(async () => {
    if (n++ < 3) throw new RpcError(429, 0, 'rate limit');
    return 'ok';
  }, undefined, opts), 'ok');
  assert.deepEqual(sleeps, [1000, 2000, 4000]);

  let calls = 0;
  await assert.rejects(transportRetry(async () => { calls++; throw new RpcError(200, -32000, 'execution reverted'); }, undefined, opts), RpcError);
  await assert.rejects(transportRetry(async () => { calls++; throw new Nb2Error('CapacityPreflight', 'x'); }, undefined, opts), Nb2Error);
  assert.equal(calls, 2);

  sleeps.length = 0;
  calls = 0;
  await assert.rejects(transportRetry(async () => { calls++; throw new RpcError(503, 0, 'busy'); }, undefined, { ...opts, random: () => 1 }),
    (e: unknown) => e instanceof RpcError && e.retryable);
  assert.ok(sleeps.reduce((a, b) => a + b, 0) <= 100_000 && sleeps.length >= 5 && calls === sleeps.length + 1);
});

test('retry waits out a transport burst without spending its not-yet tries, and a polled burst is retried', async () => {
  let n = 0;
  const out = await retry(async () => {
    n++;
    if (n === 1) throw new RpcError(0, 0, 'fetch failed');
    return 'done';
  }, undefined, 0, 1);
  assert.equal(out, 'done');
});

test('a recovery packet refused by the bridge-receipt limit is recorded for its inputs, kept across resume, and retried only deliberately', async (t) => {
  const { w, open, chain, deployment, rpc } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => {
    if (!eq(to, deployment.recovery)) return;
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  let refusing = true;
  let simulations = 0;
  const limited: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const tx = params[0] as { type?: string; to?: string };
    if (method === 'eth_call' && tx?.type === '0x2' && tx.to === hx(deployment.recovery) && typeof params[1] !== 'object') {
      simulations++;
      if (refusing) throw new RpcError(200, -32055, 'bridge receipt limit exceeded: the receipt would be 4200 bytes, the limit is 4083', { length: 4200, limit: 4083 });
    }
    return rpc.call<T>(method, params);
  } };
  const relay = await open('holder', limited);
  const sign = t.mock.method(relay.signer, 'signTransaction');
  const record = await relay.returnRecord('coin');
  await assert.rejects(recoverStep(relay, record, caps), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(sign.mock.callCount(), 0, 'the refused packet was not signed');
  assert.equal(simulations, 1);
  const journal = JSON.parse(readFileSync(join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  assert.equal(journal.receiptLimit?.length, 4200);
  // an unchanged second attempt, even from a reopened wallet, is refused locally without another simulation
  const resumed = await open('holder', limited);
  await assert.rejects(recoverStep(resumed, await resumed.returnRecord('coin'), caps), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(simulations, 1);
  assert.equal((await resumed.returnRecord('coin')).burned, rec.burned, 'the signed burn and its recipient are kept');
  // a deliberate retry after conditions change simulates again, clears the mark and proceeds
  refusing = false;
  resumed.retryReceiptLimit = true;
  const step = await recoverStep(resumed, await resumed.returnRecord('coin'), caps);
  assert.equal(simulations, 2);
  assert.notEqual(step.state, 'failed');
  const after = JSON.parse(readFileSync(join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  assert.equal(after.receiptLimit, undefined);
});

test('a resumed signed recovery packet runs the exact checks before rebroadcast and keeps a finalized refusal', async (t) => {
  const { w, open, chain, deployment, rpc } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => {
    if (!eq(to, deployment.recovery)) return;
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  let refusing = false;
  const simulations = { latest: 0, finalized: 0 };
  let broadcasts = 0;
  const limited: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const tx = params[0] as { type?: string; to?: string };
    if (method === 'eth_sendRawTransaction') broadcasts++;
    if (method === 'eth_call' && tx?.type === '0x2' && tx.to === hx(deployment.recovery)) {
      const finalized = typeof params[1] === 'object';
      simulations[finalized ? 'finalized' : 'latest']++;
      if (refusing && finalized) {
        throw new RpcError(200, -32055, 'bridge receipt limit exceeded: the receipt would be 4200 bytes, the limit is 4083', { length: 4200, limit: 4083 });
      }
    }
    return rpc.call<T>(method, params);
  } };
  const relay = await open('holder', limited);
  chain.autoMine = false;
  const first = await recoverStep(relay, await relay.returnRecord('coin'), caps);
  assert.equal(first.state, 'pending', 'the packet is signed and broadcast, not mined');
  const sent = broadcasts;
  // the node now refuses the signed packet at the finalized head
  refusing = true;
  const resumed = await open('holder', limited);
  const before = { ...simulations };
  await assert.rejects(recoverStep(resumed, await resumed.returnRecord('coin'), caps), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.ok(simulations.latest > before.latest, 'the resume simulated the signed packet at the latest state');
  assert.ok(simulations.finalized > before.finalized, 'and at the finalized head');
  assert.equal(broadcasts, sent, 'no rebroadcast');
  const journal = JSON.parse(readFileSync(join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  assert.equal(journal.receiptLimit?.length, 4200);
  assert.ok(journal.pending, 'the signed packet is kept');
  // the next resume does not repeat the refused read
  const again = await open('holder', limited);
  const held = { ...simulations };
  await assert.rejects(recoverStep(again, await again.returnRecord('coin'), caps), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.deepEqual(simulations, held);
  assert.equal(broadcasts, sent);
});

test('an interrupted deliberate retry of a refused recovery packet keeps the refusal marker', async (t) => {
  const { w, open, chain, deployment, rpc } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), TEST_PARAMS, deployment);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to) => {
    if (!eq(to, deployment.recovery)) return;
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  let mode: 'pass' | 'refuse' | 'unavailable' = 'pass';
  const simulations = { latest: 0, finalized: 0 };
  let broadcasts = 0;
  const limited: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const tx = params[0] as { type?: string; to?: string };
    if (method === 'eth_sendRawTransaction') broadcasts++;
    if (method === 'eth_call' && tx?.type === '0x2' && tx.to === hx(deployment.recovery)) {
      const finalized = typeof params[1] === 'object';
      simulations[finalized ? 'finalized' : 'latest']++;
      if (finalized && mode === 'refuse') {
        throw new RpcError(200, -32055, 'bridge receipt limit exceeded: the receipt would be 4200 bytes, the limit is 4083', { length: 4200, limit: 4083 });
      }
      if (finalized && mode === 'unavailable') throw new RpcError(503, 0, 'service unavailable');
    }
    return rpc.call<T>(method, params);
  } };
  const journalOf = () => JSON.parse(readFileSync(join(relay.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  const relay = await open('holder', limited);
  chain.autoMine = false;
  assert.equal((await recoverStep(relay, await relay.returnRecord('coin'), caps)).state, 'pending');
  mode = 'refuse';
  await assert.rejects(recoverStep(await open('holder', limited), await relay.returnRecord('coin'), caps),
    (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(journalOf().receiptLimit?.length, 4200);
  const sent = broadcasts;
  // a deliberate retry: the latest-state check passes, then the finalized read fails
  mode = 'unavailable';
  const retrying = await open('holder', limited);
  retrying.retryReceiptLimit = true;
  const before = { ...simulations };
  await assert.rejects(recoverStep(retrying, await retrying.returnRecord('coin'), caps));
  assert.ok(simulations.latest > before.latest && simulations.finalized > before.finalized);
  assert.equal(journalOf().receiptLimit?.length, 4200, 'the marker survives the interrupted retry');
  assert.equal(broadcasts, sent, 'no rebroadcast');
  // the next default attempt is still refused locally, without any simulation
  const again = await open('holder', limited);
  const held = { ...simulations };
  await assert.rejects(recoverStep(again, await again.returnRecord('coin'), caps), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.deepEqual(simulations, held);
});
