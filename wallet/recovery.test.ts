import { issuerTable, publishTable } from './table-fixture.js';
import { B1_ADMISSION_SCHEMA, b1CalibrationDigest, DEADLINE_TERMS_SPECIFICATION, HOLDER_TERMS_SPECIFICATION, type AdmissionBounds } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { addressWord, redeemCalldata, redeemEvidence } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import { ASSET_UCT, configIdentities, PRODUCTION_PARAMS, type Config } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { erc20Create2 } from '../packages/native-bridge-plugin/src/nb2/erc20.js';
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
import { beInt } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import {
  AmbiguousBroadcast, CERTIFICATION_DEPTH, EvmReader, FeeBudgetError, GapTree, IMPORTED_TIP_PROFILE_HASH, Journal, NativeBridgeV2, Nb2Error, PayerCertificationPendingError, SELECTOR, TOPIC, RecoveryAuthority, RecoverySession, RpcError, SealTooSoonError, TEST_PARAMS, WalletError, appendTransfer, buildHistory, decodeSignedTx, decodeToken, domainOf, encodeToken, sessionPlan,
  evidenceOf, firstOwnerOf, nextHead, quoteRecoveryGapBatch, recoveryGeneration, recoveryRpcSource, replacementBid, signTx, transferRequest, verifyReturn, verdictAbi,
  type Aggregator, type GasModel, type JsonRpc, type ReturnRecord, type RecoveryEvent,
} from '../packages/native-bridge-plugin/src/nb2/index.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { ascii, u256 } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import { LIMITS, decodeDepositProof, encodeReceiptBacking } from '../packages/native-bridge-plugin/src/nb2/deposit.js';
import { segmentSealedData } from '../packages/native-bridge-plugin/src/nb2/segment.js';
import { signaturePredicate } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { FakeChain, FakeAggregator, REGISTRY_CODE, evmAccount, key, makeConfig, makeRoot, roundNow, roundAtLeast } from '../packages/native-bridge-plugin/test/nb2/world.js';
import { nextRootEpoch } from '../packages/native-bridge-plugin/test/nb2/certification-fixtures.js';
import { nextEpoch } from '../packages/native-bridge-plugin/test/rootfixture.js';
import { Wallet, burn, connectionOf, readRetrying, retry, transportRetry, hx, io, mint, planDeposit, planReturn, receive, redeem, resumePayout, sendDeposit, transfer, unhex } from './core.js';
import { importReturn, checkLocalRecoverySends, ordinaryPayout, publishReturnBackup, readPayerPolicy, reconcileReturn, redeemOrdinary, qualifyExistingRecovery, recoverStep, restoredFeeConsent, restoreReturn, walletAdmission, type PayerPolicy } from './recovery.js';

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
  const chain = await FakeChain.create(root, cfg, production ? PRODUCTION_PARAMS : TEST_PARAMS, true);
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
    const runtime = address === registry ? REGISTRY_CODE : ascii(getter);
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
  if (wuct) await issuerTable(chain, dir, factory);
  else await publishTable(chain, cfg.vault, recovery, unhex('d36bec157d39eab36bad8c688a2a339c7a255ab4'));
  const manifest = join(dir, 'release.json');
  writeFileSync(manifest, JSON.stringify({
    status: 'testnet-provisional', realValueAuthorized: false, deployment: {deployer: '0x3085c430c478cdf4b5c47d5728ce1e0c1181922e'},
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
  const open = (name: string, override: JsonRpc = rpc, opts: { aggregator?: Aggregator; trustSource?: ITrustBaseSource; seed?: Uint8Array; now?: () => number; trustFreshnessMs?: number } = {}) => {
    const wallet = new Wallet(join(dir, name), opts.seed ?? key(name),
      { ...conn, releaseSha256: hx(sha256(readFileSync(manifest))).slice(2) });
    const envelope = wallet.pins.b1Admission;
    if (production && envelope?.envelope) {
      envelope.walletRevision = 'a'.repeat(40);
      envelope.expectedBinding = b1CalibrationDigest(envelope.envelope.binding);
    }
    return wallet.open({ lock: false, rpc: override, aggregator: opts.aggregator ?? aggregator, gas, trustSource: opts.trustSource, trustFreshnessMs: opts.trustFreshnessMs,
      now: opts.now ?? (production ? () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 : undefined) });
  };
  const w = await open('holder');
  chain.fund(w.signer.address, 10n ** 18n);
  await planDeposit(w, 'coin', 19n, wuct ? 19n : undefined);
  await sendDeposit(w, 'coin');
  await mint(w, 'coin');
  return { w, open, root, cfg, chain, deployment, aggregator, dir, rpc, rpcOn, views, manifest };
}

type VaultCall = (vault: Parameters<NonNullable<FakeChain['coldCall']>>[0]) => { address: Uint8Array; topics: Uint8Array[]; data: Uint8Array }[];
const MARKER = new Uint8Array(20).fill(0x62);

/** Mine one transaction for each call, which works on the vault as other holders would. */
async function vaultCalls(chain: FakeChain, payer: Wallet, calls: VaultCall[]) {
  const previous = chain.coldCall;
  chain.fund(payer.signer.address, 10n ** 18n);
  try {
    for (const call of calls) {
      chain.coldCall = async (vault, to, data) => eq(to, MARKER) ? call(vault) : previous?.(vault, to, data);
      const nonce = await payer.bridge.evm.nonce(payer.signer.address);
      const tx = await signTx(payer.signer, { chainId: payer.bridge.cfg.chainId, nonce, maxFeePerGas: 15n,
        maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: MARKER, value: 0n, data: new Uint8Array() });
      await payer.bridge.evm.sendRaw(tx.raw);
    }
  } finally {
    chain.coldCall = previous;
  }
}

/** Pay out returns of others in the open segment, from the `from`-th up to the `to`-th. */
function payOthers(chain: FakeChain, payer: Wallet, vault: Parameters<VaultCall>[0], from: bigint, to: bigint) {
  const owner = firstOwnerOf(payer.owner(0).publicKey);
  const index = vault.c;
  for (let i = from; i < to; i++) {
    const id = HE(u256(index * payer.bridge.cfg.K + i + 1n));
    vault.deposit(1n, owner, id);
    vault.redeem(id, index, new Uint8Array(), { ret: verdictAbi({
      domain: chain.domain, eta: id, minSegment: index, asset: ASSET_UCT, recipient: payer.signer.address, amount: 1n,
    }) });
  }
}

const sealTestSegments = (chain: FakeChain, payer: Wallet, count: number, oversizedIndices: bigint[] = [],
  padding: number = LIMITS.receiptLeafNodeBytes) =>
  vaultCalls(chain, payer, Array.from({ length: count }, (): VaultCall => (vault) => {
    const index = vault.c;
    payOthers(chain, payer, vault, 0n, payer.bridge.cfg.K);
    return oversizedIndices.includes(index) ? [{ address: MARKER, topics: [], data: new Uint8Array(padding) }] : [];
  }));

/** Seal a segment as single payouts do: the transaction that closes it has no other payout, so its receipt fits the qualified class. */
const sealBySinglePayout = (chain: FakeChain, payer: Wallet) => {
  const { K } = payer.bridge.cfg;
  const pay = (from: bigint, to: bigint): VaultCall => (vault) => (payOthers(chain, payer, vault, from, to), []);
  return vaultCalls(chain, payer, [pay(0n, K - 1n), pay(K - 1n, K)]);
};

/** The explicit payer consent a copied journal needs, with the original terms and the smallest earlier total it accepts. */
async function restoredTerms(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, earlierFees?: 'unknown'): Promise<PayerPolicy> {
  const { journal, originalFees } = (await w.bridge.restoredConsent(unhex(rec.returnId)))!;
  return { ...policy, renewal: { returnId: rec.returnId, maxReplacementsPerNonce: rec.recovery!.admission!.maxReplacementsPerNonce,
    restored: { journal, earlierFees: earlierFees ?? originalFees } } };
}

/** A qualified release of this world, and a holder with a planned token. */
async function qualified(t: TestContext, { wuct = false, ordinary = false, spacing = 0, ...change }:
  { wuct?: boolean; ordinary?: boolean; spacing?: number } & Partial<AdmissionBounds> = {}) {
  const world = await setup(t, ordinary, true, wuct);
  const { open, chain, cfg, dir, deployment, manifest } = world;
  const word = '0x' + '99'.repeat(32);
  const bounds: AdmissionBounds = { evidenceSha256: word, assetClass: wuct ? 'erc20-exact' : 'native-eoa', ordinaryAttempts: ordinary ? 1 : 0,
    maxRunCalls: 32, advanceBatch: wuct ? 3 : 64, reserveSegments: 32, settlementRetries: 2, maxCalls: 200, maxReplacementsPerNonce: 2, ...change };
  const doc = JSON.parse(readFileSync(manifest, 'utf8'));
  doc.recovery.ranges = doc.recovery.ranges.filter(({ max }: { max: { entry: string; gaps: number } }) =>
    max.entry === 'run' || max.gaps < bounds.advanceBatch || max.entry === 'advanceGaps' && max.gaps === bounds.advanceBatch).map((range: any) => ({
    ...range, max: { ...range.max, receiptBytes: 26_489 }, maxSignedBytes: 524_288, maxGas: '24000000',
  }));
  if (ordinary) Object.assign(doc.recovery.ordinaryRanges[0], wuct
    ? { maxEvidenceBytes: 56_000, maxOperations: 2, maxGaps: '0', execution: '4000000', maxSignedBytes: 56_400, maxGas: '7000000' }
    : { maxOperations: 20, maxGaps: '65', maxSignedBytes: 524_288, maxGas: '24000000' });
  delete doc.recovery.backlog;
  delete doc.recovery.signingWindows;
  doc.pins.sealSpacingBlocks = spacing;
  const binding = { genesis: hx(cfg.executionGenesis), gammaSha256: hx(sha256(chain.gamma)), vaultRuntime: hx(deployment.vaultRuntimeHash), sealSpacingBlocks: spacing,
    verifierRuntime: hx(cfg.verifierCodeHash), recoveryRuntime: hx(deployment.runtimeHash), recoveryPins: hx(deployment.pins),
    profileSha256: hx(cfg.semanticProfileHash), blockPolicySha256: hx(sha256(generationProfile)), receiptRule: word, emitterDigest: word, walletRevision: 'a'.repeat(40),
    specification: HOLDER_TERMS_SPECIFICATION, admissionBoundsSha256: b1CalibrationDigest(bounds),
    calibrationSha256: b1CalibrationDigest({ ranges: doc.recovery.ranges, ordinaryRanges: doc.recovery.ordinaryRanges ?? [] }),
    token: cfg.erc20 ? hx(cfg.erc20.token) : null,
    tokenRuntime: cfg.erc20 ? hx(HE(chain.code.get(hx(cfg.erc20.token).slice(2))!)) : null,
    receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32',
    ingress: { gas: 24_000_000, calldataBytes: 393_216, signedBytes: 524_288, peerSignedBytes: 524_288, frameBytes: 1_048_576 } };
  doc.admissionEnvelope = { schema: B1_ADMISSION_SCHEMA, qualification: 'qualified', binding, bounds };
  doc.profile = { specification: HOLDER_TERMS_SPECIFICATION };
  writeFileSync(join(dir, 'b1-profile.json'), generationProfile);
  writeFileSync(manifest, JSON.stringify(doc));
  const holder = await open('holder');
  chain.fund(holder.signer.address, 10n ** 18n);
  const policy: PayerPolicy = { ...caps, ordinaryAttemptsBeforeFallback: ordinary ? 1n : 0n, maxPriorityFeePerGas: 3n, feeBudget: 10n ** 15n };
  return { ...world, holder, policy, bounds, doc };
}

/**
 * Answer the recovered route like the contracts: a Run or Advance emits its event, and a settlement pays through the vault model with the
 * history its packet carries. A settlement that closes a segment before the spacing allows it reverts, and so does a packet with a seal
 * older than the epoch before the imported one.
 */
function scriptRoute(t: TestContext, { chain, cfg, deployment }: Pick<Awaited<ReturnType<typeof setup>>, 'chain' | 'cfg' | 'deployment'>, rec: ReturnRecord,
  main: Awaited<ReturnType<typeof verifyReturn>>, spacing = 0n) {
  type Packet = { calldata: Uint8Array; event?: RecoveryEvent; endpoint: bigint; oldest?: bigint };
  const packets = new Map<string, Packet>();
  const start = BigInt(rec.a);
  const run = RecoverySession.prototype.run;
  t.mock.method(RecoverySession.prototype, 'run', async function (this: RecoverySession, ...args: Parameters<typeof run>) {
    const packet = await run.apply(this, args);
    packets.set(hx(packet.calldata), { calldata: packet.calldata, event: packet.event, endpoint: start, oldest: packet.oldestSignerEpoch });
    return packet;
  });
  const gaps = RecoverySession.prototype.gaps;
  t.mock.method(RecoverySession.prototype, 'gaps', async function (this: RecoverySession, ...args: Parameters<typeof gaps>) {
    const packet = await gaps.apply(this, args);
    packets.set(hx(packet.calldata), { calldata: packet.calldata, event: packet.event ?? undefined, oldest: packet.oldestSignerEpoch, endpoint: (args[3].cursor?.next ?? start) + BigInt(args[4].length) });
    return packet;
  });
  const state = { failSettlements: 0, settlements: 0 };
  chain.coldCall = async (vault, to, data) => {
    const settlement = eq(to, cfg.vault);
    if (!settlement && !eq(to, deployment.recovery)) return;
    if (settlement && rec.recovery?.ordinary && eq(data.subarray(0, 4), SELECTOR.redeem)) {
      const evidence = redeemEvidence(data);
      const verified = await verifyReturn(chain.gamma, evidence, chain.verifierTrust ?? chain.root.trust, PRODUCTION_PARAMS);
      assert.deepEqual(data, redeemCalldata(evidence, verified.eta, start, new Uint8Array()));
      vault.redeem(verified.eta, start, new Uint8Array(), { ret: verdictAbi({ ...verified, asset: ASSET_UCT, minSegment: start }) });
      return [];
    }
    const packet = packets.get(hx(data));
    if (!packet) return;
    if (packet.oldest !== undefined && packet.oldest + 1n < (chain.certificateAuthority?.epoch ?? 1n)) throw new Nb2Error('StaleSeal');
    if (!settlement) return [{ address: to, topics: packet.event!.topics, data: packet.event!.data }];
    if (!chain.simulating) {
      state.settlements++;
      if (state.failSettlements > 0) {
        state.failSettlements--;
        throw new Nb2Error('LiabilityUnderflow', undefined, ['0', '1']);
      }
    }
    const height = BigInt(chain.blocks.length);
    const next = chain.lastSealHeight + spacing;
    const { population, segment } = vault.state();
    if (population + 1n === cfg.K && chain.lastSealHeight !== 0n && height < next) throw new Nb2Error('SealTooSoon', undefined, [String(next)]);
    const segments = chain.vault.events.flatMap((event) => event.name === 'SegmentSealed' && event.segment >= start ?
      [{ index: event.segment, before: event.before, after: event.after, z: event.ids, root: GapTree.build(event.ids)!.root }] : []);
    const history = packet.endpoint === start ? new Uint8Array()
      : buildHistory(segments.filter(({ index }) => index < packet.endpoint), main.eta, start, packet.endpoint, segments[0].before).history;
    vault.redeem(main.eta, start, history, { ret: verdictAbi({ ...main, asset: ASSET_UCT, minSegment: start }) });
    if (!chain.simulating && vault.state().segment > segment) chain.lastSealHeight = height;
    return [];
  };
  return state;
}

/** Seal whole segments as other returns, no faster than the vault allows. */
async function sealOthers(chain: FakeChain, sealer: Wallet, count: number, spacing = 0n): Promise<void> {
  for (let i = 0; i < count; i++) {
    while (chain.lastSealHeight !== 0n && BigInt(chain.blocks.length) < chain.lastSealHeight + spacing) await chain.mine([]);
    if (spacing > 0n) chain.lastSealHeight = BigInt(chain.blocks.length);
    await sealTestSegments(chain, sealer, 1);
  }
}

/** Burn the holder's token under the qualified release and script its route. */
async function burned(t: TestContext, options: Parameters<typeof qualified>[1] = {}, payer: Partial<PayerPolicy> = {}) {
  const world = await qualified(t, options);
  const { holder, chain, dir } = world;
  const policy = { ...world.policy, ...payer };
  const file = join(dir, 'private.json');
  const { eta } = await burn(holder, 'coin', undefined, undefined, policy, file, () => undefined);
  const [rec] = await holder.bridge.journal.returns();
  const main = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), holder.trust, PRODUCTION_PARAMS);
  const route = scriptRoute(t, world, rec, main, BigInt(options.spacing ?? 0));
  const paidEvents = () => chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length;
  return { ...world, policy, file, eta, rec, main, route, paidEvents };
}

/** Advance the route until it reaches a settlement, and return its state just before that step. */
async function reachSettlement(w: Wallet, rec: ReturnRecord, policy: PayerPolicy): Promise<void> {
  for (let i = 0; i < rec.recovery!.runCuts.length; i++) assert.equal((await recoverStep(w, rec, policy)).state, 'checkpoint');
}

for (const childArrives of [true, false]) test(`a fresh seal awaits its child, which ${childArrives ? 'arrives' : 'never arrives'}`, async (t) => {
  const world = await setup(t);
  const { w, chain, open, dir } = world;
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const main = await verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), w.trust, TEST_PARAMS);
  scriptRoute(t, world, rec, main);
  await reachSettlement(w, rec, caps);
  const file = join(dir, 'complete.json');
  await publishReturnBackup(w, rec, file);
  const sealer = await open('sealer');
  const flush = t.mock.method(chain, 'flush', () => chain.mineUncertified());
  await sealOthers(chain, sealer, 1);
  flush.mock.restore();
  const relay = await open('relay');
  chain.fund(relay.signer.address, 10n ** 18n);
  const reader = relay.bridge.evm;
  const seal = (await reader.newestSeal(w.bridge.cfg.vault, 1n))!;
  const block = (await reader.headerByNumber(seal.blockNumber))!;
  const sealTime = Number(block.header.timestamp) * 1000;
  let now = sealTime;
  t.mock.method(Date, 'now', () => now);
  const sign = t.mock.method(relay.signer, 'signTransaction');
  const send = t.mock.method(reader, 'sendRaw');
  const copy = await restoreReturn(relay, file, caps);
  const resume = () => resumePayout(relay, copy, caps, false, true);
  const pending = { state: 'pending', waitingFor: 'seal', txHash: seal.transactionHash };
  chain.faults.hideAllSeals = true;
  await assert.rejects(resume(), { reason: 'CompanionUnknown' });
  chain.faults.hideAllSeals = false;
  now = sealTime - 60_001;
  await assert.rejects(resume(), { reason: 'CompanionUnknown' });
  now = sealTime - 60_000;
  assert.deepEqual(await resume(), pending);
  now = sealTime;
  if (childArrives) {
    // The certified state still precedes the seal, but the latest read sees the child.
    const vaultHeadAt = reader.vaultHeadAt.bind(reader);
    const race = t.mock.method(reader, 'vaultHeadAt', async (...args: Parameters<typeof vaultHeadAt>) => {
      const head = await vaultHeadAt(...args);
      await chain.mine([]);
      return head;
    });
    assert.deepEqual(await resume(), pending);
    assert.equal(race.mock.callCount(), 1);
    race.mock.restore();
  } else {
    now += 119_999;
    assert.deepEqual(await resume(), pending);
  }
  assert.deepEqual((await relay.bridge.journal.ret(copy.returnId))!.sends, []);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
  if (childArrives) {
    assert.equal((await resume()).state, 'paid');
    assert.equal(send.mock.callCount(), 1);
  } else {
    now = sealTime + 120_000;
    await assert.rejects(resume(), { reason: 'CompanionUnknown' });
    assert.equal(sign.mock.callCount(), 0);
    assert.equal(send.mock.callCount(), 0);
  }
});

const throttled = (reason: string, retryAfterMs = 60_000) => async (): Promise<never> => {
  const error = new RpcError(429, 0, reason);
  error.retryAfterMs = retryAfterMs;
  throw error;
};

// Ten seals exercise repeated Advances and a short final call. The long histories also cross the 1,024-gap limit.
for (const { name, wuct, batch, length } of [
  { name: 'ERC20', wuct: true, batch: 3, length: 10 },
  { name: 'UCT', wuct: false, batch: 64, length: 1030 },
  { name: 'ERC20', wuct: true, batch: 3, length: 1030 },
]) test(`a history of ${length} sealed segments splits into gap batches and pays once: ${name}`,
  { timeout: 5_400_000, skip: length > 1024 && !process.env.NB2_LONG_TESTS && 'set NB2_LONG_TESTS=1' }, async (t) => {
  const { holder, open, chain, rec, policy, paidEvents } = await burned(t,
    { wuct, advanceBatch: batch, maxCalls: 1024, reserveSegments: 1024 }, { feeBudget: 10n ** 18n });
  assert.equal(rec.recovery!.advanceGaps, batch);
  await reachSettlement(holder, rec, policy);
  await sealOthers(chain, await open('sealer'), length);
  chain.fund(holder.signer.address, 10n ** 19n);
  const offer = t.mock.method(holder.bridge.evm, 'sendRaw');
  let state = 'checkpoint';
  while (state === 'checkpoint') state = (await recoverStep(holder, rec, policy)).state;
  assert.equal(state, 'paid');
  assert.equal(paidEvents(), 1);
  // Read the gap count from each signed packet: ABI bytes, the 42-byte session header, kind and receipt.
  const sent = offer.mock.calls.map(({ arguments: [raw] }) => {
    const { data } = decodeSignedTx(raw).request;
    const at = 115 + Number(beInt(data.subarray(111, 115)));
    return { method: hx(data.subarray(0, 4)), gaps: Number(beInt(data.subarray(at, at + 2))) };
  });
  const advances = Math.floor((length - 1) / batch);
  assert.deepEqual(sent, [
    ...Array.from({ length: advances }, () => ({ method: selector('advanceGaps(bytes)'), gaps: batch })),
    { method: selector('redeemRecovered(bytes)'), gaps: length - advances * batch },
  ]);
});

test('a fresh seal overtaking a saved settlement keeps the signed bytes offline until certification', async (t) => {
  const { holder, chain, rec, policy, open, paidEvents } = await burned(t);
  await reachSettlement(holder, rec, policy);
  const reader = holder.bridge.evm;
  const offline = t.mock.method(reader, 'sendRaw', throttled('offline'));
  assert.equal((await resumePayout(holder, rec, policy)).state, 'pending');
  offline.mock.restore();
  const sealer = await open('sealer');
  await sealOthers(chain, sealer, 1);
  const flush = t.mock.method(chain, 'flush', () => chain.mineUncertified());
  await sealOthers(chain, sealer, 1);
  flush.mock.restore();
  const seal = (await reader.newestSeal(holder.bridge.cfg.vault, 1n))!;
  const block = (await reader.headerByNumber(seal.blockNumber))!;
  t.mock.method(Date, 'now', () => Number(block.header.timestamp) * 1000);
  const send = t.mock.method(reader, 'sendRaw');
  assert.deepEqual(await resumePayout(holder, rec, policy), { state: 'pending', waitingFor: 'seal', txHash: seal.transactionHash });
  assert.equal(send.mock.callCount(), 0);
  await chain.mine([]);
  assert.equal((await resumePayout(holder, rec, policy)).state, 'paid');
  assert.equal(send.mock.callCount(), 1);
  assert.equal(paidEvents(), 1);
});

test('native circulation uses the qualified batch limit before signing', async (t) => {
  const { holder, aggregator } = await qualified(t, { maxRunCalls: 1 });
  let token = holder.token('coin');
  const owner = holder.owner(0);
  for (let i = 0; i < 14; i++) {
    const request = await transferRequest(token, owner, {
      recipient: signaturePredicate(owner.publicKey), mask: key(`native circulation ${i}`), data: null, deadline: null,
    });
    token = appendTransfer(token, request.tx, await aggregator.certify(request.cd));
  }
  holder.keep('circ', token, 0, { amount: '19' });
  assert.deepEqual(holder.bridge.circulationHeadroom(token),
    { runs: 1, remainingOperations: 0, transfers: 0, splits: 0 });
  const before = aggregator.calls;
  await assert.rejects(transfer(holder, 'circ', 'refused', 1), /would make this UCT holding unreturnable/);
  assert.equal(aggregator.calls, before);
  assert.equal(holder.entry('circ').spent, undefined);
  const next = await transfer(holder, 'circ', 'permitted', 1, undefined, false, true);
  assert.equal(aggregator.calls, before + 1);
  assert.throws(() => holder.bridge.circulationHeadroom(next), /cannot return under the network profile/);
});

test('native circulation and B1 return planning share the deployment caps', async (t) => {
  const { open, holder, doc, policy, aggregator, manifest } = await qualified(t);
  const vector = JSON.parse(readFileSync(new URL('../tests/nb2-journal/b1-deployment-caps.json', import.meta.url), 'utf8'));
  doc.admissionEnvelope.binding.ingress = vector.ingress;
  const token = holder.token('coin');
  for (const { deploymentGas, deploymentBytes, returnable } of vector.cases) {
    doc.pins.userGasLimit = String(deploymentGas);
    doc.pins.maxEncodedTxBytes = deploymentBytes;
    writeFileSync(manifest, JSON.stringify(doc));
    const wallet = await open('holder');
    if (returnable) {
      assert.equal(wallet.bridge.circulationHeadroom(token)?.runs, 1);
      assert.equal((await planReturn(wallet, 'coin', undefined, undefined, policy)).record.recovery?.runCuts.length, 1);
    } else {
      const before = aggregator.calls;
      assert.throws(() => wallet.bridge.circulationHeadroom(token), /cannot return under the network profile/);
      await assert.rejects(transfer(wallet, 'coin', 'too-wide', 1), /would make this UCT holding unreturnable/);
      await assert.rejects(planReturn(wallet, 'coin', undefined, undefined, policy), /indivisible Run operation/);
      assert.equal(aggregator.calls, before);
    }
  }
});

test('an immediate ERC20 return estimates one transaction while reserving the full recovery route', async t => {
  const { holder, policy } = await qualified(t, { wuct: true, ordinary: true, reserveSegments: 256, maxCalls: 1024 });
  const plan = await planReturn(holder, 'coin', undefined, undefined, policy);
  const price = plan.price!;
  assert.equal(price.estimatedFee, plan.gasLimit * 8n);
  assert.equal(price.calls, 91n);
  assert.equal(price.totalFee, BigInt(plan.record.recovery!.totalFee));
  assert.match(price.marketFeeDisclosure, /^Expect 1 transaction using up to [\d,]+ gas\./);
  assert.match(price.marketFeeDisclosure, /available for up to 91 transactions/);
});

test('a qualified quote prices the whole route at the payer cap and refuses what it cannot fund', async (t) => {
  const { holder, chain, open, policy, bounds } = await qualified(t);
  const balance = await holder.bridge.evm.balance(holder.signer.address);
  const { price, record } = await planReturn(holder, 'coin', undefined, undefined, policy);
  // one Run, the settlement and its retries; 32 later seals still fit the settlement's own 63 gaps
  assert.equal(price!.calls, BigInt(1 + 1 + bounds.settlementRetries));
  assert.equal(price!.baseFeePerGas, 7n);
  assert.ok(price!.estimatedFee < price!.totalFee / policy.maxFeePerGas * 8n);
  assert.match(price!.marketFeeDisclosure, /^Expect 2 transactions using up to [\d,]+ gas\. At current fees, that costs about [\d.]+ UCT\./);
  assert.match(price!.marketFeeDisclosure, /available for up to 4 transactions/);
  assert.doesNotMatch(price!.marketFeeDisclosure, /wei/);
  assert.deepEqual(Object.keys(record.recovery!.admission!).sort(),
    ['binding', 'block', 'blockHash', 'maxReplacementsPerNonce', 'receiptBytes', 'schema', 'startingNonce']);
  assert.equal(record.recovery!.qualifiedForMs, undefined);
  const refused = (change: Partial<PayerPolicy>, message: RegExp) =>
    assert.rejects(planReturn(holder, 'coin', undefined, undefined, { ...policy, ...change }), { rule: 'CapacityPreflight', message });
  await refused({ feeBudget: price!.totalFee - 1n }, /insufficient payer balance, fee authorization or usable nonces/);
  await refused({ maxFeePerGas: 7n, maxPriorityFeePerGas: 1n }, /Wait for fees to fall or raise the caps/);
  chain.balances.set(hx(holder.signer.address).slice(2), price!.totalFee - 1n);
  await chain.mine([]);
  await chain.mine([]);
  await refused({}, /insufficient payer balance/);
  chain.balances.set(hx(holder.signer.address).slice(2), balance);
  await chain.mine([]);
  await chain.mine([]);

  // More seals than the shown quote reserves arrive while the holder decides. Nothing is burned.
  const sealer = await open('sealer');
  const claims = t.mock.method(holder.aggregator, 'certify');
  await assert.rejects(burn(holder, 'coin', undefined, undefined, policy, undefined, async () => { await sealOthers(chain, sealer, 40); }),
    /new seals outgrew the displayed quote/);
  assert.equal(claims.mock.callCount(), 0);
});

for (const wuct of [false, true]) test(`a ${wuct ? 'WUCT' : 'native'} return survives a restart at every step, a month offline and pays once`, { timeout: 240_000 }, async (t) => {
  const spacing = 11;
  const { holder, open, chain, rec, policy, paidEvents, rpc } = await burned(t, { wuct, spacing, ...(wuct && { maxCalls: 40 }) });
  await sealOthers(chain, await open('sealer'), 4, BigInt(spacing));
  let month = 30 * 86_400_000;
  const later = () => ({ seed: key('holder'), now: () => Number(chain.blocks.at(-2)!.header.timestamp) * 1000 + month });
  const spent = new Map<bigint, bigint>();
  const signatures = new Map<bigint, number>();
  const calls = rec.recovery!.runCuts.length + (wuct ? 1 : 0) + 1;
  let state = '';
  for (let call = 0; call < calls; call++) {
    const nonce = await holder.bridge.evm.nonce(holder.signer.address);
    const reopen = async () => {
      month += 86_400_000;
      const w = await open('holder', rpc, later());
      const sign = w.signer.signTransaction.bind(w.signer);
      const signer = t.mock.method(w.signer, 'signTransaction', async (request: Parameters<typeof sign>[0]) => {
        signatures.set(request.nonce, (signatures.get(request.nonce) ?? 0) + 1);
        const fee = request.gas * request.maxFeePerGas;
        if (fee > (spent.get(request.nonce) ?? 0n)) spent.set(request.nonce, fee);
        return sign(request);
      });
      return { w, signer, send: t.mock.method(w.bridge.evm, 'sendRaw') };
    };
    const declined = await reopen();
    declined.signer.mock.mockImplementationOnce(async () => { throw new Error('closed before signing'); });
    await assert.rejects(recoverStep(declined.w, rec, policy), /closed before signing/);
    const unsaved = await reopen();
    t.mock.method(unsaved.w.bridge.journal, 'stageB1Payout', async () => { throw new Error('closed before saving'); });
    await assert.rejects(recoverStep(unsaved.w, rec, policy), /closed before saving/);
    const staged = await reopen();
    t.mock.method(staged.w.bridge.journal, 'retainPayerSend', async () => { throw new Error('closed after saving'); });
    await assert.rejects(recoverStep(staged.w, rec, policy), /closed after saving/);
    const offline = await reopen();
    offline.send.mock.mockImplementationOnce(throttled('offline'));
    assert.equal((await recoverStep(offline.w, rec, policy)).state, 'pending');
    assert.equal(offline.signer.mock.callCount(), 0, 'the saved packet is offered without another signature');
    for (const w of [declined, unsaved, staged]) assert.equal(w.send.mock.callCount(), 0);
    const online = await reopen();
    ({ state } = await recoverStep(online.w, rec, policy));
    assert.equal(state, call + 1 < calls ? 'checkpoint' : 'paid');
    assert.equal(online.signer.mock.callCount(), 0);
    assert.deepEqual(online.send.mock.calls.map((x) => x.arguments[0]), offline.send.mock.calls.map((x) => x.arguments[0]));
    assert.equal(signatures.get(nonce), 2);
    assert.equal(await holder.bridge.evm.nonce(holder.signer.address), nonce + 1n);
  }
  assert.equal(paidEvents(), 1);
  assert.ok([...spent.values()].reduce((a, b) => a + b, 0n) <= BigInt(rec.recovery!.totalFee));
});

test('a closing settlement waits for the certified seal height at no cost, then pays the same burn', async (t) => {
  const spacing = 11n;
  const { holder, open, chain, cfg, rec, policy, route, paidEvents } = await burned(t, { spacing: Number(spacing) });
  await reachSettlement(holder, rec, policy);
  await sealOthers(chain, await open('sealer'), 1, spacing);
  const { deposits, segment, outstanding, head, previousHead } = chain.vault.state();
  const live = Array.from({ length: Number(cfg.K) - 1 }, (_, i) => HE(u256(1000n + BigInt(i))));
  chain.vault.setState(deposits, segment, cfg.K - 1n, outstanding, head, previousHead, live, chain.vault.liveIds().previous);
  const eligible = chain.lastSealHeight + spacing;
  const sign = t.mock.method(holder.signer, 'signTransaction');
  const balance = chain.balanceOf(holder.signer.address);
  await chain.mine([]);
  await chain.mine([]);
  while (chain.blocks.at(-2)!.header.number < eligible) {
    await assert.rejects(recoverStep(holder, rec, policy), (error: unknown) =>
      error instanceof SealTooSoonError && error.untilBlock === eligible && error.retryable);
    await chain.mine([]);
  }
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(chain.balanceOf(holder.signer.address), balance);
  assert.equal((await recoverStep(holder, rec, policy)).state, 'paid');
  assert.equal(route.settlements, 1);
  assert.equal(paidEvents(), 1);
  assert.equal(chain.vault.c, segment + 1n, 'the payout closed the segment');
});

for (const late of [false, true]) for (const wuct of [false, true]) test(
  `a stale ${wuct ? 'WUCT' : 'native'} settlement ${late ? 'that still lands costs one nonce' : 'is rebuilt at its nonce'}, and the same burn pays once`, { timeout: 120_000 }, async (t) => {
    const spacing = 11n;
    const { holder, open, chain, rec, policy, route, paidEvents, cfg, deployment } = await burned(t, { wuct, spacing: Number(spacing) });
    await reachSettlement(holder, rec, policy);
    const offline = t.mock.method(holder.bridge.evm, 'sendRaw', throttled('offline'));
    assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
    const [raw] = offline.mock.calls[0].arguments;
    assert.ok(raw);
    const saved = decodeSignedTx(raw);
    // Seven seals are two Advances of three and one gap in a WUCT settlement. A native settlement carries all seven.
    await sealOthers(chain, await open('sealer'), 7, spacing);
    for (let i = 0n; i < spacing; i++) await chain.mine([]);
    const reopened = await open('holder');
    const sent = t.mock.method(reopened.bridge.evm, 'sendRaw');
    // When the failure is still uncertified, more seals can arrive before recovery resumes. For WUCT
    // this crosses the next batch boundary and needs a third Advance under the original seal reserve.
    const advances = wuct ? (late ? 3 : 2) : 0;
    if (late) {
      await chain.mine([raw]);
      assert.equal((await reopened.bridge.evm.receipt(saved.hash))!.status, '0x0');
      assert.equal((await recoverStep(reopened, rec, policy)).state, 'pending');
      assert.equal(sent.mock.callCount(), 0);
      await sealOthers(chain, await open('sealer'), 2, spacing);
      assert.equal((await reopened.bridge.evm.receipt(saved.hash))!.status, '0x0');
      assert.equal((await recoverStep(reopened, rec, policy)).state, 'retry');
      assert.equal(sent.mock.callCount(), 0);
    }
    for (let i = 0; i < advances; i++) assert.equal((await recoverStep(reopened, rec, policy)).state, 'checkpoint');
    assert.equal((await recoverStep(reopened, rec, policy)).state, 'paid');
    const requests = sent.mock.calls.map((call) => decodeSignedTx(call.arguments[0]).request);
    assert.deepEqual(requests.map(({ nonce }) => nonce), Array.from({ length: advances + 1 }, (_, i) => saved.request.nonce + BigInt(i + (late ? 1 : 0))));
    assert.deepEqual(requests.at(-1)!.to, cfg.vault);
    assert.ok(!eq(requests[0].data, saved.request.data));
    if (wuct) assert.deepEqual(requests[0].to, deployment.recovery);
    if (!late) assert.ok(requests[0].maxFeePerGas >= replacementBid(saved.request.maxFeePerGas));
    assert.equal(route.settlements, late ? 2 : 1);
    assert.equal(paidEvents(), 1);
  });

for (const late of [false, true]) test(`WUCT uses ${late ? 'recovery after a new seal' : 'one ordinary transaction'} for the same burn`, async t => {
  const { holder, chain, rec, policy, paidEvents, open, deployment } = await burned(t,
    { wuct: true, ordinary: true, reserveSegments: 256, maxCalls: 1024 }, { ordinaryAttemptsBeforeFallback: undefined });
  assert.equal(rec.recovery?.ordinary?.attemptsBeforeFallback, '1');
  assert.equal(rec.recovery?.calls, '91');
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  if (late) {
    await sealOthers(chain, await open('sealer'), 1);
    await chain.mine([]);
    await reachSettlement(holder, rec, policy);
    assert.deepEqual(decodeSignedTx(sent.mock.calls[0].arguments[0]).request.to, deployment.recovery);
  }
  assert.equal((await resumePayout(holder, rec, policy)).state, 'paid');
  assert.equal((await resumePayout(holder, rec, policy)).state, 'paid');
  assert.equal(sent.mock.callCount(), late ? 3 : 1);
  assert.equal(paidEvents(), 1);
  const payment = decodeSignedTx(sent.mock.calls.at(-1)!.arguments[0]).request;
  assert.deepEqual(payment.to, holder.bridge.cfg.vault);
  if (!late) {
    assert.deepEqual(payment.data.subarray(0, 4), SELECTOR.redeem);
    assert.ok(payment.gas <= 16_777_216n);
  }
});

test('an earlier WUCT bid that finalizes during the replacement checks closes the same return', async (t) => {
  const { holder, chain, rec, policy, paidEvents } = await burned(t, { wuct: true });
  await reachSettlement(holder, rec, policy);
  const { evm } = holder.bridge;
  const offer = t.mock.method(evm, 'sendRaw', throttled('offline'));
  assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
  const [raw] = offer.mock.calls[0].arguments;
  assert.ok(raw);
  const original = decodeSignedTx(raw);
  const market = evm.fees.bind(evm);
  let priority = 2n;
  t.mock.method(evm, 'fees', async () => ({ ...await market(), priority }));
  assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
  assert.equal(offer.mock.callCount(), 2);
  priority = 3n;
  const sign = t.mock.method(holder.signer, 'signTransaction');
  const check = holder.bridge.checkErc20Payer.bind(holder.bridge);
  let landed = false;
  t.mock.method(holder.bridge, 'checkErc20Payer', async (...args: Parameters<typeof check>) => {
    if (!landed && args[2] !== true) {
      landed = true;
      await chain.mine([raw]);
      await chain.mine([]);
      await chain.mine([]);
    }
    const other = await check(...args);
    return { ...other, finalizedNonce: await evm.nonce(holder.signer.address, 'finalized') };
  });
  const result = await recoverStep(holder, rec, policy);
  assert.ok(landed);
  assert.equal(result.state, 'paid');
  assert.deepEqual(result.txHash, original.hash);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(offer.mock.callCount(), 2);
  assert.equal(paidEvents(), 1);
});

for (const ordinary of [false, true]) test(`an acknowledged ${ordinary ? 'ordinary' : 'WUCT recovery'} payout waits for certification without a second wire send`, async (t) => {
  const recovery = ordinary ? undefined : await burned(t, { wuct: true });
  const { chain, open, rpc, w } = recovery ?? await setup(t, true);
  const holder = recovery?.holder ?? w;
  const policy = recovery?.policy ?? caps;
  if (ordinary) await burn(holder, 'coin', undefined, undefined, policy);
  const rec = await holder.returnRecord('coin');
  if (!ordinary) await reachSettlement(holder, rec, policy);
  chain.autoMine = false;

  let now = Date.now();
  let initialReceiptWait = true;
  const sends: string[] = [];
  const tracked: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') sends.push(params[0] as string);
    if (ordinary && initialReceiptWait && sends.length === 1 && method === 'eth_getTransactionReceipt') {
      now += 180_001; // expire the initial receipt wait without mining the payout
      initialReceiptWait = false;
    }
    return rpc.call<T>(method, params);
  } };
  const reopen = () => open('holder', tracked, ordinary ? { now: () => now } : undefined);
  const original = await reopen();
  const originalSign = t.mock.method(original.signer, 'signTransaction');
  const first = await resumePayout(original, rec, policy, ordinary);
  assert.equal(first.state, 'pending');
  assert.equal(sends.length, 1);
  assert.deepEqual(decodeSignedTx(unhex(sends[0])).hash, first.txHash);

  assert.deepEqual(await resumePayout(original, rec, policy, ordinary), first);
  const restarted = await reopen();
  const restartedSign = t.mock.method(restarted.signer, 'signTransaction');
  assert.deepEqual(await resumePayout(restarted, rec, policy, ordinary), first);
  assert.equal(sends.length, 1);

  const blockNumber = BigInt(chain.blocks.length);
  await chain.flush();
  assert.deepEqual(await resumePayout(restarted, rec, policy, ordinary), { state: 'paid', txHash: first.txHash, blockNumber });
  assert.equal(sends.length, 1);
  assert.equal(originalSign.mock.callCount(), 1);
  assert.equal(restartedSign.mock.callCount(), 0);
});

test('a different transaction receipt cannot reopen an acknowledged WUCT settlement', async (t) => {
  const { holder, chain, rec, policy, open, rpc } = await burned(t, { wuct: true });
  await reachSettlement(holder, rec, policy);
  chain.autoMine = false;
  let packet: string | undefined;
  let wrongReceipt: { status: string; transactionHash: string; blockHash: string; blockNumber: string } | undefined;
  let payoutHash: string | undefined;
  const sends: string[] = [];
  const tracked: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      packet = params[0] as string;
      sends.push(packet);
    }
    if (method === 'eth_getTransactionReceipt' && params[0] === payoutHash && wrongReceipt) return wrongReceipt as T;
    return rpc.call<T>(method, params);
  } };
  const reopen = () => open('holder', tracked);
  const first = await resumePayout(await reopen(), rec, policy);
  assert.equal(first.state, 'pending');
  payoutHash = hx(first.txHash);
  const request = decodeSignedTx(unhex(packet!)).request;
  const other = await signTx(holder.signer, { ...request, maxFeePerGas: request.maxFeePerGas + 1n });
  const block = chain.blocks.at(-1)!;
  wrongReceipt = { status: '0x0', transactionHash: hx(other.hash), blockHash: hx(block.hash), blockNumber: `0x${block.header.number.toString(16)}` };
  assert.deepEqual(await resumePayout(await reopen(), rec, policy), first);

  wrongReceipt = undefined;
  for (let i = 0; i < 20; i++) await chain.mine([]);
  for (let i = 0; i < 3; i++) assert.deepEqual(await resumePayout(await reopen(), rec, policy), first);
  assert.equal(sends.length, 1);
  const blockNumber = BigInt(chain.blocks.length);
  await chain.flush();
  assert.deepEqual(await resumePayout(await reopen(), rec, policy), { state: 'paid', txHash: first.txHash, blockNumber });
  assert.equal(sends.length, 1);
});

test('the wallet confirms its ambiguous payout when finalized simulation sees it before the receipt proof', async (t) => {
  const { holder, chain, cfg, rec, policy, rpc, paidEvents } = await burned(t, { wuct: true });
  await reachSettlement(holder, rec, policy);
  chain.autoMine = false;
  const rpcCall = rpc.call.bind(rpc);
  const firstReply = t.mock.method(rpc, 'call', async <T>(method: string, params: unknown[]): Promise<T> => {
    const result = await rpcCall<T>(method, params);
    if (method === 'eth_sendRawTransaction') throw new RpcError(503, 0, 'payout accepted but its reply was lost');
    return result;
  });
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  const first = await resumePayout(holder, rec, policy);
  firstReply.mock.restore();
  assert.equal(first.state, 'pending');
  assert.equal(sent.mock.callCount(), 1);
  await assert.rejects(sent.mock.calls[0].result!, AmbiguousBroadcast);
  const { request } = decodeSignedTx(sent.mock.calls[0].arguments[0]);
  assert.equal(paidEvents(), 0);

  let simulatingPayout = false;
  let sawPaidRevert = false;
  t.mock.method(rpc, 'call', async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_call') {
      const { to, data } = params[0] as { to: string; data: string };
      if (to === hx(cfg.vault) && data === hx(request.data)) {
        if (typeof params[1] !== 'object') simulatingPayout = true;
        else {
          // Use the real vault-model verdict for the finalized simulation.
          try { return await chain.call<T>(method, params); }
          catch (error) {
            sawPaidRevert = error instanceof RpcError && typeof error.data === 'string' &&
              error.data.startsWith(selector('AlreadyPaid(bytes32)'));
            throw error;
          }
        }
      }
    }
    if (simulatingPayout && paidEvents() === 0 && method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      // The receipt and nonce reads for this poll have already run. The payout lands before the finalized simulation.
      await chain.mineUncertified();
      assert.equal(paidEvents(), 1);
    }
    return rpcCall<T>(method, params);
  });
  let waitedForProof = false;
  const putReturn = holder.bridge.journal.putReturn.bind(holder.bridge.journal);
  t.mock.method(holder.bridge.journal, 'putReturn', async (record: ReturnRecord) => {
    await putReturn(record);
    if (record.paidProof?.txHash === hx(first.txHash) && !waitedForProof) {
      assert.equal(sawPaidRevert, true);
      assert.equal(record.paid, undefined);
      waitedForProof = true;
      await chain.mine([]); // publish the child carrying the payout block's certificate
    }
  });
  const sign = t.mock.method(holder.signer, 'signTransaction');
  const blockNumber = BigInt(chain.blocks.length);
  assert.deepEqual(await resumePayout(holder, rec, policy), { state: 'paid', txHash: first.txHash, blockNumber });
  assert.equal(waitedForProof, true);
  assert.equal((await holder.bridge.journal.ret(rec.returnId))?.paid?.txHash, hx(first.txHash));
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(sent.mock.callCount(), 1);
  assert.equal(paidEvents(), 1);
});

test('a payment by someone else while the payer signs is never followed by a broadcast', async (t) => {
  const { holder, open, chain, cfg, rec, policy, main, paidEvents, eta, file } = await burned(t, { spacing: 11 });
  await reachSettlement(holder, rec, policy);
  const peer = await open('peer');
  chain.fund(peer.signer.address, 10n ** 18n);
  const sign = holder.signer.signTransaction.bind(holder.signer);
  const signer = t.mock.method(holder.signer, 'signTransaction', async (request: Parameters<typeof sign>[0]) => {
    const raw = await sign(request);
    const tx = await signTx(peer.signer, { ...request, nonce: await peer.bridge.evm.nonce(peer.signer.address) });
    await peer.bridge.evm.sendRaw(tx.raw);
    return raw;
  });
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(holder, rec, policy), { reason: 'AlreadyPaid', message: /Reconcile its Paid receipt/ });
  assert.equal(signer.mock.callCount(), 1);
  assert.equal(sent.mock.callCount(), 0);
  // The signed packet and its fee stay recorded, and the certified payment needs no payer terms.
  const reserved = await holder.bridge.journal.holderFeeMaxima(rec, cfg.chainId, holder.signer.address, false);
  assert.ok(reserved.has(decodeSignedTx(await signer.mock.calls[0].result!).request.nonce));
  const reopened = await open('holder');
  assert.equal((await recoverStep(reopened, rec, policy)).state, 'paid');
  assert.deepEqual(unhex((await reopened.bridge.journal.ret(rec.returnId))!.eta!), eta);
  assert.ok(eq(main.eta, eta));
  // A restored copy needs consent before it signs, and none to find the payment.
  const restored = await open('restored-device', undefined, { seed: key('holder') });
  const unsigned = [t.mock.method(restored.signer, 'signTransaction'), t.mock.method(restored.bridge.evm, 'sendRaw')];
  const copy = await restoreReturn(restored, file, policy);
  assert.equal((await recoverStep(restored, copy, policy)).state, 'paid');
  assert.deepEqual(unsigned.map(({ mock }) => mock.callCount()), [0, 0]);
  assert.equal(paidEvents(), 1);
});

for (const rebid of [false, true]) test(
  `a recovered settlement whose failure disappeared can ${rebid ? 'rebid' : 'replay'} at its exact nonce cap`, async (t) => {
    const { holder, open, chain, cfg, rec, main, policy, route, rpcOn } = await burned(t,
      { reserveSegments: 1, settlementRetries: 0 }, { maxNonce: 2n });
    await reachSettlement(holder, rec, policy);
    // Start the alternate receipt view before the failed settlement. Its certified prefix and vault endpoint match.
    const fork = chain.fork();
    const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
    route.failSettlements = 1;
    assert.equal((await recoverStep(holder, rec, policy)).state, 'retry');
    const original = decodeSignedTx(sent.mock.calls[0].arguments[0]);
    const originalRaw = sent.mock.calls[0].arguments[0];
    assert.equal((await holder.bridge.evm.receipt(original.hash))?.status, '0x0');

    fork.coldCall = async (vault, to, data) => {
      assert.deepEqual(to, cfg.vault);
      assert.deepEqual(data, original.request.data);
      vault.redeem(main.eta, main.minSegment, new Uint8Array(), { ret: verdictAbi(main) });
      return [];
    };
    const reopened = await open('holder', rpcOn(fork));
    assert.equal(await reopened.bridge.evm.receipt(original.hash), null);
    const reoffered = t.mock.method(reopened.bridge.evm, 'sendRaw');
    const sign = t.mock.method(reopened.signer, 'signTransaction');
    if (rebid) {
      const fees = reopened.bridge.evm.fees.bind(reopened.bridge.evm);
      t.mock.method(reopened.bridge.evm, 'fees', async () => ({ ...await fees(), priority: 2n }));
    }
    assert.equal(original.request.nonce, policy.maxNonce);
    assert.equal(rec.recovery!.envelope!.maxNonce, String(policy.maxNonce));
    assert.equal((await recoverStep(reopened, rec, policy)).state, 'pending');
    assert.equal(reoffered.mock.callCount(), 1);
    assert.equal(sign.mock.callCount(), rebid ? 1 : 0);
    const raw = reoffered.mock.calls[0].arguments[0];
    const request = decodeSignedTx(raw).request;
    if (rebid) {
      assert.deepEqual(request, { ...original.request, maxFeePerGas: replacementBid(original.request.maxFeePerGas),
        maxPriorityFeePerGas: replacementBid(original.request.maxPriorityFeePerGas) });
    } else assert.deepEqual(raw, originalRaw);
    assert.equal((await recoverStep(reopened, rec, policy)).state, 'paid');
    assert.equal(fork.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, main.eta)).length, 1);
  });

test('seals during a slow signature keep the packet offline, and it rebuilds at the exact nonce cap', async (t) => {
  const { holder, open, chain, rec, policy, paidEvents } = await burned(t,
    { spacing: 11, reserveSegments: 2, settlementRetries: 0 }, { maxNonce: 2n });
  await reachSettlement(holder, rec, policy);
  const sealer = await open('sealer');
  const sign = holder.signer.signTransaction.bind(holder.signer);
  const signer = t.mock.method(holder.signer, 'signTransaction', sign);
  signer.mock.mockImplementationOnce(async (request: Parameters<typeof sign>[0]) => {
    const raw = await sign(request);
    await sealOthers(chain, sealer, 2, 11n);
    for (let i = 0; i < 11; i++) await chain.mine([]);
    return raw;
  });
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  // The finalized simulation or the certified state shows the stale endpoint. Neither broadcasts.
  await recoverStep(holder, rec, policy).then(({ state }) => assert.equal(state, 'pending'),
    (error: unknown) => assert.ok(error instanceof Nb2Error && error.rule === 'StaleEndpoint', String(error)));
  assert.equal(signer.mock.callCount(), 1);
  assert.equal(sent.mock.callCount(), 0);
  await assert.rejects(recoverStep(holder, rec, { ...policy, maxNonce: policy.maxNonce - 1n }), { rule: 'CapacityPreflight' });
  assert.equal(signer.mock.callCount(), 1);
  assert.equal(sent.mock.callCount(), 0);
  assert.equal((await recoverStep(holder, rec, policy)).state, 'paid');
  const nonces = signer.mock.calls.map((call) => call.arguments[0].nonce);
  assert.deepEqual(nonces, [policy.maxNonce, policy.maxNonce]);
  assert.equal(sent.mock.callCount(), 1);
  assert.equal(paidEvents(), 1);
});

test('replayed, truncated and conflicting RPC answers make the wallet wait without a signature', async (t) => {
  const { holder, open, chain, rec, policy, paidEvents, rpcOn } = await burned(t);
  const older = chain.fork();
  await sealOthers(chain, await open('sealer'), 3);
  // The wallet verified the newer head once, then closed.
  await holder.bridge.certifiedHead();
  const saved = (await holder.bridge.journal.certifiedHead())!;
  const signers = [] as { mock: { callCount(): number } }[];
  const opened = async (rpc?: JsonRpc) => {
    const w = await open('holder', rpc);
    signers.push(t.mock.method(w.signer, 'signTransaction'), t.mock.method(w.bridge.evm, 'sendRaw'));
    return w;
  };
  const refuses = async (rpc: JsonRpc, expected: object) => assert.rejects(recoverStep(await opened(rpc), rec, policy), expected);
  await refuses(rpcOn(older), { reason: 'EvidenceMissing', message: /behind the highest verified block/ });
  while (BigInt(older.blocks.length) <= saved.number + 1n) await older.mine([]);
  await refuses(rpcOn(older), { reason: 'ProviderFault', message: /conflicting certified execution heads/ });
  await older.mine([]);
  await refuses(rpcOn(older), { reason: 'ProviderFault', message: /does not extend the highest verified block/ });

  const rpc = rpcOn(chain);
  const altered = (change: (method: string, params: unknown[], answer: any) => unknown): JsonRpc => ({
    call: async <T>(method: string, params: unknown[]): Promise<T> => change(method, params, await rpc.call(method, params)) as T });
  for (const index of [0n, 2n]) {
    chain.faults.hideSegments.add(index);
    await assert.rejects(recoverStep(await opened(), rec, policy), { reason: 'EvidenceMissing' });
    chain.faults.hideSegments.clear();
  }
  const oldBlock = chain.blocks[2];
  const replayed = altered((method, params, answer) => method === 'eth_getProof'
    ? chain.call('eth_getProof', [params[0], params[1], { blockHash: hx(oldBlock.hash), requireCanonical: true }]) : answer);
  await refuses(replayed, { reason: 'ProviderFault', message: /proof does not verify/ });
  await refuses(altered((method, _params, answer) => method === 'eth_getProof' ? { ...answer, storageProof: answer.storageProof.slice(1) } : answer),
    { reason: 'ProviderFault', message: /proof does not verify/ });
  await refuses(altered((method, _params, answer) => method === 'eth_getProof' ? null : answer), { reason: 'EvidenceMissing' });
  assert.ok(signers.every(({ mock }) => mock.callCount() === 0));
  assert.deepEqual((await holder.bridge.journal.certifiedHead())!.hash, chain.blocks.at(-2)!.hash);

  const honest = await open('holder');
  await reachSettlement(honest, rec, policy);
  assert.equal((await recoverStep(honest, rec, policy)).state, 'paid');
  assert.equal(paidEvents(), 1);
});

test('a payment hidden from the log index is found in the sealed history and the open segment', async (t) => {
  const { open, chain, rec, policy, main, rpcOn } = await burned(t);
  const rpc = rpcOn(chain);
  // The provider hides every Paid log and receipt, so only the proven vault state shows the payment.
  const blind: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const answer = await rpc.call<unknown>(method, params);
    return (method === 'eth_getLogs' ? (answer as { topics: string[] }[]).filter(({ topics }) => topics[0] !== hx(TOPIC.Paid)) : answer) as T;
  } };
  chain.vault.redeem(main.eta, main.minSegment, new Uint8Array(), { ret: verdictAbi(main) });
  await chain.mine([]);
  await chain.mine([]);
  const w = await open('holder', blind);
  const sign = t.mock.method(w.signer, 'signTransaction');
  await assert.rejects(recoverStep(w, rec, policy), { reason: 'AlreadyPaid', message: /the open segment/ });
  const { segment, population, head, deposits, outstanding, previousHead } = chain.vault.state();
  chain.vault.setState(deposits, segment, 0n, outstanding, head, previousHead, [], []);
  assert.equal(population, 1n);
  const marker = new Uint8Array(20).fill(0x61);
  const script = chain.coldCall;
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, marker)) return script?.(vault, to, data);
    const owner = firstOwnerOf(w.owner(0).publicKey);
    const ids = [main.eta, ...Array.from({ length: Number(chain.vault.cfg.K) - 1 }, (_, i) => HE(u256(5000n + BigInt(i))))];
    for (const id of ids) {
      vault.deposit(1n, owner, id);
      vault.redeem(id, 0n, new Uint8Array(), { ret: verdictAbi({ domain: chain.domain, eta: id, minSegment: 0n, asset: ASSET_UCT, recipient: main.recipient, amount: 1n }) });
    }
    return [];
  };
  const sealer = await open('sealer');
  chain.fund(sealer.signer.address, 10n ** 18n);
  const tx = await signTx(sealer.signer, { chainId: w.bridge.cfg.chainId, nonce: 0n, maxFeePerGas: 15n, maxPriorityFeePerGas: 1n, gas: 1_000_000n, to: marker, value: 0n, data: new Uint8Array() });
  await sealer.bridge.evm.sendRaw(tx.raw);
  await assert.rejects(recoverStep(w, rec, policy), { reason: 'AlreadyPaid', message: /sealed segment 0/ });
  assert.equal(sign.mock.callCount(), 0);
});

test('a forged seal cannot report the return as paid, and an honest archive settles it', async (t) => {
  const { open, chain, rec, policy, main, rpcOn, paidEvents, cfg } = await burned(t);
  await sealOthers(chain, await open('sealer'), 2);
  const rpc = rpcOn(chain);
  // The primary names this return in a segment that is consistent on its own, but not with the certified head.
  const forging: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const answer = await rpc.call<unknown>(method, params);
    if (method !== 'eth_getLogs') return answer as T;
    return (answer as { topics: string[]; data: string }[]).map((log) => {
      if (log.topics[0] !== hx(TOPIC.SegmentSealed) || BigInt(log.topics[1]) !== 0n) return log;
      const before = unhex(log.data).slice(0, 32);
      const ids = [main.eta, ...Array.from({ length: Number(cfg.K) - 1 }, (_, i) => HE(u256(9000n + BigInt(i))))].sort((a, b) => Buffer.compare(a, b));
      return { ...log, data: hx(segmentSealedData(before, nextHead(chain.domain, 0n, before, GapTree.build(ids)!.root), ids)) };
    }) as T;
  } };
  const w = await open('holder', forging);
  const sign = t.mock.method(w.signer, 'signTransaction');
  await assert.rejects(recoverStep(w, rec, policy), (error: unknown) =>
    error instanceof WalletError && ['ProviderFault', 'EvidenceMissing'].includes(error.reason) || error instanceof Nb2Error && error.rule === 'SegmentLog');
  assert.equal(sign.mock.callCount(), 0);
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url: string, opts: RequestInit) => {
    if (url !== 'http://archive.invalid') return fetch(url, opts);
    const body = JSON.parse(String(opts.body));
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: await rpc.call(body.method, body.params) }));
  });
  const archived = { ...policy, archives: ['http://archive.invalid'] };
  await reachSettlement(w, rec, archived);
  assert.equal((await recoverStep(w, rec, archived)).state, 'paid');
  assert.equal(paidEvents(), 1);
});

for (const overtaken of ['while the caller admits it', 'while signing', 'before a replay', 'in the unsigned vault view'] as const) test(
  `an ordinary payout overtaken ${overtaken} is never broadcast with a history the vault refuses`, { timeout: 120_000 }, async (t) => {
    const { open, chain, cfg, rec, main, policy, rpcOn, paidEvents } = await burned(t, { ordinary: true, maxReplacementsPerNonce: 3, settlementRetries: 4 });
    const script = chain.coldCall!;
    chain.coldCall = async (vault, to, data) => {
      if (!eq(to, cfg.vault) || !eq(data.subarray(0, 4), SELECTOR.redeem)) return script(vault, to, data);
      const at = 4 + Number(BigInt(hx(data.subarray(100, 132))));
      const history = data.slice(at + 32, at + 32 + Number(BigInt(hx(data.subarray(at, at + 32)))));
      vault.redeem(main.eta, main.minSegment, history, { ret: verdictAbi(main) });
      return [];
    };
    const sealer = await open('sealer');
    await sealOthers(chain, sealer, 1);
    const id = unhex(rec.returnId);
    const rpc = rpcOn(chain);
    // Every unsigned answer agrees with the old history. Only the certified state shows that the vault moved on.
    const view = overtaken === 'in the unsigned vault view' ? chain.fork() : undefined;
    const approving: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
      const { to, data } = (method === 'eth_call' || method === 'eth_estimateGas' ? params[0] : {}) as { to?: string; data?: string };
      if (to === hx(cfg.vault) && data?.startsWith(hx(SELECTOR.redeem))) return (method === 'eth_call' ? '0x' : '0x493e0') as T;
      if (view && (to === hx(cfg.vault) || method === 'eth_getStorageAt')) return rpcOn(view).call<T>(method, params);
      return rpc.call<T>(method, params);
    } };
    const w = await open('holder', approving);
    const submit = (wallet: Wallet) => wallet.bridge.submitRedeem(id, wallet.signer, ordinaryPayout(wallet, rec, policy));
    const sign = w.signer.signTransaction.bind(w.signer);
    const signer = t.mock.method(w.signer, 'signTransaction', sign);
    const sent = t.mock.method(w.bridge.evm, 'sendRaw');
    if (overtaken === 'while the caller admits it') {
      const options = ordinaryPayout(w, rec, policy);
      await assert.rejects(w.bridge.submitRedeem(id, w.signer, { ...options, admit: async (...args) => {
        await options.admit!(...args);
        await sealOthers(chain, sealer, 2);
      } }), { rule: 'StaleEndpoint', message: /does not carry the certified vault history/ });
      assert.equal(signer.mock.callCount(), 0, 'the payer never sees an overtaken packet');
      assert.equal((await w.bridge.journal.holderFeeMaxima(rec, cfg.chainId, w.signer.address, false)).size, 0);
    } else if (overtaken === 'while signing') {
      signer.mock.mockImplementationOnce(async (request: Parameters<typeof sign>[0]) => {
        const raw = await sign(request);
        await sealOthers(chain, sealer, 2);
        return raw;
      });
      await assert.rejects(submit(w), { rule: 'StaleEndpoint', message: /does not carry the certified vault history/ });
      assert.equal(sent.mock.callCount(), 0);
    } else if (overtaken === 'before a replay') {
      sent.mock.mockImplementationOnce(throttled('offline'));
      assert.equal((await submit(w)).state, 'pending');
      await sealOthers(chain, sealer, 2);
      // Reading its state never signs, and the overtaken bytes stay offline.
      const reopened = await open('holder', approving);
      const replay = t.mock.method(reopened.bridge.evm, 'sendRaw');
      assert.equal((await reconcileReturn(reopened, rec, policy)).result.state, 'pending');
      assert.equal(replay.mock.callCount(), 0);
      sent.mock.resetCalls();
    } else {
      await sealOthers(chain, sealer, 3);
    }
    assert.equal((await submit(w)).state, 'paid');
    assert.equal(sent.mock.callCount(), 1);
    const nonces = signer.mock.calls.map((call) => call.arguments[0].nonce);
    assert.equal(new Set(nonces).size, 1, 'a rebuilt payout keeps its nonce');
    assert.equal(nonces.length, view || overtaken === 'while the caller admits it' ? 1 : 2);
    assert.equal(paidEvents(), 1);
  });

test('a certified stale ordinary attempt hands the same burn off to recovery on the next command', async (t) => {
  const {holder, open, chain, cfg, rec, main, policy, paidEvents} = await burned(t, {ordinary: true});
  const sealer = await open('stale-ordinary-sealer');
  const script = chain.coldCall!;
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault) || !eq(data.subarray(0, 4), SELECTOR.redeem)) return script(vault, to, data);
    const at = 4 + Number(BigInt(hx(data.subarray(100, 132))));
    const history = data.slice(at + 32, at + 32 + Number(BigInt(hx(data.subarray(at, at + 32)))));
    vault.redeem(main.eta, main.minSegment, history, {ret: verdictAbi(main)});
    return [];
  };
  const send = holder.bridge.evm.sendRaw.bind(holder.bridge.evm);
  t.mock.method(holder.bridge.evm, 'sendRaw').mock.mockImplementationOnce(async (raw: Uint8Array) => {
    await sealOthers(chain, sealer, 2);
    return send(raw);
  });
  const failed = await resumePayout(holder, rec, policy);
  assert.equal(failed.state, 'not-paid');
  assert.equal(failed.lastFailure?.action, 'rebuild-history');
  const latest = (await holder.bridge.journal.ret(rec.returnId))!;
  assert.equal(latest.sends.length, 1);
  assert.equal(latest.sends[0].failed?.txHash, hx(failed.lastFailure!.txHash));
  assert.equal(paidEvents(), 0);
  await reachSettlement(holder, rec, policy);
  assert.equal((await resumePayout(holder, rec, policy)).state, 'paid');
  assert.equal((await holder.bridge.journal.ret(rec.returnId))!.sends.length, 1);
  assert.equal(paidEvents(), 1);
});

test('an exhausted budget pauses the return, and a raised one finishes it', async (t) => {
  const { holder, chain, rec, policy, route, paidEvents, dir } = await burned(t, { settlementRetries: 1 });
  await reachSettlement(holder, rec, policy);
  route.failSettlements = 100;
  const sign = t.mock.method(holder.signer, 'signTransaction');
  let failures = 0;
  const paused = /needs a fee budget of \d+ wei.* the original payer authorization allows \d+ wei. Approve a renewed authorization/;
  for (; ; failures++) {
    const step = await recoverStep(holder, rec, policy).catch((error: Error) => error);
    if (step instanceof Error) { assert.match(step.message, paused); break; }
    assert.equal(step.state, 'retry');
  }
  assert.ok(failures >= 1);
  assert.equal(sign.mock.callCount(), failures);
  const fees = await holder.bridge.journal.holderFeeMaxima(rec, holder.bridge.cfg.chainId, holder.signer.address, false);
  const spent = [...fees.values()].reduce((a, b) => a + b, 0n);
  assert.ok(spent <= BigInt(rec.recovery!.totalFee));
  route.failSettlements = 0;
  // The new budget counts everything already signed, so the same total is refused again.
  const renewal = { returnId: rec.returnId, maxReplacementsPerNonce: 1 };
  await assert.rejects(recoverStep(holder, rec, { ...policy, feeBudget: BigInt(rec.recovery!.totalFee), renewal }), /needs a fee budget of \d+ wei.* the renewed payer authorization allows/);
  const path = join(dir, 'raised.json');
  const raised = { ...policy, feeBudget: BigInt(rec.recovery!.totalFee) * 2n, renewal };
  writeFileSync(path, JSON.stringify(raised, (_key, value) => typeof value === 'bigint' ? String(value) : value));
  // Fees above the raised caps make it wait. They cost nothing and it continues when they fall.
  chain.baseFeePerGas = 1000n;
  await chain.mine([]);
  await chain.mine([]);
  await assert.rejects(recoverStep(holder, rec, readPayerPolicy(path)), /Wait for fees to fall or raise the caps/);
  chain.baseFeePerGas = 7n;
  await chain.mine([]);
  await chain.mine([]);
  assert.equal(sign.mock.callCount(), failures);
  assert.equal((await recoverStep(holder, rec, readPayerPolicy(path))).state, 'paid');
  assert.equal(paidEvents(), 1);
  writeFileSync(path, JSON.stringify({ ...raised, renewal: { ...renewal, expiresMs: '1' } }, (_key, value) => typeof value === 'bigint' ? String(value) : value));
  assert.throws(() => readPayerPolicy(path), /has no expiresMs term/);
});

test('the certified state must cover every earlier nonce of the payer before another signature', async (t) => {
  const { holder, chain, rec, policy, paidEvents } = await burned(t);
  const other = async (nonce: bigint) => hx((await signTx(holder.signer, { chainId: holder.bridge.cfg.chainId, nonce, maxFeePerGas: 15n,
    maxPriorityFeePerGas: 1n, gas: 100_000n, to: new Uint8Array(20).fill(0x55), value: 0n, data: new Uint8Array() })).raw);
  const nonce = await holder.bridge.evm.nonce(holder.signer.address);
  chain.autoMine = false;
  await chain.call('eth_sendRawTransaction', [await other(nonce)]);
  const sign = t.mock.method(holder.signer, 'signTransaction');
  await assert.rejects(recoverStep(holder, rec, policy), /outstanding nonces/);
  await chain.mineUncertified();
  await assert.rejects(recoverStep(holder, rec, policy), PayerCertificationPendingError);
  assert.equal(sign.mock.callCount(), 0);
  await chain.mine([]);
  chain.autoMine = true;
  await reachSettlement(holder, rec, policy);
  assert.equal(sign.mock.calls[0].arguments[0].nonce, nonce + 1n);
  assert.equal((await recoverStep(holder, rec, policy)).state, 'paid');
  assert.equal(paidEvents(), 1);
});

for (const lost of [undefined, 'before-signing', 'after-signing', 'after-broadcast'] as const) test({
  none: 'a copied journal needs fresh consent, keeps one budget across renewals and pays the same burn once',
  'before-signing': 'a restore made while the original device was about to sign stays within the approved fee budget',
  'after-signing': 'a restore that omits a signed Run which lands later stays within the approved fee budget',
  'after-broadcast': 'a restore that omits a mined failed Run stays within the approved fee budget',
}[lost ?? 'none'], { timeout: 120_000 }, async (t) => {
  const world = await qualified(t, { settlementRetries: 8 });
  const { holder, open, chain, cfg, dir, policy, rpc, deployment } = world;
  const file = join(dir, 'private.json');
  // Another device of the same holder: it holds the token and the planned return, and never signed the burn.
  await planReturn(holder, 'coin', undefined, undefined, policy);
  cpSync(holder.dir, join(dir, 'planned-device'), { recursive: true });
  const { eta } = await burn(holder, 'coin', undefined, undefined, policy, file, () => undefined);
  const [first] = await holder.bridge.journal.returns();
  const main = await verifyReturn(chain.gamma, evidenceOf(unhex(first.burned!)), holder.trust, PRODUCTION_PARAMS);
  scriptRoute(t, world, first, main);
  await sealOthers(chain, await open('sealer'), 64);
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
    const script = chain.coldCall!;
    chain.coldCall = async (vault, to, data) => {
      if (eq(to, deployment.recovery) && !chain.simulating) throw new Nb2Error('PayoutFailed');
      return script(vault, to, data);
    };
    const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
    // Spend on failed Runs while the original journal still funds the rest of the route.
    for (let i = 0; i < 2; i++) assert.equal((await recoverStep(holder, first, policy)).state, 'retry');
    for (const call of sent.mock.calls) authorize(call.arguments[0]);
    if (lost === 'before-signing') {
      const sign = t.mock.method(holder.signer, 'signTransaction', async () => { throw new Error('interrupted before signing'); });
      await assert.rejects(recoverStep(holder, first, policy), /interrupted before signing/);
      assert.equal(sign.mock.callCount(), 1);
    } else {
      if (lost === 'after-signing') sent.mock.mockImplementationOnce(throttled('interrupted after signing'));
      assert.equal((await recoverStep(holder, first, policy)).state, lost === 'after-signing' ? 'pending' : 'retry');
      unseen = sent.mock.calls.at(-1)!.arguments[0];
      authorize(unseen);
    }
    unseenFees = authorized();
    assert.ok(unseenFees > 0n && unseenFees <= BigInt(first.recovery!.totalFee));
    chain.coldCall = script;
  }
  const tampered = JSON.parse(readFileSync(file, 'utf8'));
  const admittedBlock = '0x' + BigInt(tampered.pending.recovery.admission.block).toString(16);
  const primary: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method === 'eth_getBlockByNumber' && params[0] === admittedBlock) return null as T;
    return rpc.call<T>(method, params);
  } };
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url: string, opts: RequestInit) => {
    if (url !== 'http://archive.invalid') return fetch(url, opts);
    const body = JSON.parse(String(opts.body));
    if (body.method === 'eth_getProof') return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'state pruned' } }));
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: await rpc.call(body.method, body.params) }));
  });
  const relay = await open('late-device', primary, { seed: key('holder') });
  tampered.pending.recovery.admission.startingNonce = '9';
  const changed = join(dir, 'b1-tampered.json');
  writeFileSync(changed, JSON.stringify(tampered));
  await assert.rejects(restoreReturn(relay, changed, policy), /committed original B1 admission/);
  // No node has to keep the state from the block the burn was priced at.
  const restored = await restoreReturn(relay, file, { ...policy, archives: ['http://archive.invalid'] });
  assert.deepEqual(restored.recovery, first.recovery);

  const signed = t.mock.method(relay.signer, 'signTransaction');
  const offered = t.mock.method(relay.bridge.evm, 'sendRaw');
  const total = BigInt(restored.recovery!.totalFee);
  await assert.rejects(recoverStep(relay, restored, policy), { rule: 'CapacityPreflight', message: /restored without the return's earlier attempts/ });
  let terms = { ...await restoredTerms(relay, restored, policy), feeBudget: total };
  const consent = terms.renewal!.restored!;
  assert.equal(restoredFeeConsent(policy), undefined);
  assert.ok(restoredFeeConsent(terms)!.includes(`at most ${total} wei, which the wallet cannot check`) &&
    restoredFeeConsent(terms)!.endsWith(`the combined maximum is ${total + total} wei`));
  const altered = (change: Partial<typeof consent>) => ({ ...terms, renewal: { ...terms.renewal!, restored: { ...consent, ...change } } });
  await assert.rejects(recoverStep(relay, restored, { ...terms, renewal: { ...terms.renewal!, restored: undefined } }), /restored without the return's earlier attempts/);
  await assert.rejects(recoverStep(relay, restored, altered({ earlierFees: total - 1n })), /must state at least that or "unknown"/);
  await assert.rejects(recoverStep(relay, restored, altered({ journal: hx(key('another restore')) })), /belongs to another copy of this return/);
  assert.equal(signed.mock.callCount() + offered.mock.callCount(), 0);
  if (lost === 'after-signing') await chain.call('eth_sendRawTransaction', [hx(unseen!)]);

  assert.equal((await recoverStep(relay, restored, terms)).state, 'checkpoint');
  await assert.rejects(recoverStep(relay, restored, policy), /restored without the return's earlier attempts/);
  // Another authorization does not reset the budget of a copied journal, as the consent states one combined maximum.
  const run = decodeSignedTx(offered.mock.calls[0].arguments[0]).request;
  terms = { ...terms, renewal: { ...terms.renewal!, maxReplacementsPerNonce: 1 } };
  await assert.rejects(recoverStep(relay, restored, { ...terms, feeBudget: run.gas * run.maxFeePerGas - 1n }), /the renewed payer authorization allows/);

  // The copy has spent part of its budget. Only its name survives in this wallet, without the return and its fees.
  let emptied: Wallet | undefined;
  if (!lost) {
    const name = consent.journal as `0x${string}`;
    const marker = `nb2/restored/v1/${restored.domain.slice(2)}/${restored.returnId.slice(2)}`;
    assert.equal(await relay.bridge.journal.store.get(marker), name);
    const restarted = await open('late-device', rpc, { seed: key('holder') });
    assert.equal((await restarted.bridge.restoredConsent(unhex(restored.returnId)))!.journal, name, 'a restart keeps the name');
    emptied = await open('emptied', rpc, { seed: key('holder') });
    assert.ok(await emptied.bridge.journal.store.putIf(marker, null, name));
    const record = await restoreReturn(emptied, file, policy);
    const signed = t.mock.method(emptied.signer, 'signTransaction');
    const offered = t.mock.method(emptied.bridge.evm, 'sendRaw');
    const lostHistory = { rule: 'CapacityPreflight', message: /Import the backup into a fresh wallet directory and approve fresh terms/ };
    for (const approved of [terms, policy]) await assert.rejects(recoverStep(emptied, record, approved), lostHistory);
    await assert.rejects(emptied.bridge.restoredConsent(unhex(restored.returnId)), lostHistory);
    // Importing again does not bring the name back.
    await restoreReturn(emptied, file, policy);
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
        const reopen = () => open(copy, rpc, { seed: key('holder') });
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
        const stopped = await restoreReturn(stopping, file, policy).then(() => false, (e: Error) => /stopped import/.test(e.message) || assert.fail(e));
        if (!stopped) break;
        const reopened = await reopen();
        const signed = t.mock.method(reopened.signer, 'signTransaction');
        const held = await reopened.bridge.journal.ret(restored.returnId);
        const imported = held?.burnRequest === restored.burnRequest;
        if (next === 'burn') {
          const finished = burn(reopened, 'coin', undefined, undefined, policy);
          if (imported) { await finished; finishedBurns++; }
          else await assert.rejects(finished);
        }
        else await restoreReturn(reopened, file, policy);
        const record = (await reopened.bridge.journal.ret(restored.returnId))!;
        const refusal = { rule: 'CapacityPreflight', message: /restored without the return's earlier attempts|Import the backup into a fresh wallet directory/ };
        if (record.burned) await assert.rejects(recoverStep(reopened, record, policy), refusal);
        else assert.equal(record.status, 'planned');
        // Whatever the record says, this journal never counts as the one that signed the burn.
        const origin = await reopened.bridge.journal.restoredJournal(cfg.chainId, record).catch((e: Error) => e.message);
        assert.match(origin!, /^0x[0-9a-f]{64}$|Import the backup into a fresh wallet directory/);
        assert.equal(signed.mock.callCount(), 0);
      }
    }
    assert.ok(finishedBurns >= 2, `burn finished ${finishedBurns} interrupted imports`);

    // A first import that fails before it stores the return leaves no name behind, so it can be repeated.
    const retried = await open('retried', rpc);
    const interrupted = t.mock.method(retried.bridge.journal, 'markImported', async () => { throw new Error('interrupted import'); });
    await assert.rejects(restoreReturn(retried, file, policy), /interrupted import/);
    interrupted.mock.restore();
    assert.equal(await retried.bridge.journal.store.get(marker), null);
    await restoreReturn(retried, file, policy);
    assert.match((await retried.bridge.restoredConsent(unhex(restored.returnId)))!.journal, /^0x[0-9a-f]{64}$/);
  }
  assert.equal((await recoverStep(relay, restored, terms)).state, 'checkpoint');
  const output = await recoverStep(relay, restored, terms);
  assert.equal(output.state, 'paid');
  for (const call of offered.mock.calls) authorize(call.arguments[0]);
  const { earlierFees } = terms.renewal!.restored!;
  assert.ok(typeof earlierFees === 'bigint' && unseenFees <= earlierFees);
  assert.ok(authorized() - unseenFees <= terms.feeBudget, `authorized ${authorized() - unseenFees} wei of the approved ${terms.feeBudget}`);
  const paid = (await relay.bridge.journal.ret(restored.returnId))!;
  assert.deepEqual(unhex(paid.eta!), eta);
  assert.deepEqual(paid.recovery, restored.recovery);
  // A certified payment needs no payer terms, here or on another fresh copy.
  assert.equal((await recoverStep(relay, restored, policy)).state, 'paid');
  assert.equal(await relay.bridge.restoredConsent(unhex(restored.returnId)), undefined);
  assert.equal((await restoreReturn(await open('after payment'), file, policy)).status, 'paid');
  if (emptied) assert.equal((await restoreReturn(emptied, file, policy)).status, 'paid');
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
});

for (const scenario of ['original', 'copied', 'old-form'] as const) test({
  original: 'an ordinary qualified payout replays its staged packet after a restart and waits out high fees',
  copied: 'a copied journal replays its indexed ordinary payout with zero replacements',
  'old-form': 'a qualified return from before the payer budget only reconciles its certified payment',
}[scenario], { timeout: 90_000 }, async (t) => {
  const { holder, open, chain, cfg, rec, main, file, eta, policy, rpc, paidEvents } = await burned(t, { ordinary: true, maxReplacementsPerNonce: scenario === 'copied' ? 0 : 2 });
  const copied = scenario === 'copied';
  const device = copied ? 'late-device' : 'holder';
  const relay = copied ? await open(device, rpc, { seed: key('holder') }) : holder;
  if (copied) await restoreReturn(relay, file, policy);
  const id = unhex(rec.returnId);
  const script = chain.coldCall!;
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault)) return script(vault, to, data);
    vault.redeem(main.eta, main.minSegment, new Uint8Array(), { ret: verdictAbi(main) });
    return [];
  };
  let terms = policy;
  if (copied) {
    await assert.rejects(relay.bridge.submitRedeem(id, relay.signer, ordinaryPayout(relay, rec, policy)), /restored without the return's earlier attempts/);
    terms = await restoredTerms(relay, rec, policy, 'unknown');
  }
  // The SDK enforces the budget on its own, without the wallet's admission callback.
  const submit = (w: Wallet, approved = terms) => w.bridge.submitRedeem(id, w.signer, { ...ordinaryPayout(w, rec, approved), admit: undefined });
  const overspend = (w: Wallet) => {
    const maxima = w.bridge.journal.holderFeeMaxima.bind(w.bridge.journal);
    return t.mock.method(w.bridge.journal, 'holderFeeMaxima', async (...args: Parameters<typeof maxima>) =>
      (await maxima(...args)).set(BigInt(rec.recovery!.admission!.startingNonce) - 1n, 10n ** 15n));
  };
  const schema = async (value?: typeof B1_ADMISSION_SCHEMA) => {
    const saved = (await relay.bridge.journal.retForUpdate(rec.returnId))!;
    if (value) saved.recovery!.admission!.schema = value;
    else delete (saved.recovery!.admission as { schema?: string }).schema;
    await relay.bridge.journal.putReturn(saved);
  };
  const sign = t.mock.method(relay.signer, 'signTransaction');
  const offered = t.mock.method(relay.bridge.evm, 'sendRaw');
  if (scenario === 'old-form') {
    await schema();
    await assert.rejects(submit(relay), /predates the payer budget/);
    await assert.rejects(recoverStep(relay, (await relay.bridge.journal.ret(rec.returnId))!, policy), /predates the payer budget/);
    assert.equal(sign.mock.callCount() + offered.mock.callCount(), 0);
    await schema(B1_ADMISSION_SCHEMA);
  }
  const exceeded = copied ? /needs a fee budget of \d+ wei.* the renewed payer authorization allows/ : /needs a fee budget of \d+ wei.* the original payer authorization allows/;
  let extra = overspend(relay);
  await assert.rejects(submit(relay), exceeded);
  extra.mock.restore();
  assert.equal(sign.mock.callCount(), 0);
  const index = relay.bridge.journal.indexDurableSend.bind(relay.bridge.journal);
  const stop = t.mock.method(relay.bridge.journal, 'indexDurableSend', async (raw: Uint8Array) => {
    await index(raw);
    // The holder's own journal also indexes its deposit again.
    if (sign.mock.callCount() > 0) throw new Error('interrupted after indexing');
  });
  await assert.rejects(submit(relay), /interrupted after indexing/);
  stop.mock.restore();
  assert.equal(sign.mock.callCount(), 1);
  assert.equal(offered.mock.callCount(), 0);
  const staged = await relay.bridge.journal.stagedB1Payout(rec.returnId);
  if (staged?.route !== 'ordinary') assert.fail('missing recoverable ordinary payout');
  const tx = decodeSignedTx(unhex(staged.send.raw));
  assert.equal(tx.request.maxFeePerGas, 2n * 7n + 1n);
  const { store } = relay.bridge.journal;
  const scope = `${cfg.chainId}/${hx(relay.signer.address).slice(2)}/${rec.domain.slice(2)}/${rec.returnId.slice(2)}`;
  const marker = `nb2/payer-fee-index/v2/${scope}`;
  assert.equal(await store.get(marker), '1');
  if (process.env.NB2_WRITE_B1_NATIVE_SEND_FIXTURE === '1' && scenario === 'original') {
    const keys = [marker, `nb2/payer-sends/v1/${scope}`,
      ...await store.list(`nb2/payer-bids/v1/${scope}/`), ...await store.list(`nb2/payer-fees/v1/${scope}/`)];
    const rows = Object.fromEntries(await Promise.all(keys.map(async (k) => [k, await store.get(k)])));
    writeFileSync(new URL('../tests/nb2-journal/b1-ts-native-send.json', import.meta.url),
      JSON.stringify({ record: rec, raw: staged.send.raw, rows }, null, 2) + '\n');
  }
  const restarted = await open(device, rpc, { seed: key('holder') });
  t.mock.method(restarted.signer, 'signTransaction', async () => assert.fail('must use the pending payout'));
  const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
  if (scenario === 'old-form') {
    await schema();
    await assert.rejects(submit(restarted), /predates the payer budget/);
    assert.equal((await recoverStep(restarted, (await restarted.bridge.journal.ret(rec.returnId))!, policy)).state, 'route-blocked');
    assert.equal(send.mock.callCount(), 0);
    await chain.call('eth_sendRawTransaction', [staged.send.raw]);
    assert.equal((await restarted.bridge.reconcile(id)).state, 'paid');
    assert.equal(send.mock.callCount(), 0);
    return;
  }
  if (copied) await assert.rejects(submit(restarted, policy), /this saved payout requires renewed B1 payer authorization/);
  for (const baseFee of [100n, 7n]) {
    chain.baseFeePerGas = baseFee;
    await chain.mine([]);
    await chain.mine([]);
    if (baseFee > 7n) await assert.rejects(submit(restarted), /Wait for fees to fall or raise the caps/);
  }
  extra = overspend(restarted);
  await assert.rejects(submit(restarted), exceeded);
  extra.mock.restore();
  assert.equal(send.mock.callCount(), 0);
  send.mock.mockImplementationOnce(throttled('interrupted broadcast'));
  assert.equal((await submit(restarted)).state, 'pending');
  await submit(restarted);
  assert.equal((await restarted.bridge.reconcile(id)).state, 'paid');
  assert.equal(send.mock.callCount(), 2);
  for (const call of send.mock.calls) assert.equal(hx(call.arguments[0]), staged.send.raw);
  assert.deepEqual(main.eta, eta);
  assert.equal(paidEvents(), 1);
});

for (const mixed of [false, true]) test(mixed ? 'an ordinary payout after a failed Run stays within one fee budget at signing and at replay'
  : 'recovery counts lost signatures, failed Runs and refused requests in one budget across renewals', { timeout: 120_000 }, async (t) => {
  const { holder: relay, open, chain, cfg, rec, main, policy, rpc, deployment } = await burned(t, { ordinary: true, maxReplacementsPerNonce: 1 });
  const device = 'holder';
  const sign = t.mock.method(relay.signer, 'signTransaction');
  const offer = t.mock.method(relay.bridge.evm, 'sendRaw');
  const first = { ...policy, renewal: { returnId: rec.returnId, maxReplacementsPerNonce: 1 } };
  /** Stop after the signer returned a usable packet and before the wallet stores it. */
  const loseSignature = async (): Promise<Uint8Array> => {
    const staging = t.mock.method(relay.bridge.journal, 'stageB1Payout', async () => { throw new Error('interrupted before staging'); });
    await assert.rejects(recoverStep(relay, rec, first), /interrupted before staging/);
    staging.mock.restore();
    assert.equal(await relay.bridge.journal.stagedB1Payout(rec.returnId), undefined);
    const raw = await sign.mock.calls.at(-1)!.result!;
    const { request } = decodeSignedTx(raw);
    const fees = await relay.bridge.journal.holderFeeMaxima(rec, cfg.chainId, relay.signer.address, false);
    assert.equal(fees.get(request.nonce), request.gas * request.maxFeePerGas);
    return raw;
  };
  // The retry below uses the same nonce, so the exact budgets that follow count it once.
  await loseSignature();
  assert.equal(offer.mock.callCount(), 0);
  offer.mock.mockImplementationOnce(throttled('leave first bid pending'));
  assert.equal((await recoverStep(relay, rec, first)).state, 'pending');
  const lower = decodeSignedTx(offer.mock.calls[0].arguments[0]);
  const { store } = relay.bridge.journal;
  const marker = `nb2/payer-fee-index/v2/${cfg.chainId}/${hx(lower.from).slice(2)}/${rec.domain.slice(2)}/${rec.returnId.slice(2)}`;
  assert.ok(await store.putIf(marker, '1', ''));
  await assert.rejects(open(device), /journal is from an unsupported pre-release wallet version\. Start a fresh wallet with the current version/);
  assert.ok(await store.putIf(marker, '', '1'));
  const market = relay.bridge.evm.fees.bind(relay.bridge.evm);
  const raisedTip = t.mock.method(relay.bridge.evm, 'fees', async () => ({ ...await market(), priority: 2n }));
  const script = chain.coldCall!;
  chain.coldCall = async (...args) => {
    if (eq(args[1], deployment.recovery) && !chain.simulating) throw new Nb2Error('PayoutFailed');
    return script(...args);
  };
  assert.equal((await recoverStep(relay, rec, first)).state, 'retry');
  raisedTip.mock.restore();
  const failed = decodeSignedTx(offer.mock.calls[1].arguments[0]);
  assert.equal(failed.request.nonce, lower.request.nonce);
  assert.deepEqual(failed.request.data, lower.request.data);
  assert.ok(failed.request.maxFeePerGas >= replacementBid(lower.request.maxFeePerGas));
  let spent = failed.request.gas * failed.request.maxFeePerGas;
  if (mixed) {
    // The signer's lost packet lands anyway. Only its reservation records the fee.
    const raw = await loseSignature();
    await chain.call('eth_sendRawTransaction', [hx(raw)]);
    const { request } = decodeSignedTx(raw);
    assert.equal(await relay.bridge.evm.nonce(relay.signer.address), request.nonce + 1n);
    spent += request.gas * request.maxFeePerGas;
  }
  chain.coldCall = async (vault, to, data) => {
    if (!eq(to, cfg.vault)) return script(vault, to, data);
    vault.redeem(main.eta, main.minSegment, new Uint8Array(), { ret: verdictAbi(main) });
    return [];
  };

  const restarted = await open(device);
  const plan = rec.recovery!;
  const id = unhex(rec.returnId);
  const replacement = { ...first, renewal: { ...first.renewal, maxReplacementsPerNonce: 2 } };
  const ordinaryOptions = { ...ordinaryPayout(restarted, rec, replacement), admit: undefined };
  const { gasLimit } = await restarted.bridge.buildRedeem(id, ordinaryOptions.envelope);
  const ordinaryBudget = spent + BigInt(plan.totalFee);
  const submit = (w: Wallet, feeBudget: bigint) => w.bridge.submitRedeem(id, w.signer,
    { ...ordinaryOptions, erc20Policy: { ...ordinaryOptions.erc20Policy!, feeBudget } });
  const stop = t.mock.method(restarted.signer, 'signTransaction', async () => {
    throw new WalletError('SigningDeclined', 'ordinary exact budget reached the signer');
  });
  for (const budget of [spent + gasLimit * 15n, ordinaryBudget - 1n]) {
    await assert.rejects(submit(restarted, budget), /needs a fee budget of \d+ wei.* the renewed payer authorization allows/);
  }
  assert.equal(stop.mock.callCount(), 0);
  await assert.rejects(submit(restarted, ordinaryBudget), /ordinary exact budget reached the signer/);
  assert.equal(stop.mock.callCount(), 1);
  stop.mock.restore();
  if (mixed) {
    // The refused request reserved this nonce at the same fee, so each retry still fits the exact budget.
    for (const [step, message] of [['stageB1Payout', 'interrupted after signing'], ['retainPayerSend', 'interrupted after staging']] as const) {
      const interrupted = t.mock.method(restarted.bridge.journal, step, async () => { throw new Error(message); });
      await assert.rejects(submit(restarted, ordinaryBudget), new RegExp(message));
      interrupted.mock.restore();
      assert.equal(!!await restarted.bridge.journal.stagedB1Payout(rec.returnId), step === 'retainPayerSend');
    }
    const replaying = await open(device, rpc);
    t.mock.method(replaying.signer, 'signTransaction', async () => assert.fail('must replay the saved payout'));
    const sent = t.mock.method(replaying.bridge.evm, 'sendRaw');
    await assert.rejects(submit(replaying, ordinaryBudget - 1n), /needs a fee budget of \d+ wei.* the renewed payer authorization allows/);
    assert.equal(sent.mock.callCount(), 0);
    await submit(replaying, ordinaryBudget);
    assert.equal((await replaying.bridge.reconcile(id)).state, 'paid');
    assert.equal(sent.mock.callCount(), 1);
    return;
  }
  // The refused ordinary request keeps its nonce reserved at its own fee, or the Run's cap if that is higher.
  const send = t.mock.method(restarted.bridge.evm, 'sendRaw');
  let low = spent;
  let high = spent + BigInt(plan.totalFee);
  send.mock.mockImplementation(throttled('leave exact-funded bid pending'));
  // Keep the signer closed for every probe, including those that refuse before reaching it.
  const probe = t.mock.method(restarted.signer, 'signTransaction', async () => { throw new WalletError('SigningDeclined', 'probe'); });
  while (high - low > 1n) {
    const feeBudget = (low + high) / 2n;
    const error = await recoverStep(restarted, rec, { ...replacement, feeBudget }).catch((e: Error) => e) as Error;
    if (/probe/.test(error.message)) high = feeBudget;
    else {
      assert.match(error.message, /the renewed payer authorization allows/);
      low = feeBudget;
    }
  }
  probe.mock.restore();
  const exact = { ...replacement, feeBudget: high };
  assert.equal((await recoverStep(restarted, rec, exact)).state, 'pending');
  const resumed = await open(device);
  const replay = t.mock.method(resumed.bridge.evm, 'sendRaw');
  await assert.rejects(recoverStep(resumed, rec, { ...exact, feeBudget: high - 1n }), /needs a fee budget of \d+ wei.* the renewed payer authorization allows/);
  assert.equal(replay.mock.callCount(), 0);
  assert.equal((await recoverStep(resumed, rec, exact)).state, 'checkpoint');
  assert.deepEqual(replay.mock.calls[0].arguments[0], send.mock.calls[0].arguments[0]);
});

test('a repartitioned portable Complete indexes its receipt sequence and the original accounting count', async (t) => {
  const { holder, open, chain, cfg, deployment, rec, dir, file, policy, paidEvents } = await burned(t, { advanceBatch: 3 });
  assert.deepEqual(rec.recovery!.runCuts, [2]);
  const peer = await open('peer');
  chain.fund(peer.signer.address, 10n ** 18n);
  const session = await RecoverySession.create(chain.gamma, evidenceOf(unhex(rec.burned!)),
    new RecoveryAuthority(holder.trust, async () => undefined), PRODUCTION_PARAMS, deployment);
  const certifyRun = async (nonce: bigint, packet: Awaited<ReturnType<RecoverySession['run']>>) => {
    const tx = await signTx(peer.signer, { chainId: cfg.chainId, nonce, to: deployment.recovery, data: packet.calldata,
      gas: 1_000_000n, value: 0n, maxFeePerGas: 20n, maxPriorityFeePerGas: 2n });
    await chain.mine([tx.raw]);
    await chain.mine([]);
    const proof = await recoveryRpcSource(holder.bridge.evm, tx.hash)(deployment.recovery, packet.event);
    return { tx, proof };
  };
  const progress = await certifyRun(0n, await session.run(0, 1, holder.trust));
  const complete = await certifyRun(1n, await session.run(1, 1, holder.trust, { seq: 1n, receipt: progress.proof }));
  const proof = await session.verifyComplete(holder.trust, complete.proof, 2n);
  const portable = join(dir, 'repartitioned-complete.json');
  writeFileSync(portable, JSON.stringify({
    ...JSON.parse(readFileSync(file, 'utf8')),
    terminal: rec.burned,
    complete: { seq: '2', location: { txHash: hx(complete.tx.hash), blockNumber: String(proof.blockNumber),
      blockHash: hx(proof.blockHash), txIndex: String(proof.txIndex), logIndex: String(proof.logIndex), proof: hx(proof.encoded) } },
  }), { mode: 0o600 });
  const reader = await open('holder');
  const restored = await restoreReturn(reader, portable, policy);
  await sealOthers(chain, await open('unrelated sealer'), 3);
  assert.equal((await recoverStep(reader, restored, policy)).state, 'checkpoint');
  const store = reader.bridge.journal.store;
  const keys = await store.list('nb2/payer-progress/v2/');
  const index = await Promise.all(keys.map(async (key) => JSON.parse((await store.get(key))!)));
  const [completeRow, advanceRow] = index.sort((a, b) => Number(a.completed) - Number(b.completed));
  assert.equal(completeRow.completed, '1');
  assert.equal(completeRow.sequence, '2');
  assert.equal(advanceRow.completed, '2');
  assert.equal(advanceRow.sequence, '3');
  assert.equal(advanceRow.covered, '3');
  const latest = await reader.bridge.journal.finalizedRecoveryProgress(cfg.chainId, restored,
    (block, hash) => reader.bridge.evm.isFinalizedBlock(block, hash));
  assert.equal(latest?.completed, 2n);
  assert.equal(latest?.sequence, 3n);
  const reopened = await open('holder');
  assert.equal((await recoverStep(reopened, restored, policy)).state, 'paid');
  assert.equal((await recoverStep(reopened, restored, policy)).state, 'paid');
  assert.equal(paidEvents(), 1);
});

test('after a peer Complete, the wallet restarts after a long gap, rebids its exact lower Run and reads every signed hash', { timeout: 120_000 }, async (t) => {
  const { holder, open, chain, rec, file, policy, dir, rpcOn, paidEvents } = await burned(t, { maxReplacementsPerNonce: 1, settlementRetries: 4 });
  const first = t.mock.method(holder.bridge.evm, 'sendRaw');
  first.mock.mockImplementationOnce(throttled('interrupted send'));
  assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
  const original = decodeSignedTx(first.mock.calls[0].arguments[0]);
  // An earlier SDK version could sign on a copied journal. Its saved packet needs consent before it is offered again.
  await holder.bridge.journal.markRestored(rec.returnId as `0x${string}`);
  const unapproved = (w: Wallet) => assert.rejects(recoverStep(w, rec, policy), /restored without the return's earlier attempts/);
  await unapproved(holder);
  assert.equal(first.mock.callCount(), 1);
  const peer = await open('peer-device');
  chain.fund(peer.signer.address, 10n ** 18n);
  // The route spends only a certified balance.
  for (let i = 0; i < 2; i++) await chain.mine([]);
  const peerRecord = await restoreReturn(peer, file, policy);
  assert.equal((await recoverStep(peer, peerRecord, await restoredTerms(peer, peerRecord, policy))).state, 'checkpoint');
  const portable = join(dir, 'peer-complete.json');
  await publishReturnBackup(peer, peerRecord, portable);
  await restoreReturn(holder, portable, policy);

  // The wallet comes back much later, and its RPC no longer serves the headers in between.
  const { number: verified } = (await holder.bridge.journal.certifiedHead())!;
  const left = chain.blocks.length;
  for (let i = 0; i < 100; i++) await chain.mine([]);
  const back = chain.blocks.length;
  const rpc = rpcOn(chain);
  const relay = await open('holder', { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const answer = await rpc.call<{ number?: string } | null>(method, params);
    const number = /^eth_getBlockBy/.test(method) ? Number(answer?.number ?? 0) : 0;
    return (number >= left && number < back - 2 ? null : answer) as T;
  } });
  const offer = t.mock.method(relay.bridge.evm, 'sendRaw');
  const market = relay.bridge.evm.fees.bind(relay.bridge.evm);
  const tip = t.mock.method(relay.bridge.evm, 'fees', async () => ({ ...await market(), priority: 2n }));
  const sign = t.mock.method(relay.signer, 'signTransaction');
  // The saved bid is now too low, so this would sign a replacement.
  await unapproved(relay);
  assert.equal(sign.mock.callCount() + offer.mock.callCount(), 0);
  const terms = await restoredTerms(relay, rec, policy, 'unknown');
  const reads = t.mock.method(relay.bridge.evm, 'receipt');
  offer.mock.mockImplementationOnce(throttled('interrupted replacement'));
  assert.equal((await recoverStep(relay, rec, terms)).state, 'pending');
  const replacement = decodeSignedTx(offer.mock.calls[0].arguments[0]);
  assert.deepEqual(replacement.request, { ...original.request, maxFeePerGas: replacementBid(original.request.maxFeePerGas),
    maxPriorityFeePerGas: replacementBid(original.request.maxPriorityFeePerGas) });
  tip.mock.restore();
  assert.equal((await recoverStep(relay, rec, terms)).state, 'pending');
  assert.deepEqual(offer.mock.calls[1].arguments[0], offer.mock.calls[0].arguments[0]);
  assert.ok((await relay.bridge.journal.certifiedHead())!.number >= verified + 100n);
  assert.equal(sign.mock.callCount(), 1, 'the interrupted replacement is replayed without another signature');
  for (const hash of [original.hash, replacement.hash]) assert.ok(reads.mock.calls.some((call) => eq(call.arguments[0], hash)));
  assert.equal((await recoverStep(relay, rec, terms)).state, 'paid');
  assert.equal(paidEvents(), 1);
});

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

for (const wuct of [false, true]) for (const oversizedIndex of [0, 2]) test(
  `continuation authenticates the whole archived suffix and settles with oversized seal ${oversizedIndex} for ${wuct ? 'ERC20' : 'native'}`, async (t) => {
  const production = wuct;
  const params = production ? PRODUCTION_PARAMS : TEST_PARAMS;
  const { w, open, chain, cfg, deployment } = await setup(t, false, production, wuct);
  const release = w.release.recovery as { ranges: { max: { entry: string; gaps: number } }[]; signingWindows?: object };
  if (wuct) release.signingWindows = { progressWindowMs: '1000', maxRunCalls: 32, advanceWindowMs: '1000' };
  const policy = wuct ? { ...caps, feeWindowMs: 1_000_000n } : caps;
  release.ranges = release.ranges.filter(({ max }) => max.entry === 'run' || max.gaps <= 2);
  const { eta } = await burn(w, 'coin', undefined, undefined, policy);
  const rec = await w.returnRecord('coin');
  const evidence = evidenceOf(unhex(rec.burned!));
  const session = await RecoverySession.create(chain.gamma, evidence, new RecoveryAuthority(w.trust, async () => undefined), params, deployment);
  const verdict = await verifyReturn(chain.gamma, evidence, w.trust, params);
  const complete = await session.run(0, session.operationCount, w.trust);
  chain.coldCall = async (_vault, to, data) => {
    if (!eq(to, deployment.recovery)) return;
    assert.deepEqual(data, complete.calldata);
    return [{ address: to, topics: complete.event.topics, data: complete.event.data }];
  };
  const checkpoint = await recoverStep(w, rec, policy);
  assert.equal(checkpoint.state, 'checkpoint');
  assert.ok('txHash' in checkpoint);
  const completion = await recoveryRpcSource(w.bridge.evm, checkpoint.txHash)(deployment.recovery, complete.event);

  await sealTestSegments(chain, await open('shared-seal-producer'), 3, [BigInt(oversizedIndex)],
    wuct ? 14_200 : LIMITS.receiptLeafNodeBytes);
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
    const counterfeitIds = Array.from({ length: Number(cfg.K) }, (_, i) => u256(BigInt(i + 1)));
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
      await assert.rejects(recoverStep(w, rec, policy), error);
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
    await assert.rejects(recoverStep(w, rec, policy), /no SegmentSealed log of segment 2/);
    chain.faults.hideSegments.clear();
    const call = w.bridge.evm.rpc.call.bind(w.bridge.evm.rpc);
    const corrupt = t.mock.method(w.bridge.evm.rpc, 'call', async (method: string, params: unknown[]) => {
      const answer = await call(method, params);
      if (method !== 'eth_getProof') return answer;
      const proof = answer as { accountProof: string[] };
      return { ...proof, accountProof: ['0xc0'] };
    });
    await assert.rejects(recoverStep(w, rec, policy), /certified state proof does not verify/);
    corrupt.mock.restore();
    const state = await w.bridge.evm.vaultState(cfg.vault);
    const ahead = t.mock.method(w.bridge.evm, 'vaultState', async () => ({ ...state, segment: state.segment + 1n }));
    await assert.rejects(recoverStep(w, rec, policy), { reason: 'CompanionUnknown' });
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
  const advanced = await recoverStep(w, rec, policy);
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
    vault.redeem(eta, 0n, history.history, { ret: verdictAbi({ ...verdict, asset: ASSET_UCT }) });
    return [];
  };
  const send = t.mock.method(w.bridge.evm, 'sendRaw');
  const paid = await recoverStep(w, rec, policy);
  assert.equal(paid.state, 'paid');
  const sends = send.mock.callCount();
  const repeated = await recoverStep(w, rec, policy);
  assert.deepEqual(repeated, paid);
  assert.equal(send.mock.callCount(), sends);
  assert.equal(chain.vault.events.filter((e) => e.name === 'Paid' && eq(e.eta, eta)).length, 1);
  assert.equal(chain.vault.q, 0n);
});

for (const wuct of [false, true]) test(
  `a ${wuct ? 'WUCT' : 'native'} settlement that closes the 64-payment segment stays paid while another seal arrives before certification`, async (t) => {
  const { holder, open, chain, rec, policy, paidEvents } = await burned(t, { wuct });
  await reachSettlement(holder, rec, policy);
  const sealer = await open('sealer');
  await sealOthers(chain, sealer, 2);
  // Leave the next segment one payment short so the settlement itself is the 64th payment and seals it.
  await vaultCalls(chain, sealer, [(vault) => (payOthers(chain, sealer, vault, 0n, chain.vault.cfg.K - 1n), [])]);
  const beforeSegment = chain.vault.c;
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  chain.autoMine = false;
  assert.equal((await recoverStep(holder, rec, policy)).state, 'pending');
  assert.equal(sent.mock.callCount(), 1);
  const raw = sent.mock.calls[0].arguments[0];
  const { hash } = decodeSignedTx(raw);
  const blockNumber = BigInt(chain.blocks.length);
  await chain.mineUncertified();
  assert.equal(chain.vault.c, beforeSegment + 1n, 'the settlement closed the 64-payment segment');
  assert.equal(chain.blocks[Number(blockNumber)].uc, null, 'the payment block is not certified yet');
  const uncertified = await recoverStep(holder, rec, policy);
  assert.deepEqual(uncertified, { state: 'pending', txHash: hash });
  assert.equal(sent.mock.callCount(), 1);
  chain.autoMine = true;
  // This seal lands as the certifying child of the payment block.
  await sealOthers(chain, sealer, 1);
  assert.equal(chain.vault.c, beforeSegment + 2n, 'another seal arrived while the payment was awaiting certification');
  assert.ok(chain.blocks[Number(blockNumber)].uc, 'the final payment is in a certified block');
  const paid = await recoverStep(holder, rec, policy);
  assert.deepEqual(paid, { state: 'paid', txHash: hash, blockNumber });
  assert.equal(paidEvents(), 1);
  assert.equal(sent.mock.callCount(), 1);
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
    await sealTestSegments(chain, await open('two-wide-seals'), 2, [0n, 1n]);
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

test('reopen refuses a head below the highest verified block before signing or broadcasting', async (t) => {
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
  await assert.rejects(recoverStep(reopened, rec, caps), /behind the highest verified block/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);

  // A different certified hash at the retained height must also refuse.
  while (BigInt(older.blocks.length) <= newHead.header.number + 1n) await older.mine([]);
  const conflict = await reopened.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  assert.equal(conflict.header.number, newHead.header.number);
  assert.notDeepEqual(conflict.hash, newHead.hash);
  await assert.rejects(recoverStep(reopened, rec, caps), /conflicting certified execution heads/);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

for (const conflictFirst of [true, false]) test(`reopen refuses a conflict with the highest verified block from the ${conflictFirst ? 'first' : 'second'} reader despite a newer head`, async (t) => {
  const { w, open, chain, rpc, rpcOn } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  const fork = chain.fork();
  await sealTestSegments(chain, await open('anchor-seal-producer'), 1);
  const retained = await w.bridge.evm.certifiedExecutionHead(w.bridge.cfg, w.trust);
  const unavailable = t.mock.method(w.bridge.evm, 'vaultHeadAt', async () => { throw new Error('proof unavailable'); });
  await assert.rejects(recoverStep(w, rec, caps), /proof unavailable/);
  unavailable.mock.restore();

  const saved = (await w.bridge.journal.certifiedHead())!;
  assert.deepEqual([saved.number, saved.hash], [retained.header.number, retained.hash]);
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
    reason: 'ProviderFault', message: /conflicting certified execution heads/,
  });
  assert.deepEqual(await reopened.bridge.journal.certifiedHead(), saved);
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

test('Run uses the certified endpoint when the unsigned vault read omits an oversized seal', async (t) => {
  const { w, open, chain, cfg } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const rec = await w.returnRecord('coin');
  await sealTestSegments(chain, await open('run-seal-producer'), 1, [0n]);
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
  await sealTestSegments(chain, await open('previous-buffer-producer'), 2, [1n]);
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
  const receipt = await receive(other, 'coin', token, 0);
  assert.match(receipt, /ordinary gap proofs.*minimum recovery packets/);
  assert.match(receipt, /Ownership verified.*already spent in another wallet is unknown/);
  assert.equal(other.entry('coin').amount, '19');
  await assert.rejects(receive(other, 'fresh-label', token, 0), /already recorded as coin/);
  const sentBack = await transfer(other, 'coin', 'back', 0, w.ownerPub(0));
  const restored = await open('receiver');
  await assert.rejects(receive(restored, 'after-spending', token, 0, true), /already recorded as coin/);
  assert.equal(restored.has('after-spending'), false);
  const secondDevice = await open('receiver-copy', undefined, {seed: key('receiver'), aggregator: {
    certify: (request) => aggregator.certify(request),
    lookupCertifiedSpend: async (sid) => aggregator.certified.get(hx(sid).slice(2)),
  }});
  await assert.rejects(receive(secondDevice, 'elsewhere', token, 0, true), /certified evidence shows this payment state was already spent/);
  assert.equal(secondDevice.has('elsewhere'), false);
  const returned = await receive(w, 'returned', sentBack, 0);
  assert.match(returned, /Ownership verified/);
  assert.equal(w.entry('returned').amount, '19');
});

/** Set the payer rules of an ERC20 return for a UCT burn, whose lineage still verifies as UCT. */
function payAsErc20(w: Wallet, erc20: NonNullable<Config['erc20']>): void {
  const { cfg } = w.bridge;
  const settle = w.bridge.settleReturnSeals.bind(w.bridge);
  w.bridge.settleReturnSeals = async (returnId, terms) => {
    const held = cfg.erc20;
    cfg.erc20 = undefined;
    try {
      return await settle(returnId, terms);
    } finally {
      cfg.erc20 = held;
    }
  };
  cfg.erc20 = erc20;
}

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
  payAsErc20(w, { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins });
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
  payAsErc20(w, { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins });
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
  payAsErc20(w, { token: new Uint8Array(20).fill(1), generation: deployment.salt, pins: deployment.pins });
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
  payAsErc20(w, erc20);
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
  payAsErc20(w, erc20);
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
  // The packet's proofs share one certificate, so its calldata isn't that of the first plan.
  const { data } = decodeSignedTx(unhex(paid.sends[0].raw!)).request;
  assert.equal(BigInt(paid.sends[0].gas), 1_721_000n + 16n * BigInt(data.length));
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
  const specification = DEADLINE_TERMS_SPECIFICATION;
  const envelope = { qualification: 'unqualified', bounds: null, binding: { specification } };
  const raw = Buffer.from(JSON.stringify({ ...release, status: 'testnet-provisional', realValueAuthorized: false,
    bridge: { sources: { 'native-bridge-plugins': 'f153a9914c12d12382bef8de5a6da62908b86a3c' } },
    deployment: { ...release.deployment, fundingQualified: false }, profile: { specification }, feeEnvelope: envelope, peakWindowEnvelope: envelope,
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
  const readOnly = await open('read-only device', connectionOf({ ...connection, release: unmarked, releaseSha256: hx(sha256(readFileSync(unmarked))).slice(2) }));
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
  await assert.rejects(cli('init without pin', ['init', '--key-env', 'FIXTURE_RELAY_PAYER']), { stderr: /independent SHA-256 pin/ });
  await cli('init with pin', ['init', '--key-env', 'FIXTURE_RELAY_PAYER', '--release-sha256', pin]);
  assert.equal(JSON.parse(readFileSync(join(dir, 'init with pin', 'config.json'), 'utf8')).releaseSha256, pin);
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
  const { w, open, rpc, root, chain, aggregator, deployment, dir, manifest } = await setup(t);
  await burn(w, 'coin', undefined, undefined, caps);
  const burnt = await w.returnRecord('coin');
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

  roundAtLeast(next.trust.history.tip!.epochStartRound);
  Object.assign(aggregator, { root: next, epoch: 2n });
  await chain.importEpoch(next);
  const rec = await author.bridge.settleReturnSeals(unhex(burnt.returnId), {
    calibration: { pins: deployment.pins, runtimeHash: deployment.runtimeHash, ranges: changed.recovery.ranges.map((r: { execution: string }) => ({ ...r, execution: BigInt(r.execution) })) } });
  await author.bridge.evm.proveHistoryRecord(author.bridge.cfg, author.trust, 2n);
  const session = await RecoverySession.create(chain.gamma, unhex(rec.burned!), new RecoveryAuthority(author.trust, async () => undefined), TEST_PARAMS, deployment);
  const packet = await session.run(0, session.operationCount, author.trust);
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
  // the ordinary payout asked for all proofs in one certificate, and the session starts from those
  const joined = evidenceOf(unhex((await payer.bridge.journal.ret(rec.returnId))!.burned!));
  const session = await RecoverySession.create(chain.gamma, joined, new RecoveryAuthority(payer.trust, async () => undefined), TEST_PARAMS, deployment);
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
  assert.deepEqual(evidenceOf(unhex(paid.burned!)), joined);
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
  // The certified table rejects the changed recovery before a packet can be resumed.
  const staleSend = t.mock.method(EvmReader.prototype, 'sendRaw');
  const staleSimulation = t.mock.method(EvmReader.prototype, 'checkReturnImport');
  await assert.rejects(open('unmined-run'), { reason: 'BadDeployment', message: /certified genesis bridge table/ });
  assert.equal(staleSimulation.mock.callCount(), 0);
  assert.equal(staleSend.mock.callCount(), 0);
  staleSimulation.mock.restore();
  staleSend.mock.restore();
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
  send.mock.mockImplementationOnce(throttled('rate limit'));
  assert.deepEqual(await recoverStep(restarted, relayed, caps), { state: 'pending', txHash: originalTx.hash });
  assert.equal(send.mock.callCount(), 1);
  assert.ok(receipt.mock.calls.some(({ arguments: [hash] }) => eq(hash, originalTx.hash)));
  assert.deepEqual(send.mock.calls[0].arguments[0], unhex(raw), 'replay preserves the exact transaction and nonce');
  assert.deepEqual(JSON.parse(readFileSync(journal, 'utf8')), saved);

  const reopened = await open('unmined-run');
  t.mock.method(reopened.signer, 'signTransaction', async () => assert.fail('must reuse the saved lower nonce'));
  const reads = t.mock.method(reopened.bridge.evm, 'receipt');
  const offer = reopened.bridge.evm.sendRaw.bind(reopened.bridge.evm);
  const offered = t.mock.method(reopened.bridge.evm, 'sendRaw');
  const retryMs = 30;
  const fail = throttled('rate limit', retryMs);
  let throttledAt = 0;
  let readsAtThrottle = 0;
  offered.mock.mockImplementationOnce(async () => {
    throttledAt = performance.now();
    readsAtThrottle = reads.mock.callCount();
    return fail();
  });
  offered.mock.mockImplementationOnce(async (packet) => {
    assert.ok(performance.now() - throttledAt >= retryMs - 1);
    assert.ok(reads.mock.calls.slice(readsAtThrottle).some(({ arguments: [hash] }) => eq(hash, originalTx.hash)));
    return offer(packet);
  }, 1);
  assert.deepEqual(await recoverStep(reopened, relayed, caps), { state: 'pending', txHash: originalTx.hash });
  assert.equal(offered.mock.callCount(), 2);
  for (const { arguments: [packet] } of offered.mock.calls) assert.deepEqual(packet, unhex(raw));
  assert.deepEqual(JSON.parse(readFileSync(journal, 'utf8')), saved);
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
          if (route === 'cold' && method === 'eth_maxPriorityFeePerGas') assert.fail('legacy replay does not quote a future bid');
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
        if (route === 'ordinary') {
          assert.equal((await run(await open('rolled-back', rolled, { seed: key('holder') }))).state, 'pending');
          assert.equal((await late.returnRecord('coin')).sends.length, (await first.returnRecord('coin')).sends.length);
        }
        assert.deepEqual(offered, [failedRaw], 'one offer of the identical signed bytes');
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

for (const acknowledged of [false, true]) test(`the wallet's own ${acknowledged ? 'acknowledged' : 'uncertain'} cold settlement replays once after its Paid block is replaced`, async (t) => {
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
  chain.autoMine = false;
  let raw!: Uint8Array;
  const interrupted: JsonRpc = { call: <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') {
      raw = unhex(params[0] as string);
      if (!acknowledged) throw new Error('offline after signing payout');
    }
    return rpc.call<T>(method, params);
  } };
  const offer = await open('holder', interrupted);
  if (acknowledged) assert.equal((await resumePayout(offer, rec, caps, false)).state, 'pending');
  else await assert.rejects(resumePayout(offer, rec, caps, false), /offline after signing payout/);
  const settle = decodeSignedTx(raw);
  if (acknowledged) await chain.mineUncertified();
  else await chain.mine([raw]);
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
  for (let i = 0; i < 3; i++) assert.equal((await resumePayout(await open('holder', rolled), rec, caps, false)).state, 'pending');
  assert.deepEqual(state.offered, [hx(raw)], 'one offer of the identical settle bytes');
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

/** Serves the trust-base history up to the epoch the root chain is in. */
const followingTrust = ({ chain, root, cfg }: Pick<Awaited<ReturnType<typeof setup>>, 'chain' | 'root' | 'cfg'>): ITrustBaseSource => ({
  getTrustBasePage: async ({ fromEpoch }) => {
    const history = (chain.certificateAuthority?.root ?? root).trust.history;
    const entries = history.entries.filter((entry) => entry.epoch >= fromEpoch);
    return encodeTrustBaseResponse({ effectiveEnd: history.tip!.epoch, endEntryId: entries.length ? await history.tip!.entryId() : null,
      entries: entries.map((entry) => entry.encode()), fromEpoch, network: cfg.network, nextEpoch: null,
      status: BigInt(entries.length ? TrustBaseStatus.OK : TrustBaseStatus.NOT_YET_AVAILABLE) });
  },
});

/**
 * 15 transfers after the deposit, whose long proofs make these 16 records fill the 32 pages of one Run to within a few hundred bytes. The
 * deposit is still held by its certificate, so its 1,032-byte witness no longer fits.
 */
async function widen(holder: Wallet, aggregator: FakeAggregator): Promise<Uint8Array> {
  let token = holder.token('coin');
  const owner = holder.owner(0);
  const end = 32 * 4096 - 200;
  let overhead = 0;
  for (let left = 15; left > 0; left--) {
    const held = token.length;
    aggregator.siblings = left === 15 ? 230 : Math.floor(((end - held) / left - overhead) / 32);
    const signed = await transferRequest(token, owner, {
      recipient: signaturePredicate(owner.publicKey), mask: key(`wide ${left}`), data: null, deadline: null,
    });
    token = appendTransfer(token, signed.tx, await aggregator.certify(signed.cd));
    if (left === 15) overhead = token.length - held - 32 * 230;
  }
  aggregator.siblings = 0;
  return token;
}

interface LongRoute {
  trustFreshnessMs?: number;
  wide?: boolean; bounds?: Parameters<typeof qualified>[1]; epochsBefore?: 'plan' | 'burn' | 'certification'; limits?: Partial<PayerPolicy>; cuts?: number[];
}

/**
 * A burned token whose route needs two Runs, in a wallet that hears of every new root epoch. Three epochs pass right before the step
 * `epochsBefore`, so that all proofs have to be replaced.
 */
async function longRoute(t: TestContext, isQualified: boolean, { wide, bounds, epochsBefore, limits, trustFreshnessMs,
  cuts = wide && (epochsBefore === 'plan' || epochsBefore === 'burn') ? [15, 2] : [16, 1] }: LongRoute = {}) {
  const world = isQualified ? await qualified(t, bounds) : await setup(t);
  const { open, rpc, chain, root, aggregator, dir } = world;
  const policy: PayerPolicy = { ...isQualified ? (world as Awaited<ReturnType<typeof qualified>>).policy : caps, ...limits };
  const reopen = () => open('holder', rpc, { trustSource: followingTrust(world), trustFreshnessMs });
  const holder = await reopen();
  let label = 'coin';
  if (wide) holder.keep('coin', await widen(holder, aggregator), 0, { amount: '19', intent: holder.entry('coin').intent });
  else for (let i = 0; i < 15; i++) {
    await transfer(holder, label, `coin-${i}`, 0);
    label = `coin-${i}`;
  }
  const epochs = async (n: number) => {
    for (let i = 0; i < n; i++) await nextRootEpoch({ root, chain, agg: aggregator });
    await holder.bridge.syncTrust();
  };
  if (epochsBefore === 'certification') t.mock.method(aggregator, 'certify').mock.mockImplementationOnce(async (request: Uint8Array) => {
    await epochs(3);
    return aggregator.certify(request);
  });
  if (epochsBefore === 'plan') await epochs(3);
  if (epochsBefore === 'burn') {
    const signed = holder.bridge.burn.bind(holder.bridge);
    t.mock.method(holder.bridge, 'burn').mock.mockImplementationOnce(async (...args: Parameters<typeof signed>) => {
      await epochs(3);
      return signed(...args);
    });
  }
  const { eta, plan } = await burn(holder, label, undefined, undefined, policy, join(dir, 'long.json'), () => undefined);
  const rec = await holder.returnRecord(label);
  assert.deepEqual(rec.recovery!.runCuts, cuts);
  const main = await holder.bridge.verifyWithTrust((trust) =>
    verifyReturn(chain.gamma, evidenceOf(unhex(rec.burned!)), trust, isQualified ? PRODUCTION_PARAMS : TEST_PARAMS));
  scriptRoute(t, world, rec, main);
  const journal = () => JSON.parse(readFileSync(join(holder.dir, `recovery-${rec.returnId.slice(2)}.json`), 'utf8'));
  const saved = async (w = holder) => (await w.bridge.journal.ret(rec.returnId))!;
  const step = async (w = holder, terms = policy) => recoverStep(w, await saved(w), terms);
  const paid = () => chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length;
  /** Finish the route and return how many steps it took. */
  const finish = async (w = holder, terms = policy) => {
    for (let steps = 1; steps < 12; steps++) if ((await step(w, terms)).state === 'paid') return steps;
    throw new Error('the route does not end');
  };
  /** The calls of the session in use that count for the payer's reserve. */
  const progress = async (w = holder) => (await w.bridge.journal.finalizedRecoveryProgress(w.bridge.cfg.chainId, await saved(w), async () => true))?.completed;
  return { ...world, holder, reopen, policy, plan: plan!.record, rec, epochs, journal, saved, step, paid, finish, progress };
}

for (const fails of [false, true]) test(fails
  ? 'a failed refresh during checkpoint verification leaves the return resumable'
  : 'a saved checkpoint can cross the freshness deadline without resending the completed Run', async (t) => {
  const window = 15 * 60_000;
  let now = 1;
  t.mock.method(performance, 'now', () => now);
  const { holder, journal, step, finish, paid } = await longRoute(t, true, { trustFreshnessMs: window });
  assert.equal((await step()).state, 'checkpoint');
  const before = journal();
  const sent = t.mock.method(holder.bridge.evm, 'sendRaw');
  const refresh = t.mock.method(holder, 'refreshAuthority');
  const create = t.mock.method(RecoverySession, 'create');
  const verify = RecoverySession.prototype.verifyEvent;
  t.mock.method(RecoverySession.prototype, 'verifyEvent', async function (this: RecoverySession, ...args: Parameters<typeof verify>) {
    const receipt = await verify.apply(this, args);
    if (now === 1) now += window + 1;
    return receipt;
  });
  if (fails) {
    refresh.mock.mockImplementationOnce(async () => { throw new Error('UTB unavailable'); });
    await assert.rejects(step(), /UTB unavailable/);
    assert.deepEqual(journal(), before);
    assert.equal(sent.mock.callCount(), 0);
  }
  assert.equal((await step()).state, 'checkpoint');
  assert.equal(refresh.mock.callCount(), fails ? 2 : 1);
  assert.equal(sent.mock.callCount(), 1);
  assert.deepEqual(journal().cuts[0], before.cuts[0]);
  assert.equal(await finish(), 1);
  assert.equal(create.mock.callCount(), 0, 'refreshing the same tip keeps the verified session');
  assert.equal(sent.mock.callCount(), 2);
  assert.equal(paid(), 1);
});

test('a session survives one epoch switch between its Runs and starts again after two', async (t) => {
  const { epochs, journal, step, paid, finish, rec, holder } = await longRoute(t, true);
  await epochs(1);
  assert.equal((await step()).state, 'checkpoint');
  const first = journal();
  await epochs(1);
  // its seals are of epoch 2 and the tip is 3
  await epochs(1);
  assert.equal((await step()).state, 'checkpoint');
  const second = journal();
  assert.notEqual(second.session, first.session);
  assert.equal(second.cuts.length, 1);
  assert.equal(second.cuts[0].cut.count, 16);
  await epochs(1);
  assert.equal(await finish(), 2);
  assert.equal(journal().session, second.session);
  assert.equal(paid(), 1);
  assert.equal((await holder.bridge.journal.ret(rec.returnId))!.eta, rec.eta);
});

test('a new session on larger proofs plans its Runs again and finishes with one more Run', async (t) => {
  for (const isQualified of [true, false]) {
    const { epochs, journal, saved, step, paid, finish, rec, progress } = await longRoute(t, isQualified, { wide: true });
    assert.equal((await step()).state, 'checkpoint');
    assert.equal(journal().cuts[0].cut.count, 16);
    await epochs(3);
    assert.equal((await step()).state, 'checkpoint');
    const { recoverySession, recovery, burned } = await saved();
    assert.ok(decodeToken(unhex(burned!)).ancestors.length === 0 && decodeToken(unhex(burned!)).allocation.length === 1032);
    assert.deepEqual(recoverySession!.runCuts, [15, 2]);
    assert.deepEqual(recovery, rec.recovery, 'the burn commits to this plan');
    assert.deepEqual(journal().recoverySession, recoverySession);
    assert.equal(journal().cuts[0].cut.count, 15);
    if (isQualified) assert.equal(await progress(), 1n);
    assert.equal(await finish(), 2);
    assert.equal(paid(), 1);
  }
});

test('a burn that was certified with replaced proofs keeps the Runs planned for them through to the payout', async (t) => {
  for (const [isQualified, wide] of [[true, true], [true, false], [false, true]]) {
    const { journal, saved, step, paid, finish, progress } = await longRoute(t, isQualified, { wide, epochsBefore: 'certification' });
    assert.equal(journal().evidence, (await saved()).burned);
    assert.equal(journal().recoverySession, undefined);
    assert.equal((await step()).state, 'checkpoint');
    const { recoverySession } = await saved();
    assert.deepEqual(recoverySession!.runCuts, wide ? [15, 2] : [16, 1]);
    assert.deepEqual(journal().recoverySession, recoverySession);
    if (isQualified) assert.equal(await progress(), 1n);
    assert.equal(await finish(), 2);
    assert.equal(paid(), 1);
  }
});

test('a return of a token with expired proofs is planned, priced and burned on the replaced ones', async (t) => {
  for (const [isQualified, epochsBefore] of [[true, 'plan'], [true, 'burn'], [false, 'burn']] as const) {
    const { holder, saved, finish, paid, plan, rec } = await longRoute(t, isQualified, { wide: true, epochsBefore });
    assert.equal(plan.source === rec.source, epochsBefore === 'plan');
    assert.deepEqual(plan.recovery!.runCuts, epochsBefore === 'plan' ? [15, 2] : [16, 1]);
    assert.notEqual(rec.source, hx(holder.token('coin')));
    const { allocation, transfers, proofs, transfersRaw, ...level } = decodeToken(unhex(rec.burned!));
    assert.equal(allocation.length, 1032);
    assert.equal(rec.source, hx(encodeToken({ ...level, allocation, transfers: transfers.slice(0, -1), proofs: proofs.slice(0, -1),
      transfersRaw: transfersRaw.slice(0, -1) })), 'the burn carries the proofs of the plan');
    assert.equal(await finish(), 3);
    assert.equal((await saved()).recoverySession, undefined);
    assert.equal(paid(), 1);
  }
});

test('without a qualified schedule a new session is planned within the limits of the payer', async (t) => {
  const uncapped = await longRoute(t, false, { wide: true });
  await uncapped.epochs(3);
  assert.equal((await uncapped.step()).state, 'checkpoint');
  const [raw] = uncapped.journal().attempts;
  const { gas, maxFeePerGas } = decodeSignedTx(unhex(raw)).request;
  // 15 records with the witness cost one wei more than one transaction may cost
  const limits = { maxTransactionFee: gas * maxFeePerGas - 1n };
  const { epochs, journal, saved, step, paid, finish, rec } = await longRoute(t, false, { wide: true, limits, cuts: [15, 2] });
  assert.equal(rec.recovery!.envelope!.maxFeePerGas, String(caps.maxFeePerGas));
  assert.equal((await step()).state, 'checkpoint');
  await epochs(3);
  assert.equal((await step()).state, 'checkpoint');
  const { recoverySession } = await saved();
  assert.deepEqual(recoverySession!.runCuts, [14, 3]);
  assert.ok(BigInt(recoverySession!.totalFee) > gas * maxFeePerGas, 'the reserve is a fee');
  assert.equal(journal().cuts[0].cut.count, 14);
  assert.equal(await finish(), 2);
  assert.equal(paid(), 1);
});

test('a new session that needs a larger budget names it, signs nothing and goes on once it is allowed', async (t) => {
  const { chain, epochs, holder, rec, journal, saved, step, paid, finish, policy } = await longRoute(t, true, { wide: true, bounds: { settlementRetries: 0 } });
  chain.baseFeePerGas = 13n; // every bid is close to the payer's cap
  await chain.mine([]);
  await chain.mine([]);
  assert.equal((await step()).state, 'checkpoint');
  await epochs(3);
  const sign = t.mock.method(holder.signer, 'signTransaction');
  const refusal = async (terms: PayerPolicy) => {
    const error = await step(holder, terms).then(() => undefined, (e: unknown) => e);
    assert.ok(error instanceof FeeBudgetError, String(error));
    return error;
  };
  const { needed, allowed } = await refusal(policy);
  assert.equal(allowed, BigInt(rec.recovery!.totalFee));
  const spent = (await holder.bridge.journal.holderFeeMaxima(rec, holder.bridge.cfg.chainId, holder.signer.address, false)).values().next().value!;
  assert.equal(needed, spent + BigInt((await saved()).recoverySession!.totalFee));
  assert.ok(needed > allowed);
  const old = journal();
  assert.equal(old.cuts[0].cut.count, 16);
  // a larger policy alone does not raise what the burn authorized
  assert.equal((await refusal({ ...policy, feeBudget: needed })).allowed, allowed);
  const renewal = { returnId: rec.returnId, maxReplacementsPerNonce: 2 };
  assert.equal((await refusal({ ...policy, feeBudget: needed - 1n, renewal })).needed, needed);
  assert.equal(sign.mock.callCount(), 0);
  assert.deepEqual(journal(), old);
  assert.equal(await finish(holder, { ...policy, feeBudget: needed, renewal }), 3);
  assert.equal(paid(), 1);
});

test('after a crash while a new session is journaled the progress of the old one does not count for it', async (t) => {
  for (const [wide, written] of [[true, true], [true, false], [false, true]]) {
    const { epochs, holder, reopen, journal, saved, step, paid, finish, progress } = await longRoute(t, true, { wide });
    assert.equal((await step()).state, 'checkpoint');
    assert.equal(await progress(), 1n);
    const old = journal();
    await epochs(3);
    const { journal: returns } = holder.bridge;
    const put = returns.putReturn.bind(returns);
    returns.putReturn = async (record) => {
      if (written || !record.recoverySession) await put(record);
      if (record.recoverySession) throw new Error('power lost');
    };
    await assert.rejects(step(), /power lost/);
    const { recoverySession, burned } = await saved();
    // the new bytes and their plan are one write
    assert.equal(burned !== old.evidence, written);
    assert.equal(!!recoverySession, written);
    assert.equal(await progress(), written ? undefined : 1n);
    assert.deepEqual(journal(), old);
    const reopened = await reopen();
    await reopened.bridge.syncTrust();
    assert.equal((await step(reopened)).state, 'checkpoint');
    const { recoverySession: current } = await saved(reopened);
    assert.deepEqual(current!.runCuts, wide ? [15, 2] : [16, 1]);
    if (written) assert.deepEqual(current, recoverySession);
    assert.equal(await progress(reopened), 1n);
    assert.equal(await finish(reopened), 2);
    assert.equal(paid(), 1);
  }
});

test('an ordinary attempt that replaces the proofs ends the plan of the recovery session', async (t) => {
  const { chain, cfg, epochs, holder, policy, saved, step, paid, finish, progress } = await longRoute(t, true, { bounds: { ordinary: true } });
  assert.equal((await step()).state, 'checkpoint');
  await epochs(3);
  assert.equal((await step()).state, 'checkpoint');
  const before = await saved();
  const { id, ...session } = before.recoverySession!;
  assert.deepEqual(sessionPlan(before), { ...before.recovery, ...session });
  assert.equal(await progress(), 1n);
  await epochs(3);
  const terms = { ...policy, renewal: { returnId: before.returnId, maxReplacementsPerNonce: 2 } };
  const route = chain.coldCall!;
  chain.coldCall = async (vault, to, data) => eq(to, cfg.vault) ? [] : route(vault, to, data);
  // both sessions so far are paid for, and all Runs are still needed
  await assert.rejects(redeemOrdinary(holder, before, policy), FeeBudgetError);
  t.mock.method(holder.signer, 'signTransaction').mock.mockImplementationOnce(async () => { throw new WalletError('SigningDeclined', 'not now'); });
  await assert.rejects(redeemOrdinary(holder, before, terms), /not now/);
  chain.coldCall = route;
  const after = await saved();
  assert.notEqual(after.burned, before.burned);
  assert.deepEqual(after.recoverySession, before.recoverySession);
  assert.deepEqual(sessionPlan(after), after.recovery, 'its Runs belong to other bytes');
  assert.equal(await progress(), undefined);
  assert.equal((await step(holder, terms)).state, 'checkpoint');
  assert.notEqual((await saved()).recoverySession!.id, id);
  assert.equal(await progress(), 1n);
  assert.equal(await finish(holder, terms), 2);
  assert.equal(paid(), 1);
});

test('after Complete, old epochs cost no Run: the settlement carries its receipt and the seals by path', async (t) => {
  const { chain, open, epochs, journal, step, paid, finish } = await longRoute(t, true);
  assert.equal((await step()).state, 'checkpoint');
  assert.equal((await step()).state, 'checkpoint');
  const complete = journal();
  await sealTestSegments(chain, await open('epoch sealer'), 2);
  await epochs(3);
  assert.equal(await finish(), 1);
  assert.equal(journal().session, complete.session);
  assert.equal(journal().cuts.length, 2);
  assert.equal(paid(), 1);
  const { data } = decodeSignedTx(unhex(journal().settled.submitted.raw)).request;
  assert.deepEqual([...data.subarray(115, 117)], [0x86, 2], 'the predecessor receipt is a version 2 container');
});

test('a signed Run whose seals expired is replaced at its nonce by a qualified return', async (t) => {
  const { chain, epochs, journal, step, paid, finish } = await longRoute(t, true);
  chain.autoMine = false;
  assert.equal((await step()).state, 'pending');
  const { pending } = journal();
  await epochs(2);
  chain.dropPool(); // the higher bid takes the place of the pooled packet
  chain.autoMine = true;
  const { state } = await step();
  assert.equal(state, 'checkpoint');
  const [cut] = journal().cuts;
  assert.equal(cut.nonce, pending.nonce);
  assert.notEqual(cut.location.txHash, pending.txHash);
  assert.ok(journal().replacedSettlements.includes(pending.raw));
  await finish();
  assert.equal(paid(), 1);
});

test('without a qualified schedule an expired Run uses up its nonce before the session starts again', async (t) => {
  const { chain, epochs, journal, step, paid, finish } = await longRoute(t, false);
  chain.autoMine = false;
  assert.equal((await step()).state, 'pending');
  const { pending } = journal();
  chain.dropPool();
  await epochs(2);
  chain.autoMine = true;
  let result = await step();
  for (let i = 0; i < 4 && result.state === 'pending'; i++) {
    await chain.mine([]);
    result = await step();
  }
  assert.equal(result.state, 'retry');
  assert.ok(journal().attempts.includes(pending.raw));
  assert.ok(await finish() >= 3);
  assert.equal(paid(), 1);
});

test('a qualified return is planned over a vault seal whose committee has retired, and is paid', async (t) => {
  const world = await qualified(t);
  const { chain, root, aggregator, open, rpc, policy, dir } = world;
  await sealBySinglePayout(chain, await open('sealer'));
  for (let i = 0; i < 3; i++) await nextRootEpoch({ root, chain, agg: aggregator });
  const holder = await open('holder', rpc, { trustSource: followingTrust(world) });
  await holder.bridge.syncTrust();
  const { record } = await planReturn(holder, 'coin', undefined, undefined, policy);
  assert.equal(record.a, '1');
  assert.ok(decodeDepositProof(unhex(record.sealReceipt!)).witness);
  const { eta, burned } = await burn(holder, 'coin', undefined, undefined, policy, join(dir, 'old-seal.json'), () => undefined);
  const rec = await holder.returnRecord('coin');
  scriptRoute(t, world, rec, await holder.bridge.verifyWithTrust((trust) =>
    verifyReturn(chain.gamma, evidenceOf(burned), trust, PRODUCTION_PARAMS)));
  assert.equal((await recoverStep(holder, rec, policy)).state, 'checkpoint');
  assert.equal((await recoverStep(holder, rec, policy)).state, 'paid');
  assert.equal(chain.vault.events.filter((event) => event.name === 'Paid' && eq(event.eta, eta)).length, 1);
});

test('a return without a qualified schedule is priced again after the committees of its seals retired', async (t) => {
  const world = await setup(t);
  const { chain, root, aggregator, open, rpc } = world;
  await sealBySinglePayout(chain, await open('sealer'));
  const holder = await open('holder', rpc, { trustSource: followingTrust(world) });
  const { record } = await planReturn(holder, 'coin', undefined, undefined, caps);
  assert.equal(record.a, '1');
  for (let i = 0; i < 3; i++) await nextRootEpoch({ root, chain, agg: aggregator });
  await holder.bridge.syncTrust();
  const { seal } = await holder.bridge.verifyWithTrust((trust) => holder.bridge.planSeals(record, trust));
  assert.ok(decodeDepositProof(seal!).witness);
  assert.deepEqual((await walletAdmission(holder, caps).recover!(record))!.runCuts, record.recovery!.runCuts);
});

test('a qualified ordinary settlement of another burn is refused', async (t) => {
  const { holder, rec } = await burned(t, { ordinary: true });
  const check = (token: string) => holder.bridge.checkB1Payout(rec, holder.signer.address, { to: holder.bridge.cfg.vault,
    ordinary: redeemCalldata(evidenceOf(unhex(token)), unhex(rec.eta!), BigInt(rec.a), new Uint8Array()) });
  assert.ok(await check(rec.burned!));
  await assert.rejects(check(rec.source), { rule: 'ClaimMismatch' });
});
