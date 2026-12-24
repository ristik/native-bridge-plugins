import { issuerTable } from './table-fixture.js';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { addressWord, SELECTOR } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import { b1CalibrationDigest, B1_RECEIPT_BYTES } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { ascii, u256 } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import { encodeConfig, PRODUCTION_PARAMS } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { ISSUER_PLANNER, LEGACY_ISSUER_PLANNER, type IssuerAdmissionPolicy } from '../packages/native-bridge-plugin/src/nb2/issuer.js';
import { isReadRpcMethod, RpcError, type JsonRpc } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { ASSET_UCT, RecoverySession, verdictAbi, type RecoveryEvent } from '../packages/native-bridge-plugin/src/nb2/index.js';
import { verifyReturn } from '../packages/native-bridge-plugin/src/nb2/verify.js';
import { admissionFixture, certifiedIssuerFixture } from '../packages/native-bridge-plugin/test/nb2/issuer-fixture.js';
import { FakeAggregator, key } from '../packages/native-bridge-plugin/test/nb2/world.js';
import { checkErc20PromotionCandidate, type PromotionProbe, type RecordedRead } from '../tools/check_erc20_promotion.js';
import { burn, connectionOf, hx, mint, planDeposit, planReturn, resumePayout, sendDeposit, unhex, Wallet } from './core.js';
import { type localIssuerRelease } from './issuer.js';
import { readRecoveryRelease, type PayerPolicy } from './recovery.js';

const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const json = (value: unknown) => JSON.stringify(value,
  (_, v) => typeof v === 'bigint' ? String(v) : v instanceof Uint8Array ? hx(v) : v);
const selector = (name: string) => hx(HE(ascii(name)).subarray(0, 4));
type Candidate = ReturnType<typeof localIssuerRelease>;

async function issuerWallet(t: TestContext) {
  const {root, chain, cfg, network, token, creation, activation, gammaResult, vault, recovery} = await certifiedIssuerFixture();
  const dir = mkdtempSync(join(tmpdir(), 'nb2-promotion-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  await issuerTable(chain, dir, network.factory);
  const {policy} = admissionFixture();
  policy.network = network;
  policy.planner = ISSUER_PLANNER;
  const measured = policy.measurements.FixedSupplyToken!;
  measured.bounds.maxRunCalls = 1;
  // The prospective burn uses maximum-width openings, including its qualified mint prefix.
  const ranges = measured.ranges.map(row => row.max.entry === 'run' ? { ...row,
    max: { ...row.max, calldataBytes: 393_216, pages: 32, openingBytes: 393_216 },
    maxSignedBytes: 524_288, maxGas: 24_000_000n,
  } : row);
  measured.ranges = [...ranges, { ...ranges[0], max: { ...ranges[0].max, operations: 2 } }];
  assert.equal(measured.ranges[0].max.receiptBytes, 0);
  assert.equal(measured.ranges[1].max.receiptBytes, B1_RECEIPT_BYTES);
  writeFileSync(join(dir, 'b1-profile.json'), policy.generationProfile);
  writeFileSync(join(dir, 'trust-base.bundle.cbor'), root.bundle);
  writeFileSync(join(dir, 'trust-base.genesis.entryid'), hx(root.pin));
  function profileOf(p: IssuerAdmissionPolicy) {
    const raw = Buffer.from(json({ ...p.network, schema: 'unicity-nb2-issuer-network-v1', realValueAuthorized: false,
      planner: p.planner, emitterDigest: p.emitterDigest, sealSpacingBlocks: p.sealSpacingBlocks, ingress: p.ingress,
      blockProfileSha256: sha(p.generationProfile), measurements: p.measurements }));
    const sha256 = sha(raw);
    const path = join(dir, `issuer-${sha256}.json`);
    writeFileSync(path, raw);
    return {path, sha256};
  }
  const profile = profileOf(policy);
  const locator = { schema: 'unicity-nb2-issuer-wallet-v1', issuerProfileSha256: profile.sha256,
    token: hx(token), creationTx: hx(HE(creation)), activationTx: hx(activation.hash) };
  const locatorPath = join(dir, 'issuer-wallet.json');
  writeFileSync(locatorPath, json(locator));

  const getters = new Map<string, string>();
  const vaultViews = new Map<string, string>();
  for (const [name, address] of [
    ['RECEIPTS', new Uint8Array(20).fill(8)],
    ['LINEAGE', new Uint8Array(20).fill(9)],
    ['REGISTRY', unhex('0xff00000000000000000000000000000000000002')],
  ] as const) {
    chain.code.set(hx(address).slice(2), ascii(name));
    getters.set(selector(name + '()'), hx(addressWord(address)));
    getters.set(selector(name + '_HASH()'), hx(HE(ascii(name))));
  }
  chain.coldCall = undefined;
  const rpc: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    if (method === 'eth_call') {
      const {to, data} = params[0] as {to: string; data: string};
      if (data === (to === hx(vault) ? hx(SELECTOR.config) :
          to === hx(network.factory) ? selector('config(address)') + hx(addressWord(token)).slice(2) : undefined)) {
        return gammaResult(chain.gamma) as T;
      }
      if (to === hx(token) && data.startsWith(hx(SELECTOR.allowance))) return hx(u256(19n)) as T;
      if (to === hx(vault) && vaultViews.has(data)) return vaultViews.get(data) as T;
      if (to === hx(recovery) && getters.has(data)) return getters.get(data) as T;
      if (to === hx(vault) && data.startsWith(selector('previewPayout(address,uint256)'))) {
        throw new RpcError(200, 3, 'execution reverted', selector('PayoutPreviewPassed()'));
      }
    }
    return chain.call<T>(method, params);
  } };
  const aggregator = new FakeAggregator(root);
  const conn = connectionOf({release: locatorPath, rpc: 'http://127.0.0.1:9', issuerProfile: profile});
  const open = (transport: JsonRpc, name = 'holder') => new Wallet(join(dir, name), key('issuer promotion holder'), conn)
    .open({lock: false, rpc: transport, aggregator, gas: {name: 'fixture', depositGasLimit: () => 1_000_000n, redeemGasLimit: () => null}});
  const reads = new Map<string, RecordedRead>();
  const recording: JsonRpc = { async call<T>(method: string, params: unknown[]): Promise<T> {
    assert.ok(isReadRpcMethod(method), method);
    const key = b1CalibrationDigest([method, params]);
    try {
      const result = await rpc.call<T>(method, params);
      reads.set(key, { method, params, result });
      return result;
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      reads.set(key, { method, params, error: { status: error.status, code: error.code, message: error.message, data: error.data } });
      throw error;
    }
  } };
  const funded = await open(rpc);
  const graph = readRecoveryRelease(funded.release, funded.pins.vaultRuntimeCodeHash, funded.bridge.domain);
  vaultViews.set(selector('RECOVERY()'), hx(addressWord(recovery)));
  vaultViews.set(selector('RECOVERY_RUNTIME()'), hx(graph.deployment.runtimeHash));
  vaultViews.set(selector('RECOVERY_GENERATION()'), hx(graph.generation));
  vaultViews.set(selector('RECOVERY_PINS()'), hx(graph.deployment.pins));
  chain.fund(funded.signer.address, 10n ** 18n);
  await planDeposit(funded, 'coin', 19n, 19n);
  await sendDeposit(funded, 'coin');
  await mint(funded, 'coin');

  // The offline probe needs installation and return proofs at the same head.
  await open(recording, 'probe');
  const holder = await open(recording);
  const payer: PayerPolicy = { signedBytes: 524_288, calldataBytes: 393_216, gas: 24_000_000n, maxNonce: 10_000n,
    maxFeePerGas: 30n, maxPriorityFeePerGas: 2n, maxTransactionFee: 10n ** 9n, feeBudget: 10n ** 12n, archives: [] };
  const plan = await planReturn(holder, 'coin', undefined, undefined, payer);
  const probe: PromotionProbe = { trustBundle: hx(root.bundle), reads: [...reads.values()],
    returns: [{ held: hx(holder.token('coin')), payer: hx(holder.signer.address), recipient: hx(holder.signer.address) }] };
  const candidate = structuredClone(holder.release) as Candidate;
  return {cfg, chain, holder, plan, dir, payer, policy, probe, profile, profileOf, candidate, open, rpc, recovery};
}

test('an issuer wallet without the native release can finish a burn and explains how to restore deposits', async t => {
  const {holder, dir, payer, open, rpc, chain, cfg, recovery} = await issuerWallet(t);
  await burn(holder, 'coin', undefined, undefined, payer, join(dir, 'return.private.json'), () => undefined);
  const rec = await holder.returnRecord('coin');
  const main = await verifyReturn(chain.gamma, unhex(rec.burned!), holder.trust, PRODUCTION_PARAMS);
  rmSync(join(dir, 'nb2-release.json'));
  for (const file of readdirSync(holder.dir)) if (file.startsWith('bridge-evidence-')) rmSync(join(holder.dir, file));
  const resumed = await open(rpc);
  await assert.rejects(planDeposit(resumed, 'new', 1n, 1n), /nb2-release.json.*curl -fsS/);
  await assert.rejects(resumed.bridge.verifyReceivedToken(new Uint8Array(), {allowUnreturnable: true}), /nb2-release.json/);

  // The issuer fixture has one Run and no intervening seals. Apply its checkpoint and payout in the vault model.
  const run = RecoverySession.prototype.run;
  const events = new Map<string, RecoveryEvent>();
  t.mock.method(RecoverySession.prototype, 'run', async function (this: RecoverySession, ...args: Parameters<typeof run>) {
    const packet = await run.apply(this, args);
    events.set(hx(packet.calldata), packet.event);
    return packet;
  });
  chain.coldCall = async (vault, to, data) => {
    if (hx(to) === hx(recovery)) {
      const event = events.get(hx(data))!;
      return [{address: to, topics: event.topics, data: event.data}];
    }
    if (hx(to) !== hx(cfg.vault)) return;
    const start = BigInt(rec.a);
    vault.redeem(main.eta, start, new Uint8Array(), {ret: verdictAbi({...main, asset: ASSET_UCT, minSegment: start})});
    return [];
  };
  assert.equal((await resumePayout(resumed, rec, payer)).state, 'checkpoint');
  assert.equal((await resumePayout(resumed, rec, payer)).state, 'paid');
  assert.equal(chain.vault.events.filter(e => e.name === 'Paid').length, 1);
});

test('ERC20 promotion replays batched production admission through the wallet burn', async (t) => {
  const f = await issuerWallet(t);
  const raw = Buffer.from(json(f.candidate));
  const result = await checkErc20PromotionCandidate(raw, sha(raw), f.probe, f.payer, f.profile);
  assert.equal(result.ordinaryEnabled, false);
  assert.deepEqual(result.quotes[0].runCuts, [2]);
  assert.deepEqual(result.quotes[0].runCuts, f.plan.record.recovery!.runCuts);
  assert.equal(result.quotes[0].calls, String(f.plan.price!.calls));
  assert.equal(result.quotes[0].totalFee, String(f.plan.price!.totalFee));

  // Burn re-plans and certifies through the regular wallet entry point.
  const burned = await burn(f.holder, 'coin', undefined, undefined, f.payer, join(f.dir, 'promotion-burn.private.json'),
    price => assert.equal(String(price.totalFee), result.quotes[0].totalFee));
  const record = await f.holder.returnRecord('coin');
  assert.equal(record.status, 'burned');
  assert.deepEqual((await verifyReturn(f.chain.gamma, unhex(record.burned!), f.holder.trust, PRODUCTION_PARAMS)).eta, burned.eta);

  const manifest = join(f.dir, 'offline-candidate.json');
  const observations = join(f.dir, 'offline-probe.json');
  const policyFile = join(f.dir, 'offline-payer.json');
  writeFileSync(manifest, raw);
  writeFileSync(observations, json(f.probe));
  writeFileSync(policyFile, json(f.payer));
  const { stdout } = await promisify(execFile)(process.execPath, ['--import', 'tsx',
    fileURLToPath(new URL('../tools/check_erc20_promotion.ts', import.meta.url)), manifest, sha(raw), observations, policyFile,
    f.profile.path, f.profile.sha256]);
  assert.deepEqual(JSON.parse(stdout).quotes, result.quotes);
  assert.deepEqual(readFileSync(manifest), raw);
});

test('ERC20 promotion refuses unsupported issuer evidence and incomplete admission', async (t) => {
  const f = await issuerWallet(t);
  const reject = async (re: RegExp, change: (candidate: Candidate, policy: IssuerAdmissionPolicy) => void) => {
    const candidate = structuredClone(f.candidate);
    const policy = structuredClone(f.policy);
    change(candidate, policy);
    const profile = f.profileOf(policy);
    if (candidate.issuerProfileSha256) candidate.issuerProfileSha256 = profile.sha256;
    const {bounds, binding} = candidate.admissionEnvelope;
    binding.walletRevision = policy.planner;
    binding.admissionBoundsSha256 = b1CalibrationDigest(bounds);
    binding.calibrationSha256 = b1CalibrationDigest({ ranges: candidate.recovery.ranges, ordinaryRanges: candidate.recovery.ordinaryRanges });
    if (candidate.issuerBinding) candidate.issuerBinding = b1CalibrationDigest(binding);
    const raw = Buffer.from(json(candidate));
    await assert.rejects(checkErc20PromotionCandidate(raw, sha(raw), f.probe, f.payer, profile), re);
  };
  await reject(/FixedSupplyToken has no measured limits/, (_, policy) => {
    policy.measurements.CappedMintToken = policy.measurements.FixedSupplyToken;
    delete policy.measurements.FixedSupplyToken;
  });
  await reject(/do not cover the required recovery calls/, (candidate, policy) => {
    const measured = policy.measurements.FixedSupplyToken!;
    measured.ranges = measured.ranges.slice(1);
    candidate.recovery.ranges.shift();
  });
  await reject(/requires an issuer locator/, candidate => Object.assign(candidate, {issuerBinding: undefined}));
  await reject(/wallet requires the paired imported-tip NB2 semantic profile/, candidate => {
    const historical = { ...f.cfg, semanticProfileHash: key('historical ERC20 profile') };
    candidate.pins.gamma = hx(encodeConfig(historical));
  });
  await reject(/measurements do not match this wallet planner/, (_, policy) => { policy.planner = 'a'.repeat(40); });
  await reject(/deployment or admission differs from the certified template/, candidate => {
    candidate.pins.userGasLimit -= 1;
  });
  await reject(/deployment or admission differs from the certified template/, candidate => {
    Object.assign(candidate.pins.erc20, {payoutLogs: undefined});
  });
  await reject(/inconsistent measured network limits/, (candidate, policy) => {
    const logs = [{topics: 3, dataLength: 4083}];
    candidate.pins.erc20.payoutLogs = logs;
    policy.measurements.FixedSupplyToken!.payoutLogs = logs;
  });
  await reject(/no complete Run schedule within the release limit/, (candidate, policy) => {
    // The authenticated singleton planner cannot return a fresh token with just one allowed Run.
    policy.planner = LEGACY_ISSUER_PLANNER;
  });
  for (const [entry, gaps] of [['advanceGaps', 3], ['advanceGaps', 1], ['redeemRecovered', 0], ['redeemRecovered', 2]] as const) {
    await reject(/do not cover the required recovery calls/, (candidate, policy) => {
      const narrow = <T extends { max: { entry: string; gaps: number } }>(row: T): T =>
        row.max.entry === entry && row.max.gaps === gaps
          ? { ...row, max: { ...row.max, calldataBytes: 26_627 } } : row;
      const measured = policy.measurements.FixedSupplyToken!;
      measured.ranges = measured.ranges.map(narrow);
      candidate.recovery.ranges = candidate.recovery.ranges.map(narrow);
    });
  }
  await reject(/deployment or admission differs from the certified template/, candidate => {
    const ordinary = { maxEvidenceBytes: 100_000, maxOperations: 2, maxGaps: '63',
      execution: '1000000', maxSignedBytes: 524_288, maxGas: '24000000' };
    // These disjoint rows never qualify an ordinary burn, and issuer admission does not derive ordinary rows.
    Object.assign(candidate.recovery, {ordinaryRanges: [ordinary, { ...ordinary, maxOperations: 1, maxGaps: '64' }]});
  });
  await reject(/disabled funding/, candidate => Object.assign(candidate, {fundingQualified: true}));
  const raw = Buffer.from(json(f.candidate));
  await assert.rejects(checkErc20PromotionCandidate(raw, '0'.repeat(64), f.probe, f.payer, f.profile), /manifest digest/);
  const missing = { ...f.probe, reads: f.probe.reads.filter(row => row.method !== 'eth_getBlockReceipts') };
  await assert.rejects(checkErc20PromotionCandidate(raw, sha(raw), missing, f.payer, f.profile));
});
