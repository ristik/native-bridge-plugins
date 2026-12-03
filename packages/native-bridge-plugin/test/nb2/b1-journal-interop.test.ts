import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { b1BurnMask, b1PayerRenewalId, type B1PayerRenewal } from '../../src/nb2/admission.js';
import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { u256 } from '../../src/nb2/cbor.js';
import { decodeConfig, TEST_PARAMS } from '../../src/nb2/config.js';
import { HE, HU } from '../../src/nb2/crypto.js';
import { firstOwnerOf } from '../../src/nb2/deposit.js';
import { decodeSignedTx } from '../../src/nb2/evm.js';
import { hex, unhex, type ReturnRecord } from '../../src/nb2/journal.js';
import { EvmReader, type JsonRpc } from '../../src/nb2/rpc.js';
import { checkRemainingRecoveryRuns, quoteRecoveryGapBatch, recoveryCatchUpCalls, type RecoveryCalibrationRange } from '../../src/nb2/recovery-cost.js';
import { burnPredicate, parseTransfer } from '../../src/nb2/token.js';
import { appendTransfer, localOwner, transferRequest } from '../../src/nb2/tokenops.js';
import { TrustInput } from '../../src/nb2/trust.js';
import { encodeReturnData, verdictAbi, verifyReturn } from '../../src/nb2/verify.js';
import { evmAccount, key, setup } from './world.js';

const dir = new URL('../../../../tests/nb2-journal/', import.meta.url);
const fixture = (name: string) => new URL(name, dir);
type Observation = { block: string; hash: string; segment: string; time: string;
  calls: { method: string; args: unknown[]; answer: unknown }[] };

async function writeTypescriptBurn() {
  const { root, cfg, chain, agg, options, pins } = await setup();
  const bridge = await NativeBridgeV2.open(options('B1 interop'));
  const payer = evmAccount(chain, 'B1 interop payer');
  const owner = localOwner(key('B1 interop holder'));
  const deposit = await bridge.planDeposit(7n, owner.publicKey);
  await bridge.submitDeposit(deposit, payer);
  await bridge.collectDepositProof(deposit.intent);
  const held = await bridge.mint(deposit.intent);
  const { record } = await bridge.planReturn(held, payer.address, payer.address);
  const observe = async (): Promise<Observation> => {
    const calls: Observation['calls'] = [];
    const evm = new EvmReader({ async call<T>(method: string, args: unknown[]): Promise<T> {
      const answer = await chain.call<T>(method, args);
      calls.push({ method, args, answer });
      return answer;
    } });
    const block = await evm.certifiedExecutionHead(cfg, root.trust);
    const state = await evm.vaultHeadAt(cfg, block, pins.vaultRuntimeCodeHash);
    return { block: String(block.header.number), hash: hex(block.hash), segment: String(state.segment),
      time: String(block.header.timestamp * 1000n), calls };
  };
  const origin = await observe();
  record.recovery = JSON.parse(readFileSync(fixture('b1-plan.json'), 'utf8'));
  Object.assign(record.recovery!.admission!, { block: origin.block, blockHash: origin.hash, admittedAtMs: origin.time });
  record.b1Opening = hex(key('typescript B1 opening'));
  const data = encodeReturnData({ d: bridge.domain, asset: cfg.asset, recipient: payer.address, amount: 7n, minIndex: 0n });
  const { tx, cd } = await transferRequest(held, owner, { recipient: burnPredicate(HU(data)), data, mask: b1BurnMask(record), deadline: null });
  const proof = await agg.certify(cd);
  const burned = appendTransfer(held, tx, proof);
  const verdict = await verifyReturn(chain.gamma, burned, root.trust, TEST_PARAMS);
  Object.assign(record, { burnTx: hex(tx), burnRequest: hex(cd), burned: hex(burned), eta: hex(verdict.eta), status: 'burned' });
  for (let i = 0n; i < 64n * cfg.K; i++) {
    const eta = HE(u256(i + 1n));
    const segment = chain.vault.c;
    chain.vault.deposit(1n, firstOwnerOf(owner.publicKey), eta);
    chain.vault.redeem(eta, segment, new Uint8Array(), { ret: verdictAbi({
      domain: chain.domain, eta, minSegment: segment, asset: cfg.asset, recipient: payer.address, amount: 1n,
    }) });
  }
  await chain.mine([]);
  await chain.mine([]);
  const restored = await observe();
  writeFileSync(fixture('b1-ts-burn.json'), JSON.stringify({ gamma: hex(chain.gamma), trust: hex(root.bundle), proof: hex(proof),
    vaultRuntime: hex(pins.vaultRuntimeCodeHash), origin, restored, record, remainingFee: String(priceRemaining(record, chain.gamma, BigInt(restored.segment))) }, null, 2) + '\n');
}

test('write the TypeScript B1 burn fixture', async () => {
  if (process.env.NB2_WRITE_B1_FIXTURE === '1') await writeTypescriptBurn();
});

test('TypeScript opens the Rust certified B1 burn and prices its remaining work', async () => {
  const f = JSON.parse(readFileSync(fixture('b1-rust-burn.json'), 'utf8'));
  const r = f.record as ReturnRecord;
  const gamma = unhex(f.gamma);
  const cfg = decodeConfig(gamma, TEST_PARAMS);
  const trust = await TrustInput.fromBundle(unhex(f.trust), cfg.rootGenesis);
  assert.deepEqual(parseTransfer(unhex(r.burnTx!)).mask, b1BurnMask(r));
  assert.equal(hex(appendTransfer(unhex(r.source), unhex(r.burnTx!), unhex(f.proof))), r.burned);
  assert.equal(hex((await verifyReturn(gamma, unhex(r.burned!), trust, TEST_PARAMS)).eta), r.eta);
  assert.notDeepEqual(b1BurnMask({ ...r, recovery: { ...r.recovery!, progressEnd: '67' } }), b1BurnMask(r));
  assert.throws(() => b1BurnMask({ ...r, b1Opening: 'ff' + r.b1Opening!.slice(2) }), /malformed B1 burn opening/);
  const [origin, restored] = await Promise.all([f.origin, f.restored].map(async (observation: Observation) => {
    const rpc: JsonRpc = { call: async <T>(method: string, args: unknown[]): Promise<T> => {
      const call = observation.calls.find((entry) => entry.method === method && JSON.stringify(entry.args) === JSON.stringify(args));
      assert.ok(call, method);
      return call.answer as T;
    } };
    const reader = new EvmReader(rpc);
    const block = await reader.certifiedExecutionHead(cfg, trust);
    const state = await reader.vaultHeadAt(cfg, block, unhex(f.vaultRuntime));
    return { block: block.header.number, hash: hex(block.hash), segment: state.segment };
  }));
  assert.equal(String(origin.block), r.recovery!.admission!.block);
  assert.equal(origin.hash, r.recovery!.admission!.blockHash);
  assert.equal(String(origin.segment), r.recovery!.observed);
  assert.equal(restored.segment, 64n);
  assert.equal(priceRemaining(r, gamma, restored.segment), BigInt(f.remainingFee));
});

function priceRemaining(r: ReturnRecord, gamma: Uint8Array, current: bigint): bigint {
  const cfg = decodeConfig(gamma, TEST_PARAMS);
  const plan = r.recovery!;
  const row = (entry: RecoveryCalibrationRange['max']['entry'], operations: number, gaps: number): RecoveryCalibrationRange => ({
    minReceiptBytes: 0, max: { entry, operations, gaps, pages: 32, receiptBytes: 26489, openingBytes: 393216, calldataBytes: 393216 }, execution: 1_000_000n,
  });
  const ranges = [row('run', 1, 0), ...[1, 2, 3].map((n) => row('advanceGaps', 0, n)), ...[0, 1, 2].map((n) => row('redeemRecovered', 0, n))];
  const b = plan.admission!;
  const advances = recoveryCatchUpCalls(plan.advanceGaps, { signedStart: BigInt(r.a), observed: BigInt(plan.observed), duringProgress: 0n,
    advancePeakSeals: BigInt(b.advanceArrivals), finalPeakSeals: BigInt(b.finalArrivals), receiptP99Ms: BigInt(plan.receiptP99Ms),
    finalInclusionMs: BigInt(plan.finalInclusionMs), qualifiedForMs: BigInt(plan.qualifiedForMs) },
    { covered: 0n, observed: current, progressEnd: BigInt(plan.progressEnd!) });
  assert.equal(advances, 66n);
  const e = plan.envelope!;
  const calibration = { ranges, pins: new Uint8Array(32), runtimeHash: new Uint8Array(32) };
  const limits = { chainId: cfg.chainId, maxNonce: BigInt(e.maxNonce), gas: BigInt(e.gas), calldataBytes: e.calldataBytes,
    signedBytes: e.signedBytes, maxFeePerGas: BigInt(e.maxFeePerGas), maxPriorityFeePerGas: BigInt(e.maxPriorityFeePerGas), balance: 0n, feeBudget: 0n };
  const gap = quoteRecoveryGapBatch(cfg.K, plan.advanceGaps, calibration, limits, b.receiptBytes)!;
  const runs = checkRemainingRecoveryRuns(unhex(r.source), plan.runCuts, 0, calibration, limits, false, b.receiptBytes);
  return runs + advances * gap.advance.fee + gap.settle.fee;
}

test('both SDKs share renewal digests, and a renewed budget counts every attempt in the journal', async () => {
  const { terms, tag, freshSettlementTags, restoredTags, send, next } = JSON.parse(readFileSync(fixture('b1-renewal.json'), 'utf8'));
  const { record: burned } = JSON.parse(readFileSync(fixture('b1-ts-burn.json'), 'utf8'));
  const { chain, options } = await setup();
  const bridge = await NativeBridgeV2.open(options('B1 renewal interop'));
  const renewal = { returnId: terms.returnId, expiresMs: BigInt(terms.expiresMs), throughBlock: BigInt(terms.throughBlock),
    firstTip: BigInt(terms.firstTip), maxReplacementsPerNonce: terms.maxReplacementsPerNonce };
  const caps = { gas: 21_000n, signedBytes: 512, calldataBytes: 256, maxNonce: BigInt(terms.maxNonce),
    maxFeePerGas: BigInt(terms.maxFeePerGas), maxPriorityFeePerGas: BigInt(terms.maxPriorityFeePerGas), feeBudget: BigInt(terms.feeBudget) };
  const digest = (terms: B1PayerRenewal) => b1PayerRenewalId(terms, caps);
  assert.equal(digest(renewal), tag);
  assert.deepEqual([7n, 8n].map((settlementNonce) => digest({ ...renewal, freshTerms: true, baseFeeCeilingWei: 5n,
    inclusionTipWei: 1n, replacementFeeCapWei: 7n, settlementNonce,
    settlement: { inclusionBlock: 118n, paidBlock: 119n, expiresMs: 1_700_000_190_000n } })), freshSettlementTags);
  assert.deepEqual([1_000_000n, 'unknown' as const].map((earlierFees) =>
    digest({ ...renewal, restored: { journal: '0x' + '5a'.repeat(32), earlierFees } })), restoredTags);
  const raw = unhex(next);
  const { from, request } = decodeSignedTx(raw);
  const record: ReturnRecord = { ...burned, domain: hex(bridge.domain), sends: [] };
  assert.equal(record.returnId, renewal.returnId);
  chain.fund(from, 1_000_000n);
  await chain.mine([unhex(send.raw)]);
  await chain.mine([]);
  assert.equal(await bridge.evm.nonce(from, 'finalized'), request.nonce);
  const check = (saved: ReturnRecord) => bridge['checkOrdinaryBudget'](saved, from, request, raw.length, renewal, caps);
  await check(record);
  for (const renewals of [undefined, [tag], ['0x' + '00'.repeat(32)]]) {
    await assert.rejects(check({ ...record, sends: [{ ...send, renewals }] }), /exceeds the remaining renewed B1 fee budget/);
  }
});

test('a fee reserved before signing counts once per nonce and leaves the signed bid history alone', async () => {
  const { send, next } = JSON.parse(readFileSync(fixture('b1-renewal.json'), 'utf8'));
  const { record: burned } = JSON.parse(readFileSync(fixture('b1-ts-burn.json'), 'utf8'));
  const { options } = await setup();
  const { journal, domain } = await NativeBridgeV2.open(options('B1 reservation'));
  const record: ReturnRecord = { ...burned, domain: hex(domain), sends: [] };
  const { from, request } = decodeSignedTx(unhex(send.raw));
  const fee = request.gas * request.maxFeePerGas;
  const maxima = () => journal.holderFeeMaxima(record, request.chainId, from, false);
  const bids = () => journal.qualifiedPayerBids(record, request.chainId, from, request.nonce, undefined, false);
  for (const maxFeePerGas of [request.maxFeePerGas, request.maxFeePerGas + 1n, request.maxFeePerGas - 1n]) {
    await journal.reservePayerFee(record, from, { ...request, maxFeePerGas });
  }
  assert.deepEqual(await maxima(), new Map([[request.nonce, fee + request.gas]]));
  assert.deepEqual(await bids(), [], 'a retry at the reserved nonce has no signed packet to replace');
  await journal.retainPayerSend(record, unhex(send.raw));
  assert.deepEqual(await maxima(), new Map([[request.nonce, fee + request.gas]]));
  assert.equal((await bids()).length, 1);
  const later = decodeSignedTx(unhex(next)).request;
  await journal.reservePayerFee(record, from, later);
  assert.deepEqual(await maxima(), new Map([[request.nonce, fee + request.gas], [later.nonce, later.gas * later.maxFeePerGas]]));
});
