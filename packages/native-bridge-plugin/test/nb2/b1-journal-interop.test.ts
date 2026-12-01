import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { b1BurnMask } from '../../src/nb2/admission.js';
import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { decodeConfig, TEST_PARAMS } from '../../src/nb2/config.js';
import { HU } from '../../src/nb2/crypto.js';
import { hex, unhex, type ReturnRecord } from '../../src/nb2/journal.js';
import { checkRemainingRecoveryRuns, quoteRecoveryGapBatch, recoveryCatchUpCalls, type RecoveryCalibrationRange } from '../../src/nb2/recovery-cost.js';
import { burnPredicate, parseTransfer } from '../../src/nb2/token.js';
import { appendTransfer, localOwner, transferRequest } from '../../src/nb2/tokenops.js';
import { TrustInput } from '../../src/nb2/trust.js';
import { encodeReturnData, verifyReturn } from '../../src/nb2/verify.js';
import { evmAccount, key, setup } from './world.js';

const dir = new URL('../../../../tests/nb2-journal/', import.meta.url);
const fixture = (name: string) => new URL(name, dir);

async function writeTypescriptBurn() {
  const { root, cfg, chain, agg, options } = await setup();
  const bridge = await NativeBridgeV2.open(options('B1 interop'));
  const payer = evmAccount(chain, 'B1 interop payer');
  const owner = localOwner(key('B1 interop holder'));
  const deposit = await bridge.planDeposit(7n, owner.publicKey);
  await bridge.submitDeposit(deposit, payer);
  await bridge.collectDepositProof(deposit.intent);
  const held = await bridge.mint(deposit.intent);
  const { record } = await bridge.planReturn(held, payer.address, payer.address);
  record.recovery = JSON.parse(readFileSync(fixture('b1-plan.json'), 'utf8'));
  record.b1Opening = hex(key('typescript B1 opening'));
  const data = encodeReturnData({ d: bridge.domain, asset: cfg.asset, recipient: payer.address, amount: 7n, minIndex: 0n });
  const { tx, cd } = await transferRequest(held, owner, { recipient: burnPredicate(HU(data)), data, mask: b1BurnMask(record), deadline: null });
  const proof = await agg.certify(cd);
  const burned = appendTransfer(held, tx, proof);
  const verdict = await verifyReturn(chain.gamma, burned, root.trust, TEST_PARAMS);
  Object.assign(record, { burnTx: hex(tx), burnRequest: hex(cd), burned: hex(burned), eta: hex(verdict.eta), status: 'burned' });
  writeFileSync(fixture('b1-ts-burn.json'), JSON.stringify({ gamma: hex(chain.gamma), trust: hex(root.bundle), proof: hex(proof), record, remainingFee: String(priceRemaining(record, chain.gamma)) }, null, 2) + '\n');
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
  assert.equal(priceRemaining(r, gamma), BigInt(f.remainingFee));
});

function priceRemaining(r: ReturnRecord, gamma: Uint8Array): bigint {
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
    { covered: 0n, observed: 64n, progressEnd: BigInt(plan.progressEnd!) });
  assert.equal(advances, 66n);
  const e = plan.envelope!;
  const calibration = { ranges, pins: new Uint8Array(32), runtimeHash: new Uint8Array(32) };
  const limits = { chainId: cfg.chainId, maxNonce: BigInt(e.maxNonce), gas: BigInt(e.gas), calldataBytes: e.calldataBytes,
    signedBytes: e.signedBytes, maxFeePerGas: BigInt(e.maxFeePerGas), maxPriorityFeePerGas: BigInt(e.maxPriorityFeePerGas), balance: 0n, feeBudget: 0n };
  const gap = quoteRecoveryGapBatch(cfg.K, plan.advanceGaps, calibration, limits, b.receiptBytes)!;
  const runs = checkRemainingRecoveryRuns(unhex(r.source), plan.runCuts, 0, calibration, limits, false, b.receiptBytes);
  return runs + advances * gap.advance.fee + gap.settle.fee;
}
