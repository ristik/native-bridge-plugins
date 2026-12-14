/**
 * The bridge-receipt limit (bft-core#1355) in the wallet: the length rules against known encodings, the pre-burn bound of a sealing
 * payout to the chosen recipient, and the exact-transaction preflight before a payout is signed (ureth's -32055 diagnostic).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { HE } from '../../src/nb2/crypto.js';
import { Nb2Error, WalletError } from '../../src/nb2/errors.js';
import { MemoryJournalStore } from '../../src/nb2/journal.js';
import { MAX_BRIDGE_RECEIPT_BYTES, RECEIPT_LIMIT_RPC_CODE, logLength, payoutReceiptBound, receiptLength, receiptLimitOf, validateLogShapes } from '../../src/nb2/receipt-limit.js';
import { revertData } from '../../src/nb2/abi.js';
import { RpcError, type JsonRpc } from '../../src/nb2/rpc.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { VAULT, evmAccount, key, setup } from './world.js';

test('receipt lengths follow the RLP rules ureth uses', () => {
  // the EIP-2481 legacy vector: one log of two topics and 3 data bytes at cumulative gas 1, 0x166 + 3 bytes
  assert.equal(receiptLength(0, 1n, [{ topics: 2, dataLength: 3 }]), 0x169);
  assert.equal(receiptLength(2, 1n, [{ topics: 2, dataLength: 3 }]), 0x16a, 'a typed receipt adds its type byte');
  // a one-byte datum below 0x80 is its own encoding
  assert.equal(logLength({ topics: 0, dataLength: 1, firstByte: 0x7f }) + 1, logLength({ topics: 0, dataLength: 1, firstByte: 0x80 }));
  // cumulative gas widths: 2^24 - 1 takes three bytes, 2^24 four
  assert.equal(receiptLength(2, 1n << 24n, []) - receiptLength(2, (1n << 24n) - 1n, []), 1);
  // the production sealing payout fits with room: K = 64, native and ERC20
  assert.ok(payoutReceiptBound(64n, false) < 3_000);
  assert.ok(payoutReceiptBound(64n, true) < 3_100);
  assert.ok(payoutReceiptBound(64n, false, [{ topics: 1, dataLength: 1_400 }]) > MAX_BRIDGE_RECEIPT_BYTES);
});

test('the diagnostic is read from the RPC error', () => {
  const e = new RpcError(200, RECEIPT_LIMIT_RPC_CODE, 'bridge receipt limit exceeded', { length: 5000, limit: 4083 });
  assert.deepEqual(receiptLimitOf(e), { length: 5000, limit: 4083, message: e.message });
  assert.equal(receiptLimitOf(new RpcError(200, 3, 'execution reverted')), null);
});

async function planned(seed: string, recipient?: Uint8Array) {
  const world = await setup();
  const { chain, options } = world;
  const payer = evmAccount(chain, `${seed} payer`);
  const owner = localOwner(key(`${seed} owner`));
  const store = new MemoryJournalStore();
  let refuseAt: bigint | null = null;
  let where: 'latest' | 'finalized' | 'both' = 'both';
  let transport = false;
  let exact: 'pass' | 'null' | 'revert' = 'pass';
  let finalizedTransport = false;
  const calls: string[] = [];
  // a gateway whose node enforces the limit: the exact type-2 payout is refused at gas >= refuseAt (at the latest head, at the finalized
  // head of the post-signing import check, or both); `transport` makes the exact read a retryable 503
  const rpc: JsonRpc = {
    call: (m, p) => {
      const t = (p as { type?: string; gas?: string }[])[0];
      const at = typeof (p as unknown[])[1] === 'object' ? 'finalized' : 'latest';
      calls.push(m === 'eth_call' && t?.type === '0x2' ? `simulateSigned:${at}` : m);
      if (m === 'eth_call' && t?.type === '0x2' && at === 'latest' && transport) {
        return Promise.reject(new RpcError(503, 0, 'service unavailable'));
      }
      if (m === 'eth_call' && t?.type === '0x2' && at === 'finalized' && finalizedTransport) {
        return Promise.reject(new RpcError(503, 0, 'service unavailable'));
      }
      // only the exact latest-state simulation is affected; eth_estimateGas and every other read stay honest
      if (m === 'eth_call' && t?.type === '0x2' && at === 'latest' && exact === 'null') return Promise.resolve(null as never);
      if (m === 'eth_call' && t?.type === '0x2' && at === 'latest' && exact === 'revert') {
        const data = revertData('AlreadyPaid', new Uint8Array(32).fill(7));
        return Promise.reject(new RpcError(200, 3, 'execution reverted', '0x' + Buffer.from(data).toString('hex')));
      }
      if (m === 'eth_call' && t?.type === '0x2' && refuseAt !== null && BigInt(t.gas ?? '0') >= refuseAt && (where === 'both' || where === at)) {
        return Promise.reject(new RpcError(200, RECEIPT_LIMIT_RPC_CODE, 'bridge receipt limit exceeded: the receipt would be 4127 bytes, the limit is 4083',
          { limit: 4083, length: 4127, projectedCumulativeGas: 30_000_000 }));
      }
      return chain.call(m, p);
    },
  };
  const w = await NativeBridgeV2.open({ ...options(seed, store), rpc });
  const p = await w.planDeposit(4n, owner.publicKey);
  await w.submitDeposit(p, payer);
  await w.collectDepositProof(p.intent);
  const to = recipient ?? HE(key(`${seed} r`)).slice(12);
  const rp = await w.planReturn(await w.mint(p.intent), to, payer.address);
  return { ...world, w, store, payer, owner, returnId: rp.returnId, calls, refuse: (gas: bigint | null, at: typeof where = 'both') => { refuseAt = gas; where = at; },
    failTransport: (on: boolean) => { transport = on; }, exactAnswer: (a: typeof exact) => { exact = a; },
    failFinalized: (on: boolean) => { finalizedTransport = on; } };
}

test('a payout the limit refuses at its final padded gas is not signed; the burn and its record stay, and an unchanged retry is local', async () => {
  const { w, owner, payer, returnId, refuse, calls, store } = await planned('limit');
  await w.burn(returnId, owner);
  refuse(0n);
  const broadcasts = calls.filter((m) => m === 'eth_sendRawTransaction').length;
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit' && /4127/.test(e.message));
  const rec = (await w.journal.returns()).find((r) => r.returnId === '0x' + Buffer.from(returnId).toString('hex'))!;
  assert.equal(rec.sends.length, 0, 'nothing was signed or broadcast');
  assert.ok(rec.burned && rec.eta, 'the certified burn and its recipient are kept');
  assert.equal(rec.receiptLimit?.length, 4127);
  assert.equal(calls.filter((m) => m === 'eth_sendRawTransaction').length, broadcasts, 'no payout broadcast');
  // the same inputs again: refused locally, without another simulation
  const before = calls.filter((m) => m.startsWith('simulateSigned')).length;
  assert.ok(before > 0);
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(calls.filter((m) => m.startsWith('simulateSigned')).length, before, 'no second simulation of the same inputs');
  // once a compliant execution is possible, an explicit retry simulates again, clears the mark and pays
  refuse(null);
  assert.equal((await w.submitRedeem(returnId, payer, { retryReceiptLimit: true })).state, 'paid');
  const after = JSON.parse([...store.map.entries()].find(([k]) => k.includes('/return/'))![1]);
  assert.equal(after.receiptLimit, undefined);
});

test('the preflight runs on the padded signing gas, not the estimate', async () => {
  const { w, owner, payer, returnId, refuse } = await planned('padding');
  await w.burn(returnId, owner);
  // the node refuses only above the estimate (120,000) plus the wallet's reserve: the padded transaction is what is checked
  refuse(120_001n);
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
});

test('before the burn, a native recipient with code needs a bound on its callback logs that keeps a sealing payout under the limit', async () => {
  const contract = new Uint8Array(20).fill(0x77);
  const { chain, w, owner, returnId } = await planned('contract', contract);
  chain.code.set(Buffer.from(contract).toString('hex'), Uint8Array.from([0x00]));
  await assert.rejects(w.burn(returnId, owner), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit' && /has code/.test(e.message));
  await assert.rejects(w.burn(returnId, owner, { recipientCallbackLogs: [{ topics: 1, dataLength: 4_000 }] }),
    (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit' && /bytes/.test(e.message));
  const rec = (await w.journal.returns())[0];
  assert.equal(rec.status, 'planned', 'nothing was burned');
  await w.burn(returnId, owner, { recipientCallbackLogs: [{ topics: 2, dataLength: 64 }] });
});

test('a failed exact simulation refuses signing: a 503 never reaches the signer', async (t) => {
  const { w, owner, payer, returnId, failTransport } = await planned('transport');
  await w.burn(returnId, owner);
  failTransport(true);
  const sign = t.mock.method(payer, 'signTransaction');
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof RpcError && e.status === 503);
  assert.equal(sign.mock.callCount(), 0, 'nothing was signed on an unestablished simulation');
  failTransport(false);
  assert.equal((await w.submitRedeem(returnId, payer)).state, 'paid');
});

test('the post-signing finalized check carries the type and fees and records a refusal before any broadcast', async () => {
  const { w, owner, payer, returnId, refuse, calls } = await planned('finalized');
  await w.burn(returnId, owner);
  refuse(0n, 'finalized');
  const broadcasts = calls.filter((m) => m === 'eth_sendRawTransaction').length;
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.ok(calls.includes('simulateSigned:finalized'), 'the import check simulated the typed transaction');
  assert.equal(calls.filter((m) => m === 'eth_sendRawTransaction').length, broadcasts);
  const rec = (await w.journal.returns()).find((r) => r.burned)!;
  assert.equal(rec.receiptLimit?.length, 4127);
  assert.equal(rec.sends.length, 0);
});

test('the refusal key covers every simulator input, the priority fee included', async () => {
  const { w, payer } = await planned('key');
  const request = { chainId: 31337n, nonce: 0n, maxFeePerGas: 20n, maxPriorityFeePerGas: 1n, gas: 100_000n,
    to: new Uint8Array(20).fill(0xaa), value: 0n, data: Uint8Array.of(1, 2, 3) };
  const base = w.receiptLimitKey(payer.address, request);
  for (const changed of [{ maxPriorityFeePerGas: 2n }, { maxFeePerGas: 21n }, { gas: 100_001n }, { value: 1n }, { data: Uint8Array.of(1, 2, 4) }]) {
    assert.notEqual(w.receiptLimitKey(payer.address, { ...request, ...changed }), base, JSON.stringify(Object.keys(changed)));
  }
  assert.equal(w.receiptLimitKey(payer.address, { ...request, nonce: 5n }), base, 'the nonce does not change the simulated receipt');
});

test('log bounds are validated before arithmetic: a negative length cannot offset an oversized one', async () => {
  assert.throws(() => validateLogShapes([{ topics: 1, dataLength: -5_000 }]), RangeError);
  assert.throws(() => validateLogShapes([{ topics: 5, dataLength: 1 }]), RangeError);
  assert.throws(() => validateLogShapes([{ topics: 1, dataLength: 1.5 }]), RangeError);
  assert.throws(() => payoutReceiptBound(4n, false, [{ topics: 1, dataLength: 9_000 }, { topics: 0, dataLength: -8_000 }]), RangeError);
  const contract = new Uint8Array(20).fill(0x78);
  const { chain, w, owner, returnId } = await planned('negative', contract);
  chain.code.set(Buffer.from(contract).toString('hex'), Uint8Array.from([0x00]));
  await assert.rejects(w.burn(returnId, owner, { recipientCallbackLogs: [{ topics: 1, dataLength: 9_000 }, { topics: 0, dataLength: -8_000 }] }),
    (e: unknown) => e instanceof WalletError && e.reason === 'BadInput');
  assert.equal((await w.journal.returns())[0].status, 'planned');
});

test('the same callback bound fits a Paid-only payout but is refused when the payout also seals, before signing', async (t) => {
  const contract = new Uint8Array(20).fill(0x79);
  const { chain, w, owner, returnId, cfg } = await planned('sealing', contract);
  chain.code.set(Buffer.from(contract).toString('hex'), Uint8Array.from([0x00]));
  // the largest callback log with which a Paid-only payout still fits
  let data = 0;
  while (payoutReceiptBound(cfg.K, false, [{ topics: 1, dataLength: data + 1 }], false) <= MAX_BRIDGE_RECEIPT_BYTES) data++;
  const bound = [{ topics: 1, dataLength: data }];
  assert.ok(payoutReceiptBound(cfg.K, false, bound, false) <= MAX_BRIDGE_RECEIPT_BYTES, 'Paid only fits');
  assert.ok(payoutReceiptBound(cfg.K, false, bound, true) > MAX_BRIDGE_RECEIPT_BYTES, 'Paid with SegmentSealed does not');
  const unlock = t.mock.method(owner, 'signUnlock');
  await assert.rejects(w.burn(returnId, owner, { recipientCallbackLogs: bound }),
    (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(unlock.mock.callCount(), 0, 'the burn was not signed');
});

test('an exact simulation that reverts refuses signing with its decoded rule (only the exact call fails)', async (t) => {
  const { w, owner, payer, returnId, exactAnswer, calls } = await planned('revert');
  await w.burn(returnId, owner);
  exactAnswer('revert');
  const sign = t.mock.method(payer, 'signTransaction');
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof Nb2Error && e.rule === 'AlreadyPaid');
  assert.ok(calls.includes('eth_estimateGas'), 'the estimate passed');
  assert.ok(calls.includes('simulateSigned:latest'), 'the refusal came from the exact call');
  assert.equal(sign.mock.callCount(), 0);
});

test('an exact simulation without a hex result fails closed: result null is not a pass', async (t) => {
  const { w, owner, payer, returnId, exactAnswer, calls } = await planned('null');
  await w.burn(returnId, owner);
  exactAnswer('null');
  const sign = t.mock.method(payer, 'signTransaction');
  const broadcasts = calls.filter((m) => m === 'eth_sendRawTransaction').length;
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ProviderFault');
  assert.equal(sign.mock.callCount(), 0, 'nothing was signed');
  assert.equal(calls.filter((m) => m === 'eth_sendRawTransaction').length, broadcasts, 'nothing was broadcast');
  exactAnswer('pass');
  assert.equal((await w.submitRedeem(returnId, payer)).state, 'paid');
});

test('a resumed signed ordinary payout runs the exact checks before rebroadcast and keeps a finalized refusal', async () => {
  const { chain, w, owner, payer, returnId, refuse, calls } = await planned('resume');
  await w.burn(returnId, owner);
  chain.autoMine = false;
  chain.faults.ambiguousSends = 1;
  assert.equal((await w.submitRedeem(returnId, payer)).state, 'pending', 'the send has no wire acknowledgement');
  // the node now refuses the signed bytes at the finalized head: the resume simulates them exactly and records the refusal
  refuse(0n, 'finalized');
  const exact = () => calls.filter((m) => m.startsWith('simulateSigned')).length;
  const broadcasts = () => calls.filter((m) => m === 'eth_sendRawTransaction').length;
  const [s0, b0] = [exact(), broadcasts()];
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.ok(calls.slice(-8).includes('simulateSigned:latest') && calls.slice(-8).includes('simulateSigned:finalized'));
  assert.equal(broadcasts(), b0, 'no rebroadcast');
  const rec = (await w.journal.returns()).find((x) => x.burned)!;
  assert.equal(rec.receiptLimit?.length, 4127);
  assert.equal(rec.sends.length, 1, 'the signed payout is kept');
  // the second resume does not repeat it: refused locally, no simulation, no rebroadcast
  const s1 = exact();
  assert.ok(s1 > s0);
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(exact(), s1);
  assert.equal(broadcasts(), b0);
  // a deliberate retry once the node admits it rebroadcasts the same bytes
  refuse(null);
  chain.autoMine = true;
  assert.notEqual((await w.submitRedeem(returnId, payer, { retryReceiptLimit: true })).state, 'not-paid');
  assert.ok(broadcasts() > b0);
});

test('settlement: the same callback logs pay a Paid-only payout and stop the EVM signer when the payout also seals', async (t) => {
  const world = await setup();
  const { chain, options, cfg } = world;
  const store = new MemoryJournalStore();
  const w = await NativeBridgeV2.open(options('settle', store));
  const payer = evmAccount(chain, 'settle payer');
  const owner = localOwner(key('settle owner'));
  const recipient = HE(key('settle r')).slice(12);
  const ids: Uint8Array[] = [];
  for (let i = 0; i < Number(cfg.K); i++) {
    const p = await w.planDeposit(4n, owner.publicKey);
    await w.submitDeposit(p, payer);
    await w.collectDepositProof(p.intent);
    const rp = await w.planReturn(await w.mint(p.intent), recipient, payer.address);
    await w.burn(rp.returnId, owner);
    ids.push(rp.returnId);
  }
  // the largest callback log with which a Paid-only payout fits; with SegmentSealed the same log crosses the limit
  let data = 0;
  while (payoutReceiptBound(cfg.K, false, [{ topics: 1, dataLength: data + 1 }], false) <= MAX_BRIDGE_RECEIPT_BYTES) data++;
  const callback = [{ topics: 1, dataLength: data }];
  assert.ok(payoutReceiptBound(cfg.K, false, callback, true) > MAX_BRIDGE_RECEIPT_BYTES);
  chain.simulateExact = true;
  chain.receiptLimitCallbackLogs = callback;
  for (const id of ids.slice(0, -1)) assert.equal((await w.submitRedeem(id, payer)).state, 'paid', 'a Paid-only payout settles');
  assert.equal(chain.vault.state().population, cfg.K - 1n, 'the next payout seals the segment');
  const sign = t.mock.method(payer, 'signTransaction');
  await assert.rejects(w.submitRedeem(ids.at(-1)!, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(sign.mock.callCount(), 0, 'the sealing payout was not signed');
  assert.equal(chain.vault.state().population, cfg.K - 1n, 'nothing settled');
});

/** A signed ordinary payout with uncertain delivery that finalized simulation refuses and the wallet records. */
async function refusedPending(seed: string) {
  const x = await planned(seed);
  await x.w.burn(x.returnId, x.owner);
  x.chain.autoMine = false;
  x.chain.faults.ambiguousSends = 1;
  assert.equal((await x.w.submitRedeem(x.returnId, x.payer)).state, 'pending');
  x.refuse(0n, 'finalized');
  await assert.rejects(x.w.submitRedeem(x.returnId, x.payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  const marked = async () => (await x.w.journal.returns()).find((r) => r.burned)!.receiptLimit;
  assert.equal((await marked())?.length, 4127);
  const finalized = () => x.calls.filter((m) => m === 'simulateSigned:finalized').length;
  return { ...x, marked, finalized };
}

test('the ordinary-to-recovery handoff check honours a recorded refusal: a repeated handoff makes no second finalized call', async () => {
  const { w, payer, returnId, finalized, marked } = await refusedPending('handoff');
  const before = finalized();
  for (let i = 0; i < 2; i++) {
    await assert.rejects(w.expiredOrdinaryNonce(returnId, payer.address, [w.evm]),
      (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  }
  assert.equal(finalized(), before, 'the known refusal is repeated locally, not by the node');
  assert.equal((await marked())?.length, 4127);
});

test('an interrupted deliberate retry keeps the refusal: a failed finalized read clears nothing', async () => {
  const { w, payer, returnId, refuse, failFinalized, finalized, marked, calls } = await refusedPending('interrupted');
  // conditions change, the wallet retries deliberately, and the finalized read fails after the latest-state check passed
  refuse(null);
  failFinalized(true);
  const latest = () => calls.filter((m) => m === 'simulateSigned:latest').length;
  const l0 = latest();
  await assert.rejects(w.submitRedeem(returnId, payer, { retryReceiptLimit: true }), (e: unknown) => e instanceof RpcError && e.status === 503);
  assert.ok(latest() > l0, 'the latest-state check ran and passed');
  assert.equal((await marked())?.length, 4127, 'the marker survives the interrupted retry');
  // a default attempt after the interruption is still refused locally, without any simulation
  failFinalized(false);
  const [f0, l1] = [finalized(), latest()];
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.deepEqual([finalized(), latest()], [f0, l1]);
  // a deliberate retry whose checks all pass clears it
  await w.submitRedeem(returnId, payer, { retryReceiptLimit: true });
  assert.equal(await marked(), undefined);
});
