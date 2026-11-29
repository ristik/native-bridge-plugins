/**
 * The bridge-receipt limit (bft-core#1355) in the wallet: the length rules against known encodings, the pre-burn bound of a sealing
 * payout to the chosen recipient, and the exact-transaction preflight before a payout is signed (ureth's -32055 diagnostic).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { HE } from '../../src/nb2/crypto.js';
import { WalletError } from '../../src/nb2/errors.js';
import { MemoryJournalStore } from '../../src/nb2/journal.js';
import { MAX_BRIDGE_RECEIPT_BYTES, RECEIPT_LIMIT_RPC_CODE, logLength, payoutReceiptBound, receiptLength, receiptLimitOf } from '../../src/nb2/receipt-limit.js';
import { RpcError, type JsonRpc } from '../../src/nb2/rpc.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { evmAccount, key, setup } from './world.js';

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
  const calls: string[] = [];
  // a gateway whose node enforces the limit: the exact type-2 payout is refused at gas >= refuseAt
  const rpc: JsonRpc = {
    call: (m, p) => {
      const t = (p as { type?: string; gas?: string }[])[0];
      calls.push(m === 'eth_call' && t?.type === '0x2' ? 'simulateSigned' : m);
      if (m === 'eth_call' && t?.type === '0x2' && refuseAt !== null && BigInt(t.gas ?? '0') >= refuseAt) {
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
  return { ...world, w, store, payer, owner, returnId: rp.returnId, calls, refuse: (gas: bigint | null) => { refuseAt = gas; } };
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
  const before = calls.filter((m) => m === 'simulateSigned').length;
  assert.ok(before > 0);
  await assert.rejects(w.submitRedeem(returnId, payer), (e: unknown) => e instanceof WalletError && e.reason === 'ReceiptLimit');
  assert.equal(calls.filter((m) => m === 'simulateSigned').length, before, 'no second simulation of the same inputs');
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
