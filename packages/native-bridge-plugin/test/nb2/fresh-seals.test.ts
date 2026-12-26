/** Bridge protocol 11 in the wallet: seals of the last two epochs, older deposits by the chain's block history (bft-core#1702). */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { eq, fromHex, toHex } from '../../src/bytes.js';
import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { decodeDepositProof, encodeDepositProof } from '../../src/nb2/deposit.js';
import { allSeals, certificateCount, depositOf, planReturnSeals, sealEpochs, staleSeals } from '../../src/nb2/fresh.js';
import { HE } from '../../src/nb2/crypto.js';
import { EvmReader } from '../../src/nb2/rpc.js';
import { decodeToken, signedLineage } from '../../src/nb2/token.js';
import { localOwner, type Aggregator } from '../../src/nb2/tokenops.js';
import type { TrustInput } from '../../src/nb2/trust.js';
import { nextRootEpoch } from './certification-fixtures.js';
import { evmAccount, key, setup } from './world.js';

const alice = localOwner(key('fresh alice'));
const bob = localOwner(key('fresh bob'));
const recipient = HE(key('fresh recipient')).slice(12);
const seals = (token: Uint8Array): bigint[] => allSeals(sealEpochs(decodeToken(token)));

async function world() {
  const w = await setup();
  const payer = evmAccount(w.chain, 'fresh payer');
  let trust: TrustInput = w.root.trust;
  const open = (options: { aggregator?: Aggregator; seed?: string } = {}) => NativeBridgeV2.open({ ...w.options(options.seed ?? 'fresh', store), trust,
    refreshTrust: async () => trust, ...(options.aggregator ? { aggregator: options.aggregator } : {}) });
  const store = w.options('fresh').journal as never;
  /** Move the root chain on. The wallet hears of it by its next sync. */
  const epoch = async (wallet?: NativeBridgeV2) => {
    trust = await nextRootEpoch(w);
    await wallet?.syncTrust();
  };
  const deposited = async (wallet: NativeBridgeV2, amount: bigint) => {
    const { intent } = await wallet.planDeposit(amount, alice.publicKey);
    await wallet.submitDeposit(intent, payer);
    return intent;
  };
  const minted = async (wallet: NativeBridgeV2, amount: bigint) => {
    const intent = await deposited(wallet, amount);
    await wallet.collectDepositProof(intent);
    return wallet.mint(intent);
  };
  const paid = async (wallet: NativeBridgeV2, token: Uint8Array, owner = alice) => {
    const { returnId } = await wallet.planReturn(token, recipient, payer.address);
    await wallet.burn(returnId, owner);
    const before = w.chain.balanceOf(recipient);
    const result = await wallet.submitRedeem(returnId, payer);
    assert.equal(result.state, 'paid');
    return { returnId, received: w.chain.balanceOf(recipient) - before, record: (await wallet.journal.ret(`0x${toHex(returnId)}`))! };
  };
  return { ...w, payer, open, epoch, deposited, minted, paid };
}

test('an immediate return pays with one aggregator certificate and no history query', async () => {
  const w = await world();
  const wallet = await w.open();
  const { received, record } = await w.paid(wallet, await w.minted(wallet, 8n));
  assert.equal(received, 8n);
  const part = decodeToken(fromHex(record.burned!.slice(2))!);
  assert.equal(certificateCount(part), 1);
  assert.equal(depositOf(part).witness, undefined);
  assert.equal(w.agg.renewals, 1);
  assert.equal(w.chain.calls.includes('unicity_getBlockHistoryProofV1'), false);
});

test('an immediate return needs nothing from an aggregator that cannot renew', async () => {
  const w = await world();
  const wallet = await w.open({ aggregator: { certify: (request) => w.agg.certify(request) } });
  const { received, record } = await w.paid(wallet, await w.minted(wallet, 8n));
  assert.equal(received, 8n);
  assert.equal(certificateCount(decodeToken(fromHex(record.burned!.slice(2))!)), 2);
});

test('a token kept over several epochs is renewed, transferred and paid out', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 9n);
  await w.epoch(wallet);
  // seals of the previous epoch still count
  assert.deepEqual((await wallet.verifyToken(token)).token, token);
  assert.equal(w.agg.renewals, 0);
  await w.epoch(wallet);
  const held = await wallet.verifyToken(token);
  assert.equal(held.amount, 9n);
  assert.notDeepEqual(held.token, token);
  assert.deepEqual(seals(held.token), [3n]);
  assert.deepEqual(signedLineage(decodeToken(held.token)), signedLineage(decodeToken(token)));
  // the holder may still hand in the old bytes
  const sent = await wallet.transfer(token, alice, bob.publicKey);
  assert.deepEqual(seals(sent), [3n, 3n]);
  const receiver = await w.open({ seed: 'fresh receiver' });
  assert.equal((await receiver.verifyReceivedToken(sent)).amount, 9n);
  assert.equal((await w.paid(receiver, sent, bob)).received, 9n);
});

test('a split of an old token gives children that verify, also when it is resumed later', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 9n);
  await w.epoch(wallet);
  await w.epoch(wallet);
  const outputs = [{ ownerKey: alice.publicKey, amount: 4n }, { ownerKey: bob.publicKey, amount: 5n }];
  const children = await wallet.split(token, alice, outputs);
  await w.epoch(wallet);
  await w.epoch(wallet);
  const again = await wallet.split(token, alice, outputs);
  for (const [i, child] of again.entries()) {
    assert.deepEqual(new Set(seals(child)), new Set([5n]));
    assert.deepEqual(signedLineage(decodeToken(child)), signedLineage(decodeToken(children[i])));
  }
  assert.equal((await w.paid(wallet, children[0])).received, 4n);
});

test('a burn left for several epochs is paid out under the same redemption ID', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 7n);
  const { returnId } = await wallet.planReturn(token, recipient, w.payer.address);
  const { eta } = await wallet.burn(returnId, alice);
  for (let i = 0; i < 3; i++) await w.epoch();
  const reopened = await w.open();
  assert.equal((await reopened.submitRedeem(returnId, w.payer)).state, 'paid');
  const record = (await reopened.journal.ret(`0x${toHex(returnId)}`))!;
  assert.equal(record.eta, `0x${toHex(eta)}`);
  assert.equal(record.source, `0x${toHex(token)}`);
  assert.deepEqual(seals(fromHex(record.burned!.slice(2))!), [4n, 4n]);
});

test('a return with a seal of the previous epoch gets current ones, so it survives the next switch', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 7n);
  const { returnId } = await wallet.planReturn(token, recipient, w.payer.address);
  await wallet.burn(returnId, alice);
  await w.epoch(wallet);
  assert.equal((await wallet.submitRedeem(returnId, w.payer)).state, 'paid');
  assert.deepEqual(seals(fromHex((await wallet.journal.ret(`0x${toHex(returnId)}`))!.burned!.slice(2))!), [2n, 2n]);
});

test('a payout waits while the EVM has not imported the epoch of its seals', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 7n);
  await w.epoch(wallet);
  const { returnId } = await wallet.planReturn(token, recipient, w.payer.address);
  await wallet.burn(returnId, alice);
  w.chain.importedTipEpoch = 1n;
  const sends = () => w.chain.calls.filter((m) => m === 'eth_sendRawTransaction').length;
  const before = sends();
  await assert.rejects(wallet.submitRedeem(returnId, w.payer), { reason: 'ImportLag', retryable: true });
  assert.equal(sends(), before);
  w.chain.importedTipEpoch = undefined;
  assert.equal((await wallet.submitRedeem(returnId, w.payer)).state, 'paid');
});

test('a deposit collected late is minted by path and keeps its certificate, so the seed rebuilds the same mint', async () => {
  const w = await world();
  const wallet = await w.open();
  const intent = await w.deposited(wallet, 6n);
  await w.epoch(wallet);
  await w.epoch(wallet);
  const { reason } = await wallet.collectDepositProof(intent);
  const token = await wallet.mint(intent);
  const deposit = depositOf(decodeToken(token));
  assert.ok(deposit.witness && deposit.uc.length > 0);
  const restored = await NativeBridgeV2.open({ ...w.options('fresh'), trust: await nextRootEpoch(w) });
  assert.deepEqual(await restored.recoverDeposits(1n), [0n]);
  assert.deepEqual((await restored.collectDepositProof(0n)).reason, reason);
  assert.deepEqual(signedLineage(decodeToken(await restored.mint(0n))), signedLineage(decodeToken(token)));
});

test('a path the node cannot give yet is retried, one it can never give needs another node', async () => {
  const w = await world();
  const wallet = await w.open();
  const intent = await w.deposited(wallet, 6n);
  await w.epoch(wallet);
  await w.epoch(wallet);
  w.chain.historyNotReady = 1;
  await assert.rejects(wallet.collectDepositProof(intent), { reason: 'HistoryPending', retryable: true });
  w.chain.missingBlocks = true;
  await assert.rejects(wallet.collectDepositProof(intent), { rule: 'EvidencePruned' });
  w.chain.missingBlocks = false;
  await wallet.collectDepositProof(intent);
});

test('a lying history answer is refused by the certified record', async () => {
  const w = await world();
  const wallet = await w.open();
  const intent = await w.deposited(wallet, 6n);
  await w.epoch(wallet);
  await w.epoch(wallet);
  const trust = w.chain.certificateAuthority!.root.trust;
  const rpc = { call: async <T>(method: string, params: unknown[]): Promise<T> => {
    const answer = await w.chain.call<T>(method, params as never[]);
    if (method === 'unicity_getBlockHistoryProofV1') (answer as { siblings: string[] }).siblings[3] = `0x${'11'.repeat(32)}`;
    return answer;
  } };
  const reader = new EvmReader(rpc);
  const block = w.chain.blocks[2];
  await assert.rejects(reader.historyWitness(w.cfg, trust, 2n, block.hash), { reason: 'ProviderFault' });
  const honest = new EvmReader(w.chain);
  assert.equal((await honest.historyWitness(w.cfg, trust, 2n, block.hash)).length, 1032);
  await assert.rejects(honest.historyWitness(w.cfg, trust, 2n, w.chain.blocks[3].hash), { reason: 'ProviderFault' });
  await wallet.collectDepositProof(intent);
});

test('a certified payment and a seal receipt stay provable after their committees retired', async () => {
  const w = await world();
  const wallet = await w.open();
  // K = 4: the fourth payout seals a segment
  let last: Awaited<ReturnType<typeof w.paid>> | undefined;
  for (let i = 0; i < 4; i++) last = await w.paid(wallet, await w.minted(wallet, 2n));
  for (let i = 0; i < 2; i++) await w.epoch(wallet);
  const seal = (await wallet.newestSealReceipt())!;
  assert.ok(decodeDepositProof(seal.encoded).witness);
  assert.ok(eq(encodeDepositProof(decodeDepositProof(seal.encoded)), seal.encoded));
  assert.equal((await wallet.reconcile(last!.returnId)).state, 'paid');
  assert.equal((await w.paid(wallet, await w.minted(wallet, 3n))).received, 3n);
});

test('the return plan follows the shared cases', () => {
  const { returns } = JSON.parse(readFileSync(new URL('../../../../protocol/vectors/nb2-fresh-history-v1/wallet.json', import.meta.url), 'utf8')) as {
    returns: { id: string; evidence: string; sealEpochs: number[]; outcomes: { tip: number; wait: boolean; replace: number[]; stale: number[] }[] }[];
  };
  assert.equal(returns.length, 3);
  for (const { id, evidence, sealEpochs: expected, outcomes } of returns) {
    assert.deepEqual(seals(fromHex(evidence)!), expected.map(BigInt), id);
    for (const { tip, wait, replace, stale } of outcomes) {
      const epochs = expected.map(BigInt);
      const plan = planReturnSeals(BigInt(tip), epochs);
      assert.deepEqual([plan.wait, plan.replace, staleSeals(BigInt(tip), epochs)], [wait, replace, stale], `${id} at tip ${tip}`);
    }
  }
});
