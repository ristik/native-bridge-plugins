/** Bridge protocol 11 in the wallet: seals of the last two epochs, older deposits by the chain's block history (bft-core#1702). */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { concat, eq, fromHex, toHex } from '../../src/bytes.js';
import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { cArr, cBytes, cTag, cUint, u64 } from '../../src/nb2/cbor.js';
import { TAG, TEST_PARAMS, type Config } from '../../src/nb2/config.js';
import { decodeDepositProof, decodeReceiptBacking, encodeDepositProof, verifyReceiptLog, verifyRootMint } from '../../src/nb2/deposit.js';
import { allSeals, certificateCount, depositOf, planReturnSeals, replaceOldSeals, sealEpochs } from '../../src/nb2/fresh.js';
import { HE } from '../../src/nb2/crypto.js';
import { EvmReader, type JsonRpc } from '../../src/nb2/rpc.js';
import { RecoveryAuthority, RecoverySession } from '../../src/nb2/recovery.js';
import { decodeToken, proofsOf, replaceProofs, signedLineage } from '../../src/nb2/token.js';
import { localOwner, type Aggregator } from '../../src/nb2/tokenops.js';
import type { TrustInput } from '../../src/nb2/trust.js';
import { MemoryJournalStore } from '../../src/nb2/journal.js';
import { evidenceOf } from '../../src/nb2/verify.js';
import { nextRoot, nextRootEpoch } from './certification-fixtures.js';
import { evmAccount, key, makeRoot, setup } from './world.js';

const PATH_QUERY = 'unicity_getBlockHistoryProofV1';

const alice = localOwner(key('fresh alice'));
const bob = localOwner(key('fresh bob'));
const recipient = HE(key('fresh recipient')).slice(12);
const seals = (token: Uint8Array): bigint[] => allSeals(sealEpochs(decodeToken(token)));

async function world() {
  const w = await setup();
  const payer = evmAccount(w.chain, 'fresh payer');
  let trust: TrustInput = w.root.trust;
  const open = ({ seed, ...options }: { aggregator?: Aggregator; seed?: string; rpc?: JsonRpc; journal?: MemoryJournalStore } = {}) =>
    NativeBridgeV2.open({ ...w.options(seed ?? 'fresh', store), trust, refreshTrust: async () => trust, ...options });
  const store = w.options('fresh').journal as never;
  /** Move the root chain on. The wallet hears of it by its next sync. */
  const epoch = async (wallet?: NativeBridgeV2) => {
    trust = await nextRootEpoch(w);
    await wallet?.syncTrust();
  };
  /** Move the root chain on without the EVM. The result makes the EVM import the epoch. */
  const rootOnly = async (wallet: NativeBridgeV2) => {
    const next = await nextRoot(w);
    trust = next.trust;
    await wallet.syncTrust();
    return () => w.chain.importEpoch(next);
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
  return { ...w, payer, open, epoch, rootOnly, deposited, minted, paid };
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

test('a payout waits for the import of its epoch before it asks for a path', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 7n);
  const importEpoch = await w.rootOnly(wallet);
  const { returnId } = await wallet.planReturn(token, recipient, w.payer.address);
  await wallet.burn(returnId, alice);
  // the registry has no record that covers the deposit's block yet
  await assert.rejects(wallet.submitRedeem(returnId, w.payer), { reason: 'ImportLag', retryable: true });
  assert.equal(w.chain.calls.includes(PATH_QUERY), false);
  await importEpoch();
  assert.equal((await wallet.submitRedeem(returnId, w.payer)).state, 'paid');
});

test('an operation is found again with renewed bytes of its token', async () => {
  const w = await world();
  const wallet = await w.open();
  const tokens = [];
  for (let i = 0; i < 3; i++) tokens.push(await w.minted(wallet, 9n));
  const outputs = [{ ownerKey: alice.publicKey, amount: 4n }, { ownerKey: bob.publicKey, amount: 5n }];
  const sent = await wallet.transfer(tokens[0], alice, bob.publicKey);
  const children = await wallet.split(tokens[1], alice, outputs);
  const { returnId } = await wallet.planReturn(tokens[2], recipient, w.payer.address);
  await w.epoch(wallet);
  await w.epoch(wallet);
  const renewed = [];
  for (const token of tokens) renewed.push((await wallet.verifyToken(token)).token);
  assert.notDeepEqual(renewed, tokens);
  const lineage = (token: Uint8Array) => signedLineage(decodeToken(token));
  assert.deepEqual(lineage(await wallet.transfer(renewed[0], alice, bob.publicKey)), lineage(sent));
  assert.deepEqual((await wallet.split(renewed[1], alice, outputs)).map(lineage), children.map(lineage));
  assert.deepEqual((await wallet.planReturn(renewed[2], recipient, w.payer.address)).returnId, returnId);
  await wallet.burn(returnId, alice);
  await assert.rejects(wallet.planReturn(tokens[2], recipient, w.payer.address), { reason: 'NotPending' });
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

test('a deposit is not collected without the certificate of its block', async () => {
  const w = await world();
  const journal = new MemoryJournalStore();
  const intent = await w.deposited(await w.open({ journal }), 6n);
  const old = w.chain.blocks.map((block) => `0x${toHex(block.hash)}`);
  const pruned: JsonRpc = { call: async <T>(method: string, params: unknown[]): Promise<T> =>
    method === 'unicity_getSealCompanionV1' && old.includes(params[0] as string) ? { status: 'unknown' } as T : w.chain.call<T>(method, params as never[]) };
  for (let i = 0; i < 20; i++) await w.chain.mine([]);
  await w.epoch();
  const device = await w.open({ journal, rpc: pruned });
  await assert.rejects(device.collectDepositProof(intent), { rule: 'EvidencePruned' });
  const { status, reason } = (await device.journal.deposit(intent))!;
  assert.deepEqual([status, reason], ['deposited', undefined]);
  // with a node that serves it, this device and one restored from the seed build the same mint
  const collected = await (await w.open({ journal })).collectDepositProof(intent);
  assert.ok(decodeReceiptBacking(collected.reason).proof.uc.length > 0);
  const restored = await w.open({ journal: new MemoryJournalStore() });
  assert.deepEqual(await restored.recoverDeposits(1n), [0n]);
  assert.deepEqual((await restored.collectDepositProof(0n)).reason, collected.reason);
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

test('a deposit whose path cannot be had is paid with its certificate while that counts', async () => {
  const w = await world();
  const wallet = await w.open();
  const token = await w.minted(wallet, 7n);
  await w.epoch(wallet);
  w.chain.missingBlocks = true;
  const { record, received } = await w.paid(wallet, token);
  assert.equal(received, 7n);
  assert.deepEqual(seals(fromHex(record.burned!.slice(2))!), [2n, 2n, 1n]);
});

/** A deposit of epoch 1 minted in epoch 3, so that its token holds a block history witness. */
async function mintedByPath() {
  const w = await world();
  const wallet = await w.open();
  const behind = await w.open({ seed: 'fresh receiver' });
  const intent = await w.deposited(wallet, 6n);
  await w.epoch();
  await w.epoch(wallet);
  await wallet.collectDepositProof(intent);
  const token = await wallet.mint(intent);
  const trust = w.chain.verifierTrust!;
  return { ...w, wallet, behind, intent, token, proof: depositOf(decodeToken(token)), trust };
}

test('a path under a record of an epoch the wallet does not know is refused for good', async () => {
  const { behind, wallet, token, proof } = await mintedByPath();
  assert.equal((await behind.verifyReceivedToken(token)).amount, 6n);
  for (const epoch of [4n, 200n]) {
    const witness = concat(u64(epoch), proof.witness!.subarray(8));
    await assert.rejects(wallet.verifyReceivedToken(replaceProofs(decodeToken(token), () => undefined, witness)), { rule: 'BlockHistory', retryable: false });
  }
});

test('proven registry records are kept by chain as well as by epoch', async () => {
  const { cfg, trust, proof, chain } = await mintedByPath();
  const check = (c: Config) => verifyReceiptLog(c, trust, proof);
  await check(cfg);
  for (const other of [{ evmPartition: cfg.evmPartition + 1 }, { evmShard: Uint8Array.of(0x40) }, { executionGenesis: key('another genesis') }]) {
    await assert.rejects(check({ ...cfg, ...other }), { rule: 'BlockHistory' });
  }
  await assert.rejects(new EvmReader(chain).proveHistoryRecord({ ...cfg, evmPartition: cfg.evmPartition + 1 }, trust, 2n));
});

test('a receipt by path needs the trust base of its configuration', async () => {
  const { cfg, trust, proof } = await mintedByPath();
  const { trust: other } = await makeRoot(5);
  other.recordBlockHistory(cfg, 2n, { ...trust.blockHistoryRecord(cfg, 2n)!, sealEpoch: 1n });
  await assert.rejects(verifyReceiptLog(cfg, other, proof), { reason: 'TrustInput' });
});

test('a mint whose signed reason holds a receipt by path is refused', async () => {
  const { cfg, chain, trust, wallet, intent, token, proof } = await mintedByPath();
  const { reason, depositNumber } = await wallet.collectDepositProof(intent);
  const { d, r } = decodeReceiptBacking(reason);
  const { mint } = decodeToken(token);
  const verify = (justification: Uint8Array, allocation: Uint8Array = new Uint8Array()) => verifyRootMint(cfg, chain.domain, trust, { ...mint, justification }, allocation);
  await verify(reason, proof.witness);
  // the vault takes this container only for a seal receipt
  const byPath = cTag(TAG.receiptBacking, cArr(cUint(1), cBytes(d), cUint(depositNumber), cBytes(r), encodeDepositProof(proof)));
  await assert.rejects(verify(byPath), { rule: 'Version' });
});

test('a recovery session takes newer seals of its own lineage only', async () => {
  const w = await world();
  const wallet = await w.open();
  const burned: Uint8Array[] = [];
  for (let i = 0; i < 2; i++) burned.push(evidenceOf(fromHex((await w.paid(wallet, await w.minted(wallet, 3n))).record.burned!.slice(2))!));
  const deployment = { salt: key('salt'), recovery: recipient, runtimeHash: key('runtime'), pins: key('pins') };
  const open = (current: Uint8Array) => RecoverySession.create(w.pins.gamma, burned[0], new RecoveryAuthority(w.root.trust, async () => {}), TEST_PARAMS, deployment, current);
  await open(burned[0]);
  await assert.rejects(open(burned[1]), { reason: 'BadInput' });
});

test('a packet with a seal the vault no longer takes is refused before it is sent', async () => {
  const w = await world();
  for (let i = 0; i < 2; i++) await w.epoch();
  const reader = new EvmReader(w.chain);
  await reader.checkReturnImport(w.cfg, { epoch: 3n, oldest: 2n });
  await assert.rejects(reader.checkReturnImport(w.cfg, { epoch: 3n, oldest: 1n }), { reason: 'SealsExpired' });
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

test('the return plan and the replaced seals follow the shared cases', async () => {
  const { returns } = JSON.parse(readFileSync(new URL('../../../../protocol/vectors/nb2-fresh-history-v1/wallet.json', import.meta.url), 'utf8')) as {
    returns: { id: string; evidence: string; sealEpochs: number[]; outcomes: { tip: number; wait: boolean; replace: number[]; stale: number[] }[] }[];
  };
  assert.equal(returns.length, 3);
  for (const { id, evidence, sealEpochs: expected, outcomes } of returns) {
    assert.deepEqual(seals(fromHex(evidence)!), expected.map(BigInt), id);
    for (const { tip, wait, replace, stale } of outcomes) {
      const epochs = expected.map(BigInt);
      const plan = planReturnSeals(BigInt(tip), epochs);
      assert.deepEqual([plan.wait, plan.replace], [wait, replace], `${id} at tip ${tip}`);
      // a token handed over at this tip gets new proofs for its old seals
      const token = decodeToken(fromHex(evidence)!);
      const deposit = proofsOf(token).length;
      let [renewed, byPath] = [false, false];
      const aggregator = { renew: async (proofs: readonly Uint8Array[]) => (renewed = true, [...proofs]) } as unknown as Aggregator;
      await replaceOldSeals(aggregator, undefined as never, token, BigInt(tip) - 1n, async () => { byPath = true; return undefined; });
      assert.deepEqual([renewed, byPath], [stale.some((i) => i < deposit), stale.includes(deposit)], `${id} at tip ${tip}`);
    }
  }
});
