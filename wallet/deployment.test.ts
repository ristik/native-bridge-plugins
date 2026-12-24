import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';

import { toHex } from '../packages/native-bridge-plugin/src/bytes.js';
import { abiEncode } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import { NativeBridgeV2 } from '../packages/native-bridge-plugin/src/nb2/bridge.js';
import { encodeConfig } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import type { JsonRpc } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { FakeChain, key, setup, WORLD_GAS } from '../packages/native-bridge-plugin/test/nb2/world.js';
import { Wallet, burn, connectionOf, hx, mint, planDeposit, receive, redeem, sendDeposit, transfer } from './core.js';
import { publishTable, tableKey } from './table-fixture.js';

async function fixture(t: TestContext) {
  const s = await setup(undefined, true);
  const { chain, cfg, root } = s;
  const dir = mkdtempSync(join(tmpdir(), 'wallet-table-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'trust-base.bundle.cbor'), root.bundle);
  writeFileSync(join(dir, 'trust-base.genesis.entryid'), hx(root.pin));
  const recovery = new Uint8Array(20).fill(7);
  const factory = new Uint8Array(20).fill(8);
  const manifest = {
    pins: { gamma: hx(chain.gamma), build: 'test', vaultAddress: hx(cfg.vault), vaultRuntimeCodeHash: hx(HE(chain.vaultCode)),
      maxEncodedTxBytes: 524288, userGasLimit: '60000000', gasReserve: '500000', returnReserveSegments: 64,
      deploymentBlock: 1, stateReadOnly: false },
    deployment: { contracts: { recovery: { address: hx(recovery) } }, erc20: { factory: hx(factory) } },
  };
  const release = join(dir, 'nb2-release.json');
  function publish() {
    const bytes = JSON.stringify(manifest);
    writeFileSync(release, bytes);
    return connectionOf({release, rpc: 'http://127.0.0.1:9', releaseSha256: createHash('sha256').update(bytes).digest('hex')});
  }
  const wallet = (rpc: JsonRpc = chain, conn = publish()) => new Wallet(dir, key('table fixture'), conn)
    .open({rpc, aggregator: s.agg, gas: WORLD_GAS, lock: false});
  const table = () => publishTable(chain, cfg.vault, recovery, factory);
  return {...s, dir, manifest, publish, wallet, table, recovery, factory};
}

test('two valid vaults at one certified head under one trust pin, only the listed vault opens', async t => {
  const { root, chain, cfg, options, pins, manifest, table, wallet } = await fixture(t);
  const second = { ...cfg, vault: new Uint8Array(20).fill(0xbb) };
  const other = await FakeChain.create(root, second, undefined, true);
  chain.code.set(toHex(second.vault), other.vaultCode);
  await table();
  const rpc: JsonRpc = { async call<T>(method: string, params: unknown[]) {
    if (method === 'eth_call' && (params[0] as {to: string}).to === hx(second.vault)) return hx(abiEncode([{bytes: other.gamma}])) as T;
    if (method === 'eth_getProof') assert.deepEqual(params[1], [], 'the gateway allows only account proofs for the table');
    return chain.call<T>(method, params);
  }};
  // Both pass the original install checks and have code accounts in this state.
  await NativeBridgeV2.open({...options('a'), rpc});
  await NativeBridgeV2.open({...options('b'), rpc, pins: {...pins, gamma: other.gamma, vaultRuntimeCodeHash: HE(other.vaultCode)}});
  const listed = await wallet(rpc);
  assert.deepEqual(listed.bridge.cfg.vault, cfg.vault);
  const head = await listed.bridge.evm.certifiedExecutionHead(cfg, root.trust);
  assert.deepEqual((await listed.bridge.evm.accountAt(head, second.vault)).codeHash, HE(other.vaultCode));
  Object.assign(manifest.pins, {gamma: hx(other.gamma), vaultAddress: hx(second.vault), vaultRuntimeCodeHash: hx(HE(other.vaultCode))});
  await assert.rejects(wallet(rpc), /certified genesis bridge table/);
});

test('the certified runtime binds the configuration even when config() agrees with a false release', async t => {
  const { cfg, chain, manifest, table, wallet, publish } = await fixture(t);
  await table();
  const pinned = publish();
  const gamma = encodeConfig({...cfg, Qmax: cfg.Qmax - 1n});
  manifest.pins.gamma = hx(gamma);
  publish();
  await assert.rejects(async () => wallet(chain, pinned), /SHA-256/);
  const rpc: JsonRpc = { async call<T>(method: string, params: unknown[]) {
    if (method === 'eth_call') return hx(abiEncode([{bytes: gamma}])) as T;
    return chain.call<T>(method, params);
  }};
  await assert.rejects(wallet(rpc), /certified account and configuration/);
  manifest.pins.gamma = hx(chain.gamma);
  chain.code.set(toHex(cfg.vault), Uint8Array.of(0xfe));
  await assert.rejects(wallet(), /certified account and configuration/);
});

test('the release cannot select an EVM partition or shard', async t => {
  const { cfg, manifest, wallet } = await fixture(t);
  for (const change of [{evmPartition: 18}, {evmShard: Uint8Array.of(0x40)}]) {
    manifest.pins.gamma = hx(encodeConfig({...cfg, ...change}));
    await assert.rejects(wallet(), /partition 8 and shard 0x80/);
  }
});

test('missing table, wrong entries, extra slot and mutable table code fail closed', async t => {
  const { chain, cfg, recovery, factory, table, wallet, dir } = await fixture(t);
  const certify = async () => { await chain.mine([]); await chain.mine([]); };
  const rejected = async () => {
    await assert.rejects(wallet(), /certified genesis bridge table/);
    assert.ok(!readdirSync(dir).some(f => f.startsWith('bridge-evidence')));
  };
  await certify();
  await rejected();
  await publishTable(chain, cfg.vault, factory, recovery);
  await rejected();
  await table();
  const slots = chain.accountSlots.get(tableKey)!;
  slots.set(4n, 1n);
  await certify();
  await rejected();
  slots.delete(4n);
  chain.code.set(tableKey, Uint8Array.of(0x00));
  await certify();
  await rejected();
});

test('a different certified state root cannot supply the account path', async t => {
  const { chain, table, wallet } = await fixture(t);
  await table();
  const old = chain.blocks.at(-2)!;
  chain.fund(new Uint8Array(20).fill(0x55), 1n);
  await chain.mine([]);
  await chain.mine([]);
  assert.notDeepEqual(chain.blocks.at(-2)!.header.stateRoot, old.header.stateRoot);
  const rpc: JsonRpc = { async call<T>(method: string, params: unknown[]) {
    if (method === 'eth_getProof') return chain.call<T>(method, [params[0], [], {blockHash: hx(old.hash), requireCanonical: true}]);
    return chain.call<T>(method, params);
  }};
  await assert.rejects(wallet(rpc), /certified state proof does not verify/);
});

async function burned(t: TestContext) {
  const f = await fixture(t);
  await f.table();
  const w = await f.wallet();
  f.chain.fund(w.signer.address, 10n ** 24n);
  await planDeposit(w, 'coin', 10n);
  await sendDeposit(w, 'coin');
  await mint(w, 'coin');
  await burn(w, 'coin');
  const file = join(f.dir, readdirSync(f.dir).find(name => name.startsWith('bridge-evidence-'))!);
  return {...f, file};
}

for (const damage of ['truncated', 'missing read']) test(`return repairs ${damage} installation evidence before payout`, async t => {
  const {file, wallet} = await burned(t);
  const bytes = readFileSync(file, 'utf8');
  const saved = JSON.parse(bytes);
  const key = Object.keys(saved.reads).find(k => k.includes('eth_chainId'))!;
  assert.ok(key);
  delete saved.reads[key];
  writeFileSync(file, damage === 'truncated' ? bytes.slice(0, 100) : JSON.stringify(saved));
  const recovered = await wallet();
  assert.ok(Object.hasOwn(JSON.parse(readFileSync(file, 'utf8')).reads, key));
  await wallet({call: async () => assert.fail('the repaired evidence needs no RPC')});
  assert.equal((await redeem(recovered, 'coin', 0, 0)).state, 'paid');
});

test('a native wallet without a digest still checks the bridge before accepting an incoming token', async t => {
  const {chain, dir, publish, table, wallet, agg, recovery, factory} = await fixture(t);
  await table();
  const payer = await wallet();
  chain.fund(payer.signer.address, 10n ** 24n);
  await planDeposit(payer, 'coin', 10n);
  await sendDeposit(payer, 'coin');
  await mint(payer, 'coin');
  const legacy = {...publish(), releaseSha256: undefined};
  const bob = new Wallet(join(dir, 'bob'), key('bob'), legacy);
  const token = await transfer(payer, 'coin', 'sent', 0, bob.ownerPub(0));
  const open = () => bob.open({rpc: chain, aggregator: agg, gas: WORLD_GAS, lock: false});
  await publishTable(chain, new Uint8Array(20).fill(0x55), recovery, factory);
  await assert.rejects(receive(await open(), 'pay', token, 0, true), /genesis bridge table/);
  assert.equal(bob.has('pay'), false);
  await table();
  assert.match(await receive(await open(), 'pay', token, 0), /Ownership verified/);
  await assert.rejects(planDeposit(bob, 'new', 1n), /independent SHA-256 pin/);
});

test('a deposit sent before the upgrade can be reconciled and minted without a digest or another broadcast', async t => {
  const {chain, wallet, publish, table} = await fixture(t);
  await table();
  let lost = true, broadcasts = 0;
  const rpc: JsonRpc = { call<T>(method: string, params: unknown[]) {
    if (method === 'eth_sendRawTransaction') broadcasts++;
    if (lost && method === 'eth_getTransactionReceipt') throw new Error('connection lost');
    return chain.call<T>(method, params);
  }};
  const w = await wallet(rpc);
  chain.fund(w.signer.address, 10n ** 24n);
  const plan = await planDeposit(w, 'coin', 10n);
  await assert.rejects(sendDeposit(w, 'coin'), /connection lost/);
  assert.equal((await w.bridge.journal.deposit(plan.intent))?.status, 'submitted');
  lost = false;
  await chain.mine([]);
  await chain.mine([]);
  const reopened = await wallet(rpc, {...publish(), releaseSha256: undefined});
  await sendDeposit(reopened, 'coin');
  assert.equal((await mint(reopened, 'coin')).amount, 10n);
  assert.equal(broadcasts, 1);
});

test('a dropped deposit points to pin-release before the wallet can rebroadcast it', async t => {
  const {chain, wallet, publish, table} = await fixture(t);
  await table();
  let attempts = 0;
  const rpc: JsonRpc = { call<T>(method: string, params: unknown[]) {
    if (method === 'eth_sendRawTransaction' && ++attempts === 1) throw new Error('connection lost');
    return chain.call<T>(method, params);
  }};
  const w = await wallet(rpc);
  chain.fund(w.signer.address, 10n ** 24n);
  await planDeposit(w, 'coin', 10n);
  await assert.rejects(sendDeposit(w, 'coin'), /connection lost/);
  const reopened = await wallet(rpc, {...publish(), releaseSha256: undefined});
  await assert.rejects(sendDeposit(reopened, 'coin'), /Unconfirmed.*pending.*pin-release --release-sha256 HEX/);
  assert.equal(attempts, 1);
});

test('pin-release checks the exact file and only adds a missing digest', async t => {
  const {dir, publish} = await fixture(t);
  const {releaseSha256, ...legacy} = publish();
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify(legacy));
  assert.throws(() => Wallet.pinRelease(dir, '0'.repeat(64)), /does not match/);
  assert.deepEqual(JSON.parse(readFileSync(config, 'utf8')), legacy);
  Wallet.pinRelease(dir, releaseSha256!);
  assert.deepEqual(JSON.parse(readFileSync(config, 'utf8')), {...legacy, releaseSha256});
  assert.throws(() => Wallet.pinRelease(dir, releaseSha256!), /unpinned/);
});

test('an existing native wallet without a release digest pays a burn but cannot start or broadcast deposits', async t => {
  const {chain, wallet, publish, file, dir} = await burned(t);
  await planDeposit(await wallet(), 'planned', 1n);
  rmSync(file);
  const legacy = {...publish(), releaseSha256: undefined};
  const reopened = await wallet(chain, legacy);
  await assert.rejects(planDeposit(reopened, 'new', 1n), /independent SHA-256 pin/);
  await assert.rejects(sendDeposit(reopened, 'planned'), /independent SHA-256 pin/);
  await assert.rejects(Wallet.create(join(dir, 'fresh'), legacy, () => key('new'), {rpc: chain}), /independent SHA-256 pin/);
  assert.equal((await redeem(reopened, 'coin', 0, 0)).state, 'paid');
});

test('a return can proceed without a saved or live table proof, deposits remain disabled', async t => {
  const {chain, file, dir, publish, agg} = await burned(t);
  rmSync(file);
  const rpc: JsonRpc = { call<T>(method: string, params: unknown[]) {
    if (params[0] === '0x' + tableKey) throw new Error('proof unavailable');
    return chain.call<T>(method, params);
  }};
  const w = await new Wallet(dir, key('table fixture'), publish()).open({rpc, aggregator: agg, gas: WORLD_GAS, allowReturnsOnly: true});
  await assert.rejects(planDeposit(w, 'new', 1n), /verification unavailable/);
  assert.equal((await redeem(w, 'coin', 0, 0)).state, 'paid');
  assert.ok(!readdirSync(dir).some(f => f.startsWith('bridge-evidence-')));
});

test('a saved check reopens a burned return offline and the payout needs no table RPC', async t => {
  const { chain, wallet, table } = await fixture(t);
  await table();
  const w = await wallet();
  chain.fund(w.signer.address, 10n ** 24n);
  await planDeposit(w, 'coin', 10n);
  await sendDeposit(w, 'coin');
  await mint(w, 'coin');
  const original = await burn(w, 'coin');
  let offline = true;
  const rpc: JsonRpc = { async call<T>(method: string, params: unknown[]) {
    if (offline || params[0] === '0x' + tableKey) throw new Error('RPC unavailable');
    return chain.call<T>(method, params);
  }};
  const reopened = await wallet(rpc);
  assert.deepEqual((await burn(reopened, 'coin')).burned, original.burned);
  offline = false;
  assert.equal((await redeem(reopened, 'coin', 0, 0)).state, 'paid');
});

test('saved evidence is verified again and cannot authorize a deposit on a reset endpoint', async t => {
  const { dir, chain, cfg, table, wallet } = await fixture(t);
  await table();
  await wallet();
  const reopened = await wallet();
  chain.fund(reopened.signer.address, 10n ** 24n);
  await planDeposit(reopened, 'coin', 10n);
  chain.code.set(toHex(cfg.vault), Uint8Array.of(0));
  await assert.rejects(sendDeposit(reopened, 'coin'), /runtime code hash/);
  assert.ok(!chain.calls.includes('eth_sendRawTransaction'));

  const file = join(dir, readdirSync(dir).find(f => f.startsWith('bridge-evidence-'))!);
  const saved = JSON.parse(readFileSync(file, 'utf8'));
  const proof = Object.keys(saved.reads).find(k => k.includes(tableKey))!;
  saved.reads[proof].accountProof = [];
  writeFileSync(file, JSON.stringify(saved));
  await assert.rejects(wallet(), /vault code does not match/);
});
