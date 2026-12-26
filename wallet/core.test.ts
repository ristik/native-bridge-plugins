import { publishTable, issuerTable } from './table-fixture.js';
/**
 * The reference wallet's core against the plug-in's offline simulator (packages/native-bridge-plugin/test/nb2/world.ts): the transfer
 * journal, the durable store under a power loss, the wallet lock and the installation check at init (the review of nbp#79).
 */
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ITrustBaseSource } from '@unicitylabs/state-transition-sdk/lib/api/ITrustBaseSource.js';
import { TrustBaseStatus } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseRange.js';
import { encodeTrustBaseResponse } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseResponseWire.js';

import { toHex } from '../packages/native-bridge-plugin/src/bytes.js';
import { B1_ADMISSION_SCHEMA, DEADLINE_TERMS_SPECIFICATION, HOLDER_TERMS_SPECIFICATION } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { MAX_BRIDGE_RECEIPT_BYTES, payoutReceiptBound } from '../packages/native-bridge-plugin/src/nb2/receipt-limit.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { Nb2Error, WalletError, type WalletReason } from '../packages/native-bridge-plugin/src/nb2/errors.js';
import { LocalKeySigner, signTx } from '../packages/native-bridge-plugin/src/nb2/evm.js';
import { Journal } from '../packages/native-bridge-plugin/src/nb2/journal.js';
import { EvmReader } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { MAX_TRANSFER_PAIR } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { type Aggregator } from '../packages/native-bridge-plugin/src/nb2/tokenops.js';
import { framedProof, successor, withSeal, withoutQuorum } from '../packages/native-bridge-plugin/test/nb2/certification-fixtures.js';
import { WORLD_GAS, key, roundNow, setup } from '../packages/native-bridge-plugin/test/nb2/world.js';
import { admissionFixture, certifiedIssuerFixture } from '../packages/native-bridge-plugin/test/nb2/issuer-fixture.js';
import { checkedIssuerFees, DEFAULT_ISSUER_FEE_CAPS, issuerActivationCode } from './issuer.js';
import { readOrdinaryRanges, readRecoveryRelease } from './recovery.js';
import { REGISTRY_LAG_MS, FileJournalStore, RegistryLagExpired, Wallet, burn, connectionOf, io, lockWallet, mint, pinsOf, planDeposit, planReturn, receive, redeem, retry, sendDeposit, split, transfer, type OpenOptions, type WalletConfig } from './core.js';

const dirs: string[] = [];
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'nb2-wallet-'));
  dirs.push(d);
  return d;
};
const hex = (b: Uint8Array): string => `0x${toHex(b)}`;

test('a large journal retains its legacy base and reloads exact entries after failed writes', async () => {
  const file = join(tmp(), 'journal.json');
  const store = new FileJournalStore(file);
  assert.ok(await store.putIf('fees/1', null, '17'));
  const legacy = readFileSync(file, 'utf8');
  const packet = 'a'.repeat(1024 * 1024);
  assert.ok(await store.putIf('checkpoint', null, packet));
  assert.ok(await store.putIf('fees/1', '17', '19'));
  assert.equal(readFileSync(file, 'utf8'), legacy);
  assert.equal(await store.putIf('fees/1', '17', '20'), false);

  const fsync = io.fsync;
  try {
    io.fsync = () => { throw new Error('stopped before the new entry was renamed'); };
    await assert.rejects(async () => store.putIf('fees/1', '19', '21'), /stopped before/);
  } finally { io.fsync = fsync; }
  assert.deepEqual(await store.entries('fees/'), [['fees/1', '19']]);

  const durable = io.durable;
  try {
    io.durable = () => { throw new Error('stopped after the new entry was committed'); };
    await assert.rejects(async () => store.putIf('fees/1', '19', '23'), /stopped after/);
  } finally { io.durable = durable; }
  const reopened = new FileJournalStore(file);
  assert.deepEqual(await reopened.entries('fees/'), [['fees/1', '23']]);
  assert.equal(await reopened.get('checkpoint'), packet);
});

/** An aggregator that counts submissions and can lose power right after one is certified. */
class Flaky implements Aggregator {
  public submitted = 0;
  public crashNext = false;
  public onSubmit: (request: Uint8Array) => void = () => undefined;
  public constructor(private readonly inner: Aggregator) {}
  public async certify(request: Uint8Array): Promise<Uint8Array> {
    this.submitted++;
    this.onSubmit(request);
    const p = await this.inner.certify(request);
    if (this.crashNext) {
      this.crashNext = false;
      throw new Error('power lost after certification');
    }
    return p;
  }
}

/** A simulated deployment, its published files, and a wallet directory on it with one minted 10-unit token `coin`. */
async function world(opts: { badCodeHash?: boolean; profile?: Uint8Array } = {}) {
  const s = await setup(opts.profile, true);
  const pub = tmp();
  const pins = {
    gamma: hex(s.pins.gamma), build: 'test', vaultRuntimeCodeHash: opts.badCodeHash ? `0x${'11'.repeat(32)}` : hex(s.pins.vaultRuntimeCodeHash),
    maxEncodedTxBytes: 524288, userGasLimit: '60000000', gasReserve: '500000', returnReserveSegments: 64, deploymentBlock: 1, stateReadOnly: false,
  };
  const recovery = new Uint8Array(20).fill(7), factory = new Uint8Array(20).fill(8);
  await publishTable(s.chain, s.cfg.vault, recovery, factory);
  writeFileSync(join(pub, 'nb2-release.json'), JSON.stringify({ pins,
    deployment: {contracts: {recovery: {address: hex(recovery)}}, erc20: {factory: hex(factory)}}, trust: { bundle: 'trust-base.bundle.cbor', origin: { usableEpoch: '1', rootRound: '1000000' } } }));
  writeFileSync(join(pub, 'trust-base.bundle.cbor'), s.root.bundle);
  writeFileSync(join(pub, 'trust-base.genesis.entryid'), `${hex(s.root.pin)}\n`);
  const config: WalletConfig = connectionOf({ release: join(pub, 'nb2-release.json'),
    releaseSha256: createHash('sha256').update(readFileSync(join(pub, 'nb2-release.json'))).digest('hex'), rpc: 'http://127.0.0.1:9/unused' });
  const agg = new Flaky(s.agg);
  const dir = join(tmp(), 'w');
  const secret = key('wallet secret');
  const openAt = (d = dir, overrides: OpenOptions = {}): Promise<Wallet> => new Wallet(d, secret, config).open({ check: false, lock: false, rpc: s.chain, aggregator: agg, gas: WORLD_GAS, ...overrides });
  return { ...s, config, agg, dir, secret, openAt };
}

test('issuance backup migrates the native high-water mark and restores unequal domain counters', async () => {
  const native = await world();
  const other = await world({ profile: new Uint8Array(32).fill(4) });
  const first = await native.openAt();
  native.chain.fund(first.signer.address, 10n ** 24n);
  await planDeposit(first, 'low', 2n);
  await planDeposit(first, 'unused', 2n);
  await planDeposit(first, 'high', 6n);
  await sendDeposit(first, 'high');
  const backupPath = (w: Wallet) => join(native.dir, `backup-${toHex(w.bridge.domain)}.json`);
  const legacy = join(native.dir, 'backup.json');
  writeFileSync(legacy, readFileSync(backupPath(first)));
  rmSync(backupPath(first));

  const second = await other.openAt(native.dir);
  other.chain.fund(second.signer.address, 10n ** 24n);
  await planDeposit(second, 'other', 7n);
  await sendDeposit(second, 'other');
  assert.equal(existsSync(legacy), false);
  assert.equal(JSON.parse(readFileSync(backupPath(first), 'utf8')).next, '3');
  assert.equal(JSON.parse(readFileSync(backupPath(second), 'utf8')).next, '1');

  rmSync(join(native.dir, 'journal.json'));
  const restoredFirst = await native.openAt();
  const restoredSecond = await other.openAt(native.dir);
  assert.deepEqual(await restoredFirst.recoverDeposits(), [2n]);
  assert.deepEqual(await restoredSecond.recoverDeposits(), [0n]);
  assert.equal((await restoredFirst.bridge.journal.intents())?.next, '3');
  assert.equal((await restoredSecond.bridge.journal.intents())?.next, '1');
});

async function withCoin() {
  const x = await world();
  const w = await x.openAt();
  x.chain.fund(w.signer.address, 10n ** 24n);
  await planDeposit(w, 'coin', 10n);
  await sendDeposit(w, 'coin');
  await mint(w, 'coin');
  return { ...x, w };
}

test('transfer: an invalid new name is refused before anything is submitted', async () => {
  const { w, agg } = await withCoin();
  const before = agg.submitted;
  for (const bad of ['coin 2', '', '../x', 'a/b']) await assert.rejects(transfer(w, 'coin', bad, 1), /a token name is/);
  assert.equal(agg.submitted, before, 'nothing reached the aggregator');
  assert.equal(w.entry('coin').spent, undefined);
  await transfer(w, 'coin', 'coin2', 1); // the token is still spendable
  assert.equal((await w.bridge.verifyToken(w.token('coin2'))).amount, 10n);
});

test('transfer: an existing name is refused before anything is submitted, and its token is untouched', async () => {
  const { w, agg } = await withCoin();
  await split(w, 'coin', 0, [{ label: 'a', amount: 4n }, { label: 'b', amount: 6n }]);
  const held = readFileSync(join(w.dir, 'tokens', 'b.cbor'));
  const before = agg.submitted;
  await assert.rejects(transfer(w, 'a', 'b', 1), /already has a token named b/);
  await assert.rejects(transfer(w, 'a', 'a', 1), /already has a token named a/);
  assert.equal(agg.submitted, before);
  assert.deepEqual(readFileSync(join(w.dir, 'tokens', 'b.cbor')), held);
  assert.equal(w.entry('a').spent, undefined);
  // a spent token cannot be spent again
  await assert.rejects(transfer(w, 'coin', 'c', 1), /coin is spent \(split into a, b\)/);
});

test('transfer: a crash after certification resumes from the journal with the same request', async () => {
  const x = await withCoin();
  x.agg.crashNext = true;
  await assert.rejects(transfer(x.w, 'coin', 'coin2', 1), /power lost/);
  assert.ok(existsSync(join(x.dir, 'tokens', 'coin2.pending.json')), 'the request was journaled before it was submitted');
  assert.match(x.w.entry('coin').spent ?? '', /transfer pending as coin2/);
  // a new process over the same directory: the same request is certified again (the fake aggregator refuses another one for this
  // state: "already spent by another transaction"), and the token is saved
  const again = await x.openAt();
  await assert.rejects(transfer(again, 'coin', 'other', 1), /coin is spent/);
  await assert.rejects(transfer(again, 'keep', 'coin2', 1), /a transfer of coin to coin2 is pending/);
  const t = await transfer(again, 'coin', 'coin2', 1);
  assert.equal((await again.bridge.verifyToken(t)).amount, 10n);
  assert.equal(again.entry('coin').spent, 'transferred as coin2');
  assert.ok(!existsSync(join(x.dir, 'tokens', 'coin2.pending.json')));
  assert.deepEqual(readFileSync(join(x.dir, 'tokens', 'coin2.cbor')), Buffer.from(t));
});

test('transfer: a replacement missing a UTB epoch is saved before refresh and reused across reopen', async (t) => {
  const x = await withCoin();
  const start = roundNow() + 1n;
  const next = await successor(x.root, start);
  const certify = x.agg.certify.bind(x.agg);
  const path = x.w.pendingFile('coin2');
  let calls = 0;
  let refreshes = 0;
  let available = false;
  let request: Uint8Array | undefined;
  let pendingProof: string | undefined;
  t.mock.method(x.agg, 'certify', async (cd: Uint8Array) => {
    if (request) assert.deepEqual(cd, request);
    request ??= cd.slice();
    if (++calls === 1) return framedProof(cd, 512);
    const proof = await withSeal(await certify(cd), next, start + 1n, next.signers.length, 2n);
    pendingProof = hex(proof);
    return proof;
  });
  const trustSource: ITrustBaseSource = { getTrustBasePage: async ({ fromEpoch, network }) => {
    refreshes++;
    assert.equal(fromEpoch, 2n);
    assert.ok(pendingProof);
    assert.equal(JSON.parse(readFileSync(path, 'utf8')).proof, pendingProof);
    return encodeTrustBaseResponse({ fromEpoch, network: network.id, nextEpoch: null,
      effectiveEnd: available ? 2n : 1n, endEntryId: available ? await next.trust.history.tip!.entryId() : null,
      entries: available ? [next.entries[1]] : [], status: BigInt(available ? TrustBaseStatus.OK : TrustBaseStatus.NOT_YET_AVAILABLE) });
  } };
  await assert.rejects(transfer(x.w, 'coin', 'coin2', 1), { rule: 'Length' });
  const waiting = await x.openAt(x.dir, { trustSource });
  await assert.rejects(transfer(waiting, 'coin', 'coin2', 1), (error: unknown) =>
    error instanceof Nb2Error && error.rule === 'NoEntryForEpoch');
  assert.equal(refreshes, 1);
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).proof, pendingProof);
  const resumed = await x.openAt(x.dir, { trustSource });
  available = true;
  const token = await transfer(resumed, 'coin', 'coin2', 1);
  assert.equal((await resumed.bridge.verifyToken(token)).amount, 10n);
  assert.equal((await x.openAt()).trust.history.tip?.epoch, 2n);
  assert.equal(refreshes, 2);
  assert.equal(calls, 2);
});

test('transfer: overflow leaves the pending file unchanged and the maximum pair fits', async (t) => {
  const x = await withCoin();
  const path = x.w.pendingFile('coin2');
  let overflow = true;
  let pending = '';
  let txBytes = 0;
  t.mock.method(x.agg, 'certify', async (cd: Uint8Array) => {
    pending = readFileSync(path, 'utf8');
    txBytes = Buffer.from(JSON.parse(pending).tx.slice(2), 'hex').length;
    return framedProof(cd, MAX_TRANSFER_PAIR - 1 - txBytes + Number(overflow));
  });
  await assert.rejects(transfer(x.w, 'coin', 'coin2', 1), { rule: 'InputTooLarge' });
  assert.equal(readFileSync(path, 'utf8'), pending);
  overflow = false;
  await assert.rejects(transfer(x.w, 'coin', 'coin2', 1), { rule: 'Length' });
  const proof = JSON.parse(readFileSync(path, 'utf8')).proof;
  assert.equal(1 + txBytes + Buffer.from(proof.slice(2), 'hex').length, MAX_TRANSFER_PAIR);
});

test('durability: a power loss right after the burn is certified rolls back to a journal that holds the exact burn request', async () => {
  const x = await withCoin();
  // what survives a power loss: each file's content as of its last durable write; every durable write fsyncs the file and the directory
  const disk = new Map<string, string | Uint8Array | null>();
  let fsyncs = 0;
  const real = { ...io };
  io.fsync = (fd) => { fsyncs++; real.fsync(fd); };
  io.durable = (file, data) => { disk.set(file, data); };
  try {
    const plan = await planReturn(x.w, 'coin');
    const id = toHex(plan.returnId);
    let seen: string | undefined;
    x.agg.onSubmit = (request) => {
      // when the aggregator first sees the burn request, it is already on disk as burn-requested, byte for byte
      const j = JSON.parse(String(disk.get(join(x.dir, 'journal.json'))));
      const rec = JSON.parse(j[Object.keys(j).find((k) => k.endsWith(`return/${id}`))!]);
      assert.equal(rec.status, 'burn-requested');
      assert.equal(rec.burnRequest, hex(request));
      seen = rec.burnRequest;
    };
    x.agg.crashNext = true;
    const f0 = fsyncs;
    await assert.rejects(burn(x.w, 'coin'), /power lost/);
    assert.ok(seen, 'the burn reached the aggregator');
    assert.ok(fsyncs - f0 >= 2, 'the journal write fsynced the file and its directory');
    // the power loss: every file back to its last durable content (nothing written after that survives)
    for (const [file, data] of disk) {
      if (data === null) rmSync(file, { force: true });
      else writeFileSync(file, data);
    }
    x.agg.onSubmit = () => undefined;
    const again = await x.openAt();
    const b = await burn(again, 'coin');
    assert.equal(b.plan, null, 'the burn resumed from its journaled request, no new plan');
    assert.ok(b.evidenceBytes > 0);
    assert.equal((await again.returnRecord('coin')).status, 'burned');
  } finally {
    Object.assign(io, real);
  }
});

test('the wallet lock excludes another handle in the same process and keeps the first signed packet', async () => {
  const d = tmp();
  // A previous container can have exactly the same host and PID.
  writeFileSync(join(d, 'lock'), JSON.stringify({ pid: process.pid, host: hostname(), at: 'then' }));
  const release = lockWallet(d);
  assert.throws(() => lockWallet(d), /already open/);
  const child = () => spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
    import { lockWallet } from './wallet/core.ts';
    lockWallet(process.argv[1]);
    process.kill(process.pid, 'SIGKILL');
  `, d], { timeout: 30_000 });
  const blocked = child();
  assert.match(blocked.stderr.toString(), /already open/);
  release();
  assert.equal(child().signal, 'SIGKILL');
  const releaseAgain = lockWallet(d);
  release();
  assert.throws(() => lockWallet(d), /already open/);
  releaseAgain();

  const x = await world();
  using first = await x.openAt(undefined, { lock: true });
  const j = first.bridge.journal;
  assert.ok(await j.store.putIf('large record', null, 'x'.repeat(1024 * 1024)));
  const id = hex(key('return id'));
  const request = { chainId: first.bridge.cfg.chainId, nonce: 5n, gas: 60_000n,
    maxFeePerGas: 20n, maxPriorityFeePerGas: 1n, to: first.bridge.cfg.vault, value: 0n, data: Uint8Array.of(1) };
  const packet = await signTx(first.signer, request);
  const staged = { route: 'recovery' as const, raw: hex(packet.raw), continuation: { pending: hex(packet.hash) } };
  await j.stageB1Payout(id, staged);
  await j.indexDurableSend(packet.raw);
  await assert.rejects(x.openAt(undefined, { lock: true }), /already open/);
  first.close();
  const failingRpc = { call: async () => { throw new Error('RPC failed during wallet open'); } };
  const fresh = tmp();
  await assert.rejects(x.openAt(fresh, { lock: true, check: true, rpc: failingRpc }), /RPC failed during wallet open/);
  lockWallet(fresh)();
  using reopenedWallet = await x.openAt(undefined, { lock: true });
  const reopened = reopenedWallet.bridge.journal;
  assert.deepEqual(await reopened.stagedB1Payout(id), staged);
  assert.equal((await reopened.indexedPayerSends(request.chainId, first.signer.address)).get(request.nonce),
    request.gas * request.maxFeePerGas);
});

test('different payments cannot alias the same token file by case', async () => {
  const x = await withCoin();
  const receiverDir = join(x.dir, 'receiver');
  const receiver = await x.openAt(receiverDir);
  await planDeposit(x.w, 'another', 4n);
  await sendDeposit(x.w, 'another');
  await mint(x.w, 'another');
  const first = await transfer(x.w, 'coin', 'out1', 0, receiver.ownerPub(0));
  const second = await transfer(x.w, 'another', 'out2', 0, receiver.ownerPub(0));
  await receive(receiver, 'Rent', first, 0);
  await assert.rejects(receive(receiver, 'rent', second, 0), /same file name as Rent/);
  const reopened = await x.openAt(receiverDir);
  assert.deepEqual(reopened.labels(), ['Rent']);
  assert.deepEqual(reopened.token('Rent'), first);
  assert.equal(reopened.entry('Rent').amount, '10');
  await receive(reopened, 'Other', second, 0);
  assert.equal(reopened.entry('Other').amount, '4');
});

test('init: a refused installation check leaves no wallet; a passed one writes the secret (0600) and config.json', async () => {
  const bad = await world({ badCodeHash: true });
  await assert.rejects(Wallet.create(bad.dir, bad.config, () => bad.secret, { lock: false, rpc: bad.chain, aggregator: bad.agg }), /BadDeployment/);
  assert.ok(!existsSync(join(bad.dir, 'config.json')) && !existsSync(join(bad.dir, 'secret.hex')));
  const good = await world();
  const w = await Wallet.create(good.dir, good.config, () => good.secret, { lock: false, rpc: good.chain, aggregator: good.agg, gas: WORLD_GAS });
  assert.equal(statSync(join(good.dir, 'secret.hex')).mode & 0o777, 0o600);
  assert.ok(existsSync(join(good.dir, 'config.json')));
  assert.deepEqual(w.signer.address, Wallet.load(good.dir).signer.address);
  await assert.rejects(Wallet.create(good.dir, good.config, () => good.secret, { lock: false, rpc: good.chain, aggregator: good.agg, gas: WORLD_GAS }), /already a wallet/);
  assert.ok(!readdirSync(good.dir).some((f) => f.endsWith('.tmp')));
});

test('split: a crashed split reserves its part names until it is resumed', async () => {
  const x = await withCoin();
  x.agg.crashNext = true; // the parent's burn is certified, then the process dies
  await assert.rejects(split(x.w, 'coin', 0, [{ label: 'a', amount: 4n }, { label: 'b', amount: 6n }]), /power lost/);
  const again = await x.openAt();
  await assert.rejects(planDeposit(again, 'a', 1n), /a is reserved by the unfinished split of coin/);
  await assert.rejects(transfer(again, 'coin', 'b', 1), /b is reserved by the unfinished split of coin/);
  const [a, b] = await split(again, 'coin', 0, [{ label: 'a', amount: 4n }, { label: 'b', amount: 6n }]);
  assert.equal((await again.bridge.verifyToken(a)).amount, 4n);
  assert.equal((await again.bridge.verifyToken(b)).amount, 6n);
  assert.equal(again.entry('coin').spent, 'split into a, b');
  await planDeposit(again, 'c', 1n); // other names were never reserved
});

test('burn: the token is marked spent before its request is journaled, so a crash leaves nothing that can spend it twice', async () => {
  const x = await withCoin();
  await planReturn(x.w, 'coin');
  x.agg.crashNext = true;
  await assert.rejects(burn(x.w, 'coin'), /power lost/);
  const again = await x.openAt();
  assert.equal((await again.returnRecord('coin')).status, 'burn-requested');
  const before = x.agg.submitted;
  await assert.rejects(transfer(again, 'coin', 'x', 1), /coin is spent \(burn in progress\)/);
  assert.equal(x.agg.submitted, before, 'the transfer submitted nothing');
  const b = await burn(again, 'coin');
  assert.equal(b.plan, null);
  assert.equal(again.entry('coin').spent, 'burned for its return');
});

test('redeem waits out a possible seal import lag before sending once', async () => {
  const { w, chain } = await withCoin();
  await burn(w, 'coin');
  const rpc = chain.call.bind(chain);
  let firstImport = true;
  let sends = 0;
  chain.call = async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === 'eth_sendRawTransaction') sends++;
    if (method === 'eth_getStorageAt' && firstImport) {
      firstImport = false;
      return ('0x' + '00'.repeat(32)) as T;
    }
    return rpc<T>(method, params);
  };
  const notes: string[] = [];
  assert.equal((await redeem(w, 'coin', 0, 0, (note) => {
    assert.equal(sends, 0);
    notes.push(note);
  })).state, 'paid');
  assert.equal(notes.length, 1);
  assert.match(notes[0], /waiting for B1 registry import/);
  assert.equal(sends, 1);
});

test('mint and redeem wait for a node or an aggregator that cannot give a proof yet', async (t) => {
  const { w } = await withCoin();
  await burn(w, 'coin');
  const { submitRedeem } = w.bridge;
  const later: WalletReason[] = ['HistoryPending', 'AggregatorUnavailable'];
  const failures = [...later];
  const notes: string[] = [];
  t.mock.method(w.bridge, 'submitRedeem', async (...args: Parameters<typeof submitRedeem>) => {
    const reason = failures.shift();
    if (reason) throw new WalletError(reason);
    return submitRedeem.apply(w.bridge, args);
  });
  assert.equal((await redeem(w, 'coin', 0, 0, (note) => notes.push(note))).state, 'paid');
  assert.deepEqual([failures.length, notes], [0, ['HistoryPending']]);
  for (const reason of later) {
    let calls = 0;
    await retry(async () => { if (calls++ === 0) throw new WalletError(reason); }, undefined, 1, 0);
    assert.equal(calls, 2, reason);
  }
});

test('redeem opens no retry at the registry wait deadline', async (t) => {
  const { w } = await withCoin();
  await burn(w, 'coin');
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 });
  t.mock.method(performance, 'now', () => Date.now());

  const refusal = new Nb2Error('VerifierRefused', undefined, undefined, new Nb2Error('QuorumNotMet'));
  const attempts: number[] = [];
  t.mock.method(w.bridge, 'submitRedeem', async () => {
    attempts.push(Date.now());
    throw refusal;
  });
  let onWait!: () => void;
  const waiting = new Promise<void>((resolve) => { onWait = resolve; });
  const result = assert.rejects(redeem(w, 'coin', 0, REGISTRY_LAG_MS + 1000, onWait),
    (e) => e instanceof RegistryLagExpired && e.refusal === refusal);
  await waiting;
  t.mock.timers.tick(REGISTRY_LAG_MS);
  await result;
  assert.deepEqual(attempts, [0]);
});

test('connectionOf derives the aggregator from the RPC origin, and --aggregator overrides it', () => {
  const release = join(tmp(), 'nb2-release.json');
  writeFileSync(release, '{}');
  assert.equal(connectionOf({ release, rpc: 'https://pos.example.net/rpc' }).aggregator, 'https://pos.example.net/aggregator');
  assert.equal(connectionOf({ release, rpc: 'http://rpc:8545/' }).aggregator, 'http://rpc:8545/aggregator');
  const rpc = 'https://[::1]:443/gateway/rpc?network=test#fragment';
  assert.equal(connectionOf({ release, rpc }).aggregator, 'https://[::1]/aggregator');
  assert.equal(connectionOf({ release, rpc }).rpc, rpc);
  assert.equal(connectionOf({ release, rpc: 'https://pos.example.net/rpc', aggregator: 'https://agg.example.net/x' }).aggregator, 'https://agg.example.net/x');
});

test('connectionOf gives a friendly error for invalid RPC URLs even with an explicit aggregator', () => {
  for (const rpc of ['node/rpc', 'https://host:invalid/rpc', 'file:///rpc', 'ws://host/rpc']) {
    assert.throws(() => connectionOf({ release: 'unused.json', rpc, aggregator: 'https://agg.example.net' }),
      { message: 'Invalid RPC URL. Use an absolute HTTP or HTTPS URL for --rpc.' });
  }
});

test('native test admission requires an exact release pin and only provisional native test value', () => {
  const specification = DEADLINE_TERMS_SPECIFICATION;
  const base = {
    status: 'testnet-provisional', realValueAuthorized: false, deployment: { fundingQualified: false },
    profile: { specification },
    feeEnvelope: { qualification: 'unqualified', bounds: null, binding: { specification } },
    peakWindowEnvelope: { status: 'testnet-provisional', binding: { specification } },
    pins: { gamma: `0x${'01'.repeat(32)}`, build: 'production', vaultRuntimeCodeHash: `0x${'02'.repeat(32)}`,
      maxEncodedTxBytes: 524288, userGasLimit: '60000000', gasReserve: '500000', returnReserveSegments: 64,
      deploymentBlock: 1, stateReadOnly: false },
  };
  const dir = tmp();
  const release = join(dir, 'nb2-release.json');
  const digest = (raw: string) => createHash('sha256').update(raw).digest('hex');
  const parse = (releaseSha256?: string) => new Wallet(dir, key('test release gate'),
    connectionOf({ release, releaseSha256, rpc: 'https://pos.example.net/rpc' })).pins;
  const raw = JSON.stringify(base);
  const pin = digest(raw);
  writeFileSync(release, raw);
  assert.equal(parse(pin).disposableTestnet, true);
  assert.equal(parse(pin).b1Admission, undefined);
  assert.ok(parse().b1Admission, 'no independent pin');
  assert.equal(parse().disposableTestnet, undefined);
  assert.throws(() => parse('bad-pin'), /64 lowercase hex characters/);
  writeFileSync(release, raw + '\n');
  const mismatch = /release manifest SHA-256 does not match the configured pin/;
  assert.throws(() => parse(pin), mismatch);

  const erc20 = { factory: `0x${'11'.repeat(20)}`, factoryRuntimeHash: `0x${'22'.repeat(32)}`,
    vaultInitcodeHash: `0x${'33'.repeat(32)}`, recoveryInitcodeHash: `0x${'44'.repeat(32)}`, activationTx: `0x${'55'.repeat(32)}` };
  // A release with the payer-budget schema has the same terms in its profile and its envelope. The earlier terms go with the earlier envelopes.
  const admissionEnvelope = { schema: B1_ADMISSION_SCHEMA, qualification: 'unqualified', bounds: null,
    binding: { specification: HOLDER_TERMS_SPECIFICATION } };
  const current = { profile: { specification: HOLDER_TERMS_SPECIFICATION }, feeEnvelope: undefined, peakWindowEnvelope: undefined, admissionEnvelope };
  const write = (change: object) => {
    const changed = JSON.stringify({ ...base, ...change });
    writeFileSync(release, changed);
    return digest(changed);
  };
  assert.equal(parse(write(current)).disposableTestnet, true);
  assert.deepEqual(parse().b1Admission?.envelope, admissionEnvelope);
  const conflicting = /the release profile and envelope must bind the same holder terms/;
  const old = { ...admissionEnvelope, binding: { specification } };
  for (const qualification of ['unqualified', 'qualified']) {
    for (const change of [
      { profile: { specification }, admissionEnvelope: { ...admissionEnvelope, qualification } },
      { profile: { specification: { ...specification, ...HOLDER_TERMS_SPECIFICATION } }, admissionEnvelope: { ...admissionEnvelope, qualification } },
      { profile: {}, admissionEnvelope: { ...admissionEnvelope, qualification } },
      { admissionEnvelope: { ...old, qualification } },
      { profile: { specification }, admissionEnvelope: { ...old, qualification } },
      { feeEnvelope: base.feeEnvelope },
    ]) {
      write({ ...current, ...change });
      assert.throws(() => parse(), conflicting);
    }
  }
  write({ profile: { specification: HOLDER_TERMS_SPECIFICATION } });
  assert.throws(() => parse(), conflicting);
  const refusals = {
    'nonprovisional release': { status: 'qualified' },
    'unmarked real value': { realValueAuthorized: undefined },
    'authorized real value': { realValueAuthorized: true },
    'nested real value': { deployment: { realValueAuthorized: true } },
    'top-level funding': { fundingQualified: true },
    'nested funding': { deployment: { native: { fundingQualified: true } } },
    'nonboolean funding': { deployment: { fundingQualified: 'false' } },
    'top-level ERC20': { erc20 },
    'ERC20 pins': { pins: { ...base.pins, erc20 } },
    'ERC20 deployment': { deployment: { erc20 } },
    'qualified fee envelope': { feeEnvelope: { ...base.feeEnvelope, qualification: 'qualified' } },
    'qualified peak envelope': { peakWindowEnvelope: { ...base.peakWindowEnvelope, status: 'qualified' } },
    'token-bound fee envelope': { feeEnvelope: { ...base.feeEnvelope, binding: { specification, token: erc20.factory } } },
    'runtime-only ERC20 binding': { peakWindowEnvelope: { ...base.peakWindowEnvelope,
      binding: { specification, tokenRuntime: erc20.factoryRuntimeHash } } },
    'qualified fee bounds': { feeEnvelope: { ...base.feeEnvelope, bounds: {} } },
    'qualified admission envelope': { ...current, admissionEnvelope: { ...admissionEnvelope, qualification: 'qualified' } },
    'qualified admission bounds': { ...current, admissionEnvelope: { ...admissionEnvelope, bounds: {} } },
    'token-bound admission envelope': { ...current, admissionEnvelope: { ...admissionEnvelope, binding: { ...admissionEnvelope.binding, token: erc20.factory } } },
    'other admission mode': { admissionMode: 'paced-native-test-v1' },
  };
  for (const [label, change] of Object.entries(refusals)) {
    // Pin each changed manifest independently so the digest check cannot account for this refusal.
    const changed = JSON.stringify({ ...base, ...change });
    writeFileSync(release, changed);
    const pins = parse(digest(changed));
    assert.equal(pins.disposableTestnet, undefined, label);
    assert.ok(pins.b1Admission, label);
  }
  const legacy = { pins: base.pins, status: 'testnet-provisional', realValueAuthorized: false };
  const legacyRaw = JSON.stringify(legacy);
  const legacyPin = digest(legacyRaw);
  writeFileSync(release, legacyRaw);
  assert.equal(parse(legacyPin).disposableTestnet, true);
  const saved = connectionOf({ release, releaseSha256: legacyPin, rpc: 'https://pos.example.net/rpc' });
  writeFileSync(join(dir, 'config.json'), JSON.stringify(saved));
  writeFileSync(join(dir, 'secret.hex'), hex(key('test release gate')));
  assert.equal(Wallet.load(dir).pins.disposableTestnet, true);
  writeFileSync(release, legacyRaw + '\n');
  assert.throws(() => parse(legacyPin), mismatch);
  assert.throws(() => Wallet.load(dir), mismatch);
  assert.equal(parse().disposableTestnet, true, 'older provisional releases retain unpinned test admission');
  assert.equal(parse().b1Admission, undefined);
  writeFileSync(release, JSON.stringify({ ...legacy, status: 'unreviewed' }));
  assert.equal(parse().disposableTestnet, undefined);
  assert.equal(parse().b1Admission, undefined);
});

test('the release loader keeps the issuer admission payout log policy (bft-core#1355)', () => {
  const h = (b: string) => `0x${b.repeat(32)}`;
  const erc20 = { factory: `0x${'11'.repeat(20)}`, factoryRuntimeHash: h('22'), vaultInitcodeHash: h('33'), recoveryInitcodeHash: h('44'),
    activationTx: h('55') };
  const base = { gamma: h('01'), build: 'production', vaultRuntimeCodeHash: h('02'), maxEncodedTxBytes: 524288, userGasLimit: '60000000',
    gasReserve: '500000', returnReserveSegments: 64, deploymentBlock: 1, stateReadOnly: false };
  const manifest = (extra: object) => JSON.parse(JSON.stringify({ pins: { ...base, erc20: { ...erc20, ...extra } } }));
  const policy = [{ topics: 3, dataLength: 32 }, { topics: 1, dataLength: 64, firstByte: 0 }];
  const parsed = pinsOf(manifest({ payoutLogs: policy }));
  assert.deepEqual(parsed.erc20?.payoutLogs, policy);
  // the policy then bounds the sealing payout's receipt in the SDK's pre-burn check
  assert(payoutReceiptBound(64n, true, parsed.erc20!.payoutLogs) <= MAX_BRIDGE_RECEIPT_BYTES);
  // a release without a policy has none (the SDK refuses its burn); a malformed policy is a bad manifest, not a dropped field
  assert.equal(pinsOf(manifest({})).erc20?.payoutLogs, undefined);
  for (const bad of [{}, [{ topics: '3', dataLength: 32 }], [{ topics: 3 }], [{ topics: 3, dataLength: 1.5 }], [{ topics: 3, dataLength: 32, extra: 1 }]]) {
    assert.throws(() => pinsOf(manifest({ payoutLogs: bad })), /payoutLogs/);
  }
});

test('ERC20 manifest build and issuer profile are checked before wallet creation or approval signing', async (t) => {
  const sign = t.mock.method(LocalKeySigner.prototype, 'signTransaction', async () => assert.fail('approval reached the signer'));
  const published = JSON.parse(readFileSync(new URL('../tests/interop/fixtures/erc20-b1-publisher.json', import.meta.url), 'utf8'));
  const secret = key('unreviewed ERC20 manifest');
  for (const build of [undefined, 'unknown', 3, null, 'test', 'production']) {
    const dir = tmp();
    const release = join(dir, 'release.json');
    const pins = { ...published.pins, build, erc20: { ...published.pins.erc20, fundingQualified: true } };
    writeFileSync(release, JSON.stringify({ ...published, pins }));
    const config = connectionOf({ release, rpc: 'http://127.0.0.1:9/unused' });
    const reason = build === 'test' || build === 'production'
      ? /import by address with a pinned receipt-rule-v2 network profile/ : /manifest build must be production or test/;
    const fresh = join(dir, 'new-wallet');
    await assert.rejects(Wallet.create(fresh, config, () => secret), reason);
    assert(!existsSync(join(fresh, 'config.json')) && !existsSync(join(fresh, 'secret.hex')));

    writeFileSync(join(dir, 'config.json'), JSON.stringify(config));
    writeFileSync(join(dir, 'secret.hex'), hex(secret));
    const send = async () => sendDeposit(await Wallet.load(dir).open(), 'pending-approval');
    await assert.rejects(send, reason);
  }
  assert.equal(sign.mock.callCount(), 0);
});

test('a reopened issuer wallet derives recovery even if its locator file adds forged release fields', async () => {
  const {root, chain, network, token, creation, activation, rpc} = await certifiedIssuerFixture();
  const {policy} = admissionFixture();
  const measured = policy.measurements.FixedSupplyToken!;
  measured.bounds = { ...measured.bounds, ordinaryAttempts: 1 };
  measured.ordinaryRanges = [{ maxEvidenceBytes: 56_000, maxOperations: 2, maxGaps: 0n,
    execution: 4_000_000n, maxSignedBytes: 56_400, maxGas: 7_000_000n }];
  const dir = tmp();
  await issuerTable(chain, dir, network.factory);
  const profile = join(dir, 'issuer-network.json');
  const release = join(dir, 'issuer-deployment.json');
  writeFileSync(join(dir, 'trust-base.bundle.cbor'), root.bundle);
  writeFileSync(join(dir, 'trust-base.genesis.entryid'), hex(root.pin));
  writeFileSync(join(dir, 'b1-profile.json'), policy.generationProfile);
  const networkJson = JSON.stringify({...network, schema: 'unicity-nb2-issuer-network-v1', realValueAuthorized: false,
    planner: policy.planner, emitterDigest: policy.emitterDigest, sealSpacingBlocks: policy.sealSpacingBlocks, ingress: policy.ingress,
    blockProfileSha256: createHash('sha256').update(policy.generationProfile).digest('hex'), measurements: policy.measurements},
    (_, value) => typeof value === 'bigint' ? value.toString() : value instanceof Uint8Array ? hex(value) : value);
  writeFileSync(profile, networkJson);
  const issuerProfile = {path: profile, sha256: createHash('sha256').update(networkJson).digest('hex')};
  const locator = {schema: 'unicity-nb2-issuer-wallet-v1', issuerProfileSha256: issuerProfile.sha256,
    token: hex(token), creationTx: hex(HE(creation)), activationTx: hex(activation.hash)};
  const config = connectionOf({release: writeLocator(locator), rpc: 'http://127.0.0.1:9', issuerProfile});
  async function open(name = 'wallet', transport = rpc) {
    return new Wallet(join(dir, name), key('issuer wallet'), config).open({lock: false, rpc: transport});
  }
  function writeLocator(value: object) {
    writeFileSync(release, JSON.stringify(value));
    return release;
  }
  const wallet = await open();
  assert.deepEqual(readOrdinaryRanges(wallet.release), measured.ordinaryRanges);
  const calibration = readRecoveryRelease(wallet.release, wallet.pins.vaultRuntimeCodeHash, wallet.bridge.domain).calibration;
  writeLocator({...locator, recovery: {ranges: []}, admissionEnvelope: {binding: {}}, pins: {}, issuerBinding: 'changed'});
  const resumed = await open();
  const offline = await open('wallet', {call: async () => assert.fail('issuer reopen contacted the RPC')});
  assert.deepEqual(offline.bridge.domain, wallet.bridge.domain);
  await issuerTable(chain, dir, new Uint8Array(20).fill(0x66));
  await assert.rejects(open('wrong-factory'), /certified genesis bridge table/);
  assert.equal(wallet.pins.b1Admission?.expectedBinding, resumed.pins.b1Admission?.expectedBinding);
  assert.deepEqual(readRecoveryRelease(resumed.release, resumed.pins.vaultRuntimeCodeHash, resumed.bridge.domain).calibration, calibration);
});

test('issuer bids obey all three approved fee caps before signing', () => {
  const caps = {maxFeePerGas: 21n, maxPriorityFeePerGas: 1n, maxTotalFee: 63n};
  assert.deepEqual(checkedIssuerFees(3n, 10n, 1n, caps), {maxFeePerGas: 21n, maxPriorityFeePerGas: 1n, totalFee: 63n});
  for (const [name, maximum] of Object.entries(caps)) {
    assert.throws(() => checkedIssuerFees(3n, 10n, 1n, {...caps, [name]: maximum - 1n}), /issuer fee caps exceeded/);
  }
  assert.throws(() => checkedIssuerFees(3n, 10n, 1_000_000_000n, caps), /issuer fee caps exceeded/);
  assert.equal(checkedIssuerFees(6_000_000n, 1_000_000_000n, 2_000_000_000n, DEFAULT_ISSUER_FEE_CAPS).totalFee,
    24_000_000_000_000_000n);
  assert.throws(() => checkedIssuerFees(6_000_000n, 1_000_000_000n, 2_000_000_001n, DEFAULT_ISSUER_FEE_CAPS), /--max-priority-fee-per-gas/);
});

test('issuer activation discovers both release files and checks the profile and certified factory hashes', async () => {
  const {policy: {network}} = admissionFixture();
  const dir = tmp();
  const profile = {path: join(dir, 'issuer-network.json'), sha256: 'unused in the code lookup'};
  const head = Uint8Array.of(...new Uint8Array(32).fill(0x12));
  const vault = Buffer.from([0x60, 1]), recovery = Buffer.from([0x60, 2]);
  network.vaultInitcodeHash = HE(vault);
  network.recoveryInitcodeHash = HE(recovery);
  const getters = new Map([
    [hex(HE(Buffer.from('VAULT_INITCODE_HASH()')).subarray(0, 4)), hex(network.vaultInitcodeHash)],
    [hex(HE(Buffer.from('RECOVERY_INITCODE_HASH()')).subarray(0, 4)), hex(network.recoveryInitcodeHash)],
  ]);
  let factoryAgrees = true;
  const evm = new EvmReader({call: async <T>(method: string, params: unknown[]) => {
    assert.equal(method, 'eth_call');
    const [{to, data}, at] = params as [{to: string; data: string}, unknown];
    assert.equal(to, hex(network.factory));
    assert.deepEqual(at, {blockHash: hex(head), requireCanonical: true});
    assert.ok(getters.has(data));
    return (factoryAgrees ? getters.get(data) : hex(new Uint8Array(32))) as T;
  }});
  const vaultFile = join(dir, 'erc20-vault.initcode');
  const recoveryFile = join(dir, 'erc20-recovery.initcode');
  writeFileSync(vaultFile, hex(vault) + '\n');
  await assert.rejects(issuerActivationCode(profile, network, evm, head), /Download erc20-recovery.initcode/);
  writeFileSync(recoveryFile, hex(recovery) + '\n');
  assert.deepEqual(await issuerActivationCode(profile, network, evm, head), [vault, recovery]);
  writeFileSync(recoveryFile, hex(vault) + '\n');
  await assert.rejects(issuerActivationCode(profile, network, evm, head), /does not match the issuer network profile hash/);
  writeFileSync(recoveryFile, hex(recovery) + '\n');
  factoryAgrees = false;
  await assert.rejects(issuerActivationCode(profile, network, evm, head), /does not match the factory initcode hash/);
});
