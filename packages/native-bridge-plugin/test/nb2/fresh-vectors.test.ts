/** The shared vectors of bridge protocol 11, `protocol/vectors/nb2-fresh-history-v1`, each case with the wallet's trust base of its tip. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { concat, fromHex, toHex } from '../../src/bytes.js';
import { u256 } from '../../src/nb2/cbor.js';
import { decodeConfig, domainOf, PRODUCTION_PARAMS } from '../../src/nb2/config.js';
import { HE } from '../../src/nb2/crypto.js';
import { Nb2Error, WalletError } from '../../src/nb2/errors.js';
import { bindHeader, decodeHeader } from '../../src/nb2/header.js';
import { RecoveryAuthority, RecoverySession } from '../../src/nb2/recovery.js';
import { EvmReader } from '../../src/nb2/rpc.js';
import { decodeToken, proofsOf, signedLineage } from '../../src/nb2/token.js';
import { decodeUc, verifyEvmUc } from '../../src/nb2/trust.js';
import { verdictAbi, verifyHeld, verifyReturn } from '../../src/nb2/verify.js';
import { TrustInput } from '../../src/trust.js';

interface Context { id: string; gamma: string; generationSalt: string; pins: string; recovery: string; recoveryRuntimeHash: string }
interface History { id: string; records: { epoch: number; root: string; count: number }[] }
interface Base { contexts: Context[]; histories: History[] }
interface Packet { tip: number; calldata: string; topics?: string; data?: string; newState?: string; reason?: string }

const load = <T>(name: string): T => JSON.parse(readFileSync(new URL(`../../../../protocol/vectors/nb2-fresh-history-v1/${name}`, import.meta.url), 'utf8')) as T;
const hex = (s: string): Uint8Array => fromHex(s)!;
const { genesis, bundles } = load<{ genesis: string; bundles: { tip: number; bundle: string }[] }>('trust-bases.json');

/** The wallet's history at a tip, with the records its registry has by then. */
async function trustAt(tip: number, history?: History, gamma = native): Promise<TrustInput> {
  const trust = await TrustInput.fromBundle(hex(bundles.find((b) => b.tip === tip)!.bundle), hex(genesis));
  assert.equal(trust.history.tip!.epoch, BigInt(tip));
  for (const { epoch, root, count } of history?.records ?? []) {
    if (epoch <= tip) trust.recordBlockHistory(decodeConfig(gamma, PRODUCTION_PARAMS), BigInt(epoch), { root: hex(root), count: BigInt(count), sealEpoch: BigInt(tip) });
  }
  return trust;
}
const named = <T extends { id: string }>(of: T[], id: string): T => of.find((x) => x.id === id)!;
const nameOf = (e: unknown): string => e instanceof Nb2Error ? (e.rule === 'NoEntryForEpoch' ? e.rule : e.innermost) : e instanceof WalletError ? e.reason : String(e);
/** What the wallet calls the vectors' reasons. */
const RULES: Record<string, string[]> = {
  'stale epoch': ['StaleSeal'], 'future epoch': ['NoEntryForEpoch'], 'evidence version': ['EvidenceShape'], 'not in history': ['BlockHistory'],
  header: ['DepositHeader'], 'receipt status': ['ReceiptStatus'], emitter: ['LogEmitter'], 'receipt path': ['ReceiptPath'],
  size: ['InputTooLarge', 'RootAllocation', 'ProviderFault'], shape: ['Shape'], 'runtime code': ['BadDeployment'], 'state proof': ['ProviderFault'],
};
async function refused(attempt: Promise<unknown>, reason: string, what: string): Promise<void> {
  await assert.rejects(attempt, (e: unknown) => {
    assert.ok(RULES[reason].includes(nameOf(e)), `${what}: ${reason} is refused as ${nameOf(e)}`);
    return true;
  });
}

const lineage = load<Base & { cases: { id: string; context: string; tip: number; history: string; evidence: string; verdict?: string; reason?: string }[] }>('lineage.json');
for (const c of lineage.cases) {
  test(`lineage ${c.id}`, async () => {
    const gamma = hex(named(lineage.contexts, c.context).gamma);
    const verified = verifyReturn(gamma, hex(c.evidence), await trustAt(c.tip, named(lineage.histories, c.history), gamma), PRODUCTION_PARAMS);
    if (c.reason === undefined) assert.equal(toHex(verdictAbi(await verified)), c.verdict);
    else await refused(verified, c.reason, c.id);
  });
}

const recovery = load<Base & { sessions: { id: string; context: string; history: string; evidence: string; steps: Packet[] }[] }>('recovery.json');

/** The operation count of a Run and the predecessor receipt it carries. */
function partsOf(calldata: Uint8Array): { count: number; receipt?: Uint8Array } {
  const b = Buffer.from(calldata.subarray(68));
  const n = Number(b.readBigUInt64BE(2));
  const depth = Math.ceil(Math.log2(Math.ceil(n / 4096)));
  const receipt = b[42] === 0 ? undefined : Uint8Array.from(b.subarray(337, 337 + b.readUInt32BE(333)));
  const pages = receipt ? 337 + receipt.length : 43;
  let at = pages + 1;
  for (let j = 0; j < b[pages]; j++) at += 8 + Math.min(4096, n - Number(b.readBigUInt64BE(at)) * 4096) + 32 * depth;
  return { count: b[at], receipt };
}

for (const c of recovery.sessions) {
  test(`recovery ${c.id}`, async () => {
    const context = named(recovery.contexts, c.context);
    const history = named(recovery.histories, c.history);
    const session = await RecoverySession.create(hex(context.gamma), hex(c.evidence), new RecoveryAuthority(await trustAt(c.steps[0].tip, history, hex(context.gamma)), async () => {}),
      PRODUCTION_PARAMS, { salt: hex(context.generationSalt), pins: hex(context.pins), recovery: hex(context.recovery), runtimeHash: hex(context.recoveryRuntimeHash) });
    let from = 0;
    let seq = 0n;
    for (const [i, step] of c.steps.entries()) {
      const { count, receipt } = partsOf(hex(step.calldata));
      const running = session.run(from, count, await trustAt(step.tip, history, hex(context.gamma)), receipt && { seq, receipt });
      if (step.reason !== undefined) {
        // the wallet refuses the old receipt, or builds a packet whose oldest seal tells it that the chain at this tip won't take it
        assert.equal(step.reason, 'stale epoch');
        assert.ok(await running.then((p) => p.oldestSignerEpoch! + 1n < BigInt(step.tip), (e) => nameOf(e) === 'StaleSeal'), `step ${i}`);
        continue;
      }
      const packet = await running;
      assert.equal(toHex(packet.calldata), step.calldata, `step ${i}`);
      assert.equal(toHex(concat(...packet.event.topics)), step.topics);
      assert.equal(toHex(packet.event.data), step.data);
      assert.equal(toHex(packet.state ?? new Uint8Array()), step.newState ?? '');
      from = packet.end;
      if (receipt || i === 0) seq += 1n;
    }
  });
}

interface StateProof { id: string; tip: number; epoch: number; certificate: string; header: string; accountProof: string[]; storageProof: { slot: string; proof: string[] }[];
  root?: string; count?: number; reason?: string }
const wallet = load<Base & { registryRuntimeHash: string; stateProofs: StateProof[];
  replacements: { id: string; tip: number; history: string; seals: number; before: string; after: string; verdict: string }[];
  receives: { id: string; tip: number; advanceTo?: number; stateProof?: string; evidence: string; holding?: string; reason?: string }[] }>('wallet.json');
const native = hex(wallet.contexts[0].gamma);
const cfg = decodeConfig(native, PRODUCTION_PARAMS);

/** The registry's record as the wallet proves it: the certificate, the header it names, and the state under that header. */
async function recordOf(trust: TrustInput, c: StateProof) {
  const { unicitySeal, inputRecord } = await verifyEvmUc(trust, hex(c.certificate), cfg);
  bindHeader(hex(c.header), inputRecord.blockHash, inputRecord.nullableHash);
  const reader = new EvmReader({ call: async <T>(method: string): Promise<T> => {
    assert.equal(method, 'eth_getProof');
    const nodes = (path: string[]) => path.map((node) => `0x${node}`);
    return { accountProof: nodes(c.accountProof), storageProof: c.storageProof.map(({ slot, proof }) => ({ key: `0x${slot}`, proof: nodes(proof) })) } as T;
  } });
  return reader.historyRecordAt({ header: decodeHeader(hex(c.header)), hash: HE(hex(c.header)), sealEpoch: unicitySeal.epoch }, BigInt(c.epoch),
    hex(wallet.registryRuntimeHash));
}

for (const c of wallet.stateProofs) {
  test(`registry ${c.id}`, async () => {
    const record = recordOf(await trustAt(c.tip), c);
    if (c.reason !== undefined) return refused(record, c.reason, c.id);
    const { root, count } = await record;
    assert.deepEqual([toHex(root), count], [c.root, BigInt(c.count!)]);
  });
}

for (const c of wallet.receives) {
  test(`wallet ${c.id}`, async () => {
    const trust = await trustAt(c.advanceTo ?? c.tip);
    if (c.stateProof) {
      const proof = named(wallet.stateProofs, c.stateProof);
      const proven = await trustAt(c.tip);
      proven.recordBlockHistory(cfg, BigInt(proof.epoch), await recordOf(proven, proof));
      trust.adoptBlockHistory(proven);
    }
    const held = verifyHeld(cfg, domainOf(native), trust, decodeToken(hex(c.evidence)));
    if (c.reason !== undefined) return refused(held, c.reason, c.id);
    const { owner, state, tokenId, amount } = await held;
    assert.equal(toHex(concat(owner.params, state, tokenId, u256(amount))), c.holding);
  });
}

for (const c of wallet.replacements) {
  test(`wallet ${c.id}`, async () => {
    const [before, after] = [c.before, c.after].map((evidence) => decodeToken(hex(evidence)));
    assert.deepEqual(signedLineage(after), signedLineage(before));
    assert.equal(new Set(proofsOf(after).map((p) => toHex(decodeUc(p.uc).unicitySeal.hash))).size, c.seals);
    const trust = await trustAt(c.tip, named(wallet.histories, c.history));
    assert.equal(toHex(verdictAbi(await verifyReturn(native, hex(c.after), trust, PRODUCTION_PARAMS))), c.verdict);
  });
}
