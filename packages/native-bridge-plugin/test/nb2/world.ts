/**
 * The offline simulator of NB2-07's tests: a trust-base history, a fake aggregator (one RSMT leaf and one certificate per request) and
 * a fake EVM gateway that executes deposits and redemptions against the in-process vault model, certifies every block (the UC of block
 * N in the companion of N+1), and answers the section 12.7 methods with the gateway's limits. The token verifier inside the vault is
 * the plug-in's own `verifyReturn` (the Solidity verifier is NB2-05's; the live run against it is NB2-09's).
 */
import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { InputRecord } from '@unicitylabs/state-transition-sdk/lib/api/bft/InputRecord.js';
import { ShardId } from '@unicitylabs/state-transition-sdk/lib/api/bft/ShardId.js';
import { ShardTreeCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/ShardTreeCertificate.js';
import { UnicityCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicityCertificate.js';
import { UnicitySeal } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicitySeal.js';
import { UnicityTreeCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicityTreeCertificate.js';
import { RootTrustBaseV2 } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/RootTrustBaseV2.js';
import { TrustBaseBundle } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseBundle.js';
import { CertificationData } from '@unicitylabs/state-transition-sdk/lib/api/CertificationData.js';
import { InclusionCertificate } from '@unicitylabs/state-transition-sdk/lib/api/InclusionCertificate.js';
import { NetworkId } from '@unicitylabs/state-transition-sdk/lib/api/NetworkId.js';
import { StateId } from '@unicitylabs/state-transition-sdk/lib/api/StateId.js';
import { DataHasherFactory } from '@unicitylabs/state-transition-sdk/lib/crypto/hash/DataHasherFactory.js';
import { HashAlgorithm } from '@unicitylabs/state-transition-sdk/lib/crypto/hash/HashAlgorithm.js';
import { NodeDataHasher } from '@unicitylabs/state-transition-sdk/lib/crypto/hash/NodeDataHasher.js';
import { SigningService } from '@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/SigningService.js';
import { CborSerializer as C } from '@unicitylabs/state-transition-sdk/lib/serialization/cbor/CborSerializer.js';
import { SparseMerkleTree } from '@unicitylabs/state-transition-sdk/lib/smt/radix/SparseMerkleTree.js';

import { concat, eq, fromHex, toHex } from '../../src/bytes.js';
import { addressWord, SELECTOR, revertData } from '../../src/nb2/abi.js';
import { array, ascii, beInt, cArr, cBytes, cNullOr, cTag, cUint, raw, scanNative, tagContent, u256 } from '../../src/nb2/cbor.js';
import { ASSET_UCT, TEST_PARAMS, deriveCoin, deriveType, domainOf, encodeConfig, type Config } from '../../src/nb2/config.js';
import { HE, HU } from '../../src/nb2/crypto.js';
import { HISTORY_DEPTH, SEAL_REGISTRY, historyRecordSlots } from '../../src/nb2/block-history.js';
import { TOPIC, depositedData } from '../../src/nb2/deposit.js';
import { Nb2Error } from '../../src/nb2/errors.js';
import { decodeSignedTx } from '../../src/nb2/evm.js';
import { EMPTY_TRIE_ROOT, EMPTY_UNCLE_HASH, encodeHeader, type Header } from '../../src/nb2/header.js';
import { buildTrie } from '../../src/nb2/mpt.js';
import { MAX_BRIDGE_RECEIPT_BYTES, RECEIPT_LIMIT_RPC_CODE, payoutReceiptBound, type LogShape } from '../../src/nb2/receipt-limit.js';
import { rlpBytes, rlpIndexKey, rlpList, rlpUintEnc } from '../../src/nb2/rlp.js';
import { segmentSealedData } from '../../src/nb2/segment.js';
import { decodeUc, TrustInput } from '../../src/nb2/trust.js';
import { HISTORY_NOT_READY_CODE, RpcError, type JsonRpc } from '../../src/nb2/rpc.js';
import { VaultModel, type RecipientBehaviour, type VaultEvent } from '../../src/nb2/vaultmodel.js';
import { verdictAbi, verifyReturn } from '../../src/nb2/verify.js';
import type { Aggregator } from '../../src/nb2/tokenops.js';
import { deriveBridgeKey, IMPORTED_TIP_PROFILE_HASH, type BridgeOptions } from '../../src/nb2/bridge.js';
import { MeasuredGasModel, type GasModel } from '../../src/nb2/gas.js';
import { LocalKeySigner } from '../../src/nb2/evm.js';
import { MemoryJournalStore } from '../../src/nb2/journal.js';

export const NETWORK = 3;
export const CHAIN_ID = 31337n;
export const EVM_PARTITION = 8;
export const AGG_PARTITION = 7;
export const VAULT = new Uint8Array(20).fill(0xaa);
export const VERIFIER = new Uint8Array(20).fill(0xbb);
const sha = (b: Uint8Array): Uint8Array => sha256(b);
export const key = (seed: string): Uint8Array => sha(ascii(`key ${seed}`));
const h = (b: Uint8Array): string => `0x${toHex(b)}`;
const q = (v: bigint | number): string => `0x${BigInt(v).toString(16)}`;

// ---- trust base -------------------------------------------------------------------------------------

export interface Root { signers: [string, SigningService][]; bundle: Uint8Array; pin: Uint8Array; trust: TrustInput }

export async function makeRoot(n = 4): Promise<Root> {
  const signers: [string, SigningService][] = Array.from({ length: n }, (_, i) => [`root-${String(i).padStart(2, '0')}`, new SigningService(key(`root ${i}`))]);
  const entry = C.encodeTag(39000n, C.encodeArray(
    C.encodeUnsignedInteger(2n), C.encodeUnsignedInteger(BigInt(NETWORK)), C.encodeUnsignedInteger(1n), C.encodeUnsignedInteger(1n),
    C.encodeArray(...signers.map(([id, s]) => C.encodeArray(C.encodeTextString(id), C.encodeByteString(s.publicKey), C.encodeUnsignedInteger(1n)))),
    C.encodeUnsignedInteger(BigInt(Math.floor((2 * n) / 3) + 1)), C.encodeNull(), C.encodeNull(), C.encodeByteString(new Uint8Array(32)), C.encodeNull(),
  ));
  const pin = await RootTrustBaseV2.decode(entry).entryId();
  const bundle = await TrustBaseBundle.encode([RootTrustBaseV2.decode(entry)]);
  return { signers, bundle, pin, trust: (await TrustInput.fromBundle(bundle, pin)) };
}

const TECHNICAL_RECORD = cArr(cUint(1), cUint(1), C.encodeTextString('leader'), cBytes(new Uint8Array(32)), cBytes(new Uint8Array(32)));
const TR_HASH = sha(TECHNICAL_RECORD);
let round = 1000n;
/** The certificate round counter (a snapshot restores it). */
export const roundNow = (): bigint => round;
export const roundAtLeast = (r: bigint): void => {
  if (r > round) round = r;
};

export async function makeUc(root: Root, partition: number, stateHash: Uint8Array, blockHash: Uint8Array, timestamp: bigint, rootEpoch = 1n): Promise<Uint8Array> {
  const ir = new InputRecord(++round, 1n, null, stateHash, new Uint8Array(), timestamp, blockHash, 0n, null);
  const conf = sha(ascii(`shard configuration ${partition}`));
  const stc = new ShardTreeCertificate(ShardId.decode(Uint8Array.of(0x80)), []);
  const shardRoot = await UnicityCertificate.calculateShardTreeCertificateRootHash(ir, TR_HASH, conf, stc);
  const pkey = new Uint8Array(4);
  new DataView(pkey.buffer).setUint32(0, partition);
  const treeRoot = sha(concat(C.encodeByteString(Uint8Array.of(1)), C.encodeByteString(pkey), C.encodeByteString(sha(C.encodeByteString(shardRoot.data)))));
  const seal = await UnicitySeal.create(NetworkId.fromId(NETWORK), round, rootEpoch, timestamp, null, treeRoot, new Map(root.signers));
  return new UnicityCertificate(ir, TR_HASH, conf, stc, new UnicityTreeCertificate(BigInt(partition), []), seal).toCBOR();
}

/** Go's fresh RootInputV2 layout, including the origin tuple committed in the child header. */
export function fixtureRootInput(witness: Uint8Array, parent: Uint8Array): Uint8Array {
  const uc = decodeUc(witness);
  const seal = uc.unicitySeal;
  const ir = uc.inputRecord;
  const origin = cArr(cUint(NETWORK), cUint(seal.rootChainRoundNumber), cUint(seal.epoch), cUint(seal.timestamp),
    cBytes(seal.hash), cArr(cUint(ir.roundNumber), cUint(ir.epoch), cNullOr(ir.previousHash), cNullOr(ir.nullableHash),
      cUint(ir.timestamp), cNullOr(ir.blockHash)), cBytes(uc.technicalRecordHash!), cBytes(uc.shardConfigurationHash));
  return cArr(cUint(2), cUint(NETWORK), cUint(EVM_PARTITION), cBytes(Uint8Array.of(0x80)), cUint(ir.roundNumber + 1n),
    cUint(ir.epoch), cUint(ir.epoch), cBytes(parent), origin, TECHNICAL_RECORD, cArr(), cBytes(new Uint8Array(32)), cBytes(new Uint8Array(32)));
}

// ---- deployment ---------------------------------------------------------------------------------------

export function makeConfig(root: Root, K = 4n, B = 2n): Config {
  const executionGenesis = sha(ascii('execution genesis'));
  return {
    network: NETWORK, rootGenesis: root.pin, executionGenesis, chainId: CHAIN_ID, evmPartition: EVM_PARTITION, evmShard: Uint8Array.of(0x80),
    aggregatorPartition: AGG_PARTITION, vault: VAULT, asset: ASSET_UCT, ty: deriveType(NETWORK, root.pin, executionGenesis, CHAIN_ID),
    aid: deriveCoin(NETWORK, root.pin, executionGenesis, CHAIN_ID), semanticProfileHash: sha(ascii('profile')), verifier: VERIFIER,
    verifierCodeHash: sha(ascii('verifier code')), K, B, Qmax: (1n << 120n) - 1n,
  };
}

// ---- aggregator -----------------------------------------------------------------------------------------

export class FakeAggregator implements Aggregator {
  public readonly certified = new Map<string, Uint8Array>();
  public time = 1_700_000_000n;
  public calls = 0;
  public renewals = 0;
  /** How many siblings the path of a new proof has. Its renewed proofs keep them. */
  public siblings = 0;
  private readonly leaves = new Map<string, { sid: Uint8Array; value: Uint8Array }>();
  private readonly paths = new Map<string, number>();
  public constructor(public root: Root, private readonly movingProofs = false, public epoch = 1n) {}

  /** One leaf, and one neighbour for each sibling its path has to have. */
  private async addLeaf(smt: SparseMerkleTree, sid: Uint8Array, value: Uint8Array): Promise<void> {
    await smt.addLeaf(sid, value);
    for (let bit = 0; bit < (this.paths.get(toHex(sid)) ?? 0); bit++) {
      const neighbour = Uint8Array.from(sid);
      neighbour[bit >> 3] ^= 1 << (bit & 7);
      await smt.addLeaf(neighbour, value);
    }
  }

  /** Every asked proof again, from one tree and under one certificate of the current epoch. */
  public async renew(proofs: readonly Uint8Array[]): Promise<Uint8Array[]> {
    this.renewals++;
    const asked = await Promise.all(proofs.map(async (proof) => {
      const [version, cd, t] = array(tagContent(scanNative(proof), 39033), 5).map((item) => raw(proof, item));
      const request = CertificationData.fromCBOR(cd);
      const sid = (await StateId.fromCertificationData(request)).data;
      this.leaves.set(toHex(sid), { sid, value: HU(cArr(cBytes(request.transactionHash.data), t)) });
      return { sid, head: [version, cd, t] };
    }));
    const smt = new SparseMerkleTree(new DataHasherFactory(HashAlgorithm.SHA256, NodeDataHasher));
    for (const { sid, value } of this.leaves.values()) await this.addLeaf(smt, sid, value);
    const r = await smt.calculateRoot();
    const uc = await makeUc(this.root, AGG_PARTITION, r.hash.data, sha(concat(ascii('aggregator block'), r.hash.data)), ++this.time + 1n, this.epoch);
    return asked.map(({ sid, head }) => cTag(39033, cArr(...head, cBytes(InclusionCertificate.create(r, sid).encode()), uc)));
  }

  public async certify(request: Uint8Array): Promise<Uint8Array> {
    this.calls++;
    const cd = CertificationData.fromCBOR(request);
    const sid = (await StateId.fromCertificationData(cd)).data;
    const prior = this.certified.get(toHex(sid));
    if (prior !== undefined) {
      // single spend: the same request gets its proof again, another transaction from the same state is refused
      if (!toHex(prior).includes(toHex(request))) throw new Error('fake aggregator: state already spent by another transaction');
      if (!this.movingProofs) return prior;
    }
    const t = ++this.time;
    const smt = new SparseMerkleTree(new DataHasherFactory(HashAlgorithm.SHA256, NodeDataHasher));
    if (this.siblings) this.paths.set(toHex(sid), this.siblings);
    await this.addLeaf(smt, sid, HU(cArr(cBytes(cd.transactionHash.data), cUint(t))));
    const r = await smt.calculateRoot();
    const uc = await makeUc(this.root, AGG_PARTITION, r.hash.data, sha(concat(ascii('aggregator block'), r.hash.data)), t + 1n, this.epoch);
    const proof = cTag(39033, cArr(cUint(1), request, cUint(t), cBytes(InclusionCertificate.create(r, sid).encode()), uc));
    this.certified.set(toHex(sid), proof);
    return proof;
  }
}

// ---- the seal registry's block history --------------------------------------------------------------------

const EMPTY_NODES = Array.from({ length: HISTORY_DEPTH }).reduce<Uint8Array[]>((z) => [...z, HE(z.at(-1)!, z.at(-1)!)], [new Uint8Array(32)]);

/** The root over these block hashes, and the path of one of them. */
function historyTree(leaves: Uint8Array[], index = 0): { root: Uint8Array; siblings: Uint8Array[] } {
  const siblings: Uint8Array[] = [];
  let level = leaves;
  for (let height = 0, at = index; height < HISTORY_DEPTH; height++, at >>= 1) {
    const node = (i: number): Uint8Array => level[i] ?? EMPTY_NODES[height];
    siblings.push(node(at ^ 1));
    level = Array.from({ length: Math.max(1, Math.ceil(level.length / 2)) }, (_, i) => HE(node(2 * i), node(2 * i + 1)));
  }
  return { root: level[0], siblings };
}

// ---- the EVM gateway --------------------------------------------------------------------------------------

interface Log { address: Uint8Array; topics: Uint8Array[]; data: Uint8Array }
interface Rcpt { status: 0n | 1n; logs: Log[]; tx: Uint8Array; from: Uint8Array; revert: Uint8Array | null; gas: bigint; type: number }
interface Block { header: Header; hash: Uint8Array; uc: Uint8Array | null; rootInput?: Uint8Array; receipts: Rcpt[]; raws: Uint8Array[]; slots: bigint[]; accounts: [Uint8Array, Uint8Array][]; otherStorage: Map<string, [Uint8Array, Uint8Array][]> }

function vaultStorage(slots: bigint[]): [Uint8Array, Uint8Array][] {
  return Array.from(slots, (value = 0n) => value).flatMap((value, i) => value === 0n ? [] : [[HE(u256(i)), rlpUintEnc(value)]]);
}

function accountEntry(address: Uint8Array, nonce: bigint, balance: bigint, storageRoot: Uint8Array, code: Uint8Array): [Uint8Array, Uint8Array] {
  return [HE(address), rlpList([rlpUintEnc(nonce), rlpUintEnc(balance), rlpBytes(storageRoot), rlpBytes(HE(code))])];
}

export interface Faults {
  /** The next N sends are included but answered with HTTP 503 (partial broadcast, #1121). */
  ambiguousSends: number;
  /** SegmentSealed logs of these segments are not served by eth_getLogs. */
  hideSegments: Set<bigint>;
  /** Hide every SegmentSealed log (a provider that withholds seals). */
  hideAllSeals: boolean;
  /** Recipient behaviour by address hex. */
  recipients: Map<string, RecipientBehaviour>;
}

export class FakeChain implements JsonRpc {
  /** What the finalized state answers. By default the epoch that seals the blocks. */
  public importedTipEpoch?: bigint;
  /** The registry's records by epoch, and what the vault's verifier trusts after an import. */
  public readonly records = new Map<bigint, { root: Uint8Array; count: number }>();
  public verifierTrust?: TrustInput;
  /** The node still computes its history: answer "not ready" this many times. */
  public historyNotReady = 0;
  /** The node started from a checkpoint and has no older block. */
  public missingBlocks = false;
  public lastSealHeight = 0n;
  public baseFeePerGas = 7n;
  public readonly blocks: Block[] = [];
  public readonly vault: VaultModel;
  public readonly balances = new Map<string, bigint>();
  public readonly nonces = new Map<string, bigint>();
  public readonly code = new Map<string, Uint8Array>();
  public readonly accountSlots = new Map<string, Map<bigint, bigint>>();
  public readonly faults: Faults = { ambiguousSends: 0, hideSegments: new Set(), hideAllSeals: false, recipients: new Map() };
  public readonly vaultCode: Uint8Array;
  public calls: string[] = [];
  public autoMine = true;
  /** True while an eth_call or eth_estimateGas runs: a test's coldCall can tell a simulation from a mined execution. */
  public simulating = false;
  /** Run the wallet's exact type-2 simulation against the vault model instead of answering it as a pass. */
  public simulateExact = false;
  /**
   * A node enforcing the bridge-receipt limit (bft-core#1355) on the exact simulation: a payout's receipt is its vault events (Paid, and
   * SegmentSealed when the model seals) plus these recipient callback logs; one over the limit answers ureth's -32055 diagnostic.
   */
  public receiptLimitCallbackLogs?: LogShape[];
  public certificateAuthority?: { root: Root; epoch: bigint };
  /** Optional cold contract stand-in for wallet journal tests. */
  public coldCall?: (vault: VaultModel, to: Uint8Array, data: Uint8Array) => Promise<Log[] | undefined>;
  private pool: Uint8Array[] = [];

  private constructor(public readonly root: Root, public readonly gamma: Uint8Array, private readonly cfg: Config, vault?: VaultModel, params = TEST_PARAMS, private readonly bindDomain = false) {
    this.vault = vault ?? new VaultModel(gamma, { address: cfg.vault, chainId: CHAIN_ID, verifierCodeHash: cfg.verifierCodeHash }, params);
    // Keep the runtime used by the shared Rust/TS snapshots unless simulating a wallet installation.
    this.vaultCode = bindDomain ? concat(ascii('fake vault runtime'), domainOf(gamma)) : ascii('fake vault runtime');
    this.code.set(toHex(cfg.vault), this.vaultCode);
  }

  public static async create(root: Root, cfg: Config, params = TEST_PARAMS, bindDomain = false): Promise<FakeChain> {
    const c = new FakeChain(root, encodeConfig(cfg), cfg, undefined, params, bindDomain);
    await c.mine([]); // genesis
    await c.mine([]); // the deployment block
    return c;
  }

  /** Independent simulator view from the same certified history. */
  public fork(): FakeChain {
    const copy = new FakeChain(this.root, this.gamma, this.cfg, this.vault.copy(), undefined, this.bindDomain);
    copy.blocks.push(...this.blocks.map((block) => ({ ...block })));
    for (const [address, balance] of this.balances) copy.balances.set(address, balance);
    for (const [address, nonce] of this.nonces) copy.nonces.set(address, nonce);
    for (const [address, slots] of this.accountSlots) copy.accountSlots.set(address, new Map(slots));
    for (const [address, code] of this.code) copy.code.set(address, code);
    copy.certificateAuthority = this.certificateAuthority;
    copy.verifierTrust = this.verifierTrust;
    for (const [epoch, record] of this.records) copy.records.set(epoch, record);
    copy.lastSealHeight = this.lastSealHeight;
    copy.baseFeePerGas = this.baseFeePerGas;
    return copy;
  }

  public get domain(): Uint8Array {
    return domainOf(this.gamma);
  }

  public fund(addr: Uint8Array, wei: bigint): void {
    this.balances.set(toHex(addr), (this.balances.get(toHex(addr)) ?? 0n) + wei);
  }

  public balanceOf(addr: Uint8Array): bigint {
    return this.balances.get(toHex(addr)) ?? 0n;
  }

  /** Mine one block with the given signed transactions, and certify the previous block (its UC goes in this block's companion). */
  public async mine(raws: Uint8Array[], parentCertificate?: Uint8Array): Promise<void> {
    const n = BigInt(this.blocks.length);
    const receipts: Rcpt[] = [];
    for (const raw of raws) receipts.push(await this.execute(raw));
    let cum = 0n;
    const enc = receipts.map((r) => {
      cum += r.gas;
      const logs = rlpList(r.logs.map((l) => rlpList([rlpBytes(l.address), rlpList(l.topics.map(rlpBytes)), rlpBytes(l.data)])));
      return concat(Uint8Array.of(2), rlpList([rlpUintEnc(r.status), rlpUintEnc(cum), rlpBytes(new Uint8Array(256)), logs]));
    });
    const trie = buildTrie(enc.map((e, i) => [rlpIndexKey(i), e]), null);
    const s = this.vault.state();
    const slots = [(s.deposits << 200n) | (s.segment << 152n) | (s.population << 144n) | s.outstanding, 0n, 0n, 0n, 0n, this.lastSealHeight];
    slots[1 + Number(s.segment % 2n)] = beInt(s.head);
    slots[2 - Number(s.segment % 2n)] = beInt(s.previousHead);
    const { current, previous } = this.vault.liveIds();
    const K = Number(this.cfg.K);
    for (const [ids, parity] of [[current, s.segment % 2n], [previous, 1n - s.segment % 2n]] as const) {
      ids.forEach((id, i) => { slots[16 + Number(parity) * K + i] = beInt(id); });
    }
    const storage = buildTrie(vaultStorage(slots), null);
    const accounts = [accountEntry(this.cfg.vault, 0n, 0n, storage.root, this.vaultCode)];
    const otherStorage = new Map<string, [Uint8Array, Uint8Array][]>();
    for (const a of new Set([...this.balances.keys(), ...this.nonces.keys(), ...this.code.keys()])) {
      if (a === toHex(this.cfg.vault)) continue;
      const entries: [Uint8Array, Uint8Array][] = [...(this.accountSlots.get(a) ?? [])]
        .filter(([, value]) => value !== 0n).map(([slot, value]) => [HE(u256(slot)), rlpUintEnc(value)]);
      if (entries.length) otherStorage.set(a, entries);
      accounts.push(accountEntry(fromHex(a)!, this.nonces.get(a) ?? 0n, this.balances.get(a) ?? 0n,
        entries.length ? buildTrie(entries, null).root : EMPTY_TRIE_ROOT, this.code.get(a) ?? new Uint8Array()));
    }
    const state = buildTrie(accounts, null);
    const header: Header = {
      parentHash: n === 0n ? new Uint8Array(32) : this.blocks[Number(n) - 1].hash, ommersHash: EMPTY_UNCLE_HASH, beneficiary: new Uint8Array(20),
      // The production-shaped world deploys its vault after genesis, so Γ can bind block zero.
      stateRoot: n === 0n && this.cfg.K === 64n ? EMPTY_TRIE_ROOT : state.root, transactionsRoot: buildTrie(raws.map((raw, i) => [rlpIndexKey(i), raw]), null).root, receiptsRoot: trie.root,
      logsBloom: new Uint8Array(256), difficulty: 0n, number: n, gasLimit: 30_000_000n, gasUsed: cum, timestamp: 1_700_000_000n + n, extraData: new Uint8Array(),
      mixHash: new Uint8Array(32), nonce: new Uint8Array(8), baseFeePerGas: this.baseFeePerGas, withdrawalsRoot: EMPTY_TRIE_ROOT, blobGasUsed: 0n, excessBlobGas: 0n,
      parentBeaconBlockRoot: new Uint8Array(32),
    };
    const parent = this.blocks[Number(n) - 1];
    if (parent) parent.uc = parentCertificate ?? await makeUc(this.certificateAuthority?.root ?? this.root, EVM_PARTITION, parent.header.stateRoot,
      parent.hash, header.timestamp, this.certificateAuthority?.epoch);
    const rootInput = parent && (this.cfg.erc20 || toHex(this.cfg.semanticProfileHash) === IMPORTED_TIP_PROFILE_HASH)
      ? fixtureRootInput(parent.uc!, parent.hash) : undefined;
    if (rootInput) header.extraData = HU(rootInput);
    const hash = HE(encodeHeader(header));
    this.blocks.push({ header, hash, uc: null, rootInput, receipts, raws, slots, accounts, otherStorage });
  }

  /** The verifier inside the vault: the plug-in's own relation (the Solidity verifier is NB2-05's). */
  private async verifierAnswer(evidence: Uint8Array): Promise<{ ret: Uint8Array } | { revert: Uint8Array }> {
    try {
      return { ret: verdictAbi(await verifyReturn(this.gamma, evidence, this.verifierTrust ?? this.root.trust, TEST_PARAMS)) };
    } catch (e) {
      if (e instanceof Nb2Error) return { revert: revertData(e.rule) };
      throw e;
    }
  }

  /** Run a call against a vault (the real one, or a copy for a simulation); events and the payout as effects. */
  private async run(v: VaultModel, from: Uint8Array, to: Uint8Array, value: bigint, data: Uint8Array): Promise<{ ok: true; events: VaultEvent[]; extra?: Log[] } | { ok: false; revert: Uint8Array }> {
    const before = v.events.length;
    try {
      const extra = await this.coldCall?.(v, to, data);
      if (extra !== undefined) return { ok: true, events: v.events.slice(before), extra };
      if (!eq(to, this.cfg.vault)) return { ok: true, events: [] };
      const sel = data.subarray(0, 4);
      const word = (i: number): Uint8Array => data.subarray(4 + 32 * i, 36 + 32 * i);
      const dyn = (i: number): Uint8Array => {
        const off = Number(beInt(word(i)));
        const len = Number(beInt(data.subarray(4 + off, 36 + off)));
        return data.subarray(36 + off, 36 + off + len);
      };
      if (eq(sel, SELECTOR.deposit)) v.deposit(value, dyn(0), word(1));
      else if (this.cfg.erc20 && eq(sel, SELECTOR.depositERC20)) v.deposit(beInt(word(0)), dyn(2), word(3));
      else if (eq(sel, SELECTOR.redeem)) {
        const evidence = dyn(0);
        const ver = await this.verifierAnswer(evidence);
        const rcpt = (() => {
          if (!('ret' in ver)) return 'accepts' as RecipientBehaviour;
          return this.faults.recipients.get(toHex(ver.ret.subarray(140, 160))) ?? 'accepts';
        })();
        v.redeem(word(1), beInt(word(2)), dyn(3), ver, rcpt);
      } else return { ok: false, revert: new Uint8Array() };
      return { ok: true, events: v.events.slice(before) };
    } catch (e) {
      if (!(e instanceof Nb2Error)) throw e;
      const vals = (e.args ?? []).map((a) => (a.startsWith('0x') ? fromHex(a.slice(2))! : BigInt(a)));
      return { ok: false, revert: revertData(e.rule, ...vals) };
    }
  }

  private async execute(raw: Uint8Array): Promise<Rcpt> {
    const { request: t, from, hash } = decodeSignedTx(raw);
    const nonce = this.nonces.get(toHex(from)) ?? 0n;
    if (t.nonce !== nonce) throw new Error(`fake chain: nonce ${t.nonce}, expected ${nonce}`);
    this.nonces.set(toHex(from), nonce + 1n);
    const fee = t.gas * 7n;
    if (this.balanceOf(from) < fee + t.value) throw new Error('fake chain: insufficient funds');
    this.balances.set(toHex(from), this.balanceOf(from) - fee);
    const r = await this.run(this.vault, from, t.to, t.value, t.data);
    if (!r.ok) return { status: 0n, logs: [], tx: hash, from, revert: r.revert, gas: t.gas, type: 2 };
    this.balances.set(toHex(from), this.balanceOf(from) - t.value);
    const logs: Log[] = r.extra ?? [];
    for (const e of r.events) {
      const address = this.cfg.vault;
      if (e.name === 'Deposited') {
        const token = this.cfg.erc20?.token;
        const topics = token ? [TOPIC.ERC20Deposited, u256(e.n), addressWord(token)] : [TOPIC.Deposited, u256(e.n)];
        logs.push({ address, topics, data: depositedData(this.domain, e.amount, e.rho, e.firstOwner) });
      }
      else if (e.name === 'Paid') {
        logs.push({ address, topics: [TOPIC.Paid, e.eta, concat(new Uint8Array(12), e.recipient)], data: u256(e.amount) });
        this.fund(e.recipient, e.amount);
      } else logs.push({ address, topics: [TOPIC.SegmentSealed, u256(e.segment)], data: segmentSealedData(e.before, e.after, e.ids) });
    }
    return { status: 1n, logs, tx: hash, from, revert: null, gas: 150_000n, type: 2 };
  }

  // ---- JSON-RPC ----

  private headerJson(b: Block): Record<string, unknown> {
    const x = b.header;
    return {
      transactions: b.receipts.map((r) => h(r.tx)),
      hash: h(b.hash), parentHash: h(x.parentHash), sha3Uncles: h(x.ommersHash), miner: h(x.beneficiary), stateRoot: h(x.stateRoot), transactionsRoot: h(x.transactionsRoot),
      receiptsRoot: h(x.receiptsRoot), logsBloom: h(x.logsBloom), difficulty: q(x.difficulty), number: q(x.number), gasLimit: q(x.gasLimit), gasUsed: q(x.gasUsed),
      timestamp: q(x.timestamp), extraData: h(x.extraData), mixHash: h(x.mixHash), nonce: h(x.nonce), baseFeePerGas: q(x.baseFeePerGas),
      withdrawalsRoot: h(x.withdrawalsRoot), blobGasUsed: q(x.blobGasUsed), excessBlobGas: q(x.excessBlobGas), parentBeaconBlockRoot: h(x.parentBeaconBlockRoot),
    };
  }

  private receiptJson(b: Block, i: number): Record<string, unknown> {
    const r = b.receipts[i];
    let cum = 0n;
    for (let k = 0; k <= i; k++) cum += b.receipts[k].gas;
    let logBase = 0;
    for (let k = 0; k < i; k++) logBase += b.receipts[k].logs.length;
    return {
      type: '0x2', status: q(r.status), cumulativeGasUsed: q(cum), logsBloom: h(new Uint8Array(256)), blockHash: h(b.hash), blockNumber: q(b.header.number),
      transactionIndex: q(i), transactionHash: h(r.tx), gasUsed: q(r.gas),
      logs: r.logs.map((l, k) => ({ address: h(l.address), topics: l.topics.map(h), data: h(l.data), logIndex: q(logBase + k), blockNumber: q(b.header.number), blockHash: h(b.hash), transactionHash: h(r.tx) })),
    };
  }

  private findTx(hash: string): [Block, number] | null {
    for (const b of this.blocks) {
      const i = b.receipts.findIndex((r) => h(r.tx) === hash);
      if (i >= 0) return [b, i];
    }
    return null;
  }

  public async call<T>(method: string, params: any[]): Promise<T> {
    this.calls.push(method);
    const r = await this.dispatch(method, params);
    return r as T;
  }

  private async dispatch(method: string, p: any[]): Promise<unknown> {
    const top = this.blocks[this.blocks.length - 1];
    switch (method) {
      case 'eth_chainId': return q(CHAIN_ID);
      case 'eth_blockNumber': return q(top.header.number);
      case 'eth_maxPriorityFeePerGas': return q(1n);
      case 'eth_getBlockByNumber': {
        if (p[0] === 'pending' && p[1] === true) {
          return { transactions: this.pool.map((raw) => {
            const tx = decodeSignedTx(raw);
            return { hash: h(tx.hash), to: h(tx.request.to), input: h(tx.request.data) };
          }) };
        }
        if (p[0] === '0x0') return { ...this.headerJson(this.blocks[0]), hash: h(this.cfg.executionGenesis) };
        const b = p[0] === 'latest' || p[0] === 'finalized' ? top : this.blocks[Number(BigInt(p[0]))];
        return b ? this.headerJson(b) : null;
      }
      case 'eth_getBlockByHash': {
        if (p.length !== 2 || p[1] !== false) throw new RpcError(400, 0, 'eth_getBlockByHash takes [hash, false]');
        const b = this.blocks.find((x) => h(x.hash) === p[0]);
        return b ? this.headerJson(b) : null;
      }
      case 'eth_getProof': {
        const b = this.blocks.find((x) => h(x.hash) === p[2]?.blockHash);
        if (!b || p[2]?.requireCanonical !== true) return null;
        const storage = p[0] === h(this.cfg.vault) ? vaultStorage(b.slots) : b.otherStorage.get(p[0].slice(2)) ?? [];
        return {
          accountProof: buildTrie(b.accounts, HE(fromHex(p[0].slice(2))!)).path.map(h),
          storageProof: (p[1] as string[]).map((key) => ({ key, proof: buildTrie(storage, HE(u256(BigInt(key)))).path.map(h) })),
        };
      }
      case 'eth_getRawTransactionByBlockHashAndIndex': {
        const b = this.blocks.find((x) => h(x.hash) === p[0]);
        const raw = b?.raws[Number(BigInt(p[1]))];
        return raw ? h(raw) : null;
      }
      case 'eth_getTransactionReceipt': {
        const f = this.findTx(p[0]);
        return f ? this.receiptJson(f[0], f[1]) : null;
      }
      case 'eth_getBlockReceipts': {
        const b = this.blocks.find((x) => h(x.hash) === p[0]);
        return b ? b.receipts.map((_, i) => this.receiptJson(b, i)) : null;
      }
      case 'unicity_getSealCompanionV1': {
        const i = this.blocks.findIndex((x) => h(x.hash) === p[0]);
        if (i <= 0) return { status: 'unknown' };
        const input = this.blocks[i].rootInput;
        return { status: 'found', companion: { ...(input ? { rootInput: h(input) } : {}), witnesses: [h(this.blocks[i - 1].uc!), h(TECHNICAL_RECORD)] } };
      }
      case 'eth_getLogs': {
        const f = p[0];
        if (typeof f.address !== 'string' || typeof f.fromBlock !== 'string' || typeof f.toBlock !== 'string') throw new RpcError(400, 0, 'one address and a numeric window');
        const lo = BigInt(f.fromBlock);
        const hi = BigInt(f.toBlock);
        if (hi - lo + 1n > 10_000n) throw new RpcError(400, 0, 'window over 10000 blocks');
        const out: unknown[] = [];
        for (const b of this.blocks.slice(Number(lo), Number(hi) + 1)) {
          b.receipts.forEach((r, i) => {
            if (r.status !== 1n) return;
            const rj = this.receiptJson(b, i) as { logs: { address: string; topics: string[] }[] };
            for (const l of rj.logs) {
              if (l.address !== f.address) continue;
              const ok = (f.topics as (string | string[] | null)[]).every((t, k) => t === null || (Array.isArray(t) ? t.includes(l.topics[k]) : l.topics[k] === t));
              if (!ok) continue;
              if (l.topics[0] === h(TOPIC.SegmentSealed) && (this.faults.hideAllSeals || this.faults.hideSegments.has(BigInt(l.topics[1])))) continue;
              out.push(l);
            }
          });
        }
        return out;
      }
      case 'eth_call': case 'eth_estimateGas': {
        const t = p[0];
        // The wallet's exact type-2 pre-signing simulation (bft-core#1355) is not modelled by default: the scripted vault outcomes and
        // injected failures stay with the mined execution the tests drive. `simulateExact` runs it like any other call.
        if (method === 'eth_call' && t.type === '0x2' && typeof p[1] === 'string' && !this.simulateExact) return '0x';
        const to = fromHex(t.to.slice(2))!;
        const data = fromHex(t.data.slice(2))!;
        if (method === 'eth_call' && eq(to, this.cfg.vault)) {
          if (eq(data, SELECTOR.config)) return h(concat(u256(32), u256(this.gamma.length), this.gamma, new Uint8Array((32 - (this.gamma.length % 32)) % 32)));
          if (eq(data, SELECTOR.state)) {
            const s = this.vault.state();
            return h(concat(u256(s.deposits), u256(s.segment), u256(s.population), u256(s.outstanding), s.head, s.previousHead));
          }
        }
        this.simulating = true;
        const r = await this.run(this.vault.copy(), fromHex((t.from ?? '0x' + '00'.repeat(20)).slice(2))!, to, BigInt(t.value ?? '0x0'), data)
          .finally(() => { this.simulating = false; });
        if (!r.ok) throw new RpcError(200, 3, `execution reverted: ${h(r.revert)}`, h(r.revert));
        if (method === 'eth_call' && t.type === '0x2' && this.receiptLimitCallbackLogs && r.events.some((e) => e.name === 'Paid')) {
          const length = payoutReceiptBound(this.cfg.K, false, this.receiptLimitCallbackLogs, r.events.some((e) => e.name === 'SegmentSealed'));
          if (length > MAX_BRIDGE_RECEIPT_BYTES) {
            throw new RpcError(200, RECEIPT_LIMIT_RPC_CODE, `bridge receipt limit exceeded: the receipt would be ${length} bytes, the limit is `
              + `${MAX_BRIDGE_RECEIPT_BYTES}`, { length, limit: MAX_BRIDGE_RECEIPT_BYTES });
          }
        }
        return method === 'eth_estimateGas' ? q(120_000n) : '0x';
      }
      case 'eth_getStorageAt': return h(u256(this.importedTipEpoch ?? this.certificateAuthority?.epoch ?? 1n));
      case 'unicity_getBlockHistoryProofV1': {
        if (this.historyNotReady > 0) {
          this.historyNotReady--;
          throw new RpcError(200, HISTORY_NOT_READY_CODE, 'the block history is not ready yet, retry later');
        }
        if (this.missingBlocks) throw new RpcError(200, -32603, 'the node does not have every block of the history');
        const number = Number(BigInt(p[0]));
        const found = [...this.records].find(([epoch, { count }]) => count > number && (p[1] === undefined || epoch === BigInt(p[1])));
        if (!found) throw new RpcError(200, -32603, 'the block is not covered yet');
        const [epoch, { count }] = found;
        const leaves = this.blocks.slice(0, count).map((b) => b.hash);
        const { root, siblings } = historyTree(leaves, number);
        return { epoch: Number(epoch), count, root: h(root), blockHash: h(leaves[number]), siblings: siblings.map(h) };
      }
      case 'eth_getCode': return h(this.code.get(p[0].slice(2)) ?? new Uint8Array());
      case 'eth_getBalance': return q(this.balanceOf(fromHex(p[0].slice(2))!));
      case 'eth_getTransactionCount': {
        const a = p[0].slice(2);
        let n = this.nonces.get(a) ?? 0n;
        if (p[1] === 'pending') n += BigInt(this.pool.filter((raw) => toHex(decodeSignedTx(raw).from) === a).length);
        return q(n);
      }
      case 'eth_sendRawTransaction': {
        const raw = fromHex(p[0].slice(2))!;
        if (this.findTx(h(HE(raw))) !== null || this.pool.some((x) => eq(x, raw))) throw new RpcError(200, -32000, 'already known');
        this.pool.push(raw);
        if (this.autoMine) await this.flush();
        if (this.faults.ambiguousSends > 0) {
          this.faults.ambiguousSends--;
          throw new RpcError(503, 0, 'broadcast may be partial');
        }
        return h(HE(raw));
      }
      default: throw new RpcError(200, -32601, `fake chain: no method ${method}`);
    }
  }

  /** Import the next root epoch: its committee seals the coming blocks, and the registry records the history up to here. */
  public async importEpoch(next: Root): Promise<void> {
    const epoch = next.trust.history.tip!.epoch;
    const { root } = historyTree(this.blocks.map((b) => b.hash));
    this.records.set(epoch, { root, count: this.blocks.length });
    const registry = toHex(SEAL_REGISTRY);
    if (!this.code.has(registry)) this.code.set(registry, REGISTRY_CODE);
    const slots = this.accountSlots.get(registry) ?? new Map<bigint, bigint>();
    const [rootSlot, countSlot] = historyRecordSlots(epoch);
    slots.set(rootSlot, beInt(root)).set(countSlot, BigInt(this.blocks.length));
    this.accountSlots.set(registry, slots);
    this.certificateAuthority = { root: next, epoch };
    this.verifierTrust = await next.trust.snapshot();
    for (const [e, r] of this.records) this.verifierTrust.recordBlockHistory(this.cfg, e, { root: r.root, count: BigInt(r.count), sealEpoch: epoch });
    await this.mine([]);
    await this.mine([]);
  }

  /** Mine the pool, then one empty block so the transactions' block is certified. */
  public async flush(): Promise<void> {
    const raws = this.pool;
    this.pool = [];
    await this.mine(raws);
    await this.mine([]);
  }

  /** Mine the pool into one block without its certifying child: the payout is mined, its block not yet certified (a real chain's next block is seconds away). */
  public async mineUncertified(): Promise<void> {
    const raws = this.pool;
    this.pool = [];
    await this.mine(raws);
  }

  public dropPool(): void {
    this.pool = [];
  }
}

/** bft-core's registry runtime. The simulator only needs its hash: it answers the registry's state itself. */
export const REGISTRY_CODE = fromHex(readFileSync(new URL('../../../../tests/fixtures/seal-registry.runtime.hex', import.meta.url), 'utf8').trim())!;

// ---- a whole simulated deployment --------------------------------------------------------------------

/**
 * The bound without its build check: the world's verifier is a stand-in, not the calibrated build, so its tests supply the model as a
 * wallet supplies its own (gas.test.ts and preflight.test.ts check the default's refusal of another build).
 */
const BOUND = new MeasuredGasModel();
export const WORLD_GAS: GasModel = { name: BOUND.name, redeemGasLimit: (s) => BOUND.redeemGasLimit(s), depositGasLimit: () => BOUND.depositGasLimit() };

export async function setup(semanticProfileHash?: Uint8Array, bindDomain = false) {
  const root = await makeRoot();
  const cfg = makeConfig(root);
  if (semanticProfileHash) cfg.semanticProfileHash = semanticProfileHash;
  const chain = await FakeChain.create(root, cfg, TEST_PARAMS, bindDomain);
  const agg = new FakeAggregator(root);
  const pins = {
    gamma: chain.gamma, build: 'test' as const, vaultRuntimeCodeHash: HE(chain.vaultCode), maxEncodedTxBytes: 524_288n, userGasLimit: 60_000_000n,
    gasReserve: 500_000n, returnReserveSegments: 64n, deploymentBlock: 1n, stateReadOnly: false,
  };
  const options = (seed: string, store = new MemoryJournalStore()): BridgeOptions => ({
    unsafeTestTrust: true, pins, trust: root.trust, rpc: chain, aggregator: agg, journal: store, bridgeKey: deriveBridgeKey(key(seed)), backup: async () => {},
    receiptTimeoutMs: 0, pollMs: 0, sleep: async () => {}, gas: WORLD_GAS,
  });
  return { root, cfg, chain, agg, pins, options };
}

export const evmAccount = (chain: FakeChain, seed: string): LocalKeySigner => {
  const s = new LocalKeySigner(key(`evm ${seed}`));
  chain.fund(s.address, 10n ** 24n);
  return s;
};

