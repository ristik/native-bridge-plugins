/**
 * Wallet evidence from the ordinary execution RPC behind the deployment's public gateway (section 12.7, NB2-06 #1102): one URL,
 * JSON-RPC 2.0 POST, one request per call. The paired RPC selects the canonical child for Mint and receive.
 * Receipt, quorum and lineage checks independently authenticate the evidence.
 *
 * Gateway rules honoured here: `eth_getLogs` names one address and an explicit window of at most 10,000 blocks (a result-count error
 * or the 8 MiB answer cap, HTTP 413, halves the window); known reads can wait out 429 and a busy 503.
 * An ambiguous send goes to receipt polling by the locally computed hash.
 */
import { concat, eq, fromHex, toHex } from '../bytes.js';
import { receiptLimitOf } from './receipt-limit.js';
import { decodeRevert, decodeBytesReturn, decodeStateReturn, SELECTOR, type RawLog, type VaultState } from './abi.js';
import { encodeHistoryWitness, historyRecordSlots, HISTORY_DEPTH, IMPORTED_TIP_SLOT, SEAL_REGISTRY, SEAL_REGISTRY_CODE_HASH, type HistoryRecord, type HistoryWitness } from './block-history.js';
import { TOPIC, encodeDepositProof, verifyBlockInHistory, type DepositProof } from './deposit.js';
import { Nb2Error, SealTooSoonError, WalletError, fail, refuse } from './errors.js';
import { bindHeader, decodeHeader, encodeHeader, historicalHeader, type Header } from './header.js';
import { HE, HU } from './crypto.js';
import { buildTrie, mptLookup, mptVerify } from './mpt.js';
import { rlpBytes, rlpDecode, rlpIndexKey, rlpList, rlpUint, rlpUintEnc } from './rlp.js';
import { buildParams, decodeConfig, domainOf, type Config } from './config.js';
import type { DeploymentPins } from './bridge.js';
import type { PayoutReceiptLocation } from './journal.js';
import { checkCompanion } from './rules.js';
import { array, beInt, isBytes, isUint, scanNative, u256 } from './cbor.js';

import type { CertifiedVaultHead, RecoveryEvent, RecoveryReceiptSource } from './recovery.js';
import { decodeUc, requireWalletEvm, sealExpired, verifyEvmUc, type TrustInput } from './trust.js';

export const LOG_BLOCK_RANGE = 10_000n;

/**
 * Blocks the reader's head must be past a block's child before a missing child or seal companion is the node's answer that it does not
 * hold them (EvidencePruned). Closer to the head the certificate is only not out yet (CompanionUnknown: pending, however often it is read).
 */
export const CERTIFICATION_DEPTH = 16n;

/** A JSON-RPC transport: one method call. */
export interface JsonRpc {
  call<T = unknown>(method: string, params: unknown[]): Promise<T>;
}

const READ_METHODS = new Set([
  'eth_blockNumber', 'eth_call', 'eth_chainId', 'eth_estimateGas', 'eth_gasPrice', 'eth_getBalance',
  'eth_getBlockByHash', 'eth_getBlockByNumber', 'eth_getBlockReceipts', 'eth_getCode', 'eth_getLogs', 'eth_getProof',
  'eth_getRawTransactionByBlockHashAndIndex', 'eth_getStorageAt', 'eth_getTransactionByHash',
  'eth_getTransactionCount', 'eth_getTransactionReceipt', 'eth_maxPriorityFeePerGas', 'eth_syncing',
  'net_version', 'unicity_getBlockHistoryProofV1', 'unicity_getSealCompanionV1', 'unicity_sealCompanionHorizonV1', 'web3_clientVersion',
]);

/** The node's answer to a block history query while it still computes what it needs after a start: ask again. */
export const HISTORY_NOT_READY_CODE = -32002;

/** Methods the wallet can safely repeat on a transport error. */
export function isReadRpcMethod(method: string): boolean {
  return READ_METHODS.has(method);
}

/** A JSON-RPC error object, or a gateway refusal (HTTP status and its error text). */
export class RpcError extends Error {
  /** Milliseconds the gateway asked us to wait (`Retry-After`), when it did. */
  public retryAfterMs?: number;

  public constructor(public readonly status: number, public readonly code: number, message: string, public readonly data?: unknown) {
    super(code !== 0 ? `rpc error ${code}: ${message}` : status === 0 ? `network error: ${message}` : `gateway HTTP ${status}: ${message}`);
    this.name = 'RpcError';
  }

  /**
   * A transport condition, not an answer about the request: HTTP 429, 502, 503 or 504, or no HTTP answer at all (status 0: network
   * failure or timeout). Nothing was learned about the chain; the caller may run the same read again later. It is never a verdict.
   */
  public get retryable(): boolean {
    return this.code === 0 && (this.status === 0 || this.status === 429 || this.status === 502 || this.status === 503 || this.status === 504);
  }

  public get rateLimited(): boolean {
    return this.status === 429 && this.code === 0;
  }

  /** The node does not implement the method (JSON-RPC -32601), as opposed to a transport failure. */
  public get methodNotFound(): boolean {
    return this.status === 200 && this.code === -32601;
  }
}

/** Readers exhausted for a component of an identified transaction's certificate. */
export class ProofUnavailable extends Error {
  /** When pruned: the innermost component a node said it no longer holds, with its answer. */
  public readonly missing: string;

  public constructor(public readonly component: string, public readonly pruned: boolean, missing?: string) {
    super(`no configured reader supplied ${component}`);
    this.missing = missing ?? component;
  }
}

async function proofFrom<T>(readers: readonly EvmReader[], component: string, read: (reader: EvmReader) => Promise<T>): Promise<T> {
  let pruned = false;
  let missing: string | undefined;
  let refresh: Nb2Error | undefined;
  let transient: RpcError | undefined;
  for (const reader of readers) {
    try {
      return await read(reader);
    } catch (e) {
      if (e instanceof WalletError && e.reason === 'TrustInput') throw e;
      if (e instanceof Nb2Error && e.retryable) refresh ??= e;
      if (e instanceof RpcError && e.retryable) transient ??= e; // a rate limit says nothing about the evidence
      if (e instanceof ProofUnavailable && e.pruned || e instanceof Nb2Error && e.rule === 'EvidencePruned' ||
        e instanceof RpcError && (e.status === 413 || e.code === -32601 || /unknown block|not found|pruned/i.test(e.message))) {
        pruned = true;
        missing ??= e instanceof ProofUnavailable ? e.missing : `${component} (${e instanceof Nb2Error ? e.detail ?? e.rule : e.message})`;
      }
    }
  }
  if (refresh) throw refresh;
  if (transient && !pruned) throw transient;
  throw new ProofUnavailable(component, pruned, missing);
}

/** The transport could not confirm a send. The transaction may still be included. */
export class AmbiguousBroadcast extends Error {
  public constructor(public readonly txHash: Uint8Array, detail: string, public readonly cause?: RpcError) {
    super(`broadcast of 0x${toHex(txHash)} is ambiguous (${detail}): poll its receipt before any resubmission`);
    this.name = 'AmbiguousBroadcast';
  }
}

export interface HttpRpcOptions {
  fetch?: typeof fetch;
  /** Retries of a known read on 429 or 503. Default 2 (three attempts). */
  retries?: number;
  /** Total time spent waiting between attempts of one call; default 5,000 ms. A longer `Retry-After` is not waited out. */
  maxWaitMs?: number;
  /** Uniform [0, 1) source for jitter. */
  random?: () => number;
  sleep?: (ms: number) => Promise<void>;
  timeoutMs?: number;
}

const BACKOFF_BASE_MS = 500;
const BACKOFF_STEP_CAP_MS = 2_000;
const MAX_CONCURRENT_READS = 4;

/** `Retry-After` as milliseconds: delta-seconds or an HTTP date. */
function retryAfterOf(value: string | null | undefined): number | undefined {
  if (!value) return undefined;
  const t = value.trim();
  if (/^\d+(\.\d+)?$/.test(t)) return Math.round(Number(t) * 1000);
  const at = Date.parse(t);
  return Number.isNaN(at) ? undefined : Math.max(0, at - Date.now());
}

const realSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** The gateway client. */
export class HttpJsonRpc implements JsonRpc {
  private id = 0;
  private activeReads = 0;
  private readonly readWaiters: (() => void)[] = [];
  public constructor(private readonly url: string, private readonly opts: HttpRpcOptions = {}) {}

  public async call<T>(method: string, params: unknown[]): Promise<T> {
    const read = isReadRpcMethod(method);
    const sleep = this.opts.sleep ?? realSleep;
    const random = this.opts.random ?? Math.random;
    const budget = this.opts.maxWaitMs ?? 5_000;
    let waited = 0;
    for (let attempt = 0; ; attempt++) {
      try {
        return await (read ? this.readOnce<T>(method, params) : this.once<T>(method, params));
      } catch (e) {
        if (!read || !(e instanceof RpcError) || (e.status !== 429 && e.status !== 503) || attempt >= (this.opts.retries ?? 2)) throw e;
        // exponential backoff with full jitter; a `Retry-After` replaces it, and one that does not fit the budget is surfaced
        const ask = e.retryAfterMs;
        const delay = ask ?? Math.floor(random() * Math.min(BACKOFF_STEP_CAP_MS, BACKOFF_BASE_MS * 2 ** attempt));
        if (waited + delay > budget) throw e;
        waited += delay;
        await sleep(delay);
      }
    }
  }

  private async readOnce<T>(method: string, params: unknown[]): Promise<T> {
    if (this.activeReads < MAX_CONCURRENT_READS) this.activeReads++;
    else await new Promise<void>((resolve) => this.readWaiters.push(resolve));
    try {
      return await this.once<T>(method, params);
    } finally {
      const next = this.readWaiters.shift();
      if (next) next(); // hand the slot directly to the oldest waiting read
      else this.activeReads--;
    }
  }

  private async once<T>(method: string, params: unknown[]): Promise<T> {
    const f = this.opts.fetch ?? fetch;
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.opts.timeoutMs ?? 45_000);
    try {
      let resp: Response;
      let text: string;
      try {
        resp = await f(this.url, {
          method: 'POST', headers: { 'content-type': 'application/json' }, signal: ctl.signal,
          body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params }),
        });
        text = await resp.text();
      } catch (e) {
        if (e instanceof RpcError) throw e;
        throw new RpcError(0, 0, e instanceof Error ? e.message : String(e)); // network failure or timeout: retryable, not a verdict
      }
      let env: { result?: T; error?: string | { code?: number; message?: string; data?: unknown } } | null = null;
      try { env = JSON.parse(text); } catch { /* gateway text or an invalid JSON-RPC answer */ }
      const error = env?.error;
      if (resp.status !== 200) {
        const msg = typeof error === 'string' ? error : typeof error?.message === 'string' ? error.message : text.slice(0, 200);
        const err = new RpcError(resp.status, 0, msg);
        err.retryAfterMs = retryAfterOf(resp.headers?.get?.('retry-after'));
        throw err;
      }
      if (typeof error === 'object' && error !== null && typeof error.code === 'number' && typeof error.message === 'string') {
        throw new RpcError(200, error.code, error.message, error.data);
      }
      if (env?.result !== undefined) return env.result;
      throw new RpcError(0, 0, 'missing or invalid JSON-RPC response');
    } finally {
      clearTimeout(timer);
    }
  }
}

function logPageLimit(error: RpcError): boolean {
  if (error.status === 413) return true;
  if ((error.status !== 200 && error.status !== 400) || /too many requests|rate limit/i.test(error.message)) return false;
  return /too many (?:logs|results|blocks)|max(?:imum)? (?:results|block range)|query returned more than [\d,]+ results|(?:block range|response size|result count).*(?:limit|exceed|too (?:large|wide))/i.test(error.message);
}

// ---- typed reads --------------------------------------------------------------------------------

const hexOf = (b: Uint8Array): string => `0x${toHex(b)}`;
export const qty = (v: bigint | number): string => `0x${BigInt(v).toString(16)}`;
export function bytesOf(s: unknown, what: string): Uint8Array {
  if (typeof s !== 'string' || !s.startsWith('0x')) return refuse('ProviderFault', `${what} is not hex`);
  const b = fromHex(s.slice(2));
  return b ?? refuse('ProviderFault', `${what} is not hex`);
}
export function qtyOf(s: unknown, what: string): bigint {
  if (typeof s !== 'string' || !/^0x[0-9a-fA-F]+$/.test(s)) return refuse('ProviderFault', `${what} is not a quantity`);
  return BigInt(s);
}
const fixedOf = (s: unknown, n: number, what: string): Uint8Array => {
  const b = bytesOf(s, what);
  return b.length === n ? b : refuse('ProviderFault', `${what} is not ${n} bytes`);
};

/** The header fields of an `eth_getBlockBy*` answer, as the 20-field Cancun header. */
export function headerOfJson(j: Record<string, unknown>): Header {
  return {
    parentHash: fixedOf(j.parentHash, 32, 'parentHash'), ommersHash: fixedOf(j.sha3Uncles, 32, 'sha3Uncles'), beneficiary: fixedOf(j.miner, 20, 'miner'),
    stateRoot: fixedOf(j.stateRoot, 32, 'stateRoot'), transactionsRoot: fixedOf(j.transactionsRoot, 32, 'transactionsRoot'),
    receiptsRoot: fixedOf(j.receiptsRoot, 32, 'receiptsRoot'), logsBloom: fixedOf(j.logsBloom, 256, 'logsBloom'), difficulty: qtyOf(j.difficulty, 'difficulty'),
    number: qtyOf(j.number, 'number'), gasLimit: qtyOf(j.gasLimit, 'gasLimit'), gasUsed: qtyOf(j.gasUsed, 'gasUsed'), timestamp: qtyOf(j.timestamp, 'timestamp'),
    extraData: bytesOf(j.extraData, 'extraData'), mixHash: fixedOf(j.mixHash, 32, 'mixHash'), nonce: fixedOf(j.nonce, 8, 'nonce'),
    baseFeePerGas: qtyOf(j.baseFeePerGas, 'baseFeePerGas'), withdrawalsRoot: fixedOf(j.withdrawalsRoot, 32, 'withdrawalsRoot'),
    blobGasUsed: qtyOf(j.blobGasUsed, 'blobGasUsed'), excessBlobGas: qtyOf(j.excessBlobGas, 'excessBlobGas'),
    parentBeaconBlockRoot: fixedOf(j.parentBeaconBlockRoot, 32, 'parentBeaconBlockRoot'),
  };
}

export interface ReceiptJson {
  type?: string;
  status: string;
  cumulativeGasUsed: string;
  logsBloom: string;
  logs: { address: string; topics: string[]; data: string; logIndex?: string; blockNumber?: string; blockHash?: string; transactionHash?: string }[];
  blockHash: string;
  blockNumber: string;
  transactionIndex: string;
  transactionHash: string;
  gasUsed?: string;
  effectiveGasPrice?: string;
}

/** A receipt's location is usable as a hint only for the exact requested transaction. */
export function payoutReceiptLocation(txHash: Uint8Array, receipt: ReceiptJson): PayoutReceiptLocation | undefined {
  const hash = hexOf(txHash);
  if (typeof receipt.transactionHash !== 'string' || receipt.transactionHash.toLowerCase() !== hash ||
      typeof receipt.blockHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(receipt.blockHash) ||
      typeof receipt.blockNumber !== 'string' || !/^0x[0-9a-f]+$/i.test(receipt.blockNumber) ||
      typeof receipt.status !== 'string' || !/^0x0*[01]$/.test(receipt.status)) return;
  return { txHash: hash, blockHash: receipt.blockHash.toLowerCase(), blockNumber: BigInt(receipt.blockNumber).toString(),
    status: BigInt(receipt.status) === 0n ? 0 : 1 };
}

/** The consensus encoding of a receipt: a legacy RLP list, or type || RLP(...) for types 1..3. */
export function encodeReceiptJson(r: ReceiptJson): Uint8Array {
  const logs = r.logs.map((l) => rlpList([rlpBytes(fixedOf(l.address, 20, 'log address')), rlpList(l.topics.map((t) => rlpBytes(fixedOf(t, 32, 'topic')))), rlpBytes(bytesOf(l.data, 'log data'))]));
  const body = rlpList([rlpUintEnc(qtyOf(r.status, 'status')), rlpUintEnc(qtyOf(r.cumulativeGasUsed, 'cumulativeGasUsed')), rlpBytes(fixedOf(r.logsBloom, 256, 'logsBloom')), rlpList(logs)]);
  const ty = r.type === undefined ? 0n : qtyOf(r.type, 'type');
  return ty === 0n ? body : concat(Uint8Array.of(Number(ty)), body);
}

export function rawLogOf(l: Record<string, unknown>): RawLog {
  return {
    address: fixedOf(l.address, 20, 'address'), topics: (l.topics as unknown[]).map((t) => fixedOf(t, 32, 'topic')), data: bytesOf(l.data, 'data'),
    blockNumber: qtyOf(l.blockNumber, 'blockNumber'), blockHash: fixedOf(l.blockHash, 32, 'blockHash'), transactionHash: fixedOf(l.transactionHash, 32, 'transactionHash'),
    logIndex: qtyOf(l.logIndex, 'logIndex'), removed: l.removed === true,
  };
}

/** The fresh B1 RootInputV2 limit (ureth execution/src/wire.rs). */
const MAX_ROOT_INPUT_BYTES = 32 * 1024;

function checkMintWitness(child: Header, rootInput: unknown, witness: Uint8Array): void {
  if (rootInput === undefined || rootInput === null || rootInput === '0x') {
    refuse('CompanionUnknown', 'the canonical child has no committed root input available');
  }
  if (typeof rootInput !== 'string' || rootInput.length > 2 + MAX_ROOT_INPUT_BYTES * 2) {
    refuse('CompanionProvider', 'invalid child root input size');
  }
  const raw = bytesOf(rootInput, 'child root input');
  if (!eq(HU(raw), child.extraData)) refuse('CompanionProvider', 'root input does not open the child header commitment');
  const fields = array(scanNative(raw), 13);
  const origin = array(fields[8], 8);
  const uc = decodeUc(witness);
  const seal = uc.unicitySeal;
  const position = [BigInt(seal.networkId.id), seal.rootChainRoundNumber, seal.epoch, seal.timestamp];
  const hashes = [[origin[4], seal.hash], [origin[6], uc.technicalRecordHash], [origin[7], uc.shardConfigurationHash]] as const;
  if (!isUint(fields[0]) || fields[0].arg !== 2n || !isBytes(fields[7]) || !eq(fields[7].data!, child.parentHash)
      || position.some((value, i) => !isUint(origin[i]) || origin[i].arg !== value)
      || hashes.some(([field, hash]) => hash === null || !isBytes(field) || !eq(field.data!, hash))) {
    refuse('CompanionProvider', 'certificate is not the origin committed by the canonical child');
  }
}

/** A certified execution block and the epoch of the seal that certifies it. */
export interface CertifiedExecution { header: Header; hash: Uint8Array; sealEpoch: bigint }

/** Gives the block history witness of a block. */
export type WitnessOf = (number: bigint, hash: Uint8Array) => Promise<Uint8Array>;

/** A built receipt proof and the facts it was built from. */
export interface ReceiptProof { proof: DepositProof; encoded: Uint8Array; blockNumber: bigint; blockHash: Uint8Array; log: RawLog; receiptLogIndex: number }

/** The typed RPC reads the wallet uses. */
export class EvmReader {
  public constructor(public readonly rpc: JsonRpc) {}

  public async blockNumber(): Promise<bigint> {
    return qtyOf(await this.rpc.call('eth_blockNumber', []), 'eth_blockNumber');
  }

  /** The last served head is a hint. A later call may reach a different backend. */
  private confirmedHead = 0n;

  /**
   * The head every height-driven loop runs to (log scans, depth and horizon checks): this reader's `eth_blockNumber`, trusted only as
   * far as the reader serves the block at that height. A claimed head it does not serve (a lying or broken answer such as 0xffffffff)
   * is replaced by a served height. Recheck the cached height, then expand up from a served header or down from a missing one
   * before bisecting. An honest reader costs one header read more.
   */
  public async saneHead(): Promise<bigint> {
    const claimed = await this.blockNumber();
    if (await this.headerByNumber(claimed) !== null) {
      this.confirmedHead = claimed;
      return claimed;
    }
    const base = this.confirmedHead < claimed ? this.confirmedHead : claimed;
    let lo = base;
    let hi = claimed;
    if (base < hi && await this.headerByNumber(base) !== null) {
      for (let step = 1n; base + step < hi; step *= 2n) {
        const probe = base + step;
        if (await this.headerByNumber(probe) === null) {
          hi = probe;
          break;
        }
        lo = probe;
      }
    } else {
      for (let step = 1n; ; step *= 2n) {
        if (lo === 0n) refuse('CompanionUnknown', `no header served at or below the claimed head ${claimed}`);
        hi = lo;
        lo = step < base ? base - step : 0n;
        if (await this.headerByNumber(lo) !== null) break;
      }
    }
    while (hi - lo > 1n) {
      const mid = lo + (hi - lo) / 2n;
      if (await this.headerByNumber(mid) !== null) lo = mid;
      else hi = mid;
    }
    this.confirmedHead = lo;
    return lo;
  }

  public async chainId(): Promise<bigint> {
    return qtyOf(await this.rpc.call('eth_chainId', []), 'eth_chainId');
  }

  public async receipt(txHash: Uint8Array): Promise<ReceiptJson | null> {
    return this.rpc.call<ReceiptJson | null>('eth_getTransactionReceipt', [hexOf(txHash)]);
  }

  /** The header of a block by hash, as its exact RLP, which must hash to the requested hash. */
  public async headerByHash(hash: Uint8Array): Promise<{ header: Header; raw: Uint8Array }> {
    const j = await this.rpc.call<Record<string, unknown> | null>('eth_getBlockByHash', [hexOf(hash), false]);
    if (j === null) fail('EvidencePruned', `block 0x${toHex(hash)} is not held by this node`);
    const header = headerOfJson(j!);
    const raw = encodeHeader(header);
    if (!eq(HE(raw), hash)) refuse('ProviderFault', `the header served for 0x${toHex(hash)} does not re-encode to its hash`);
    return { header, raw };
  }

  /** The header of a block by number and its hash (the hash of its exact re-encoding); null when the node does not hold it. */
  public async headerByNumber(n: bigint): Promise<{ header: Header; hash: Uint8Array } | null> {
    const j = await this.rpc.call<Record<string, unknown> | null>('eth_getBlockByNumber', [qty(n), false]);
    if (j === null) return null;
    const header = headerOfJson(j);
    if (header.number !== n) refuse('ProviderFault', `requested block ${n}, received block ${header.number}`);
    return { header, hash: HE(encodeHeader(header)) };
  }

  /** Only the exact certified block at or below the execution finality boundary can discharge work. */
  public async isFinalizedBlock(number: bigint, hash: Uint8Array): Promise<boolean> {
    const finalized = await this.rpc.call<{ number: string } | null>('eth_getBlockByNumber', ['finalized', false]);
    if (!finalized || qtyOf(finalized.number, 'finalized block number') < number) return false;
    const block = await this.headerByNumber(number);
    return block !== null && block.header.number === number && eq(block.hash, hash);
  }

  /**
   * The certificate of block N: witness 0 of the companion of its child N+1 (section 12.7). Not yet served while the child does not
   * exist (`CompanionUnknown`, retry after a round); `EvidencePruned` below the node's horizon.
   */
  public async certificateOf(header: Header, hash: Uint8Array, bindTechnicalRecord = false,
    sources?: readonly EvmReader[], authenticate?: (uc: Uint8Array) => Promise<void>, mintWitness: boolean | Uint8Array = false): Promise<Uint8Array> {
    // a gap the reader's own head has long passed is its answer that it does not hold the evidence; near the head it is a wait
    const settledGap = async (reader: EvmReader, n: bigint, what: string) => {
      const head = await reader.saneHead();
      if (head >= n + CERTIFICATION_DEPTH) fail('EvidencePruned', `${what} is not served, though this node's head is block ${head}`);
    };
    const childOf = async (reader: EvmReader) => {
      const child = await reader.headerByNumber(header.number + 1n);
      if (!child) await settledGap(reader, header.number + 1n, `block ${header.number + 1n} (the child that carries the certificate of block ${header.number})`);
      if (!child || child.header.number !== header.number + 1n || !eq(child.header.parentHash, hash)) {
        refuse('CompanionUnknown', `block ${header.number} has no canonical child on this reader`);
      }
      return child;
    };
    const companion = async (reader: EvmReader, child: { header: Header; hash: Uint8Array }) => {
      const l = await reader.rpc.call<{ status: string; companion?: { rootInput?: unknown; witnesses?: string[] }; witnesses?: string[] } | null>('unicity_getSealCompanionV1', [hexOf(child.hash)]);
      if (!l || l.status === 'unknown') {
        await settledGap(reader, child.header.number, `the seal companion of block ${child.header.number} (the certificate of block ${header.number})`);
        refuse('CompanionUnknown', `the seal companion of block ${child.header.number} is not served yet`);
      }
      const witnesses = l.companion?.witnesses ?? l.witnesses ?? [];
      if (mintWitness && l.status === 'found' && witnesses.length === 0) {
        refuse('CompanionUnknown', 'the canonical child has no committed witness available');
      }
      checkCompanion(l.status, witnesses.length);
      const uc = bytesOf(witnesses[0], 'companion witness 0');
      if (mintWitness) checkMintWitness(child.header, l.companion?.rootInput, mintWitness === true ? uc : mintWitness);
      if (bindTechnicalRecord) {
        const record = bytesOf(witnesses[1], 'companion witness 1');
        if (record.length > 4096) refuse('CompanionProvider', 'technical record is oversized');
        const [round, epoch, leader, stat, fee] = array(scanNative(record), 5);
        const digest = decodeUc(uc).technicalRecordHash;
        if (!isUint(round) || round.arg === 0n || !isUint(epoch) || leader.major !== 3 || leader.arg === 0n
          || !isBytes(stat) || stat.arg === 0n || !isBytes(fee) || fee.arg === 0n || digest === null || !eq(HU(record), digest)) {
          refuse('CompanionProvider', 'technical record does not open the certificate commitment');
        }
      }
      await authenticate?.(uc);
      return uc;
    };
    if (!sources) return companion(this, await childOf(this));
    const companions = new Map<string, Promise<Uint8Array>>();
    return proofFrom(sources, 'a child block header and its seal companion', async (reader) => {
      const child = await childOf(reader);
      const key = hexOf(child.hash);
      let candidate = companions.get(key);
      if (!candidate) {
        candidate = proofFrom(sources, 'the seal companion', (source) => companion(source, child));
        companions.set(key, candidate);
      }
      return candidate;
    });
  }

  /**
   * The path of a canonical block in the registry's block history, by default under the earliest record that covers it. The node needs
   * every block back to the genesis: one that started from a checkpoint can never answer (`EvidencePruned`), one that has just started
   * can't yet (`HistoryPending`). The caller checks the path against a proven record.
   */
  public async blockHistoryPath(number: bigint, epoch?: bigint): Promise<HistoryWitness> {
    let answer: { epoch?: unknown; siblings?: unknown } | null;
    try {
      answer = await this.rpc.call('unicity_getBlockHistoryProofV1', epoch === undefined ? [qty(number)] : [qty(number), qty(epoch)]);
    } catch (e) {
      if (!(e instanceof RpcError) || e.status !== 200) throw e;
      if (e.code === HISTORY_NOT_READY_CODE) return refuse('HistoryPending', 'the node is still computing its block history. Ask again shortly', e);
      return fail('EvidencePruned', `this node can't prove the place of block ${number} in the block history (${e.message}). Use a node or archive with every block since the genesis`);
    }
    const siblings = answer?.siblings;
    if (!Number.isSafeInteger(answer?.epoch) || (answer!.epoch as number) < 1 || !Array.isArray(siblings) || siblings.length !== HISTORY_DEPTH) {
      return refuse('ProviderFault', 'invalid block history answer');
    }
    return { epoch: BigInt(answer!.epoch as number), siblings: siblings.map((s) => fixedOf(s, 32, 'block history sibling')) };
  }

  /** Prove the registry's record of an epoch under a certificate that counts, and keep it on `trust`. */
  public async proveHistoryRecord(cfg: Config, trust: TrustInput, epoch: bigint): Promise<void> {
    const held = trust.blockHistoryRecord(cfg, epoch);
    if (held && trust.isFresh(held.sealEpoch)) return;
    trust.recordBlockHistory(cfg, epoch, await this.historyRecordAt(await this.certifiedExecutionHead(cfg, trust), epoch));
  }

  /** The registry's record of an epoch in the state of a certified block. */
  public async historyRecordAt(head: CertifiedExecution, epoch: bigint, registryCode = SEAL_REGISTRY_CODE_HASH): Promise<HistoryRecord> {
    const { codeHash, words: [root, count] } = await this.proofAt(head, SEAL_REGISTRY, historyRecordSlots(epoch));
    if (!codeHash || !eq(codeHash, registryCode)) refuse('BadDeployment', 'the seal registry has other code than the pinned one');
    if (count >= 1n << BigInt(HISTORY_DEPTH)) refuse('ProviderFault', 'the block history record is invalid');
    if (count === 0n) refuse('ImportLag', `the chain has no block history record of epoch ${epoch} yet`);
    return { root: u256(root), count, sealEpoch: head.sealEpoch };
  }

  /** The witness of a block's place in the history, checked against a proven record. */
  public async historyWitness(cfg: Config, trust: TrustInput, number: bigint, hash: Uint8Array): Promise<Uint8Array> {
    const path = await this.blockHistoryPath(number);
    await this.proveHistoryRecord(cfg, trust, path.epoch);
    const witness = encodeHistoryWitness(path);
    try {
      verifyBlockInHistory(trust, cfg, witness, number, hash);
    } catch (e) {
      return refuse('ProviderFault', `the served path does not place block ${number} in the block history`, e);
    }
    return witness;
  }

  /** The same receipt with an authority that counts: its certificate, or the block history once that is too old. */
  public async currentReceipt(cfg: Config, trust: TrustInput, proof: DepositProof): Promise<DepositProof> {
    if (proof.witness || !sealExpired(trust, proof.uc)) return proof;
    return { ...proof, witness: await this.historyWitness(cfg, trust, decodeHeader(proof.header).number, HE(proof.header)) };
  }

  /** Read a receipt by its certificate, or by path where the certificate is no longer served, and give it an authority that counts. */
  public async readCurrentReceipt(cfg: Config, trust: TrustInput, read: (witnessOf?: WitnessOf) => Promise<ReceiptProof>): Promise<ReceiptProof> {
    let found: ReceiptProof;
    try {
      found = await read();
    } catch (e) {
      if (!(e instanceof ProofUnavailable ? e.pruned : e instanceof Nb2Error && e.rule === 'EvidencePruned')) throw e;
      try {
        found = await read((number, hash) => this.historyWitness(cfg, trust, number, hash));
      } catch (byPath) {
        throw byPath instanceof Nb2Error && byPath.rule === 'EvidencePruned' ? e : byPath;
      }
    }
    const proof = await this.currentReceipt(cfg, trust, found.proof);
    return proof === found.proof ? found : { ...found, proof, encoded: encodeDepositProof(proof) };
  }

  /** Authenticate a header by its certificate, or by the block history once that is too old. */
  public async authenticateHeader(cfg: Config, trust: TrustInput, raw: Uint8Array, encoded: Uint8Array): Promise<void> {
    if (sealExpired(trust, encoded)) {
      await this.historyWitness(cfg, trust, historicalHeader(raw).number, HE(raw));
      return;
    }
    const uc = await verifyEvmUc(trust, encoded, cfg);
    bindHeader(raw, uc.inputRecord.blockHash, uc.inputRecord.nullableHash);
  }

  /** The root-to-leaf receipt-trie path of RLP(txIndex), from the block's receipts, whose trie must hash to the header's root. */
  public async receiptPath(header: Header, hash: Uint8Array, txIndex: bigint): Promise<Uint8Array[]> {
    let receipts: ReceiptJson[] | null;
    try {
      receipts = await this.rpc.call<ReceiptJson[] | null>('eth_getBlockReceipts', [hexOf(hash)]);
    } catch (e) {
      // an answer over the gateway's 8 MiB cap is not served by this gateway: use another provider for this block
      if (e instanceof RpcError && e.status === 413) fail('EvidencePruned', `the receipts of block ${header.number} exceed this gateway's answer cap: use another provider`);
      throw e;
    }
    if (!receipts) fail('EvidencePruned', `the receipts of block ${header.number} are not served`);
    if (txIndex >= BigInt(receipts!.length)) refuse('ProviderFault', `block ${header.number} has ${receipts!.length} receipts, no index ${txIndex}`);
    const entries = receipts!.map((r, i) => [rlpIndexKey(i), encodeReceiptJson(r)] as [Uint8Array, Uint8Array]);
    const t = buildTrie(entries, rlpIndexKey(txIndex));
    if (!eq(t.root, header.receiptsRoot)) refuse('ProviderFault', `the receipts served for block ${header.number} do not hash to its receiptsRoot`);
    return t.path;
  }

  /** Verify a failed receipt against its certified block before abandoning a pending send. */
  public async verifyFailedReceipt(txHash: Uint8Array, cfg: Config, trust: TrustInput, receipt: ReceiptJson,
    archives: readonly EvmReader[] = []): Promise<void> {
    if (qtyOf(receipt.status, 'status') !== 0n) return refuse('ProviderFault', 'expected a failed receipt');
    const hash = fixedOf(receipt.blockHash, 32, 'blockHash');
    const sources = [...new Set([this, ...archives])];
    const { header, raw } = await proofFrom(sources, 'the failed transaction block header', (r) => r.headerByHash(hash));
    if (header.number !== qtyOf(receipt.blockNumber, 'blockNumber')) refuse('ProviderFault', 'failed receipt has the wrong block number');
    await this.certificateOf(header, hash, true, sources, (encoded) => this.authenticateHeader(cfg, trust, raw, encoded));
    const idx = qtyOf(receipt.transactionIndex, 'transactionIndex');
    const path = await proofFrom(sources, 'the failed transaction block receipts', (r) => r.receiptPath(header, hash, idx));
    if (!eq(mptVerify(header.receiptsRoot, rlpIndexKey(idx), path), encodeReceiptJson(receipt))) {
      refuse('ProviderFault', 'failed receipt is not committed in the certified block');
    }
    await this.transactionIn(header, hash, idx, txHash, sources);
  }

  /** Read the exact signed transaction committed at an independently certified block and receipt index. */
  public async transactionAt(blockHash: Uint8Array, index: bigint, txHash: Uint8Array): Promise<Uint8Array> {
    const { header } = await this.headerByHash(blockHash);
    return this.transactionIn(header, blockHash, index, txHash, [this]);
  }

  private transactionIn(header: Header, hash: Uint8Array, idx: bigint, txHash: Uint8Array,
    sources: readonly EvmReader[]): Promise<Uint8Array> {
    return proofFrom(sources, 'the certified transaction block body', async (r) => {
      const body = await r.rpc.call<{ transactions?: string[] } | null>('eth_getBlockByHash', [hexOf(hash), false]);
      if (!Array.isArray(body?.transactions)) fail('EvidencePruned', 'the certified block body is unavailable');
      if (BigInt(body.transactions.length) > header.gasLimit / 21_000n + 16n || idx >= BigInt(body.transactions.length) ||
        !eq(fixedOf(body.transactions[Number(idx)], 32, 'transaction hash'), txHash)) {
        return refuse('ProviderFault', 'certified receipt has no matching transaction in the block body');
      }
      const entries: [Uint8Array, Uint8Array][] = [];
      for (const [i, tx] of body.transactions.entries()) {
        const raw = await proofFrom(sources, 'an exact raw transaction in the certified block', async (reader) => {
          const wire = await reader.rpc.call<string | null>('eth_getRawTransactionByBlockHashAndIndex', [hexOf(hash), qty(i)]);
          if (!wire || wire === '0x') fail('EvidencePruned', 'an exact transaction in the certified block is unavailable');
          const decoded = bytesOf(wire, 'raw transaction');
          if (!eq(HE(decoded), fixedOf(tx, 32, 'transaction hash'))) refuse('ProviderFault', 'raw transaction hash mismatch');
          return decoded;
        });
        entries.push([rlpIndexKey(i), raw]);
      }
      if (!eq(buildTrie(entries, null).root, header.transactionsRoot)) refuse('ProviderFault', 'transactions root mismatch');
      return entries[Number(idx)][1];
    });
  }

  public async checkMintReceipt(proof: DepositProof): Promise<void> {
    await this.certificateOf(decodeHeader(proof.header), HE(proof.header), false, undefined, undefined, proof.uc);
  }

  /** The paired profile selects the parent's UC from the canonical child's committed origin. */
  public mintReceiptProof(txHash: Uint8Array, vault: Uint8Array, bound: boolean, topic = TOPIC.Deposited,
    topics?: readonly Uint8Array[], witnessOf?: WitnessOf): Promise<ReceiptProof> {
    return this.receiptProof(txHash, vault, topic, false, topics && { topics }, [], undefined, bound, undefined, witnessOf);
  }

  /**
   * The DepositProof container for a receipt log matching the emitter, topic and any supplied fields. With `witnessOf` it is proven by
   * path and no certificate is read.
   */
  public async receiptProof(txHash: Uint8Array, emitter: Uint8Array, topic0: Uint8Array, bindTechnicalRecord = false,
    expected?: { topics: readonly Uint8Array[]; data?: Uint8Array }, archives: readonly EvmReader[] = [],
    authenticate?: (raw: Uint8Array, uc: Uint8Array) => Promise<void>, bindMintWitness = false,
    onReceipt?: (location: PayoutReceiptLocation) => Promise<void>, witnessOf?: WitnessOf): Promise<ReceiptProof> {
    const r = await this.receipt(txHash);
    if (r === null) refuse('EvidenceMissing', `transaction 0x${toHex(txHash)} has no receipt on this node (pending, unknown or pruned)`);
    if (qtyOf(r!.status, 'status') !== 1n) {
      // Remember an exact failed receipt for rollback tracking. Certification is checked separately.
      if (onReceipt) {
        const location = payoutReceiptLocation(txHash, r!);
        if (location) await onReceipt(location);
      }
      refuse('Reverted', `transaction 0x${toHex(txHash)} failed: its logs never count`);
    }
    const idx = r!.logs.findIndex((l) => eq(bytesOf(l.address, 'address'), emitter) && l.topics.length > 0
      && eq(bytesOf(l.topics[0], 'topic'), topic0) && (expected === undefined || (
        l.topics.length === expected.topics.length && l.topics.every((topic, i) => eq(bytesOf(topic, 'topic'), expected.topics[i]))
        && (expected.data === undefined || eq(bytesOf(l.data, 'log data'), expected.data)))));
    if (idx < 0) refuse('EvidenceMissing', `transaction 0x${toHex(txHash)} emitted no such log from 0x${toHex(emitter)}`);
    if (onReceipt) {
      const location = payoutReceiptLocation(txHash, r!);
      if (!location) refuse('ProviderFault', 'invalid receipt location for the requested payout');
      await onReceipt(location!);
    }
    const blockHash = fixedOf(r!.blockHash, 32, 'blockHash');
    const sources = archives.length ? [...new Set([this, ...archives])] : undefined;
    const { header, raw } = sources
      ? await proofFrom(sources, 'the payment block header', (reader) => reader.headerByHash(blockHash))
      : await this.headerByHash(blockHash);
    const authority = witnessOf ? { uc: new Uint8Array(), witness: await witnessOf(header.number, blockHash) }
      : { uc: await this.certificateOf(header, blockHash, bindTechnicalRecord, sources,
        authenticate && ((encoded) => authenticate(raw, encoded)), bindMintWitness) };
    const txIndex = qtyOf(r!.transactionIndex, 'transactionIndex');
    const nodes = sources
      ? await proofFrom(sources, 'the payment block receipts', (reader) => reader.receiptPath(header, blockHash, txIndex))
      : await this.receiptPath(header, blockHash, txIndex);
    const proof: DepositProof = { ...authority, header: raw, txIndex, logIndex: BigInt(idx), nodes };
    const l = r!.logs[idx];
    const log: RawLog = {
      address: emitter, topics: l.topics.map((x) => fixedOf(x, 32, 'topic')), data: bytesOf(l.data, 'data'), blockNumber: header.number, blockHash,
      transactionHash: txHash, logIndex: l.logIndex === undefined ? BigInt(idx) : qtyOf(l.logIndex, 'logIndex'),
    };
    return { proof, encoded: encodeDepositProof(proof), blockNumber: header.number, blockHash, log, receiptLogIndex: idx };
  }

  /** `eth_getLogs` of `address` and `topics` over [from, to], in gateway windows, in order; a result-count error halves the window. */
  public async logs(address: Uint8Array, topics: (string | string[] | null)[], from: bigint, to: bigint): Promise<RawLog[]> {
    const out: RawLog[] = [];
    for (let lo = from; lo <= to;) {
      let hi = lo + LOG_BLOCK_RANGE - 1n < to ? lo + LOG_BLOCK_RANGE - 1n : to;
      for (;;) {
        try {
          const page = await this.rpc.call<Record<string, unknown>[]>('eth_getLogs', [{ address: hexOf(address), topics, fromBlock: qty(lo), toBlock: qty(hi) }]);
          for (const l of page) if (l.removed !== true) out.push(rawLogOf(l));
          break;
        } catch (e) {
          // Result, range or response-size limit: ask for less.
          if (e instanceof RpcError && logPageLimit(e) && hi > lo) {
            hi = lo + (hi - lo) / 2n;
            continue;
          }
          throw e;
        }
      }
      lo = hi + 1n;
    }
    return out;
  }

  /** The newest SegmentSealed log of the vault at or after `from`, paging backwards from the head; null when it never sealed. */
  public async newestSeal(vault: Uint8Array, from: bigint): Promise<RawLog | null> {
    const top = await this.saneHead();
    for (let hi = top; hi >= from;) {
      const lo = hi >= from + LOG_BLOCK_RANGE ? hi - LOG_BLOCK_RANGE + 1n : from;
      const page = await this.logs(vault, [hexOf(TOPIC.SegmentSealed)], lo, hi);
      if (page.length > 0) return page[page.length - 1];
      if (lo === from) break;
      hi = lo - 1n;
    }
    return null;
  }

  /** The SegmentSealed logs of segments [start, end) in order, paging forwards from `from` (a block at or before segment `start`'s seal). */
  public async segmentLogs(vault: Uint8Array, from: bigint, start: bigint, end: bigint): Promise<RawLog[]> {
    if (end <= start) return [];
    const top = await this.saneHead();
    const want = new Map<bigint, RawLog>();
    for (let lo = from; lo <= top && BigInt(want.size) < end - start; lo += LOG_BLOCK_RANGE) {
      const hi = lo + LOG_BLOCK_RANGE - 1n < top ? lo + LOG_BLOCK_RANGE - 1n : top;
      for (const l of await this.logs(vault, [hexOf(TOPIC.SegmentSealed)], lo, hi)) {
        if (l.topics.length !== 2) continue;
        const j = BigInt(`0x${toHex(l.topics[1])}`);
        // a second log for one index is a provider fault: the chain link check refuses whichever is wrong
        if (j >= start && j < end && !want.has(j)) want.set(j, l);
      }
    }
    const out: RawLog[] = [];
    for (let j = start; j < end; j++) {
      const l = want.get(j);
      // a missing log is missing evidence, never absence
      if (l === undefined) refuse('EvidenceMissing', `no SegmentSealed log of segment ${j} was served`);
      out.push(l!);
    }
    return out;
  }

  /** `Paid(eta)` logs of the vault from block `from`. */
  public async paid(vault: Uint8Array, eta: Uint8Array, from: bigint): Promise<RawLog[]> {
    const top = await this.saneHead();
    if (top < from) return [];
    return this.logs(vault, [hexOf(TOPIC.Paid), hexOf(eta)], from, top);
  }

  public async call(to: Uint8Array, data: Uint8Array, from?: Uint8Array, gas?: bigint): Promise<Uint8Array> {
    return bytesOf(await this.rpc.call('eth_call', [{ to: hexOf(to), data: hexOf(data), ...(from ? { from: hexOf(from) } : {}), ...(gas === undefined ? {} : { gas: qty(gas) }) }, 'latest']), 'eth_call');
  }

  private async simulationBlockParams(at: 'latest' | { blockHash: string; requireCanonical: true }, nextBlock: boolean): Promise<unknown[]> {
    if (!nextBlock) return [at];
    const head = await this.saneHead();
    // Keep the selected state, including the finalized import, and change only the execution height.
    return [at === 'latest' ? qty(head) : at, null, { number: qty(head + 1n) }];
  }

  /** The newest root epoch the finalized execution state has imported, on the pinned chain. */
  public async finalizedImportedTip(cfg: Config): Promise<{ tip: bigint; at: { blockHash: string; requireCanonical: true } }> {
    const [chain, genesis, finalized] = await Promise.all([
      this.chainId(),
      this.rpc.call<{ hash: string } | null>('eth_getBlockByNumber', ['0x0', false]),
      this.rpc.call<{ hash: string } | null>('eth_getBlockByNumber', ['finalized', false]),
    ]);
    if (chain !== cfg.chainId || !genesis || !eq(bytesOf(genesis.hash, 'genesis hash'), cfg.executionGenesis)) {
      refuse('TrustInput', 'return RPC does not serve the pinned execution genesis');
    }
    if (!finalized || bytesOf(finalized.hash, 'finalized hash').length !== 32) {
      refuse('ImportLag', 'waiting for a finalized execution block');
    }
    const at = { blockHash: finalized!.hash, requireCanonical: true } as const;
    const tip = bytesOf(await this.rpc.call('eth_getStorageAt', [hexOf(SEAL_REGISTRY), hexOf(u256(IMPORTED_TIP_SLOT)), at]), 'B1 imported tip epoch');
    if (tip.length !== 32) refuse('ImportLag', 'no finalized B1 import yet');
    return { tip: beInt(tip), at };
  }

  /**
   * Check imported authority and simulate the exact fee-bearing return against the same finalized state. `epoch` is the newest seal the
   * packet is judged by and `oldest` the oldest one, when it has certificates at all.
   */
  public async checkReturnImport(cfg: Config, { epoch, oldest }: { epoch: bigint; oldest?: bigint }, tx?: {
    from: Uint8Array; to: Uint8Array; data: Uint8Array; gas: bigint; value: bigint; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint;
  }, nextBlock = false): Promise<void> {
    const { tip, at } = await this.finalizedImportedTip(cfg);
    if (tip < epoch) refuse('ImportLag', `waiting for finalized B1 import of epoch ${epoch}`);
    if (oldest !== undefined && oldest + 1n < tip) {
      refuse('SealsExpired', `a seal of epoch ${oldest} no longer counts at the imported epoch ${tip}. Replace the proofs and build the packet again`);
    }
    if (!tx) return;
    try {
      // the signed transaction exactly: its type and fees decide its receipt under the bridge-receipt limit (bft-core#1355)
      const fees = tx.maxFeePerGas === undefined ? {} : {
        type: '0x2', maxFeePerGas: qty(tx.maxFeePerGas), maxPriorityFeePerGas: qty(tx.maxPriorityFeePerGas ?? 0n),
      };
      bytesOf(await this.rpc.call('eth_call', [{
        from: hexOf(tx.from), to: hexOf(tx.to), data: hexOf(tx.data), value: qty(tx.value), gas: qty(tx.gas), ...fees,
      }, ...await this.simulationBlockParams(at, nextBlock)]), 'finalized eth_call');
    } catch (error) {
      const limit = receiptLimitOf(error);
      if (limit) {
        refuse('ReceiptLimit', `the payout's receipt would be ${limit.length ?? 'over'} bytes at the finalized head; the bridge-receipt `
          + `limit is ${limit.limit}`, error);
      }
      if (error instanceof RpcError) {
        const raw = revertDataOf(error);
        const revert = raw && decodeRevert(raw);
        if (revert?.rule === 'StaleEndpoint') fail('StaleEndpoint', 'payout history expired at the finalized head');
        if (revert?.rule === 'AlreadyPaid') refuse('AlreadyPaid', 'the vault reports the return as paid at the finalized head. Reconcile its Paid receipt');
        if (revert?.rule === 'SealTooSoon' && typeof revert.args[0] === 'bigint') throw new SealTooSoonError(revert.args[0]);
      }
      throw error;
    }
  }

  public async vaultState(vault: Uint8Array): Promise<VaultState> {
    return decodeStateReturn(await this.call(vault, SELECTOR.state));
  }

  /** Authenticate this reader's newest execution block with a child carrying its certificate. */
  public async certifiedExecutionHead(cfg: Config, trust: TrustInput): Promise<CertifiedExecution> {
    return this.certifiedExecutionAt(cfg, trust, await this.blockNumber() - 1n);
  }

  /** Reopen the original certified observation by height. */
  public async certifiedExecutionAt(cfg: Config, trust: TrustInput, number: bigint): Promise<CertifiedExecution> {
    const block = number < 0n ? null : await this.headerByNumber(number);
    if (block === null || block.header.number !== number) return refuse('EvidenceMissing', 'no header for the certified vault state');
    let sealEpoch = 0n;
    await this.certificateOf(block.header, block.hash, true, undefined, async (raw) => {
      const uc = await verifyEvmUc(trust, raw, cfg);
      bindHeader(encodeHeader(block.header), uc.inputRecord.blockHash, uc.inputRecord.nullableHash);
      sealEpoch = uc.unicitySeal.epoch;
    });
    return { ...block, sealEpoch };
  }

  /** Open an account and its storage slots at a certified block. */
  private async proofAt(block: { header: Header; hash: Uint8Array }, address: Uint8Array, slots: readonly bigint[],
    issuerChildren?: readonly Uint8Array[]) {
    const params = [hexOf(address), slots.map((slot) => hexOf(u256(slot))), { blockHash: hexOf(block.hash), requireCanonical: true },
      ...(issuerChildren ? [issuerChildren.map(hexOf)] : [])];
    const proof = await this.rpc.call<{ accountProof: unknown; storageProof: { key: unknown; proof: unknown }[] } | null>('eth_getProof', params);
    if (proof === null) return refuse('EvidenceMissing', 'no account and storage proof for the certified state');
    const nodesOf = (nodes: unknown): Uint8Array[] => {
      if (!Array.isArray(nodes) || nodes.length > 65 || nodes.some((n) => typeof n !== 'string' || n.length > 2050)) {
        return refuse('ProviderFault', 'invalid state proof path');
      }
      return nodes.map((n) => bytesOf(n, 'state proof node'));
    };
    try {
      const leaf = mptLookup(block.header.stateRoot, HE(address), nodesOf(proof.accountProof));
      const account = leaf === null ? null : rlpDecode(leaf);
      if (account !== null && (!account.list || account.kids.length !== 4)) throw new Error('account framing');
      const [nonce, balance, storageRoot, codeHash] = account?.kids ?? [];
      const uintOf = (item: typeof nonce) => item === undefined ? 0n : rlpUint(item) ?? (() => { throw new Error('account framing'); })();
      if (account !== null && (storageRoot.list || storageRoot.str.length !== 32 || codeHash.list || codeHash.str.length !== 32)) throw new Error('account framing');
      if (!Array.isArray(proof.storageProof) || proof.storageProof.length !== slots.length) throw new Error('wrong storage slots');
      const paths = new Map<bigint, unknown>();
      for (const row of proof.storageProof) {
        if (typeof row.key !== 'string' || !/^0x[0-9a-f]{1,64}$/i.test(row.key)) throw new Error('wrong storage key');
        const slot = BigInt(row.key);
        if (!slots.includes(slot) || paths.has(slot)) throw new Error('unexpected or duplicate storage key');
        paths.set(slot, row.proof);
      }
      const words = slots.map((slot) => {
        if (account === null) throw new Error('storage of an absent account');
        const value = mptLookup(storageRoot.str, HE(u256(slot)), nodesOf(paths.get(slot)));
        const word = value === null ? 0n : rlpUint(rlpDecode(value));
        if (word === null || (value !== null && word === 0n)) throw new Error('noncanonical storage value');
        return word;
      });
      return { nonce: uintOf(nonce), balance: uintOf(balance), codeHash: codeHash?.str, storageRoot: storageRoot?.str, words };
    } catch (e) {
      return refuse('ProviderFault', `certified state proof does not verify: ${(e as Error).message}`);
    }
  }

  /** Account fields from the authenticated leaf. An absent account has neither hash. */
  public async accountAt(block: { header: Header; hash: Uint8Array }, address: Uint8Array): Promise<{ nonce: bigint; balance: bigint; codeHash?: Uint8Array; storageRoot?: Uint8Array }> {
    const { nonce, balance, codeHash, storageRoot } = await this.proofAt(block, address, []);
    return { nonce, balance, codeHash, storageRoot };
  }

  /** Authenticate the pinned account and its storage together at one certified state root. */
  public async storageAt(block: { header: Header; hash: Uint8Array }, address: Uint8Array, runtimeHash: Uint8Array,
    slots: readonly bigint[], issuerChildren?: readonly Uint8Array[]): Promise<bigint[]> {
    const { codeHash, words } = await this.proofAt(block, address, slots, issuerChildren);
    if (!codeHash || !eq(codeHash, runtimeHash)) return refuse('BadDeployment', 'certified account runtime differs from its network pin');
    return words;
  }

  /** Open certified vault storage. With the deployment's seal spacing, also authenticate the last seal height. */
  public async vaultHeadAt(cfg: Config, block: { header: Header; hash: Uint8Array }, vaultCodeHash: Uint8Array, spacing?: number): Promise<CertifiedVaultHead & { population: bigint; lastSeal?: bigint }> {
    // Both vault variants share this layout. Slot 0 packs the 48-bit segment at bit 152;
    // slots 1 and 2 hold the alternating heads. Pin every proof read to the same block.
    const { codeHash, words } = await this.proofAt(block, cfg.vault, [0n, 1n, 2n, ...(spacing === undefined ? [] : [5n])]);
    const invalid = (what: string) => refuse('ProviderFault', `vault state proof does not verify: ${what}`);
    if (!codeHash || !eq(codeHash, vaultCodeHash)) return invalid('vault account does not match the pinned runtime');
    const segment = (words[0] >> 152n) & ((1n << 48n) - 1n);
    const population = (words[0] >> 144n) & 255n;
    if (population >= cfg.K) return invalid('invalid segment population');
    const head = words[segment % 2n === 0n ? 1 : 2];
    if (head === 0n) return invalid('active vault head is absent');
    const height = words[3] ?? 0n;
    // The vault writes slot 5 at every seal when spacing is enabled, and never otherwise.
    if (height > block.header.number || (height !== 0n && (segment === 0n || spacing === 0)) ||
      (spacing && segment !== 0n && height === 0n)) return invalid('last seal height differs from the deployment spacing');
    return { segment, head: u256(head), population, lastSeal: height === 0n ? undefined : height };
  }

  /** The identifiers paid into the open segment at a certified block. */
  public async vaultIdsAt(cfg: Config, block: { header: Header; hash: Uint8Array }, at: { segment: bigint; population: bigint }): Promise<Uint8Array[]> {
    if (at.population === 0n) return [];
    const first = 16n + (at.segment % 2n) * cfg.K;
    const { words } = await this.proofAt(block, cfg.vault, Array.from({ length: Number(at.population) }, (_, i) => first + BigInt(i)));
    return words.map(u256);
  }

  public async vaultConfig(vault: Uint8Array): Promise<Uint8Array> {
    return decodeBytesReturn(await this.call(vault, SELECTOR.config));
  }

  public async code(address: Uint8Array): Promise<Uint8Array> {
    return bytesOf(await this.rpc.call('eth_getCode', [hexOf(address), 'latest']), 'eth_getCode');
  }

  public async balance(address: Uint8Array, tag: 'latest' | 'pending' | 'finalized' | bigint = 'latest'): Promise<bigint> {
    return qtyOf(await this.rpc.call('eth_getBalance', [hexOf(address), typeof tag === 'bigint' ? qty(tag) : tag]), 'eth_getBalance');
  }

  /** Best-effort view of calls a gateway exposes in its pending block. */
  public async pendingCalls(to: Uint8Array): Promise<{ hash: Uint8Array; calldata: Uint8Array }[]> {
    const block = await this.rpc.call<{ transactions?: unknown[] } | null>('eth_getBlockByNumber', ['pending', true]);
    const calls: { hash: Uint8Array; calldata: Uint8Array }[] = [];
    if (!Array.isArray(block?.transactions)) return calls;
    const destination = hexOf(to);
    for (const tx of block.transactions) {
      if (tx === null || typeof tx !== 'object') continue;
      const call = tx as { to?: string; hash?: string; input?: string };
      if (typeof call.to !== 'string' || call.to.toLowerCase() !== destination ||
        typeof call.hash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(call.hash) ||
        typeof call.input !== 'string' || call.input.length > 2 + 2 * 393216 || !/^0x(?:[0-9a-f]{2})*$/i.test(call.input)) continue;
      calls.push({ hash: bytesOf(call.hash, 'pending hash'), calldata: bytesOf(call.input, 'pending calldata') });
      if (calls.length === 1024) break;
    }
    return calls;
  }

  /** The account nonce: 'pending' counts the pool (for signing), 'latest' only mined transactions (for deciding a send is dead). */
  public async nonce(address: Uint8Array, tag: 'pending' | 'latest' | 'finalized' | bigint = 'pending'): Promise<bigint> {
    return qtyOf(await this.rpc.call('eth_getTransactionCount', [hexOf(address), typeof tag === 'bigint' ? qty(tag) : tag]), 'eth_getTransactionCount');
  }

  /** The base fee of the latest block and a priority fee. */
  public async fees(): Promise<{ baseFee: bigint; priority: bigint }> {
    const latest = await this.rpc.call<Record<string, unknown>>('eth_getBlockByNumber', ['latest', false]);
    const baseFee = qtyOf(latest.baseFeePerGas, 'baseFeePerGas');
    let priority = 1_000_000_000n;
    try {
      priority = qtyOf(await this.rpc.call('eth_maxPriorityFeePerGas', []), 'eth_maxPriorityFeePerGas');
    } catch (e) {
      // only a node without the method falls back; a rate limit or transport failure must not become a guessed fee
      if (!(e instanceof RpcError && e.methodNotFound)) throw e;
    }
    return { baseFee, priority };
  }

  /**
   * `eth_call` of the exact type-2 transaction a wallet is about to sign (its gas, fees and value), to read a chain rule the block
   * executor applies to the successful result (ureth's bridge-receipt limit, bft-core#1355). Errors are thrown as received.
   */
  public async simulateSigned(from: Uint8Array, request: { to: Uint8Array; data: Uint8Array; value: bigint; gas: bigint;
    maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }, nextBlock = false): Promise<void> {
    // a pass is a well-formed hex result; anything else (null, a number, malformed hex) fails closed like any other bad answer
    bytesOf(await this.rpc.call('eth_call', [{ type: '0x2', from: hexOf(from), to: hexOf(request.to), data: hexOf(request.data),
      value: qty(request.value), gas: qty(request.gas), maxFeePerGas: qty(request.maxFeePerGas),
      maxPriorityFeePerGas: qty(request.maxPriorityFeePerGas) }, ...await this.simulationBlockParams('latest', nextBlock)]), 'exact type-2 eth_call');
  }

  /** `eth_estimateGas`; a revert is returned as its data (for classification), never thrown as success. */
  public async estimateGas(tx: { from: Uint8Array; to: Uint8Array; data: Uint8Array; value?: bigint }): Promise<{ gas: bigint } | { revert: Uint8Array | null; message: string }> {
    try {
      const g = await this.rpc.call('eth_estimateGas', [{ from: hexOf(tx.from), ...(tx.to.length ? { to: hexOf(tx.to) } : {}), data: hexOf(tx.data), value: qty(tx.value ?? 0n) }]);
      return { gas: qtyOf(g, 'eth_estimateGas') };
    } catch (e) {
      if (e instanceof RpcError && e.code !== 0) return { revert: revertDataOf(e), message: e.message };
      throw e;
    }
  }

  /** Offer signed bytes. Notify the caller only when the RPC explicitly acknowledges the exact hash. */
  public async sendRaw(raw: Uint8Array, onAcknowledged?: (hash: Uint8Array) => Promise<void>): Promise<Uint8Array> {
    const hash = HE(raw);
    let ack: unknown;
    try {
      ack = await this.rpc.call('eth_sendRawTransaction', [hexOf(raw)]);
    } catch (e) {
      if (e instanceof RpcError && e.rateLimited) {
        const limited = new RpcError(429, 0, `send rate limited. Check the receipt for ${hexOf(hash)} and retry later with the same signed bytes`, e.data);
        limited.retryAfterMs = e.retryAfterMs;
        limited.cause = e;
        throw limited;
      }
      if (e instanceof RpcError && e.code === 0 && [0, 502, 503, 504].includes(e.status)) throw new AmbiguousBroadcast(hash, e.message, e);
      if (e instanceof RpcError && /already known|nonce too low/i.test(e.message)) return hash;
      throw e;
    }
    if (typeof ack !== 'string' || ack.toLowerCase() !== hexOf(hash)) {
      throw new AmbiguousBroadcast(hash, 'RPC reply did not acknowledge the expected transaction hash');
    }
    await onAcknowledged?.(hash.slice());
    return hash;
  }

  /** Offer the same signed bytes again only after an explicit receipt miss.
   * Journaled sends leave ambiguous broadcasts to reconciliation. Issuer commands
   * can opt into a longer wait for HTTP 429 and 503 while they still hold the bytes. */
  public async sendSavedRaw(raw: Uint8Array, sleep = realSleep, onAcknowledged?: (hash: Uint8Array) => Promise<void>,
    busyRetry?: { maxWaitMs: number; maxRetries: number }): Promise<Uint8Array> {
    const saved = Uint8Array.from(raw);
    const hash = HE(saved);
    let remainingWaitMs = busyRetry?.maxWaitMs ?? 5_000;
    const deadline = performance.now() + remainingWaitMs;
    let acknowledged = false;
    const notify = onAcknowledged && (async (hash: Uint8Array) => {
      acknowledged = true;
      await onAcknowledged(hash);
    });
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.sendRaw(saved, notify);
      } catch (e) {
        const busy = e instanceof RpcError && e.rateLimited ? e
          : busyRetry && e instanceof AmbiguousBroadcast && e.cause?.status === 503 ? e.cause : undefined;
        if (acknowledged || !busy) throw e;
        const delay = Math.max(0, busy.retryAfterMs ?? Math.min(BACKOFF_STEP_CAP_MS, BACKOFF_BASE_MS * 2 ** attempt));
        const exhausted = attempt >= (busyRetry?.maxRetries ?? 2) || !Number.isFinite(delay) || delay > remainingWaitMs;
        if (!busyRetry) {
          if (exhausted) throw e;
          await sleep(delay);
        }
        // A throttled lookup propagates to the caller's pending-send handling. Only an explicit miss permits another offer.
        const receipt = await this.receipt(hash);
        if (receipt === null) {
          if (busyRetry) {
            const canWait = !exhausted && performance.now() + delay <= deadline;
            if (canWait) await sleep(delay);
            if (!canWait || performance.now() >= deadline) {
              throw new Error(`Gateway retry limit reached for ${hexOf(hash)}. Check the receipt before starting another transaction.`, { cause: e });
            }
          }
          remainingWaitMs -= delay;
          continue;
        }
        if (typeof receipt?.transactionHash !== 'string' || receipt.transactionHash.toLowerCase() !== hexOf(hash)) {
          refuse('ProviderFault', 'receipt names another transaction');
        }
        return hash;
      }
    }
  }
}

/** The revert data an RPC error carries (`data` of the error object is not kept by every client; the message may embed it). */
export function revertDataOf(e: RpcError): Uint8Array | null {
  const d = e.data;
  if (typeof d === 'string' && d.startsWith('0x')) return fromHex(d.slice(2));
  const m = /0x[0-9a-fA-F]{8,}/.exec(e.message);
  return m ? fromHex(m[0].slice(2)) : null;
}

export { WalletError, u256 };

export const recoveryRpcSource = (reader: EvmReader, txHash: Uint8Array, judge?: { cfg: Config; trust: TrustInput }): RecoveryReceiptSource => {
  const tx = Uint8Array.from(txHash);
  return async (emitter, event) => {
    const read = (witnessOf?: WitnessOf) => reader.receiptProof(tx, emitter, event.topics[0], true, event, [], undefined, false, undefined, witnessOf);
    return (judge ? await reader.readCurrentReceipt(judge.cfg, judge.trust, read) : await read()).encoded;
  };
};

/** The receipt-rule-v2 genesis table is immutable. Only the account path is available on the public gateway. */
const TABLE = fromHex('ff000000000000000000000000000000000000e1')!;
const INVALID = HE(Uint8Array.of(0xfe));
type Head = Awaited<ReturnType<EvmReader['certifiedExecutionHead']>>;

function address(raw: unknown): Uint8Array {
  if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(raw)) return refuse('BadDeployment', 'missing or malformed bridge address');
  return fromHex(raw.slice(2))!;
}

export interface NativeAddresses { vault: string; recovery: string }

export async function verifyTable(evm: EvmReader, head: Head, native: NativeAddresses, factory: Uint8Array): Promise<void> {
  const entries = [
    { role: 1n, addr: address(native.vault) }, { role: 2n, addr: address(native.recovery) }, { role: 5n, addr: factory },
  ].sort((a, b) => Number(beInt(a.addr) - beInt(b.addr)));
  const words = [3n];
  for (const [i, { role, addr }] of entries.entries()) {
    if (addr.length !== 20 || beInt(addr) === 0n || eq(addr, TABLE) || (i > 0 && eq(addr, entries[i - 1].addr))) {
      refuse('BadDeployment', 'invalid or duplicate bridge emitter');
    }
    words.push((role << 160n) | beInt(addr));
  }
  const { root } = buildTrie(words.map((word, i) => [HE(u256(i)), rlpUintEnc(word)]), null);
  const { codeHash, storageRoot } = await evm.accountAt(head, TABLE);
  if (!codeHash || !eq(codeHash, INVALID) || !storageRoot || !eq(storageRoot, root)) {
    refuse('BadDeployment', 'missing or mismatched certified genesis bridge table');
  }
}

export async function verifyDeployment(evm: EvmReader, trust: TrustInput, pins: DeploymentPins, release: Record<string, unknown>, native?: NativeAddresses) {
  const cfg = decodeConfig(pins.gamma, buildParams(pins.build));
  requireWalletEvm(cfg);
  let factory: Uint8Array;
  if (cfg.erc20) {
    // The factory registers the ERC20 children. Discovery checks their roles and activation.
    if (!native || !pins.erc20) return refuse('BadDeployment', 'missing native bridge addresses for the issuer');
    factory = pins.erc20.factory;
  } else {
    const deployment = release.deployment as { deployer?: string; erc20?: { factory: string }; contracts?: { recovery?: { address: string } } } | undefined;
    const vault = (release.pins as { vaultAddress?: string }).vaultAddress ?? '0x' + toHex(cfg.vault);
    if (!eq(address(vault), cfg.vault)) refuse('BadDeployment', 'vault address differs from the configuration');
    const deployed = deployment?.contracts?.recovery?.address;
    const recovery = (release.recovery as { address: string } | undefined)?.address ?? deployed;
    if (!recovery || (deployed && !eq(address(recovery), address(deployed)))) {
      return refuse('BadDeployment', 'missing or inconsistent recovery address');
    }
    native = { vault, recovery };
    // Native-only releases omit the factory graph. bridge_receipts.py assigns CREATE nonce 7 to the factory.
    factory = deployment?.erc20 ? address(deployment.erc20.factory)
      : HE(rlpList([rlpBytes(address(deployment?.deployer)), rlpUintEnc(7)])).slice(12);
  }
  const head = await evm.certifiedExecutionHead(cfg, trust);
  await verifyTable(evm, head, native, factory);
  await verifyVault(evm, head, cfg.vault, pins.gamma, pins.vaultRuntimeCodeHash);
}

export async function verifyVault(evm: EvmReader, head: Head, vault: Uint8Array, gamma: Uint8Array, runtimeHash: Uint8Array) {
  const { codeHash } = await evm.accountAt(head, vault);
  if (!codeHash || !eq(codeHash, runtimeHash)) refuse('BadDeployment', 'certified vault runtime differs from the release');
  const code = await evm.code(vault);
  const digest = domainOf(gamma);
  const embedded = code.some((byte, i) => byte === digest[0] && eq(code.subarray(i, i + digest.length), digest));
  if (!eq(HE(code), codeHash) || !embedded) {
    refuse('BadDeployment', 'vault code does not match the certified account and configuration');
  }
}

export interface DeploymentEvidence { native?: NativeAddresses; reads: Record<string, unknown> }

/**
 * Save the evidence so reopening verifies the same certificates and account paths offline, including issuer discovery.
 * No trusted success flag. Only the installation reads use this snapshot. All subsequent operations use the live transport.
 */
export class Installation implements JsonRpc {
  private snapshot?: DeploymentEvidence;
  private readonly replay: boolean;

  public constructor(private readonly live: JsonRpc, saved?: DeploymentEvidence) {
    this.snapshot = saved ?? { reads: {} };
    this.replay = saved !== undefined;
  }

  public async call<T>(method: string, params: unknown[]): Promise<T> {
    if (!this.snapshot) return this.live.call<T>(method, params);
    if (!isReadRpcMethod(method)) return refuse('BadDeployment', 'unexpected write during bridge verification');
    const key = JSON.stringify([method, params]);
    const { reads } = this.snapshot;
    if (!Object.hasOwn(reads, key)) {
      if (this.replay) return refuse('BadDeployment', 'incomplete saved bridge evidence');
      reads[key] = await this.live.call(method, params);
    }
    return structuredClone(reads[key]) as T;
  }

  public finish(native?: NativeAddresses): DeploymentEvidence | undefined {
    const snapshot = this.snapshot;
    this.snapshot = undefined;
    return this.replay ? undefined : { native, reads: snapshot!.reads };
  }
}
