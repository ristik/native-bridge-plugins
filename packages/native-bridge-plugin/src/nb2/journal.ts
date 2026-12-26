/**
 * The wallet journal (format `unicity-nb2-journal`, version 1), documented byte for byte in `docs/nb2-journal.md` so the Rust plug-in
 * (#1104) reads and writes the same records. A journal is a key-value store of JSON records, one per key:
 *
 *   nb2/v1/<D>/intents          the intent counter: the next unused intent i (its high-water mark is next - 1)
 *   nb2/v1/<D>/deposit/<i>      one deposit, from its plan to the minted token
 *   nb2/v1/<D>/split/<id>       one split, from its plan to the minted children
 *   nb2/v1/<D>/transfer/<id>    one ordinary transfer and its retained certification
 *   nb2/v1/<D>/return/<id>      one return, from its plan to the Paid event
 *
 * <D> is the deployment domain in lowercase hex without 0x. Byte strings are 0x-prefixed lowercase hex; integers are decimal strings
 * (they exceed 2^53). A record is written whole; `put` resolves only once the record is durable. The plug-in writes each record
 * BEFORE the step it enables (secret before value, burn request before certification, every signed transaction before broadcast).
 */
import { HU } from './crypto.js';
import { eq as eqBytes, fromHex, toHex } from '../bytes.js';
import { decodeReceiptBacking, isNativeUctDeposit } from './deposit.js';
import { fail, refuse } from './errors.js';
import { decodeSignedTx, type TxRequest } from './evm.js';
import { decodeToken } from './token.js';

export const JOURNAL_FORMAT = 'unicity-nb2-journal';
export const JOURNAL_VERSION = 1;
/** Replaces the name of a restored copy that lost its return and the attempts charged to that name. */
const LOST_HISTORY = 'lost-history';

/**
 * Durable key-value storage. `putIf` is a compare-and-swap: it writes `value` only when the stored value is exactly `expected` (null:
 * absent) and reports whether it did; it must not resolve before the value survives a crash. Two wallets (or two processes) sharing a
 * store therefore never both advance the same record: the second write is refused and the plug-in stops with `JournalConflict`.
 */
export interface JournalStore {
  get(key: string): Promise<string | null>;
  putIf(key: string, expected: string | null, value: string): Promise<boolean>;
  list(prefix: string): Promise<string[]>;
  /** Optional consistent read of a local index without one store lookup per key. */
  entries?(prefix: string): Promise<[string, string][]>;
}

export class MemoryJournalStore implements JournalStore {
  public readonly map = new Map<string, string>();
  public get(key: string): Promise<string | null> {
    return Promise.resolve(this.map.get(key) ?? null);
  }
  public putIf(key: string, expected: string | null, value: string): Promise<boolean> {
    if ((this.map.get(key) ?? null) !== expected) return Promise.resolve(false);
    this.map.set(key, value);
    return Promise.resolve(true);
  }
  public list(prefix: string): Promise<string[]> {
    return Promise.resolve([...this.map.keys()].filter((k) => k.startsWith(prefix)).sort());
  }
}

export type Hex = string; // 0x-prefixed lowercase
export type Dec = string; // decimal

export interface PayoutReceiptLocation { txHash: Hex; blockNumber: Dec; blockHash: Hex; status: 0 | 1 }

interface PayoutOffer {
  acknowledged?: true;
  receipt?: PayoutReceiptLocation;
  reopened?: PayoutReceiptLocation;
}

/** A signed EVM transaction the wallet broadcast (or is about to). */
export interface SendRecord {
  renewals?: string[];
  hash: Hex;
  raw: Hex;
  nonce: Dec;
  gas: Dec;
  at: Dec;
  /** The head block when a mined transaction of the account was first seen past this nonce without this send's success receipt. */
  nonceUsedAt?: Dec;
  /** Marks that a failed receipt of this send was seen (no blind resend); capped, never a verdict. */
  failureProofReads?: number;
  /** The block that failed receipt was last seen in: a receipt gone CERTIFICATION_DEPTH past it was rolled back. */
  failureBlock?: Dec;
  /** Certified exact failure, verified before the send became eligible for retry. */
  failed?: { txHash: Hex; blockHash: Hex };
}

interface Base { format: typeof JOURNAL_FORMAT; version: typeof JOURNAL_VERSION; domain: Hex }

export interface IntentsRecord extends Base {
  kind: 'intents';
  /** The wallet-versioned derivation of k_w from the seed, e.g. "nb2-hmac-sha256-v1". */
  keyScheme: string;
  next: Dec;
}

export type DepositStatus = 'planned' | 'submitted' | 'deposited' | 'proven' | 'minted';

export interface DepositRecord extends Base {
  kind: 'deposit';
  keyScheme: string;
  intent: Dec;
  amount: Dec;
  /** ERC20 intent fields survive reconciliation of the certified net credit. */
  erc20Token?: Hex;
  requested?: Dec;
  minCredit?: Dec;
  approvalSends?: SendRecord[];
  /** The first owner's compressed key and its 42-byte predicate. */
  ownerKey: Hex;
  firstOwner: Hex;
  rho: Hex;
  status: DepositStatus;
  /** The intent's high-water mark has been handed to the wallet's backup (section 12.1). */
  backedUp: boolean;
  sends: SendRecord[];
  /** The transaction that executed the deposit, its block and the vault's deposit number. */
  depositTx?: Hex;
  blockNumber?: Dec;
  depositNumber?: Dec;
  /** The DepositProof container and the mint reason J. */
  receiptProof?: Hex;
  reason?: Hex;
  /** The certified token. */
  token?: Hex;
  /** Exact mint proof, awaiting offline verification. */
  mintProof?: Hex;
  /** Optional: r itself, when the wallet backs up secrets rather than the high-water mark. */
  secret?: Hex;
  /** The head block when the plan was made: a deposit carrying this rho is looked for from here before the first send. */
  plannedBlock?: Dec;
  /**
   * Every Deposited event seen with this rho (a faulty wallet that reused r, or two devices). The first is the record's own deposit;
   * each further one is a separate root token (its own n), minted with `mintExtraDeposit`.
   */
  seenDeposits?: { tx: Hex; depositNumber: Dec; blockNumber: Dec; amount: Dec; firstOwner: Hex; token?: Hex; mintProof?: Hex; reason?: Hex }[];
}

export type SplitStatus = 'planned' | 'burn-requested' | 'burned' | 'minted';

export interface SplitOutputRecord { ownerKey: Hex; amount: Dec; salt: Hex; token: Hex | null; mintProof?: Hex }

export interface SplitRecord extends Base {
  kind: 'split';
  splitId: Hex;
  source: Hex;
  outputs: SplitOutputRecord[];
  mask: Hex;
  status: SplitStatus;
  /** The manifest burn transaction and its certification request, journaled before the first submission. */
  burnTx?: Hex;
  burnRequest?: Hex;
  burnProof?: Hex;
  burned?: Hex;
}

export interface TransferRecord extends Base {
  kind: 'transfer';
  transferId: Hex;
  recipient: Hex;
  tx: Hex;
  request: Hex;
  proof?: Hex;
}

export type ReturnStatus = 'planned' | 'burn-requested' | 'burned' | 'submitted' | 'paid';

export interface ReturnRecord extends Base {
  kind: 'return';
  returnId: Hex;
  /** The held part before its burn. */
  source: Hex;
  amount: Dec;
  recipient: Hex;
  /** The signed minimum segment index and the start head it came with (H_{j+1} of the seal receipt, or H_0). */
  a: Dec;
  startHead: Hex;
  /** The block of the seal receipt that gave `a` (the deployment block when there was none): history logs are read from here. */
  fromBlock: Dec;
  /** The verified seal receipt (a DepositProof container), absent when a = 0. */
  sealReceipt?: Hex;
  status: ReturnStatus;
  burnTx?: Hex;
  burnRequest?: Hex;
  burnProof?: Hex;
  /** SID from which the exact signed request can be reconciled. */
  certificationLocator?: Hex;
  /** The authenticated cold route and the admission bound used at signing. */
  b1Opening?: Hex;
  recovery?: {
    generation: Hex; calls: Dec; totalFee: Dec; runCuts: number[]; advanceGaps: number;
    observed: Dec;
    /** Timed catch-up bounds of a test deployment. Qualified returns have none. */
    receiptP99Ms?: Dec; finalInclusionMs?: Dec; qualifiedForMs?: Dec;
    /** Maximum segment already covered by the Run arrival allowance at signing. */
    progressEnd?: Dec;
    admission?: {
      /** Returns admitted under another schema can only be read and reconciled. */
      schema: 'unicity-nb2-admission-v2'; binding: Hex; receiptBytes: number; maxReplacementsPerNonce: number;
      /** The certified block the route was priced at, and the payer's nonce there. */
      block: Dec; blockHash: Hex; startingNonce: Dec;
    };
    /** ERC20 signing ceilings used to price portable calls. */
    envelope?: { gas: Dec; signedBytes: number; calldataBytes: number; maxNonce: Dec; maxFeePerGas: Dec; maxPriorityFeePerGas: Dec };
    ordinary?: { gas: Dec; calldataBytes: number; maxFeePerGas: Dec; attemptsBeforeFallback: Dec };
  };
  /** The Runs of a recovery session that started on replaced proofs. Absent while the Runs of `recovery` are in use. */
  recoverySession?: RecoverySessionPlan;
  /** The certified burned part: the redeem evidence's token. */
  burned?: Hex;
  eta?: Hex;
  sends: SendRecord[];
  /** Written when this journal creates an ERC20 return under the payer-slot protocol. */
  erc20PayerState?: 1;
  /** The payer of the first durable payout send, shared by both routes. */
  executionPayer?: Hex;
  /** A mined payment hint whose certified proof is still being fetched. */
  paidProof?: { txHash: Hex; reads: number; block?: Dec };
  /**
   * A payout simulation the bridge-receipt limit refused (bft-core#1355): the exact inputs' digest, so the same transaction is not tried
   * again until the caller asks (the burn, its recipient and its checkpoints stay as they are).
   */
  receiptLimit?: { key: Hex; length?: number; limit: number; at: Dec };
  /** The head when this return first saw an unproven claim of another party's payment: the start of VANISHED_CLAIM_HORIZON. */
  peerClaimSince?: Dec;
  /** The EVM account that pays the redeem's gas (its funds are checked before the burn). */
  payer?: Hex;
  /** The first block at which a redeem was broadcast: Paid(eta) cannot appear before it. */
  firstSendBlock?: Dec;
  paid?: { txHash: Hex; blockNumber: Dec; blockHash?: Hex; receipt?: Hex; txIndex?: Dec; logIndex?: Dec };
}

export type AnyRecord = IntentsRecord | DepositRecord | SplitRecord | ReturnRecord | TransferRecord;

/** A write-ahead record for a signed B1 payout. The raw packet can repair an interrupted index write. */
export type StagedB1Payout =
  | { route: 'ordinary'; send: SendRecord; firstSendBlock: Dec; previousSend?: Hex }
  | { route: 'recovery'; raw: Hex; continuation: unknown };

export const hex = (b: Uint8Array): Hex => `0x${toHex(b)}`;
export function unhex(s: Hex): Uint8Array {
  if (!/^0x([0-9a-f]{2})*$/.test(s)) refuse('BadInput', `journal field ${s.slice(0, 20)} is not lowercase 0x hex`);
  return fromHex(s.slice(2))!;
}
export const dec = (v: bigint | number): Dec => BigInt(v).toString(10);
export function undec(s: Dec): bigint {
  if (!/^(0|[1-9][0-9]*)$/.test(s)) refuse('BadInput', `journal field ${s} is not a decimal`);
  return BigInt(s);
}

const ERC20_RETURN_VALIDATION_RETRIES = 3;
const returnKey = /^nb2\/v1\/([0-9a-f]{64})\/return\/([0-9a-f]{64})$/;

export interface PayerCheck {
  mode?: 'admit' | 'drain';
  finalizedNonce?: () => Promise<bigint>;
  finalizedBlock?: (number: bigint, hash: Uint8Array) => Promise<boolean>;
  /** A unique fence for a new holder signing attempt. */
  fence?: Hex;
  /** The exact nonce to fence before invoking an EVM signer. */
  signingNonce?: bigint;
  /** Remaining calls, after replaying verified progress, including the packet about to be signed. */
  remainingCalls?: bigint;
  maxNonce?: bigint;
  renewedB1?: boolean;
  beforeSigning?: (commitments: PayerCommitments) => Promise<void>;
}

export interface PayerCommitments {
  fees: bigint;
  calls: bigint;
  nonceWindows?: { calls: bigint; maxNonce?: bigint }[];
  finalizedNonce?: bigint;
  contestedDrain?: boolean;
  cancel?: () => Promise<void>;
  retain?: () => Promise<void>;
}

/** The burn commits to `recovery`, so a later session keeps its own Runs, call count and fee reserve beside it. */
export interface RecoverySessionPlan {
  /** The SHA-256 (hex, no 0x) of the burned token the session is bound to. */
  id: string;
  runCuts: number[]; calls: Dec; totalFee: Dec;
}

const sessionId = ({ burned }: ReturnRecord): string => toHex(HU(unhex(burned!)));

/** The later session on the bytes in `burned`. A payout can have replaced its proofs, and then the next session needs another plan. */
export function currentSession(record: ReturnRecord): RecoverySessionPlan | undefined {
  const { recoverySession } = record;
  return recoverySession?.id === (recoverySession && sessionId(record)) ? recoverySession : undefined;
}

/** The plan in use. The budget the payer allowed stays the one in `recovery`. */
export function sessionPlan(record: ReturnRecord): NonNullable<ReturnRecord['recovery']> {
  const session = currentSession(record);
  if (!session) return record.recovery!;
  const { runCuts, calls, totalFee } = session;
  return { ...record.recovery!, runCuts, calls, totalFee };
}

/** Calls still reserved after a verified prefix of the admitted continuation. */
export function remainingRecoveryCalls(plan: NonNullable<ReturnRecord['recovery']>, completed: bigint, ordinaryUsed = 0n): bigint {
  const prior = undec(plan.ordinary?.attemptsBeforeFallback ?? '0');
  const spent = ordinaryUsed > prior ? prior : ordinaryUsed;
  const continuation = undec(plan.calls) - prior - completed;
  return (continuation > 0n ? continuation : 1n) + prior - spent;
}

export function remainingOrdinaryAttempts(plan?: ReturnRecord['recovery'], used = 0n): bigint {
  const prior = undec(plan?.ordinary?.attemptsBeforeFallback ?? '0');
  return used < prior ? prior - used : 0n;
}

export function continuationReserve(continuation: bigint, ordinary: bigint, attempts: bigint): bigint {
  return (attempts > 0n && ordinary > continuation ? ordinary : continuation) + attempts * ordinary;
}

interface RecoveryProgress { completed: bigint; continuationGas?: bigint; covered?: bigint; sequence?: bigint }
interface StoredRecoveryProgress { completed: Dec; continuationGas?: Dec; covered?: Dec; sequence?: Dec }

function recoveryProgressOf(value: string): RecoveryProgress {
  const { completed, continuationGas, covered, sequence } = JSON.parse(value) as StoredRecoveryProgress;
  return { completed: undec(completed), continuationGas: continuationGas === undefined ? undefined : undec(continuationGas),
    covered: covered === undefined ? undefined : undec(covered), sequence: sequence === undefined ? undefined : undec(sequence) };
}

function isLaterRecoveryProgress(next: RecoveryProgress, previous: RecoveryProgress): boolean {
  if (next.completed !== previous.completed) return next.completed > previous.completed;
  if (next.covered !== previous.covered) return (next.covered ?? -1n) > (previous.covered ?? -1n);
  if (next.continuationGas !== previous.continuationGas) return (next.continuationGas ?? -1n) > (previous.continuationGas ?? -1n);
  return (next.sequence ?? 0n) > (previous.sequence ?? 0n);
}

/** Price other returns at their admitted ceiling. A verified checkpoint can supply the remaining gas. */
export function remainingRecoveryFee(plan: NonNullable<ReturnRecord['recovery']>, progress: RecoveryProgress | undefined,
  ordinaryUsed: bigint): bigint {
  const total = undec(plan.totalFee);
  const savedBid = plan.envelope?.maxFeePerGas ?? plan.ordinary?.maxFeePerGas;
  if (savedBid === undefined) return total;
  const admitted = undec(savedBid);
  if (admitted === 0n) fail('CapacityPreflight', 'invalid continuation fee ceiling');
  const ordinary = undec(plan.ordinary?.gas ?? '0');
  const attempts = remainingOrdinaryAttempts(plan, ordinaryUsed);
  if (progress?.continuationGas !== undefined) return continuationReserve(progress.continuationGas, ordinary, attempts) * admitted;
  const spent = remainingOrdinaryAttempts(plan) - attempts;
  const left = total - spent * ordinary * admitted;
  return left > 0n ? left : 0n;
}
/** Last nonce this return may use while leaving feasible nonce windows for the older returns. */
export function payerNonceLimit(maxNonce: bigint, other: PayerCommitments): bigint {
  const windows = (other.nonceWindows ?? []).map((w) => ({ ...w, maxNonce: w.maxNonce ?? maxNonce }));
  windows.sort((a, b) => a.maxNonce === b.maxNonce ? 0 : a.maxNonce < b.maxNonce ? -1 : 1);
  let calls = 0n;
  let limit = maxNonce;
  for (const window of windows) {
    calls += window.calls;
    const before = window.maxNonce - calls;
    if (before < limit) limit = before;
  }
  return limit;
}

/** The first ordinary sender binds legacy records that predate the execution-payer field. */
export function executionPayerOf(record: ReturnRecord): Uint8Array | undefined {
  const first = record.sends[0] && decodeSignedTx(unhex(record.sends[0].raw)).from;
  if (record.executionPayer === undefined) return first;
  const payer = unhex(record.executionPayer);
  if (payer.length !== 20 || (first && !eqBytes(payer, first))) {
    refuse('BadInput', 'execution payer disagrees with the return journal');
  }
  return payer;
}

function requireExecutionPayer(record: ReturnRecord, payer: Uint8Array): void {
  const bound = executionPayerOf(record);
  if (bound && !eqBytes(bound, payer)) refuse('NotPending', `return is bound to execution payer ${hex(bound)}`);
}

function isNativeReturn(record: ReturnRecord): boolean {
  try {
    const token = decodeToken(unhex(record.source));
    const justification = (token.ancestors[0] ?? token).mint.justification;
    if (justification === null) return false;
    const backing = decodeReceiptBacking(justification);
    return hex(backing.d) === record.domain && isNativeUctDeposit(backing.proof, backing.d);
  } catch {
    return false;
  }
}

export function unsupportedErc20Return(): never {
  return refuse('BadInput', 'this bridge journal is from an unsupported pre-release wallet version. Start a fresh wallet with the current version');
}

/** The typed journal over a store, keyed by deployment. */
export class Journal {
  public readonly prefix: string;
  /** The stored text of every record this instance last read or wrote: the `expected` of its next compare-and-swap. */
  private readonly seen = new Map<string, string | null>();
  private readonly decodedPackets = new Map<string, ReturnType<typeof decodeSignedTx> & { raw: Uint8Array }>();
  public constructor(public readonly store: JournalStore, public readonly domain: Uint8Array) {
    this.prefix = `nb2/v1/${toHex(domain)}/`;
  }

  private key(kind: string, id?: string): string {
    return id === undefined ? `${this.prefix}${kind}` : `${this.prefix}${kind}/${id}`;
  }

  /**
   * Read a record. Only a read `forUpdate` (taken under the key's lock, by the operation that then writes the record) sets the
   * `expected` of the next compare-and-swap; any other read leaves it alone, so an unlocked reader (`status`, a listing, a wallet's
   * own look) can never move a locked operation's comparison past another process's write.
   */
  private async read<T extends AnyRecord>(key: string, kind: T['kind'], forUpdate = false): Promise<T | null> {
    const s = await this.store.get(key);
    if (forUpdate) this.seen.set(key, s);
    if (s === null) return null;
    const r = JSON.parse(s) as T;
    if (r.format !== JOURNAL_FORMAT || r.version !== JOURNAL_VERSION || r.kind !== kind || r.domain !== hex(this.domain)) {
      refuse('BadInput', `journal record ${key} is not a version ${JOURNAL_VERSION} ${kind} record of this deployment`);
    }
    return r;
  }

  /** Write a record and read it back: the plug-in proceeds only on a record that is in the store. */
  private async write(key: string, r: AnyRecord): Promise<void> {
    const s = JSON.stringify(r);
    const expected = this.seen.has(key) ? this.seen.get(key)! : await this.store.get(key);
    if (expected === s) return;
    if (!(await this.store.putIf(key, expected, s))) {
      this.seen.delete(key);
      refuse('JournalConflict', `journal record ${key} changed under this wallet (another process?): reload and retry`);
    }
    if ((await this.store.get(key)) !== s) refuse('JournalNotPersisted', `journal record ${key} did not read back`);
    this.seen.set(key, s);
  }

  public base(): Base {
    return { format: JOURNAL_FORMAT, version: JOURNAL_VERSION, domain: hex(this.domain) };
  }

  public intents(): Promise<IntentsRecord | null> {
    return this.read<IntentsRecord>(this.key('intents'), 'intents');
  }
  /** The intents record, read for the write that follows (under its lock). */
  public intentsForUpdate(): Promise<IntentsRecord | null> {
    return this.read<IntentsRecord>(this.key('intents'), 'intents', true);
  }
  public putIntents(r: IntentsRecord): Promise<void> {
    return this.write(this.key('intents'), r);
  }

  public deposit(i: bigint): Promise<DepositRecord | null> {
    return this.read<DepositRecord>(this.key('deposit', dec(i)), 'deposit');
  }
  public depositForUpdate(i: bigint): Promise<DepositRecord | null> {
    return this.read<DepositRecord>(this.key('deposit', dec(i)), 'deposit', true);
  }
  public async putDeposit(r: DepositRecord): Promise<void> {
    await this.write(this.key('deposit', r.intent), r);
    for (const send of [...r.sends, ...(r.approvalSends ?? [])]) await this.indexDurableSend(unhex(send.raw));
  }
  public async deposits(): Promise<DepositRecord[]> {
    const keys = await this.store.list(this.key('deposit/'));
    const out: DepositRecord[] = [];
    for (const k of keys) out.push((await this.read<DepositRecord>(k, 'deposit'))!);
    return out.sort((a, b) => (undec(a.intent) < undec(b.intent) ? -1 : 1));
  }

  public split(id: Hex): Promise<SplitRecord | null> {
    return this.read<SplitRecord>(this.key('split', id.slice(2)), 'split');
  }
  public splitForUpdate(id: Hex): Promise<SplitRecord | null> {
    return this.read<SplitRecord>(this.key('split', id.slice(2)), 'split', true);
  }
  public putSplit(r: SplitRecord): Promise<void> {
    return this.write(this.key('split', r.splitId.slice(2)), r);
  }

  public transferForUpdate(id: Hex): Promise<TransferRecord | null> {
    return this.read<TransferRecord>(this.key('transfer', id.slice(2)), 'transfer', true);
  }

  public putTransfer(r: TransferRecord): Promise<void> {
    return this.write(this.key('transfer', r.transferId.slice(2)), r);
  }

  public ret(id: Hex): Promise<ReturnRecord | null> {
    return this.read<ReturnRecord>(this.key('return', id.slice(2)), 'return');
  }
  public retForUpdate(id: Hex): Promise<ReturnRecord | null> {
    return this.read<ReturnRecord>(this.key('return', id.slice(2)), 'return', true);
  }
  public async putReturn(r: ReturnRecord): Promise<void> {
    await this.write(this.key('return', r.returnId.slice(2)), r);
    for (const send of r.sends) await this.indexDurableSend(unhex(send.raw));
  }
  public async returns(): Promise<ReturnRecord[]> {
    const keys = await this.store.list(this.key('return/'));
    const out: ReturnRecord[] = [];
    for (const k of keys) out.push((await this.read<ReturnRecord>(k, 'return'))!);
    return out;
  }

  /** Remember the wire acknowledgement of these exact payout bytes across wallet opens. */
  public async recordPayoutAcknowledgement(hash: Uint8Array): Promise<void> {
    await this.updatePayoutOffer(hex(hash), (offer) => offer.acknowledged ? offer : { ...offer, acknowledged: true });
  }

  public async hasPayoutAcknowledgement(hash: Uint8Array): Promise<boolean> {
    return this.payoutOffer(await this.store.get(this.key('payout-ack', toHex(hash)))).acknowledged === true;
  }

  public async payoutReceipt(hash: Uint8Array): Promise<PayoutReceiptLocation | undefined> {
    const receipt = this.payoutOffer(await this.store.get(this.key('payout-ack', toHex(hash)))).receipt;
    return receipt?.txHash === hex(hash) ? receipt : undefined;
  }

  public async rememberPayoutReceipt(receipt: PayoutReceiptLocation): Promise<void> {
    await this.updatePayoutOffer(receipt.txHash, (offer) => {
      const { reopened, receipt: previous } = offer;
      const number = undec(receipt.blockNumber);
      if (reopened && (number <= undec(reopened.blockNumber) || receipt.blockHash === reopened.blockHash)) return offer;
      if (previous && number <= undec(previous.blockNumber)) return offer;
      return { ...offer, receipt };
    });
  }

  /** Consume the observed receipt when its branch disappears or its exact failure is certified. */
  public async reopenPayout(receipt: PayoutReceiptLocation): Promise<void> {
    await this.updatePayoutOffer(receipt.txHash, (offer) => {
      const previous = offer.receipt;
      if (previous?.txHash !== receipt.txHash || previous.blockHash !== receipt.blockHash || previous.blockNumber !== receipt.blockNumber) return offer;
      return { reopened: previous };
    });
  }

  private payoutOffer(raw: string | null): PayoutOffer {
    if (raw === '1') return { acknowledged: true };
    return raw ? JSON.parse(raw) as PayoutOffer : {};
  }

  private async updatePayoutOffer(hash: Hex, change: (offer: PayoutOffer) => PayoutOffer): Promise<void> {
    const key = this.key('payout-ack', hash.slice(2));
    for (;;) {
      const prior = await this.store.get(key);
      const offer = this.payoutOffer(prior);
      const next = change(offer);
      if (next === offer) return;
      const encoded = JSON.stringify(next);
      if (!await this.store.putIf(key, prior, encoded)) continue;
      if (await this.store.get(key) !== encoded) refuse('JournalNotPersisted', 'the payout offer did not read back');
      return;
    }
  }

  private async readSharedReturn(key: string, domain: string, id: string): Promise<ReturnRecord> {
    const raw = await this.store.get(key);
    if (raw === null) refuse('JournalNotPersisted', 'return disappeared during payer reconciliation');
    const record = JSON.parse(raw) as ReturnRecord;
    if (record.domain !== '0x' + domain || record.returnId !== '0x' + id || record.kind !== 'return'
      || record.format !== JOURNAL_FORMAT || record.version !== JOURNAL_VERSION) refuse('BadInput', 'invalid return in shared journal');
    return record;
  }

  public async allReturns(): Promise<{ key: string; record: ReturnRecord }[]> {
    const records: { key: string; record: ReturnRecord }[] = [];
    for (const key of await this.store.list('nb2/v1/')) {
      const match = returnKey.exec(key);
      if (match) records.push({ key, record: await this.readSharedReturn(key, match[1], match[2]) });
    }
    return records;
  }

  public async indexedPayerSends(chain: bigint, payer: Uint8Array): Promise<Map<bigint, bigint>> {
    // Migrate old records with the same signed-byte validation used for new records.
    for (const key of await this.store.list('nb2/v1/')) {
      if (!/^nb2\/v1\/[0-9a-f]{64}\/(deposit\/[0-9]+|return\/[0-9a-f]{64})$/.test(key)) continue;
      const raw = await this.store.get(key);
      if (!raw) continue;
      const record = JSON.parse(raw) as ReturnRecord | DepositRecord;
      for (const send of [...record.sends, ...(record.kind === 'deposit' ? record.approvalSends ?? [] : [])]) {
        await this.indexDurableSend(unhex(send.raw));
      }
    }
    const prefix = `nb2/sends-by-payer/v1/${chain}/${toHex(payer)}/`;
    const indexed = new Map<bigint, bigint>();
    for (const key of await this.store.list(prefix)) {
      const fee = await this.store.get(key);
      if (fee !== null) indexed.set(undec(key.slice(prefix.length)), undec(fee));
    }
    return indexed;
  }

  public async indexDurableSend(raw: Uint8Array | string): Promise<void> {
    const { from, request } = this.signedPacket(typeof raw === 'string' ? raw : hex(raw));
    await this.retainPayerMaximum(`nb2/sends-by-payer/v1/${request.chainId}/${toHex(from)}/${request.nonce}`, request.gas * request.maxFeePerGas);
  }

  public async returnChain(record: ReturnRecord): Promise<bigint | undefined> {
    const value = await this.store.get(`nb2/domain-chain/v1/${record.domain.slice(2)}`);
    return value !== null ? undec(value) : record.sends[0] && decodeSignedTx(unhex(record.sends[0].raw)).request.chainId;
  }

  /** Reserve a qualified burn's payer across concurrent opens and restart. */
  public async claimB1Payer(chain: bigint, payer: Uint8Array, id: Hex, fence: string): Promise<{ beginSigning(): Promise<void>; cancel(): Promise<void> }> {
    const key = `nb2/b1-payer/v1/${chain}/${toHex(payer)}`;
    const owner = this.key('return', id.slice(2));
    const next = owner + '#prepare:' + fence;
    const signing = owner + '#sign:' + fence;
    for (;;) {
      const previous = await this.store.get(key);
      if (previous && !previous.split('#')[1]?.startsWith('prepare:')) {
        const [target] = previous.split('#');
        const identity = returnKey.exec(target);
        if (!identity) refuse('JournalNotPersisted', 'invalid B1 payer reservation');
        const active = await this.readSharedReturn(target, identity[1], identity[2]);
        if (!active.paid || active.status !== 'paid') fail('CapacityPreflight', 'payer already has a qualified return reserved');
      }
      if (await this.store.putIf(key, previous, next)) return {
        beginSigning: async () => {
          if (!await this.store.putIf(key, next, signing)) fail('CapacityPreflight', 'another invocation took the unsigned payer claim');
        },
        cancel: async () => {
          if (!await this.store.putIf(key, next, '')) await this.store.putIf(key, signing, '');
        },
      };
    }
  }

  private restoredKey(id: Hex): string {
    return `nb2/restored/v1/${toHex(this.domain)}/${id.slice(2)}`;
  }

  /** Name this copy of a return whose earlier attempts are missing. The name is stable here and different on every other restore. */
  public async markRestored(id: Hex): Promise<Hex> {
    const key = this.restoredKey(id);
    await this.store.putIf(key, null, hex(crypto.getRandomValues(new Uint8Array(32))));
    return (await this.store.get(key) ?? refuse('JournalNotPersisted', 'the restored return marker disappeared')) as Hex;
  }

  /**
   * Call just before writing a return imported from a backup. A name without its return means that this copy lost the attempts
   * already charged to that name, so nothing can be spent from here any more.
   */
  public async markImported(id: Hex): Promise<void> {
    const key = this.restoredKey(id);
    if (await this.store.putIf(key, null, hex(crypto.getRandomValues(new Uint8Array(32))))) return;
    const name = await this.store.get(key);
    if (name !== LOST_HISTORY && !await this.store.putIf(key, name, LOST_HISTORY)) {
      refuse('JournalConflict', 'the restored return marker changed under this wallet (another process?): reload and retry');
    }
  }

  /**
   * Only the journal that signed a qualified burn holds all its fees: a portable backup carries none. That journal keeps its payer
   * claim until the return is Paid, so a missing claim also identifies copies restored before the marker existed.
   */
  public async restoredJournal(chain: bigint, record: ReturnRecord): Promise<Hex | undefined> {
    const marked = await this.store.get(this.restoredKey(record.returnId));
    if (marked === LOST_HISTORY) {
      fail('CapacityPreflight', 'this wallet was restored before and has since lost the return with its attempts, so it can no longer spend on it. ' +
        'Import the backup into a fresh wallet directory and approve fresh terms there. A certified payment can still be read here');
    }
    if (marked !== null) return marked as Hex;
    const claim = await this.store.get(`nb2/b1-payer/v1/${chain}/${toHex(unhex(record.payer ?? record.recipient))}`);
    return claim?.startsWith(this.key('return', record.returnId.slice(2)) + '#sign:') ? undefined : this.markRestored(record.returnId);
  }

  /** Validate every ERC20 return and EVM signing fence before opening or reusing a payer. */
  public async erc20Returns(chainId: bigint): Promise<{ key: string; record: ReturnRecord; chainId: bigint }[]> {
    const prefix = 'nb2/payer/v1/';
    for (const key of await this.store.list(prefix)) {
      await this.requireNonceFenceFeeIndex(key.slice(prefix.length), await this.store.get(key));
    }
    const records = [];
    for (const { key, record } of await this.allReturns()) {
      const registered = await this.store.get(`nb2/domain-chain/v1/${record.domain.slice(2)}`);
      const own = record.domain === hex(this.domain);
      if (!own && record.erc20PayerState === undefined && (record.recovery?.admission !== undefined || registered === null) &&
          isNativeReturn(record)) continue;
      const first = record.sends[0];
      const signedChain = first && decodeSignedTx(unhex(first.raw)).request.chainId;
      const chain = own ? chainId : registered === null ? signedChain : undec(registered);
      if (chain === undefined) unsupportedErc20Return();
      records.push({ key, record: await this.requireErc20ReturnState(chain, record), chainId: chain });
    }
    return records;
  }

  /** Record the highest signed nonce before offering an exact transaction to any RPC. */
  public async retainPayerSend(record: ReturnRecord, raw: Uint8Array): Promise<void> {
    const { from, hash, request } = this.signedPacket(hex(raw));
    requireExecutionPayer(record, from);
    const payer = this.payerSendPath(request.chainId, from, record);
    const exposure = request.gas * request.maxFeePerGas;
    if (record.recovery?.admission) {
      if (!await this.payerHistoryComplete(payer)) {
        const fees = await this.readPayerFeeMaxima(payer);
        if (fees.size || await this.store.get(`nb2/payer-sends/v1/${payer}`) !== null) unsupportedErc20Return();
        await this.completePayerHistory(payer);
      }
      const key = `nb2/payer-bids/v1/${payer}/${request.nonce}/${toHex(hash)}`;
      const bid = JSON.stringify({ fee: dec(request.maxFeePerGas), tip: dec(request.maxPriorityFeePerGas), exposure: dec(exposure) });
      if (!await this.store.putIf(key, null, bid) && await this.store.get(key) !== bid) {
        refuse('JournalNotPersisted', 'signed payer bid changed during retention');
      }
    }
    await this.retainPayerMaximum(`nb2/payer-fees/v1/${payer}/${request.nonce}`, exposure);
    await this.retainPayerMaximum(`nb2/payer-sends/v1/${payer}`, request.nonce);
  }

  /**
   * Count a payout's maximum fee before its payer is asked to sign. An external signer can keep a usable packet although this process
   * stops before storing it. The reservation stays even after a refusal, and one nonce only ever costs its highest fee.
   */
  public async reservePayerFee(record: ReturnRecord, payer: Uint8Array, request: TxRequest): Promise<void> {
    requireExecutionPayer(record, payer);
    await this.retainPayerMaximum(`nb2/payer-reservations/v1/${this.payerSendPath(request.chainId, payer, record)}/${request.nonce}`,
      request.gas * request.maxFeePerGas);
  }

  private b1PayoutKey(id: Hex): string {
    return `nb2/b1-payout/v1/${toHex(this.domain)}/${id.slice(2)}`;
  }

  /** The highest execution block this journal has verified. Every later observation must match or extend it. */
  public async certifiedHead(): Promise<{ raw: string | null; number: bigint; hash: Uint8Array } | null> {
    const raw = await this.store.get(this.key('certified-head'));
    if (raw === null) return null;
    const { number, hash } = JSON.parse(raw) as { number: Dec; hash: Hex };
    return { raw, number: undec(number), hash: unhex(hash) };
  }

  public putCertifiedHead(previous: string | null, number: bigint, hash: Uint8Array): Promise<boolean> {
    return this.store.putIf(this.key('certified-head'), previous, JSON.stringify({ number: dec(number), hash: hex(hash) }));
  }

  public async stagedB1Payout(id: Hex): Promise<StagedB1Payout | undefined> {
    const raw = await this.store.get(this.b1PayoutKey(id));
    return raw ? JSON.parse(raw) as StagedB1Payout : undefined;
  }

  public async stageB1Payout(id: Hex, payout: StagedB1Payout): Promise<void> {
    const key = this.b1PayoutKey(id);
    const before = await this.store.get(key);
    const after = JSON.stringify(payout);
    if (before === after) return;
    if (before || !await this.store.putIf(key, before, after)) {
      refuse('JournalConflict', 'reconcile the staged B1 payout before signing another packet');
    }
  }

  public async clearB1Payout(id: Hex, payout: StagedB1Payout): Promise<void> {
    await this.store.putIf(this.b1PayoutKey(id), JSON.stringify(payout), '');
  }

  private payerSendPath(chainId: bigint, payer: Uint8Array, record: ReturnRecord): string {
    return `${chainId}/${toHex(payer)}/${record.domain.slice(2)}/${record.returnId.slice(2)}`;
  }

  private async retainPayerMaximum(key: string, value: bigint): Promise<void> {
    for (;;) {
      const previous = await this.store.get(key);
      if ((previous !== null && undec(previous) >= value) || await this.store.putIf(key, previous, dec(value))) return;
    }
  }

  /** Pin this deployment domain to the chain authenticated by the SDK. */
  public async registerPayerChain(chainId: bigint): Promise<void> {
    const key = `nb2/domain-chain/v1/${toHex(this.domain)}`;
    await this.store.putIf(key, null, dec(chainId));
    if (await this.store.get(key) !== dec(chainId)) refuse('BadInput', 'journal domain has another chain ID');
  }

  private async payerHistoryComplete(path: string): Promise<boolean> {
    return await this.store.get(`nb2/payer-fee-index/v2/${path}`) === '1';
  }

  private async completePayerHistory(path: string): Promise<void> {
    await this.store.putIf(`nb2/payer-fee-index/v2/${path}`, null, '1');
    if (!await this.payerHistoryComplete(path)) refuse('JournalNotPersisted', 'payer fee index completion was not persisted');
  }

  private async requireNonceFenceFeeIndex(scope: string, slot: string | null): Promise<void> {
    const [owner, state] = slot?.split('#') ?? [];
    if (!state?.startsWith('nonce:')) return;
    const match = returnKey.exec(owner);
    if (!match || !await this.payerHistoryComplete(`${scope}/${match[1]}/${match[2]}`)) unsupportedErc20Return();
  }

  /** Check ERC20 state, refreshing the return before refusing on a status-dependent mismatch. */
  public async requireErc20ReturnState(chainId: bigint, record: ReturnRecord): Promise<ReturnRecord> {
    const domain = record.domain.slice(2);
    const id = record.returnId.slice(2);
    if (await this.store.get(`nb2/domain-chain/v1/${domain}`) !== dec(chainId)) unsupportedErc20Return();
    const owner = `nb2/v1/${domain}/return/${id}`;
    for (let retries = 0; ; retries++) {
      if (await this.hasErc20ReturnState(chainId, owner, record)) return record;

      // Handoff follows Paid and can change both the slot and the finalized nonce watermark.
      const latest = await this.readSharedReturn(owner, domain, id);
      if (JSON.stringify(latest) === JSON.stringify(record)) unsupportedErc20Return();
      if (retries === ERC20_RETURN_VALIDATION_RETRIES) {
        refuse('JournalConflict', 'ERC20 return changed repeatedly during payer validation, retry');
      }
      record = latest;
    }
  }

  private async hasErc20ReturnState(chainId: bigint, owner: string, record: ReturnRecord): Promise<boolean> {
    const payer = executionPayerOf(record);
    if (payer) {
      const path = this.payerSendPath(chainId, payer, record);
      const highest = await this.store.get(`nb2/payer-sends/v1/${path}`);
      if (!await this.payerHistoryComplete(path) || highest === null) return false;
      const fees = `nb2/payer-fees/v1/${path}/`;
      const hasFee = record.status === 'paid' ? (await this.store.list(fees)).length > 0 : (await this.store.get(fees + highest)) !== null;
      if (!hasFee) return false;
      // The exact fees for retained packets are required in every status.
      for (const { raw } of record.sends) {
        await this.requireIndexedPayerSend(chainId, record, unhex(raw), undec(highest));
      }
      return true;
    }
    if (record.status === 'submitted') return false;
    const holderBurn = record.status !== 'planned' && record.status !== 'paid' &&
      record.payer !== undefined && record.burnRequest !== undefined;
    if (record.erc20PayerState === 1 && !holderBurn) return true;
    // An unpaid local burn keeps its slot before the first signed EVM packet.
    const scope = `${chainId}/${toHex(unhex(record.payer ?? record.recipient))}`;
    const [slot, b1] = await Promise.all([this.store.get(`nb2/payer/v1/${scope}`), this.store.get(`nb2/b1-payer/v1/${scope}`)]);
    return slot?.split('#')[0] === owner || (record.b1Opening !== undefined && b1?.startsWith(owner + '#sign:') === true);
  }

  public async openErc20PayerJournal(chainId: bigint): Promise<void> {
    await this.erc20Returns(chainId);
    await this.registerPayerChain(chainId);
  }

  public async requireIndexedPayerSend(chainId: bigint, record: ReturnRecord, raw: Uint8Array, highest?: bigint): Promise<void> {
    const { from, request } = this.signedPacket(hex(raw));
    if (request.chainId !== chainId) refuse('BadInput', 'signed payer packet belongs to another chain');
    requireExecutionPayer(record, from);
    const path = this.payerSendPath(chainId, from, record);
    if (!await this.payerHistoryComplete(path)) unsupportedErc20Return();
    const fee = await this.store.get(`nb2/payer-fees/v1/${path}/${request.nonce}`);
    const watermark = highest === undefined ? await this.store.get(`nb2/payer-sends/v1/${path}`) : dec(highest);
    if (watermark === null || undec(watermark) < request.nonce || fee === null || undec(fee) < request.gas * request.maxFeePerGas) {
      unsupportedErc20Return();
    }
  }

  /** Check exact recovery bytes against their durable payer watermark and fee maxima. */
  public async requireIndexedRecoverySends(chainId: bigint, record: ReturnRecord, packets: readonly string[]): Promise<void> {
    if (!packets.length) return;
    const payer = executionPayerOf(record);
    if (!payer) unsupportedErc20Return();
    const path = this.payerSendPath(chainId, payer, record);
    const highest = await this.store.get(`nb2/payer-sends/v1/${path}`);
    if (highest === null || !await this.payerHistoryComplete(path)) unsupportedErc20Return();
    const nonce = undec(highest);
    const fees = await this.readPayerFeeMaxima(path);
    for (const raw of packets) {
      const { request, from } = this.signedPacket(raw);
      if (request.chainId !== chainId) refuse('BadInput', 'signed payer packet belongs to another chain');
      requireExecutionPayer(record, from);
      if (request.nonce > nonce || (fees.get(request.nonce) ?? -1n) < request.gas * request.maxFeePerGas) unsupportedErc20Return();
    }
  }

  private signedPacket(packet: string): ReturnType<typeof decodeSignedTx> & { raw: Uint8Array } {
    const saved = this.decodedPackets.get(packet);
    if (saved) return saved;
    const raw = unhex(packet);
    const decoded = { ...decodeSignedTx(raw), raw };
    // Keep an entire supported long return, with room for replacements.
    if (this.decodedPackets.size >= 4096) this.decodedPackets.delete(this.decodedPackets.keys().next().value!);
    this.decodedPackets.set(packet, decoded);
    return decoded;
  }

  /** Return an owned copy so callers cannot change the journal's verified packet. */
  public readSignedRecoveryPacket(packet: string): ReturnType<typeof decodeSignedTx> & { raw: Uint8Array } {
    return structuredClone(this.signedPacket(packet));
  }

  /** Read the maximum signed or reserved fee at each nonce across both return routes. */
  public async payerFeeMaxima(record: ReturnRecord, chainId: bigint, payer: Uint8Array): Promise<Map<bigint, bigint>> {
    return this.addReservations(record, chainId, payer, await this.signedErc20Maxima(record, chainId, payer));
  }

  private async addReservations(record: ReturnRecord, chainId: bigint, payer: Uint8Array, fees: Map<bigint, bigint>): Promise<Map<bigint, bigint>> {
    for (const [nonce, fee] of await this.readMaxima(`nb2/payer-reservations/v1/${this.payerSendPath(chainId, payer, record)}/`)) {
      if (fee > (fees.get(nonce) ?? 0n)) fees.set(nonce, fee);
    }
    return fees;
  }

  private async signedErc20Maxima(record: ReturnRecord, chainId: bigint, payer: Uint8Array): Promise<Map<bigint, bigint>> {
    if (record.domain !== hex(this.domain)) refuse('BadInput', 'return belongs to another payer journal domain');
    requireExecutionPayer(record, payer);
    const history = await this.requireErc20ReturnState(chainId, await this.ret(record.returnId) ?? record);
    requireExecutionPayer(history, payer);
    const path = this.payerSendPath(chainId, payer, history);
    const scope = `${chainId}/${toHex(payer)}`;
    await this.requireNonceFenceFeeIndex(scope, await this.store.get(`nb2/payer/v1/${scope}`));
    const fees = await this.readPayerFeeMaxima(path);
    if ((fees.size > 0 || await this.store.get(`nb2/payer-sends/v1/${path}`) !== null) &&
        !await this.payerHistoryComplete(path)) unsupportedErc20Return();
    return fees;
  }

  /** Exposure is scoped to the return and payer, across all authorizations and both routes. */
  public async holderFeeMaxima(record: ReturnRecord, chainId: bigint, payer: Uint8Array, erc20: boolean): Promise<Map<bigint, bigint>> {
    return this.addReservations(record, chainId, payer, await this.signedFeeMaxima(record, chainId, payer, erc20));
  }

  private async signedFeeMaxima(record: ReturnRecord, chainId: bigint, payer: Uint8Array, erc20: boolean): Promise<Map<bigint, bigint>> {
    if (erc20) return this.signedErc20Maxima(record, chainId, payer);
    if (record.domain !== hex(this.domain)) refuse('BadInput', 'return belongs to another payer journal domain');
    const history = await this.ret(record.returnId) ?? record;
    requireExecutionPayer(history, payer);
    const path = this.payerSendPath(chainId, payer, history);
    const fees = await this.readPayerFeeMaxima(path);
    if ((fees.size > 0 || await this.store.get(`nb2/payer-sends/v1/${path}`) !== null) &&
        !await this.payerHistoryComplete(path)) unsupportedErc20Return();
    const staged = await this.stagedB1Payout(history.returnId);
    const packets = [...history.sends.map(({ raw }) => raw), ...record.sends.map(({ raw }) => raw)];
    if (staged) packets.push(staged.route === 'ordinary' ? staged.send.raw : staged.raw);
    for (const raw of packets) {
      const { from, request } = decodeSignedTx(unhex(raw));
      if (!eqBytes(from, payer) || request.chainId !== chainId) continue;
      const fee = request.gas * request.maxFeePerGas;
      if (fee > (fees.get(request.nonce) ?? 0n)) fees.set(request.nonce, fee);
    }
    return fees;
  }

  private readPayerFeeMaxima(path: string): Promise<Map<bigint, bigint>> {
    return this.readMaxima(`nb2/payer-fees/v1/${path}/`);
  }

  private async readMaxima(prefix: string): Promise<Map<bigint, bigint>> {
    if (this.store.entries) {
      return new Map((await this.store.entries(prefix)).map(([key, value]) => [undec(key.slice(prefix.length)), undec(value)]));
    }
    const fees = new Map<bigint, bigint>();
    for (const key of await this.store.list(prefix)) {
      const value = await this.store.get(key);
      if (value === null) refuse('JournalNotPersisted', 'signed fee disappeared during payer reconciliation');
      fees.set(undec(key.slice(prefix.length)), undec(value));
    }
    return fees;
  }

  /** Check an existing scope or initialize an empty one before asking the payer to sign. */
  public async preparePayerSigning(record: ReturnRecord, chainId: bigint, payer: Uint8Array): Promise<Map<bigint, bigint>> {
    const fees = await this.payerFeeMaxima(record, chainId, payer);
    await this.completePayerHistory(this.payerSendPath(chainId, payer, record));
    return fees;
  }

  /** Check the original payer and the indexed exact packet before any RPC send. */
  public async preparePayerBroadcast(record: ReturnRecord, chainId: bigint, raw: Uint8Array): Promise<void> {
    const { from, request } = this.signedPacket(hex(raw));
    if (request.chainId !== chainId) refuse('BadInput', 'signed payer packet belongs to another chain');
    const history = await this.ret(record.returnId) ?? record;
    await this.payerFeeMaxima(history, chainId, from);
    await this.requireIndexedPayerSend(chainId, history, raw);
  }

  public async payerFees(record: ReturnRecord, chainId: bigint, payer: Uint8Array, nonce: bigint): Promise<{ prior: bigint; atNonce: bigint }> {
    const fees = await this.payerFeeMaxima(record, chainId, payer);
    const atNonce = fees.get(nonce) ?? 0n;
    fees.delete(nonce);
    let prior = 0n;
    for (const fee of fees.values()) prior += fee;
    return { prior, atNonce };
  }

  public async hasQualifiedPayerBid(record: ReturnRecord, chainId: bigint, raw: Uint8Array): Promise<boolean> {
    const { from, request, hash } = decodeSignedTx(raw);
    const path = this.payerSendPath(chainId, from, record);
    return request.chainId === chainId && await this.store.get(`nb2/payer-bids/v1/${path}/${request.nonce}/${toHex(hash)}`) !== null;
  }

  /** Exact fee caps for every qualified packet that can still compete at this nonce. */
  public async qualifiedPayerBids(record: ReturnRecord, chainId: bigint, payer: Uint8Array, nonce: bigint,
    known?: readonly Hex[], erc20 = true): Promise<Pick<TxRequest, 'maxFeePerGas' | 'maxPriorityFeePerGas'>[]> {
    const fees = await this.signedFeeMaxima(record, chainId, payer, erc20);
    const prefix = `nb2/payer-bids/v1/${this.payerSendPath(chainId, payer, record)}/${nonce}/`;
    let highest = 0n;
    const bids = [];
    for (const key of await this.store.list(prefix)) {
      if (known && !known.includes('0x' + key.slice(prefix.length))) fail('CapacityPreflight', 'qualified replacement lacks the signed bid history');
      const stored = await this.store.get(key);
      if (!stored) refuse('JournalNotPersisted', 'signed bid disappeared during payer reconciliation');
      const { fee, tip, exposure } = JSON.parse(stored) as { fee: Dec; tip: Dec; exposure: Dec };
      const cost = undec(exposure);
      if (cost > highest) highest = cost;
      bids.push({ maxFeePerGas: undec(fee), maxPriorityFeePerGas: undec(tip) });
    }
    if (highest < (fees.get(nonce) ?? 0n)) fail('CapacityPreflight', 'qualified replacement lacks the signed bid history');
    return bids;
  }

  /** Publish a replayed checkpoint. Readers independently check execution finality before giving credit. */
  public async indexRecoveryProgress(chainId: bigint, record: ReturnRecord, completed: bigint,
    block: { blockNumber: bigint; blockHash: Uint8Array }, continuationGas?: bigint, covered?: bigint, sequence?: bigint): Promise<void> {
    const plan = record.recovery;
    if (!plan || completed < 1n) return;
    const path = this.recoveryProgressPath(chainId, record);
    const key = `${path}${dec(block.blockNumber)}/${toHex(block.blockHash)}`;
    const value = JSON.stringify({ completed: dec(completed), continuationGas: continuationGas === undefined ? undefined : dec(continuationGas),
      covered: covered === undefined ? undefined : dec(covered), sequence: sequence === undefined ? undefined : dec(sequence) });
    for (;;) {
      const previous = await this.store.get(key);
      if (previous !== null && !isLaterRecoveryProgress({ completed, continuationGas, covered, sequence }, recoveryProgressOf(previous))) return;
      if (await this.store.putIf(key, previous, value)) return;
    }
  }

  private recoveryProgressPath(chainId: bigint, record: ReturnRecord): string {
    const plan = sessionPlan(record);
    // A new session starts from its first Run, whatever an earlier one with the same Runs has done.
    return `nb2/payer-progress/v2/${chainId}/${record.domain.slice(2)}/${record.returnId.slice(2)}/` +
      `${plan.generation.slice(2)}/${plan.calls}/${plan.ordinary?.attemptsBeforeFallback ?? '0'}/${plan.advanceGaps}/${plan.runCuts.join(',')}/${record.recoverySession ? sessionId(record) : '0'}/`;
  }

  public async finalizedRecoveryProgress(chainId: bigint, record: ReturnRecord, finalizedBlock?: PayerCheck['finalizedBlock']): Promise<RecoveryProgress | undefined> {
    if (!record.recovery || !finalizedBlock) return;
    let progress: RecoveryProgress | undefined;
    const path = this.recoveryProgressPath(chainId, record);
    for (const key of await this.store.list(path)) {
      const value = await this.store.get(key);
      if (value === null) refuse('JournalNotPersisted', 'recovery checkpoint disappeared during payer reconciliation');
      const candidate = recoveryProgressOf(value);
      if (progress && !isLaterRecoveryProgress(candidate, progress)) continue;
      const [number, hash] = key.slice(path.length).split('/');
      if (await finalizedBlock(undec(number), unhex('0x' + hash))) progress = candidate;
    }
    return progress;
  }

  private async payerCommitments(chainId: bigint, payer: Uint8Array, target: string, ownsSlot: boolean, options: PayerCheck): Promise<PayerCommitments> {
    const address = hex(payer);
    const path = `nb2/payer-sends/v1/${chainId}/${toHex(payer)}/`;
    const [, domain, id] = returnKey.exec(target)!;
    const own = `${domain}/${id}`;
    let highest: bigint | undefined;
    const commitment: PayerCommitments = { fees: 0n, calls: 0n };
    const includeNonce = (nonce: bigint) => { if (highest === undefined || nonce > highest) highest = nonce; };
    const active = (rec: ReturnRecord) => rec.status !== 'planned' && rec.status !== 'paid' && !!rec.recovery &&
      ((rec.payer ?? rec.recipient) === address || rec.executionPayer === address);
    let draining = false;
    for (const { key, record: rec, chainId: recordChain } of await this.erc20Returns(chainId)) {
      if (key === target) {
        draining = active(rec);
        continue;
      }
      if (recordChain !== chainId) continue;
      const ordinary = new Set<bigint>();
      for (const send of rec.sends) {
        const { from, request } = decodeSignedTx(unhex(send.raw));
        if (request.chainId === chainId && eqBytes(from, payer)) {
          includeNonce(request.nonce);
          ordinary.add(request.nonce);
        }
      }
      if (!active(rec)) continue;
      const progress = await this.finalizedRecoveryProgress(chainId, rec, options.finalizedBlock);
      const used = BigInt(ordinary.size);
      commitment.fees += remainingRecoveryFee(sessionPlan(rec), progress, used);
      // The signed-nonce check below must pass before any of these ordinary nonces can count as used.
      const calls = remainingRecoveryCalls(sessionPlan(rec), progress?.completed ?? 0n, used);
      commitment.calls += calls;
      const cap = rec.recovery!.envelope?.maxNonce;
      (commitment.nonceWindows ??= []).push({ calls, maxNonce: cap === undefined ? undefined : undec(cap) });
    }
    for (const key of await this.store.list(path)) {
      if (key === path + own) continue;
      const value = await this.store.get(key);
      if (value === null) refuse('JournalNotPersisted', 'signed nonce disappeared during payer reconciliation');
      includeNonce(undec(value));
    }
    if (highest !== undefined) {
      const finalized = await options.finalizedNonce?.();
      if (finalized === undefined || finalized <= highest) fail('CapacityPreflight', 'payer has a local signed nonce awaiting finalization');
      commitment.finalizedNonce = finalized;
    }
    if (commitment.calls !== 0n && (options.mode !== 'drain' || (!draining && !ownsSlot))) {
      fail('CapacityPreflight', 'payer already has an outstanding ERC20 return');
    }
    return commitment;
  }

  /** Admit one new return per payer. Existing funded returns can drain in sequence. */
  public async checkReturnPayer(chainId: bigint, payer: Uint8Array, id: Hex, reserve = false, options: PayerCheck = {}): Promise<PayerCommitments> {
    if (payer.length !== 20 || !/^0x[0-9a-f]{64}$/.test(id)) refuse('BadInput', 'invalid ERC20 payer or return ID');
    if (options.fence && options.signingNonce !== undefined) refuse('BadInput', 'payer claim cannot sign both a burn and an EVM packet');
    const record = await this.ret(id);
    if (record) await this.requireErc20ReturnState(chainId, record);
    await this.registerPayerChain(chainId);
    const scope = `${chainId}/${toHex(payer)}`;
    const key = `nb2/payer/v1/${scope}`;
    const target = this.key('return', id.slice(2));
    for (;;) {
      const b1 = await this.store.get(`nb2/b1-payer/v1/${scope}`);
      const [b1Owner, b1Phase] = b1?.split('#') ?? [];
      if (b1Owner && (b1Owner !== target || options.fence !== undefined) && b1Phase?.startsWith('sign:')) {
        const identity = returnKey.exec(b1Owner);
        if (!identity) refuse('JournalNotPersisted', 'invalid B1 payer reservation');
        const active = await this.readSharedReturn(b1Owner, identity[1], identity[2]);
        if (active.status !== 'paid' || !active.paid) fail('CapacityPreflight', 'payer already has a qualified return reserved');
      }
      const held = await this.store.get(key);
      await this.requireNonceFenceFeeIndex(scope, held);
      const [owner, state] = held?.split('#') ?? [];
      const heldNonce = state?.startsWith('nonce:') ? undec(state.slice(6)) : undefined;
      if (owner && owner !== target) {
        if (!returnKey.test(owner)) refuse('BadInput', 'invalid ERC20 payer reservation');
        const raw = await this.store.get(owner);
        const previous = raw === null ? null : JSON.parse(raw) as ReturnRecord;
        if (previous?.status !== 'paid' || !previous.paid) fail('CapacityPreflight', 'payer already has an outstanding ERC20 return');
      }
      const ownsB1 = b1Owner === target && b1Phase?.startsWith('sign:') === true;
      const commitment = await this.payerCommitments(chainId, payer, target, owner === target || ownsB1, options);
      if (owner !== target && heldNonce !== undefined) {
        const finalized = commitment.finalizedNonce ?? await options.finalizedNonce?.();
        if (finalized === undefined || finalized <= heldNonce) fail('CapacityPreflight', 'payer has a local signing nonce awaiting finalization');
        commitment.finalizedNonce = finalized;
        if (reserve) {
          const [, domain, returned] = returnKey.exec(owner)!;
          await this.retainPayerMaximum(`nb2/payer-sends/v1/${chainId}/${toHex(payer)}/${domain}/${returned}`, heldNonce);
        }
      }
      if (!reserve) return commitment;

      const nonce = options.signingNonce;
      let claimed = owner === target ? held! : target;
      commitment.contestedDrain = owner !== target && !ownsB1 && options.mode === 'drain' && commitment.calls > 0n;
      if (nonce !== undefined || commitment.contestedDrain) {
        const saved = await this.ret(id);
        const current = saved && await this.requireErc20ReturnState(chainId, saved);
        if (!current || current.status === 'paid' || current.status === 'planned') {
          fail('CapacityPreflight', 'return is no longer eligible for payer signing');
        }
        if (nonce !== undefined) requireExecutionPayer(current, payer);
        const admitted = current.recovery?.envelope?.maxNonce;
        const cap = admitted === undefined || options.renewedB1 ? (1n << 64n) - 1n : undec(admitted);
        const maxNonce = payerNonceLimit(options.maxNonce !== undefined && options.maxNonce < cap ? options.maxNonce : cap, commitment);
        const calls = commitment.contestedDrain
          ? options.remainingCalls ?? remainingRecoveryCalls(sessionPlan(current),
            (await this.finalizedRecoveryProgress(chainId, current, options.finalizedBlock))?.completed ?? 0n)
          : 1n;
        if (nonce === undefined || calls < 1n || nonce < (commitment.finalizedNonce ?? 0n) || nonce + calls - 1n > maxNonce) {
          fail('CapacityPreflight', 'remaining continuation schedule exceeds the payer nonce horizon');
        }
        await options.beforeSigning?.(commitment);
        await this.preparePayerSigning(current, chainId, payer);
        claimed = target + '#nonce:' + dec(owner === target && heldNonce !== undefined && heldNonce > nonce ? heldNonce : nonce);
      }
      const attempts = state?.startsWith('burn:') ? state.slice(5).split(',') : undefined;
      const fence = options.fence;
      if (fence && (owner !== target || attempts)) {
        claimed = target + '#burn:' + [...(owner === target ? attempts ?? [] : []), fence].join(',');
      }
      if (claimed === held && nonce === undefined) return commitment;
      if (!await this.store.putIf(key, held, claimed)) continue;
      if (fence && claimed.startsWith(target + '#burn:')) {
        const finish = async (unsigned: boolean) => {
          const prefix = target + '#burn:';
          for (;;) {
            const live = await this.store.get(key);
            if (!live?.startsWith(prefix)) return;
            const attempts = live.slice(prefix.length).split(',');
            if (!attempts.includes(fence)) return;
            const current = await this.ret(id);
            const remaining = attempts.filter((attempt) => attempt !== fence);
            const next = unsigned && current?.status === 'planned' && !current.burnRequest
              ? remaining.length ? prefix + remaining.join(',') : ''
              : target;
            if (await this.store.putIf(key, live, next)) return;
          }
        };
        commitment.cancel = () => finish(true);
        commitment.retain = () => finish(false);
      }
      return commitment;
    }
  }

}

/**
 * The `putIf` contract every wallet journal store must meet, as a check any store can run (its own tests, or a wallet's start-up
 * self-test against a scratch location). `fresh` opens an empty store; `reopen` opens the same storage again (a new process after a
 * crash would). It checks the compare-and-swap (one write against absence wins, a stale or absent expectation loses and changes
 * nothing), atomicity (of `writers` concurrent writes against one text exactly one wins and its value is stored), persistence (a
 * reopened store reads back every won write) and `list` (sorted keys of a prefix). Throws on the first violation.
 */
export async function checkJournalStore<S extends JournalStore>(fresh: () => Promise<S> | S, reopen: (s: S) => Promise<S> | S, writers = 16): Promise<void> {
  const fail = (m: string): never => {
    throw new Error(`journal store: ${m}`);
  };
  const s = await fresh();
  const k = 'nb2/v1/conformance/a';
  const k2 = 'nb2/v1/conformance/b';
  if ((await s.get(k)) !== null) fail('a fresh store is not empty');
  if (!(await s.putIf(k, null, 'v1'))) fail('a write against absence lost on an empty key');
  if (await s.putIf(k, null, 'v1b')) fail('a second write against absence won');
  if (await s.putIf(k, 'other', 'v1c')) fail('a write against a stale text won');
  if ((await s.get(k)) !== 'v1') fail('a lost write changed the record');
  if (!(await s.putIf(k, 'v1', 'v2'))) fail('a write against the stored text lost');
  if (!(await s.putIf(k2, null, 'w1'))) fail('a write of a second key lost');
  const wins = await Promise.all(Array.from({ length: writers }, (_, i) => s.putIf(k, 'v2', `race-${i}`).catch(() => false)));
  const winners = wins.flatMap((w, i) => (w ? [i] : []));
  if (winners.length !== 1) fail(`${winners.length} of ${writers} concurrent writes against one text won`);
  if ((await s.get(k)) !== `race-${winners[0]}`) fail('the stored value is not the winner\'s');
  const again = await reopen(s);
  if ((await again.get(k)) !== `race-${winners[0]}` || (await again.get(k2)) !== 'w1') fail('a reopened store does not hold every won write');
  if (JSON.stringify(await again.list('nb2/v1/conformance/')) !== JSON.stringify([k, k2])) fail('list is not the sorted keys of the prefix');
}
