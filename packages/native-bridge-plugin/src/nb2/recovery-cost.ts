/** Cold admission is based on the complete signed EIP-1559 envelope and a pinned execution bound. */
import { eq } from '../bytes.js';
import { redeemCalldataLength } from './abi.js';
import { HISTORY_WITNESS_BYTES } from './block-history.js';
import { decodeConfig, domainOf, MAX_SEGMENT, type Config, type Params } from './config.js';
import { fail } from './errors.js';
import type { RedeemShape } from './gas.js';
import { rlpBytes, rlpList, rlpUintEnc } from './rlp.js';
import { burnIndex, verifySealReceipt } from './rules.js';
import { gapProofLen } from './segment.js';
import { decodeToken, lineageOf, MAX_ALLOCATION, MAX_CHILD_MINT, MAX_MINT_PROOF, MAX_TRANSFER_PAIR } from './token.js';
import type { RecoveryDeployment } from './recovery.js';
import type { TrustInput } from './trust.js';
import { verifyHeld } from './verify.js';

export const B1_RECEIPT_BYTES = 26_489;
export const MAX_ISSUER_ADVANCE_BATCH = 64;
export const MAX_QUALIFIED_TRANSFERS = 600;
export const MAX_QUALIFIED_SPLITS = 20;
export const MAX_QUALIFIED_OPERATIONS = 604;
export const ISSUER_TRANSFER_SPAN = MAX_TRANSFER_PAIR + 4;
export const ISSUER_CHILD_SPAN = MAX_ALLOCATION + MAX_CHILD_MINT + MAX_MINT_PROOF + 20;

export const validRecoveryDeployment = (d: RecoveryDeployment, cfg?: Config): boolean =>
  d.salt.length === 32 && d.recovery.length === 20 && d.runtimeHash.length === 32 && d.pins.length === 32
  && (d.vaultRuntimeHash === undefined || d.vaultRuntimeHash.length === 32)
  && (!cfg?.erc20 || (eq(d.salt, cfg.erc20.generation) && eq(d.pins, cfg.erc20.pins)));

export interface RecoveryShape {
  entry: 'run' | 'advanceGaps' | 'redeemRecovered';
  calldataBytes: number;
  operations: number;
  pages: number;
  gaps: number;
  receiptBytes: number;
  openingBytes: number;
}

/** Authenticated release calibration. The execution bound includes forwarding and memory, excluding transaction intrinsic and the seal reserve. */
export interface RecoveryCalibration {
  pins: Uint8Array;
  runtimeHash: Uint8Array;
  vaultRuntimeHash?: Uint8Array;
  ranges: readonly RecoveryCalibrationRange[];
}

export function checkRecoveryCalibration(cfg: Config, deployment: RecoveryDeployment, calibration: RecoveryCalibration, chainId: bigint): void {
  if (!validRecoveryDeployment(deployment, cfg) || !eq(deployment.pins, calibration.pins) ||
    !eq(deployment.runtimeHash, calibration.runtimeHash) || deployment.vaultRuntimeHash?.length !== 32 ||
    calibration.vaultRuntimeHash?.length !== 32 || !eq(deployment.vaultRuntimeHash, calibration.vaultRuntimeHash) || cfg.chainId !== chainId) {
    fail('CapacityPreflight', 'unqualified recovery deployment');
  }
}

/** A qualified envelope for the same entry, operation count and gap count.
 * It covers the inclusive receipt interval and all smaller calldata, page and opening sizes for that class.
 */
export interface RecoveryCalibrationRange {
  minReceiptBytes: number;
  max: Readonly<RecoveryShape>;
  execution: bigint;
  /** Optional published wire and gas maxima for the qualified row. */
  maxSignedBytes?: number;
  maxGas?: bigint;
}

/** Effective minima over the authenticated deployment, node/relay, chain and payer. Empty access lists, zero value. */
export interface RecoveryLimits {
  signedBytes: number;
  calldataBytes: number;
  gas: bigint;
  chainId: bigint;
  maxNonce: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  maxTransactionFee?: bigint;
  balance: bigint;
  feeBudget: bigint;
  /** Size the signed envelope at maximal nonce and bid widths for portable wallet plans. */
  worstCaseEnvelope?: boolean;
}

export interface RecoveryQuote {
  shape: RecoveryShape;
  gas: bigint;
  signedBytes: number;
  fee: bigint;
}

const TX_BYTES = 524_288;
const CALLDATA_BYTES = 393_216;
const RECEIPT_BYTES = 65_536;
const SPARSE = 8_224;
const SEAL_RESERVE = 500_000n;
const GAS_LIMIT = 24_000_000n;
/** Maximum operations in the shared Run wire format. */
export const MAX_RUN_OPERATIONS = 16;
/** Legacy standalone wallet cap. Qualified releases use the measured rows. */
export const ERC20_RESUME_OPERATIONS = 8;
const U64_MAX = (1n << 64n) - 1n;
const U256_MAX = (1n << 256n) - 1n;

export function validRecoveryLimits(limits: RecoveryLimits): boolean {
  const payer = [limits.gas, limits.chainId, limits.maxNonce, limits.maxFeePerGas, limits.maxPriorityFeePerGas, limits.balance, limits.feeBudget];
  return Number.isSafeInteger(limits.calldataBytes) && Number.isSafeInteger(limits.signedBytes)
    && payer.every((value) => typeof value === 'bigint' && value >= 0n)
    && (limits.maxTransactionFee === undefined || (typeof limits.maxTransactionFee === 'bigint' && limits.maxTransactionFee >= 0n));
}

export function quoteRecovery(shape: RecoveryShape, calibration: RecoveryCalibration, limits: RecoveryLimits, legacyIssuer = false): RecoveryQuote | null {
  if (legacyIssuer && shape.entry === 'run' && shape.receiptBytes > 0 && shape.operations > ERC20_RESUME_OPERATIONS) return null;
  const snapshot = { ...limits };
  return validRecoveryLimits(snapshot) ? quoteRange(shape, shape.receiptBytes, calibration, snapshot) : null;
}

function quoteRange(shape: RecoveryShape, minReceiptBytes: number, calibration: RecoveryCalibration, limits: RecoveryLimits): RecoveryQuote | null {
  const { calldataBytes: n } = shape;
  if (!Number.isSafeInteger(n) || n < 68 || n > Math.min(CALLDATA_BYTES, limits.calldataBytes)) return null;
  if (![shape.operations, shape.pages, shape.gaps, shape.receiptBytes, shape.openingBytes].every((v) => Number.isSafeInteger(v) && v >= 0)
    || shape.operations > MAX_RUN_OPERATIONS || shape.pages > 32 || shape.gaps > 1024 || shape.receiptBytes > RECEIPT_BYTES) return null;
  let best: RecoveryQuote | null = null;
  for (const range of calibration.ranges ?? []) {
    const { max } = range;
    if (max.entry === shape.entry && max.operations === shape.operations && max.gaps === shape.gaps
      && range.minReceiptBytes <= minReceiptBytes && max.receiptBytes >= shape.receiptBytes
      && max.calldataBytes >= n && max.pages >= shape.pages && max.openingBytes >= shape.openingBytes && range.execution > 0n) {
      const gas = 21_000n + 16n * BigInt(n) + (6n * range.execution + 4n) / 5n
        + (shape.entry === 'redeemRecovered' ? SEAL_RESERVE : 0n);
      if (range.maxGas !== undefined && gas > range.maxGas) continue;
      const bid = quoteErc20Call(n, gas, limits);
      if (bid && (range.maxSignedBytes === undefined || bid.signedBytes <= range.maxSignedBytes) && (!best || gas < best.gas)) {
        best = { shape, gas, ...bid };
      }
    }
  }
  return best;
}

/** Bound a zero-value Type 2 call with an empty access list and full-width signature. */
export function quoteErc20Call(n: number, gas: bigint, limits: RecoveryLimits): { signedBytes: number; fee: bigint } | null {
  if (!validRecoveryLimits(limits) || !Number.isSafeInteger(n) || n < 68 || n > Math.min(CALLDATA_BYTES, limits.calldataBytes)
    || typeof gas !== 'bigint' || gas <= 0n) return null;
  if (gas > GAS_LIMIT || gas > limits.gas || limits.chainId <= 0n || limits.chainId > U64_MAX || limits.maxNonce < 0n || limits.maxNonce > U64_MAX
    || limits.maxFeePerGas <= 0n || limits.maxFeePerGas > U256_MAX || limits.maxPriorityFeePerGas < 0n
    || limits.maxPriorityFeePerGas > limits.maxFeePerGas) return null;
  const lengthBytes = (length: number) => Math.ceil(length.toString(16).length / 2);
  const payload = n + 1 + lengthBytes(n) + [
    rlpUintEnc(limits.chainId), rlpUintEnc(limits.worstCaseEnvelope ? U64_MAX : limits.maxNonce),
    rlpUintEnc(limits.worstCaseEnvelope ? U256_MAX : limits.maxPriorityFeePerGas),
    rlpUintEnc(limits.worstCaseEnvelope ? U256_MAX : limits.maxFeePerGas),
    rlpUintEnc(gas), rlpBytes(new Uint8Array(20)), rlpUintEnc(0), rlpList([]),
    rlpUintEnc(1), rlpBytes(new Uint8Array(32)), rlpBytes(new Uint8Array(32)),
  ].reduce((sum, item) => sum + item.length, 0);
  const signedBytes = 1 + 1 + lengthBytes(payload) + payload;
  if (signedBytes > Math.min(TX_BYTES, limits.signedBytes)) return null;
  const fee = gas * limits.maxFeePerGas;
  if (limits.maxTransactionFee !== undefined && fee > limits.maxTransactionFee) return null;
  return { signedBytes, fee };
}

export type RecoveryRunSpan = { start: number; end: number; claims: number };
const calldataSize = (payload: number): number => 68 + 32 * Math.ceil(payload / 32);

function runShape(spans: readonly RecoveryRunSpan[], from: number, end: number, n: number, receiptBytes: number, openingBytes: number): RecoveryShape | null {
  if (end <= from || end - from > 16) return null;
  const first = from === 0 ? 0 : Math.floor(spans[from].start / 4096);
  const last = Math.floor((spans[end - 1].end - 1) / 4096);
  const pages = last - first + 1;
  if (pages > 32) return null;
  const depth = Math.ceil(Math.log2(Math.ceil(n / 4096)));
  if (depth > 52) return null;
  const pageBytes = Math.min((last + 1) * 4096, n) - first * 4096 + pages * (8 + 32 * depth);
  const prefix = from === 0 ? 0 : 290 + 4 + receiptBytes;
  return {
    entry: 'run', operations: end - from, pages, gaps: 0, receiptBytes, openingBytes,
    calldataBytes: calldataSize(42 + 1 + prefix + 1 + pageBytes + 1 + end - from + openingBytes),
  };
}

const gapShape = (entry: 'advanceGaps' | 'redeemRecovered', gaps: number, width: number, receiptBytes = RECEIPT_BYTES): RecoveryShape => ({
  entry, operations: 0, pages: 0, gaps, receiptBytes, openingBytes: 0,
  calldataBytes: calldataSize(42 + 1 + 4 + receiptBytes + 2 + (gaps === 0 ? 0 : 32) + gaps * width),
});

export function quoteRecoveryGap(entry: 'advanceGaps' | 'redeemRecovered', gaps: number, K: bigint,
  calibration: RecoveryCalibration, limits: RecoveryLimits, receiptBytes = RECEIPT_BYTES): RecoveryQuote | null {
  return quoteRange(gapShape(entry, gaps, gapProofLen(K), receiptBytes), 1, calibration, limits);
}

/** Quote the exact full advance and all terminal suffixes with the widest allowed predecessor receipt. */
export function quoteRecoveryGapBatch(K: bigint, batch: number, calibration: RecoveryCalibration, limits: RecoveryLimits, receiptBytes = RECEIPT_BYTES):
  { advance: RecoveryQuote; settle: RecoveryQuote } | null {
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 1024 || !validRecoveryLimits(limits)) return null;
  const width = gapProofLen(K);
  let advance: RecoveryQuote | null = null;
  for (let count = receiptBytes === RECEIPT_BYTES ? batch : 1; count <= batch; count++) {
    const quote = quoteRange(gapShape('advanceGaps', count, width, receiptBytes), 1, calibration, limits);
    if (!quote) return null;
    if (!advance || quote.fee > advance.fee) advance = quote;
  }
  const settle = quoteSettlementSuffixes(batch, width, calibration, limits, receiptBytes);
  return advance === null || settle === null ? null : { advance, settle };
}

function quoteSettlementSuffixes(batch: number, width: number, calibration: RecoveryCalibration, limits: RecoveryLimits, receiptBytes = RECEIPT_BYTES): RecoveryQuote | null {
  let settle: RecoveryQuote | null = null;
  for (let count = 0; count < batch; count++) {
    const quote = quoteRange(gapShape('redeemRecovered', count, width, receiptBytes), 1, calibration, limits);
    if (quote === null) return null;
    if (settle === null || quote.fee > settle.fee) settle = quote;
  }
  return settle;
}

export interface RecoveryBacklog {
  signedStart: bigint;
  observed: bigint;
  /** Upper bound on segments appended while the progress packets become certified. */
  duringProgress: bigint;
  /** Sustained peak count over elapsedMs, for telemetry. */
  peakSeals?: bigint;
  elapsedMs?: bigint;
  receiptP99Ms: bigint;
  /** Qualified maximum arrivals, including bursts, before the next usable advance proof. */
  advancePeakSeals: bigint;
  /** Qualified time from sealing the final endpoint, including proof retrieval, through settlement inclusion. */
  finalInclusionMs: bigint;
  /** Qualified maximum arrivals, including bursts, in any finalInclusionMs window. */
  finalPeakSeals: bigint;
  /** Service horizon for the holder, progress, Advance and final windows. */
  qualifiedForMs: bigint;
  holderWindowMs?: bigint;
  holderWindowSeals?: bigint;
  progressWindowMs?: bigint;
}

/** Qualified upper time bounds from signing through inclusion, in milliseconds. */
export interface Erc20SigningBounds {
  feeWindowMs: bigint;
  /** Includes certification of the burn and all Run calls, restore and any delay before fallback. */
  progressWindowMs: bigint;
  /** Maximum number of sequential Run certificates covered by the progress and arrival bounds. */
  maxRunCalls: number;
  /** Worst time to inclusion and usable proof, over which advancePeakSeals is bounded. */
  advanceWindowMs: bigint;
  ordinary?: {
    gas: bigint;
    calldataBytes: number;
    /** Maximum mined ordinary attempts charged before falling back to recovery. */
    attemptsBeforeFallback: bigint;
    inclusionMs: bigint;
  };
}

function checkBacklogMeasurements(backlog: RecoveryBacklog): void {
  const times = [backlog.receiptP99Ms, backlog.finalInclusionMs, backlog.qualifiedForMs];
  const counts = [backlog.signedStart, backlog.observed, backlog.duringProgress, backlog.advancePeakSeals, backlog.finalPeakSeals,
    backlog.holderWindowMs ?? 0n, backlog.holderWindowSeals ?? 0n, backlog.progressWindowMs ?? 0n];
  if (times.some((v) => typeof v !== 'bigint' || v <= 0n) || counts.some((v) => typeof v !== 'bigint' || v < 0n)
    || (backlog.holderWindowSeals ?? 0n) > 64n) {
    fail('CapacityPreflight', 'unqualified backlog measurements');
  }
}

function recoveryGapNeed(backlog: RecoveryBacklog): bigint {
  const target = (backlog.observed > backlog.signedStart ? backlog.observed : backlog.signedStart) + backlog.duringProgress + 64n;
  if (target > MAX_SEGMENT) fail('CapacityPreflight', 'unqualified backlog');
  if (backlog.finalPeakSeals > 1n) fail('CapacityPreflight', 'unqualified final inclusion window');
  return target - backlog.signedStart;
}

/** Reserve the greater route at the fee ceiling, plus each allowed pre-fallback charge. */
export function erc20SigningReserve(recoveryFee: bigint, runCalls: number, calls: bigint, backlog: RecoveryBacklog,
  limits: RecoveryLimits, bounds?: Erc20SigningBounds): { totalFee: bigint; priorAttempts: bigint } {
  checkBacklogMeasurements(backlog);
  if (!validRecoveryLimits(limits) || limits.maxFeePerGas <= 0n || limits.maxFeePerGas > U256_MAX
    || limits.maxPriorityFeePerGas > limits.maxFeePerGas) fail('CapacityPreflight', 'invalid ERC20 fee limits');
  if (!bounds || [bounds.feeWindowMs, bounds.progressWindowMs, bounds.advanceWindowMs]
    .some((v) => typeof v !== 'bigint' || v <= 0n) || bounds.advanceWindowMs < backlog.receiptP99Ms) {
    fail('CapacityPreflight', 'unqualified ERC20 fee or inclusion windows');
  }
  if (!Number.isSafeInteger(bounds.maxRunCalls) || bounds.maxRunCalls < 1 || runCalls > bounds.maxRunCalls) {
    fail('CapacityPreflight', 'Run schedule exceeds the qualified progress window');
  }
  const continuationMs = calls * bounds.advanceWindowMs + backlog.finalInclusionMs;
  const durationMs = (backlog.holderWindowMs ?? 0n) + bounds.progressWindowMs + continuationMs;
  if (durationMs > backlog.qualifiedForMs || durationMs > bounds.feeWindowMs) {
    fail('CapacityPreflight', 'unqualified ERC20 signing horizon');
  }
  let totalFee = recoveryFee;
  let priorAttempts = 0n;
  if (bounds.ordinary) {
    const { gas, calldataBytes, attemptsBeforeFallback, inclusionMs } = bounds.ordinary;
    if (typeof attemptsBeforeFallback !== 'bigint' || attemptsBeforeFallback <= 0n || typeof inclusionMs !== 'bigint'
      || inclusionMs <= 0n || attemptsBeforeFallback * inclusionMs > bounds.progressWindowMs) {
      fail('CapacityPreflight', 'unqualified ordinary retry window');
    }
    const bid = quoteErc20Call(calldataBytes, gas, limits);
    if (bid === null) fail('CapacityPreflight', 'ordinary call is outside the ERC20 admission limits');
    priorAttempts = attemptsBeforeFallback;
    totalFee = (recoveryFee > bid.fee ? recoveryFee : bid.fee) + priorAttempts * bid.fee;
  }
  if (totalFee > limits.feeBudget) fail('CapacityPreflight', 'insufficient authorized fee budget');
  if (totalFee > limits.balance) fail('CapacityPreflight', 'insufficient free payer balance');
  return { totalFee, priorAttempts };
}

/** Verify that the chosen advance can reach a payable end under the qualified arrival windows. */
export function recoveryCatchUpCalls(batch: number, backlog: RecoveryBacklog, resume?: { covered: bigint; observed: bigint; progressEnd: bigint }): bigint {
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 1024) fail('CapacityPreflight', 'invalid recovery gap batch');
  checkBacklogMeasurements(backlog);
  if (resume && Object.values(resume).some((value) => typeof value !== 'bigint' || value < 0n)) {
    fail('CapacityPreflight', 'invalid certified recovery suffix');
  }
  const start = resume?.covered ?? backlog.signedStart;
  const observed = resume ? [start, resume.observed, resume.progressEnd].reduce((a, b) => a > b ? a : b) : 0n;
  const need = resume ? observed - start : recoveryGapNeed(backlog);
  const q = BigInt(batch);
  const arriving = backlog.advancePeakSeals;
  if (q <= arriving) {
    fail('CapacityPreflight', 'insufficient certified catch-up rate');
  }
  const net = q - arriving;
  const calls = (need + net - 1n) / net;
  const initialMs = resume ? 0n : (backlog.holderWindowMs ?? 0n) + (backlog.progressWindowMs ?? 0n);
  if (start + need + calls * arriving + backlog.finalPeakSeals > MAX_SEGMENT || backlog.finalPeakSeals > 1n ||
    initialMs + calls * backlog.receiptP99Ms + backlog.finalInclusionMs > backlog.qualifiedForMs) {
    fail('CapacityPreflight', 'unqualified catch-up horizon');
  }
  return calls;
}

/** The records of a lineage with the largest possible burn after them, or of a burn that is already `signed`. */
function prospectiveRunQuotes(evidence: Uint8Array, calibration: RecoveryCalibration, limits: RecoveryLimits,
  legacyIssuer: boolean, token = decodeToken(evidence), receiptBytes = RECEIPT_BYTES, additional: readonly number[] = [], native = !legacyIssuer, signed = false) {
  const view = new DataView(evidence.buffer, evidence.byteOffset, evidence.byteLength);
  const spans: RecoveryRunSpan[] = [];
  /** How large each record can become when its proof is replaced and the deposit gets its block history witness. */
  const widest: number[] = [];
  let pos = 14;
  const skip = (): number => {
    const length = view.getUint32(pos);
    pos += 4 + length;
    return length;
  };
  for (const [index, level] of lineageOf(token).entries()) {
    const start = pos;
    const allocation = skip();
    const mint = skip();
    skip();
    pos += 8;
    spans.push({ start, end: pos, claims: index === 0 ? 2 : 1 });
    widest.push(20 + (index === 0 ? HISTORY_WITNESS_BYTES : allocation) + mint + MAX_MINT_PROOF);
    for (const _ of level.transfers) {
      const start = pos;
      skip();
      spans.push({ start, end: pos, claims: 1 });
      widest.push(ISSUER_TRANSFER_SPAN);
    }
  }
  for (const width of [...additional, ...(signed ? [] : [ISSUER_TRANSFER_SPAN])]) {
    spans.push({ start: pos, end: pos + width, claims: 1 });
    widest.push(width);
    pos += width;
  }
  const n = pos;
  const quoted = (from: number, end: number) => quoteRunCut(spans, from, end, n, calibration, limits, legacyIssuer, receiptBytes, native);
  /** Before the burn: every record has to fit into a Run of its own at its largest size and worst page offset. */
  const checkWidest = (): void => {
    const total = Math.ceil((4095 + widest.reduce((sum, width) => sum + width, 14)) / 4096) * 4096;
    for (const [i, width] of widest.entries()) {
      const start = i === 0 ? 14 : 4095;
      const grown = spans.slice(0, i + 1);
      grown[i] = { ...spans[i], start, end: start + width };
      if (!quoteRunCut(grown, i, i + 1, total, calibration, limits, legacyIssuer, receiptBytes, native)) {
        fail('CapacityPreflight', 'a record of this lineage could outgrow a Run of its own once its proof is replaced');
      }
    }
  };
  return { spans, operations: spans.length, n, quoted, checkWidest };
}

/**
 * Plan the Runs of a session again for the signed burn it carries, with the scheduler, calibration and transaction limits of the return's
 * plan. The release's bound on the number of Runs is for new burns. This one has to finish, whatever number it takes.
 */
export function planSessionRuns(burned: Uint8Array, plan: { qualified: boolean; receiptBytes?: number }, calibration: RecoveryCalibration,
  limits: RecoveryLimits, erc20: boolean, issuerBatches = false): RecoveryQuote[] {
  const { operations, quoted } = prospectiveRunQuotes(Uint8Array.from(burned), calibration, limits, erc20 && !(plan.qualified && issuerBatches),
    undefined, plan.receiptBytes, [], !erc20, true);
  return plan.qualified ? quoteB1RunSchedule(operations, quoted, erc20, operations, issuerBatches) : scheduleRecoveryRuns(operations, quoted);
}

/** Price the current lineage or its largest possible next records at network limits. */
export function checkCirculationRunWidths(held: Uint8Array, token: ReturnType<typeof decodeToken>, calibration: RecoveryCalibration,
  limits: RecoveryLimits, maxRunCalls: number, erc20: boolean, additional: readonly number[] = [], issuerBatches = false): number {
  const { spans, operations, n, quoted } = prospectiveRunQuotes(held, calibration, limits, erc20 && !issuerBatches, token, B1_RECEIPT_BYTES, additional, !erc20);
  const maximum = erc20 && !issuerBatches ? Math.min(MAX_QUALIFIED_OPERATIONS, maxRunCalls) : MAX_QUALIFIED_OPERATIONS;
  if (operations > maximum) fail('CapacityPreflight', `${operations} recovery operations would exceed the limit of ${maximum}`);
  if (additional.length) {
    // Future certificates choose the offset of every following record. Price the
    // largest projected record at the worst page offset and full page width.
    const widest = Math.max(ISSUER_TRANSFER_SPAN, ...additional);
    const last = spans.length - 1;
    const future = [...spans.slice(0, last), { start: 4095, end: 4095 + widest, claims: 1 }];
    if (!quoteRunCut(future, last, last + 1, Math.ceil(n / 4096) * 4096, calibration, limits, erc20, B1_RECEIPT_BYTES, !erc20)) {
      fail('CapacityPreflight', 'a future recovery operation could exceed the measured Run width');
    }
  }
  return quoteB1RunSchedule(operations, quoted, erc20, maxRunCalls, issuerBatches).length;
}

export function checkIssuerRunWidths(held: Uint8Array, token: ReturnType<typeof decodeToken>, calibration: RecoveryCalibration,
  limits: RecoveryLimits, maxRunCalls: number, additional: readonly number[] = []): number {
  return checkCirculationRunWidths(held, token, calibration, limits, maxRunCalls, true, additional);
}

export function quoteRunCut(spans: readonly RecoveryRunSpan[], from: number, end: number, evidenceBytes: number,
  calibration: RecoveryCalibration, limits: RecoveryLimits, legacyIssuer: boolean, receiptBytes = RECEIPT_BYTES, native = !legacyIssuer): RecoveryQuote | null {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(end) || from < 0 || end > spans.length || end <= from || end - from > MAX_RUN_OPERATIONS) return null;
  if (legacyIssuer && from > 0 && end - from > ERC20_RESUME_OPERATIONS) return null;
  let priorClaims = 0;
  if (native) {
    for (let i = 0; i < from; i++) priorClaims += spans[i].claims;
  }
  let opening = 0;
  for (let prior = from; prior < end; prior++) {
    const { claims } = spans[prior];
    if (native) {
      // Sibling subtrees are disjoint, and each non-default sibling needs a prior leaf.
      opening += 32 + 32 * Math.min(prior, 256);
      for (let claim = 0; claim < claims; claim++) {
        // A present opening carries the old leaf, leaving one fewer leaf for siblings.
        opening += 34 + 32 * Math.min(priorClaims, 257);
        priorClaims++;
      }
    } else if (legacyIssuer || end === from + 1) {
      opening += SPARSE + claims * (34 + SPARSE);
    } else {
      const sid = 32 + 32 * Math.min(prior, 256);
      const claim = 32 + 32 * Math.min(prior + 2, 256);
      opening += sid + claims * (34 + claim);
    }
  }
  const shape = runShape(spans, from, end, evidenceBytes, from === 0 ? 0 : receiptBytes, opening);
  return shape === null ? null : quoteRange(shape, from === 0 ? 0 : 1, calibration, limits);
}

/** Price each remaining scheduled run at the same bounds used at admission. */
export function quoteScheduledRecoveryRuns(held: Uint8Array, cuts: readonly number[], confirmedCuts: number,
  calibration: RecoveryCalibration, limits: RecoveryLimits, legacyIssuer = false, receiptBytes = RECEIPT_BYTES, native = !legacyIssuer, signed = false): RecoveryQuote[] {
  const { operations, quoted } = prospectiveRunQuotes(Uint8Array.from(held), calibration, limits, legacyIssuer, undefined, receiptBytes, [], native, signed);
  const quotes: RecoveryQuote[] = [];
  let from = 0;
  for (const [index, count] of cuts.entries()) {
    const end = from + count;
    if (!Number.isSafeInteger(count) || count < 1 || count > 16 || end > operations) {
      fail('CapacityPreflight', 'invalid portable run cut');
    }
    if (index >= confirmedCuts) {
      const quote = quoted(from, end);
      if (!quote) fail('CapacityPreflight', 'portable run cut is outside the release limits');
      quotes.push(quote);
    }
    from = end;
  }
  if (from !== operations) fail('CapacityPreflight', 'portable run cuts do not cover the lineage');
  return quotes;
}

export function checkRemainingRecoveryRuns(held: Uint8Array, cuts: readonly number[], confirmedCuts: number,
  calibration: RecoveryCalibration, limits: RecoveryLimits, legacyIssuer = false, receiptBytes = RECEIPT_BYTES, native = !legacyIssuer, signed = false): bigint {
  return quoteScheduledRecoveryRuns(held, cuts, confirmedCuts, calibration, limits, legacyIssuer, receiptBytes, native, signed).reduce((fee, quote) => fee + quote.fee, 0n);
}

/** Reprice the saved fallback, including every possible settlement suffix, at the live signing limits. */
export function quoteScheduledRecoveryFee(held: Uint8Array, K: bigint,
  schedule: { cuts: readonly number[]; completedRuns: number; batch: number; advances: bigint; receiptBytes?: number; signed?: boolean },
  calibration: RecoveryCalibration, limits: RecoveryLimits, legacyIssuer = true, native = !legacyIssuer): bigint {
  const { cuts, completedRuns, batch, advances, receiptBytes = RECEIPT_BYTES, signed } = schedule;
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 1024 || advances < 0n || !validRecoveryLimits(limits)) {
    fail('CapacityPreflight', 'invalid admitted recovery schedule');
  }
  const runs = checkRemainingRecoveryRuns(held, cuts, completedRuns, calibration, limits, legacyIssuer, receiptBytes, native, signed);
  const width = gapProofLen(K);
  const settle = quoteSettlementSuffixes(batch, width, calibration, limits, receiptBytes);
  if (!settle) fail('CapacityPreflight', 'admitted settlement suffix is outside the release limits');
  if (advances === 0n) return runs + settle.fee;
  const advance = quoteRecoveryGapBatch(K, batch, calibration, limits, receiptBytes)?.advance;
  if (!advance) fail('CapacityPreflight', 'admitted gap batch is outside the release limits');
  return runs + advances * advance.fee + settle.fee;
}
export function scheduleRecoveryRuns(operations: number, quote: (from: number, end: number) => RecoveryQuote | null): RecoveryQuote[] {
  const run: RecoveryQuote[] = [];
  // Check even operations that normally share a cut with their neighbours.
  for (let i = 0; i < operations; i++) {
    if (quote(i, i + 1) === null) fail('CapacityPreflight', 'indivisible run operation');
  }
  for (let from = 0; from < operations;) {
    let end = Math.min(from + 16, operations);
    let priced: RecoveryQuote | null;
    while ((priced = quote(from, end)) === null) end--;
    run.push(priced);
    from = end;
  }
  return run;
}

/** Complete B1 schedule. A constrained cut can change page alignment at its successor. */
export function quoteB1Recovery(evidence: Uint8Array, token: ReturnType<typeof decodeToken>, K: bigint, batch: number,
  calibration: RecoveryCalibration, limits: RecoveryLimits, erc20: boolean, maxRunCalls: number, issuerBatches = false) {
  if (!validRecoveryLimits(limits) || K !== 64n || (erc20 && (batch < 3 || batch > MAX_ISSUER_ADVANCE_BATCH))) {
    fail('CapacityPreflight', 'unsupported recovery class');
  }
  const { operations, quoted, checkWidest } = prospectiveRunQuotes(evidence, calibration, limits, erc20 && !issuerBatches, token, B1_RECEIPT_BYTES, [], !erc20);
  const run = quoteB1RunSchedule(operations, quoted, erc20, maxRunCalls, issuerBatches);
  checkWidest();
  const gaps = quoteRecoveryGapBatch(K, batch, calibration, limits, B1_RECEIPT_BYTES);
  if (!gaps) fail('CapacityPreflight', 'unqualified full or short Advance or settlement suffix');
  return { run, ...gaps };
}

export function quoteB1RunSchedule(operations: number, quoted: (from: number, end: number) => RecoveryQuote | null,
  erc20: boolean, maxRunCalls: number, issuerBatches = false) {
  const best = new Array<{ calls: number; quote: RecoveryQuote } | undefined>(operations);
  const singleFees = new Array<bigint>(operations + 1);
  singleFees[operations] = 0n;
  for (let from = operations - 1; from >= 0; from--) {
    const single = quoted(from, from + 1);
    if (!single) fail('CapacityPreflight', 'indivisible Run operation');
    singleFees[from] = single.fee + singleFees[from + 1];
    const last = Math.min(operations, from + (erc20 && !issuerBatches ? 1 : MAX_RUN_OPERATIONS));
    for (let end = last; end > from; end--) {
      const successor = end === operations ? 0 : best[end]?.calls;
      if (successor === undefined || (best[from] && best[from]!.calls <= successor + 1)) continue;
      const quote = end === from + 1 ? single : quoted(from, end);
      // An issuer batch must save calls without raising the previous single-Run reserve.
      if (erc20 && quote && quote.fee > singleFees[from] - singleFees[end]) continue;
      if (quote) best[from] = { calls: successor + 1, quote };
    }
  }
  if (!best[0] || best[0].calls > maxRunCalls) fail('CapacityPreflight', 'no complete Run schedule within the release limit');
  const run: RecoveryQuote[] = [];
  for (let cursor = 0; cursor < operations;) {
    const cut = best[cursor]!.quote;
    run.push(cut);
    cursor += cut.shape.operations;
  }
  return run;
}

/** Price the hypothetical terminal pair at its decoder cap, including its prefix, page alignment and worst later witnesses. */
export async function preflightRecovery(gamma: Uint8Array, held: Uint8Array, trust: TrustInput, params: Params,
  deployment: RecoveryDeployment, calibration: RecoveryCalibration, limits: RecoveryLimits, backlog: RecoveryBacklog, startingSeal?: Uint8Array,
  bounds?: Erc20SigningBounds, beforeBurn = false,
): Promise<{ run: RecoveryQuote[]; advance: { quote: RecoveryQuote; calls: bigint }; settle: RecoveryQuote; settlementMaxGaps: number; totalFee: bigint; priorAttempts: bigint }> {
  limits = { ...limits };
  if (!validRecoveryLimits(limits)) fail('CapacityPreflight', 'invalid recovery payer limits');
  backlog = { ...backlog };
  checkBacklogMeasurements(backlog);
  const config = Uint8Array.from(gamma);
  const cfg = decodeConfig(config, params);
  checkRecoveryCalibration(cfg, deployment, calibration, limits.chainId);
  const evidence = Uint8Array.from(held);
  const token = decodeToken(evidence);
  const domain = domainOf(config);
  await verifyHeld(cfg, domain, trust, token);
  const seal = startingSeal === undefined ? null : await verifySealReceipt(cfg, domain, trust, startingSeal);
  if (burnIndex(cfg, domain, seal).a !== backlog.signedStart) fail('CapacityPreflight', 'unauthenticated signed start');
  const { operations, quoted, checkWidest } = prospectiveRunQuotes(evidence, calibration, limits, cfg.erc20 !== undefined, token);
  const run = scheduleRecoveryRuns(operations, quoted);
  if (beforeBurn) checkWidest();
  const need = recoveryGapNeed(backlog);
  const width = gapProofLen(cfg.K);
  const gap = (count: number) => quoteRange(gapShape('advanceGaps', count, width), 1, calibration, limits);
  if (gap(1) === null) fail('CapacityPreflight', 'indivisible gap operation');
  let q = Math.min(1024, Number(need));
  let advance: RecoveryQuote | null = null;
  for (; q > 0; q--) {
    advance = gap(q);
    if (advance !== null) break;
  }
  if (advance === null) fail('CapacityPreflight', 'insufficient certified catch-up rate');
  const calls = recoveryCatchUpCalls(q, backlog);
  // Once fewer than q gaps remain, settle against the latest proved endpoint. Price
  // every possible terminal suffix: the release need not price it monotonically.
  const settle = quoteSettlementSuffixes(q, width, calibration, limits);
  if (settle === null) fail('CapacityPreflight', 'unqualified settlement suffix');
  const recoveryFee = run.reduce((sum, call) => sum + call.fee, 0n) + advance.fee * calls + settle.fee;
  const { totalFee, priorAttempts } = cfg.erc20 ? erc20SigningReserve(recoveryFee, run.length, calls, backlog, limits, bounds)
    : { totalFee: recoveryFee, priorAttempts: 0n };
  if (totalFee > limits.feeBudget || totalFee > limits.balance) fail('CapacityPreflight', 'insufficient recovery fee budget');
  return { run, advance: { quote: advance, calls }, settle, settlementMaxGaps: q - 1, totalFee, priorAttempts };
}

export interface OrdinaryCalibrationRange {
  maxEvidenceBytes: number; maxOperations: number; maxGaps: bigint; execution: bigint;
  maxGas?: bigint; maxSignedBytes?: number;
}

export function quoteOrdinaryExecution(shape: RedeemShape, ranges: readonly OrdinaryCalibrationRange[], reserve: bigint,
  limits?: RecoveryLimits): bigint | null {
  const operations = shape.lineage.reduce((sum, level) => sum + 1 + level.transfers.length, shape.pendingTransactions);
  const history = shape.proofs === 0n ? 0 : 32 + Number(shape.proofs) * gapProofLen(shape.K);
  const n = redeemCalldataLength(shape.evidenceBytes, history);
  let best: bigint | null = null;
  for (const range of ranges) {
    if (shape.evidenceBytes > range.maxEvidenceBytes || operations > range.maxOperations || shape.proofs > range.maxGaps || range.execution <= 0n) continue;
    const gas = 21_000n + 16n * BigInt(n) + (6n * range.execution + 4n) / 5n + (reserve > SEAL_RESERVE ? reserve : SEAL_RESERVE);
    if (limits) {
      const quote = quoteErc20Call(n, gas, limits);
      if (!quote || range.maxGas === undefined || gas > range.maxGas || range.maxSignedBytes === undefined || quote.signedBytes > range.maxSignedBytes) continue;
    }
    if (best === null || gas < best) best = gas;
  }
  return best;
}
