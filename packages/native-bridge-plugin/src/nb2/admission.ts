/** B1 release admission. These are policy bounds, outside the NB2 wire protocol. */
import { sha256 } from '@noble/hashes/sha2.js';
import { fromHex, toHex } from '../bytes.js';
import { replacementBid, type TxRequest } from './evm.js';
import { fail, Nb2Error } from './errors.js';
import { array, ascii, scanNative, tagContent } from './cbor.js';
import { HU } from './crypto.js';
import type { ReturnRecord } from './journal.js';
import { MAX_SEGMENT } from './config.js';
import { decodeReceiptBacking, encodeDepositProof, type DepositProof } from './deposit.js';
import { decodeToken, type Token } from './token.js';
import { B1_RECEIPT_BYTES, recoveryCatchUpCalls, type RecoveryQuote, type RecoveryLimits } from './recovery-cost.js';

export { B1_RECEIPT_BYTES } from './recovery-cost.js';
export const B1_ROOT_REASON_BYTES = 26_571;
export const IDLE_SETTLEMENT_WINDOW_VERSION = 1;
export const MAX_BASE_FEE = 1n << 62n;
export const RETURN_MARKET_FEES = 'Your return competes with other EVM transactions at market fees. Higher fees can delay payout.';
const D2_ORDINARY_CAPACITY = 60_000_000;

/** The private journal commitment is shared with the Rust SDK. */
export function b1BurnMask(record: ReturnRecord): Uint8Array {
  const context = { returnId: record.returnId, domain: record.domain, recipient: record.recipient, a: record.a,
    anchor: record.startHead, recovery: record.recovery };
  if (typeof record.b1Opening !== 'string' || !/^0x[0-9a-f]{64}$/.test(record.b1Opening)) {
    fail('CapacityPreflight', 'missing or malformed B1 burn opening');
  }
  return HU(ascii('NB2 private B1 admission commitment v1'), fromHex(record.b1Opening.slice(2))!,
    fromHex(b1CalibrationDigest(context).slice(2))!);
}

export const HOLDER_COMMITMENT_SPECIFICATION = Object.freeze({
  'docs/design/nb2-continuation-v1.1.md': '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b',
  'docs/design/nb2-continuation-v1.1-holder-commitment.md': '67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504',
});

export function hasHolderCommitmentBinding(specification: unknown): boolean {
  if (!specification || typeof specification !== 'object') return false;
  const declared = new Map(Object.entries(specification));
  return declared.size === 2 && Object.entries(HOLDER_COMMITMENT_SPECIFICATION).every(([path, hash]) => declared.get(path) === hash);
}

export interface AdmissionBinding {
  genesis: string;
  gammaSha256: string;
  vaultRuntime: string;
  sealSpacingBlocks?: number;
  verifierRuntime: string;
  recoveryRuntime: string;
  recoveryPins: string;
  profileSha256: string;
  specification: Readonly<Record<string, string>>;
  calibrationSha256: string;
  admissionBoundsSha256?: string;
  blockRateSha256?: string;
  blockPolicySha256: string;
  receiptRule: string;
  emitterDigest: string;
  token: string | null;
  tokenRuntime: string | null;
  walletRevision: string;
  receiptCodec: 'cancun-protected-4083';
  authorityCodec: 'b1-16-128-65-256-32';
  ingress: { gas: number; calldataBytes: number; signedBytes: number; peerSignedBytes: number; frameBytes: number };
}

/** Canonical JSON digest also used by the release publisher on the wire fields. */
export function b1CalibrationDigest(value: unknown): string {
  const canonical = (v: unknown): unknown => {
    if (typeof v === 'bigint') return v.toString();
    if (Array.isArray(v)) return v.map(canonical);
    if (v !== null && typeof v === 'object') {
      const object = v as Record<string, unknown>;
      return Object.fromEntries(Object.keys(object).filter((k) => object[k] !== undefined).sort().map((k) => [k, canonical(object[k])]));
    }
    return v;
  };
  return '0x' + toHex(sha256(new TextEncoder().encode(JSON.stringify(canonical(value)))));
}

export interface B1Bid { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

/** An explicit payer authorization for the remaining work of one existing return. */
export interface B1PayerRenewal {
  returnId: string;
  /** Required on a journal that lacks the return's earlier attempts. `feeBudget` then bounds every attempt in this journal. */
  restored?: RestoredConsent;
  maxReplacementsPerNonce: number;
}

/** The payer accepts `earlierFees` outside the named journal, in addition to the new fee budget. */
export interface RestoredConsent {
  journal: string;
  /** Worst-case wei that attempts missing from this journal can still cost, or could already have cost. */
  earlierFees: bigint | 'unknown';
}

type B1PayerLimits = Omit<RecoveryLimits, 'chainId' | 'worstCaseEnvelope' | 'balance'>;

/** Use the burn's fee rule for ordinary and recovery packets, including renewed authorizations. */
export function b1PayoutBid(plan: NonNullable<ReturnRecord['recovery']>, renewal?: B1PayerRenewal, renewedCaps?: B1Bid) {
  const admission = plan.admission!;
  if (renewal?.freshTerms) {
    const { ceiling, first, maxFee, replacementLimit } = freshB1Fees(renewal);
    const maxFeePerGas = renewedCaps && renewedCaps.maxFeePerGas < maxFee ? renewedCaps.maxFeePerGas : maxFee;
    const maxPriorityFeePerGas = renewedCaps && renewedCaps.maxPriorityFeePerGas < maxFeePerGas
      ? renewedCaps.maxPriorityFeePerGas : maxFeePerGas;
    return { ceiling, first, replacementLimit, caps: { maxFeePerGas, maxPriorityFeePerGas } };
  }
  if (renewal && (typeof renewal.firstTip !== 'bigint' || renewal.firstTip < 0n ||
      renewal.inclusionTipWei !== undefined || renewal.replacementFeeCapWei !== undefined)) {
    fail('CapacityPreflight', 'invalid renewed B1 payer authorization');
  }
  const original = { maxFeePerGas: BigInt(admission.firstFee), maxPriorityFeePerGas: BigInt(admission.firstTip) };
  const originalCaps = { maxFeePerGas: BigInt(plan.envelope!.maxFeePerGas), maxPriorityFeePerGas: BigInt(plan.envelope!.maxPriorityFeePerGas) };
  const ceiling = renewal?.baseFeeCeilingWei ?? original.maxFeePerGas - original.maxPriorityFeePerGas;
  const tip = renewal?.firstTip ?? original.maxPriorityFeePerGas;
  const caps = {
    maxFeePerGas: renewedCaps && renewedCaps.maxFeePerGas < originalCaps.maxFeePerGas ? renewedCaps.maxFeePerGas : originalCaps.maxFeePerGas,
    maxPriorityFeePerGas: renewedCaps && renewedCaps.maxPriorityFeePerGas < originalCaps.maxPriorityFeePerGas
      ? renewedCaps.maxPriorityFeePerGas : originalCaps.maxPriorityFeePerGas,
  };
  return { ceiling, first: { maxFeePerGas: ceiling + tip, maxPriorityFeePerGas: tip },
    caps, replacementLimit: renewal?.maxReplacementsPerNonce ?? admission.maxReplacementsPerNonce };
}

/** The shared TS and Rust authorization encoding in the private payout journal. */
export function b1PayerRenewalId(renewal: B1PayerRenewal, caps: B1PayerLimits): string {
  return b1CalibrationDigest({
    returnId: renewal.returnId, expiresMs: String(renewal.expiresMs), throughBlock: String(renewal.throughBlock),
    firstTip: renewal.firstTip?.toString(), checkpointNonce: renewal.checkpointNonce?.toString(),
    inclusionTipWei: renewal.inclusionTipWei?.toString(), replacementFeeCapWei: renewal.replacementFeeCapWei?.toString(),
    drain: renewal.drain && { nonce: String(renewal.drain.nonce), txHash: renewal.drain.txHash },
    restored: renewal.restored && { journal: renewal.restored.journal, earlierFees: String(renewal.restored.earlierFees) },
    maxReplacementsPerNonce: renewal.maxReplacementsPerNonce, maxNonce: String(caps.maxNonce),
    maxFeePerGas: String(caps.maxFeePerGas), maxPriorityFeePerGas: String(caps.maxPriorityFeePerGas),
    feeBudget: String(caps.feeBudget), maxTransactionFee: String(caps.maxTransactionFee ?? ''),
  });
}

export function checkB1RenewedPayout(request: TxRequest, signedBytes: number, caps: B1PayerLimits | undefined): asserts caps is B1PayerLimits {
  const fee = request.gas * request.maxFeePerGas;
  if (!caps || signedBytes > caps.signedBytes || request.nonce > caps.maxNonce || request.gas > caps.gas ||
      request.data.length > caps.calldataBytes || request.maxFeePerGas > caps.maxFeePerGas ||
      request.maxPriorityFeePerGas > caps.maxPriorityFeePerGas || fee > caps.feeBudget ||
      (caps.maxTransactionFee !== undefined && fee > caps.maxTransactionFee)) {
    fail('CapacityPreflight', 'payout packet exceeds the renewed B1 payer limits');
  }
}

export interface AdmissionPrice {
  totalFee: bigint;
  /** Show the market terms alongside the priced limits before owner signing. */
  marketFeeDisclosure: string;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  calls: bigint;
  blocks: number;
  durationMs: bigint;
  holderWindowMs: number;
  timeDeadlineMs: number;
  sealDeadline: bigint;
  /** Height deadlines if settlement starts at the quoted endpoint. */
  finalSettlement?: { inclusionBlock: bigint; paidBlock: bigint };
}

export interface B1PayoutSchedule {
  calls: bigint;
  durationMs: bigint;
  fee: bigint;
  /** Qualified time for the calls between a known failed settlement and the paying call. */
  drainBeforeFinalMs?: bigint;
}

export function boundedInt(x: unknown, min: number, max = Number.MAX_SAFE_INTEGER): x is number {
  return typeof x === 'number' && Number.isSafeInteger(x) && x >= min && x <= max;
}

const digest = (x: unknown): boolean => typeof x === 'string' && /^(0x)?[0-9a-f]{64}$/.test(x) && !/^(0x)?0+$/.test(x);

const ceilDiv = (a: bigint, b: bigint): bigint => (a + b - 1n) / b;

export function decodeB1Held(source: Uint8Array): Token {
  try { return decodeToken(source); }
  catch (error) {
    if (error instanceof Nb2Error && error.rule === 'InputTooLarge') fail('CapacityPreflight', 'indivisible held proof exceeds its decoder cap');
    throw error;
  }
}

export function checkB1Lineage(token: Token, erc20: boolean): number {
  const levels = [...token.ancestors, token];
  const splits = levels.length - 1;
  const recorded = levels.reduce((n, level) => n + level.transfers.length, 0);
  const transfers = recorded - splits; // each ancestor ends in its split transition
  const operations = transfers + 2 * splits + 2;
  if (transfers < 0 || (erc20 ? operations > 32 : transfers > 600 || splits > 20 || operations > 604)) {
    fail('CapacityPreflight', 'lineage exceeds the asset class');
  }
  const reason = levels[0].mint.justification;
  if (!reason || reason.length > B1_ROOT_REASON_BYTES) fail('CapacityPreflight', 'root receipt reason exceeds the qualified class');
  checkB1Receipt(decodeReceiptBacking(reason).proof);
  for (const level of levels) {
    for (const proof of [level.mintProof, ...level.proofs]) checkAuthorityWidth(proof.uc);
  }
  return operations;
}

function checkAuthorityWidth(raw: Uint8Array): void {
  const uc = array(tagContent(scanNative(raw), 39001n), 7);
  const shard = array(tagContent(uc[4], 39003n), 3);
  const tree = array(tagContent(uc[5], 39004n), 3);
  const seal = array(tagContent(uc[6], 39005n), 8);
  if (raw.length > 24_576 || shard[2].kids.length > 256 || tree[2].kids.length > 32 || seal[7].kids.length > 32) {
    fail('CapacityPreflight', 'certificate path or quorum exceeds the qualified class');
  }
  for (let i = 0; i < seal[7].kids.length; i += 2) {
    if (seal[7].kids[i].arg > 128n || seal[7].kids[i + 1].arg !== 65n) fail('CapacityPreflight', 'certificate signer width exceeds the qualified class');
  }
}

export function checkB1Receipt(proof: DepositProof): void {
  if (encodeDepositProof(proof).length > B1_RECEIPT_BYTES || proof.header.length > 637 || proof.uc.length > 16_384 ||
    proof.nodes.length < 1 || proof.nodes.length > 11 || proof.nodes.at(-1)!.length > 4096 || proof.nodes.slice(0, -1).some((n) => n.length > 532)) {
    fail('CapacityPreflight', 'receipt proof exceeds the qualified class');
  }
  checkAuthorityWidth(proof.uc);
}

/** Price the signed anchor through observable certified payment. */
export function forwardReserve(a: bigint, c: bigint, runCalls: number, fee: NonNullable<FeeEnvelope['bounds']>, peak: B1PeakBounds) {
  if (a < 0n || c < a || c > MAX_SEGMENT || !boundedInt(runCalls, 0, peak.maxRunCalls)) fail('CapacityPreflight', 'unqualified head or Run schedule');
  const W = BigInt(peak.holderWindowMs);
  const P = BigInt(peak.restoreMs) + BigInt(peak.burnMs) + BigInt(peak.importMs) + BigInt(peak.ordinaryMs) * BigInt(fee.ordinaryAttempts)
    + BigInt(runCalls) * BigInt(peak.runMs);
  const tau = BigInt(peak.advanceMs);
  const { final, finalArrivals } = finalSettlementReserve(peak);
  const b = arrivals(peak.arrivals, tau);
  const progressArrivals = arrivals(peak.arrivals, P);
  const advances = recoveryCatchUpCalls(peak.advanceBatch, {
    signedStart: a, observed: c, duringProgress: progressArrivals, holderWindowMs: W,
    holderWindowSeals: arrivals(peak.arrivals, W), progressWindowMs: P, receiptP99Ms: tau, advancePeakSeals: b,
    finalInclusionMs: final, finalPeakSeals: finalArrivals, qualifiedForMs: BigInt(Math.min(fee.maxTimeMs, peak.serviceHorizonMs)),
  });
  const durationMs = W + P + advances * tau + final;
  const calls = BigInt(runCalls) + advances + 1n + BigInt(fee.ordinaryAttempts);
  const blocks = arrivals(fee.maxBlocksInWindow, durationMs);
  if (calls > BigInt(fee.maxCalls) || blocks < calls || blocks > BigInt(fee.maxBlocks)) {
    fail('CapacityPreflight', 'recovery exceeds segment, call, time or block horizon');
  }
  return { advances, durationMs, calls, final, finalArrivals, blocks: Number(blocks), progressEnd: c + 64n + progressArrivals };
}

/** Per-nonce bids already contain the maximum exposure of any same-nonce replacement. */
export function wholePathPrice(run: readonly RecoveryQuote[], advance: RecoveryQuote, settle: RecoveryQuote, ordinaryFee: bigint,
  reserve: ReturnType<typeof forwardReserve>, fee: NonNullable<FeeEnvelope['bounds']>, limits: RecoveryLimits,
  nonce: bigint): bigint {
  const continuation = run.reduce((sum, quote) => sum + quote.fee, 0n) + reserve.advances * advance.fee + settle.fee;
  const route = fee.assetClass === 'erc20-exact' && ordinaryFee > continuation ? ordinaryFee : continuation;
  const total = route + BigInt(fee.ordinaryAttempts) * ordinaryFee;
  if (nonce < 0n || nonce + reserve.calls - 1n > limits.maxNonce || total > limits.feeBudget || total > limits.balance) {
    fail('CapacityPreflight', 'insufficient payer balance, fee authorization or usable nonces');
  }
  return total;
}
