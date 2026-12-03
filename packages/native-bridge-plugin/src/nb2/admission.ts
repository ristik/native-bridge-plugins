/** B1 release admission. These are policy bounds, outside the NB2 wire protocol. */
import { sha256 } from '@noble/hashes/sha2.js';
import { fromHex, toHex } from '../bytes.js';
import { replacementBid, type TxRequest } from './evm.js';
import { fail, Nb2Error } from './errors.js';
import { array, ascii, scanNative, tagContent } from './cbor.js';
import { HE, HU } from './crypto.js';
import type { ReturnRecord } from './journal.js';
import { MAX_SEGMENT } from './config.js';
import { decodeReceiptBacking, encodeDepositProof, type DepositProof } from './deposit.js';
import { decodeToken, type Token } from './token.js';
import { B1_RECEIPT_BYTES, recoveryCatchUpCalls, type RecoveryQuote, type RecoveryLimits } from './recovery-cost.js';

export { B1_RECEIPT_BYTES } from './recovery-cost.js';
export const B1_ROOT_REASON_BYTES = 26_571;
export const IDLE_SETTLEMENT_WINDOW_VERSION = 1;
export const PACED_NATIVE_TEST = 'paced-native-test-v1';
export const PACED_NATIVE_TEST_DISCLOSURE = 'Test value only. Higher fees can delay payout. You may need to add test UCT or wait.';
export const MAX_BASE_FEE = 1n << 62n;
export const RETURN_MARKET_FEES = 'Your return competes with other EVM transactions at market fees. Higher fees can delay payout.';
const D2_BASE_FEE_CEILING = 2_000_000n;
const D2_DENOMINATOR = 8;
const D2_ORDINARY_CAPACITY = 60_000_000;

/** The private journal commitment is shared with the Rust SDK. */
export function b1BurnMask(record: ReturnRecord): Uint8Array {
  const context = { returnId: record.returnId, domain: record.domain, recipient: record.recipient, a: record.a,
    anchor: record.startHead, recovery: record.recovery,
    ...(record.recovery?.admission?.mode === PACED_NATIVE_TEST && { payer: record.payer ?? record.recipient }) };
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

export interface FeeEnvelope {
  schema: 'unicity-nb2-fee-v1';
  qualification: 'unqualified' | 'qualified';
  binding: AdmissionBinding;
  bounds: null | {
    /** Digest of pinned successful execution/forwarding bounds and token behavior evidence. */
    evidenceSha256: string;
    baseFeeRule: 'd2-protocol-maximum' | 'd2-deployment-bound';
    baseFeeCeilingWei: string;
    inclusionTipWei: string;
    replacementFeeCapWei: string;
    maxReplacementsPerNonce: number;
    maxCalls: number;
    maxBlocks: number;
    maxTimeMs: number;
    /** Bound from the certified head used for pricing through last inclusion, including certification lag. */
    maxBlocksInWindow: { burst: number; periodMs: number; perPeriod: number };
    ordinaryAttempts: number;
    /** The token and recipient policies are qualified through inclusion, including logs and exact ERC20 balance deltas. */
    assetClass: 'native-eoa' | 'erc20-exact';
    erc20Reference?: Erc20FeeReference;
  };
}

export interface Erc20FeeReference {
  block: number;
  blockHash: string;
  baseFeeWei: string;
  throughBlock: number;
  ordinaryGasCapacity: number;
  liveFeeWei: string;
  liveTipWei: string;
  /** Child block ranges, starting after block. Gas caps apply to each child's parent. */
  d2?: { throughBlock: number; maxOrdinaryGas: number; floorWei: string; denominator: number }[];
}

/** Price the first packet and the highest authorized replacement using the same rule as the signer. */
export function quoteB1BidCeiling(ceiling: bigint, tip: bigint, replacements: number, live?: B1Bid) {
  const uint256 = (1n << 256n) - 1n;
  const caps = { maxFeePerGas: uint256, maxPriorityFeePerGas: uint256 };
  const first = { maxFeePerGas: ceiling + tip, maxPriorityFeePerGas: tip };
  const market = { baseFee: ceiling, priority: tip };
  const previous = live ? [{
    maxFeePerGas: live.maxFeePerGas > first.maxFeePerGas ? live.maxFeePerGas : first.maxFeePerGas,
    maxPriorityFeePerGas: live.maxPriorityFeePerGas > first.maxPriorityFeePerGas ? live.maxPriorityFeePerGas : first.maxPriorityFeePerGas,
  }] : [];
  let maximum = b1RecoveryBid(first, caps, replacements, market, previous);
  while (previous.length < replacements) {
    previous.push(maximum);
    maximum = b1RecoveryBid(first, caps, replacements, market, previous);
  }
  return { first, maximum };
}

export function b1BaseFeeCeiling(fee: NonNullable<FeeEnvelope['bounds']>): bigint {
  const ceiling = boundedWei(fee.baseFeeCeilingWei, 1n);
  if (ceiling <= MAX_BASE_FEE && (fee.baseFeeRule === 'd2-deployment-bound' ||
      (fee.baseFeeRule === 'd2-protocol-maximum' && ceiling === MAX_BASE_FEE))) return ceiling;
  return fail('CapacityPreflight', 'invalid D2 base fee ceiling');
}

/** Authenticate the exact generation profile bytes named by the approved release binding. */
export function checkD2GenerationProfile(fee: NonNullable<FeeEnvelope['bounds']>, binding: AdmissionBinding, profile?: Uint8Array): void {
  if (fee.baseFeeRule !== 'd2-deployment-bound') return;
  if (!profile || binding.blockPolicySha256 !== '0x' + toHex(sha256(profile))) {
    fail('CapacityPreflight', 'missing or mismatched B1 generation profile');
  }
  let generation: { ordinaryCapacity?: unknown; maxGas?: unknown; systemGas?: unknown; forcedGas?: unknown } | null;
  try { generation = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(profile)); }
  catch { fail('CapacityPreflight', 'invalid B1 generation profile'); }
  if (generation?.ordinaryCapacity !== D2_ORDINARY_CAPACITY ||
    !boundedInt(generation.maxGas, 1) || !boundedInt(generation.systemGas, 1, generation.maxGas) ||
    !boundedInt(generation.forcedGas, 0, generation.maxGas - generation.systemGas) ||
    generation.maxGas - generation.systemGas - generation.forcedGas !== generation.ordinaryCapacity ||
    fee.erc20Reference?.ordinaryGasCapacity !== generation.ordinaryCapacity) {
    fail('CapacityPreflight', 'D2 ordinary gas capacity differs from the required generation capacity');
  }
}

/** Validate the release's pricing parent and the fee-policy bounds through last inclusion. */
export function qualifiedB1Fees(fee: NonNullable<FeeEnvelope['bounds']>, observed?: { number: bigint; baseFeePerGas: bigint }) {
  const ref = fee.erc20Reference;
  const deploymentBound = fee.baseFeeRule === 'd2-deployment-bound';
  const ceiling = b1BaseFeeCeiling(fee);
  if (!ref || !boundedInt(ref.block, 0) ||
    !boundedInt(ref.throughBlock, ref.block + (fee.assetClass === 'erc20-exact' ? 1579 : 1)) ||
    !/^0x[0-9a-f]{64}$/.test(ref.blockHash) || (deploymentBound && !digest(ref.blockHash)) ||
    !boundedInt(ref.ordinaryGasCapacity, fee.assetClass === 'erc20-exact' ? 24_000_000 : 2) || ref.ordinaryGasCapacity % 2 !== 0) {
    fail('CapacityPreflight', 'invalid qualified B1 fee reference or block horizon');
  }
  const base = boundedWei(ref.baseFeeWei, 1n);
  const tip = boundedWei(fee.inclusionTipWei, 1n);
  const liveFee = boundedWei(ref.liveFeeWei);
  const liveTip = boundedWei(ref.liveTipWei);
  if ((liveFee === 0n) !== (liveTip === 0n) || liveTip > liveFee || base > ceiling) {
    fail('CapacityPreflight', 'ERC20 fee ceiling cannot cover the full block horizon and replacements');
  }
  if (deploymentBound) {
    if (ceiling > D2_BASE_FEE_CEILING) fail('CapacityPreflight', 'D2 base fee ceiling exceeds 2000000 wei');
    if (ref.ordinaryGasCapacity !== D2_ORDINARY_CAPACITY) fail('CapacityPreflight', 'D2 ordinary gas capacity must be 60000000');
    if (!Array.isArray(ref.d2) || ref.d2.length === 0 || ref.throughBlock - ref.block > 100_000) {
      fail('CapacityPreflight', 'missing D2 gas and fee policy for the full horizon');
    }
    let at = ref.block;
    let bound = base;
    if (observed && (observed.number < BigInt(at) || observed.number > BigInt(ref.throughBlock) ||
        (observed.number === BigInt(at) && observed.baseFeePerGas > bound))) {
      fail('CapacityPreflight', 'certified parent is outside the D2 projection');
    }
    const target = BigInt(ref.ordinaryGasCapacity / 2);
    for (const range of ref.d2) {
      if (!range || !boundedInt(range.throughBlock, at + 1, ref.throughBlock) ||
        !boundedInt(range.maxOrdinaryGas, 0, ref.ordinaryGasCapacity)) {
        fail('CapacityPreflight', 'invalid D2 fee policy range');
      }
      if (range.denominator !== D2_DENOMINATOR) fail('CapacityPreflight', 'D2 denominator must be 8');
      const floor = boundedWei(range.floorWei, 1n);
      if (floor > MAX_BASE_FEE) fail('CapacityPreflight', 'D2 floor exceeds the protocol maximum');
      const excess = BigInt(range.maxOrdinaryGas) - target;
      const denominator = target * BigInt(D2_DENOMINATOR);
      for (; at < range.throughBlock; at++) {
        if (excess > 0n) {
          const delta = bound * excess / denominator;
          bound += delta || 1n;
        }
        if (bound < floor) bound = floor;
        if (bound > MAX_BASE_FEE) bound = MAX_BASE_FEE;
        if (bound > ceiling) fail('CapacityPreflight', 'D2 fee policy exceeds the qualified ceiling');
        if (observed?.number === BigInt(at + 1) && observed.baseFeePerGas > bound) {
          fail('CapacityPreflight', 'certified parent exceeds the D2 projection');
        }
      }
    }
    if (at !== ref.throughBlock) fail('CapacityPreflight', 'D2 fee policy ends before the payout horizon');
  }
  const bids = quoteB1BidCeiling(ceiling, tip, fee.maxReplacementsPerNonce,
    liveFee === 0n ? undefined : { maxFeePerGas: liveFee, maxPriorityFeePerGas: liveTip });
  if (boundedWei(fee.replacementFeeCapWei) !== (fee.maxReplacementsPerNonce === 0 ? 0n : bids.maximum.maxFeePerGas)) {
    fail('CapacityPreflight', 'ERC20 replacement fee cap differs from the qualified bid');
  }
  return { ref, ceiling, tip, ...bids };
}

export function qualifiedErc20Fees(fee: NonNullable<FeeEnvelope['bounds']>) {
  if (fee.assetClass !== 'erc20-exact') fail('CapacityPreflight', 'invalid qualified ERC20 fee policy');
  return qualifiedB1Fees(fee);
}

export interface PeakWindowEnvelope {
  schema: 'unicity-nb2-peak-v1';
  qualification: 'unqualified' | 'qualified';
  binding: AdmissionBinding;
  bounds: null | {
    evidenceSha256: string;
    holderWindowMs: number;
    observationAgeMs: number;
    serviceHorizonMs: number;
    /** A(t) = burst + ceil(t / periodMs) * perPeriod for positive t. */
    arrivals: { burst: number; periodMs: number; perPeriod: number };
    restoreMs: number;
    burnMs: number;
    importMs: number;
    ordinaryMs: number;
    runMs: number;
    advanceMs: number;
    finalMs?: number;
    refreshMs: number;
    maxRunCalls: number;
    advanceBatch: number;
  };
  measurements?: unknown;
}

/** Published deployment policy authenticated by both admission envelope bindings. */
export interface BlockRate {
  sealSpacingBlocks: number;
  certifiedBlockInterval: { policy: string; minimumMs: number } | null;
  observationLagBlocks: number | null;
  observationFreshness: { tipSourcePolicySha256: string; maxTipLagBlocks: number; walletCheck: string; walletRevision: string } | null;
  finalSettlement: { inclusionBlocksAfterEligibility: number; paidBlocksAfterEligibility: number; maxCertifiedBlockIntervalMs: number } | null;
  sealArrivals: { burst: number; periodMs: number; perPeriod: number } | null;
}

type FinalSettlement = {
  sealSpacingBlocks: number;
  inclusionBlocksAfterEligibility: number;
  paidBlocksAfterEligibility: number;
  maxCertifiedBlockIntervalMs: number;
  tipSourcePolicySha256: string;
  tipMaxLagBlocks: number;
};

type B1PeakBounds = NonNullable<PeakWindowEnvelope['bounds']> & { finalSettlement?: FinalSettlement };

export interface B1Bid { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

export interface B1SettlementLimits {
  inclusionBlock: bigint;
  paidBlock: bigint;
  expiresMs: bigint;
}

export function b1SettlementFields(limits: B1SettlementLimits) {
  return { inclusionBlock: String(limits.inclusionBlock), paidBlock: String(limits.paidBlock), expiresMs: String(limits.expiresMs) };
}

/** An explicit payer authorization for the remaining work of one existing return. */
export interface B1PayerRenewal {
  returnId: string;
  expiresMs: bigint;
  throughBlock: bigint;
  /** The original inclusion tip for an in-window or legacy renewal. */
  firstTip?: bigint;
  /** Required for fresh terms. In-window renewals can inherit the authenticated ceiling. */
  baseFeeCeilingWei?: bigint;
  inclusionTipWei?: bigint;
  replacementFeeCapWei?: bigint;
  /** Explicit market terms after the deployment-bound authorization expires. */
  freshTerms?: true;
  /** Absolute settlement limits for a paced rescue, through observable certified Paid. */
  settlement?: B1SettlementLimits;
  /** The only transaction nonce authorized for a fresh settlement. */
  settlementNonce?: bigint;
  /** Authorize one checkpoint at this nonce, including bounded replacements of its packet. */
  checkpointNonce?: bigint;
  /** Authorize one proven-stale settlement anchored to a durable signed packet. */
  drain?: { nonce: bigint; txHash: string };
  maxReplacementsPerNonce: number;
}

type B1PayerLimits = Omit<RecoveryLimits, 'chainId' | 'worstCaseEnvelope' | 'balance'>;

function freshB1Fees(renewal: B1PayerRenewal) {
  const { baseFeeCeilingWei: ceiling, inclusionTipWei: tip, replacementFeeCapWei: replacement,
    maxReplacementsPerNonce: replacementLimit } = renewal;
  const uint256 = (1n << 256n) - 1n;
  if (typeof ceiling !== 'bigint' || ceiling < 1n || ceiling >= MAX_BASE_FEE ||
      typeof tip !== 'bigint' || tip < 1n || ceiling + tip > uint256 ||
      typeof replacement !== 'bigint' || replacement > uint256 ||
      !boundedInt(replacementLimit, 0, 64) ||
      (replacementLimit === 0 ? replacement !== 0n : replacement < ceiling + tip) ||
      (renewal.firstTip !== undefined && renewal.firstTip !== tip)) {
    fail('CapacityPreflight', 'fresh B1 terms require explicit market fee bounds');
  }
  const first = { maxFeePerGas: ceiling + tip, maxPriorityFeePerGas: tip };
  const maxFee = replacementLimit === 0 ? first.maxFeePerGas : replacement;
  return { ceiling, first, maxFee, replacementLimit };
}

/** Use the burn's fee rule for ordinary and recovery packets, including renewed authorizations. */
export function b1PayoutBid(plan: NonNullable<ReturnRecord['recovery']>, renewal?: B1PayerRenewal, renewedCaps?: B1Bid) {
  const admission = plan.admission!;
  if (renewal?.freshTerms) {
    if (admission.baseFeeRule !== 'd2-deployment-bound' && admission.mode !== PACED_NATIVE_TEST) {
      fail('CapacityPreflight', 'fresh market terms require a deployment-bound admission');
    }
    const { ceiling, first, maxFee, replacementLimit } = freshB1Fees(renewal);
    const maxFeePerGas = renewedCaps && renewedCaps.maxFeePerGas < maxFee ? renewedCaps.maxFeePerGas : maxFee;
    const maxPriorityFeePerGas = renewedCaps && renewedCaps.maxPriorityFeePerGas < maxFeePerGas
      ? renewedCaps.maxPriorityFeePerGas : maxFeePerGas;
    return { ceiling, first, replacementLimit, market: false, caps: { maxFeePerGas, maxPriorityFeePerGas } };
  }
  if (renewal && (typeof renewal.firstTip !== 'bigint' || renewal.firstTip < 0n ||
      renewal.inclusionTipWei !== undefined || renewal.replacementFeeCapWei !== undefined)) {
    fail('CapacityPreflight', 'invalid renewed B1 payer authorization');
  }
  const original = { maxFeePerGas: BigInt(admission.firstFee), maxPriorityFeePerGas: BigInt(admission.firstTip) };
  const originalCaps = { maxFeePerGas: BigInt(plan.envelope!.maxFeePerGas), maxPriorityFeePerGas: BigInt(plan.envelope!.maxPriorityFeePerGas) };
  const deployment = admission.baseFeeRule === 'd2-deployment-bound';
  const ceiling = renewal?.baseFeeCeilingWei ?? (deployment || !renewal ? original.maxFeePerGas - original.maxPriorityFeePerGas : MAX_BASE_FEE);
  const tip = renewal?.firstTip ?? original.maxPriorityFeePerGas;
  const caps = renewedCaps && !deployment ? renewedCaps : {
    maxFeePerGas: renewedCaps && renewedCaps.maxFeePerGas < originalCaps.maxFeePerGas ? renewedCaps.maxFeePerGas : originalCaps.maxFeePerGas,
    maxPriorityFeePerGas: renewedCaps && renewedCaps.maxPriorityFeePerGas < originalCaps.maxPriorityFeePerGas
      ? renewedCaps.maxPriorityFeePerGas : originalCaps.maxPriorityFeePerGas,
  };
  if (admission.mode === PACED_NATIVE_TEST && renewal) fail('CapacityPreflight', 'test admission uses the original payer limits');
  const effectiveCaps = admission.mode === PACED_NATIVE_TEST && renewedCaps ? {
    maxFeePerGas: renewedCaps.maxFeePerGas < originalCaps.maxFeePerGas ? renewedCaps.maxFeePerGas : originalCaps.maxFeePerGas,
    maxPriorityFeePerGas: renewedCaps.maxPriorityFeePerGas < originalCaps.maxPriorityFeePerGas ? renewedCaps.maxPriorityFeePerGas : originalCaps.maxPriorityFeePerGas,
  } : caps;
  return { ceiling, first: { maxFeePerGas: ceiling + tip, maxPriorityFeePerGas: tip }, market: admission.mode === PACED_NATIVE_TEST,
    caps: effectiveCaps, replacementLimit: renewal?.maxReplacementsPerNonce ?? admission.maxReplacementsPerNonce };
}

/** The shared TS and Rust authorization encoding in the private payout journal. */
function b1PayerRenewalFields(renewal: B1PayerRenewal, caps: B1PayerLimits) {
  return {
    returnId: renewal.returnId, expiresMs: String(renewal.expiresMs), throughBlock: String(renewal.throughBlock),
    firstTip: renewal.firstTip?.toString(), checkpointNonce: renewal.checkpointNonce?.toString(),
    inclusionTipWei: renewal.inclusionTipWei?.toString(), replacementFeeCapWei: renewal.replacementFeeCapWei?.toString(),
    drain: renewal.drain && { nonce: String(renewal.drain.nonce), txHash: renewal.drain.txHash },
    baseFeeCeilingWei: renewal.baseFeeCeilingWei?.toString(),
    freshTerms: renewal.freshTerms, settlement: renewal.settlement && b1SettlementFields(renewal.settlement),
    settlementNonce: renewal.settlementNonce?.toString(),
    maxReplacementsPerNonce: renewal.maxReplacementsPerNonce, maxNonce: String(caps.maxNonce),
    maxFeePerGas: String(caps.maxFeePerGas), maxPriorityFeePerGas: String(caps.maxPriorityFeePerGas),
    feeBudget: String(caps.feeBudget), maxTransactionFee: String(caps.maxTransactionFee ?? ''),
  };
}

export function b1PayerRenewalId(renewal: B1PayerRenewal, caps: B1PayerLimits): string {
  return b1CalibrationDigest(b1PayerRenewalFields(renewal, caps));
}

/** Read the original Rust array and the TS whole-return object with an empty checkpoint field. */
export function b1PayerRenewalIds(renewal: B1PayerRenewal, caps: B1PayerLimits): string[] {
  const fields = b1PayerRenewalFields(renewal, caps);
  const ids = [b1CalibrationDigest(fields)];
  if (renewal.checkpointNonce === undefined && !renewal.drain && renewal.baseFeeCeilingWei === undefined &&
      renewal.freshTerms === undefined && renewal.settlement === undefined && renewal.settlementNonce === undefined &&
      renewal.inclusionTipWei === undefined && renewal.replacementFeeCapWei === undefined) {
    ids.push(b1CalibrationDigest({ ...fields, checkpointNonce: '' }));
    const legacyRust = [fields.returnId, fields.expiresMs, fields.throughBlock, fields.firstTip, fields.maxFeePerGas,
      fields.maxPriorityFeePerGas, fields.maxNonce, fields.feeBudget, fields.maxReplacementsPerNonce];
    ids.push('0x' + toHex(HE(ascii(JSON.stringify(legacyRust)))));
  }
  return ids;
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

/** One policy for quoting a full horizon, signing and rechecking the exact packet. */
export function b1RecoveryBid(first: B1Bid, caps: B1Bid, replacementLimit: number,
  live: { baseFee: bigint; priority: bigint }, previous: readonly B1Bid[] = [], market = false): B1Bid {
  if (!boundedInt(replacementLimit, 0, 64) || previous.length > replacementLimit) fail('CapacityPreflight', 'replacement count exceeds the admitted limit');
  if (market) {
    const bid = 2n * live.baseFee + live.priority;
    first = { maxFeePerGas: bid < caps.maxFeePerGas ? bid : caps.maxFeePerGas, maxPriorityFeePerGas: live.priority };
  }
  let { maxFeePerGas, maxPriorityFeePerGas } = first;
  for (const prior of previous) {
    const fee = replacementBid(prior.maxFeePerGas);
    const tip = replacementBid(prior.maxPriorityFeePerGas);
    if (fee > maxFeePerGas) maxFeePerGas = fee;
    if (tip > maxPriorityFeePerGas) maxPriorityFeePerGas = tip;
  }
  if (live.baseFee > first.maxFeePerGas - first.maxPriorityFeePerGas ||
    maxFeePerGas > caps.maxFeePerGas || maxPriorityFeePerGas > caps.maxPriorityFeePerGas ||
    maxPriorityFeePerGas < live.priority || maxFeePerGas < live.baseFee + maxPriorityFeePerGas) {
    fail('CapacityPreflight', 'B1 bid is outside the authorized limits or cannot cover inclusion');
  }
  return { maxFeePerGas, maxPriorityFeePerGas };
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

export function boundedWei(x: unknown, min = 0n): bigint {
  if (typeof x !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(x)) fail('CapacityPreflight', 'missing or malformed fee bound');
  const value = BigInt(x);
  if (value < min || value >= 1n << 256n) fail('CapacityPreflight', 'fee bound is outside uint256');
  return value;
}

const digest = (x: unknown): boolean => typeof x === 'string' && /^(0x)?[0-9a-f]{64}$/.test(x) && !/^(0x)?0+$/.test(x);

export function requireB1Envelopes(fee: FeeEnvelope | undefined, peak: PeakWindowEnvelope | undefined, rate?: BlockRate) {
  if (fee?.schema !== 'unicity-nb2-fee-v1' || peak?.schema !== 'unicity-nb2-peak-v1' ||
    fee.qualification !== 'qualified' || peak.qualification !== 'qualified' || !fee.bounds || !peak.bounds) {
    fail('CapacityPreflight', 'the release has no qualified B1 fee and service bounds');
  }
  if (!hasHolderCommitmentBinding(fee.binding?.specification) || !hasHolderCommitmentBinding(peak.binding?.specification)) {
    fail('CapacityPreflight', 'the release does not bind the approved holder commitment and base v1.1 specification');
  }
  const f = fee.bounds;
  const p = peak.bounds;
  if (!digest(f.evidenceSha256) || !digest(p.evidenceSha256) ||
    !boundedInt(f.maxReplacementsPerNonce, 0, 64) ||
    !boundedInt(f.maxCalls, 1) || !boundedInt(f.maxBlocks, 1, 100_000) || !boundedInt(f.maxTimeMs, 1) ||
    !boundedInt(f.ordinaryAttempts, 0) || !boundedInt(p.holderWindowMs, 1) || !boundedInt(p.observationAgeMs, 1) || !boundedInt(p.serviceHorizonMs, 1) ||
    ![p.restoreMs, p.importMs, p.ordinaryMs, p.refreshMs].every((x) => boundedInt(x, 0)) ||
    ![p.burnMs, p.runMs, p.advanceMs].every((x) => boundedInt(x, 1)) ||
    (!rate?.sealSpacingBlocks && !boundedInt(p.finalMs, 1)) ||
    !boundedInt(p.maxRunCalls, 1) || !boundedInt(p.advanceBatch, 1, 1024)) {
    fail('CapacityPreflight', 'invalid B1 fee or service bounds');
  }
  b1BaseFeeCeiling(f);
  const boundsDigest = fee.binding.admissionBoundsSha256;
  if ((f.baseFeeRule === 'd2-deployment-bound' || boundsDigest !== undefined || peak.binding.admissionBoundsSha256 !== undefined) &&
    (f.baseFeeRule !== 'd2-deployment-bound' || boundsDigest !== b1CalibrationDigest({ fee: f, peak: p }) ||
      peak.binding.admissionBoundsSha256 !== boundsDigest)) {
    fail('CapacityPreflight', 'D2 deployment fee bounds differ from the release binding');
  }
  if (!rate?.sealSpacingBlocks && !fee.binding.blockRateSha256 && !peak.binding.blockRateSha256) {
    return { fee: f, peak: { ...p, finalSettlement: undefined } };
  }
  const finalSettlement = pacedSettlementPolicy(rate, fee.binding.walletRevision);
  if (f.baseFeeRule !== 'd2-deployment-bound' ||
      fee.binding.blockRateSha256 !== b1CalibrationDigest(rate) || peak.binding.blockRateSha256 !== fee.binding.blockRateSha256 ||
      !boundedInt(p.arrivals?.burst, 0) || !boundedInt(p.arrivals?.perPeriod, 1) || !boundedInt(p.arrivals?.periodMs, 1, rate!.sealArrivals!.periodMs) ||
      !boundedInt(f.maxBlocksInWindow?.burst, 1) || !boundedInt(f.maxBlocksInWindow?.periodMs, 1, rate!.certifiedBlockInterval!.minimumMs) ||
      !boundedInt(f.maxBlocksInWindow?.perPeriod, 1)) {
    fail('CapacityPreflight', 'invalid paced settlement or certified tip policy');
  }
  return { fee: f, peak: { ...p, finalSettlement } };
}

function pacedSettlementPolicy(rate: BlockRate | undefined, walletRevision: string): FinalSettlement {
  const spacing = rate?.sealSpacingBlocks;
  const interval = rate?.certifiedBlockInterval;
  const final = rate?.finalSettlement;
  const source = rate?.observationFreshness;
  const implied = rate?.sealArrivals;
  if (!rate || !boundedInt(spacing, 2) || interval?.policy !== 'v1' || !boundedInt(interval.minimumMs, 1) ||
      rate.observationLagBlocks !== 1 || !source || source.walletCheck !== 'certified-tip-ancestry-v1' ||
      !/^[0-9a-f]{40}$/.test(walletRevision) || source.walletRevision !== walletRevision ||
      !digest(source.tipSourcePolicySha256) || !source.tipSourcePolicySha256.startsWith('0x') ||
      !boundedInt(source.maxTipLagBlocks, 0, 1) ||
      !final || final.inclusionBlocksAfterEligibility !== 1 || final.paidBlocksAfterEligibility !== 2 ||
      !boundedInt(final.maxCertifiedBlockIntervalMs, interval.minimumMs) ||
      !boundedInt((spacing + 2) * final.maxCertifiedBlockIntervalMs, 1) ||
      implied?.burst !== 0 || implied?.perPeriod !== 1 || implied?.periodMs !== (spacing - 1) * interval.minimumMs) {
    fail('CapacityPreflight', 'invalid paced settlement or certified tip policy');
  }
  const terms = { sealSpacingBlocks: spacing, ...final, tipSourcePolicySha256: source.tipSourcePolicySha256,
    tipMaxLagBlocks: source.maxTipLagBlocks };
  requireSettlementSlack(terms, 0n);
  return terms;
}

/** Validate the exact pinned release before reading any test admission inputs. */
export function requirePacedNativeTestRelease(manifest: Uint8Array, expectedSha256: string, walletRevision: string) {
  const binding = '0x' + toHex(sha256(manifest));
  if (binding !== expectedSha256) fail('CapacityPreflight', 'paced native test manifest does not match the wallet pin');
  const release = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifest));
  const testFlags = (value: unknown): boolean => value === null || typeof value !== 'object' ||
    Object.entries(value).every(([key, item]) =>
      key === 'realValueAuthorized' || key === 'fundingQualified' ? item === false : testFlags(item));
  const unqualified = (envelope: { qualification?: unknown; bounds?: unknown; status?: unknown;
      binding?: { token?: unknown; tokenRuntime?: unknown } } | undefined) => envelope &&
    (envelope.status === undefined || envelope.status === 'testnet-provisional') &&
    envelope.binding?.token == null && envelope.binding?.tokenRuntime == null &&
    (envelope.qualification === 'unqualified' && envelope.bounds === null ||
      envelope.qualification === undefined && envelope.status === 'testnet-provisional' && envelope.bounds === undefined);
  const { pins, deployment, package: network, blockRate, recovery, certifiedTip } = release ?? {};
  const vault = deployment?.contracts?.vault;
  const args = vault?.constructorArgs;
  const spacing = pins?.sealSpacingBlocks;
  if (release?.schema !== 'unicity-nb2-release' || release.version !== '1.1' ||
      release.admissionMode !== PACED_NATIVE_TEST || release.status !== 'testnet-provisional' ||
      release.realValueAuthorized !== false || !testFlags(release) ||
      pins?.erc20 !== undefined || deployment?.erc20 !== undefined || release.erc20 !== undefined ||
      !unqualified(release.feeEnvelope) || !unqualified(release.peakWindowEnvelope) ||
      !Array.isArray(recovery?.ranges) || recovery.ranges.length === 0 || !digest(recovery.pins) ||
      !digest(recovery.runtimeHash) || !digest(recovery.salt) || !/^0x[0-9a-f]{40}$/.test(recovery.address) ||
      !boundedInt(network?.chainId, 1) || !digest(pins?.executionGenesis) || pins.executionGenesis !== network.genesisHash ||
      pins.executionGenesis !== deployment?.executionGenesis || deployment.walletRevision !== walletRevision ||
      release.bridge?.sources?.['native-bridge-plugins'] !== walletRevision ||
      !/^0x[0-9a-f]{40}$/.test(pins.vaultAddress) || pins.vaultAddress !== vault?.address ||
      !digest(pins.vaultRuntimeCodeHash) || pins.vaultRuntimeCodeHash !== vault.runtimeCodeHash || pins.deploymentBlock !== vault.block ||
      pins.gamma !== deployment.gamma || pins.build !== deployment.build ||
      !boundedInt(spacing, 2) || deployment.sealSpacing !== spacing || blockRate?.sealSpacingBlocks !== spacing ||
      typeof args !== 'string' || !/^0x(?:[\da-f]{2}){384,}$/i.test(args) ||
      BigInt('0x' + args.slice(2, 66)) !== 160n || BigInt('0x' + args.slice(258, 322)) !== BigInt(spacing)) {
    fail('CapacityPreflight', 'release is not an authenticated native test deployment');
  }
  const terms = pacedSettlementPolicy(blockRate, walletRevision);
  requireSettlementSlack(terms, 1n);
  let tipUrl: URL | undefined;
  try { tipUrl = new URL(certifiedTip?.url); } catch { /* missing published tip route */ }
  if (!tipUrl || tipUrl.protocol !== 'https:' || tipUrl.username || tipUrl.password || tipUrl.hash ||
      !/^0x0[23][0-9a-f]{64}$/.test(certifiedTip.publicKey) ||
      b1CalibrationDigest({ publicKey: certifiedTip.publicKey }) !== terms.tipSourcePolicySha256) {
    fail('CapacityPreflight', 'missing or mismatched certified tip identity');
  }
  return { binding, certifiedTip: { url: tipUrl.href, publicKey: certifiedTip.publicKey as string }, pins, chainId: BigInt(network.chainId), terms, blockRate: blockRate as BlockRate,
    recoveryDigest: b1CalibrationDigest({ ranges: recovery.ranges, pins: recovery.pins, runtimeHash: recovery.runtimeHash,
      salt: recovery.salt, address: recovery.address }) };
}

type ArrivalBound = NonNullable<PeakWindowEnvelope['bounds']>['arrivals'];
const ceilDiv = (a: bigint, b: bigint): bigint => (a + b - 1n) / b;

export function arrivals(bound: ArrivalBound, ms: bigint): bigint {
  if (!bound || !boundedInt(bound.burst, 0) || !boundedInt(bound.periodMs, 1) || !boundedInt(bound.perPeriod, 0) || ms < 0n) {
    fail('CapacityPreflight', 'unknown burst bound');
  }
  return ms === 0n ? 0n : BigInt(bound.burst) + ceilDiv(ms, BigInt(bound.periodMs)) * BigInt(bound.perPeriod);
}

export function ordinaryProofs(backlog: bigint, attempts: bigint, peak: NonNullable<PeakWindowEnvelope['bounds']>): bigint {
  return backlog + 64n + arrivals(peak.arrivals, BigInt(peak.restoreMs) + BigInt(peak.burnMs) + BigInt(peak.importMs) +
    attempts * BigInt(peak.ordinaryMs) + BigInt(peak.refreshMs));
}

/** D2 at maximum paid gas. With elasticity two, used-target equals target on every full block. */
export function maxBaseFeeThrough(base: bigint, floor: bigint, denominator: number, blocks: number): bigint {
  if (floor <= 0n || base < floor || base > MAX_BASE_FEE || !boundedInt(denominator, 1) || !boundedInt(blocks, 1, 100_000)) {
    fail('CapacityPreflight', 'cannot bound the D2 base fee');
  }
  for (let i = 0; i < blocks && base < MAX_BASE_FEE; i++) {
    const delta = base / BigInt(denominator);
    base += delta > 0n ? delta : 1n;
    if (base > MAX_BASE_FEE) base = MAX_BASE_FEE;
  }
  return base;
}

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

export function settlementHeights(height: bigint, lastSeal: bigint | undefined, terms: Pick<FinalSettlement, 'sealSpacingBlocks'> &
  Partial<Pick<FinalSettlement, 'inclusionBlocksAfterEligibility' | 'paidBlocksAfterEligibility'>>) {
  const next = height + 1n;
  const spaced = lastSeal === undefined ? next : lastSeal + BigInt(terms.sealSpacingBlocks);
  const earliest = next > spaced ? next : spaced;
  return { inclusionBlock: earliest + BigInt(terms.inclusionBlocksAfterEligibility ?? 1), paidBlock: earliest + BigInt(terms.paidBlocksAfterEligibility ?? 2) };
}

export function requireSettlementSlack(terms: FinalSettlement, preparationBlocks: bigint): void {
  const { inclusionBlock } = settlementPacketHeights(0n, undefined, terms);
  const earliest = 1n + preparationBlocks + BigInt(terms.tipMaxLagBlocks) + settlementLandingLag(terms);
  if (earliest > inclusionBlock) fail('CapacityPreflight', 'paced settlement policy has no usable payout height');
}

export function settlementLandingLag(terms: FinalSettlement): bigint {
  // Builders fix the next payload before a bid at the observed head.
  return 1n + BigInt(terms.inclusionBlocksAfterEligibility);
}

/** Fix a window for a current-segment packet at its certified construction height. */
export function settlementPacketHeights(height: bigint, lastSeal: bigint | undefined, terms: FinalSettlement) {
  if (lastSeal !== undefined && lastSeal + BigInt(terms.sealSpacingBlocks) > height + 1n) {
    return settlementHeights(height, lastSeal, terms);
  }
  // With the first seal at height + 1, the second is at height + spacing + 1 or later.
  const paidBlock = height + BigInt(terms.sealSpacingBlocks);
  return { inclusionBlock: paidBlock - 1n, paidBlock };
}

function finalSettlementReserve(peak: B1PeakBounds) {
  const terms = peak.finalSettlement;
  if (terms) {
    // At H = S the endpoint reserves L + 2 blocks. Its next seal is at E and the
    // second cannot arrive before E + L, after the last successful inclusion.
    return { final: settlementHeights(0n, 0n, terms).paidBlock * BigInt(terms.maxCertifiedBlockIntervalMs), finalArrivals: 1n };
  }
  const final = BigInt(peak.finalMs!) + BigInt(peak.refreshMs);
  return { final, finalArrivals: arrivals(peak.arrivals, final) };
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
