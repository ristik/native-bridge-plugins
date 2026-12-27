/** B1 release admission. These are policy bounds, outside the NB2 wire protocol. */
import { sha256 } from '@noble/hashes/sha2.js';
import { fromHex, toHex } from '../bytes.js';
import { replacementBid, type TxRequest } from './evm.js';
import { fail, Nb2Error } from './errors.js';
import { array, ascii, scanNative, tagContent } from './cbor.js';
import { HU } from './crypto.js';
import type { ReturnRecord } from './journal.js';
import { HISTORY_WITNESS_BYTES } from './block-history.js';
import { MAX_SEGMENT } from './config.js';
import { decodeReceiptBacking, encodeDepositProof, type DepositProof } from './deposit.js';
import { decodeToken, type Token } from './token.js';
import { B1_RECEIPT_BYTES, MAX_ISSUER_ADVANCE_BATCH, MAX_QUALIFIED_OPERATIONS, MAX_QUALIFIED_SPLITS, MAX_QUALIFIED_TRANSFERS, type RecoveryQuote, type RecoveryLimits } from './recovery-cost.js';

export { B1_RECEIPT_BYTES } from './recovery-cost.js';
export const B1_ROOT_REASON_BYTES = 26_571;
/** Marks a release and a return whose only fee limit is the payer's durable budget. */
export const B1_ADMISSION_SCHEMA = 'unicity-nb2-admission-v2';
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

const CONTINUATION_V1_1 = { 'docs/design/nb2-continuation-v1.1.md': '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b' };

/** The wire specification and the holder terms every qualified admission binds. */
export const HOLDER_TERMS_SPECIFICATION = Object.freeze({
  ...CONTINUATION_V1_1,
  'docs/design/nb2-continuation-v1.2-holder-terms.md': 'c46cd260b0e9031244efa0406f4167457f8f4cb15ab4a3bdd955003c105005af',
});

/** The earlier terms, with settlement deadlines. They only mark a release that can never count as disposable without its pin. */
export const DEADLINE_TERMS_SPECIFICATION = Object.freeze({
  ...CONTINUATION_V1_1,
  'docs/design/nb2-continuation-v1.1-holder-commitment.md': '67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504',
});

export function bindsSpecification(specification: unknown, expected: Readonly<Record<string, string>> = HOLDER_TERMS_SPECIFICATION): boolean {
  if (!specification || typeof specification !== 'object') return false;
  const declared = new Map(Object.entries(specification));
  const pins = Object.entries(expected);
  return declared.size === pins.length && pins.every(([path, hash]) => declared.get(path) === hash);
}

export interface AdmissionBinding {
  genesis: string;
  gammaSha256: string;
  vaultRuntime: string;
  sealSpacingBlocks: number;
  verifierRuntime: string;
  recoveryRuntime: string;
  recoveryPins: string;
  profileSha256: string;
  specification: Readonly<Record<string, string>>;
  calibrationSha256: string;
  /** Digest of the envelope's `bounds`. */
  admissionBoundsSha256: string;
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

/** Execution bounds of a qualified release. Fee amounts are the payer's choice and are not part of it. */
export interface AdmissionEnvelope {
  schema: typeof B1_ADMISSION_SCHEMA;
  qualification: 'unqualified' | 'qualified';
  binding: AdmissionBinding;
  bounds: null | {
    /** Digest of pinned successful execution/forwarding bounds and token behavior evidence. */
    evidenceSha256: string;
    /** The token and recipient policies are qualified through inclusion, including logs and exact ERC20 balance deltas. */
    assetClass: 'native-eoa' | 'erc20-exact';
    /** Ordinary settlements priced before the recovered route. ERC20 returns use the recovered route only. */
    ordinaryAttempts: number;
    maxRunCalls: number;
    advanceBatch: number;
    /** Seals priced beyond those certified at the quote. */
    reserveSegments: number;
    /** Recovered settlements that can be mined without paying and still be covered by the reserve. */
    settlementRetries: number;
    maxCalls: number;
    maxReplacementsPerNonce: number;
  };
}

export type AdmissionBounds = NonNullable<AdmissionEnvelope['bounds']>;

/** Only these returns keep every fee in the payer index that bounds their budget. */
export function requirePayerBudget(schema: unknown): void {
  if (schema !== B1_ADMISSION_SCHEMA) {
    fail('CapacityPreflight', 'this qualified release or return predates the payer budget and can no longer be signed or broadcast. Its certified payment can still be read');
  }
}

/** The packet limits shared by admitted returns and offline release checks. */
export function b1IngressLimits(ingress: AdmissionBinding['ingress'],
  { userGasLimit, maxEncodedTxBytes }: { userGasLimit: bigint; maxEncodedTxBytes: bigint }): Pick<RecoveryLimits, 'gas' | 'signedBytes' | 'calldataBytes'> {
  const gas = BigInt(ingress.gas);
  return { gas: gas < userGasLimit ? gas : userGasLimit, calldataBytes: ingress.calldataBytes,
    signedBytes: Math.min(Number(maxEncodedTxBytes), ingress.signedBytes, ingress.peerSignedBytes, ingress.frameBytes) };
}

/** Authenticate the exact generation profile bytes named by the approved release binding. */
export function checkGenerationProfile(binding: AdmissionBinding, profile?: Uint8Array): void {
  if (!profile || binding.blockPolicySha256 !== '0x' + toHex(sha256(profile))) {
    fail('CapacityPreflight', 'missing or mismatched B1 generation profile');
  }
  let generation: { ordinaryCapacity?: unknown; maxGas?: unknown; systemGas?: unknown; forcedGas?: unknown } | null;
  try { generation = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(profile)); }
  catch { fail('CapacityPreflight', 'invalid B1 generation profile'); }
  if (generation?.ordinaryCapacity !== D2_ORDINARY_CAPACITY ||
    !boundedInt(generation.maxGas, 1) || !boundedInt(generation.systemGas, 1, generation.maxGas) ||
    !boundedInt(generation.forcedGas, 0, generation.maxGas - generation.systemGas) ||
    generation.maxGas - generation.systemGas - generation.forcedGas !== generation.ordinaryCapacity) {
    fail('CapacityPreflight', 'D2 ordinary gas capacity differs from the required generation capacity');
  }
}

export interface B1Bid { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

/** Replace the payer's terms for the remaining work of one existing return. Nothing in them expires. */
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

/** The caps the payer authorized at the burn, or the renewed ones. */
export function b1PayerCaps(plan: NonNullable<ReturnRecord['recovery']>, renewal?: B1PayerRenewal, renewedCaps?: B1Bid) {
  if (renewal) {
    if (!renewedCaps || renewedCaps.maxFeePerGas < 1n || renewedCaps.maxPriorityFeePerGas < 1n ||
        renewedCaps.maxPriorityFeePerGas > renewedCaps.maxFeePerGas || !boundedInt(renewal.maxReplacementsPerNonce, 0, 64)) {
      fail('CapacityPreflight', 'invalid renewed B1 payer authorization');
    }
    return { caps: { maxFeePerGas: renewedCaps.maxFeePerGas, maxPriorityFeePerGas: renewedCaps.maxPriorityFeePerGas },
      replacementLimit: renewal.maxReplacementsPerNonce };
  }
  return { caps: { maxFeePerGas: BigInt(plan.envelope!.maxFeePerGas), maxPriorityFeePerGas: BigInt(plan.envelope!.maxPriorityFeePerGas) },
    replacementLimit: plan.admission!.maxReplacementsPerNonce };
}

/** The shared TS and Rust authorization encoding in the private payout journal. */
export function b1PayerRenewalId(renewal: B1PayerRenewal, caps: B1PayerLimits): string {
  return b1CalibrationDigest({
    returnId: renewal.returnId,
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

/**
 * Bid twice the certified base fee plus the tip, or the replacement minimum, and never more than the payer's caps.
 * When the caps cannot cover the next block, the payer waits for fees to fall or raises them.
 */
export function b1PayoutBid(caps: B1Bid, replacementLimit: number, live: { baseFee: bigint; priority: bigint }, previous: readonly B1Bid[] = []): B1Bid {
  if (!boundedInt(replacementLimit, 0, 64) || previous.length > replacementLimit) fail('CapacityPreflight', 'replacement count exceeds the admitted limit');
  let maxPriorityFeePerGas = live.priority > 0n ? live.priority : 1n;
  const market = 2n * live.baseFee + maxPriorityFeePerGas;
  let maxFeePerGas = market < caps.maxFeePerGas ? market : caps.maxFeePerGas;
  for (const prior of previous) {
    const fee = replacementBid(prior.maxFeePerGas);
    const tip = replacementBid(prior.maxPriorityFeePerGas);
    if (fee > maxFeePerGas) maxFeePerGas = fee;
    if (tip > maxPriorityFeePerGas) maxPriorityFeePerGas = tip;
  }
  checkB1Market({ maxFeePerGas, maxPriorityFeePerGas }, caps, live);
  return { maxFeePerGas, maxPriorityFeePerGas };
}

/** Display UCT amounts without rounding a positive fee to zero or understating a reserve. */
export function formatUctFee(wei: bigint, round = true): string {
  const scale = round ? 10n ** BigInt(Math.max(0, wei.toString().length - 6)) : 1n;
  const digits = (((wei + scale - 1n) / scale) * scale).toString().padStart(19, '0');
  const fraction = digits.slice(-18).replace(/0+$/, '');
  return digits.slice(0, -18) + (fraction ? '.' + fraction : '') + ' UCT';
}

function feeRate(weiPerGas: bigint): string {
  return formatUctFee(weiPerGas * 1_000_000n, false);
}

export function returnFeeText(expected: { calls: bigint; gas: bigint; fee: bigint }, reserve: B1PayoutSchedule, cap: bigint): string {
  const transactions = (calls: bigint) => calls === 1n ? '1 transaction' : `${calls} transactions`;
  return `Expect ${transactions(expected.calls)} using up to ${expected.gas.toLocaleString('en-US')} gas. `
    + `At current fees, that costs about ${formatUctFee(expected.fee)}.\n`
    + `Keep ${formatUctFee(reserve.fee)} available for up to ${transactions(reserve.calls)}. `
    + `Your fee cap is ${feeRate(cap)} per million gas.\n`
    + 'The wallet may need more transactions if someone else makes the 64th payment in the vault’s current group before you. '
    + 'Higher market fees can also use more of the reserve. Other returns can delay yours.\n'
    + 'If fees exceed your cap or the reserve runs out, the wallet pauses. Wait for fees to fall or raise the cap or budget. '
    + 'Fees can use up the reserve before you are paid. Your funds stay in the vault for this return until it is paid. There is no deadline.';
}

/** A bid must stay within the payer's caps and be able to pay for the next block. */
export function checkB1Market(bid: B1Bid, caps: B1Bid, live: { baseFee: bigint; priority: bigint }): void {
  if (bid.maxFeePerGas > caps.maxFeePerGas || bid.maxPriorityFeePerGas > caps.maxPriorityFeePerGas ||
      bid.maxPriorityFeePerGas < live.priority || bid.maxFeePerGas < live.baseFee + bid.maxPriorityFeePerGas) {
    fail('CapacityPreflight', `Your fee caps cannot cover current fees. Per million gas, the base fee is ${feeRate(live.baseFee)} `
      + `and the tip is ${feeRate(live.priority)}. Your caps are ${feeRate(caps.maxFeePerGas)} total and ${feeRate(caps.maxPriorityFeePerGas)} for the tip. `
      + 'Wait for fees to fall or raise the caps.');
  }
}

export interface AdmissionPrice {
  /** The reserve: every priced call at its gas limit and the payer's fee cap. */
  totalFee: bigint;
  /** The selected route at its gas limits, the certified base fee and the current tip. */
  estimatedFee: bigint;
  baseFeePerGas: bigint;
  /** Show the market terms alongside the priced limits before owner signing. */
  marketFeeDisclosure: string;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  /** Maximum transactions covered by the reserve. */
  calls: bigint;
  /** Seals after the quote that the reserve still covers. */
  reserveSegments: number;
  settlementRetries: number;
}

export interface B1PayoutSchedule { calls: bigint; fee: bigint }

export function boundedInt(x: unknown, min: number, max = Number.MAX_SAFE_INTEGER): x is number {
  return typeof x === 'number' && Number.isSafeInteger(x) && x >= min && x <= max;
}

const digest = (x: unknown): boolean => typeof x === 'string' && /^(0x)?[0-9a-f]{64}$/.test(x) && !/^(0x)?0+$/.test(x);

export function requireB1Envelope(envelope: AdmissionEnvelope | undefined): AdmissionBounds {
  if (envelope?.schema !== B1_ADMISSION_SCHEMA || envelope.qualification !== 'qualified' || !envelope.bounds) {
    fail('CapacityPreflight', 'the release has no qualified B1 admission bounds');
  }
  const { binding, bounds } = envelope;
  if (!bindsSpecification(binding?.specification)) {
    fail('CapacityPreflight', 'the release does not bind the v1.2 holder terms and the base v1.1 specification');
  }
  const erc20 = bounds.assetClass === 'erc20-exact';
  if ((!erc20 && bounds.assetClass !== 'native-eoa') || !digest(bounds.evidenceSha256) ||
    !boundedInt(bounds.ordinaryAttempts, 0, erc20 ? 1 : 64) || !boundedInt(bounds.maxRunCalls, 1, MAX_QUALIFIED_OPERATIONS) ||
    !boundedInt(bounds.advanceBatch, erc20 ? 3 : 1, erc20 ? MAX_ISSUER_ADVANCE_BATCH : 1024) || !boundedInt(bounds.reserveSegments, 1, 1024) ||
    !boundedInt(bounds.settlementRetries, 0, 64) ||
    !boundedInt(bounds.maxCalls, 1) || !boundedInt(bounds.maxReplacementsPerNonce, 0, 64)) {
    fail('CapacityPreflight', 'invalid B1 admission bounds');
  }
  if (binding.admissionBoundsSha256 !== b1CalibrationDigest(bounds)) {
    fail('CapacityPreflight', 'B1 admission bounds differ from the release binding');
  }
  return bounds;
}

/** Count the Advances a settlement carrying up to `batch - 1` gaps still needs for `owed` sealed segments. */
export function b1Advances(owed: bigint, batch: number): bigint {
  return owed <= 0n ? 0n : owed / BigInt(batch);
}

export function decodeB1Held(source: Uint8Array): Token {
  try { return decodeToken(source); }
  catch (error) {
    if (error instanceof Nb2Error && error.rule === 'InputTooLarge') fail('CapacityPreflight', 'indivisible held proof exceeds its decoder cap');
    throw error;
  }
}

export function b1LineageCounts(token: Token) {
  const splits = token.ancestors.length;
  const transfers = token.ancestors.reduce((n, level) => n + level.transfers.length, token.transfers.length) - splits;
  return {transfers, splits, operations: transfers + 2 * splits + 2};
}

export function checkB1Lineage(token: Token, erc20: boolean): number {
  const {transfers, splits, operations} = b1LineageCounts(token);
  if (transfers < 0 || transfers > MAX_QUALIFIED_TRANSFERS || splits > MAX_QUALIFIED_SPLITS || operations > MAX_QUALIFIED_OPERATIONS) {
    fail('CapacityPreflight', erc20 ? `issuer lineage exceeds the recovery class (${transfers} transfers, ${splits} splits, ${operations} operations)` : 'lineage exceeds the asset class');
  }
  const levels = [...token.ancestors, token];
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

/** A receipt by path has a block history witness where the others have their certificate. */
export function checkB1Receipt(proof: DepositProof): void {
  if (encodeDepositProof(proof).length > B1_RECEIPT_BYTES || proof.header.length > 637 || proof.uc.length > 16_384 ||
    proof.nodes.length < 1 || proof.nodes.length > 11 || proof.nodes.at(-1)!.length > 4096 || proof.nodes.slice(0, -1).some((n) => n.length > 532)) {
    fail('CapacityPreflight', 'receipt proof exceeds the qualified class');
  }
  if (!proof.witness) checkAuthorityWidth(proof.uc);
  else if (proof.witness.length !== HISTORY_WITNESS_BYTES) fail('CapacityPreflight', 'block history witness exceeds the qualified class');
}

/** Count the calls from the signed anchor through payment, with the release's reserve of later seals. */
export function forwardReserve(a: bigint, c: bigint, runCalls: number, bounds: AdmissionBounds) {
  if (a < 0n || c < a || c + BigInt(bounds.reserveSegments) > MAX_SEGMENT || !boundedInt(runCalls, 0, bounds.maxRunCalls)) {
    fail('CapacityPreflight', 'unqualified head or Run schedule');
  }
  const advances = b1Advances(c - a + BigInt(bounds.reserveSegments), bounds.advanceBatch);
  const settlements = 1n + BigInt(bounds.settlementRetries);
  const calls = BigInt(runCalls) + advances + settlements + BigInt(bounds.ordinaryAttempts);
  if (calls > BigInt(bounds.maxCalls)) fail('CapacityPreflight', 'recovery exceeds the release call bound');
  return { advances, settlements, calls };
}

/** Per-nonce bids already contain the maximum exposure of any same-nonce replacement. */
export function wholePathPrice(run: readonly RecoveryQuote[], advance: RecoveryQuote, settle: RecoveryQuote, ordinaryFee: bigint,
  reserve: ReturnType<typeof forwardReserve>, bounds: AdmissionBounds, limits: RecoveryLimits, nonce: bigint): bigint {
  const continuation = run.reduce((sum, quote) => sum + quote.fee, 0n) + reserve.advances * advance.fee + reserve.settlements * settle.fee;
  const total = continuation + BigInt(bounds.ordinaryAttempts) * ordinaryFee;
  if (nonce < 0n || nonce + reserve.calls - 1n > limits.maxNonce || total > limits.feeBudget || total > limits.balance) {
    fail('CapacityPreflight', 'insufficient payer balance, fee authorization or usable nonces');
  }
  return total;
}
