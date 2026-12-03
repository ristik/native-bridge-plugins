import { b1PayoutBid, b1PayerRenewalId, b1PayerRenewalIds, b1SettlementFields, b1RecoveryBid, checkB1RenewedPayout, type B1PayerRenewal, type B1PayoutSchedule } from '../packages/native-bridge-plugin/src/nb2/admission.js';
/** Durable, key-independent NB2-C return continuation for the reference wallet. */
import { randomBytes } from 'node:crypto';
import { existsSync, linkSync, lstatSync, readFileSync, unlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { eq } from '../packages/native-bridge-plugin/src/bytes.js';
import {
  AmbiguousBroadcast, CERTIFICATION_DEPTH, FAILURE_PROOF_READS, VANISHED_CLAIM_HORIZON, ProofUnavailable, EvmReader, HttpJsonRpc, Nb2Error, RpcError, RecoveryAuthority, RecoverySession, TOPIC, WalletError,
  buildParams, checkRemainingRecoveryRuns, continuationReserve, decodeSignedTx, evidenceOf, executionPayerOf, foldHistory, preflightRecovery, quoteRecovery, quoteRecoveryGapBatch,
  quoteScheduledRecoveryRuns, recoveryCatchUpCalls, recoveryGeneration, remainingOrdinaryAttempts,
  payerNonceLimit, quoteErc20Call, quoteOrdinaryExecution, recoveryRpcSource, signTx, unsupportedErc20Return, verifyRecoveryDependencies, type PayerCommitments, type Erc20ReturnRecovery, type Erc20SigningBounds,
  type OrdinaryCalibrationRange, type GapPrior, type RecoveryBacklog, type RecoveryCalibration,
  type RecoveryDeployment, type RecoveryEvent, type RecoveryLimits, type RecoveryQuote, type RecoveryReceipt,
  SettlementWaiting, type SettlementWaitingResult, type ReturnAdmission, type ReturnRecord, type ReconcileResult, type TrustInput, type SendRecord, type RedeemOptions, type ReturnEvidence,
  receiptLimitOf, type TxRequest,
} from '../packages/native-bridge-plugin/src/nb2/index.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { requireFeeOnlyReplacement } from '../packages/native-bridge-plugin/src/nb2/evm.js';
import { ascii, beInt } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import type { CertifiedVaultHead } from '../packages/native-bridge-plugin/src/nb2/recovery.js';
import { fsyncDir, hx, readRetrying, unhex, writeDurable, type Wallet } from './core.js';

const uint = (s: unknown): bigint => {
  if (typeof s !== 'string' || !/^(0|[1-9][0-9]*)$/.test(s)) throw new Error('expected an unsigned decimal string');
  return BigInt(s);
};
function bytes(s: unknown, n?: number): Uint8Array {
  if (typeof s !== 'string' || !/^0x(?:[a-f0-9]{2})*$/.test(s)) throw new Error('expected lowercase hex');
  const value = unhex(s);
  if (n !== undefined && value.length !== n) throw new Error(`expected ${n} bytes`);
  return value;
}

export interface PayerPolicy {
  gas: bigint;
  signedBytes: number;
  calldataBytes: number;
  maxNonce: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  maxTransactionFee?: bigint;
  feeBudget: bigint;
  /** Qualified duration of the fee ceiling starting at the signing check. */
  feeWindowMs?: bigint;
  ordinaryAttemptsBeforeFallback?: bigint;
  archives: string[];
  renewal?: B1PayerRenewal;
}

export function readPayerPolicy(path: string): PayerPolicy {
  const p = JSON.parse(readFileSync(path, 'utf8'));
  if (!Number.isSafeInteger(p.signedBytes) || p.signedBytes <= 0 || !Number.isSafeInteger(p.calldataBytes)
    || p.calldataBytes <= 0 || (p.archives !== undefined && (!Array.isArray(p.archives) || p.archives.some((url: unknown) => typeof url !== 'string')))) {
    throw new Error('invalid return payer policy');
  }
  const r = p.renewal;
  if (r !== undefined && (!r || typeof r.returnId !== 'string' || !/^0x[0-9a-f]{64}$/.test(r.returnId) || !Number.isSafeInteger(r.maxReplacementsPerNonce) ||
    r.maxReplacementsPerNonce < 0 || r.maxReplacementsPerNonce > 64 || (r.freshTerms !== undefined && r.freshTerms !== true))) throw new Error('invalid renewed B1 payer authorization');
  if (r && (r.freshTerms ? r.baseFeeCeilingWei === undefined || r.inclusionTipWei === undefined || r.replacementFeeCapWei === undefined
    : r.firstTip === undefined || r.inclusionTipWei !== undefined || r.replacementFeeCapWei !== undefined)) {
    throw new Error('invalid renewed B1 payer fee terms');
  }
  if (r?.drain !== undefined && (!r.drain || typeof r.drain.txHash !== 'string' || !/^0x[0-9a-f]{64}$/.test(r.drain.txHash) ||
      r.freshTerms !== true || r.checkpointNonce !== undefined || r.settlement !== undefined || r.settlementNonce !== undefined ||
      r.baseFeeCeilingWei === undefined)) {
    throw new Error('invalid drain authorization');
  }
  const renewal = r === undefined ? undefined : { returnId: r.returnId, expiresMs: uint(r.expiresMs), throughBlock: uint(r.throughBlock),
    freshTerms: r.freshTerms,
    settlementNonce: r.settlementNonce === undefined ? undefined : uint(r.settlementNonce),
    drain: r.drain && { nonce: uint(r.drain.nonce), txHash: r.drain.txHash },
    settlement: r.settlement === undefined ? undefined : {
      inclusionBlock: uint(r.settlement?.inclusionBlock), paidBlock: uint(r.settlement?.paidBlock), expiresMs: uint(r.settlement?.expiresMs),
    },
    baseFeeCeilingWei: r.baseFeeCeilingWei === undefined ? undefined : uint(r.baseFeeCeilingWei),
    firstTip: r.firstTip === undefined ? undefined : uint(r.firstTip),
    inclusionTipWei: r.inclusionTipWei === undefined ? undefined : uint(r.inclusionTipWei),
    replacementFeeCapWei: r.replacementFeeCapWei === undefined ? undefined : uint(r.replacementFeeCapWei),
    checkpointNonce: r.checkpointNonce === undefined ? undefined : uint(r.checkpointNonce), maxReplacementsPerNonce: r.maxReplacementsPerNonce };
  return { gas: uint(p.gas), signedBytes: p.signedBytes, calldataBytes: p.calldataBytes, maxNonce: uint(p.maxNonce),
    maxFeePerGas: uint(p.maxFeePerGas), maxPriorityFeePerGas: uint(p.maxPriorityFeePerGas),
    maxTransactionFee: p.maxTransactionFee === undefined ? undefined : uint(p.maxTransactionFee),
    feeBudget: uint(p.feeBudget), feeWindowMs: p.feeWindowMs === undefined ? undefined : uint(p.feeWindowMs),
    ordinaryAttemptsBeforeFallback: p.ordinaryAttemptsBeforeFallback === undefined ? undefined : uint(p.ordinaryAttemptsBeforeFallback),
    archives: p.archives ?? [], renewal };
}

interface ReleaseRecovery {
  deployment: RecoveryDeployment;
  generation: Uint8Array;
  calibration: RecoveryCalibration;
  backlog: Omit<RecoveryBacklog, 'signedStart' | 'observed'>;
  signingWindows?: Omit<Erc20SigningBounds, 'feeWindowMs' | 'ordinary'> & { ordinaryInclusionMs?: bigint };
}

export function readRecoveryRelease(release: Wallet['release'], vaultRuntimeHash: Uint8Array, domain: Uint8Array): ReleaseRecovery {
  const r = release.recovery as {
    salt: string; address: string; runtimeHash: string; pins: string;
    ranges: (Omit<RecoveryCalibration['ranges'][number], 'execution' | 'maxGas'> & { execution: string; maxGas?: string })[];
    backlog: Record<keyof Omit<RecoveryBacklog, 'signedStart' | 'observed'>, string>;
    signingWindows?: { progressWindowMs: string; maxRunCalls: number; advanceWindowMs: string; ordinaryInclusionMs?: string };
  } | undefined;
  if (!r || !Array.isArray(r.ranges) || !r.backlog) throw new Nb2Error('CapacityPreflight', 'qualified recovery release is required');
  const deployment = { salt: bytes(r.salt, 32), recovery: bytes(r.address, 20), runtimeHash: bytes(r.runtimeHash, 32),
    pins: bytes(r.pins, 32), vaultRuntimeHash };
  const { pins, runtimeHash } = deployment;
  const calibration = { pins, runtimeHash, vaultRuntimeHash,
    ranges: r.ranges.map(({ minReceiptBytes, max, execution, maxGas, maxSignedBytes }) => ({ minReceiptBytes, max, execution: uint(execution),
      maxSignedBytes, maxGas: maxGas === undefined ? undefined : uint(maxGas) })) };
  const b = r.backlog;
  const windows = r.signingWindows;
  const bound = (value: unknown): bigint => {
    if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) {
      throw new Nb2Error('CapacityPreflight', 'missing or invalid recovery timing or arrival bound');
    }
    return BigInt(value);
  };
  return { deployment, calibration, generation: recoveryGeneration(deployment.salt, domain),
    signingWindows: windows && { progressWindowMs: bound(windows.progressWindowMs), maxRunCalls: windows.maxRunCalls, advanceWindowMs: bound(windows.advanceWindowMs),
      ordinaryInclusionMs: windows.ordinaryInclusionMs === undefined ? undefined : bound(windows.ordinaryInclusionMs) },
    backlog: { duringProgress: bound(b.duringProgress), receiptP99Ms: bound(b.receiptP99Ms),
      advancePeakSeals: bound(b.advancePeakSeals), finalInclusionMs: bound(b.finalInclusionMs), finalPeakSeals: bound(b.finalPeakSeals),
      qualifiedForMs: bound(b.qualifiedForMs), holderWindowMs: b.holderWindowMs === undefined ? undefined : bound(b.holderWindowMs),
      holderWindowSeals: b.holderWindowSeals === undefined ? undefined : bound(b.holderWindowSeals),
      progressWindowMs: b.progressWindowMs === undefined ? undefined : bound(b.progressWindowMs) } };
}

function recoveryRelease(w: Wallet): ReleaseRecovery {
  return readRecoveryRelease(w.release, w.pins.vaultRuntimeCodeHash, w.bridge.domain);
}

async function checkGraph(w: Wallet, release: ReleaseRecovery): Promise<void> {
  const { evm, cfg } = w.bridge;
  const { recovery, runtimeHash, pins, vaultRuntimeHash } = release.deployment;
  const getter = (name: string) => HE(new TextEncoder().encode(name + '()')).subarray(0, 4);
  const [chainId, gamma, vault, ordinary, code, address, runtime, generation, installedPins] = await Promise.all([
    evm.chainId(), evm.vaultConfig(cfg.vault), evm.code(cfg.vault), evm.code(cfg.verifier), evm.code(recovery),
    evm.call(cfg.vault, getter('RECOVERY')), evm.call(cfg.vault, getter('RECOVERY_RUNTIME')),
    evm.call(cfg.vault, getter('RECOVERY_GENERATION')), evm.call(cfg.vault, getter('RECOVERY_PINS')),
  ]);
  const contractAddress = (value: Uint8Array) => value.length === 32 && beInt(value.subarray(0, 12)) === 0n
    ? value.subarray(12) : new Uint8Array();
  if (chainId !== cfg.chainId || !eq(gamma, w.pins.gamma) || !eq(HE(vault), vaultRuntimeHash!) ||
    !eq(HE(ordinary), cfg.verifierCodeHash) || !eq(HE(code), runtimeHash) ||
    !eq(contractAddress(address), recovery) ||
    !eq(runtime, runtimeHash) || !eq(generation, release.generation) || !eq(installedPins, pins)) {
    throw new WalletError('BadDeployment', 'installed recovery graph differs from the authenticated release');
  }
  try { await verifyRecoveryDependencies(evm, recovery); }
  catch (e) {
    if (e instanceof Nb2Error && e.rule === 'CapacityPreflight') throw new WalletError('BadDeployment', e.detail, e);
    throw e;
  }
}

function maxFee(a: bigint, b: bigint): bigint { return a > b ? a : b; }

interface FeeReservations { total: bigint; cumulative: boolean; replacementFee: bigint; attempts: { nonce: bigint; fee: bigint; renewed: boolean }[] }

async function limitsOf(w: Wallet, p: PayerPolicy, payer: Uint8Array, reserved?: FeeReservations, replacementNonce?: bigint,
  otherReturns: PayerCommitments = { fees: 0n, calls: 0n }, qualified = false): Promise<RecoveryLimits & { currentBid: bigint; liveFees: { baseFee: bigint; priority: bigint } }> {
  const evm = w.bridge.evm;
  const block = reserved?.attempts.length ? await evm.saneHead() : undefined;
  const [balance, minedNonce, nonce, fees, pendingBalance, finalizedBalance] = await Promise.all([
    evm.balance(payer, block), block === undefined ? 0n : evm.nonce(payer, block), evm.nonce(payer), evm.fees(),
    w.bridge.cfg.erc20 ? evm.balance(payer, 'pending') : undefined,
    otherReturns.finalizedNonce === undefined && !p.renewal ? undefined : evm.balance(payer, 'finalized'),
  ]);
  const outstanding = reserved?.attempts.reduce((sum, tx) => tx.nonce >= minedNonce ? sum + tx.fee : sum, 0n) ?? 0n;
  const spent = p.renewal && !reserved?.cumulative
    ? reserved?.attempts.reduce((sum, tx) => tx.renewed || tx.nonce >= minedNonce ? sum + tx.fee : sum, 0n) ?? 0n
    : reserved?.total ?? 0n;
  const currentBid = qualified ? 0n : 2n * fees.baseFee + fees.priority;
  const maxNonce = payerNonceLimit(p.maxNonce, otherReturns);
  const currentNonce = replacementNonce ?? nonce;
  if (currentNonce > maxNonce || (otherReturns.finalizedNonce !== undefined && currentNonce < otherReturns.finalizedNonce)
    || (!qualified && (currentBid > p.maxFeePerGas || fees.priority > p.maxPriorityFeePerGas)) || spent > p.feeBudget) {
    throw new Nb2Error('CapacityPreflight', 'current payer nonce, bids or remaining budget exceed the declared limits');
  }
  const free = balance - outstanding;
  const visible = pendingBalance !== undefined && pendingBalance < free ? pendingBalance : free;
  const spendable = (finalizedBalance !== undefined && finalizedBalance < visible ? finalizedBalance : visible) - otherReturns.fees;
  return { ...p, maxNonce, gas: p.gas < w.pins.userGasLimit ? p.gas : w.pins.userGasLimit,
    signedBytes: Math.min(p.signedBytes, Number(w.pins.maxEncodedTxBytes)), chainId: w.bridge.cfg.chainId, worstCaseEnvelope: !w.bridge.cfg.erc20,
    balance: spendable > 0n ? spendable : 0n, currentBid, liveFees: fees, feeBudget: p.feeBudget - spent };
}

async function otherErc20Reserves(w: Wallet, rec: ReturnRecord, payer: Uint8Array): Promise<PayerCommitments | undefined> {
  if (w.bridge.cfg.erc20) return w.bridge.checkErc20Payer(rec, payer);
}

/** Reserve the greatest fee at each payer nonce. At most one replacement can be mined. */
async function reservedFees(w: Wallet, rec: ReturnRecord, payer: Uint8Array, ordinary: readonly SendRecord[] = rec.sends, replacing?: bigint, policy?: PayerPolicy): Promise<FeeReservations> {
  const recovery = loadRecovery(w, rec);
  const { journal, cfg } = w.bridge;
  const legacy = uint(recovery?.fees ?? '0');
  const cumulative = rec.recovery?.admission?.baseFeeRule === 'd2-deployment-bound' || !!rec.recovery?.admission?.mode;
  let byNonce = new Map<bigint, bigint>();
  if (cfg.erc20) {
    await checkRecoveryPayerFees(journal, cfg.chainId, await journal.ret(rec.returnId) ?? rec, recovery);
    byNonce = await journal.payerFeeMaxima(rec, cfg.chainId, payer);
  } else {
    if (cumulative) byNonce = await journal.holderFeeMaxima(rec, cfg.chainId, payer, false);
    for (const signed of [...ordinary.map((send) => send.raw), ...recoveryPackets(recovery)]) {
      const { request, from } = decodeSignedTx(bytes(signed));
      if (eq(from, payer) && request.chainId === cfg.chainId) {
        byNonce.set(request.nonce, maxFee(request.gas * request.maxFeePerGas, byNonce.get(request.nonce) ?? 0n));
      }
    }
    for (const attempt of recovery?.signingAttempts ?? []) {
      if (attempt.payer !== hx(payer)) continue;
      const { nonce, gas, maxFeePerGas } = recoverySigningRequest(attempt);
      byNonce.set(nonce, maxFee(gas * maxFeePerGas, byNonce.get(nonce) ?? 0n));
    }
    for (const [nonce, failed] of Object.entries(recovery?.certifiedFailures ?? {})) {
      if (failed.payer === hx(payer)) byNonce.set(uint(nonce), uint(failed.fee));
    }
  }
  const renewed = new Set<bigint>();
  if (policy?.renewal && !cumulative) {
    const ids = b1PayerRenewalIds(policy.renewal, policy);
    for (const send of ordinary) {
      if (!ids.some((id) => send.renewals?.includes(id))) continue;
      const { from, request } = decodeSignedTx(bytes(send.raw));
      if (eq(from, payer) && request.chainId === cfg.chainId && request.nonce === uint(send.nonce)) renewed.add(request.nonce);
    }
    for (const packet of recoveryPackets(recovery)) {
      const { hash, from, request } = decodeSignedTx(bytes(packet));
      if (eq(from, payer) && request.chainId === cfg.chainId && ids.some((id) => recovery?.renewals?.[hx(hash)]?.includes(id))) renewed.add(request.nonce);
    }
  }
  const replacementFee = replacing === undefined ? 0n : byNonce.get(replacing) ?? 0n;
  if (replacing !== undefined) byNonce.delete(replacing);
  const attempts = Array.from(byNonce, ([nonce, fee]) => ({ nonce, fee, renewed: renewed.has(nonce) }));
  return { total: attempts.reduce((sum, tx) => sum + tx.fee, legacy), cumulative: cumulative && !policy?.renewal?.drain, replacementFee, attempts };
}

function recoveryEmitter(w: Wallet): Uint8Array | undefined {
  return w.release.recovery === undefined ? undefined : recoveryRelease(w).deployment.recovery;
}

export function ordinaryPayout(w: Wallet, rec: ReturnRecord, policy?: PayerPolicy): RedeemOptions {
  const recovery = recoveryEmitter(w);
  if (!policy) return { recovery, retryReceiptLimit: w.retryReceiptLimit };
  return {
    envelope: ordinaryEnvelope(w, policy),
    erc20Policy: policy,
    b1Renewal: policy.renewal,
    erc20Recovery: w.bridge.cfg.erc20 && w.release.recovery !== undefined ? recoveryRelease(w) : undefined,
    archives: readers(w, policy),
    recovery,
    retryReceiptLimit: w.retryReceiptLimit,
    admit: async (req, prior, remainingFee) => {
      if (w.release.recovery !== undefined) await checkGraph(w, recoveryRelease(w));
      const reserved = await reservedFees(w, rec, w.signer.address, prior, req.nonce, policy);
      const limits = await limitsOf(w, policy, w.signer.address, reserved, req.nonce,
        await otherErc20Reserves(w, rec, w.signer.address), !!rec.recovery?.admission);
      const fee = req.gas * req.maxFeePerGas;
      if (w.bridge.cfg.erc20 && !quoteErc20Call(req.data.length, req.gas, limits)) {
        throw new Nb2Error('CapacityPreflight', 'ordinary payment is outside the ERC20 admission limits');
      }
      const atNonce = reserved.replacementFee > fee ? reserved.replacementFee : fee;
      const needed = remainingFee !== undefined && remainingFee > atNonce ? remainingFee : atNonce;
      if (req.gas > limits.gas || req.nonce > limits.maxNonce || req.maxFeePerGas > limits.maxFeePerGas ||
        req.maxPriorityFeePerGas > limits.maxPriorityFeePerGas || req.data.length > limits.calldataBytes ||
        (!w.bridge.cfg.erc20 && req.data.length + 256 > limits.signedBytes) || needed > limits.balance || needed > limits.feeBudget ||
        (limits.maxTransactionFee !== undefined && fee > limits.maxTransactionFee)) {
        throw new Nb2Error('CapacityPreflight', 'ordinary payment exceeds the remaining payer limits');
      }
    },
  };
}

export function readOrdinaryRanges(manifest: Wallet['release']): OrdinaryCalibrationRange[] | undefined {
  const release = manifest.recovery as { ordinaryRanges?: {
    maxEvidenceBytes: number; maxOperations: number; maxGaps: string; execution: string; maxGas?: string; maxSignedBytes?: number;
  }[] } | undefined;
  if (release?.ordinaryRanges === undefined) return undefined;
  return release.ordinaryRanges.map(({ maxEvidenceBytes, maxOperations, maxGaps, execution, maxGas, maxSignedBytes }) => {
    if (!Number.isSafeInteger(maxEvidenceBytes) || maxEvidenceBytes < 1 || !Number.isSafeInteger(maxOperations) || maxOperations < 1) {
      throw new Nb2Error('CapacityPreflight', 'invalid ordinary gas range');
    }
    return { maxEvidenceBytes, maxOperations, maxGaps: uint(maxGaps), execution: uint(execution), maxSignedBytes, maxGas: maxGas === undefined ? undefined : uint(maxGas) };
  });
}

function ordinaryEnvelope(w: Wallet, policy: PayerPolicy): ReturnAdmission['ordinaryEnvelope'] {
  const erc20 = !!w.bridge.cfg.erc20;
  const ranges = readOrdinaryRanges(w.release);
  return { encodedBytes: erc20 ? w.pins.maxEncodedTxBytes : BigInt(Math.min(policy.signedBytes, policy.calldataBytes)),
    gas: erc20 && policy.gas > 24_000_000n ? 24_000_000n : policy.gas,
    gasFor: ranges && ((shape) => quoteOrdinaryExecution(shape, ranges, w.pins.gasReserve)) };
}

function erc20RecoveryInput(w: Wallet, policy: PayerPolicy): Erc20ReturnRecovery {
  const { deployment, calibration, backlog, signingWindows } = recoveryRelease(w);
  return { deployment, calibration, backlog, limits: { ...policy, balance: (1n << 256n) - 1n },
    signingBounds: signingWindows && policy.feeWindowMs !== undefined ? { ...signingWindows, feeWindowMs: policy.feeWindowMs } : undefined,
    ordinaryRanges: readOrdinaryRanges(w.release), ordinaryAttempts: { attemptsBeforeFallback: policy.ordinaryAttemptsBeforeFallback ?? 0n,
      inclusionMs: signingWindows?.ordinaryInclusionMs ?? 0n } };
}

export function walletAdmission(w: Wallet, policy?: PayerPolicy, backup?: string, replacing?: bigint, showPrice?: ReturnAdmission['showPrice']): ReturnAdmission {
  const beforeCertification: ReturnAdmission['beforeCertification'] = backup ? async (rec) => publishReturnBackup(w, rec, backup) : undefined;
  if (w.bridge.admissionMode) {
    if (!policy) return { beforeCertification };
    const { deployment, calibration } = recoveryRelease(w);
    return { b1: { deployment, calibration, limits: { ...policy, balance: (1n << 256n) - 1n },
      feeWindowMs: 0n, ordinaryAttempts: 0n }, showPrice, beforeCertification };
  }
  if (w.pins.b1Admission) {
    if (!policy || policy.feeWindowMs === undefined || !w.pins.b1Admission.fee?.bounds || !w.pins.b1Admission.peak?.bounds) return { beforeCertification };
    const { deployment, calibration } = recoveryRelease(w);
    const ordinary = w.pins.b1Admission.fee.bounds.ordinaryAttempts;
    return { b1: { deployment, calibration, limits: { ...policy, balance: (1n << 256n) - 1n }, ordinaryRanges: readOrdinaryRanges(w.release),
      feeWindowMs: policy.feeWindowMs, ordinaryAttempts: policy.ordinaryAttemptsBeforeFallback ?? (Number.isSafeInteger(ordinary) ? BigInt(ordinary) : 0n) }, showPrice, beforeCertification };
  }
  if (w.bridge.cfg.erc20) return {
    erc20Recovery: policy && w.release.recovery !== undefined ? erc20RecoveryInput(w, policy) : undefined, beforeCertification,
  };
  return {
    ordinaryEnvelope: policy && ordinaryEnvelope(w, policy),
    checkOrdinary: w.release.recovery === undefined && policy === undefined ? undefined : async (rec, gas) => {
      if (!policy) throw new WalletError('PolicyRequired', 'explicit payer limits are required');
      if (w.release.recovery !== undefined) await checkGraph(w, recoveryRelease(w));
      const limits = await limitsOf(w, policy, bytes(rec.payer ?? rec.recipient, 20));
      const fee = gas * limits.currentBid;
      const cap = limits.maxTransactionFee ?? limits.feeBudget;
      if (w.pins.returnReserveSegments < 64n || gas > limits.gas || fee > cap || fee > limits.feeBudget || fee > limits.balance) {
        throw new Nb2Error('CapacityPreflight', 'ordinary return exceeds the payer or reserve limits');
      }
    },
    recover: w.release.recovery === undefined ? undefined : async (rec) => {
      if (!policy) throw new WalletError('PolicyRequired', 'explicit payer limits are required');
      const release = recoveryRelease(w);
      await checkGraph(w, release);
      const payer = bytes(rec.payer ?? rec.recipient, 20);
      const limits = await limitsOf(w, policy, payer, await reservedFees(w, rec, payer, undefined, replacing), replacing,
        await otherErc20Reserves(w, rec, payer));
      const a = uint(rec.a);
      const { segment } = await w.bridge.evm.vaultState(w.bridge.cfg.vault);
      const plan = await preflightRecovery(w.pins.gamma, bytes(rec.source), w.trust, buildParams(w.pins.build),
        release.deployment, release.calibration, limits, { ...release.backlog, signedStart: a, observed: segment },
        rec.sealReceipt ? bytes(rec.sealReceipt) : undefined);
      const calls = BigInt(plan.run.length) + plan.advance.calls + 1n;
      if ((replacing ?? await w.bridge.evm.nonce(payer)) + calls - 1n > limits.maxNonce) {
        throw new Nb2Error('CapacityPreflight', 'recovery schedule exceeds the declared nonce horizon');
      }
      return { generation: hx(release.generation), calls: String(calls), totalFee: String(plan.totalFee),
        runCuts: plan.run.map((quote) => quote.shape.operations), advanceGaps: plan.advance.quote.shape.gaps,
        observed: String(segment < a ? a : segment), progressEnd: String((segment < a ? a : segment) + release.backlog.duringProgress),
        receiptP99Ms: String(release.backlog.receiptP99Ms),
        finalInclusionMs: String(release.backlog.finalInclusionMs), qualifiedForMs: String(release.backlog.qualifiedForMs) };
    },
    beforeCertification,
  };
}

/** Qualify a late ordinary burn for cold continuation under this payer's limits. */
export async function qualifyExistingRecovery(w: Wallet, rec: ReturnRecord, policy: PayerPolicy): Promise<ReturnRecord> {
  const { result } = await reconcileForPayout(w, rec, 'recovery', policy, false);
  if (result.state === 'needs-archive') archiveRequired(result.txHash, result.missing);
  if (result.state === 'vanished') paymentVanished(result.txHash);
  if (result.state === 'route-blocked') routeRequired(result);
  const current = await w.bridge.journal.retForUpdate(rec.returnId);
  if (current?.status === 'paid') return current;
  if (!current?.burned) throw new WalletError('NotPending', 'certify the exact burn before choosing recovery');
  if (hasPeerComplete(w, current) || current.recovery) return current;
  current.recovery = await qualifyLineage(w, current, policy);
  await w.bridge.journal.putReturn(current);
  return current;
}

async function qualifyLineage(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, replacing?: bigint) {
  if (w.pins.b1Admission || w.bridge.admissionMode) {
    const input = walletAdmission(w, policy).b1;
    if (!input) throw new Nb2Error('CapacityPreflight', 'qualified recovery and payer bounds are required');
    return w.bridge.qualifyB1Continuation(rec, w.signer.address, input);
  }
  if (w.bridge.cfg.erc20) {
    const input = erc20RecoveryInput(w, policy);
    await checkGraph(w, recoveryRelease(w));
    input.limits = { ...await limitsOf(w, policy, w.signer.address, await reservedFees(w, rec, w.signer.address, undefined, replacing), replacing,
      await otherErc20Reserves(w, rec, w.signer.address)), maxNonce: policy.maxNonce };
    return w.bridge.qualifyErc20Recovery({ ...rec, payer: hx(w.signer.address) }, input, replacing);
  }
  const qualify = walletAdmission(w, policy, undefined, replacing).recover;
  if (!qualify) throw new Nb2Error('CapacityPreflight', 'qualified recovery release is required');
  return qualify({ ...rec, payer: hx(w.signer.address) });
}

/** After Complete, price only this payer's gap advances and settlement. */
async function qualifySettlement(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, start: bigint, replacing?: bigint) {
  if (w.pins.b1Admission || w.bridge.admissionMode) {
    const input = walletAdmission(w, policy).b1;
    if (!input) throw new Nb2Error('CapacityPreflight', 'qualified recovery and payer bounds are required');
    return w.bridge.qualifyB1Continuation(rec, w.signer.address, input, start);
  }
  const release = recoveryRelease(w);
  await checkGraph(w, release);
  const { segment } = await w.bridge.evm.vaultState(w.bridge.cfg.vault);
  const observed = segment < start ? start : segment;
  const limits = await limitsOf(w, policy, w.signer.address, await reservedFees(w, rec, w.signer.address, undefined, replacing), replacing,
    await otherErc20Reserves(w, rec, w.signer.address));
  const nonce = replacing ?? await w.bridge.evm.nonce(w.signer.address);
  const backlog = { ...release.backlog, signedStart: start, observed, duringProgress: 0n };
  const needed = observed - start + 64n;
  for (let batch = Number(needed < 1024n ? needed : 1024n); batch > 0; batch--) {
    const quote = quoteRecoveryGapBatch(w.bridge.cfg.K, batch, release.calibration, limits);
    if (!quote) continue;
    // The largest quoted batch consumes the fewest gap-advance nonces.
    const calls = recoveryCatchUpCalls(batch, backlog);
    const gapCalls = !w.bridge.cfg.erc20 && observed - start < BigInt(batch) ? 0n : calls;
    const fee = quote.advance.fee * calls + quote.settle.fee;
    if (nonce + gapCalls > limits.maxNonce || (gapCalls > 0n && (fee > limits.feeBudget || fee > limits.balance))) continue;
    return { generation: hx(release.generation), calls: String(calls + 1n), totalFee: String(fee),
      runCuts: [], advanceGaps: batch, observed: String(observed), receiptP99Ms: String(backlog.receiptP99Ms),
      finalInclusionMs: String(backlog.finalInclusionMs), qualifiedForMs: String(backlog.qualifiedForMs) };
  }
  throw new Nb2Error('CapacityPreflight', 'certified Complete needs locally qualified gap and settlement limits');
}

interface Backup {
  version: 1; gamma: string; vaultRuntimeHash: string; pending: ReturnRecord;
  recover?: true; handoff?: 'active'; activePayer?: string; terminal?: string; complete?: PortableComplete;
  checkpoint?: RecoveryJournal; paid?: ReturnRecord['paid'];
}

/** A holder-selected private file. Hard-link publication cannot clobber a changed destination. */
export async function publishReturnBackup(w: Wallet, rec: ReturnRecord, file: string): Promise<void> {
  if (!rec.burnRequest || !rec.certificationLocator) throw new Error('sign the return before exporting a relayer backup');
  const saved = loadRecovery(w, rec);
  const { source, amount, returnId, recipient, a, startHead, fromBlock, sealReceipt, burnTx, burnRequest, certificationLocator } = rec;
  const pending: ReturnRecord = { ...w.bridge.journal.base(), kind: 'return', status: 'burn-requested', sends: [], source, amount, returnId,
    recipient, a, startHead, fromBlock, sealReceipt, burnTx, burnRequest, certificationLocator,
    ...(rec.b1Opening ? { b1Opening: rec.b1Opening, recovery: rec.recovery } : {}),
    ...(rec.recovery?.admission?.mode && { payer: rec.payer }) };
  const endpoint = saved?.complete ?? saved?.cuts.find((item) => item.cut.kind === 'run' && item.state === undefined);
  const complete = endpoint && { seq: endpoint.seq, location: endpoint.location,
    settlement: await w.bridge.retainedSettlementRescue(rec.returnId) ?? saved?.complete?.settlement };

  const payer = boundPayer(rec, saved);
  const ordinary = blockedOrdinary(rec);
  const active = !rec.paid && (saved?.pending || saved?.superseded?.length || (!complete && payer) ||
    (ordinary && (!complete || !saved || !await completedOrdinaryHandoff(w, rec, saved, ordinary.txHash))));
  const copy: Backup = { version: 1, gamma: hx(w.pins.gamma), vaultRuntimeHash: hx(w.pins.vaultRuntimeCodeHash), pending,
    recover: rec.recovery ? true : undefined, handoff: active ? 'active' : undefined,
    activePayer: active && payer ? hx(payer.address) : undefined, terminal: complete ? saved!.evidence : rec.burned, complete,
    paid: rec.paid?.receipt ? rec.paid : undefined };
  const content = JSON.stringify(copy);
  if (existsSync(file)) {
    const existing = lstatSync(file);
    if (!existing.isFile() || (existing.mode & 0o077) !== 0 || readFileSync(file, 'utf8') !== content) {
      throw new Error('backup destination is already occupied');
    }
    fsyncDir(dirname(file));
    return;
  }
  const stage = join(dirname(file), `.nb2-backup-${randomBytes(16).toString('hex')}`);
  try {
    writeDurable(stage, content);
    linkSync(stage, file);
    fsyncDir(dirname(file));
  } finally {
    if (existsSync(stage)) unlinkSync(stage);
  }
}

type ImportEvidence = {
  terminal?: Uint8Array;
  paid?: ReturnRecord['paid'];
  beforeCommit?: Parameters<Wallet['bridge']['importPendingReturn']>[2];
};

/** All wallet return commands pass through this Paid-first gate before qualifying or signing. */
export async function reconcileReturn(w: Wallet, rec: ReturnRecord, policy?: PayerPolicy,
  incoming?: ImportEvidence, resubmit = true): Promise<{ record: ReturnRecord; result: ReconcileResult }> {
  const archive = policy ? readers(w, policy) : [w.bridge.evm];
  if (!incoming) await finishStagedRecovery(w, rec);
  const journal = loadRecovery(w, rec);
  // this wallet's own settlement packets: their hashes are lookup hints, their bytes mark them as ours (never another party's payment)
  const own = [...(journal?.superseded ?? []), ...(journal?.replacedSettlements ?? [])].map((raw) => bytes(raw))
    .filter((raw) => eq(decodeSignedTx(raw).request.to, w.bridge.cfg.vault));
  if (journal?.pending?.cut.kind === 'settle') own.push(bytes(journal.pending.raw));
  const settlements = own.map((raw) => decodeSignedTx(raw).hash);
  const evidence: ReturnEvidence = { paid: incoming?.paid, settlements, own, pending: { recovery: recoveryEmitter(w) },
    readOnly: !resubmit || (!!w.bridge.admissionMode && !journal?.localPacedPayout),
    retryReceiptLimit: w.retryReceiptLimit, b1Renewal: policy?.renewal, b1PayerLimits: policy };
  const paidResult = (record: ReturnRecord): ReconcileResult =>
    record.paid ? { state: 'paid', txHash: bytes(record.paid.txHash, 32), blockNumber: uint(record.paid.blockNumber) }
      : record.paidProof ? { state: 'pending', txHash: bytes(record.paidProof.txHash, 32) } : { state: 'not-paid' };
  let record: ReturnRecord;
  let result: ReconcileResult;
  if (incoming) {
    record = await w.bridge.importPendingReturn(rec, incoming.terminal, incoming.beforeCommit, archive, evidence);
    result = paidResult(record);
  } else {
    result = await w.bridge.reconcile(bytes(rec.returnId, 32), archive, evidence);
    record = (await w.bridge.journal.ret(rec.returnId))!;
  }
  if (result.state === 'paid') retainPayment(w, record, hx(result.txHash));
  return { record, result };
}

export function restoreReturn(w: Wallet, file: string, policy?: PayerPolicy): Promise<ReturnRecord> {
  return importReturn(w, JSON.parse(readFileSync(file, 'utf8')) as Backup, policy);
}

export async function importReturn(w: Wallet, backup: Backup, policy?: PayerPolicy): Promise<ReturnRecord> {
  backup = structuredClone(backup);
  if (backup.version !== 1 || backup.gamma !== hx(w.pins.gamma) || backup.vaultRuntimeHash !== hx(w.pins.vaultRuntimeCodeHash)) {
    throw new WalletError('BadDeployment', 'backup belongs to another installed deployment');
  }
  const terminal = backup.terminal ?? backup.checkpoint?.evidence;
  const endpoint = backup.complete ?? backup.checkpoint?.cuts.find((item) => item.cut.kind === 'run' && item.state === undefined);
  const wantsRecovery = backup.recover === true || backup.pending.recovery !== undefined;
  const archive = policy ? readers(w, policy) : [w.bridge.evm];
  let freshCheckpoint: RecoveryJournal | undefined;
  const { record: selected } = await reconcileReturn(w, backup.pending, policy, {
    terminal: terminal === undefined ? undefined : bytes(terminal),
    paid: backup.paid,
    beforeCommit: async (verified, incoming) => {
      const local = loadRecovery(w, verified);
      const payer = boundPayer(verified, local);
      if (backup.handoff === 'active' && !payer && !local) {
        const address = backup.activePayer ? ` ${hx(bytes(backup.activePayer, 20))}` : '';
        throw new WalletError('NotPending', `active payer handoff is blocked. Resume on the original journal with payer${address} or request a resolved Complete or Paid backup`);
      }
      const held = local && activeRecovery(verified, local);
      let localComplete = !!local?.complete;
      if (local && held && (held.recovery || local.complete)) {
        const release = recoveryRelease(w);
        await checkGraph(w, release);
        const session = await openSession(w, release, held);
        const cursor = await replay(w, session, held, local);
        if (local.pending) {
          try {
            const outcome = await reconcilePendingPacket(w, held, release, session, local, cursor, archive);
            if (outcome.state === 'needs-archive' && !endpoint) archiveRequired(outcome.txHash, outcome.missing);
          } catch (e) {
            if (!endpoint || !(e instanceof Nb2Error && e.rule === 'EvidencePruned')) throw e;
          }
        }
        localComplete = !!cursor.gap;
      }
      if (endpoint) {
        const release = recoveryRelease(w);
        await checkGraph(w, release);
        const session = await openSession(w, release, incoming);
        await verifyComplete(w, session, endpoint);
        if (!localComplete) {
          const ordinary = blockedOrdinary(verified);
          if (ordinary) routeRequired(ordinary);
          const superseded = [...(local?.superseded ?? [])];
          if (local?.pending) superseded.push(local.pending.raw);
          const journal: RecoveryJournal = {
            ...initialJournal(session, incoming, release), complete: { seq: endpoint.seq, location: endpoint.location, settlement: backup.complete?.settlement },
            fees: local?.fees, attempts: local?.attempts, signerEpochs: local?.signerEpochs, ordinaryHandoff: local?.ordinaryHandoff, renewals: local?.renewals, replacedSettlements: local?.replacedSettlements, superseded: superseded.length ? superseded : undefined,
            localPacedPayout: local?.localPacedPayout, signingAttempts: local?.signingAttempts, certifiedFailures: local?.certifiedFailures,
          };
          if ((await w.bridge.journal.ret(verified.returnId))?.burnRequest) saveRecovery(w, verified, journal);
          else freshCheckpoint = journal;
          return verified.b1Opening ? undefined : null;
        }
        return local?.complete && verified.recovery && !verified.b1Opening ? null : undefined;
      }
      // Legacy exports may have a peer Progress or Gap. They never install a peer cursor or plan.
      if (backup.checkpoint?.cuts.length && !local) {
        throw new WalletError('NotPending', 'peer Progress cannot transfer an active payer. Resume on its original journal or request a certified Complete or Paid backup');
      }
      if (local?.complete) return verified.recovery && !verified.b1Opening ? null : undefined;
      if (!verified.recovery && wantsRecovery && policy && !blockedOrdinary(verified)) return qualifyLineage(w, verified, policy);
    },
  });
  if (selected.status === 'paid' || selected.paidProof) return selected;
  if (freshCheckpoint) saveRecovery(w, selected, freshCheckpoint);
  if (selected.status === 'burn-requested') {
    const beforeCertification: ReturnAdmission['beforeCertification'] = w.bridge.admissionMode
      ? (record) => publishReturnBackup(w, record, join(w.dir, `restored-burn-${record.returnId.slice(2)}.json`))
      : undefined;
    await w.bridge.burn(bytes(selected.returnId, 32), undefined, { beforeCertification });
    const { record } = await reconcileReturn(w, selected, policy);
    if (record.status === 'paid') return record;
  }
  const confirmed = (await w.bridge.journal.ret(selected.returnId))!;
  await retainTerminal(w, confirmed);
  return confirmed;
}

/** Another party's payment was seen and is gone from the chain (not pruned): nothing is signed while it is held. */
export function paymentVanished(hash: Uint8Array): never {
  throw new WalletError('EvidenceMissing', `payment ${hx(hash)} by another party was seen and is no longer on the chain (no reader serves it on its canonical chain, ${CERTIFICATION_DEPTH} blocks on); nothing is signed while it is held: it is paid if that transaction lands again, and ${VANISHED_CLAIM_HORIZON} blocks after it was first seen the own payout proceeds`);
}

export function archiveRequired(hash: Uint8Array, missing?: string): never {
  throw new WalletError('EvidenceMissing', `needs archive for exact transaction ${hx(hash)}: the node no longer serves ${missing ?? 'its certified block, receipts or raw transactions'}. Add an archive reader that does, then resume`);
}

function admittedRecoveryLimits(w: Wallet, rec: ReturnRecord): RecoveryLimits {
  const { envelope } = rec.recovery!;
  return {
    gas: envelope ? uint(envelope.gas) : w.pins.userGasLimit,
    signedBytes: envelope?.signedBytes ?? Number(w.pins.maxEncodedTxBytes), calldataBytes: envelope?.calldataBytes ?? 393_216,
    chainId: w.bridge.cfg.chainId, maxNonce: envelope ? uint(envelope.maxNonce) : 0n,
    maxFeePerGas: uint(envelope?.maxFeePerGas ?? rec.recovery!.ordinary?.maxFeePerGas ?? '1'),
    maxPriorityFeePerGas: envelope ? uint(envelope.maxPriorityFeePerGas) : 0n,
    balance: 0n, feeBudget: 0n, worstCaseEnvelope: !envelope,
  };
}

function recoveryPayerPolicy(rec: ReturnRecord, policy: PayerPolicy): PayerPolicy {
  const plan = rec.recovery;
  const caps = plan?.envelope;
  if (!plan?.admission || !caps) return policy;
  const { renewal } = policy;
  const limit = (caller: bigint, admitted: string) => {
    const bound = uint(admitted);
    return caller < bound ? caller : bound;
  };
  return { ...policy,
    gas: limit(policy.gas, caps.gas),
    maxNonce: renewal ? policy.maxNonce : limit(policy.maxNonce, caps.maxNonce),
    ...(renewal ? b1PayoutBid(plan, renewal, policy).caps : {
      maxFeePerGas: limit(policy.maxFeePerGas, caps.maxFeePerGas),
      maxPriorityFeePerGas: limit(policy.maxPriorityFeePerGas, caps.maxPriorityFeePerGas),
    }),
    signedBytes: Math.min(policy.signedBytes, caps.signedBytes), calldataBytes: Math.min(policy.calldataBytes, caps.calldataBytes),
    feeBudget: renewal ? policy.feeBudget : limit(policy.feeBudget, plan.admission.feeBudget ?? plan.totalFee),
    ...(plan.admission.maxTransactionFee && !(plan.admission.mode && renewal) && { maxTransactionFee: limit(
      policy.maxTransactionFee ?? uint(plan.admission.maxTransactionFee), plan.admission.maxTransactionFee) }),
  };
}

async function qualifyRestoredSchedule(w: Wallet, release: ReleaseRecovery, rec: ReturnRecord,
  journal: RecoveryJournal, cursor: Cursor, executionLimits?: RecoveryLimits,
  renewal?: B1PayerRenewal, staleSettlement = false): Promise<{ calls: bigint; fee: bigint; durationMs: bigint }> {
  const held = bytes(rec.source);
  const { runCuts, advanceGaps, observed: admittedObserved, progressEnd, admission } = rec.recovery!;
  if (!cursor.gap) checkSchedule(rec, w.bridge.returnHeadroom(held).operations);
  const { cfg, evm } = w.bridge;
  const payerLimits = executionLimits ?? admittedRecoveryLimits(w, rec);
  const limits = admission && renewal ? { ...payerLimits, ...b1PayoutBid(rec.recovery!, renewal, payerLimits).caps } : payerLimits;
  const gaps = quoteRecoveryGapBatch(cfg.K, advanceGaps, release.calibration, limits, admission?.receiptBytes);
  if (!gaps) {
    throw new Nb2Error('CapacityPreflight', 'portable gap batch or settlement suffix is outside the release limits');
  }
  const confirmedCuts = journal.cuts.filter((item) => item.cut.kind === 'run').length;
  const runFee = cursor.gap ? 0n : checkRemainingRecoveryRuns(held, runCuts, confirmedCuts, release.calibration, limits, !!cfg.erc20, admission?.receiptBytes);
  const covered = cursor?.gap?.cursor?.next ?? uint(rec.a);
  const { segment } = admission ? await w.bridge.verifyWithTrust(async (trust) =>
    evm.vaultHeadAt(cfg, await evm.certifiedExecutionHead(cfg, trust), w.pins.vaultRuntimeCodeHash)) : await evm.vaultState(cfg.vault);
  const observed = segment > covered ? segment : covered;
  const runsLeft = cursor.gap ? 0 : runCuts.length - confirmedCuts;
  const runWindow = admission && w.bridge.b1RemainingRunWindow(runsLeft);
  const bound = renewal && runWindow ? observed + runWindow.arrivals : progressEnd === undefined ? uint(admittedObserved) + release.backlog.duringProgress : uint(progressEnd);
  const running = !cursor?.gap && confirmedCuts < runCuts.length;
  if ((cfg.erc20 || admission) && running && observed > bound) throw new Nb2Error('CapacityPreflight', 'observed arrivals exceed the admitted Run endpoint');
  const remaining = running && bound > observed ? bound - covered : observed - covered;
  const backlog = { ...release.backlog, signedStart: covered, observed,
    duringProgress: running && bound > observed ? bound - observed : 0n };
  const finalArrivals = admission ? uint(admission.finalArrivals) : 0n;
  // The failed settlement leaves coverage unchanged during its own final-inclusion window.
  const projectedEnd = covered + remaining + (staleSettlement ? finalArrivals : 0n);
  const gapCalls = admission ? recoveryCatchUpCalls(advanceGaps, {
    ...backlog, advancePeakSeals: uint(admission.advanceArrivals),
    receiptP99Ms: uint(rec.recovery!.receiptP99Ms!), finalInclusionMs: uint(rec.recovery!.finalInclusionMs!),
    finalPeakSeals: finalArrivals, qualifiedForMs: uint(rec.recovery!.qualifiedForMs!),
  }, { covered, observed, progressEnd: projectedEnd }) : recoveryCatchUpCalls(advanceGaps, backlog);
  return { calls: BigInt(running ? runCuts.length - confirmedCuts : 0) + gapCalls + 1n,
    fee: runFee + gapCalls * gaps.advance.fee + gaps.settle.fee,
    durationMs: (runWindow ? BigInt(runWindow.durationMs) : 0n) +
      gapCalls * uint(rec.recovery!.receiptP99Ms ?? String(backlog.receiptP99Ms)) +
      uint(rec.recovery!.finalInclusionMs ?? String(backlog.finalInclusionMs)) };
}

function checkpointGas(w: Wallet, release: ReleaseRecovery, record: ReturnRecord) {
  const plan = record.recovery!;
  if (!plan.envelope && !plan.ordinary) return undefined;
  const limits = admittedRecoveryLimits(w, record);
  const run = quoteScheduledRecoveryRuns(bytes(record.source), plan.runCuts, 0, release.calibration, limits, !!w.bridge.cfg.erc20, plan.admission?.receiptBytes);
  const gaps = quoteRecoveryGapBatch(w.bridge.cfg.K, plan.advanceGaps, release.calibration, limits, plan.admission?.receiptBytes);
  if (!gaps) throw new Nb2Error('CapacityPreflight', 'admitted gap batch or settlement suffix is outside the release limits');
  const advances = uint(plan.calls) - BigInt(run.length) - remainingOrdinaryAttempts(plan) - 1n;
  if (advances < 0n) throw new Nb2Error('CapacityPreflight', 'admitted call count does not cover the recovery schedule');
  return (completed: bigint) => {
    const done = completed > BigInt(run.length) ? completed - BigInt(run.length) : 0n;
    const left = done < advances ? advances - done : 0n;
    return run.slice(Number(completed)).reduce((gas, item) => gas + item.gas, left * gaps.advance.gas + gaps.settle.gas);
  };
}

type Cut = { kind: 'run'; count: number } | { kind: 'advance'; gaps: string[] } | { kind: 'settle'; gaps: string[] };
interface Location { txHash: string; blockNumber: string; blockHash: string; txIndex: string; logIndex: string; proof: string }
interface PortableComplete { seq: string; location: Location; settlement?: ReturnType<typeof b1SettlementFields> & { settlementNonce?: string } }
interface RecoverySigningAttempt {
  payer: string;
  request: { chainId: string; nonce: string; to: string; data: string; gas: string; maxFeePerGas: string; maxPriorityFeePerGas: string };
  window?: ReturnType<typeof b1SettlementFields>;
  cut: Cut;
  priorSeq: string;
  terms: string;
  renewal?: string;
  txHash?: string;
  raw?: string;
}
interface RecoveryJournal {
  version: 1;
  /** A packet the bridge-receipt limit refused (bft-core#1355): the digest of its exact simulated inputs, kept across resume. */
  receiptLimit?: { key: string; length?: number; limit: number };
  session: string; pageRoot: string; evidence: string; evidenceBytes: number; generation: string;
  complete?: PortableComplete;
  fees?: string;
  attempts?: string[];
  signerEpochs?: Record<string, string>;
  renewals?: Record<string, string[]>;
  /** Earlier payout bytes replaced at the same payer nonce. Reconcile them without resubmitting. */
  replacedSettlements?: string[];
  /** Set only on this wallet's original burn path. A peer backup never grants signing authority. */
  localPacedPayout?: true;
  /** Presence means the signer may have released the exact request, even without returned bytes. */
  signingAttempts?: RecoverySigningAttempt[];
  certifiedFailures?: Record<string, { payer: string; hash: string; fee: string }>;
  /** The ordinary send whose free nonce was used for the first continuation packet. */
  ordinaryHandoff?: string;
  /** Signed local attempts whose work has been superseded by a certified peer cursor. */
  superseded?: string[];
  cuts: { cut: Exclude<Cut, { kind: 'settle' }>; location: Location; seq: string; nonce: string; priorSeq: string; state?: string; endpoint?: string; head?: string }[];
  pending?: { cut: Cut; raw: string; txHash: string; nonce: string; priorSeq: string; failureProofReads?: number; failureBlock?: string };
  settled?: { paidTx: string; submitted?: RecoveryJournal['pending'] };
}
/**
 * The exact simulation of a recovery packet against the bridge-receipt limit (bft-core#1355). A refusal is recorded for that packet's
 * inputs in the recovery journal and repeated locally until the inputs change or the wallet retries deliberately
 * (`Wallet.retryReceiptLimit`); a pass clears it. Any other simulation failure refuses signing too.
 */
async function recoveryReceiptPreflight(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal, from: Uint8Array,
  request: TxRequest): Promise<void> {
  const key = w.bridge.receiptLimitKey(from, request);
  if (journal.receiptLimit?.key === key && !w.retryReceiptLimit) {
    throw new WalletError('ReceiptLimit', `this packet was refused by the bridge-receipt limit (${journal.receiptLimit.length ?? '?'} > `
      + `${journal.receiptLimit.limit} bytes); it is not retried unchanged: retry deliberately once conditions change`);
  }
  // the marker stays until the finalized check of this attempt also passes (recordReceiptRefusal(..., final)): an interrupted retry keeps it
  await recordReceiptRefusal(w, rec, journal, from, request,
    () => w.bridge.preflightReceiptLimit(rec, from, request, true, false, isPacedSettlement(w, request)));
}

async function recoveryImportPreflight(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal, from: Uint8Array,
  request: TxRequest, epoch: bigint): Promise<void> {
  await recordReceiptRefusal(w, rec, journal, from, request,
    () => w.bridge.evm.checkReturnImport(w.bridge.cfg, epoch, { ...request, from }, isPacedSettlement(w, request)), true);
}

async function recordReceiptRefusal(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal, from: Uint8Array, request: TxRequest,
  check: () => Promise<void>, final = false): Promise<void> {
  try {
    await check();
    // the last check of an attempt passed: only now is a recorded refusal cleared
    if (final && journal.receiptLimit) {
      delete journal.receiptLimit;
      saveRecovery(w, rec, journal);
    }
  } catch (e) {
    if (e instanceof WalletError && e.reason === 'ReceiptLimit') {
      const limit = receiptLimitOf(e.cause);
      journal.receiptLimit = { key: w.bridge.receiptLimitKey(from, request), length: limit?.length, limit: limit?.limit ?? 4083 };
      saveRecovery(w, rec, journal);
    }
    throw e;
  }
}

async function savedSettlementIsStale(settlement: boolean, check: () => Promise<void>): Promise<boolean> {
  try { await check(); }
  catch (error) {
    if (settlement && error instanceof Nb2Error && error.rule === 'StaleEndpoint') return true;
    throw error;
  }
  return false;
}

const pathOf = (w: Wallet, rec: ReturnRecord): string => {
  bytes(rec.returnId, 32);
  return join(w.dir, `recovery-${rec.returnId.slice(2)}.json`);
};
function loadRecovery(w: Wallet, rec: ReturnRecord): RecoveryJournal | undefined {
  const path = pathOf(w, rec);
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : undefined;
}

function recoveryPackets(saved?: RecoveryJournal): string[] {
  const raw = [...(saved?.attempts ?? []), ...(saved?.superseded ?? []), ...(saved?.replacedSettlements ?? [])];
  if (saved?.pending) raw.push(saved.pending.raw);
  if (saved?.settled?.submitted) raw.push(saved.settled.submitted.raw);
  return raw;
}

async function checkRecoveryPayerFees(journal: Wallet['bridge']['journal'], chainId: bigint,
  record: ReturnRecord, saved?: RecoveryJournal): Promise<void> {
  if (uint(saved?.fees ?? '0') !== 0n) unsupportedErc20Return();
  for (const raw of recoveryPackets(saved)) await journal.requireIndexedPayerSend(chainId, record, bytes(raw));
}

/** Recover the exact signed packet even if the process stopped while writing its index or sidecar. */
async function finishStagedRecovery(w: Wallet, rec: ReturnRecord): Promise<void> {
  const index = w.bridge.journal;
  const staged = await index.stagedB1Payout(rec.returnId);
  if (staged?.route !== 'recovery') return;
  const next = staged.continuation as RecoveryJournal;
  const raw = bytes(staged.raw);
  const tx = decodeSignedTx(raw);
  const current = (await index.retForUpdate(rec.returnId))!;
  const pending = next.pending?.raw === staged.raw && next.pending?.txHash === hx(tx.hash);
  const lower = next.superseded?.includes(staged.raw) && next.signerEpochs?.[hx(tx.hash)] !== undefined;
  if (!current?.recovery?.admission || (!pending && !lower) || tx.request.chainId !== w.bridge.cfg.chainId) {
    throw new WalletError('BadInput', 'staged recovery payout does not match the return');
  }
  const payer = executionPayerOf(current);
  if (payer && !eq(payer, tx.from)) throw new WalletError('NotPending', 'staged recovery payout has a different execution payer');
  if (w.bridge.cfg.erc20 || current.recovery.admission.baseFeeRule === 'd2-deployment-bound') await index.retainPayerSend(current, raw);
  await index.indexDurableSend(raw);
  if (!current.executionPayer) {
    current.executionPayer = hx(tx.from);
    await index.putReturn(current);
  }
  saveRecovery(w, rec, next);
  if (next.signingAttempts?.at(-1)?.txHash === hx(tx.hash)) backupRecoverySigningAttempts(w, rec, next);
  await index.clearB1Payout(rec.returnId, staged);
}

/** Reconcile the wallet's recovery files with the SDK's durable payer state. */
export async function checkLocalRecoverySends(w: Wallet): Promise<void> {
  const { journal, cfg } = w.bridge;
  if (cfg.erc20) {
    for (const { record, chainId } of await journal.erc20Returns(cfg.chainId)) {
      await checkRecoveryPayerFees(journal, chainId, record, loadRecovery(w, record));
    }
  }
  if (w.pins.b1Admission || w.bridge.admissionMode) {
    for (const { record } of await journal.allReturns()) {
      if (record.domain === hx(w.bridge.domain)) await finishStagedRecovery(w, record);
      for (const raw of recoveryPackets(loadRecovery(w, record))) {
        const packet = bytes(raw);
        if (!cfg.erc20 && record.domain === hx(w.bridge.domain) && record.recovery?.admission?.baseFeeRule === 'd2-deployment-bound') {
          const { from, request } = decodeSignedTx(packet);
          const payer = executionPayerOf(record);
          if (request.chainId === cfg.chainId && (!payer || eq(payer, from))) await journal.retainPayerSend(record, packet);
        }
        await journal.indexDurableSend(packet);
      }
    }
  }
}

export function hasPeerComplete(w: Wallet, rec: ReturnRecord): boolean {
  return loadRecovery(w, rec)?.complete !== undefined;
}

function saveRecovery(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal): void {
  writeDurable(pathOf(w, rec), JSON.stringify(journal));
}

function recoverySigningRequest({ request }: RecoverySigningAttempt): TxRequest {
  return { chainId: uint(request.chainId), nonce: uint(request.nonce), to: bytes(request.to, 20), data: bytes(request.data),
    gas: uint(request.gas), value: 0n, maxFeePerGas: uint(request.maxFeePerGas), maxPriorityFeePerGas: uint(request.maxPriorityFeePerGas) };
}

function backupRecoverySigningAttempts(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal): void {
  const authorization = join(w.dir, `backup-${rec.returnId.slice(2)}.txt`);
  const path = existsSync(authorization) ? readFileSync(authorization, 'utf8') : pathOf(w, rec);
  const file = `${path}.payout-attempts.json`;
  const genesis = hx(w.bridge.cfg.executionGenesis);
  if (existsSync(file)) {
    const stat = lstatSync(file);
    if (!stat.isFile() || (stat.mode & 0o077) !== 0) throw new Error('payout attempt backup is not a private file');
    const saved = JSON.parse(readFileSync(file, 'utf8'));
    if (saved.version !== 1 || saved.returnId !== rec.returnId || saved.burnTx !== rec.burnTx || saved.genesis !== genesis) {
      throw new Error('payout attempt backup belongs to another return');
    }
  }
  writeDurable(file, JSON.stringify({ version: 1, returnId: rec.returnId, burnTx: rec.burnTx,
    genesis, attempts: journal.signingAttempts, failed: journal.certifiedFailures }));
}

function preparePacedSigning(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal, request: TxRequest,
  cut: Cut, priorSeq: string, policy: PayerPolicy, window?: RecoverySigningAttempt['window'], replay?: RecoverySigningAttempt) {
  const { feeBudget, maxNonce, maxFeePerGas, maxPriorityFeePerGas, maxTransactionFee } = recoveryPayerPolicy(rec, policy);
  const { renewal } = policy;
  const attempt = replay ?? { payer: hx(w.signer.address), priorSeq, cut,
    request: { chainId: String(request.chainId), nonce: String(request.nonce), to: hx(request.to), data: hx(request.data), gas: String(request.gas),
      maxFeePerGas: String(request.maxFeePerGas), maxPriorityFeePerGas: String(request.maxPriorityFeePerGas) },
    terms: JSON.stringify({ feeBudget, maxNonce, maxFeePerGas, maxPriorityFeePerGas, maxTransactionFee, renewal },
      (_key, value) => typeof value === 'bigint' ? String(value) : value),
    window: window && { inclusionBlock: window.inclusionBlock, paidBlock: window.paidBlock, expiresMs: window.expiresMs },
    renewal: renewal && b1PayerRenewalId(renewal, policy) };
  if (!replay) (journal.signingAttempts ??= []).push(attempt);
  backupRecoverySigningAttempts(w, rec, journal);
  saveRecovery(w, rec, journal);
  return attempt;
}

function initialJournal(s: RecoverySession, rec: ReturnRecord, release: ReleaseRecovery): RecoveryJournal {
  const evidence = evidenceOf(bytes(rec.burned!));
  return { version: 1, session: hx(s.id), pageRoot: hx(s.pageRoot), generation: hx(release.generation),
    evidence: hx(evidence), evidenceBytes: evidence.length, cuts: [] };
}

/** Commit the terminal continuation identity as soon as burn certification succeeds. */
export async function retainTerminal(w: Wallet, rec: ReturnRecord, locallyBurned = false): Promise<void> {
  if (!rec.recovery || loadRecovery(w, rec) || (w.bridge.cfg.erc20 && executionPayerOf(rec))) return;
  const release = recoveryRelease(w);
  const session = await openSession(w, release, rec);
  const journal = initialJournal(session, rec, release);
  if (locallyBurned && w.bridge.admissionMode && existsSync(join(w.dir, `backup-${rec.returnId.slice(2)}.txt`))) journal.localPacedPayout = true;
  saveRecovery(w, rec, journal);
}

const sessions = new WeakMap<Wallet, { burned: string; generation: string; trust: TrustInput; session: RecoverySession }>();

async function openSession(w: Wallet, release: ReleaseRecovery, rec: ReturnRecord): Promise<RecoverySession> {
  const generation = hx(release.generation);
  if ((rec.recovery && rec.recovery.generation !== generation) || !rec.burned) throw new WalletError('BadDeployment', 'return belongs to another generation or is uncertified');
  const cached = sessions.get(w);
  const trust = await w.bridge.verifyWithTrust(async (trust) => trust);
  let session = cached?.burned === rec.burned && cached.generation === generation && cached.trust === trust ? cached.session : undefined;
  if (session === undefined) {
    const authority = new RecoveryAuthority(trust, async (next) => w.persistAuthority(next));
    session = await RecoverySession.create(w.pins.gamma, evidenceOf(bytes(rec.burned)), authority, buildParams(w.pins.build), release.deployment);
  }
  if (rec.eta !== hx(session.redemptionId)) throw new WalletError('BadInput', 'continuation session has the wrong redemption ID');
  sessions.set(w, { burned: rec.burned, generation, trust, session });
  return session;
}

function checkSchedule(rec: ReturnRecord, operations: number): void {
  const { runCuts, advanceGaps } = rec.recovery!;
  if (!Array.isArray(runCuts) || runCuts.length > operations ||
    runCuts.some((count) => !Number.isSafeInteger(count) || count < 1 || count > 16) ||
    runCuts.reduce((sum, count) => sum + count, 0) !== operations ||
    !Number.isSafeInteger(advanceGaps) || advanceGaps < 1 || advanceGaps > 1024) {
    throw new Error('admitted schedule does not cover the certified lineage');
  }
}

interface Cursor { from: number; prior?: { seq: bigint; receipt: Uint8Array }; gap?: GapPrior }

function matches(r: RecoveryReceipt, saved: Location): boolean {
  return String(r.blockNumber) === saved.blockNumber && hx(r.blockHash) === saved.blockHash &&
    String(r.txIndex) === saved.txIndex && String(r.logIndex) === saved.logIndex;
}
function location(tx: string, r: RecoveryReceipt): Location {
  return { txHash: tx, blockNumber: String(r.blockNumber), blockHash: hx(r.blockHash), txIndex: String(r.txIndex),
    logIndex: String(r.logIndex), proof: hx(r.encoded) };
}
async function packetOf(s: RecoverySession, trust: TrustInput, rec: ReturnRecord, c: Cursor, cut: Cut) {
  if (cut.kind === 'run') {
    if (c.gap) throw new Error('lineage is already complete');
    return s.run(c.from, cut.count, trust, c.prior);
  }
  if (!c.gap || !c.prior) throw new Error('gap cut requires a certified Complete or Gap');
  const head = !c.gap.cursor && cut.gaps.length ? bytes(rec.startHead, 32) : undefined;
  return s.gaps(cut.kind === 'advance' ? 'advanceGaps' : 'redeemRecovered', trust, c.prior.receipt,
    c.gap, cut.gaps.map((g) => bytes(g)), head);
}

function activeRecovery(rec: ReturnRecord, journal: RecoveryJournal): ReturnRecord {
  return journal.complete ? { ...rec, burned: journal.evidence, recovery: rec.recovery?.admission ? rec.recovery : undefined } : rec;
}

async function verifyComplete(w: Wallet, s: RecoverySession, endpoint: PortableComplete): Promise<Cursor> {
  bytes(endpoint.location.txHash, 32);
  const seq = uint(endpoint.seq);
  const receipt = await w.bridge.verifyWithTrust((trust) => s.verifyComplete(trust, bytes(endpoint.location.proof), seq));
  if (!matches(receipt, endpoint.location)) throw new Error('Complete locator disagrees with its authenticated receipt');
  return { from: s.operationCount, prior: { seq, receipt: receipt.encoded }, gap: { seq } };
}

async function replay(w: Wallet, s: RecoverySession, rec: ReturnRecord, journal: RecoveryJournal): Promise<Cursor> {
  const evidence = evidenceOf(bytes(rec.burned!));
  if (journal.version !== 1 || journal.evidenceBytes !== evidence.length || journal.session !== hx(s.id) || journal.pageRoot !== hx(s.pageRoot) || journal.generation !== hx(recoveryRelease(w).generation) ||
    journal.evidence !== hx(evidence)) throw new Error('recovery journal does not bind the certified evidence');
  if (!journal.complete) checkSchedule(rec, s.operationCount);
  const cursor = journal.complete ? await verifyComplete(w, s, journal.complete) : { from: 0 };
  const progressRecord = await recoveryProgressRecord(w, rec, journal);
  const gasAfter = progressRecord && (journal.complete || journal.cuts.length) ? checkpointGas(w, recoveryRelease(w), progressRecord) : undefined;
  let completed = BigInt(journal.complete ? progressRecord?.recovery?.runCuts.length ?? 0 : 0);
  if (completed && progressRecord && journal.complete) {
    const location = journal.complete.location;
    await w.bridge.journal.indexRecoveryProgress(w.bridge.cfg.chainId, progressRecord, completed,
      { blockNumber: uint(location.blockNumber), blockHash: bytes(location.blockHash, 32) }, gasAfter?.(completed));
  }
  for (const [i, item] of journal.cuts.entries()) {
    if (item.cut.kind === 'run' && item.cut.count !== rec.recovery!.runCuts[i]) throw new Error('portable cut disagrees with the admitted schedule');
    // The saved transaction hash is a lookup hint. The certificate binds the receipt index.
    bytes(item.location.txHash, 32);
    if (uint(item.priorSeq) !== (cursor.prior?.seq ?? 0n)) throw new Error('checkpoint has the wrong preceding sequence');
    uint(item.nonce);
    const packet = await w.bridge.verifyWithTrust((trust) => packetOf(s, trust, rec, cursor, item.cut));
    if (!packet.event) throw new Error('settlement is reconciled through the vault Paid receipt');
    const event = packet.event;
    const receipt = await w.bridge.verifyWithTrust((trust) => s.verifyEvent(trust, bytes(item.location.proof), event));
    if (!matches(receipt, item.location)) throw new Error('checkpoint locator disagrees with its authenticated receipt');
    advanceCursor(cursor, packet, receipt.encoded);
    const state = 'state' in packet && packet.state ? hx(packet.state) : undefined;
    if (item.seq !== String(cursor.prior!.seq) || item.state !== state ||
      item.endpoint !== (cursor.gap?.cursor && String(cursor.gap.cursor.next)) ||
      item.head !== (cursor.gap?.cursor && hx(cursor.gap.cursor.head))) throw new Error('saved checkpoint disagrees with the authenticated cut');
    if (progressRecord && (item.cut.kind === 'run' || item.cut.gaps.length === progressRecord.recovery!.advanceGaps)) {
      completed++;
      await w.bridge.journal.indexRecoveryProgress(w.bridge.cfg.chainId, progressRecord, completed, receipt, gasAfter?.(completed), cursor.gap?.cursor?.next);
    }
  }
  return cursor;
}

async function recoveryProgressRecord(w: Wallet, rec: ReturnRecord, journal: RecoveryJournal): Promise<ReturnRecord | undefined> {
  if (!w.bridge.cfg.erc20 && !rec.recovery?.admission) return;
  const record = journal.complete ? await w.bridge.journal.ret(rec.returnId) : rec;
  if (record?.recovery) return record;
}

/** A receipt authenticates the cursor; its transaction must separately prove who used the nonce. */
async function completedOrdinaryHandoff(w: Wallet, rec: ReturnRecord, saved: RecoveryJournal, hash: Uint8Array): Promise<boolean> {
  if (saved.ordinaryHandoff !== hx(hash)) return false;
  try {
    const old = decodeSignedTx(bytes(rec.sends.at(-1)!.raw));
    const cut = saved.cuts.find((item) => item.nonce === String(old.request.nonce));
    if (!cut) return false;
    const release = recoveryRelease(w);
    const active = activeRecovery(rec, saved);
    const session = await openSession(w, release, active);
    if (!(await replay(w, session, active, saved)).gap) return false;
    const { blockHash, txHash, txIndex } = cut.location;
    const raw = await w.bridge.evm.transactionAt(bytes(blockHash, 32), uint(txIndex), bytes(txHash, 32));
    const mined = decodeSignedTx(raw);
    return eq(mined.from, old.from) && mined.request.nonce === old.request.nonce &&
      eq(mined.request.to, release.deployment.recovery);
  } catch {
    // Keep the export payer-bound if the proof or exact transaction is unavailable.
    return false;
  }
}

function advanceCursor(cursor: Cursor, packet: Awaited<ReturnType<typeof packetOf>>, receipt: Uint8Array): void {
  const seq = (cursor.prior?.seq ?? 0n) + 1n;
  cursor.prior = { seq, receipt };
  if ('end' in packet) {
    cursor.from = packet.end;
    if (packet.event.kind === 'complete') cursor.gap = { seq };
  } else {
    cursor.gap = { seq, cursor: { next: packet.next, head: packet.head! } };
  }
}

function readers(w: Wallet, policy: PayerPolicy): EvmReader[] {
  return [w.bridge.evm, ...policy.archives.map((url) => new EvmReader(readRetrying(new HttpJsonRpc(url))))];
}


function definitiveArchiveError(e: unknown): boolean {
  return e instanceof WalletError && (e.reason === 'AlreadyPaid' || e.reason === 'TrustInput');
}

type CertifiedExecutionHead = Awaited<ReturnType<EvmReader['certifiedExecutionHead']>>;

/** Retain the newest certified execution anchor for this deployment, even if its proof is unavailable. */
function retainCheckpointAnchor(w: Wallet, block: CertifiedExecutionHead, candidates: readonly CertifiedExecutionHead[]): void {
  const path = join(w.dir, `checkpoint-anchor-${hx(w.bridge.domain).slice(2)}.json`);
  const { number } = block.header;
  if (existsSync(path)) {
    const previous = JSON.parse(readFileSync(path, 'utf8'));
    const height = uint(previous.height);
    const hash = bytes(previous.hash, 32);
    if (number < height) throw new WalletError('EvidenceMissing', `certified execution head is behind the retained checkpoint anchor at block ${height}`);
    if (candidates.some((candidate) => candidate.header.number === height && !eq(candidate.hash, hash))) {
      throw new WalletError('ProviderFault', 'conflicting certified execution heads at the retained checkpoint anchor');
    }
    if (number === height) return;
  }
  writeDurable(path, JSON.stringify({ height: String(number), hash: hx(block.hash) }));
}

/** Select the newest authenticated block independently of which reader supplies its storage proof. */
async function checkpointHistory(w: Wallet, rec: ReturnRecord, session: RecoverySession, archive: readonly EvmReader[],
  start: bigint, head: Uint8Array, limit: number) {
  const cfg = w.bridge.cfg;
  const candidates: CertifiedExecutionHead[] = [];
  let block: CertifiedExecutionHead | undefined;
  let failed: unknown;
  for (const reader of archive) {
    let candidate;
    try {
      candidate = await w.bridge.verifyWithTrust((trust) => reader.certifiedExecutionHead(cfg, trust));
    } catch (e) {
      if (definitiveArchiveError(e)) throw e;
      failed ??= e;
      continue;
    }
    if (block?.header.number === candidate.header.number && !eq(block.hash, candidate.hash)) {
      throw new WalletError('ProviderFault', 'conflicting certified execution heads');
    }
    candidates.push(candidate);
    if (!block || candidate.header.number > block.header.number) block = candidate;
  }
  if (!block) throw failed ?? new WalletError('EvidenceMissing', 'no certified execution head for checkpoint preflight');
  retainCheckpointAnchor(w, block, candidates);
  let anchor: CertifiedVaultHead | undefined;
  for (const reader of archive) {
    try {
      anchor = await reader.vaultHeadAt(cfg, block, w.pins.vaultRuntimeCodeHash);
      break;
    } catch (e) {
      // A reader without eth_getProof can still supply the authenticated header and archives.
      failed = e;
    }
  }
  if (!anchor) throw new WalletError('EvidenceMissing', `checkpoint preflight needs a certified vault state proof at block ${block.header.number}: ${String(failed)}`);
  // A newer seal can already be visible in execution while its child certificate is pending.
  // An unsigned observation may make us wait, but never shortens the authenticated endpoint.
  const observed = await w.bridge.evm.vaultState(cfg.vault);
  if (observed.segment > anchor.segment) throw new WalletError('CompanionUnknown', 'the newest visible vault seal is not certified yet');
  return gapHistory(w, rec, session, archive, start, head, anchor, limit);
}

async function checkCheckpointArchive(w: Wallet, rec: ReturnRecord, session: RecoverySession, archive: readonly EvmReader[],
  cursor?: GapPrior['cursor'], expected: readonly string[] = []): Promise<void> {
  const { gaps } = await checkpointHistory(w, rec, session, archive, cursor?.next ?? uint(rec.a), cursor?.head ?? bytes(rec.startHead, 32), expected.length);
  if (gaps.length !== expected.length || gaps.some((proof, i) => hx(proof) !== expected[i])) {
    throw new Nb2Error('SegmentLog', 'pending advance does not match the certified archive suffix');
  }
}

/** Check the entire suffix before retaining witnesses. A numeric endpoint is a terminal settlement hint only. */
async function gapHistory(w: Wallet, rec: ReturnRecord, session: RecoverySession, archive: readonly EvmReader[],
  start: bigint, startHead: Uint8Array, anchor: bigint | CertifiedVaultHead, limit: number): Promise<{ endpoint: bigint; gaps: Uint8Array[] }> {
  const state = typeof anchor === 'bigint' ? undefined : anchor;
  const endpoint = typeof anchor === 'bigint' ? anchor : anchor.segment;
  if (endpoint < start) throw new WalletError('NotPending', 'vault endpoint is behind the certified cursor');
  const { vault, K } = w.bridge.cfg;
  const from = uint(rec.fromBlock);
  const rowsOf = async (reader: EvmReader, end: bigint) => {
    const rows = await reader.segmentLogs(vault, from, start, end);
    if (BigInt(rows.length) !== end - start) throw new WalletError('EvidenceMissing', 'the archived segment range is incomplete');
    return rows;
  };
  let unavailable: unknown;
  let invalid: unknown;
  let oversized: Nb2Error | undefined;
  const tryFold = async (end: bigint): Promise<Uint8Array[] | undefined> => {
    if (end === start) return state ? session.archivedGapsAtHead(start, startHead, [], state, limit) : [];
    for (const reader of archive) {
      try {
        const rows = await rowsOf(reader, end);
        const logs = rows.map((log) => ({ index: beInt(log.topics[1]), data: log.data }));
        if (state) return await session.archivedGapsAtHead(start, startHead, logs, state, limit);
        const last = rows.at(-1)!;
        // Only the terminal seal needs a UC-backed receipt. Its authenticated head
        // commits to all earlier roots in the consecutive fold.
        const seal = await reader.receiptProof(last.transactionHash, vault, TOPIC.SegmentSealed, true, { topics: last.topics });
        return await w.bridge.verifyWithTrust((trust) => session.archivedGaps(trust, start, startHead, logs, seal.encoded, limit));
      } catch (e) {
        if (definitiveArchiveError(e)) throw e;
        if (e instanceof Nb2Error && e.rule === 'SealReceipt' && e.innermost === 'InputTooLarge') oversized ??= e;
        else if ((e instanceof Nb2Error && (e.rule === 'SegmentLog' || (e.rule === 'SealReceipt' && !e.retryable))) ||
          (e instanceof WalletError && e.reason === 'ProviderFault')) invalid ??= e;
        else unavailable ??= e;
      }
    }
  };

  const folded = await tryFold(endpoint);
  if (folded) return { endpoint, gaps: folded };
  if (!state && oversized) {
    // Only terminal settlement checks the omitted segment in the vault's previous buffer.
    const previous = await tryFold(endpoint - 1n);
    if (previous) return { endpoint: endpoint - 1n, gaps: previous };
  }
  if (invalid !== undefined) throw invalid;

  // An unavailable fold can still be recovered from individual certified seals.
  // Verify every slice before returning even the first packet's witnesses.
  for (const reader of archive) {
    try {
      const rows = await rowsOf(reader, endpoint);
      const gaps: Uint8Array[] = [];
      let before = startHead;
      for (let i = 0; i < rows.length; i += 1024) {
        const proofs: Uint8Array[] = [];
        for (const log of rows.slice(i, i + 1024)) {
          proofs.push((await reader.receiptProof(log.transactionHash, vault, TOPIC.SegmentSealed, true, log)).encoded);
        }
        const at = start + BigInt(i);
        const paths = await w.bridge.verifyWithTrust((trust) => session.certifiedGaps(trust, at, before, proofs));
        before = foldHistory(w.bridge.domain, K, session.redemptionId, at, before, paths);
        gaps.push(...paths.slice(0, Math.max(0, limit - gaps.length)));
      }
      if (state && !eq(before, state.head)) throw new Nb2Error('SegmentLog', 'certified seals do not fold to the certified vault head');
      return { endpoint, gaps };
    } catch (e) {
      if (definitiveArchiveError(e)) throw e;
      unavailable ??= e;
    }
  }
  throw oversized ?? unavailable ?? new WalletError('EvidenceMissing', 'no certified vault head for the archived segments');
}

export type PacketResult = { state: 'checkpoint' | 'retry'; txHash: Uint8Array };
export type RecoveryResult = Exclude<ReconcileResult, { state: 'not-paid' }> | PacketResult | SettlementWaitingResult;

function retainPayment(w: Wallet, rec: ReturnRecord, txHash: string): void {
  const saved = loadRecovery(w, rec);
  if (!saved || saved.settled) return;
  saved.settled = { paidTx: txHash, submitted: saved.pending };
  delete saved.pending;
  saveRecovery(w, rec, saved);
}

type RouteBlocked = Extract<ReconcileResult, { state: 'route-blocked' }>;

function boundPayer(rec: ReturnRecord, journal?: RecoveryJournal) {
  const cold = recoveryPackets(journal)[0];
  const raw = rec.sends[0]?.raw ?? cold;
  const first = raw && decodeSignedTx(bytes(raw));
  const intent = journal?.signingAttempts?.[0];
  const address = executionPayerOf(rec) ?? (first ? first.from : intent && bytes(intent.payer, 20));
  if (address && cold && !eq(address, decodeSignedTx(bytes(cold)).from)) {
    throw new WalletError('BadInput', 'execution payer disagrees with the first signed recovery packet');
  }
  if (address) return { address, txHash: first ? first.hash : bytes(rec.returnId, 32), route: cold || intent ? 'recovery' as const : 'ordinary' as const };
}

function blockedOrdinary(rec: ReturnRecord): RouteBlocked | undefined {
  const send = rec.sends.at(-1);
  if (send && !rec.sends.some((prior) => prior.nonce === send.nonce && prior.failed)) return { state: 'route-blocked', route: 'ordinary', txHash: decodeSignedTx(bytes(send.raw)).hash };
}

export function routeRequired(result: RouteBlocked): never {
  if (result.payer) throw new WalletError('NotPending', `return is bound to payer ${hx(result.payer)}. Reopen the original journal with that payer`);
  throw new WalletError('NotPending', `route blocked by ${result.route} transaction ${hx(result.txHash)}. Resume that route with its payer and reconcile the exact send before switching routes`);
}

const recoverySelector = (method: string) => HE(ascii(`${method}(bytes)`)).subarray(0, 4);
const checkpointSelectors = [recoverySelector('run'), recoverySelector('advanceGaps')];
const settlementSelector = recoverySelector('redeemRecovered');

function isPacedSettlement(w: Wallet, request: TxRequest): boolean {
  return w.bridge.pacedSettlement &&
    eq(request.to, w.bridge.cfg.vault) && eq(request.data.subarray(0, 4), settlementSelector);
}

/** A certified event authenticates the cursor. Check nonce consumption independently. */
async function lowerRecoverySend(w: Wallet, rec: ReturnRecord, journal?: RecoveryJournal) {
  const raw = [...(journal?.superseded ?? []), ...(journal?.attempts ?? [])];
  if (!raw.length) return;
  const evm = w.bridge.evm;
  const block = await evm.saneHead();
  const sends = raw.map((signed) => ({ ...decodeSignedTx(bytes(signed)), raw: bytes(signed) }));
  sends.sort(({ request: a }, { request: b }) => {
    if (a.nonce !== b.nonce) return a.nonce < b.nonce ? -1 : 1;
    if (!rec.recovery?.admission || a.maxFeePerGas === b.maxFeePerGas) return 0;
    return a.maxFeePerGas > b.maxFeePerGas ? -1 : 1;
  });
  const mined = new Map<string, bigint>();
  for (const send of sends) {
    const payer = hx(send.from);
    const nonce = mined.get(payer) ?? await evm.nonce(send.from, rec.recovery?.admission ? 'finalized' : block);
    mined.set(payer, nonce);
    if (send.request.nonce >= nonce) return send;
  }
  if (journal?.superseded?.length) {
    journal.attempts = [...new Set([...(journal.attempts ?? []), ...journal.superseded])];
    delete journal.superseded;
    saveRecovery(w, rec, journal);
  }
}

async function reconcileForPayout(w: Wallet, rec: ReturnRecord, route: 'ordinary' | 'recovery', policy?: PayerPolicy, resubmit = true): Promise<{ record: ReturnRecord; result: ReconcileResult }> {
  const first = await reconcileReturn(w, rec, policy, undefined, false);
  if (first.result.state === 'paid' || first.result.state === 'needs-archive' || first.result.state === 'vanished') return first;
  rec = first.record;
  const journal = loadRecovery(w, rec);
  if (w.bridge.admissionMode && !journal?.localPacedPayout) {
    if (rec.paidProof) return first;
    throw new Nb2Error('CapacityPreflight', 'payout attempt history is incomplete. Resume on the original wallet. This wallet can still reconcile a certified payment');
  }
  const payer = boundPayer(rec, journal);
  if (payer && !eq(payer.address, w.signer.address)) {
    const result: RouteBlocked = { state: 'route-blocked', route: payer.route, txHash: payer.txHash, payer: payer.address };
    return { record: rec, result };
  }
  const ordinary = blockedOrdinary(rec);
  const localOrdinary = ordinary && first.result.state === 'pending' && !rec.paidProof &&
    eq(first.result.txHash, ordinary.txHash);
  const resumed = localOrdinary && journal?.ordinaryHandoff === hx(ordinary.txHash);
  if (ordinary && route === 'recovery' && !resumed) {
    if (localOrdinary && policy && !journal?.pending) {
      // Drain a stale ordinary packet with its original bytes before starting recovery at the next nonce.
      const nonce = await w.bridge.expiredOrdinaryNonce(bytes(rec.returnId, 32), w.signer.address, readers(w, policy), w.retryReceiptLimit);
      if (nonce !== undefined && resubmit) return reconcileReturn(w, rec, policy);
    }
    return { record: rec, result: ordinary };
  }
  if (journal?.pending && route === 'ordinary') {
    const held = activeRecovery(rec, journal);
    const release = recoveryRelease(w);
    const session = await openSession(w, release, held);
    const cursor = await replay(w, session, held, journal);
    const outcome = await reconcilePendingPacket(w, held, release, session, journal, cursor, policy ? readers(w, policy) : [w.bridge.evm]);
    if (outcome.state === 'needs-archive') return { record: rec, result: outcome };
    if (journal.pending) {
      const result: RouteBlocked = { state: 'route-blocked', route: 'recovery', txHash: decodeSignedTx(bytes(journal.pending.raw)).hash };
      return { record: rec, result };
    }
  }
  const lower = await lowerRecoverySend(w, rec, journal);
  if (lower) {
    if (route !== 'recovery' || !eq(lower.from, w.signer.address)) {
      const result: RouteBlocked = { state: 'route-blocked', route: 'recovery', txHash: lower.hash };
      return { record: rec, result };
    }
    // An earlier bid may still win this nonce. Read every attempt before offering another.
    const archive = policy ? readers(w, policy) : [w.bridge.evm];
    const attempts = rec.recovery?.admission ? recoveryNonceAttempts(rec, journal, w.bridge.cfg.chainId, lower) : [lower];
    let landed = false;
    if (resubmit) for (const tx of attempts) for (const reader of rec.recovery?.admission ? archive : [w.bridge.evm]) {
      if (await reader.receipt(tx.hash) !== null) landed = true;
    }
    if (resubmit && !landed && (!rec.recovery?.admission || await w.bridge.evm.nonce(lower.from, 'latest') === lower.request.nonce)) {
      const epoch = journal?.signerEpochs?.[hx(lower.hash)];
      if (!journal || epoch === undefined) throw new WalletError('NotPending', 'retry needs the authenticated cut for the prior signed packet');
      const release = recoveryRelease(w);
      await checkGraph(w, release);
      const { chainId, data, to, value } = lower.request;
      const selector = data.subarray(0, 4);
      const checkpoint = eq(to, release.deployment.recovery) && checkpointSelectors.some((entry) => eq(entry, selector));
      const settlement = eq(to, w.bridge.cfg.vault) && eq(selector, settlementSelector);
      if (chainId !== w.bridge.cfg.chainId || value !== 0n || (!checkpoint && !settlement)) {
        throw new WalletError('BadDeployment', 'saved recovery packet does not call the installed recovery graph');
      }
      const active = activeRecovery(rec, journal);
      const session = await openSession(w, release, active);
      if (checkpoint) {
        // A portable Complete can supersede the packet's local predecessor. The signed
        // burn cursor covers its entire sealed suffix independently of that predecessor.
        await checkCheckpointArchive(w, active, session, policy ? readers(w, policy) : [w.bridge.evm]);
      }
      // the durable bridge-receipt guard before the lower-nonce packet goes out again: a recorded refusal is repeated locally, the
      // exact latest and finalized simulations of its signed type and fees run, and a refusal of either is recorded (bft-core#1355)
      for (const { request } of attempts) requireFeeOnlyReplacement(lower.request, request);
      if (settlement) await w.bridge.resumeFinalSettlement(rec, lower.raw, attempts.map(({ raw }) => raw), policy?.renewal);
      await w.bridge.checkB1PayoutWindow(rec, true, policy?.renewal);
      const admission = rec.recovery?.admission;
      const fees = admission ? await w.bridge.evm.fees() : undefined;
      const cursor = await replay(w, session, active, journal);
      if (admission && fees && policy && !recoveryBidCovers(lower.request, fees)) {
        const txHash = await rebidLowerRecovery(w, active, release, journal, cursor, lower, attempts, policy, uint(epoch));
        return { record: rec, result: { state: 'pending', txHash } };
      }
      const schedule = await authorizeRecoveryReplay(w, active, release, journal, cursor, lower, attempts, policy, true);
      const latestStale = await savedSettlementIsStale(settlement,
        () => recoveryReceiptPreflight(w, rec, journal, lower.from, lower.request));
      const stale = await savedSettlementIsStale(settlement,
        () => recoveryImportPreflight(w, rec, journal, lower.from, lower.request, uint(epoch)));
      if (latestStale && !stale) throw new WalletError('CompanionUnknown', 'wait for the newer settlement endpoint to certify');
      await offerRecoveryBytes(w, rec, lower.raw, policy, schedule);
    }
    return { record: rec, result: { state: 'pending', txHash: lower.hash } as const };
  }
  return route === 'recovery' && resumed
    ? { record: rec, result: { state: 'not-paid' } as const }
    : first;
}

function checkRecoverySettlement(w: Wallet, rec: ReturnRecord, request: TxRequest, policy?: PayerPolicy, schedule?: B1PayoutSchedule) {
  return w.bridge.checkFinalSettlement(rec.returnId, request.data, policy?.renewal, false, request.nonce, schedule, function* () {
    const journal = loadRecovery(w, rec);
    for (const raw of recoveryPackets(journal)) {
      const packet = parseRecoverySend(raw);
      if (!journal?.renewals?.[hx(packet.hash)]?.length) yield packet.raw;
    }
  }, w.signer.address);
}

async function offerRecoveryBytes(w: Wallet, rec: ReturnRecord, raw: Uint8Array, policy?: PayerPolicy,
  schedule?: B1PayoutSchedule): Promise<void> {
  if (w.bridge.cfg.erc20) await w.bridge.journal.preparePayerBroadcast(rec, w.bridge.cfg.chainId, raw);
  await w.bridge.journal.indexDurableSend(raw);
  const { request } = decodeSignedTx(raw);
  const checkNextBid = eq(request.to, w.bridge.cfg.vault);
  if (rec.recovery?.admission) await w.bridge.checkB1PayoutWindow(rec, true, policy?.renewal, schedule, {
    request, caps: checkNextBid && policy ? recoveryPayerPolicy(rec, policy) : policy, checkNextBid,
  });
  else await w.bridge.checkErc20FeeWindow(rec, false, request, policy?.renewal, policy);
  if (checkNextBid) await checkRecoverySettlement(w, rec, request, policy, schedule);
  try { await w.bridge.evm.sendRaw(raw); }
  catch (e) { if (!(e instanceof AmbiguousBroadcast || e instanceof RpcError && e.rateLimited)) throw e; }
}

async function rebidLowerRecovery(w: Wallet, rec: ReturnRecord, release: ReleaseRecovery, journal: RecoveryJournal,
  cursor: Cursor, lower: SavedRecoverySend,
  attempts: readonly SavedRecoverySend[], policy: PayerPolicy, epoch: bigint): Promise<Uint8Array> {
  const { evm, cfg } = w.bridge;
  const { request: saved, from } = lower;
  const { nonce } = saved;
  if (await evm.nonce(from, 'latest') !== nonce) return lower.hash;
  const original = rec.recovery!.envelope!;
  const renewal = policy.renewal;
  if (!renewal && journal.renewals?.[hx(lower.hash)]?.length) {
    throw new Nb2Error('CapacityPreflight', 'this saved payout requires renewed B1 payer authorization');
  }
  if (renewal?.checkpointNonce !== undefined && (nonce !== renewal.checkpointNonce || eq(saved.to, cfg.vault))) {
    throw new Nb2Error('CapacityPreflight', 'checkpoint authorization only covers a checkpoint at its specified nonce');
  }
  const cap = (local: bigint, committed: string) => renewal ? local : local < uint(committed) ? local : uint(committed);
  const limits = { ...policy, maxFeePerGas: cap(policy.maxFeePerGas, original.maxFeePerGas),
    maxPriorityFeePerGas: cap(policy.maxPriorityFeePerGas, original.maxPriorityFeePerGas), maxNonce: cap(policy.maxNonce, original.maxNonce),
    feeBudget: cap(policy.feeBudget, rec.recovery!.totalFee) };
  const bid = async (live: { baseFee: bigint; priority: bigint }) => {
    const previous = cfg.erc20 || rec.recovery?.admission?.baseFeeRule
      ? await w.bridge.journal.qualifiedPayerBids(rec, cfg.chainId, from, nonce, attempts.map(({ hash }) => hx(hash)), !!cfg.erc20)
      : attempts.map(({ request }) => request);
    const { first, caps, replacementLimit, market } = b1PayoutBid(rec.recovery!, renewal, limits);
    return b1RecoveryBid(first, caps, replacementLimit, live, previous, market);
  };
  const request = { ...saved, ...await bid(await evm.fees()) };
  const schedule = await recoveryHandoffSchedule(w, rec, release, journal, cursor, from, request, policy, true);
  const check = async (other?: PayerCommitments) => {
    if (renewal) await w.bridge.checkB1RenewalNonces(from, nonce, attempts.map((tx) => ({ to: tx.request.to, hash: tx.hash })));
    if (await evm.nonce(from, 'latest') !== nonce) throw new Nb2Error('CapacityPreflight', 'lower recovery nonce changed before signing');
    const reserved = await reservedFees(w, rec, from, undefined, nonce, policy);
    const live = await limitsOf(w, limits, from, reserved, nonce, other, true);
    const next = await bid(live.liveFees);
    checkB1RenewedPayout(request, lower.raw.length, live);
    const fee = maxFee(request.gas * request.maxFeePerGas, reserved.replacementFee);
    if (next.maxFeePerGas !== request.maxFeePerGas || next.maxPriorityFeePerGas !== request.maxPriorityFeePerGas ||
        fee > live.balance || fee > live.feeBudget) {
      throw new Nb2Error('CapacityPreflight', 'lower recovery bid exceeds the remaining payer limits');
    }
  };
  await savedSettlementIsStale(!!renewal?.drain, () => recoveryReceiptPreflight(w, rec, journal, from, request));
  if (cfg.erc20) await w.bridge.checkErc20Payer(rec, from, true, undefined, {
    nonce, remainingCalls: schedule?.calls ?? 1n, renewedB1: !!renewal, maxNonce: limits.maxNonce, beforeSigning: check,
  });
  else await check();
  await w.bridge.checkB1PayoutWindow(rec, true, renewal, schedule, { request, caps: limits, checkNextBid: eq(saved.to, cfg.vault) });
  if (eq(saved.to, cfg.vault)) await checkRecoverySettlement(w, rec, request, policy, schedule);
  const prior = w.bridge.admissionMode && journal.signingAttempts?.find(({ txHash }) => txHash === hx(lower.hash));
  if (w.bridge.admissionMode && (!prior || journal.signingAttempts?.some(({ txHash }) => !txHash))) {
    throw new Nb2Error('CapacityPreflight', 'reconcile every local payout attempt before rebidding a checkpoint');
  }
  const attempt = prior && preparePacedSigning(w, rec, journal, request, prior.cut, prior.priorSeq, policy, prior.window);
  const tx = await signTx(w.signer, request);
  checkB1RenewedPayout(request, tx.raw.length, limits);
  if (attempt) {
    attempt.txHash = hx(tx.hash);
    attempt.raw = hx(tx.raw);
  }
  (journal.superseded ??= []).push(hx(tx.raw));
  (journal.signerEpochs ??= {})[hx(tx.hash)] = String(epoch);
  if (renewal) (journal.renewals ??= {})[hx(tx.hash)] = [b1PayerRenewalId(renewal, policy)];
  await w.bridge.journal.stageB1Payout(rec.returnId, { route: 'recovery', raw: hx(tx.raw), continuation: journal });
  await finishStagedRecovery(w, rec);
  await savedSettlementIsStale(!!renewal?.drain, () => recoveryImportPreflight(w, rec, journal, from, request, epoch));
  if (await evm.nonce(from, 'latest') === nonce) await offerRecoveryBytes(w, rec, tx.raw, policy, schedule);
  return tx.hash;
}

/** Ordinary redeem shares payment closure and nonce reconciliation with recovery. */
export async function redeemOrdinary(w: Wallet, rec: ReturnRecord, policy?: PayerPolicy): Promise<ReconcileResult> {
  const { record, result } = await reconcileForPayout(w, rec, 'ordinary', policy);
  const last = record.sends.at(-1);
  const local = result.state === 'pending' && last && !record.paidProof &&
    last.failureProofReads === undefined && hx(result.txHash) === last.hash;
  if (result.state !== 'not-paid' && !local) return result;
  const payout = await w.bridge.submitRedeem(bytes(record.returnId, 32), w.signer, ordinaryPayout(w, record, policy));
  if (payout.state === 'paid') await reconcileReturn(w, record, policy);
  return payout;
}

/** Poll the exact observed settlement even if the reader has removed it from its pending block. */
export async function pollOrdinaryPayout(w: Wallet, rec: ReturnRecord, txHash: Uint8Array, policy?: PayerPolicy): Promise<ReconcileResult> {
  const current = await w.bridge.journal.ret(rec.returnId);
  if (current?.sends.some((send) => send.hash === hx(txHash))) return (await reconcileReturn(w, rec, policy)).result;
  const archive = policy ? readers(w, policy) : [w.bridge.evm];
  const result = await w.bridge.checkSettlement(bytes(rec.returnId, 32), archive, recoveryEmitter(w), txHash);
  if (result.state === 'paid') retainPayment(w, rec, hx(result.txHash));
  return result;
}

/** Execute at most one new packet. Reconcile the same saved bytes after an ambiguous send. */
class PendingRecoveryBidTooLow extends Error {
  constructor(readonly stale: boolean) { super('saved recovery bid no longer covers inclusion'); }
}

function recoveryBidCovers(request: TxRequest, fees: { priority: bigint; baseFee: bigint }): boolean {
  return request.maxPriorityFeePerGas >= fees.priority && request.maxFeePerGas >= fees.baseFee + request.maxPriorityFeePerGas;
}

const pacedPayoutsInProgress = new Set<string>();

export async function recoverStep(w: Wallet, rec: ReturnRecord, policy: PayerPolicy): Promise<RecoveryResult> {
  const paced = !!w.bridge.admissionMode;
  if (paced && pacedPayoutsInProgress.has(w.dir)) throw new Nb2Error('CapacityPreflight', 'another local payout is in progress');
  if (paced) pacedPayoutsInProgress.add(w.dir);
  try {
    return await recoverPacket(w, rec, policy);
  } catch (error) {
    if (paced && error instanceof SettlementWaiting) return error.result;
    throw error;
  } finally {
    if (paced) pacedPayoutsInProgress.delete(w.dir);
  }
}

async function recoverPacket(w: Wallet, rec: ReturnRecord, policy: PayerPolicy): Promise<RecoveryResult> {
  const archive = readers(w, policy);
  const first = await reconcileForPayout(w, rec, 'recovery', policy);
  if (first.result.state !== 'not-paid') return first.result;
  rec = first.record;
  if (w.bridge.admissionMode && !rec.recovery?.admission?.mode) {
    throw new Nb2Error('CapacityPreflight', 'paced test payout requires the original test admission');
  }
  if (policy.renewal && !rec.recovery?.admission) throw new Nb2Error('CapacityPreflight', 'renewal requires an original B1 admission');
  if (!rec.recovery && !hasPeerComplete(w, rec)) rec = await qualifyExistingRecovery(w, rec, policy);
  const release = recoveryRelease(w);
  await checkGraph(w, release);
  const local = loadRecovery(w, rec);
  if (local) rec = activeRecovery(rec, local);
  const s = await openSession(w, release, rec);
  const journal = local ?? initialJournal(s, rec, release);
  const cursor = await replay(w, s, rec, journal);
  const paced = !!w.bridge.admissionMode;
  const renewal = policy.renewal;
  const localSettlements = (journal.signingAttempts ?? []).filter((attempt) => attempt.window !== undefined);
  const lastSettlement = localSettlements.at(-1);

  const reconcile = () => reconcileReturn(w, rec, policy).then(({ result }) => result);
  let expired: SavedRecoverySend | undefined;
  let stale = false;
  if (journal.pending) {
    try {
      return await reconcilePendingPacket(w, rec, release, s, journal, cursor, archive, reconcile, policy);
    } catch (error) {
      if (!(error instanceof PendingRecoveryBidTooLow) || !rec.recovery?.admission) throw error;
      const previous = parseRecoverySend(journal.pending.raw);
      if (!eq(previous.from, w.signer.address) || await w.bridge.evm.nonce(previous.from, 'latest') !== previous.request.nonce) {
        return { state: 'pending', txHash: previous.hash };
      }
      expired = previous;
      stale = error.stale;
    }
  }

  {
    const lastAttempt = journal.signingAttempts?.at(-1);
    const checkpointIntent = paced && lastAttempt && !lastAttempt.txHash && lastAttempt.cut.kind !== 'settle' ? lastAttempt : undefined;
    const requiresRenewedSettlement = paced && !!lastSettlement && !renewal && !!journal.certifiedFailures?.[lastSettlement.request.nonce];
    let possiblySigned: RecoverySigningAttempt | undefined;
    if (paced && (renewal || (lastSettlement && !lastSettlement.txHash))) {
      await w.bridge.checkB1PayoutWindow(rec, true, renewal);
      if (!lastSettlement || !cursor.gap || !renewal?.freshTerms) {
        throw new Nb2Error('CapacityPreflight', 'settlement renewal requires local attempt history and explicit fresh terms');
      }
      const open = localSettlements.filter(({ request }) => !journal.certifiedFailures?.[request.nonce]);
      if (open.length) {
        const sameTerms = expired && lastSettlement.txHash === hx(expired.hash) && lastSettlement.renewal === b1PayerRenewalId(renewal, policy);
        if (open.some((attempt) => attempt.payer !== hx(w.signer.address) || uint(attempt.request.nonce) !== renewal.settlementNonce) ||
            (!sameTerms && !await w.bridge.pacedTestWindowClosed(lastSettlement.window!))) {
          throw new Nb2Error('CapacityPreflight', 'renewal requires the original payer and nonce after the settlement window closes');
        }
        if (!sameTerms) possiblySigned = open.at(-1);
      } else if (await w.bridge.evm.nonce(w.signer.address, 'finalized') !== renewal.settlementNonce) {
        throw new Nb2Error('CapacityPreflight', 'use the next certified unused nonce after reconciling every settlement attempt');
      }
    } else if (paced && lastSettlement && !journal.pending && !expired && !requiresRenewedSettlement) {
      throw new Nb2Error('CapacityPreflight', 'a new settlement nonce requires certified failure and explicit fresh terms');
    }
    const retainedIntent = possiblySigned ?? checkpointIntent;
    const replacing = expired?.request.nonce ?? (retainedIntent && uint(retainedIntent.request.nonce));
    const current = (await w.bridge.journal.ret(rec.returnId))!;
    const attempts = expired ? recoveryNonceAttempts(current, journal, w.bridge.cfg.chainId, expired) : [];
    if (expired) for (const { request } of attempts) requireFeeOnlyReplacement(expired.request, request);
    const known = attempts.map((attempt) => ({ to: attempt.request.to, hash: attempt.hash }));
    const admitted = rec.recovery?.admission;
    if (renewal?.drain && (!expired || !stale)) {
      throw new Nb2Error('CapacityPreflight', 'drain authorization requires its exact proven-stale saved settlement');
    }
    const started = current.sends.some((send) => !send.renewals?.length) ||
      recoveryPackets(journal).some((raw) => !journal.renewals?.[hx(decodeSignedTx(bytes(raw)).hash)]?.length);
    const reservedNonce = replacing ?? (admitted || w.bridge.cfg.erc20 ? await w.bridge.evm.nonce(w.signer.address) : undefined);
    const bidsAtNonce = async (nonce: bigint | undefined) => nonce !== undefined && (w.bridge.cfg.erc20 || admitted?.baseFeeRule)
      ? w.bridge.journal.qualifiedPayerBids(current, w.bridge.cfg.chainId, w.signer.address, nonce, attempts.map(({ hash }) => hx(hash)), !!w.bridge.cfg.erc20)
      : attempts.map(({ request }) => request);
    const initialBids = admitted ? await bidsAtNonce(reservedNonce) : [];
    if (paced && replacing !== undefined) {
      const hashes = new Set(attempts.map(({ hash }) => hx(hash)));
      for (const attempt of localSettlements) {
        if (uint(attempt.request.nonce) === replacing && (!attempt.txHash || !hashes.has(attempt.txHash))) {
          initialBids.push(recoverySigningRequest(attempt));
        }
      }
    }
    if (admitted) {
      await w.bridge.checkB1PayoutWindow(rec, started, renewal);
      if (renewal) await w.bridge.checkB1RenewalNonces(w.signer.address, replacing, known);
    }
    const reservations = await reservedFees(w, current, w.signer.address, undefined, reservedNonce, policy);
    const checkpointNonce = renewal?.checkpointNonce;
    const single = checkpointNonce !== undefined || !!renewal?.drain || (paced && !!renewal);
    let remainingCalls: bigint;
    if (single) {
      remainingCalls = 1n;
    } else if (journal.complete && !rec.recovery?.admission) {
      rec = { ...rec, recovery: await qualifySettlement(w, rec, policy, cursor.gap?.cursor?.next ?? uint(rec.a), replacing) };
      remainingCalls = uint(rec.recovery!.calls);
    } else {
      ({ calls: remainingCalls } = await qualifyRestoredSchedule(w, release, rec, journal, cursor, undefined, renewal, stale));
    }
    let ordinaryUsed = 0n;
    if (w.bridge.cfg.erc20 && current.recovery?.ordinary && current.sends.length) {
      const finalized = await w.bridge.evm.nonce(w.signer.address, 'finalized');
      const used = current.sends.map(({ raw }) => decodeSignedTx(bytes(raw))).filter(({ from, request }) =>
        eq(from, w.signer.address) && request.chainId === w.bridge.cfg.chainId && request.nonce < finalized);
      ordinaryUsed = BigInt(new Set(used.map(({ request }) => request.nonce)).size);
    }
    const ordinaryCalls = remainingOrdinaryAttempts(current.recovery, ordinaryUsed);
    const qualifiedPolicy = recoveryPayerPolicy(rec, policy);
    const limits = await limitsOf(w, qualifiedPolicy, w.signer.address, reservations, replacing,
      await otherErc20Reserves(w, current, w.signer.address), !!admitted);
    const qualifiedBid = (live: typeof limits, bids: typeof initialBids) => {
      if (!admitted) return;
      const { first, caps, replacementLimit, market } = b1PayoutBid(rec.recovery!, renewal, live);
      return b1RecoveryBid(first, caps, replacementLimit, live.liveFees, bids, market);
    };
    Object.assign(limits, qualifiedBid(limits, initialBids));
    if (checkpointIntent) {
      const request = recoverySigningRequest(checkpointIntent);
      if (checkpointIntent.payer !== hx(w.signer.address) || await w.bridge.evm.nonce(w.signer.address) !== request.nonce ||
          await w.bridge.evm.nonce(w.signer.address, 'finalized') !== request.nonce || !recoveryBidCovers(request, limits.liveFees)) {
        throw new Nb2Error('CapacityPreflight', 'reconcile the original checkpoint signing attempt before continuing');
      }
      checkB1RenewedPayout(request, 0, qualifiedPolicy);
      limits.maxPriorityFeePerGas = request.maxPriorityFeePerGas;
      limits.maxFeePerGas = request.maxFeePerGas;
    }
    let cut: Cut;
    let quote: RecoveryQuote | null;
    let calldata: Uint8Array;
    let requiredSignerEpoch: bigint;
    let to = release.deployment.recovery;
    if (expired || retainedIntent) {
      const request = retainedIntent ? recoverySigningRequest(retainedIntent) : expired!.request;
      cut = retainedIntent?.cut ?? journal.pending!.cut;
      const packet = retainedIntent
        ? await w.bridge.verifyWithTrust((trust) => packetOf(s, trust, rec, cursor, cut))
        : (await openPendingPacket(w, rec, release, s, cursor, journal.pending!)).packet;
      if (retainedIntent && (retainedIntent.priorSeq !== String(cursor.prior?.seq ?? 0n) ||
          request.chainId !== w.bridge.cfg.chainId || !eq(request.to, cut.kind === 'settle' ? w.bridge.cfg.vault : release.deployment.recovery) ||
          !eq(request.data, packet.calldata))) {
        throw new WalletError('BadInput', 'recorded signing attempt does not match the authenticated payout packet');
      }
      const priced = quoteRecovery(packet.shape, release.calibration, limits, !!w.bridge.cfg.erc20);
      const exact = quoteErc20Call(request.data.length, request.gas, limits);
      quote = priced && exact && request.gas >= priced.gas ? { ...priced, ...exact, gas: request.gas } : null;
      if (possiblySigned && quote && 'next' in packet) {
        const endpoint = (await w.bridge.certifiedSettlementEndpoint())!;
        stale = packet.next + 1n < endpoint.segment;
        await w.bridge.bindFinalSettlement(rec, packet, endpoint, renewal, w.signer.address,
          { nonce: request.nonce, hashes: attempts.map(({ hash }) => hash), window: possiblySigned.window! });
      }
      ({ data: calldata, to } = request);
      ({ requiredSignerEpoch } = packet);
    } else if (!cursor.gap) {
      const count = rec.recovery!.runCuts[journal.cuts.length];
      const packet = await s.run(cursor.from, count, w.trust, cursor.prior);
      cut = { kind: 'run', count };
      quote = quoteRecovery(packet.shape, release.calibration, limits, !!w.bridge.cfg.erc20);
      ({ calldata, requiredSignerEpoch } = packet);
    } else {
      const start = cursor.gap.cursor?.next ?? uint(rec.a);
      const batch = BigInt(rec.recovery!.advanceGaps);
      if (batch < 1n || batch > 1024n) throw new Error('invalid admitted gap batch');
      const head = cursor.gap.cursor?.head ?? bytes(rec.startHead, 32);
      const startHead = (gaps: Uint8Array[]) => !cursor.gap?.cursor && gaps.length > 0 ? head : undefined;
      const settle = async (gaps: Uint8Array[]) => {
        const packet = await s.gaps('redeemRecovered', w.trust, cursor.prior!.receipt, cursor.gap!, gaps, startHead(gaps));
        return { packet, gaps, price: quoteRecovery(packet.shape, release.calibration, limits) };
      };
      let settlement;
      if (paced && !renewal && !lastSettlement) await w.bridge.discardClosedPacedTestDraft(rec.returnId);
      const prepared = requiresRenewedSettlement ? undefined : await w.bridge.preparedFinalSettlement(rec.returnId, renewal);
      const observation = prepared ? undefined : await w.bridge.certifiedSettlementEndpoint();
      const certified = prepared ?? observation;
      try {
        const { segment } = certified ?? await w.bridge.evm.vaultState(w.bridge.cfg.vault);
        if (segment - start <= batch) {
          const { endpoint, gaps } = await gapHistory(w, rec, s, archive, start, head, certified ?? segment, Number(batch));
          if (endpoint - start < batch) settlement = await settle(gaps);
        }
      } catch (e) {
        if (definitiveArchiveError(e)) throw e;
      }
      if (prepared && !settlement?.price) {
        throw new Nb2Error('CapacityPreflight', 'restore the exact prepared settlement within its funded limits');
      }
      const authenticated = settlement?.price ? undefined : await checkpointHistory(w, rec, s, archive, start, head, Number(batch));
      if (authenticated && authenticated.endpoint - start >= batch) {
        if (paced && renewal) throw new Nb2Error('CapacityPreflight', 'fresh settlement terms do not authorize a checkpoint');
        const { gaps } = authenticated;
        const packet = await s.gaps('advanceGaps', w.trust, cursor.prior!.receipt, cursor.gap, gaps, startHead(gaps));
        cut = { kind: 'advance', gaps: gaps.map(hx) };
        ({ calldata, requiredSignerEpoch } = packet);
        quote = quoteRecovery(packet.shape, release.calibration, limits);
      } else {
        if (requiresRenewedSettlement) throw new Nb2Error('CapacityPreflight', 'a new settlement nonce requires explicit fresh terms');
        const { packet, gaps, price } = authenticated ? await settle(authenticated.gaps) : settlement!;
        cut = { kind: 'settle', gaps: gaps.map(hx) };
        if (price && !prepared) await w.bridge.bindFinalSettlement(rec, packet, observation, renewal, w.signer.address);
        ({ calldata, requiredSignerEpoch } = packet);
        quote = price;
        to = w.bridge.cfg.vault;
      }
    }
    const pendingNonce = await w.bridge.evm.nonce(w.signer.address);
    const nonce = reservedNonce ?? pendingNonce;
    if (replacing === undefined && pendingNonce !== nonce) throw new Nb2Error('CapacityPreflight', 'recovery payer nonce changed before signing');
    if (checkpointNonce !== undefined) {
      if (nonce !== checkpointNonce || cut.kind === 'settle') {
        throw new Nb2Error('CapacityPreflight', 'checkpoint authorization only covers a checkpoint at its specified nonce');
      }
    }
    if (quote === null || nonce > limits.maxNonce ||
        maxFee(quote.fee, reservations.replacementFee) > limits.feeBudget ||
        maxFee(quote.fee, reservations.replacementFee) > limits.balance) {
      throw new Nb2Error('CapacityPreflight', 'packet exceeds the remaining payer limits');
    }
    if (cut.kind === 'settle' || expired) {
      const replaced = expired ? attempts.map(({ hash }) => hash) : [];
      const competing = await w.bridge.checkSettlement(bytes(rec.returnId, 32), archive, release.deployment.recovery, undefined, replaced);
      if (competing.state === 'paid') retainPayment(w, rec, hx(competing.txHash));
      if (competing.state !== 'not-paid') return competing;
    }
    if (cut.kind === 'run') {
      await checkCheckpointArchive(w, rec, s, archive);
    }
    const request = { chainId: limits.chainId, nonce, maxFeePerGas: limits.maxFeePerGas,
      maxPriorityFeePerGas: limits.maxPriorityFeePerGas, gas: quote.gas, to, value: 0n, data: calldata };
    if (retainedIntent) requireFeeOnlyReplacement(request, recoverySigningRequest(retainedIntent));
    if (paced && renewal) checkB1RenewedPayout(request, quote.signedBytes, qualifiedPolicy);
    // the packet's exact type, gas and fees against the bridge-receipt limit (bft-core#1355), before the ERC20 signing-nonce
    // reservation and before signing; a refusal is kept in the recovery journal beside its checkpoints
    if (cut.kind === 'settle' && w.bridge.admissionMode) await checkRecoverySettlement(w, rec, request, policy);
    await savedSettlementIsStale(stale, () => recoveryReceiptPreflight(w, rec, journal, w.signer.address, request));
    if (!w.bridge.cfg.erc20 && renewal) await w.bridge.checkB1RenewalNonces(w.signer.address, replacing, known);
    if (w.bridge.cfg.erc20) {
      const admittedMaxNonce = uint(current.recovery?.envelope?.maxNonce ?? String(policy.maxNonce));
      const maxNonce = qualifiedPolicy.maxNonce < admittedMaxNonce || renewal ? qualifiedPolicy.maxNonce : admittedMaxNonce;
      const otherPacket = expired !== undefined || reservations.replacementFee > 0n;
      await w.bridge.checkErc20Payer(current, w.signer.address, true, undefined, {
        nonce, renewedB1: !!renewal, remainingCalls: remainingCalls + (single ? 0n : ordinaryCalls + BigInt(stale)), maxNonce, beforeSigning: async (other) => {
          const fees = await reservedFees(w, current, w.signer.address, undefined, nonce, policy);
          const live = await limitsOf(w, { ...qualifiedPolicy, maxNonce }, w.signer.address, fees, replacing, other,
            !!admitted);
          const bid = qualifiedBid(live, admitted ? await bidsAtNonce(nonce) : []);
          if (stale && !renewal?.drain) qualifiedBid(live, []);
          if (bid && (bid.maxFeePerGas !== request.maxFeePerGas || bid.maxPriorityFeePerGas !== request.maxPriorityFeePerGas)) {
            throw new Nb2Error('CapacityPreflight', 'recovery bid changed before signing');
          }
          const fullSchedule = other.contestedDrain || otherPacket || fees.replacementFee > 0n;
          const pricedSuffix = !single && (admitted || (fullSchedule && !journal.complete))
            ? await qualifyRestoredSchedule(w, release, rec, journal, cursor, live, renewal, stale) : undefined;
          const suffix = single ? { calls: 1n, fee: renewal?.drain ? quote.fee : request.gas * live.maxFeePerGas } :
            journal.complete && !admitted ? { calls: remainingCalls, fee: uint(rec.recovery!.totalFee) }
            : pricedSuffix ?? { calls: 1n, fee: quote.fee };
          if (renewal) await w.bridge.checkB1RenewalNonces(w.signer.address, replacing, known);
          const continuation = maxFee(suffix.fee, quote.fee);
          const ordinary = uint(current.recovery?.ordinary?.gas ?? '0') * live.maxFeePerGas;
          const retryCalls = fullSchedule && !single ? ordinaryCalls : 0n;
          const reserve = stale && !single
            ? continuationReserve(suffix.fee, ordinary, retryCalls) + maxFee(quote.fee, fees.replacementFee)
            : maxFee(continuationReserve(continuation, ordinary, retryCalls), fees.replacementFee);
          const calls = suffix.calls + retryCalls + BigInt(stale && !single);
          const evm = w.bridge.evm;
          const pending = await evm.nonce(w.signer.address);
          const nonceChanged = !expired && pending !== nonce;
          if (reserve > live.balance || reserve > live.feeBudget || nonce + calls - 1n > live.maxNonce || nonceChanged ||
              (replacing !== undefined && await evm.nonce(w.signer.address, 'latest') !== nonce) ||
              (fees.replacementFee > 0n && await evm.nonce(w.signer.address, 'finalized') > nonce)) {
            throw new Nb2Error('CapacityPreflight', 'recovery payer balance or nonce changed before signing');
          }
          await w.bridge.checkErc20FeeWindow(rec, false, request, policy?.renewal, policy);
        },
      });
    }
    const schedule = admitted
      ? await recoveryHandoffSchedule(w, current, release, journal, cursor, w.signer.address, request, policy, stale)
      : undefined;
    if (schedule) {
      await w.bridge.checkB1PayoutWindow(rec, started, renewal, schedule, {
        request, caps: stale ? qualifiedPolicy : policy, checkNextBid: stale,
      });
    }
    if (cut.kind === 'settle') await checkRecoverySettlement(w, rec, request, policy, schedule);
    let signingAttempt: RecoverySigningAttempt | undefined;
    if (paced) {
      const window = cut.kind === 'settle' ? await w.bridge.pacedTestSettlementWindow(rec.returnId, request.data, renewal) : undefined;
      if (cut.kind === 'settle' && !window) throw new Nb2Error('CapacityPreflight', 'settlement window is missing before signing');
      signingAttempt = preparePacedSigning(w, rec, journal, request, cut, String(cursor.prior?.seq ?? 0n), policy, window, checkpointIntent);
      if (window) {
        await w.bridge.startPacedTestSettlement(rec.returnId, window);
        const competing = await w.bridge.checkSettlement(bytes(rec.returnId, 32), archive, release.deployment.recovery, undefined,
          attempts.map(({ hash }) => hash));
        if (competing.state === 'paid') retainPayment(w, rec, hx(competing.txHash));
        if (competing.state !== 'not-paid') return competing;
        await checkRecoverySettlement(w, rec, request, policy, schedule);
      }
      if (renewal) await w.bridge.checkB1RenewalNonces(w.signer.address, replacing, known);
      await w.bridge.checkB1PayoutWindow(rec, started, renewal, schedule, { request, caps: qualifiedPolicy });
    }
    const tx = await signTx(w.signer, request);
    if (tx.raw.length > quote.signedBytes) throw new Nb2Error('CapacityPreflight', 'signed recovery packet exceeds its bound');
    const savePending = () => {
      if (signingAttempt) {
        signingAttempt.txHash = hx(tx.hash);
        signingAttempt.raw = hx(tx.raw);
      }
      if (expired) (journal.replacedSettlements ??= []).push(journal.pending!.raw);
      (journal.signerEpochs ??= {})[hx(tx.hash)] = String(requiredSignerEpoch);
      if (renewal) (journal.renewals ??= {})[hx(tx.hash)] = [b1PayerRenewalId(renewal, policy)];
      journal.pending = { cut, raw: hx(tx.raw), txHash: hx(tx.hash), nonce: String(nonce), priorSeq: String(cursor.prior?.seq ?? 0n) };
    };
    if (admitted) {
      savePending();
      await w.bridge.journal.stageB1Payout(rec.returnId, { route: 'recovery', raw: hx(tx.raw), continuation: journal });
      await finishStagedRecovery(w, rec);
    } else if (w.bridge.cfg.erc20) await w.bridge.journal.retainPayerSend(current, tx.raw);
    await savedSettlementIsStale(stale,
      () => recoveryImportPreflight(w, rec, journal, w.signer.address, tx.request, requiredSignerEpoch));
    if (expired && await w.bridge.evm.nonce(w.signer.address, 'latest') !== nonce) {
      return { state: 'pending', txHash: expired.hash };
    }
    if (!admitted && !current.executionPayer) {
      const durable = (await w.bridge.journal.retForUpdate(rec.returnId))!;
      const bound = executionPayerOf(durable);
      if (bound && !eq(bound, w.signer.address)) {
        throw new WalletError('NotPending', `return is bound to execution payer ${hx(bound)}`);
      }
      if (!durable.executionPayer) {
        durable.executionPayer = hx(w.signer.address);
        await w.bridge.journal.putReturn(durable);
      }
    }
    if (!admitted) {
      savePending();
      saveRecovery(w, rec, journal);
      await w.bridge.journal.indexDurableSend(tx.raw);
    }
  }
  return reconcilePendingPacket(w, rec, release, s, journal, cursor, archive, reconcile, policy, { stale });
}

type SavedRecoverySend = ReturnType<typeof decodeSignedTx> & { raw: Uint8Array };

function parseRecoverySend(packet: string): SavedRecoverySend {
  const raw = bytes(packet);
  return { ...decodeSignedTx(raw), raw };
}

function recoveryNonceAttempts(rec: ReturnRecord, journal: RecoveryJournal | undefined,
  chainId: bigint, target: SavedRecoverySend): SavedRecoverySend[] {
  const ordinary = rec.recovery?.admission || journal?.ordinaryHandoff ? rec.sends.map((send) => send.raw) : [];
  return [...new Set([hx(target.raw), ...recoveryPackets(journal), ...ordinary])]
    .map(parseRecoverySend)
    .filter((tx) => tx.request.chainId === chainId && tx.request.nonce === target.request.nonce && eq(tx.from, target.from));
}

/** Apply one route quote to a new signature, a replacement, or a saved replay. */
async function recoveryHandoffSchedule(w: Wallet, rec: ReturnRecord, release: ReleaseRecovery,
  journal: RecoveryJournal, cursor: Cursor, payer: Uint8Array, request: TxRequest,
  policy?: PayerPolicy, drainFirst = false): Promise<B1PayoutSchedule | undefined> {
  const plan = rec.recovery;
  if (!plan?.admission) return;
  const renewal = policy?.renewal;
  const checkpoint = renewal?.checkpointNonce;
  const drain = renewal?.drain;
  const single = checkpoint !== undefined || !!drain || (!!w.bridge.admissionMode && !!renewal);
  const terms = policy && (plan.admission.mode || renewal || drainFirst || isPacedSettlement(w, request)) ? recoveryPayerPolicy(rec, policy) : undefined;
  const caps = { ...admittedRecoveryLimits(w, rec), ...terms };
  const bid = b1PayoutBid(plan, renewal, caps).caps.maxFeePerGas;
  const isSettle = eq(request.to, w.bridge.cfg.vault);
  const inclusionTime = (tx: TxRequest) => eq(tx.to, w.bridge.cfg.vault)
    ? uint(plan.finalInclusionMs)
    : eq(tx.data.subarray(0, 4), checkpointSelectors[0])
      ? w.bridge.b1RemainingRunWindow(1).durationMs : uint(plan.receiptP99Ms);
  const slot = request.gas * (single ? request.maxFeePerGas : bid);
  const exact = { calls: 1n, fee: slot, durationMs: inclusionTime(request) };
  if (checkpoint !== undefined && (request.nonce !== checkpoint || isSettle)) {
    throw new Nb2Error('CapacityPreflight', 'checkpoint authorization only covers a checkpoint at its specified nonce');
  }
  if (drain && (!isSettle || request.nonce !== drain.nonce)) {
    throw new Nb2Error('CapacityPreflight', 'drain authorization requires its exact saved settlement and nonce');
  }
  const continuation = !single
    ? await qualifyRestoredSchedule(w, release, rec, journal, cursor, caps, renewal, drainFirst && isSettle) : exact;
  const route: B1PayoutSchedule = !single
    ? await w.bridge.b1PayoutSchedule(rec, payer, request.nonce, renewal, caps, continuation) ?? continuation : exact;
  const fees = await reservedFees(w, rec, payer, undefined, request.nonce, policy);
  const atNonce = maxFee(fees.replacementFee, request.gas * request.maxFeePerGas);
  if (drainFirst && !single) {
    route.calls += 1n;
    route.fee += atNonce;
  } else if (atNonce > slot) {
    route.fee += atNonce - slot;
  }
  const beforeFinalMs = isSettle ? route.durationMs - uint(plan.finalInclusionMs) : 0n;
  const settlement = isSettle
    ? await w.bridge.checkFinalSettlement(rec.returnId, request.data, renewal, false, drainFirst || (w.bridge.admissionMode && renewal) ? request.nonce : undefined,
      { calls: route.calls, drainBeforeFinalMs: beforeFinalMs })
    : undefined;
  if (settlement?.draining) {
    route.drainBeforeFinalMs = beforeFinalMs;
    route.durationMs = settlement.durationMs;
  } else if (settlement) {
    route.durationMs = beforeFinalMs + settlement.durationMs;
  } else if (drainFirst && !single) {
    route.durationMs += exact.durationMs;
  }
  if (terms) {
    const live = await limitsOf(w, terms, payer, fees, request.nonce, await otherErc20Reserves(w, rec, payer), true);
    if (route.fee > live.feeBudget || route.fee > live.balance || request.nonce + route.calls - 1n > live.maxNonce) {
      throw new Nb2Error('CapacityPreflight', renewal ? 'renewed payer authorization does not fund the remaining recovery' :
        'original payer authorization does not fund the remaining recovery. Use renewed B1 payer authorization');
    }
  }
  return route;
}

async function authorizeRecoveryReplay(w: Wallet, rec: ReturnRecord, release: ReleaseRecovery, journal: RecoveryJournal,
  cursor: Cursor, tx: SavedRecoverySend, attempts: readonly SavedRecoverySend[], policy?: PayerPolicy,
  drainFirst = false): Promise<B1PayoutSchedule | undefined> {
  const { from, hash, raw, request } = tx;
  const prior = journal.renewals?.[hx(hash)];
  if (!policy?.renewal) {
    if (prior?.length) throw new Nb2Error('CapacityPreflight', 'this saved payout requires renewed B1 payer authorization');
    if (policy && isPacedSettlement(w, request)) {
      checkB1RenewedPayout(request, raw.length, recoveryPayerPolicy(rec, policy));
    }
    return recoveryHandoffSchedule(w, rec, release, journal, cursor, from, request, policy, drainFirst);
  }
  checkB1RenewedPayout(request, raw.length, policy);
  await w.bridge.checkB1RenewalNonces(from, request.nonce, attempts.map((attempt) => ({ to: attempt.request.to, hash: attempt.hash })));
  const schedule = await recoveryHandoffSchedule(w, rec, release, journal, cursor, from, request, policy, drainFirst);
  const id = b1PayerRenewalId(policy.renewal, policy);
  if (!prior?.includes(id)) {
    (journal.renewals ??= {})[hx(hash)] = [...(prior ?? []), id];
    saveRecovery(w, rec, journal);
  }
  return schedule;
}

async function openPendingPacket(w: Wallet, rec: ReturnRecord, release: ReleaseRecovery, s: RecoverySession,
  cursor: Cursor, pending: NonNullable<RecoveryJournal['pending']>) {
  const raw = bytes(pending.raw);
  const { request, from, hash } = decodeSignedTx(raw);
  const packet = await w.bridge.verifyWithTrust((trust) => packetOf(s, trust, rec, cursor, pending.cut));
  if (hx(hash) !== pending.txHash || String(request.nonce) !== pending.nonce || String(cursor.prior?.seq ?? 0n) !== pending.priorSeq ||
    request.value !== 0n || request.chainId !== w.bridge.cfg.chainId || !eq(request.data, packet.calldata) ||
    !eq(request.to, pending.cut.kind === 'settle' ? w.bridge.cfg.vault : release.deployment.recovery)) {
    throw new Error('pending transaction does not match the authenticated cut');
  }
  return { raw, hash, packet, request, from };
}

/** Reconcile a durable send without signing. Restore only reads receipts. */
async function reconcilePendingPacket(w: Wallet, rec: ReturnRecord, release: ReleaseRecovery, s: RecoverySession,
  journal: RecoveryJournal, cursor: Cursor, archive: readonly EvmReader[],
  reconcile?: () => Promise<ReconcileResult>, policy?: PayerPolicy, preflight?: { stale: boolean }): Promise<RecoveryResult> {
  const pending = journal.pending!;
  const { raw, hash, packet, request, from } = await openPendingPacket(w, rec, release, s, cursor, pending);
  const pacedSettlement = !!w.bridge.admissionMode && pending.cut.kind === 'settle';
  const lastSettlement = pacedSettlement ? journal.signingAttempts?.at(-1) : undefined;
  const renewal = policy?.renewal;
  const renewalId = renewal && b1PayerRenewalId(renewal, policy);
  const confirm = async (receipt: RecoveryReceipt, txHint = hx(hash)): Promise<RecoveryResult> => {
    if (pending.cut.kind === 'settle') throw new Error('settlement requires a certified Paid receipt');
    advanceCursor(cursor, packet, receipt.encoded);
    journal.cuts.push({ cut: pending.cut, location: location(txHint, receipt), seq: String(cursor.prior!.seq),
      nonce: pending.nonce, priorSeq: pending.priorSeq,
      ...(cursor.gap?.cursor ? { endpoint: String(cursor.gap.cursor.next), head: hx(cursor.gap.cursor.head) } : {}),
      ...('state' in packet && packet.state ? { state: hx(packet.state) } : {}) });
    (journal.attempts ??= []).push(pending.raw);
    delete journal.pending;
    saveRecovery(w, rec, journal);
    const progressRecord = await recoveryProgressRecord(w, rec, journal);
    if (progressRecord) {
      const plan = progressRecord.recovery!;
      const cuts = journal.cuts.filter(({ cut }) => cut.kind === 'run' || cut.gaps.length === plan.advanceGaps).length;
      const completed = BigInt(cuts + (journal.complete ? plan.runCuts.length : 0));
      await w.bridge.journal.indexRecoveryProgress(w.bridge.cfg.chainId, progressRecord,
        completed, receipt, checkpointGas(w, release, progressRecord)?.(completed), cursor.gap?.cursor?.next);
    }
    return { state: 'checkpoint', txHash: bytes(txHint, 32) };
  };
  const saved = { hash, raw, request, from };
  const attempts = recoveryNonceAttempts(rec, journal, w.bridge.cfg.chainId, saved);
  let successfulHash = hash;
  let pruned = false;
  let missing: string | undefined;
  let failed = false;
  let failedAt: bigint | undefined;
  let certifiedFailure: { payer: string; hash: string; fee: string } | undefined;
  const outcome = async (): Promise<'missing' | 'pending' | 'success' | 'earlier-paid' | 'failed'> => {
    let seen = false;
    let success = false;
    for (const candidate of attempts) for (const reader of archive) {
      const tx = candidate.hash;
      try {
        const receipt = await reader.receipt(tx);
        if (!receipt) continue;
        seen = true;
        if (BigInt(receipt.status) === 1n) {
          if (!eq(tx, hash) && (pending.cut.kind === 'settle' || !eq(candidate.request.to, request.to) ||
              !eq(candidate.request.data, request.data))) return 'earlier-paid';
          successfulHash = tx;
          success = true;
          continue;
        }
        failed = true;
        failedAt = BigInt(receipt.blockNumber);
        if (w.bridge.admissionMode) {
          const cost = await w.bridge.verifyWithTrust((trust) => reader.certifiedFailedFee(tx, w.bridge.cfg, trust, receipt, archive));
          certifiedFailure = { payer: hx(candidate.from), hash: hx(tx), fee: String(cost) };
        } else {
          await w.bridge.verifyWithTrust((trust) => reader.verifyFailedReceipt(tx, w.bridge.cfg, trust, receipt, archive));
        }
        return 'failed';
      } catch (e) {
        if (e instanceof WalletError && e.reason === 'TrustInput') throw e;
        if (e instanceof RpcError && e.retryable) throw e; // a transport failure is not an absence of evidence
        if (e instanceof ProofUnavailable && e.pruned || e instanceof Nb2Error && e.rule === 'EvidencePruned') {
          pruned = true; // the node's own answer, in this read, that it no longer holds part of the proof
          missing ??= e instanceof ProofUnavailable ? e.missing : (e as Nb2Error).detail ?? 'certified evidence';
        }
        // Metadata is only a hint. Try the next reader's complete proof.
      }
    }
    return success ? 'success' : seen ? 'pending' : 'missing';
  };
  let mined = await outcome();
  // A failed receipt seen before and gone from the chain CERTIFICATION_DEPTH blocks on, its nonce unused: the packet is alive again
  if (mined === 'missing' && pending.failureProofReads !== undefined && pending.failureBlock !== undefined &&
      await w.bridge.evm.saneHead() >= BigInt(pending.failureBlock) + CERTIFICATION_DEPTH && await w.bridge.evm.nonce(from, 'latest') <= request.nonce) {
    delete pending.failureProofReads;
    delete pending.failureBlock;
    saveRecovery(w, rec, journal);
  }
  const b1 = rec.recovery?.admission;
  if (mined === 'missing' && reconcile && pending.failureProofReads === undefined &&
      (!b1 || (!pruned && await w.bridge.evm.nonce(from, 'latest') === request.nonce))) {
    if (pacedSettlement && (renewalId !== lastSettlement?.renewal || (lastSettlement && lastSettlement.txHash !== hx(hash)))) {
      if (renewal?.freshTerms) throw new PendingRecoveryBidTooLow(false);
      throw new Nb2Error('CapacityPreflight', 'this saved settlement requires reconciliation and explicit fresh terms');
    }
    let schedule: B1PayoutSchedule | undefined;
    const settlement = pending.cut.kind === 'settle';
    for (const { request: previous } of attempts) requireFeeOnlyReplacement(request, previous);
    let stale = preflight?.stale ?? false;
    let latestBeyondEndpoint = false;
    if (b1 && pending.cut.kind === 'settle' && !preflight) {
      const cfg = w.bridge.cfg;
      const endpoint = (cursor.gap?.cursor?.next ?? uint(rec.a)) + BigInt(pending.cut.gaps.length);
      const { segment } = await w.bridge.certifiedSettlementEndpoint() ?? await w.bridge.verifyWithTrust(async (trust) =>
        w.bridge.evm.vaultHeadAt(cfg, await w.bridge.evm.certifiedExecutionHead(cfg, trust), w.pins.vaultRuntimeCodeHash));
      stale = segment > endpoint + 1n;
      latestBeyondEndpoint = !stale && (await w.bridge.evm.vaultState(cfg.vault)).segment > endpoint + 1n;
    }
    if (!preflight) {
      if (settlement && w.bridge.admissionMode) await checkRecoverySettlement(w, rec, request, policy);
      // a resumed packet is simulated exactly again before any rebroadcast, and a known refusal is not retried unchanged (a packet
      // signed in this step was just simulated)
      const latestStale = await savedSettlementIsStale(settlement,
        () => recoveryReceiptPreflight(w, rec, journal, from, request));
      if (!settlement) {
        const expected = pending.cut.kind === 'advance' ? pending.cut.gaps : [];
        await checkCheckpointArchive(w, rec, s, archive, cursor.gap?.cursor, expected);
      }
      // the finalized check of the signed packet records its refusal too: a resume does not repeat it unchanged
      const finalizedStale = await savedSettlementIsStale(settlement,
        () => recoveryImportPreflight(w, rec, journal, from, request, packet.requiredSignerEpoch));
      stale ||= finalizedStale;
      if (!stale && (latestStale || latestBeyondEndpoint)) {
        throw new WalletError('CompanionUnknown', 'wait for the newer settlement endpoint to certify');
      }
      (journal.signerEpochs ??= {})[hx(hash)] = String(packet.requiredSignerEpoch);
      saveRecovery(w, rec, journal);
    }
    if (b1) {
      if (settlement && !pacedSettlement) await w.bridge.resumeFinalSettlement(rec, raw, attempts.map(({ raw }) => raw), policy?.renewal);
      await w.bridge.checkB1PayoutWindow(rec, true, policy?.renewal);
      if (!recoveryBidCovers(request, await w.bridge.evm.fees())) {
        if (!policy?.renewal && journal.renewals?.[hx(hash)]?.length) {
          throw new Nb2Error('CapacityPreflight', 'this saved payout requires renewed B1 payer authorization');
        }
        throw new PendingRecoveryBidTooLow(stale);
      }
      schedule = await authorizeRecoveryReplay(w, rec, release, journal, cursor, saved, attempts, policy, stale);
    }
    await w.bridge.checkErc20FeeWindow(rec, false, request, policy?.renewal, policy);
    await w.bridge.journal.indexDurableSend(raw);
    if (w.bridge.cfg.erc20) await w.bridge.journal.preparePayerBroadcast(rec, w.bridge.cfg.chainId, raw);
    if (b1) await w.bridge.checkB1PayoutWindow(rec, true, policy?.renewal, schedule, {
      request, caps: stale && policy ? recoveryPayerPolicy(rec, policy) : policy, checkNextBid: stale,
    });
    if (pacedSettlement) {
      const competing = await w.bridge.checkSettlement(bytes(rec.returnId, 32), archive, release.deployment.recovery, undefined,
        attempts.map(({ hash }) => hash));
      if (competing.state === 'paid') retainPayment(w, rec, hx(competing.txHash));
      if (competing.state !== 'not-paid') return competing;
    }
    if (settlement) await checkRecoverySettlement(w, rec, request, policy, schedule);
    try { await w.bridge.evm.sendRaw(raw); }
    catch (e) {
      // Keep the signed packet for the caller's next receipt-first poll when the gateway throttles the send.
      if (e instanceof RpcError && e.rateLimited) return { state: 'pending', txHash: hash };
      if (!(e instanceof AmbiguousBroadcast)) throw e;
    }
    mined = await outcome();
  }
  const unresolved = async (): Promise<RecoveryResult> => {
    // a marker that a failed receipt was seen (no blind resend), not a budget: a failure not certified yet stays pending
    if (failed || pending.failureProofReads !== undefined) {
      const reads = Math.min((pending.failureProofReads ?? 0) + 1, FAILURE_PROOF_READS);
      const block = failed && failedAt !== undefined ? String(failedAt) : pending.failureBlock;
      if (reads !== pending.failureProofReads || block !== pending.failureBlock) {
        pending.failureProofReads = reads;
        if (block !== undefined) pending.failureBlock = block;
        saveRecovery(w, rec, journal);
      }
    }
    if (pruned) return { state: 'needs-archive', txHash: hash, missing };
    if (pending.cut.kind === 'settle' && !pacedSettlement) {
      await w.bridge.checkFinalSettlement(rec.returnId, request.data, policy?.renewal, true, request.nonce);
    }
    return { state: 'pending', txHash: hash };
  };
  if (mined === 'missing' || mined === 'pending') return unresolved();
  if (mined === 'failed') {
    (journal.attempts ??= []).push(pending.raw);
    if (certifiedFailure) (journal.certifiedFailures ??= {})[pending.nonce] = certifiedFailure;
    delete journal.pending;
    saveRecovery(w, rec, journal);
    if (certifiedFailure) backupRecoverySigningAttempts(w, rec, journal);
    return { state: 'retry', txHash: hash };
  }
  if (mined === 'earlier-paid' || pending.cut.kind === 'settle') {
    const result = await reconcile?.();
    return !result || result.state === 'not-paid' || result.state === 'pending' ? unresolved() : result;
  }
  let acquired;
  try {
    acquired = await w.bridge.verifyWithTrust((trust) => s.acquire(trust, packet.event!, archive.map((r) => recoveryRpcSource(r, successfulHash))));
  } catch (e) {
    if (e instanceof WalletError && (e.reason === 'CompanionUnknown' || e.reason === 'EvidenceMissing')) {
      return unresolved();
    }
    throw e;
  }
  return confirm(acquired.receipt, hx(successfulHash));
}

export async function returnHeadroom(w: Wallet, token: Uint8Array): Promise<string> {
  const held = await w.bridge.verifyToken(token);
  const { operations, bytes: size, ordinarySegments } = w.bridge.returnHeadroom(token);
  return `${held.amount} wei held, ${size} evidence bytes, room for at most ${ordinarySegments} ordinary gap proofs by size, ${Math.ceil(operations / 16)} minimum recovery packets through Complete; funding and gas are checked before signing`;
}
