import { sha256 } from '@noble/hashes/sha2.js';
import { eq, toHex } from '../bytes.js';
import { B1_ADMISSION_SCHEMA, b1CalibrationDigest, boundedInt, checkGenerationProfile, HOLDER_TERMS_SPECIFICATION, requireB1Envelope,
  type AdmissionBinding, type AdmissionBounds, type AdmissionEnvelope } from './admission.js';
import type { Config } from './config.js';
import { fail } from './errors.js';
import type { IssuerConstructor, IssuerTemplate } from './issuer-template.js';
import { B1_RECEIPT_BYTES, quoteRecovery, quoteRecoveryGapBatch, type OrdinaryCalibrationRange, type RecoveryCalibrationRange } from './recovery-cost.js';

/** Update this identifier when issuer recovery packet widths or planning change. */
export const LEGACY_ISSUER_PLANNER = '3444c89fc0039115bbc335ff4dfc07c439dbba2d';
export const PREVIOUS_ISSUER_PLANNER = '80bcb180cfe310050246f84a076b44f38b52769b';
export const ISSUER_PLANNER = '46c9f924cf0b133ae230dbcccfd5380e7152ddb4';
export const RECEIPT_RULE_V2 = '0x2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94';

/** A trusted network profile, independent of any issuer-supplied discovery data. */
export interface IssuerNetwork {
  chainId: bigint;
  executionGenesis: Uint8Array;
  rootGenesis: Uint8Array;
  semanticProfileHash: Uint8Array;
  receiptRule: typeof RECEIPT_RULE_V2;
  factory: Uint8Array;
  factoryRuntimeHash: Uint8Array;
  factoryBlock: bigint;
  vaultInitcodeHash: Uint8Array;
  recoveryInitcodeHash: Uint8Array;
}

/** Hints improve availability when an archive is required. They confer no authority. */
export interface IssuerLocators {
  creationTx?: Uint8Array;
  activationTx?: Uint8Array;
}

export interface IssuerMeasurement {
  bounds: AdmissionBounds;
  ranges: readonly RecoveryCalibrationRange[];
  ordinaryRanges?: readonly OrdinaryCalibrationRange[];
  payoutLogs: readonly { topics: number; dataLength: number; firstByte?: number }[];
}

export interface IssuerAdmissionPolicy {
  network: IssuerNetwork;
  ingress: AdmissionBinding['ingress'];
  emitterDigest: string;
  sealSpacingBlocks: number;
  generationProfile: Uint8Array;
  planner: string;
  measurements: Partial<Record<IssuerTemplate, IssuerMeasurement>>;
}

const hex = (b: Uint8Array) => '0x' + toHex(b);
const sha256Hex = (b: Uint8Array) => hex(sha256(b));
/** Identity obtained by authenticating the issuer and its bridge against the network. */
export interface IssuerIdentity {
  cfg: Config;
  gamma: Uint8Array;
  domain: Uint8Array;
  template: IssuerTemplate;
  args: IssuerConstructor;
  name?: string;
  symbol?: string;
  decimals: 18;
  token: Uint8Array;
  tokenRuntime: Uint8Array;
  vault: Uint8Array;
  vaultRuntime: Uint8Array;
  recovery: Uint8Array;
  recoveryRuntime: Uint8Array;
  creationTx: Uint8Array;
  activationTx: Uint8Array;
  activationBlock: bigint;
}

/** Use the locally pinned per-template rows. An issuer cannot supply these with its locator. */
export function deriveIssuerAdmission(identity: IssuerIdentity, policy: IssuerAdmissionPolicy) {
  const measured = policy.measurements[identity.template];
  if (!measured) return fail('CapacityPreflight', `issuer token: ${identity.template} has no measured limits for this network`);
  const { cfg, gamma, vaultRuntime, recovery, recoveryRuntime, token, tokenRuntime } = identity;
  const { bounds, ranges, ordinaryRanges = [], payoutLogs } = structuredClone(measured);
  const { ingress, planner, emitterDigest, sealSpacingBlocks, generationProfile } = policy;
  if (!cfg.erc20 || !eq(cfg.executionGenesis, policy.network.executionGenesis) || cfg.chainId !== policy.network.chainId ||
      !eq(cfg.semanticProfileHash, policy.network.semanticProfileHash) || policy.network.receiptRule !== RECEIPT_RULE_V2 ||
      bounds.assetClass !== 'erc20-exact' || (bounds.ordinaryAttempts === 1) !== (ordinaryRanges.length > 0) ||
      !ordinaryRanges.every(row => boundedInt(row.maxEvidenceBytes, 1, ingress.calldataBytes) &&
        boundedInt(row.maxOperations, 2, 604) && typeof row.maxGaps === 'bigint' && row.maxGaps >= 0n && row.maxGaps <= 1024n &&
        typeof row.execution === 'bigint' && row.execution > 0n && typeof row.maxGas === 'bigint' &&
        row.maxGas >= 21_001n && row.maxGas <= BigInt(Math.min(ingress.gas, 16_777_216)) &&
        boundedInt(row.maxSignedBytes, 69, ingress.signedBytes)) || !/^[0-9a-f]{40}$/.test(planner) ||
      !/^0x[0-9a-f]{64}$/.test(emitterDigest) || !Number.isSafeInteger(sealSpacingBlocks) || sealSpacingBlocks < 0 ||
      /^0x0+$/.test(emitterDigest) || !boundedInt(ingress.gas, 21_001, 24_000_000) ||
      !boundedInt(ingress.calldataBytes, 68, 393_216) || !boundedInt(ingress.signedBytes, 69, 524_288) ||
      !boundedInt(ingress.peerSignedBytes, ingress.signedBytes) || !boundedInt(ingress.frameBytes, ingress.signedBytes, 1_048_576) ||
      b1CalibrationDigest(payoutLogs) !== b1CalibrationDigest([{ topics: 3, dataLength: 32 }])) {
    return fail('CapacityPreflight', 'issuer token: inconsistent measured network limits');
  }
  const calibration = { pins: cfg.erc20.pins, runtimeHash: recoveryRuntime, vaultRuntimeHash: vaultRuntime, ranges };
  const routeLimits = { chainId: cfg.chainId, maxNonce: (1n << 64n) - 2n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n,
    balance: 0n, feeBudget: 0n, worstCaseEnvelope: true, gas: BigInt(ingress.gas),
    signedBytes: ingress.signedBytes, calldataBytes: ingress.calldataBytes };
  const ends = [0, B1_RECEIPT_BYTES];
  if (!ranges.every(row => boundedInt(row.minReceiptBytes, 0, row.max.receiptBytes) &&
      boundedInt(row.max.receiptBytes, 0, B1_RECEIPT_BYTES) && typeof row.execution === 'bigint' && row.execution > 0n &&
      typeof row.maxGas === 'bigint' && row.maxGas >= 21_001n && row.maxGas <= routeLimits.gas &&
      boundedInt(row.maxSignedBytes, 69, ingress.signedBytes)) ||
      !ends.every(receipt => ranges.some(row => row.max.entry === 'run' && row.max.operations === 1 && row.max.receiptBytes === receipt &&
        quoteRecovery(row.max, calibration, routeLimits, true))) ||
      !quoteRecoveryGapBatch(cfg.K, bounds.advanceBatch, calibration, routeLimits, B1_RECEIPT_BYTES)) {
    return fail('CapacityPreflight', 'issuer token: measured limits do not cover the required recovery calls');
  }
  const binding: AdmissionBinding = {
    genesis: hex(cfg.executionGenesis), gammaSha256: sha256Hex(gamma), vaultRuntime: hex(vaultRuntime), sealSpacingBlocks,
    verifierRuntime: hex(cfg.verifierCodeHash), recoveryRuntime: hex(recoveryRuntime), recoveryPins: hex(cfg.erc20.pins),
    profileSha256: hex(cfg.semanticProfileHash), specification: HOLDER_TERMS_SPECIFICATION,
    calibrationSha256: b1CalibrationDigest({ ranges, ordinaryRanges }), admissionBoundsSha256: b1CalibrationDigest(bounds),
    blockPolicySha256: sha256Hex(generationProfile), receiptRule: RECEIPT_RULE_V2, emitterDigest, token: hex(token),
    tokenRuntime: hex(tokenRuntime), walletRevision: planner, receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32', ingress,
  };
  const envelope: AdmissionEnvelope = { schema: B1_ADMISSION_SCHEMA, qualification: 'qualified', binding, bounds };
  requireB1Envelope(envelope);
  checkGenerationProfile(binding, generationProfile);
  const deployment = { salt: cfg.erc20.generation, recovery, runtimeHash: recoveryRuntime, vaultRuntimeHash: vaultRuntime, pins: cfg.erc20.pins };
  return { envelope, walletRevision: planner, expectedBinding: b1CalibrationDigest(binding), generationProfile, deployment, calibration, ordinaryRanges, payoutLogs };
}
