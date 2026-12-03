/**
 * The native bridge v2 wallet API (NB2-07, bft-core#1103). A wallet bridges native UCT with these calls and does not handle segments,
 * gap proofs or receipt tries itself:
 *
 *   EVM -> Unicity   planDeposit, submitDeposit, collectDepositProof, mint
 *   circulation      transfer, split (ordinary token operations; nothing touches the EVM)
 *   Unicity -> EVM   planReturn, burn, buildRedeem, submitRedeem, reconcile
 *
 * Network adapters fetch bytes; pure functions verify them offline. Every step is journaled BEFORE the step it enables, so a crash at
 * any point resumes by calling the same function again with the same identifier:
 *   - the deposit secret's intent and its backed-up high-water mark exist before value is sent (`submitDeposit` refuses otherwise);
 *   - every signed EVM transaction is journaled before it is broadcast, and an earlier send is reconciled before any new one;
 *   - a burn's exact request is journaled before it is certified, and the certified burn before success is reported;
 *   - the burn index comes from a verified SegmentSealed receipt (or is zero), never from a plain RPC number outside test deployments.
 */
import { arrivals, B1_RECEIPT_BYTES, b1BaseFeeCeiling, b1BurnMask, b1CalibrationDigest, b1SettlementFields, b1PayoutBid, b1PayerRenewalId, b1PayerRenewalIds, b1RecoveryBid, boundedInt, boundedWei, checkB1Lineage, checkB1Receipt, checkB1RenewedPayout, checkD2GenerationProfile, decodeB1Held, forwardReserve, settlementHeights, MAX_BASE_FEE, ordinaryProofs, qualifiedB1Fees, quoteB1BidCeiling, type B1Bid, type B1PayerRenewal,
  requireB1Envelopes, requirePacedNativeTestRelease, PACED_NATIVE_TEST, PACED_NATIVE_TEST_DISCLOSURE, requireSettlementSlack, IDLE_SETTLEMENT_WINDOW_VERSION, RETURN_MARKET_FEES, settlementLandingLag, settlementPacketHeights, wholePathPrice, type AdmissionPrice, type B1PayoutSchedule, type B1SettlementLimits, type BlockRate, type FeeEnvelope, type PeakWindowEnvelope } from './admission.js';
import { concat, eq, toHex } from '../bytes.js';
import { type LogShape, MAX_BRIDGE_RECEIPT_BYTES, payoutReceiptBound, receiptLimitOf, validateLogShapes } from './receipt-limit.js';
import { addressWord, approveCalldata, classifyRedeemError, decodeBytesReturn, depositErc20Calldata, decodeDeposited, decodePaid, decodeRevert, depositCalldata, redeemCalldata, redeemCalldataLength, SELECTOR, type DecodedError, type RedeemAction } from './abi.js';
import { ascii, beInt, cArr, cBytes, u256 } from './cbor.js';
import { buildParams, configIdentities, decodeConfig, domainOf, log2, type Build, type Config } from './config.js';
import { HE, HU, parseKey, verifyUnlock } from './crypto.js';
import {
  TOPIC, depositTopic, decodeDepositProof, decodeReceiptBacking, depositIntentSecret, depositSalt, encodeReceiptBacking, firstOwnerOf, rhoOf, verifyDepositEvidence, verifyReceiptLog,
} from './deposit.js';
import { ERC20_RETURN_RISKS, erc20Create2, type Erc20ActivationPins } from './erc20.js';
import { Nb2Error, SettlementWaiting, WalletError, fail, refuse } from './errors.js';
import { decodeSignedTx, replacementBid, requireFeeOnlyReplacement, signTx, type EvmSigner, type SignedTx, type TxRequest } from './evm.js';
import { bindHeader, type Header } from './header.js';
import { MeasuredGasModel, createAddress, redeemTxFraming, type GasModel, type RedeemShape } from './gas.js';
import {
  Journal, continuationReserve, dec, executionPayerOf, hex, undec, unhex, payerNonceLimit, remainingOrdinaryAttempts, remainingRecoveryCalls, remainingRecoveryFee,
  type PayerCommitments, type DepositRecord, type IntentsRecord, type JournalStore, type ReturnRecord, type SendRecord, type SplitRecord, type StagedB1Payout,
} from './journal.js';
import { recoveredSettlementEta, recoveryGeneration, type CertifiedVaultHead, type GapPacket, type RecoveryDeployment } from './recovery.js';
import { checkRecoveryCalibration, preflightRecovery, quoteB1Recovery, quoteErc20Call, quoteOrdinaryExecution, quoteScheduledRecoveryFee,
  validRecoveryLimits, recoveryCatchUpCalls, type Erc20SigningBounds, type OrdinaryCalibrationRange,
  type RecoveryBacklog, type RecoveryCalibration, type RecoveryLimits } from './recovery-cost.js';
import { burnIndex, capacityExceeded, capacityPreflight, maxProofs, checkStateRead, verifySealReceipt, type SealReceipt } from './rules.js';
import { AmbiguousBroadcast, CERTIFICATION_DEPTH, EvmReader, ProofUnavailable, RpcError, revertDataOf, type JsonRpc, type ReceiptJson } from './rpc.js';
import type { RawLog } from './abi.js';
import { buildHistory, checkSegmentLog, gapProofLen, genesisHead, type Segment } from './segment.js';
import { MAX_MINT_PROOF, MAX_TRANSFER_PAIR, encodeToken, decodeToken, burnPredicate, signaturePredicate, tokenIdOf, valueData, lineageOf, parseTransfer, parseCertification, stateId, encodePredicate, encodeProof, encodeCertification } from './token.js';
import {
  appendTransfer, certifyChecked, headOf, childMint, freshMask, mintRequest, splitPlan, tokenOfChild, tokenOfMint, transferProofLimit, transferRequest, type Aggregator, type OwnerSigner,
} from './tokenops.js';
import { bindTrust, decodeUc, isCertificationTrustPending, verifyEvmUc, type TrustInput } from './trust.js';
import { burnTransitionId, decodeEvidence, encodeReturnData, evidenceOf, redemptionId, verifyHeld, verifyPart, verifySplit, type Verdict } from './verify.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';

interface SettlementObservation {
  segment: bigint; head: Uint8Array; population: bigint; lastSeal?: bigint;
  block: { header: Header; hash: Uint8Array };
  tip: { height: bigint; validUntilMs: bigint };
  observedAtMs: bigint;
}

type SettlementWindow = ReturnType<typeof b1SettlementFields>;
type SettlementRescue = SettlementWindow & { settlementNonce?: string };

function settlementRescueFields(limits: B1SettlementLimits & { settlementNonce?: bigint }): SettlementRescue {
  return { ...b1SettlementFields(limits), ...(limits.settlementNonce !== undefined && { settlementNonce: dec(limits.settlementNonce) }) };
}

type SettlementPacketWindow = SettlementWindow & {
  segment: string; height: string; blockHash: string; observedAtMs?: string;
  callHash?: string; payer?: string; nonce?: string; vaultHead?: string;
  draft?: true;
};

function settlementScope(key: string, rescue?: SettlementRescue, drainHash?: string): string {
  if (!rescue) return key;
  const nonce = rescue.settlementNonce === undefined ? '' : `-nonce-${rescue.settlementNonce}`;
  return `${key}/rescue-${rescue.inclusionBlock}-${rescue.paidBlock}-${rescue.expiresMs}${nonce}${drainHash ? '-' + drainHash : ''}`;
}

function settlementPacketKey(key: string, calldata: Uint8Array, rescue?: SettlementRescue, drainHash?: string): string {
  const scope = rescue ? settlementScope(key, rescue, drainHash) : `${key}/original`;
  return `${scope}/${toHex(HE(calldata))}`;
}

const assetSelector = (signature: string) => HE(ascii(signature)).slice(0, 4);

export async function verifyErc20Activation(
  evm: EvmReader, cfg: Config, gamma: Uint8Array, pins: Erc20ActivationPins, trust: TrustInput,
  vaultRuntime: Uint8Array, deploymentBlock: bigint,
): Promise<void> {
  return checkErc20Activation(evm, cfg, gamma, pins, vaultRuntime, deploymentBlock, (verify) => verify(trust));
}

async function checkErc20Activation(
  evm: EvmReader, cfg: Config, gamma: Uint8Array, pins: Erc20ActivationPins, vaultRuntime: Uint8Array, deploymentBlock: bigint,
  verifyWithTrust: (verify: (trust: TrustInput) => Promise<void>) => Promise<void>,
): Promise<void> {
  const erc20 = cfg.erc20;
  if (!erc20 || pins.factory.length !== 20 || [pins.factoryRuntimeHash, pins.vaultInitcodeHash,
    pins.recoveryInitcodeHash, pins.activationTx, vaultRuntime].some((v) => v.length !== 32)) {
    return refuse('BadDeployment', 'invalid ERC20 release pins');
  }
  const { asset, ty, aid } = configIdentities(cfg);
  if (!eq(asset, cfg.asset) || !eq(ty, cfg.ty) || !eq(aid, cfg.aid)) {
    return refuse('BadDeployment', 'ERC20 asset identity differs from the execution genesis and token');
  }
  const token = addressWord(erc20.token);
  const vault = erc20Create2(pins.factory, token, pins.vaultInitcodeHash);
  const recovery = erc20Create2(pins.factory, HE(token), pins.recoveryInitcodeHash);
  if (!eq(vault, cfg.vault)) return refuse('BadDeployment', 'the vault differs from the pinned CREATE2 address');

  const genesis = await evm.headerByNumber(0n);
  if (!genesis || !eq(genesis.hash, cfg.executionGenesis)) return refuse('BadDeployment', 'the RPC serves another execution genesis');
  const [factoryCode, ordinaryCode, recoveryCode, factoryCfg, vaultHash, recoveryHash, generation, graphPins] = await Promise.all([
    evm.code(pins.factory), evm.code(cfg.verifier), evm.code(recovery),
    evm.call(pins.factory, concat(assetSelector('config(address)'), token)),
    evm.call(pins.factory, assetSelector('VAULT_INITCODE_HASH()')),
    evm.call(pins.factory, assetSelector('RECOVERY_INITCODE_HASH()')),
    evm.call(pins.factory, assetSelector('GENERATION()')),
    evm.call(pins.factory, assetSelector('PINS()')),
  ]);
  if (!eq(HE(factoryCode), pins.factoryRuntimeHash) || !eq(HE(ordinaryCode), cfg.verifierCodeHash)
    || !eq(decodeBytesReturn(factoryCfg), gamma) || !eq(vaultHash, pins.vaultInitcodeHash)
    || !eq(recoveryHash, pins.recoveryInitcodeHash) || !eq(generation, erc20.generation)
    || !eq(graphPins, erc20.pins) || recoveryCode.length === 0) {
    return refuse('BadDeployment', 'the factory or verifier graph differs from the pinned deployment');
  }
  const expected = {
    topics: [TOPIC.ERC20Activated, token, addressWord(vault), addressWord(recovery)],
    data: concat(domainOf(gamma), vaultRuntime, HE(recoveryCode)),
  };
  const proof = await evm.receiptProof(pins.activationTx, pins.factory, TOPIC.ERC20Activated, false, expected, [], undefined, true);
  await verifyWithTrust(async (trust) => {
    const log = await verifyReceiptLog(cfg, trust, proof.proof, pins.factory);
    if (log.header.number !== deploymentBlock || log.topics.length !== expected.topics.length
      || log.topics.some((t, i) => !eq(t, expected.topics[i])) || !eq(log.data, expected.data)) {
      return refuse('BadDeployment', 'the certified activation differs from the pinned deployment');
    }
  });
}

/** Optional display metadata. The read budget and accepted reply sizes are bounded. */
export async function readErc20Metadata(evm: EvmReader, token: Uint8Array): Promise<{ symbol?: string; decimals?: number }> {
  const read = (name: string) => evm.call(token, assetSelector(name), undefined, 30_000n).catch(() => new Uint8Array());
  const [decimalReply, symbolReply] = await Promise.all([read('decimals()'), read('symbol()')]);
  const rawDecimals = decimalReply.length === 32 ? beInt(decimalReply) : 256n;
  const decimals = rawDecimals <= 36n ? Number(rawDecimals) : undefined;
  let symbol: string | undefined;
  if (symbolReply.length >= 64 && symbolReply.length <= 96) {
    try {
      const b = decodeBytesReturn(symbolReply);
      if (b.length <= 16 && b.every((x) => x >= 0x21 && x <= 0x7e)) symbol = new TextDecoder().decode(b) || undefined;
    } catch { /* fall back to the token address */ }
  }
  return { symbol, decimals };
}

/** Run the vault's bounded payout checks in an eth_call that always rolls back. */
export async function previewErc20Recipient(evm: EvmReader, cfg: Config, recipient: Uint8Array, amount: bigint): Promise<void> {
  if (!cfg.erc20) return;
  const data = concat(assetSelector('previewPayout(address,uint256)'), addressWord(recipient), u256(amount));
  try {
    await evm.call(cfg.vault, data, undefined, 350_000n);
  } catch (error) {
    const marker = error instanceof RpcError && error.code !== 0 ? revertDataOf(error) : null;
    if (marker && eq(marker, assetSelector('PayoutPreviewPassed()'))) return;
  }
  return refuse('RecipientRefused', 'the ERC20 payout simulation did not confirm an exact transfer');
}

/** Verify the three deployed dependencies against the authenticated recovery runtime's immutables. */
export async function verifyRecoveryDependencies(evm: EvmReader, recovery: Uint8Array): Promise<void> {
  const [receipts, lineage, receiptHash, lineageHash, registryHash] = await Promise.all(
    ['RECEIPTS()', 'LINEAGE()', 'RECEIPTS_HASH()', 'LINEAGE_HASH()', 'REGISTRY_HASH()'].map((getter) => evm.call(recovery, assetSelector(getter))));
  const address = (word: Uint8Array) => word.length === 32 && beInt(word.subarray(0, 12)) === 0n ? word.subarray(12) : fail('CapacityPreflight', 'invalid recovery helper address');
  const helpers = [address(receipts), address(lineage), unhex('0xff00000000000000000000000000000000000002')];
  const expected = [receiptHash, lineageHash, registryHash];
  const runtimes = await Promise.all(helpers.map((helper) => evm.code(helper)));
  if (runtimes.some((code, i) => code.length === 0 || !eq(HE(code), expected[i]))) {
    fail('CapacityPreflight', 'recovery dependency runtime differs from its pinned hash');
  }
}
/** The deployment manifest pins outside D (section 4.3; the manifest schema is NB2-09's). */
export interface DeploymentPins {
  gamma: Uint8Array;
  build: Build;
  vaultRuntimeCodeHash: Uint8Array;
  /** Immutable deployment spacing. New holder burns require a digest-bound value, including explicit zero. */
  sealSpacingBlocks?: number;
  maxEncodedTxBytes: bigint;
  userGasLimit: bigint;
  gasReserve: bigint;
  returnReserveSegments: bigint;
  deploymentBlock: bigint;
  stateReadOnly: boolean;
  /** The plausibility bound of a stateReadOnly index read (default 64). */
  maxJump?: bigint;
  /** The chain's native gas schedules (CERT_BATCH_V2, the RSMT membership, SHA-256), as the default gas model names them. */
  nativeGasSchedule?: string;
  erc20?: Erc20ActivationPins;
  /** Authenticated recovery envelopes, outside Γ. Missing bounds refuse funded burns. */
  b1Admission?: { fee?: FeeEnvelope; peak?: PeakWindowEnvelope; blockRate?: BlockRate; walletRevision?: string; expectedBinding?: string;
    /** Exact b1-profile.json bytes, required for new deployment-bound burns. */
    generationProfile?: Uint8Array };
  /** Explicit opt-in for releases carrying only disposable test-value budgets. */
  disposableTestnet?: boolean;
}

export interface BridgeOptions {
  pins: DeploymentPins;
  trust: TrustInput;
  rpc: JsonRpc;
  /** Independent RPC serving the release signer’s live certified-tip attestations and their certificates. */
  certifiedTipRpc?: JsonRpc;
  /** Compressed signer key authenticated by the release tip policy digest. */
  certifiedTipPublicKey?: Uint8Array;
  aggregator: Aggregator;
  journal: JournalStore;
  /** k_w: the 32-byte wallet bridge key, derived from the wallet seed (see {@link deriveBridgeKey}). */
  bridgeKey: Uint8Array;
  /** The wallet-versioned name of the k_w derivation, recorded in the journal. */
  keyScheme?: string;
  /** Back up the intent high-water mark with the seed (section 12.1). Required unless `requireBackup` is false. */
  backup?: (intents: IntentsRecord) => Promise<void>;
  /** Default true: a deposit is not sent before its intent's high-water mark is backed up. */
  requireBackup?: boolean;
  gas?: GasModel;
  /** Blocks the head must advance, after a send's nonce is seen used without its success receipt, before the send counts as dead. */
  deadAfterBlocks?: bigint;
  /** A seal receipt older than this many blocks gives a warning: the index then reflects a stale view (default 7,200). */
  maxSealAgeBlocks?: bigint;
  /**
   * Extend the trust-base history (append the authenticated successor entries) when a certificate's epoch is not held yet. A seal
   * receipt or a token refused with the retryable NoEntryForEpoch is retried once after it; it is never treated as invalid.
   */
  refreshTrust?: () => Promise<TrustInput | void>;
  /** Required freshness window for a wallet using its configured live UTB source. */
  trustFreshnessMs?: number;
  /** Only for local fixtures that use an old verifier or have no live UTB source. */
  unsafeTestTrust?: boolean;
  /** Monotonic elapsed time. A new session starts stale because elapsed time across restarts is uncertain. */
  trustClock?: () => number;
  /** Receipt polling. */
  receiptTimeoutMs?: number;
  pollMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/** SHA-256 of the revision-2 NB2 semantic descriptor shipped by bft-core#1299. */
export const IMPORTED_TIP_PROFILE_HASH = '63158aeb61ee273e6c319c19f1663ec3910d6b5403b7affc90dec31813514e7e';

export const ERC20_PROFILE_HASH = 'f05dd5c3563165d73c1cf91a5af79ec7afcaa77edc90061c6e7666bf53a8b0b6';

export const TESTNET_TRUST_FRESHNESS_MS = 15 * 60_000;
export const PRODUCTION_TRUST_FRESHNESS_MS = 7 * 24 * 60 * 60_000;

export const DEFAULT_KEY_SCHEME = 'nb2-hmac-sha256-v1';

/** k_w = HMAC-SHA256(key = seed, "unicity-nb2/wallet-bridge-key/v1"): the {@link DEFAULT_KEY_SCHEME} derivation. */
export const deriveBridgeKey = (seed: Uint8Array): Uint8Array => hmac(sha256, seed, ascii('unicity-nb2/wallet-bridge-key/v1'));

export interface DepositPlan { intent: bigint; amount: bigint; rho: Uint8Array; firstOwner: Uint8Array; calldata: Uint8Array; record: DepositRecord }

/** Ask for a verified alternative when the exact signed request holds a proof awaiting history. */
export interface ProofRecoveryOptions { recoverProof?: boolean }

export interface ReturnPlan {
  returnId: Uint8Array;
  amount: bigint;
  recipient: Uint8Array;
  a: bigint;
  /** The endpoint estimate and the history already owed from a. */
  cObs: bigint;
  pNow: bigint;
  /** The proofs that fit beside the evidence (bytes) and the remaining margin: pMax - (pNow + returnReserveSegments). */
  pMax: bigint;
  marginSegments: bigint;
  gasLimit: bigint;
  warnings: string[];
  price?: AdmissionPrice;
  record: ReturnRecord;
}

/** A wallet may admit recovery when the calibrated ordinary route cannot fit. */
export interface ReturnAdmission {
  ordinaryEnvelope?: { encodedBytes: bigint; gas: bigint; gasFor?: (shape: RedeemShape) => bigint | null };
  /**
   * A native recipient with code: the holder's bound on the logs its payout callback emits through the return's horizon (bft-core#1355).
   * Without it a contract recipient is refused before the burn, since its callback could make every payout receipt exceed the limit.
   */
  recipientCallbackLogs?: readonly LogShape[];

  checkOrdinary?(record: ReturnRecord, gas: bigint): Promise<void>;
  /** Optional UCT admission policy. ERC20 uses the release inputs below. */
  recover?(record: ReturnRecord): Promise<NonNullable<ReturnRecord['recovery']>>;
  erc20Recovery?: Erc20ReturnRecovery;
  b1?: Pick<Erc20ReturnRecovery, 'deployment' | 'calibration' | 'limits' | 'ordinaryRanges'> & {
    feeWindowMs: bigint;
    ordinaryAttempts: bigint;
  };
  /** Called with the final whole-path quote before the burn signer is invoked. */
  /** Present the final quote, including the market-fee disclosure, before owner signing. */
  showPrice?(price: AdmissionPrice): void | Promise<void>;
  beforeCertification?(record: ReturnRecord): Promise<void>;
}

export interface Erc20ReturnRecovery {
  deployment: RecoveryDeployment;
  calibration: RecoveryCalibration;
  backlog: Omit<RecoveryBacklog, 'signedStart' | 'observed'>;
  limits: Omit<RecoveryLimits, 'chainId' | 'worstCaseEnvelope'>;
  signingBounds?: Omit<Erc20SigningBounds, 'ordinary'>;
  ordinaryAttempts?: Pick<NonNullable<Erc20SigningBounds['ordinary']>, 'attemptsBeforeFallback' | 'inclusionMs'>;
  ordinaryRanges?: readonly OrdinaryCalibrationRange[];
}

export interface RedeemOptions {
  /** Simulate a payout the bridge-receipt limit refused before, unchanged (bft-core#1355); without it the refusal is repeated locally. */
  retryReceiptLimit?: boolean;
  recovery?: Uint8Array;
  envelope?: ReturnAdmission['ordinaryEnvelope'];
  archives?: readonly EvmReader[];
  /** Current payer authorization for a contested ERC20 claim. */
  erc20Policy?: Omit<RecoveryLimits, 'chainId' | 'worstCaseEnvelope' | 'balance'>;
  erc20Recovery?: Pick<Erc20ReturnRecovery, 'deployment' | 'calibration'>;
  b1Renewal?: B1PayerRenewal;
  admit?: (request: TxRequest, prior: readonly SendRecord[], remainingFee?: bigint) => Promise<void>;
}

export interface RedeemTx { returnId: Uint8Array; calldata: Uint8Array; gasLimit: bigint; P: bigint; endpoint: bigint; history: Uint8Array; eta: Uint8Array; claimedStart: bigint }

export type ReconcileResult =
  | { state: 'paid'; txHash: Uint8Array; blockNumber: bigint }
  | { state: 'pending'; txHash: Uint8Array }
  /**
   * The node answered, in this read, that it no longer holds part of the proof (`missing` names it): read it from an archive. Never a
   * verdict on a block that is merely not certified yet, and never reached by counting reads.
   */
  | { state: 'needs-archive'; txHash: Uint8Array; missing?: string }
  /**
   * A payment by another party (an indexed or remembered claim, not one of this wallet's sends) was seen and is gone: no reader serves its
   * receipt, or only in a block that is not canonical, though every reader's head is CERTIFICATION_DEPTH past it. Not pruned and not
   * pending: the claim is not on the chain. Nothing is signed while it is held; it is paid if the transaction lands again. Once every
   * reader's head is VANISHED_CLAIM_HORIZON past the return's first unproven peer claim, it is dropped and the own payout proceeds.
   */
  | { state: 'vanished'; txHash: Uint8Array }
  | { state: 'route-blocked'; txHash: Uint8Array; route: 'ordinary' | 'recovery'; payer?: Uint8Array }
  | { state: 'not-paid'; lastFailure?: { txHash: Uint8Array; action: RedeemAction; error: DecodedError | null } };

export interface ReturnEvidence {
  b1Renewal?: RedeemOptions['b1Renewal'];
  b1PayerLimits?: RedeemOptions['erc20Policy'];
  /** Exact signed settlement hashes held locally. */
  settlements?: readonly Uint8Array[];
  /** Also check matching pending-block calls before reporting a provisional payment hint. */
  pending?: { recovery?: Uint8Array };
  /** A certified vault receipt. Its transaction hash is a lookup hint. */
  paid?: ReturnRecord['paid'];
  /**
   * This wallet's own signed transactions outside `sends` (a continuation route's settle packet and its replaced or superseded copies), as
   * raw bytes. A claim among them that left the chain is the wallet's own: its observation is dropped so the route offers the same bytes
   * again, never reported as another party's `vanished` payment.
   */
  own?: readonly Uint8Array[];
  readOnly?: boolean;
  /** Rebroadcast a pending payout the bridge-receipt limit refused before, after a fresh exact check (bft-core#1355). */
  retryReceiptLimit?: boolean;
}

/**
 * The cap of the `paidProof.reads` and `failureProofReads` markers. They only remember that a proof read was tried (a resend waits for
 * it); reaching the cap never means needs-archive. A payout block not yet certified stays pending for as long as it takes.
 */
export const FAILURE_PROOF_READS = 3;

/**
 * Blocks, on every reader's own head, after this return first saw an unproven claim of another party's payment, before such a claim no
 * reader holds canonically is dropped and the wallet proceeds with its own payout (the vault's AlreadyPaid refuses a double payment).
 * Between CERTIFICATION_DEPTH and this horizon the claim is reported as `vanished`.
 */
export const VANISHED_CLAIM_HORIZON = 64n;

/** Where a receipt of a claim was served: by which reader, in which block. */
interface SeenReceipt { reader: EvmReader; number: bigint; hash: Uint8Array }

const optional = (d: string | undefined): bigint | undefined => (d === undefined ? undefined : undec(d));

/** What a pruned answer says is missing. */
const missingOf = (e: unknown): string | undefined =>
  e instanceof ProofUnavailable ? e.missing : e instanceof Nb2Error ? e.detail ?? 'certified evidence' : undefined;

const hexq = (b: Uint8Array): string => `0x${toHex(b)}`;

function redeemRefusal(e: DecodedError, detail?: string): Nb2Error {
  return new Nb2Error(e.rule, detail, e.args.map((v) => typeof v === 'bigint' ? String(v) : hexq(v)),
    e.inner && redeemRefusal(e.inner));
}

// Import folds together the exact signed request, its optional terminal, and a vault Paid receipt.
const RETURN_IMPORT = {
  absent:           { signed: 'adopt',   terminal: 'adopt',  paid: 'adopt' },
  planned:          { signed: 'adopt',   terminal: 'adopt',  paid: 'adopt' },
  'burn-requested': { signed: 'certify', terminal: 'attach', paid: 'reconcile' },
  burned:           { signed: 'keep',    terminal: 'keep',   paid: 'reconcile' },
  submitted:        { signed: 'keep',    terminal: 'keep',   paid: 'reconcile' },
  paid:             { signed: 'keep',    terminal: 'attach', paid: 'keep' },
} as const;

export class NativeBridgeV2 {
  public readonly cfg: Config;
  public readonly domain: Uint8Array;
  public readonly journal: Journal;
  public readonly evm: EvmReader;
  public readonly gas: GasModel;
  private readonly keyScheme: string;
  /** k_w, kept out of the options object. */
  readonly #kw: Uint8Array;
  private readonly opts: Omit<BridgeOptions, 'bridgeKey'>;
  /** In-process serialization per journal key (with the store's compare-and-swap across processes). */
  private readonly locks = new Map<string, Promise<unknown>>();
  /** Whether the gas model applies to this deployment (checked once, from its runtime codes and native gas schedule). */
  private gasFits: boolean | null = null;
  private lastTrustSync?: number;
  private trustSuspended = false;
  private refreshingTrust?: Promise<void>;
  private readonly settlementObservations = new WeakMap<SettlementObservation, SettlementObservation>();

  private constructor(options: BridgeOptions, private readonly pacedTest?: ReturnType<typeof requirePacedNativeTestRelease>) {
    const { bridgeKey, ...opts } = options;
    if (opts.pins.b1Admission) opts.pins = { ...opts.pins, b1Admission: structuredClone(opts.pins.b1Admission) };
    opts.certifiedTipPublicKey = opts.certifiedTipPublicKey?.slice();
    this.opts = opts;
    this.cfg = decodeConfig(opts.pins.gamma, buildParams(opts.pins.build));
    this.domain = domainOf(opts.pins.gamma);
    bindTrust(opts.trust, this.cfg);
    if (!opts.unsafeTestTrust && toHex(this.cfg.semanticProfileHash) !== (this.cfg.erc20 ? ERC20_PROFILE_HASH : IMPORTED_TIP_PROFILE_HASH)) {
      refuse('BadDeployment', 'the wallet requires the paired imported-tip NB2 semantic profile');
    }
    if (!opts.unsafeTestTrust) opts.trustFreshnessMs ??= PRODUCTION_TRUST_FRESHNESS_MS;
    if (opts.trustFreshnessMs !== undefined && (!Number.isFinite(opts.trustFreshnessMs) || opts.trustFreshnessMs <= 0)) {
      refuse('BadInput', 'the UTB freshness window must be positive and finite');
    }
    if (bridgeKey.length !== 32) refuse('BadInput', 'k_w is 32 bytes');
    this.#kw = bridgeKey.slice();
    if (opts.requireBackup !== false && opts.backup === undefined) refuse('BadInput', 'a backup of the intent high-water mark is required (or requireBackup: false on a test deployment)');
    this.journal = new Journal(opts.journal, this.domain);
    this.evm = new EvmReader(opts.rpc, pacedTest !== undefined);
    this.gas = opts.gas ?? new MeasuredGasModel();
    this.keyScheme = opts.keyScheme ?? DEFAULT_KEY_SCHEME;
  }

  /**
   * Open the bridge for one pinned deployment. The installation check (section 4.3): the chain ID, the vault's exact Γ through config()
   * and its runtime code hash. These come from the RPC, which the wallet trusts here exactly as far as its manifest source.
   */
  public static async open(opts: BridgeOptions, check = true): Promise<NativeBridgeV2> {
    const b = new NativeBridgeV2({ ...opts, trust: await opts.trust.snapshot() });
    if (check || b.cfg.erc20) await b.checkInstallation();
    return b;
  }

  /** Test admission is explicit and always checks the installation against the exact pinned release. */
  public static async openPacedNativeTest(opts: BridgeOptions, manifest: Uint8Array, expectedSha256: string, walletRevision: string): Promise<NativeBridgeV2> {
    const release = requirePacedNativeTestRelease(manifest, expectedSha256, walletRevision);
    const pins = structuredClone(opts.pins);
    if (pins.b1Admission !== undefined) fail('CapacityPreflight', 'paced native test manifest has competing qualified admission pins');
    const key = unhex(release.certifiedTip.publicKey);
    if (!opts.certifiedTipRpc || opts.certifiedTipRpc === opts.rpc ||
        (opts.certifiedTipPublicKey && !eq(opts.certifiedTipPublicKey, key))) {
      fail('CapacityPreflight', 'the release-bound independent certified tip source is required');
    }
    const b = new NativeBridgeV2({ ...opts, pins, certifiedTipPublicKey: key, trust: await opts.trust.snapshot(),
      unsafeTestTrust: false, trustFreshnessMs: opts.trustFreshnessMs ?? TESTNET_TRUST_FRESHNESS_MS }, release);
    const published = release.pins;
    if (b.cfg.erc20 || pins.erc20 || pins.stateReadOnly !== false || published.stateReadOnly !== false ||
        b.cfg.chainId !== release.chainId || hex(b.cfg.executionGenesis) !== published.executionGenesis ||
        hex(b.cfg.vault) !== published.vaultAddress || hex(pins.gamma) !== published.gamma ||
        pins.build !== published.build || hex(pins.vaultRuntimeCodeHash) !== published.vaultRuntimeCodeHash ||
        pins.sealSpacingBlocks !== published.sealSpacingBlocks || pins.deploymentBlock !== BigInt(published.deploymentBlock) ||
        pins.maxEncodedTxBytes !== BigInt(published.maxEncodedTxBytes) || pins.userGasLimit !== BigInt(published.userGasLimit) ||
        pins.gasReserve !== BigInt(published.gasReserve) || pins.returnReserveSegments !== BigInt(published.returnReserveSegments)) {
      fail('CapacityPreflight', 'wallet pins differ from the paced native test deployment');
    }
    await b.checkInstallation();
    const genesis = await b.evm.headerByNumber(0n);
    if (!genesis || !eq(genesis.hash, b.cfg.executionGenesis)) fail('CapacityPreflight', 'RPC execution genesis differs from the release');
    return b;
  }

  public get admissionMode() { return this.pacedTest && PACED_NATIVE_TEST; }
  public get pacedSettlement(): boolean { return !!(this.pacedTest || this.opts.pins.b1Admission?.blockRate?.sealSpacingBlocks); }

  private async checkInstallation(): Promise<void> {
    const { opts, cfg, evm } = this;
    if ((await evm.chainId()) !== cfg.chainId) refuse('BadDeployment', 'the RPC serves another chain');
    if (!eq(await evm.vaultConfig(cfg.vault), opts.pins.gamma)) refuse('BadDeployment', 'the vault\'s config() is not the pinned Γ');
    if (!eq(HE(await evm.code(cfg.vault)), opts.pins.vaultRuntimeCodeHash)) refuse('BadDeployment', 'the vault runtime code hash is not the pinned one');
    if (cfg.erc20) {
      if (!opts.pins.erc20) return refuse('BadDeployment', 'the ERC20 activation pins are missing');
      await checkErc20Activation(evm, cfg, opts.pins.gamma, opts.pins.erc20,
        opts.pins.vaultRuntimeCodeHash, opts.pins.deploymentBlock, (verify) => this.retryingTrust(verify));
      await this.journal.openErc20PayerJournal(cfg.chainId);
    }
  }

  private sleep(ms: number): Promise<void> {
    return (this.opts.sleep ?? ((x) => new Promise((r) => setTimeout(r, x))))(ms);
  }
  private now(): number {
    return (this.opts.now ?? Date.now)();
  }

  /** Run `f` after every earlier call holding `key` in this instance has finished. */
  private async locked<T>(key: string, f: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => { release = r; });
    const chained = prev.then(() => mine);
    this.locks.set(key, chained);
    await prev.catch(() => undefined);
    try {
      return await f();
    } finally {
      release();
      if (this.locks.get(key) === chained) this.locks.delete(key);
    }
  }

  // ==== EVM -> Unicity ==================================================================================================

  /** r for intent i (never stored unless the wallet asks: it is derivable from k_w and i). */
  public secretOf(i: bigint): Uint8Array {
    return depositIntentSecret(this.#kw, this.domain, i);
  }

  /**
   * Plan a deposit of `amount` to the Unicity owner `ownerKey` (compressed key): allocate a never-used intent i, derive r and rho, and
   * journal the plan with the new high-water mark, which is handed to the backup. Serialized: two plans never share an intent.
   */
  public planDeposit(amount: bigint, ownerKey: Uint8Array, minCredit?: bigint): Promise<DepositPlan> {
    if (amount <= 0n || amount >= 1n << 256n) refuse('BadInput', 'a deposit amount is a positive uint256');
    const erc20 = this.cfg.erc20;
    if (erc20 ? (minCredit === undefined || minCredit <= 0n || minCredit > amount) : minCredit !== undefined) {
      refuse('BadInput', 'ERC20 deposits require 0 < minCredit <= requested');
    }
    parseKey(ownerKey);
    return this.locked('intents', async () => {
      const cur = await this.journal.intentsForUpdate();
      if (cur !== null && cur.keyScheme !== this.keyScheme) refuse('BadInput', `the journal's intents use key scheme ${cur.keyScheme}`);
      const i = cur === null ? 0n : undec(cur.next);
      // a rewrite keeps the record's unknown fields (docs/nb2-journal.md)
      const intents: IntentsRecord = { ...(cur ?? {}), ...this.journal.base(), kind: 'intents', keyScheme: this.keyScheme, next: dec(i + 1n) };
      // the counter moves first, by compare-and-swap: a crash wastes intent i, another writer makes this one fail; i is never reused
      await this.journal.putIntents(intents);
      const r = this.secretOf(i);
      const rho = rhoOf(this.domain, r);
      const firstOwner = firstOwnerOf(ownerKey);
      const rec: DepositRecord = {
        ...this.journal.base(), kind: 'deposit', keyScheme: this.keyScheme, intent: dec(i), amount: dec(amount), ownerKey: hex(ownerKey),
        firstOwner: hex(firstOwner), rho: hex(rho), status: 'planned', backedUp: false, sends: [],
        ...(erc20 ? { erc20Token: hex(erc20.token), requested: dec(amount), minCredit: dec(minCredit!) } : {}),
        plannedBlock: dec(await this.evm.saneHead()),
      };
      await this.journal.putDeposit(rec);
      if (this.opts.backup) {
        await this.opts.backup(intents);
        rec.backedUp = true;
        await this.journal.putDeposit(rec);
      }
      return { intent: i, amount, rho, firstOwner, calldata: this.depositData(rec), record: rec };
    });
  }

  /** Record that the wallet backed up the high-water mark covering this intent by other means. */
  public markBackedUp(intent: bigint): Promise<void> {
    return this.locked(`deposit/${intent}`, async () => {
      const rec = await this.depositRecord(intent);
      rec.backedUp = true;
      await this.journal.putDeposit(rec);
    });
  }

  private async depositRecord(i: bigint): Promise<DepositRecord> {
    return (await this.journal.depositForUpdate(i)) ?? refuse('JournalNotPersisted', `no journal entry for intent ${i}`);
  }

  private b1Envelopes() {
    const admission = this.opts.pins.b1Admission;
    return requireB1Envelopes(admission?.fee, admission?.peak, admission?.blockRate);
  }

  private requiresB1Admission(): boolean {
    return this.pacedTest !== undefined || this.opts.pins.b1Admission !== undefined || (!this.opts.unsafeTestTrust && !this.opts.pins.disposableTestnet);
  }

  private requireErc20Qualification(): void {
    if (this.cfg.erc20 && !this.opts.unsafeTestTrust && (
      this.opts.pins.erc20?.fundingQualified !== true || this.opts.pins.returnReserveSegments < 64n)) {
      fail('CapacityPreflight', 'the ERC20 deployment is awaiting real-value qualification');
    }
  }

  private depositData(rec: DepositRecord): Uint8Array {
    const owner = unhex(rec.firstOwner);
    const rho = unhex(rec.rho);
    if (!this.cfg.erc20) return depositCalldata(owner, rho);
    if (rec.erc20Token !== hex(this.cfg.erc20.token) || rec.requested === undefined || rec.minCredit === undefined) {
      return refuse('JournalNotPersisted', 'the ERC20 intent is missing the token, requested amount or minimum credit');
    }
    const requested = undec(rec.requested);
    const min = undec(rec.minCredit);
    if (min <= 0n || min > requested || requested >= 1n << 256n) {
      return refuse('JournalNotPersisted', 'the ERC20 intent has invalid credit bounds');
    }
    return depositErc20Calldata(requested, min, owner, rho);
  }

  private async approveDeposit(rec: DepositRecord, signer: EvmSigner, token: Uint8Array): Promise<void> {
    const requested = undec(rec.requested!);
    const allowance = async () => {
      const reply = await this.evm.call(token, concat(SELECTOR.allowance, addressWord(signer.address), addressWord(this.cfg.vault)));
      if (reply.length !== 32) return refuse('ProviderFault', 'invalid ERC20 allowance response');
      return beInt(reply);
    };
    const save = () => this.journal.putDeposit(rec);
    if (rec.approvalSends?.length) {
      const landed = await this.landedSend(rec.approvalSends, save);
      if (landed === 'pending') return refuse('Unconfirmed', 'an earlier token approval is pending. Call submitDeposit again to reconcile');
      rec.approvalSends = [];
      await save();
    }
    const current = await allowance();
    if (current === requested) return;
    for (const target of current === 0n ? [requested] : [0n, requested]) {
      const data = approveCalldata(this.cfg.vault, target);
      const estimate = await this.evm.estimateGas({ from: signer.address, to: token, data, value: 0n });
      if (!('gas' in estimate)) return refuse('Reverted', `token approval simulation refused: ${estimate.message}`);
      const gas = estimate.gas + (estimate.gas + 4n) / 5n;
      if (gas <= 0n || gas > this.opts.pins.userGasLimit) fail('CapacityExceeded', 'approval gas exceeds the user limit');
      const tx = await this.signed(signer, token, data, 0n, gas);
      rec.approvalSends = [this.sendRecord(tx)];
      await save();
      const receipt = await this.broadcastAndWait(tx);
      if (receipt === null) return refuse('Unconfirmed', 'token approval has no receipt yet. Call submitDeposit again to reconcile');
      if (BigInt(receipt.status) !== 1n || await allowance() !== target) {
        return refuse('Reverted', 'token approval did not set the exact allowance');
      }
      rec.approvalSends = [];
      await save();
    }
  }

  /** Every Deposited event of the vault carrying `rho`, from block `from`, in chain order. */
  private async depositsWithRho(rho: Uint8Array, from: bigint): Promise<{ l: RawLog; n: bigint; amount: bigint; firstOwner: Uint8Array }[]> {
    const out: { l: RawLog; n: bigint; amount: bigint; firstOwner: Uint8Array }[] = [];
    for (const l of await this.evm.logs(this.cfg.vault, [hexq(depositTopic(this.cfg.erc20?.token))], from, await this.evm.saneHead())) {
      const d = decodeDeposited(l, this.cfg.erc20?.token);
      if (d !== null && eq(l.address, this.cfg.vault) && eq(d.domain, this.domain) && eq(d.rho, rho)) out.push({ l, n: d.n, amount: d.amount, firstOwner: d.firstOwner });
    }
    return out;
  }

  /**
   * Send the deposit. Refuses a plan whose journal entry is not persisted exactly as planned, or whose high-water mark is not backed
   * up. Earlier sends of the intent are reconciled first, and before the first send the vault's events are searched for a deposit that
   * already carries this rho (another device on the same backup), so a retry never deposits twice.
   */
  public submitDeposit(plan: DepositPlan | bigint, signer: EvmSigner): Promise<{ txHash: Uint8Array; depositNumber: bigint; blockNumber: bigint }> {
    const i = typeof plan === 'bigint' ? plan : plan.intent;
    const submit = () => this.locked(`deposit/${i}`, async () => {
      const rec = await this.journal.depositForUpdate(i);
      if (rec === null) refuse('JournalNotPersisted', `intent ${i} is not in the journal: plan it first`);
      if (typeof plan !== 'bigint' && (rec!.rho !== hex(plan.rho) || (rec!.requested ?? rec!.amount) !== dec(plan.amount))) refuse('JournalNotPersisted', 'the journal entry is not this plan');
      if (!eq(rhoOf(this.domain, this.secretOf(i)), unhex(rec!.rho))) refuse('JournalNotPersisted', 'the journal entry does not derive from this wallet key');
      const hw = await this.journal.intentsForUpdate();
      if (hw === null || undec(hw.next) <= i) refuse('JournalNotPersisted', 'the intent high-water mark does not cover this intent');
      if (this.opts.requireBackup !== false && !rec!.backedUp) refuse('JournalNotPersisted', 'the high-water mark covering this intent is not backed up');
      if (rec!.status !== 'planned' && rec!.status !== 'submitted') {
        return { txHash: unhex(rec!.depositTx!), depositNumber: undec(rec!.depositNumber!), blockNumber: undec(rec!.blockNumber!) };
      }
      const landed = await this.landedSend(rec!.sends, () => this.journal.putDeposit(rec!));
      if (landed === 'pending') refuse('Unconfirmed', 'an earlier deposit transaction may still be pending: wait or reconcile, never resend blindly');
      if (landed !== null) return this.recordDeposit(rec!, landed);
      if (rec!.sends.length === 0) {
        const seen = await this.depositsWithRho(unhex(rec!.rho), rec!.plannedBlock === undefined ? this.opts.pins.deploymentBlock : undec(rec!.plannedBlock));
        if (seen.length > 0) return this.adoptDeposits(rec!, seen);
      }
      const erc20 = this.cfg.erc20;
      const value = erc20 ? 0n : undec(rec!.amount);
      const data = this.depositData(rec!);
      if (erc20) {
        this.requireErc20Qualification();
        await this.approveDeposit(rec!, signer, erc20.token);
      }
      let gasLimit: bigint;
      if (await this.gasApplies()) {
        gasLimit = this.gas.depositGasLimit();
      } else {
        const estimate = await this.evm.estimateGas({ from: signer.address, to: this.cfg.vault, data, value });
        if (!('gas' in estimate)) refuse('Reverted', `deposit simulation refused: ${estimate.message}`);
        gasLimit = estimate.gas + (estimate.gas + 4n) / 5n;
      }
      if (gasLimit <= 0n || gasLimit > this.opts.pins.userGasLimit) fail('CapacityExceeded', 'deposit gas exceeds the user limit');
      const tx = await this.signed(signer, this.cfg.vault, data, value, gasLimit);
      rec!.sends.push(this.sendRecord(tx));
      rec!.status = 'submitted';
      await this.journal.putDeposit(rec!);
      const r = await this.broadcastAndWait(tx);
      if (r === null) refuse('Unconfirmed', `deposit 0x${toHex(tx.hash)} has no receipt yet: call submitDeposit again to reconcile`);
      if (BigInt(r!.status) !== 1n) refuse('Reverted', `deposit 0x${toHex(tx.hash)} reverted`);
      return this.recordDeposit(rec!, r!);
    });
    return this.cfg.erc20 ? this.locked(`erc20-approval/${toHex(signer.address)}`, submit) : submit();
  }

  private async recordDeposit(rec: DepositRecord, r: ReceiptJson): Promise<{ txHash: Uint8Array; depositNumber: bigint; blockNumber: bigint }> {
    const l = r.logs.find((x) => eq(unhex(x.address.toLowerCase()), this.cfg.vault) && x.topics[0]?.toLowerCase() === hex(depositTopic(this.cfg.erc20?.token)));
    if (l === undefined) refuse('ProviderFault', 'the deposit receipt has no Deposited log');
    const d = decodeDeposited({ address: this.cfg.vault, topics: l!.topics.map((x) => unhex(x.toLowerCase())), data: unhex(l!.data.toLowerCase()), blockNumber: 0n, blockHash: new Uint8Array(32), transactionHash: new Uint8Array(32), logIndex: 0n }, this.cfg.erc20?.token);
    if (d === null || !eq(d.rho, unhex(rec.rho))) refuse('ProviderFault', 'the Deposited log is not this intent\'s');
    // the event's D is this deployment's: the same rho under another vault configuration at this address is not this deposit
    if (!eq(d!.domain, this.domain)) refuse('ProviderFault', 'the Deposited log carries another deployment\'s domain D');
    if (this.cfg.erc20) {
      if (d!.amount > undec(rec.requested!) || d!.amount < undec(rec.minCredit!) || hex(d!.firstOwner) !== rec.firstOwner) {
        return refuse('ProviderFault', 'the ERC20 lock receipt differs from the journaled bounds');
      }
      rec.amount = dec(d!.amount);
    }
    rec.depositTx = r.transactionHash.toLowerCase();
    rec.blockNumber = dec(BigInt(r.blockNumber));
    rec.depositNumber = dec(d!.n);
    rec.status = 'deposited';
    // merge, never replace: the record's own deposit, what was journaled before, and every deposit carrying this rho on chain
    const own = { tx: rec.depositTx, depositNumber: rec.depositNumber, blockNumber: rec.blockNumber, amount: dec(d!.amount), firstOwner: hex(d!.firstOwner) };
    const scan = await this.depositsWithRho(unhex(rec.rho), rec.plannedBlock === undefined ? this.opts.pins.deploymentBlock : undec(rec.plannedBlock));
    this.mergeSeen(rec, [own, ...scan.map((x) => ({ tx: hex(x.l.transactionHash), depositNumber: dec(x.n), blockNumber: dec(x.l.blockNumber), amount: dec(x.amount), firstOwner: hex(x.firstOwner) }))]);
    await this.journal.putDeposit(rec);
    return { txHash: unhex(rec.depositTx), depositNumber: d!.n, blockNumber: BigInt(r.blockNumber) };
  }

  /** Merge deposit entries into `seenDeposits` by deposit number, keeping journaled tokens, in number order. */
  private mergeSeen(rec: DepositRecord, entries: NonNullable<DepositRecord['seenDeposits']>): void {
    const known = new Map((rec.seenDeposits ?? []).map((x) => [x.depositNumber, x]));
    for (const e of entries) if (!known.has(e.depositNumber)) known.set(e.depositNumber, e);
    rec.seenDeposits = [...known.values()].sort((a, b) => (undec(a.depositNumber) < undec(b.depositNumber) ? -1 : 1));
  }

  /** Journal the deposits found for a record's rho: the first becomes its own, every one is listed (each is a separate root token). */
  private async adoptDeposits(rec: DepositRecord, seen: { l: RawLog; n: bigint; amount: bigint; firstOwner: Uint8Array }[]): Promise<{ txHash: Uint8Array; depositNumber: bigint; blockNumber: bigint }> {
    this.mergeSeen(rec, seen.map((s) => ({ tx: hex(s.l.transactionHash), depositNumber: dec(s.n), blockNumber: dec(s.l.blockNumber), amount: dec(s.amount), firstOwner: hex(s.firstOwner) })));
    if (rec.status === 'planned' || rec.status === 'submitted') {
      const first = this.cfg.erc20 && rec.requested !== undefined && rec.minCredit !== undefined
        ? seen.find((s) => s.amount >= undec(rec.minCredit!) && s.amount <= undec(rec.requested!) && hex(s.firstOwner) === rec.firstOwner)
        : seen[0];
      if (!first) return refuse('ProviderFault', 'no ERC20 lock matches the journaled credit bounds and owner');
      rec.depositTx = hex(first.l.transactionHash);
      rec.blockNumber = dec(first.l.blockNumber);
      rec.depositNumber = dec(first.n);
      rec.amount = dec(first.amount);
      rec.firstOwner = hex(first.firstOwner);
      rec.ownerKey = hex(first.firstOwner.subarray(9));
      rec.status = 'deposited';
    }
    await this.journal.putDeposit(rec);
    return { txHash: unhex(rec.depositTx!), depositNumber: undec(rec.depositNumber!), blockNumber: undec(rec.blockNumber!) };
  }

  /** The receipt proof and J of deposit number `n` of intent `i`, verified offline. */
  private async proveDeposit(i: bigint, tx: Uint8Array, n: bigint, amount: bigint, firstOwner: Uint8Array): Promise<{ receiptProof: Uint8Array; reason: Uint8Array }> {
    const token = this.cfg.erc20?.token;
    const topic = depositTopic(token);
    const topics = token ? [topic, u256(n), addressWord(token)] : [topic, u256(n)];
    try {
      const rp = await this.evm.mintReceiptProof(tx, this.cfg.vault,
        token !== undefined || toHex(this.cfg.semanticProfileHash) === IMPORTED_TIP_PROFILE_HASH, topic, topics);
      const reason = encodeReceiptBacking({ d: this.domain, n, r: this.secretOf(i), proof: rp.proof });
      // A constructed proof must fit the offline mint verifier before it enters the journal.
      const j = decodeReceiptBacking(reason);
      const ev = await this.retryingTrust((trust) => verifyDepositEvidence(this.cfg, this.domain, trust, j));
      if (ev.v !== amount || !eq(ev.firstOwner, firstOwner)) refuse('ProviderFault', 'the certified deposit is not the planned one');
      return { receiptProof: rp.encoded, reason };
    } catch (e) {
      return this.depositProofError(e);
    }
  }

  private depositProofError(e: unknown): never {
    if (e instanceof Nb2Error && e.innermost === 'InputTooLarge') {
      fail('InputTooLarge', 'this deposit receipt exceeds the offline proof limits for this release');
    }
    throw e;
  }

  private decodeDepositReason(reason: Uint8Array): ReturnType<typeof decodeReceiptBacking> {
    try {
      return decodeReceiptBacking(reason);
    } catch (e) {
      return this.depositProofError(e);
    }
  }

  /** The ordinary mint with reason J, certified by the aggregator and verified offline. */
  private async mintWith(reason: Uint8Array, ownerKey: Uint8Array, amount: bigint,
    saved: string | undefined, save: (proof: string) => Promise<void>, recoverProof?: boolean): Promise<Uint8Array> {
    const j = this.decodeDepositReason(reason);
    const m = {
      network: this.cfg.network, recipient: signaturePredicate(ownerKey), salt: depositSalt(this.domain, j.n, j.r), type: this.cfg.ty,
      justification: reason, data: valueData(this.cfg.aid, amount), deadline: null,
    };
    const { tx, cd } = mintRequest(m);
    return this.retainedCertification(cd, MAX_MINT_PROOF, saved, save, async (proof, trust) => {
      const token = tokenOfMint(tx, proof);
      const held = await verifyHeld(this.cfg, this.domain, trust, decodeToken(token));
      if (held.amount !== amount) refuse('ProviderFault', 'the minted amount differs');
      return token;
    }, { recoverProof });
  }

  /**
   * Fetch the certified header evidence and the block's receipts, build the receipt proof and verify it offline (section 6.2 steps 1 to
   * 7), then journal J. Retry `CompanionUnknown` after a round (the block's certificate is served once its child block exists).
   */
  public collectDepositProof(intent: bigint): Promise<{ reason: Uint8Array; depositNumber: bigint }> {
    return this.locked(`deposit/${intent}`, async () => {
      const rec = await this.depositRecord(intent);
      if (rec.status === 'proven' || rec.status === 'minted') {
        const reason = unhex(rec.reason!);
        if (rec.status === 'proven') this.decodeDepositReason(reason);
        return { reason, depositNumber: undec(rec.depositNumber!) };
      }
      if (rec.status !== 'deposited') refuse('NotPending', `intent ${intent} is ${rec.status}: submit the deposit first`);
      const n = undec(rec.depositNumber!);
      const p = await this.proveDeposit(intent, unhex(rec.depositTx!), n, undec(rec.amount), unhex(rec.firstOwner));
      rec.receiptProof = hex(p.receiptProof);
      rec.reason = hex(p.reason);
      rec.status = 'proven';
      await this.journal.putDeposit(rec);
      return { reason: p.reason, depositNumber: n };
    });
  }

  /** Mint with receipt-backed reason J. Recovery can look for a verified alternative to an ahead proof. */
  public mint(intent: bigint, options?: ProofRecoveryOptions): Promise<Uint8Array> {
    const recoverProof = options?.recoverProof;
    return this.locked(`deposit/${intent}`, async () => {
      const rec = await this.depositRecord(intent);
      if (rec.status === 'minted') return this.verifiedTokenBytes(unhex(rec.token!));
      if (rec.status !== 'proven') refuse('NotPending', `intent ${intent} is ${rec.status}: collect the deposit proof first`);
      const held = this.opts.trust;
      const token = await this.mintWith(unhex(rec.reason!), unhex(rec.ownerKey), undec(rec.amount), rec.mintProof, async (proof) => {
        rec.mintProof = proof;
        await this.journal.putDeposit(rec);
      }, recoverProof);
      rec.token = hex(token);
      delete rec.mintProof;
      rec.status = 'minted';
      const mine = rec.seenDeposits?.find((x) => x.depositNumber === rec.depositNumber);
      if (mine !== undefined) mine.token = rec.token;
      await this.journal.putDeposit(rec);
      return held === this.opts.trust && !this.refreshingTrust && !this.trustStale() ? token : this.verifiedTokenBytes(token);
    });
  }

  /**
   * Mint a further deposit that carries this intent's rho (`seenDeposits`): a reused secret, or a second device. Its value is a
   * separate root token with its own deposit number; nothing is lost.
   */
  public mintExtraDeposit(intent: bigint, depositNumber: bigint, options?: ProofRecoveryOptions): Promise<Uint8Array> {
    const recoverProof = options?.recoverProof;
    return this.locked(`deposit/${intent}`, async () => {
      const rec = await this.depositRecord(intent);
      const x = (rec.seenDeposits ?? []).find((s) => s.depositNumber === dec(depositNumber));
      if (x === undefined) refuse('NotPending', `no deposit number ${depositNumber} is journaled for intent ${intent}`);
      if (x!.token !== undefined) return this.verifiedTokenBytes(unhex(x!.token));
      const held = this.opts.trust;
      // the entry's own first owner: another device may have deposited this rho to another key
      const firstOwner = unhex(x!.firstOwner);
      const reason = x!.reason === undefined ? (await this.proveDeposit(intent, unhex(x!.tx), depositNumber, undec(x!.amount), firstOwner)).reason : unhex(x!.reason);
      const token = await this.mintWith(reason, firstOwner.subarray(9), undec(x!.amount), x!.mintProof, async (proof) => {
        x!.reason = hex(reason);
        x!.mintProof = proof;
        await this.journal.putDeposit(rec);
      }, recoverProof);
      x!.token = hex(token);
      delete x!.reason;
      delete x!.mintProof;
      await this.journal.putDeposit(rec);
      return held === this.opts.trust && !this.refreshingTrust && !this.trustStale() ? token : this.verifiedTokenBytes(token);
    });
  }

  /**
   * Recover deposits from the seed (k_w) and a backed-up high-water mark (section 5.1): every intent below `next` is matched by its rho
   * against the vault's Deposited events. A match upgrades a planned or submitted record (or creates the record) to deposited; every
   * deposit number seen for a rho is journaled. Intents without a matching event were never funded. A look-ahead past the mark does
   * not replace it.
   */
  public async recoverDeposits(next: bigint): Promise<bigint[]> {
    await this.locked('intents', async () => {
      const cur = await this.journal.intentsForUpdate();
      if (cur === null || undec(cur.next) < next) await this.journal.putIntents({ ...(cur ?? {}), ...this.journal.base(), kind: 'intents', keyScheme: this.keyScheme, next: dec(next) });
    });
    const want = new Map<string, bigint>();
    for (let i = 0n; i < next; i++) want.set(toHex(rhoOf(this.domain, this.secretOf(i))), i);
    const byIntent = new Map<bigint, { l: RawLog; n: bigint; amount: bigint; firstOwner: Uint8Array }[]>();
    for (const l of await this.evm.logs(this.cfg.vault, [hexq(depositTopic(this.cfg.erc20?.token))], this.opts.pins.deploymentBlock, await this.evm.saneHead())) {
      const d = decodeDeposited(l, this.cfg.erc20?.token);
      if (d === null || !eq(l.address, this.cfg.vault) || !eq(d.domain, this.domain)) continue;
      const i = want.get(toHex(d.rho));
      if (i === undefined) continue;
      byIntent.set(i, [...(byIntent.get(i) ?? []), { l, n: d.n, amount: d.amount, firstOwner: d.firstOwner }]);
    }
    const found: bigint[] = [];
    for (const [i, seen] of [...byIntent].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      await this.locked(`deposit/${i}`, async () => {
        const rec: DepositRecord = (await this.journal.depositForUpdate(i)) ?? {
          ...this.journal.base(), kind: 'deposit', keyScheme: this.keyScheme, intent: dec(i), amount: dec(seen[0].amount),
          ownerKey: hex(seen[0].firstOwner.subarray(9)), firstOwner: hex(seen[0].firstOwner), rho: hex(rhoOf(this.domain, this.secretOf(i))),
          status: 'planned', backedUp: true, sends: [],
          ...(this.cfg.erc20 ? { erc20Token: hex(this.cfg.erc20.token) } : {}),
        };
        await this.adoptDeposits(rec, seen);
      });
      found.push(i);
    }
    return found;
  }

  // ==== circulation =====================================================================================================

  private async verifiedTokenBytes(token: Uint8Array): Promise<Uint8Array> {
    await this.verifyToken(token);
    return token;
  }

  /** Verify a held token fully offline (receipt origin, lineage, every certificate): its ID, amount, owner and spendable state. */
  public async verifyToken(token: Uint8Array): Promise<{ tokenId: Uint8Array; amount: bigint; owner: Uint8Array | null; state: Uint8Array }> {
    const part = decodeToken(token);
    const h = await this.retryingTrust((trust) => verifyHeld(this.cfg, this.domain, trust, part));
    return { tokenId: h.tokenId, amount: h.amount, owner: h.owner.type === 1n ? h.owner.params : null, state: h.state };
  }

  /** Verify incoming lineage and bind its receipt to the paired RPC's canonical child. */
  public async verifyReceivedToken(token: Uint8Array): ReturnType<NativeBridgeV2['verifyToken']> {
    if (!this.cfg.erc20 && toHex(this.cfg.semanticProfileHash) !== IMPORTED_TIP_PROFILE_HASH) return this.verifyToken(token);
    const part = decodeToken(Uint8Array.from(token));
    const mint = lineageOf(part)[0].mint;
    return this.retryingTrust(async (trust) => {
      const held = await verifyHeld(this.cfg, this.domain, trust, part);
      await this.evm.checkMintReceipt(decodeReceiptBacking(mint.justification!).proof);
      return { tokenId: held.tokenId, amount: held.amount, owner: held.owner.type === 1n ? held.owner.params : null, state: held.state };
    });
  }

  /** An ordinary transfer to `toKey`; the result is verified before it is returned. */
  public async transfer(token: Uint8Array, owner: OwnerSigner, toKey: Uint8Array, options?: ProofRecoveryOptions): Promise<Uint8Array> {
    const recoverProof = options?.recoverProof;
    token = Uint8Array.from(token);
    toKey = Uint8Array.from(toKey);
    parseKey(toKey);
    const id = hex(HU(token));
    return this.locked(`transfer/${id}`, async () => {
      let rec = await this.journal.transferForUpdate(id);
      if (rec === null) {
        await this.verifyToken(token);
        const { tx, cd } = await transferRequest(token, owner, { recipient: signaturePredicate(toKey), mask: freshMask(), data: null, deadline: null });
        rec = { ...this.journal.base(), kind: 'transfer', transferId: id, recipient: hex(toKey), tx: hex(tx), request: hex(cd) };
        await this.journal.putTransfer(rec);
      }
      if (rec.transferId !== id || rec.recipient !== hex(toKey)) refuse('JournalConflict', 'another transfer is held for this source');
      const tx = unhex(rec.tx);
      return this.retainedCertification(unhex(rec.request), transferProofLimit(tx), rec.proof, async (proof) => {
        rec.proof = proof;
        await this.journal.putTransfer(rec);
      }, async (proof, trust) => {
        const out = appendTransfer(token, tx, proof);
        const held = await verifyHeld(this.cfg, this.domain, trust, decodeToken(out));
        if (!eq(held.owner.params, toKey)) refuse('ProviderFault', 'the certified transfer has another recipient');
        return out;
      }, { recoverProof });
    });
  }

  /**
   * Split a held token into whole parts. The plan is journaled first, then the burn's
   * exact request, the burned parent and each child as it is minted; a call with the same `splitId` resumes.
   */
  public split(token: Uint8Array, owner: OwnerSigner, outputs: { ownerKey: Uint8Array; amount: bigint }[], splitId?: Uint8Array,
    options?: ProofRecoveryOptions): Promise<Uint8Array[]> {
    token = Uint8Array.from(token);
    outputs = outputs.map(({ ownerKey, amount }) => ({ ownerKey: Uint8Array.from(ownerKey), amount }));
    splitId = splitId === undefined ? undefined : Uint8Array.from(splitId);
    const id = splitId ?? HU(cArr(cBytes(ascii('UNICITY_NB2_WALLET_SPLIT')), cBytes(token)));
    const recoverProof = options?.recoverProof;
    return this.locked(`split/${toHex(id)}`, () => this.splitInner(token, owner, outputs, id, recoverProof));
  }

  private async splitInner(token: Uint8Array, owner: OwnerSigner, outputs: { ownerKey: Uint8Array; amount: bigint }[], id: Uint8Array,
    recoverProof?: boolean): Promise<Uint8Array[]> {
    let rec = await this.journal.splitForUpdate(hex(id));
    if (rec === null) {
      const held = await this.verifyToken(token);
      if (outputs.length === 0) refuse('BadInput', 'a split requires an output');
      let sum = 0n;
      for (const o of outputs) {
        if (o.amount <= 0n) refuse('BadInput', 'every output amount is positive');
        parseKey(o.ownerKey);
        sum += o.amount;
      }
      if (sum !== held.amount) refuse('BadInput', `the outputs sum to ${sum}, the token holds ${held.amount}`);
      rec = {
        ...this.journal.base(), kind: 'split', splitId: hex(id), source: hex(token), mask: hex(freshMask()), status: 'planned',
        outputs: outputs.map((o) => ({ ownerKey: hex(o.ownerKey), amount: dec(o.amount), salt: hex(crypto.getRandomValues(new Uint8Array(32))), token: null })),
      };
      await this.journal.putSplit(rec);
    }
    const parent = decodeToken(unhex(rec.source));
    const plan = splitPlan(parent, rec.outputs.map((o) => ({ ownerKey: unhex(o.ownerKey), amount: undec(o.amount), salt: unhex(o.salt) })), this.cfg.ty, this.cfg.aid, unhex(rec.mask));
    if (rec.status === 'planned') {
      const { tx, cd } = await transferRequest(unhex(rec.source), owner, plan.burn);
      rec.burnTx = hex(tx);
      rec.burnRequest = hex(cd);
      rec.status = 'burn-requested';
      await this.journal.putSplit(rec);
    }
    const verifyBurn = async (burned: Uint8Array, trust: TrustInput) => {
      const split = await verifySplit(this.cfg, this.domain, trust, decodeToken(burned));
      if (!eq(split.manifest, plan.tree.root)) refuse('ProviderFault', 'certified split manifest differs from the plan');
      return { burned, split };
    };
    const refreshBurn = async () => {
      const tx = unhex(rec.burnTx!);
      const verified = await this.retainedCertification(unhex(rec.burnRequest!), transferProofLimit(tx), rec.burnProof, async (proof) => {
        rec.burnProof = proof;
        await this.journal.putSplit(rec);
      }, (proof, trust) => verifyBurn(appendTransfer(unhex(rec.source), tx, proof), trust), { recoverProof });
      rec.burned = hex(verified.burned);
      delete rec.burnProof;
      rec.status = 'burned';
      await this.journal.putSplit(rec);
      return verified;
    };
    let verified;
    if (rec.status === 'burn-requested') {
      verified = await refreshBurn();
    } else {
      try {
        verified = await this.retryingTrust((trust) => verifyBurn(unhex(rec.burned!), trust));
      } catch (error) {
        // A journal from the previous verifier may have recorded an unchecked proof.
        if (rec.status !== 'burned' || !(error instanceof Nb2Error) || this.trustBehind(error) ||
            rec.outputs.some((output) => output.token !== null || output.mintProof !== undefined)) throw error;
        verified = await refreshBurn();
      }
    }
    const { burned, split } = verified;
    const held = this.opts.trust;
    const cached = rec.outputs.some((output) => output.token !== null);
    for (let k = 0; k < rec.outputs.length; k++) {
      const output = rec.outputs[k];
      if (output.token !== null) continue;
      const { mint, allocation } = childMint(split.link, plan.tree, plan.children[k]);
      const { tx, cd } = mintRequest(mint);
      const child = await this.retainedCertification(cd, MAX_MINT_PROOF, output.mintProof, async (proof) => {
        output.mintProof = proof;
        await this.journal.putSplit(rec);
      }, async (proof, trust) => {
        const token = tokenOfChild(burned, allocation, tx, proof);
        const held = await verifyHeld(this.cfg, this.domain, trust, decodeToken(token));
        if (held.amount !== undec(output.amount)) refuse('ProviderFault', 'a split child has another amount');
        return token;
      }, { recoverProof });
      output.token = hex(child);
      delete output.mintProof;
      await this.journal.putSplit(rec);
    }
    rec.status = 'minted';
    await this.journal.putSplit(rec);
    const children = rec.outputs.map((o) => unhex(o.token!));
    if (cached || held !== this.opts.trust || this.refreshingTrust || this.trustStale()) {
      await this.retryingTrust(async (trust) => {
        for (const token of children) await verifyHeld(this.cfg, this.domain, trust, decodeToken(token));
      });
    }
    return children;
  }

  // ==== Unicity -> EVM ==================================================================================================

  /** The newest verified seal receipt (section 12.2) and its container, or null when the vault has never sealed. */
  public async newestSealReceipt(): Promise<{ receipt: SealReceipt; encoded: Uint8Array } | null> {
    const log = await this.evm.newestSeal(this.cfg.vault, this.opts.pins.deploymentBlock);
    if (log === null) return null;
    const rp = await this.evm.receiptProof(log.transactionHash, this.cfg.vault, TOPIC.SegmentSealed, false, log);
    const receipt = await this.retryingTrust((trust) => verifySealReceipt(this.cfg, this.domain, trust, rp.encoded));
    return { receipt, encoded: rp.encoded };
  }

  private async b1SealReceipt() {
    try { return await this.newestSealReceipt(); }
    catch (error) { return fail('CapacityPreflight', `could not authenticate the signing seal: ${(error as Error).message}`); }
  }

  private trustBehind(e: unknown): boolean {
    return isCertificationTrustPending(e);
  }

  /** Keep a certification result through trust refresh, retry and reload. */
  private async retainedCertification<T>(request: Uint8Array, maxBytes: number, saved: string | undefined,
    save: (proof: string) => Promise<void>, verify: (proof: Uint8Array, trust: TrustInput) => Promise<T>,
    options: ProofRecoveryOptions & { beforeCertification?: () => Promise<void> } = {}): Promise<T> {
    if (this.trustStale()) await this.syncTrust();
    let rejected = saved !== undefined;
    if (saved !== undefined && /^0x([0-9a-f]{2})*$/.test(saved)) {
      rejected = false;
      let replace = false;
      const verifySaved = async (trust: TrustInput) => {
        try { return await verify(unhex(saved), trust); } catch (error) {
          rejected = error instanceof Nb2Error && !this.trustBehind(error);
          replace = rejected || (options.recoverProof === true && isCertificationTrustPending(error));
          throw error;
        }
      };
      try {
        return options.recoverProof ? await this.retryingTrust(verifySaved, false) : await this.retryingTrust(verifySaved);
      } catch (error) {
        if (!replace) throw error;
      }
    }
    await options.beforeCertification?.();
    const proof = await certifyChecked(this.opts.aggregator, request, maxBytes);
    if (saved !== undefined) {
      try { await this.retryingTrust((trust) => verify(proof, trust), false); } catch (error) {
        // A proof awaiting trust can still be usable. Only stage an unverified
        // replacement when the old proof was definitively rejected.
        if (!rejected || !isCertificationTrustPending(error)) throw error;
        await save(hex(proof));
        return this.retryingTrust((trust) => verify(proof, trust));
      }
      await save(hex(proof));
      return this.retryingTrust((trust) => verify(proof, trust), false);
    }
    await save(hex(proof));
    return this.retryingTrust((trust) => verify(proof, trust));
  }

  private trustNow(): number {
    return (this.opts.trustClock ?? (() => performance.now()))();
  }

  private trustStale(): boolean {
    if (this.opts.trustFreshnessMs === undefined) return false;
    const now = this.trustNow();
    return this.trustSuspended || this.lastTrustSync === undefined || !Number.isFinite(now) || now < this.lastTrustSync ||
      now - this.lastTrustSync >= this.opts.trustFreshnessMs;
  }

  /** Synchronize through the same coalesced path used by verification. */
  public syncTrust(): Promise<void> {
    if (this.refreshingTrust) return this.refreshingTrust;
    this.refreshingTrust = this.installRefreshedTrust().catch((error: unknown) => {
      // A failed sync may have persisted a verified prefix. Suspend this session until it can install it.
      this.trustSuspended = true;
      throw error;
    }).finally(() => { this.refreshingTrust = undefined; });
    return this.refreshingTrust;
  }

  private async installRefreshedTrust(): Promise<void> {
    const start = this.trustNow();
    const offered = await this.opts.refreshTrust?.();
    if (!offered) {
      if (this.opts.trustFreshnessMs !== undefined) refuse('TrustInput', 'a successful UTB sync must return authenticated history');
      return;
    }
    const candidate = await offered.snapshot();
    bindTrust(candidate, this.cfg);
    const held = this.opts.trust;
    const tip = held.history.tip!;
    const match = candidate.history.entryForEpoch(tip.epoch);
    if (!match || !eq(await match.entryId(), await tip.entryId())) {
      refuse('TrustInput', 'authority refresh does not extend the installed history');
    }
    const key = this.journal.prefix + 'trust-sync';
    const previous = await this.journal.store.get(key);
    if (previous !== null) {
      let saved: { domain?: unknown; genesis?: unknown; tipEpoch?: unknown; tipId?: unknown } | null;
      try { saved = JSON.parse(previous); } catch { saved = null; }
      if (saved?.domain !== hex(this.domain) || saved.genesis !== hex(candidate.id)
          || typeof saved.tipEpoch !== 'string' || !/^[1-9][0-9]{0,19}$/.test(saved.tipEpoch)) {
        refuse('TrustInput', 'invalid durable UTB checkpoint');
      }
      const entry = candidate.history.entryForEpoch(BigInt(saved.tipEpoch));
      if (!entry || hex(await entry.entryId()) !== saved.tipId) {
        refuse('TrustInput', 'authority refresh does not extend the durable history');
      }
    }
    if (this.opts.trustFreshnessMs !== undefined || previous !== null) {
      const stamp = this.trustNow();
      if (!Number.isFinite(start) || !Number.isFinite(stamp) || start < 0 || stamp < start || (this.lastTrustSync !== undefined && start < this.lastTrustSync)) {
        this.lastTrustSync = undefined;
        refuse('TrustInput', 'the UTB sync clock is uncertain');
      }
      const end = candidate.history.tip!;
      const record = JSON.stringify({
        domain: hex(this.domain), genesis: hex(candidate.id), tipEpoch: String(end.epoch), tipId: hex(await end.entryId()), syncedAt: Date.now(),
      });
      if (!await this.journal.store.putIf(key, previous, record)) refuse('JournalConflict', 'the UTB sync record changed');
      this.lastTrustSync = start;
    }
    this.opts.trust = candidate;
    this.trustSuspended = false;
  }

  /** Apply wallet freshness and pinning to verification of wallet-managed journal evidence. */
  public verifyWithTrust<T>(verify: (trust: TrustInput) => Promise<T>, refreshOnMissing = true): Promise<T> {
    return this.retryingTrust(verify, refreshOnMissing);
  }

  /** Verify one decision against a held snapshot, repeating if another decision installed its successor. */
  private async retryingTrust<T>(f: (trust: TrustInput) => Promise<T>, refreshOnMissing = true): Promise<T> {
    if (this.refreshingTrust) await this.refreshingTrust;
    if (this.trustStale()) await this.syncTrust();
    let refreshed = false;
    for (;;) {
      if (this.trustStale()) refuse('TrustSyncRequired', 'the UTB freshness window elapsed before verification');
      const held = this.opts.trust;
      try {
        const result = await f(held);
        if (this.refreshingTrust) await this.refreshingTrust;
        if (held !== this.opts.trust) continue;
        if (this.trustStale()) refuse('TrustSyncRequired', 'the UTB freshness window elapsed before publication');
        return result;
      } catch (error) {
        if (held !== this.opts.trust) continue;
        if (refreshed || !refreshOnMissing || !this.trustBehind(error) || !this.opts.refreshTrust) throw error;
        refreshed = true;
        await this.syncTrust();
      }
    }
  }

  /** Byte headroom for the prospective terminal pair, independent of gas calibration. */
  public returnHeadroom(token: Uint8Array): { operations: number; bytes: number; ordinarySegments: bigint } {
    const part = decodeToken(token);
    const bytes = evidenceOf(token).length;
    const bound = bytes + burnPairBound(encodeReturnData({ d: this.domain, asset: this.cfg.asset,
      recipient: new Uint8Array(20), amount: this.cfg.Qmax, minIndex: (1n << 48n) - 1n }).length);
    const operations = lineageOf(part).reduce((n, level) => n + 1 + level.transfers.length, 1);
    const { pMax } = maxProofs(this.opts.pins.maxEncodedTxBytes, BigInt(bound), BigInt(otherBytes(bound)), this.cfg.K);
    return { operations, bytes, ordinarySegments: pMax };
  }

  /**
   * Before the irreversible burn: a payout to `recipient` that also seals a segment must fit the bridge-receipt limit (bft-core#1355).
   * A codeless native recipient emits nothing; a native recipient with code needs the holder's bound on its callback logs; an ERC20
   * payout counts the approved token's Transfer.
   */
  private async checkPayoutReceipt(recipient: Uint8Array, admission?: ReturnAdmission): Promise<void> {
    let callback: readonly LogShape[] = [];
    const checked = (logs: readonly LogShape[], what: string): readonly LogShape[] => {
      try { return validateLogShapes(logs); } catch (e) { return refuse('BadInput', `${what}: ${(e as Error).message}`); }
    };
    if (this.cfg.erc20) {
      // The vault's preview checks balance deltas and rolls back: it bounds no token logs. The release must pin the token's payout log
      // policy (its Transfer and the logs of any call it makes). Only a test deployment (unsafeTestTrust, never qualified) assumes the
      // standard single Transfer; any other token without a policy is refused before the burn.
      const pinned = this.opts.pins.erc20?.payoutLogs;
      callback = checked(pinned ?? (this.opts.unsafeTestTrust ? [{ topics: 3, dataLength: 32 }] : refuse('ReceiptLimit',
        'the ERC20 release pins no payout log policy for its token: the payout receipt cannot be bounded under the bridge-receipt '
        + 'limit, so the burn is refused (the token is unqualified)')), 'the token payout log policy');
    } else if ((await this.evm.code(recipient)).length !== 0) {
      callback = checked(admission?.recipientCallbackLogs ?? refuse('ReceiptLimit',
        'the recipient has code, so its payout callback can make the payout receipt exceed the bridge-receipt limit: choose a recipient '
        + 'without code, or state a bound on its callback logs, before burning'), 'the recipient callback bound');
    }
    // ERC20: the policy names the token's logs, the Transfer included
    const bound = payoutReceiptBound(this.cfg.K, false, callback);
    if (bound > MAX_BRIDGE_RECEIPT_BYTES) {
      refuse('ReceiptLimit', `a payout to this recipient that seals a segment would carry a ${bound}-byte receipt; the limit is `
        + `${MAX_BRIDGE_RECEIPT_BYTES} bytes: choose another recipient before burning`);
    }
  }

  /**
   * Before signing a payout: simulate the exact type-2 transaction at its final padded gas and read ureth's receipt-limit diagnostic.
   * A refusal is journaled with the inputs' digest and stops repeated unchanged attempts; the signed burn, its recipient and its
   * checkpoints stay. With `retry` (or after any input changed) the simulation runs again, and a passing one clears the mark. A caller
   * that journals the return itself (the recovered route) passes `persist: false`: the refusal is thrown, nothing is written.
   */
  /** The digest of every input the exact simulation uses: a refusal is remembered under it. */
  public receiptLimitKey(from: Uint8Array, request: TxRequest): string {
    return hex(HE(concat(from, request.to, u256(request.gas), u256(request.value), u256(request.maxFeePerGas),
      u256(request.maxPriorityFeePerGas), u256(this.cfg.chainId), request.data)));
  }

  public async preflightReceiptLimit(record: ReturnRecord, from: Uint8Array, request: TxRequest, retry: boolean,
    persist = true, nextBlock = false): Promise<void> {
    const key = this.receiptLimitKey(from, request);
    const known = record.receiptLimit;
    if (known && known.key === key && !retry) {
      refuse('ReceiptLimit', `this payout was refused by the bridge-receipt limit (${known.length ?? '?'} > ${known.limit} bytes); `
        + 'it is not retried unchanged');
    }
    try {
      await this.evm.simulateSigned(from, request, nextBlock);
    } catch (e) {
      const limit = receiptLimitOf(e);
      if (limit === null) {
        // fail closed: only a clean pass of the exact transaction admits signing. A revert keeps its classification; a transport
        // failure goes to the caller's bounded retry
        const raw = e instanceof RpcError && e.code !== 0 ? revertDataOf(e) : null;
        const decoded = raw ? decodeRevert(raw) : null;
        if (decoded) throw redeemRefusal(decoded, 'the exact type-2 simulation refused before signing');
        throw e;
      }
      if (persist) {
        record.receiptLimit = { key, length: limit.length, limit: limit.limit, at: dec(this.now()) };
        await this.journal.putReturn(record);
      }
      refuse('ReceiptLimit', `the payout's receipt would be ${limit.length ?? 'over'} bytes; the bridge-receipt limit is ${limit.limit}: `
        + 'the transaction would be excluded from every block. The burn and its checkpoints are kept', e);
    }
    // a recorded refusal is cleared only once the finalized check of this attempt has passed too (clearReceiptLimit): a retry interrupted
    // between the two checks keeps it
  }

  /** The checks of an attempt all passed (latest state and finalized head): a recorded refusal no longer applies. */
  private async clearReceiptLimit(record: ReturnRecord): Promise<void> {
    if (record.receiptLimit) {
      delete record.receiptLimit;
      await this.journal.putReturn(record);
    }
  }

  /** A recorded refusal of exactly these inputs, repeated locally unless the caller retries deliberately. */
  private knownReceiptRefusal(record: ReturnRecord, from: Uint8Array, request: TxRequest, retry: boolean): void {
    const known = record.receiptLimit;
    if (known && !retry && known.key === this.receiptLimitKey(from, request)) {
      refuse('ReceiptLimit', `this payout was refused by the bridge-receipt limit (${known.length ?? '?'} > ${known.limit} bytes); `
        + 'it is not retried unchanged');
    }
  }

  private checkReturnRecipient(recipient: Uint8Array): void {
    if (recipient.length !== 20) refuse('BadInput', 'an EVM recipient is 20 bytes');
    if (recipient.every((x) => x === 0) || eq(recipient, this.cfg.vault)) refuse('RecipientRefused', 'the zero address and the vault are refused');
  }

  /**
   * Plan the return of a whole held part to `recipient` on the EVM: verify its full provenance, pick the index from a verified seal
   * receipt, and run the capacity preflight (section 12.5): the complete prospective return with the history already owed from `a` plus
   * `returnReserveSegments` must fit the encoded-transaction limit and `userGasLimit`, and `payer` must fund that gas limit. Journals the
   * plan; nothing irreversible happens here.
   */
  public async planReturn(token: Uint8Array, recipient: Uint8Array, payer: Uint8Array, opts: { useStateRead?: boolean; verifiedIndex?: bigint; admission?: ReturnAdmission } = {}): Promise<ReturnPlan> {
    token = Uint8Array.from(token);
    recipient = Uint8Array.from(recipient);
    payer = Uint8Array.from(payer);
    opts = { ...opts };
    const returnId = HU(token);
    return this.locked(`return/${toHex(returnId)}`, async () => {
      const strict = this.requiresB1Admission();
      if (strict) {
        if (!this.pacedTest) this.b1Envelopes();
        if (opts.useStateRead) fail('CapacityPreflight', 'B1 requires a verified seal receipt');
      }
      const part = strict ? decodeB1Held(token) : decodeToken(token);
      const held = await this.retryingTrust((trust) => verifyHeld(this.cfg, this.domain, trust, part));
      this.checkReturnRecipient(recipient);
      const warnings: string[] = [];
      if (this.cfg.erc20) {
        warnings.push(ERC20_RETURN_RISKS);
        if (!strict) await previewErc20Recipient(this.evm, this.cfg, recipient, held.amount);
      }
      if (!strict && (await this.evm.code(recipient)).length > 0) warnings.push('the recipient is a contract: a payout it refuses strands the burn (simulation is not a guarantee)');
      // the index
      let a: bigint;
      let startHead: Uint8Array;
      let fromBlock = this.opts.pins.deploymentBlock;
      let sealReceipt: Uint8Array | undefined;
      if (opts.useStateRead) {
        const st = await this.evm.vaultState(this.cfg.vault);
        checkStateRead(this.opts.pins.stateReadOnly, st.segment, opts.verifiedIndex ?? 0n, this.opts.pins.maxJump ?? 64n);
        a = st.segment;
        startHead = a === 0n ? genesisHead(this.domain, this.cfg.K) : st.head;
      } else {
        const sr = await (strict ? this.b1SealReceipt() : this.newestSealReceipt());
        ({ a, startHead } = burnIndex(this.cfg, this.domain, sr?.receipt ?? null));
        if (sr !== null) {
          fromBlock = sr.receipt.blockNumber;
          sealReceipt = sr.encoded;
          // availability, not safety: an old receipt anchors the burn low (more history to prove), never in the future
          const age = (await this.evm.saneHead()) - sr.receipt.blockNumber;
          if (age > (this.opts.maxSealAgeBlocks ?? 7_200n)) warnings.push(`the newest seal receipt served is ${age} blocks old: the provider may be hiding newer seals; the burn then owes more history`);
        }
      }
      const saved = await this.journal.retForUpdate(hex(returnId));
      const existing = saved && this.cfg.erc20 ? await this.journal.requireErc20ReturnState(this.cfg.chainId, saved) : saved;
      if (existing !== null && existing.status !== 'planned') refuse('NotPending', `this part's return is already ${existing.status}`);
      const record: ReturnRecord = {
        ...this.journal.base(), kind: 'return', returnId: hex(returnId), source: hex(token), amount: dec(held.amount), recipient: hex(recipient), a: dec(a),
        startHead: hex(startHead), fromBlock: dec(fromBlock), ...(sealReceipt ? { sealReceipt: hex(sealReceipt) } : {}), payer: hex(payer), status: 'planned', sends: [],
      };
      if (this.cfg.erc20) record.erc20PayerState = 1;
      const pf = await this.admitReturn(record, held.amount, opts.admission);
      await this.journal.putReturn(record);
      return { returnId, amount: held.amount, recipient, a, cObs: pf.cObs, pNow: pf.pNow, pMax: pf.pMax, marginSegments: pf.pMax - pf.need, gasLimit: pf.gas, warnings, price: pf.price, record };
    });
  }

  /**
   * Whether the gas model applies to the deployment: a model that says which deployments it is calibrated for (the default does) is shown
   * the verifier's runtime code (whose hash must be Γ's), the vault's (whose hash must be the manifest's), the code at the verifier's first
   * CREATE address (its helper) and the manifest's native gas schedule; a model that does not say is the wallet's own choice.
   */
  private async gasApplies(): Promise<boolean> {
    if (this.gas.supportsDeployment === undefined) return true;
    if (this.gasFits === null) {
      const verifierCode = await this.evm.code(this.cfg.verifier);
      if (!eq(HE(verifierCode), this.cfg.verifierCodeHash)) refuse('BadDeployment', 'the verifier\'s runtime code is not the one Γ pins');
      const vaultCode = await this.evm.code(this.cfg.vault);
      if (!eq(HE(vaultCode), this.opts.pins.vaultRuntimeCodeHash)) refuse('BadDeployment', 'the vault runtime code hash is not the pinned one');
      let helperCode: Uint8Array;
      if (this.cfg.erc20) {
        const selector = (sig: string) => HE(ascii(sig)).subarray(0, 4);
        const address = await this.evm.call(this.cfg.verifier, selector('LINEAGE()'));
        if (address.length !== 32 || address.subarray(0, 12).some((b) => b !== 0)) {
          return refuse('BadDeployment', 'the ERC20 ordinary verifier returned an invalid lineage address');
        }
        helperCode = await this.evm.code(address.subarray(12));
        if (helperCode.length === 0 || !eq(HE(helperCode), await this.evm.call(this.cfg.verifier, selector('LINEAGE_HASH()')))) {
          return refuse('BadDeployment', 'the ERC20 lineage helper runtime differs from the verifier binding');
        }
      } else {
        helperCode = await this.evm.code(createAddress(this.cfg.verifier, 1n));
      }
      this.gasFits = this.gas.supportsDeployment({
        gamma: this.opts.pins.gamma, verifier: this.cfg.verifier, K: this.cfg.K, B: this.cfg.B, Qmax: this.cfg.Qmax, verifierCode, helperCode, vaultCode,
        ...(this.opts.pins.nativeGasSchedule === undefined ? {} : { nativeGasSchedule: this.opts.pins.nativeGasSchedule }),
      });
    }
    return this.gasFits;
  }

  /**
   * The section 12.5 preflight for burning `token` at index `a` to `recipient`, with a fresh endpoint estimate (c_obs = max(c, a); the
   * state read is an availability assumption, not evidence) and the payer's funds for the worst-case gas limit.
   */
  private async preflight(token: Uint8Array, amount: bigint, recipient: Uint8Array, a: bigint, payer: Uint8Array, admission?: ReturnAdmission) {
    const envelope = admission?.ordinaryEnvelope;
    if (!envelope?.gasFor && !(await this.gasApplies())) {
      fail('CapacityPreflight', `the gas model ${this.gas.name} is not calibrated for this deployment (its verifier, helper and vault code, its native gas schedule): supply a GasModel for it`);
    }
    const st = await this.evm.vaultState(this.cfg.vault);
    const cObs = st.segment > a ? st.segment : a;
    const R = encodeReturnData({ d: this.domain, asset: this.cfg.asset, recipient, amount, minIndex: a });
    const lT = BigInt(evidenceOf(token).length + burnPairBound(R.length));
    const lO = BigInt(otherBytes(Number(lT)));
    const lineage = lineageOf(decodeToken(token));
    const gasAt = (p: bigint): bigint | null => {
      const shape = { evidenceBytes: Number(lT), lineage, pendingTransactions: 1, proofs: p, K: this.cfg.K };
      return envelope?.gasFor ? envelope.gasFor(shape) : this.gas.redeemGasLimit(shape);
    };
    const pins = this.opts.pins;
    const lMax = envelope && envelope.encodedBytes < pins.maxEncodedTxBytes ? envelope.encodedBytes : pins.maxEncodedTxBytes;
    const userGasLimit = envelope && envelope.gas < pins.userGasLimit ? envelope.gas : pins.userGasLimit;
    const pf = capacityPreflight({ lMax, lT, lO, K: this.cfg.K, a, cObs, reserve: pins.returnReserveSegments, gasAt, userGasLimit });
    const calldataBytes = redeemCalldataLength(Number(lT), pf.need === 0n ? 0 : 32 + Number(pf.need) * gapProofLen(this.cfg.K));
    if (admission?.checkOrdinary) return { cObs, ...pf, calldataBytes };
    // the payer must fund the worst-case gas limit at the current fee level (twice the base fee plus the priority fee)
    const fees = await this.evm.fees();
    const cost = pf.gas * (2n * fees.baseFee + fees.priority);
    const bal = await this.evm.balance(payer);
    if (bal < cost) refuse('InsufficientFunds', `the payer holds ${bal} wei, the worst-case gas limit ${pf.gas} needs ${cost}`);
    return { cObs, ...pf, calldataBytes };
  }

  private async admitReturn(record: ReturnRecord, amount: bigint, admission?: ReturnAdmission): Promise<{
    cObs: bigint; pNow: bigint; need: bigint; pMax: bigint; gas: bigint; price?: AdmissionPrice;
  }> {
    this.requireErc20Qualification();
    delete record.recovery;
    if (this.requiresB1Admission()) {
      try { return this.pacedTest ? await this.admitPacedNativeTest(record, admission) : await this.admitB1Return(record, amount, admission); }
      catch (error) {
        if (error instanceof Nb2Error && error.rule === 'CapacityPreflight') throw error;
        fail('CapacityPreflight', `could not verify the pre-burn bounds: ${(error as Error).message}`);
      }
    }
    if (this.cfg.erc20) return this.admitErc20Return(record, amount, admission?.erc20Recovery);
    const a = undec(record.a);
    let ordinary: Awaited<ReturnType<NativeBridgeV2['preflight']>>;
    try {
      const source = unhex(record.source);
      ordinary = await this.preflight(source, amount, unhex(record.recipient), a, unhex(record.payer ?? record.recipient), admission);
      await admission?.checkOrdinary?.(structuredClone(record), ordinary.gas);
    } catch (e) {
      if (!admission?.recover || !((e instanceof Nb2Error && e.rule === 'CapacityPreflight') ||
        (e instanceof WalletError && e.reason === 'InsufficientFunds'))) throw e;
      record.recovery = await admission.recover(structuredClone(record));
      const observed = undec(record.recovery.observed);
      return { cObs: observed, pNow: observed > a ? observed - a : 0n, need: 0n, pMax: 0n, gas: 0n };
    }
    return ordinary;
  }

  /** Verify the committed original schedule even when another device resumes the burn. */
  private async verifyB1Context(record: ReturnRecord, archives: readonly EvmReader[]): Promise<void> {
    const plan = record.recovery;
    if (!plan?.admission || !plan.envelope || !record.b1Opening || !record.burnTx ||
      plan.admission.mode !== this.admissionMode ||
      plan.admission.binding !== (this.pacedTest?.binding ?? this.opts.pins.b1Admission?.expectedBinding) ||
      !eq(parseTransfer(unhex(record.burnTx)).mask, b1BurnMask(record))) {
      fail('CapacityPreflight', 'backup lacks the committed original B1 admission');
    }
    let last: unknown;
    for (const archive of [...new Set([this.evm, ...archives])]) {
      try {
        const block = await this.retryingTrust((trust) => archive.certifiedExecutionAt(this.cfg, trust, undec(plan.admission!.block)));
        const observed = await archive.vaultHeadAt(this.cfg, block, this.opts.pins.vaultRuntimeCodeHash);
        if (hex(block.hash) !== plan.admission.blockHash || observed.segment !== undec(plan.observed)) {
          fail('CapacityPreflight', 'original admission observation does not match certified state');
        }
        this.requireFreshB1Observation(block.header.timestamp, Number(plan.admission.admittedAtMs),
          this.b1ObservationAge());
        return;
      } catch (error) { last = error; }
    }
    fail('CapacityPreflight', `could not authenticate the original admission observation: ${String(last)}`);
  }

  public async qualifyB1Continuation(record: ReturnRecord, _payer: Uint8Array, _input: NonNullable<ReturnAdmission['b1']>, _checkpointStart?: bigint) {
    await this.verifyB1Context(record, [this.evm]);
    return structuredClone(record.recovery!);
  }

  private async admitPacedNativeTest(record: ReturnRecord, admission?: ReturnAdmission) {
    const { pins } = this.opts;
    const test = this.pacedTest!;
    const input = admission?.b1 && structuredClone(admission.b1);
    if (!input || input.ordinaryAttempts !== 0n) fail('CapacityPreflight', 'paced native test returns require a continuation payer policy');
    const { deployment, calibration, limits: configured } = input;
    checkRecoveryCalibration(this.cfg, deployment, calibration, this.cfg.chainId);
    if (b1CalibrationDigest({ ranges: calibration.ranges, pins: hex(deployment.pins), runtimeHash: hex(deployment.runtimeHash),
        salt: hex(deployment.salt), address: hex(deployment.recovery) }) !== test.recoveryDigest) {
      fail('CapacityPreflight', 'recovery calibration differs from the paced test manifest');
    }
    await this.checkNativeRecoveryGraph(deployment, unhex(record.recipient));
    await this.checkPayoutReceipt(unhex(record.recipient), admission);

    const source = unhex(record.source);
    const token = decodeB1Held(source);
    checkB1Lineage(token, false);
    if (record.sealReceipt) checkB1Receipt(decodeDepositProof(unhex(record.sealReceipt)));
    const a = undec(record.a);
    const observed = (await this.certifiedSettlementEndpoint())!;
    const { block, segment: c, head, lastSeal } = observed;
    if (a > c || (a === 0n && c !== 0n) || (a === c && !eq(head, unhex(record.startHead)))) {
      fail('CapacityPreflight', 'signed start differs from the certified vault head');
    }
    const limits = { ...this.erc20Limits(configured), worstCaseEnvelope: true,
      calldataBytes: Math.min(configured.calldataBytes, 393_216) };
    if (!validRecoveryLimits(limits) || limits.maxFeePerGas <= 0n || typeof configured.maxTransactionFee !== 'bigint' ||
        configured.maxTransactionFee <= 0n || limits.maxNonce >= (1n << 64n) - 1n) {
      fail('CapacityPreflight', 'invalid paced test payer limits');
    }
    const market = await this.evm.fees();
    const first = b1RecoveryBid(limits, limits, 0, market, [], true);
    const payer = unhex(record.payer ?? record.recipient);
    const funds = await this.b1PayerFunds(record, payer);
    // Reserve room for additional seals as a local budget, without making a holder service or fee guarantee.
    const advanceGaps = 3;
    const schedule = quoteB1Recovery(source, token, this.cfg.K, advanceGaps, calibration, limits, false, 1024);
    const interval = BigInt(test.terms.maxCertifiedBlockIntervalMs);
    const packetMs = 2n * interval;
    const finalMs = BigInt(test.terms.sealSpacingBlocks + 2) * interval;
    const progressEnd = c + 64n;
    const advances = recoveryCatchUpCalls(advanceGaps, { signedStart: a, observed: c, duringProgress: 64n,
      receiptP99Ms: packetMs, advancePeakSeals: 1n, finalInclusionMs: finalMs, finalPeakSeals: 1n,
      qualifiedForMs: BigInt(Number.MAX_SAFE_INTEGER) }, { covered: a, observed: c, progressEnd });
    const calls = BigInt(schedule.run.length) + advances + 1n;
    const totalFee = schedule.run.reduce((sum, quote) => sum + quote.fee, 0n) + advances * schedule.advance.fee + schedule.settle.fee;
    if (funds.nonce + calls - 1n > limits.maxNonce || totalFee > funds.balance || totalFee > limits.balance || totalFee > limits.feeBudget) {
      fail('CapacityPreflight', 'paced test return exceeds payer balance, fee budget or nonce limit');
    }
    const admittedAt = Number(observed.observedAtMs);
    const durationMs = (calls - 1n) * packetMs + finalMs;
    const finalSettlement = settlementPacketHeights(block.header.number, lastSeal, test.terms);
    const price = { totalFee, calls, durationMs, blocks: Number(durationMs / interval),
      maxFeePerGas: limits.maxFeePerGas, maxPriorityFeePerGas: limits.maxPriorityFeePerGas,
      marketFeeDisclosure: PACED_NATIVE_TEST_DISCLOSURE,
      holderWindowMs: 0, timeDeadlineMs: admittedAt + this.b1ObservationAge(), sealDeadline: progressEnd, finalSettlement };
    record.recovery = { generation: hex(recoveryGeneration(deployment.salt, this.domain)), calls: dec(calls), totalFee: dec(totalFee),
      runCuts: schedule.run.map(({ shape }) => shape.operations), advanceGaps, observed: dec(c), progressEnd: dec(progressEnd),
      receiptP99Ms: dec(packetMs), finalInclusionMs: dec(finalMs), qualifiedForMs: String(Number.MAX_SAFE_INTEGER),
      admission: { mode: PACED_NATIVE_TEST, receiptBytes: B1_RECEIPT_BYTES, maxReplacementsPerNonce: 64,
        firstFee: dec(first.maxFeePerGas), firstTip: dec(first.maxPriorityFeePerGas), startingNonce: dec(funds.nonce),
        admittedAtMs: dec(admittedAt), block: dec(block.header.number), blockHash: hex(block.hash), binding: test.binding,
        holderWindowMs: 0, advanceArrivals: '1', finalArrivals: '1', feeBudget: dec(limits.feeBudget),
        maxTransactionFee: dec(configured.maxTransactionFee), settlementWindowVersion: IDLE_SETTLEMENT_WINDOW_VERSION,
        finalSettlement: { inclusionBlock: dec(finalSettlement.inclusionBlock), paidBlock: dec(finalSettlement.paidBlock) } },
      envelope: { gas: dec(limits.gas), signedBytes: limits.signedBytes, calldataBytes: limits.calldataBytes, maxNonce: dec(limits.maxNonce),
        maxFeePerGas: dec(limits.maxFeePerGas), maxPriorityFeePerGas: dec(limits.maxPriorityFeePerGas) } };
    return { cObs: c, pNow: c - a, need: 0n, pMax: 0n, gas: 0n, price };
  }

  private async checkNativeRecoveryGraph(deployment: RecoveryDeployment, recipient: Uint8Array): Promise<void> {
    const [address, runtime, graphPins, generation, code, nonce] = await Promise.all([
      this.evm.call(this.cfg.vault, assetSelector('RECOVERY()')),
      this.evm.call(this.cfg.vault, assetSelector('RECOVERY_RUNTIME()')),
      this.evm.call(this.cfg.vault, assetSelector('RECOVERY_PINS()')),
      this.evm.call(this.cfg.vault, assetSelector('RECOVERY_GENERATION()')),
      this.evm.code(deployment.recovery), this.evm.nonce(recipient, 'finalized'),
    ]);
    if (!eq(address, addressWord(deployment.recovery)) || !eq(runtime, deployment.runtimeHash) || !eq(graphPins, deployment.pins) ||
        !eq(generation, recoveryGeneration(deployment.salt, this.domain)) || !eq(HE(code), deployment.runtimeHash) ||
        nonce === 0n || (await this.evm.code(recipient)).length !== 0) {
      fail('CapacityPreflight', 'recovery graph or recipient is outside the native admission class');
    }
    await verifyRecoveryDependencies(this.evm, deployment.recovery);
  }

  private async admitB1Return(record: ReturnRecord, amount: bigint, admission?: ReturnAdmission) {
    const pins = this.opts.pins;
    const { fee, peak } = this.b1Envelopes();
    if (peak.finalSettlement) requireSettlementSlack(peak.finalSettlement, 1n);
    const binding = pins.b1Admission!.fee!.binding;
    const peakBinding = pins.b1Admission!.peak!.binding;
    const input = admission?.b1 && structuredClone(admission.b1);
    const erc20 = this.cfg.erc20;
    const recipient = unhex(record.recipient);
    const payer = unhex(record.payer ?? record.recipient);
    const isDigest = (value: unknown) => typeof value === 'string' && /^0x[0-9a-f]{64}$/.test(value) && !/^0x0+$/.test(value);
    if (!input || !binding || !peakBinding || !binding.ingress || !peakBinding.ingress ||
      b1CalibrationDigest(binding) !== b1CalibrationDigest(peakBinding) ||
      binding.genesis !== hex(this.cfg.executionGenesis) || binding.gammaSha256 !== hex(sha256(pins.gamma)) ||
      binding.vaultRuntime !== hex(pins.vaultRuntimeCodeHash) || binding.verifierRuntime !== hex(this.cfg.verifierCodeHash) ||
      binding.profileSha256 !== hex(this.cfg.semanticProfileHash) || binding.recoveryRuntime !== hex(input.deployment.runtimeHash) ||
      binding.recoveryPins !== hex(input.deployment.pins) || binding.token !== (erc20 ? hex(erc20.token) : null) ||
      b1CalibrationDigest(binding) !== pins.b1Admission?.expectedBinding || binding.walletRevision !== pins.b1Admission?.walletRevision || !/^[0-9a-f]{40}$/.test(binding.walletRevision) ||
      binding.receiptCodec !== 'cancun-protected-4083' || binding.authorityCodec !== 'b1-16-128-65-256-32' ||
      !isDigest(binding.receiptRule) || !isDigest(binding.emitterDigest) || !isDigest(binding.blockPolicySha256) ||
      !boundedInt(binding.ingress.gas, 21_001, 24_000_000) || !boundedInt(binding.ingress.calldataBytes, 68, 393_216) ||
      !boundedInt(binding.ingress.signedBytes, 69, 524_288) || !boundedInt(binding.ingress.peerSignedBytes, binding.ingress.signedBytes) || !boundedInt(binding.ingress.frameBytes, 70, 1_048_576) ||
      (erc20 ? fee.assetClass !== 'erc20-exact' || peak.advanceBatch !== 3 || peak.maxRunCalls > 32 || !isDigest(binding.tokenRuntime)
        : fee.assetClass !== 'native-eoa' || binding.tokenRuntime !== null)) {
      fail('CapacityPreflight', 'B1 admission does not bind the wallet, rules, asset and deployment');
    }
    if (!boundedInt(pins.sealSpacingBlocks, 0) || binding.sealSpacingBlocks !== pins.sealSpacingBlocks) {
      fail('CapacityPreflight', 'holder release lacks matching authenticated deployment seal spacing');
    }
    checkD2GenerationProfile(fee, binding, pins.b1Admission?.generationProfile);
    const { deployment, calibration } = input;
    const genesis = await this.evm.headerByNumber(0n);
    if (!genesis || !eq(genesis.hash, this.cfg.executionGenesis)) fail('CapacityPreflight', 'RPC execution genesis differs from the release');
    if (!Array.isArray(calibration.ranges) || binding.calibrationSha256 !==
        b1CalibrationDigest({ ranges: calibration.ranges, ordinaryRanges: input.ordinaryRanges ?? [] }) || calibration.ranges.some((r) => !boundedInt(r.maxSignedBytes, 69, binding.ingress.signedBytes) ||
      typeof r.maxGas !== 'bigint' || r.maxGas < 21_001n || r.maxGas > BigInt(binding.ingress.gas))) {
      fail('CapacityPreflight', 'the release is missing per-call gas or signed-byte bounds');
    }
    if (erc20) {
      await this.verifyErc20RecoveryRelease(input);
      if (hex(HE(await this.evm.code(erc20.token))) !== binding.tokenRuntime) fail('CapacityPreflight', 'token runtime is outside the qualified class');
      try { await previewErc20Recipient(this.evm, this.cfg, recipient, amount); }
      catch { fail('CapacityPreflight', 'token payout is outside the exact transfer class'); }
    } else {
      checkRecoveryCalibration(this.cfg, deployment, calibration, this.cfg.chainId);
      await this.checkNativeRecoveryGraph(deployment, recipient);
    }
    try { await this.checkPayoutReceipt(recipient, admission); }
    catch (error) {
      if (error instanceof WalletError && error.reason === 'ReceiptLimit') fail('CapacityPreflight', error.message);
      throw error;
    }
    const source = unhex(record.source);
    const token = decodeB1Held(source);
    const operations = checkB1Lineage(token, !!erc20);
    if (record.sealReceipt) checkB1Receipt(decodeDepositProof(unhex(record.sealReceipt)));
    const a = undec(record.a);
    const certified = await this.retryingTrust((trust) => this.evm.certifiedExecutionHead(this.cfg, trust));
    const admittedAt = this.now();
    this.requireFreshB1Observation(certified.header.timestamp, admittedAt, peak.observationAgeMs);
    const { segment: c, head, lastSeal } = await this.evm.vaultHeadAt(this.cfg, certified, pins.vaultRuntimeCodeHash, 'observe');
    if (pins.sealSpacingBlocks !== (peak.finalSettlement?.sealSpacingBlocks ?? 0)) {
      fail('CapacityPreflight', 'holder policy seal spacing differs from the authenticated deployment');
    }
    // Both vault variants leave slot 5 unset before the first seal.
    if (c !== 0n) {
      if (lastSeal !== undefined && !peak.finalSettlement) fail('CapacityPreflight', 'the certified vault requires paced settlement terms');
      if (lastSeal === undefined && peak.finalSettlement) fail('CapacityPreflight', 'the certified vault has no paced last-seal height');
      if (lastSeal === undefined && c === 1n && pins.deploymentBlock === 0n) {
        fail('CapacityPreflight', 'cannot establish vault pacing after a possible block-zero seal');
      }
    }
    if (a > c || (a === 0n && c !== 0n) || (a === c && !eq(head, unhex(record.startHead)))) {
      fail('CapacityPreflight', 'signed start differs from the certified vault head');
    }
    const { priority } = await this.evm.fees();
    const deploymentBound = fee.baseFeeRule === 'd2-deployment-bound';
    const qualified = (erc20 || deploymentBound) && qualifiedB1Fees(fee, certified.header);
    const minimumTip = boundedWei(fee.inclusionTipWei, 1n);
    const tip = qualified ? qualified.tip : priority > minimumTip ? priority : minimumTip;
    if (qualified) {
      const { ref } = qualified;
      const at = BigInt(ref.block);
      const anchored = certified.header.number === at ? certified : deploymentBound
        ? await this.retryingTrust((trust) => this.evm.certifiedExecutionAt(this.cfg, trust, at))
        : await this.evm.headerByNumber(at);
      if (certified.header.number < at || !anchored || hex(anchored.hash) !== ref.blockHash || anchored.header.baseFeePerGas !== BigInt(ref.baseFeeWei)) {
        fail('CapacityPreflight', 'certified execution does not cover the qualified B1 fee reference');
      }
    }
    const configured = input.limits;
    if (!validRecoveryLimits({ ...configured, chainId: this.cfg.chainId }) || typeof configured.maxTransactionFee !== 'bigint' || typeof input.feeWindowMs !== 'bigint' || input.feeWindowMs <= 0n ||
      typeof input.ordinaryAttempts !== 'bigint' || input.ordinaryAttempts < 0n) fail('CapacityPreflight', 'missing authorized per-transaction fee or payer time bound');
    const min = (x: bigint, y: bigint) => x < y ? x : y;
    const limits = this.erc20Limits(configured);
    limits.calldataBytes = Math.min(configured.calldataBytes, binding.ingress.calldataBytes);
    limits.signedBytes = Math.min(limits.signedBytes, binding.ingress.signedBytes, binding.ingress.peerSignedBytes);
    limits.gas = min(limits.gas, BigInt(binding.ingress.gas));
    limits.maxNonce = min(limits.maxNonce, (1n << 64n) - 2n);
    limits.worstCaseEnvelope = true;
    const ceiling = b1BaseFeeCeiling(fee);
    const replacement = boundedWei(fee.replacementFeeCapWei);
    const bids = qualified || quoteB1BidCeiling(ceiling, tip, fee.maxReplacementsPerNonce);
    if (!qualified && (fee.maxReplacementsPerNonce === 0 ? replacement !== 0n : replacement < bids.maximum.maxFeePerGas)) {
      fail('CapacityPreflight', 'inclusion bid does not fit the release replacement envelope');
    }
    limits.maxFeePerGas = !qualified && replacement > bids.maximum.maxFeePerGas ? replacement : bids.maximum.maxFeePerGas;
    limits.maxPriorityFeePerGas = bids.maximum.maxPriorityFeePerGas;
    if (limits.maxFeePerGas > configured.maxFeePerGas || limits.maxPriorityFeePerGas > configured.maxPriorityFeePerGas) {
      fail('CapacityPreflight', 'inclusion bid exceeds payer fee caps');
    }
    const schedule = quoteB1Recovery(source, token, this.cfg.K, peak.advanceBatch, calibration, limits, !!erc20, peak.maxRunCalls);
    if (schedule.run.reduce((n, q) => n + q.shape.operations, 0) !== operations) fail('CapacityPreflight', 'incomplete lineage schedule');
    const pNow = c - a;
    let ordinary: NonNullable<ReturnRecord['recovery']>['ordinary'];
    let ordinaryFee = 0n;
    if (fee.ordinaryAttempts > 0) {
      const attempts = min(BigInt(fee.ordinaryAttempts), input.ordinaryAttempts);
      const proofs = ordinaryProofs(c - a, attempts, peak);
      const evidenceBytes = evidenceOf(source).length + MAX_TRANSFER_PAIR + 4;
      if (attempts > 0n && proofs <= 1024n) {
        const calldataBytes = redeemCalldataLength(evidenceBytes, 32 + Number(proofs) * gapProofLen(this.cfg.K));
        const shape = { evidenceBytes, lineage: lineageOf(token), pendingTransactions: 1, proofs, K: this.cfg.K };
        const gas = quoteOrdinaryExecution(shape, input.ordinaryRanges ?? [], pins.gasReserve, limits);
        const priced = gas === null ? null : quoteErc20Call(calldataBytes, gas, limits);
        if (gas !== null && priced) {
          ordinaryFee = priced.fee;
          ordinary = { gas: dec(gas), calldataBytes, maxFeePerGas: dec(limits.maxFeePerGas), attemptsBeforeFallback: dec(attempts) };
        }
      }
      if (erc20 && qualified && (attempts !== BigInt(fee.ordinaryAttempts) || !ordinary)) {
        fail('CapacityPreflight', 'qualified ordinary ERC20 return does not fit the complete history or payer limits');
      }
    }
    const effectiveFee = { ...fee, ordinaryAttempts: ordinary ? Number(ordinary.attemptsBeforeFallback) : 0 };
    const reserve = forwardReserve(a, c, schedule.run.length, effectiveFee, peak);
    if (certified.header.baseFeePerGas > ceiling || reserve.durationMs > input.feeWindowMs) fail('CapacityPreflight', 'fee ceiling or payer time horizon is too short');
    if (qualified && certified.header.number + BigInt(reserve.blocks) > BigInt(qualified.ref.throughBlock)) {
      fail('CapacityPreflight', 'the certified head leaves insufficient qualified payout blocks');
    }
    const releaseThrough = certified.header.number + BigInt(fee.maxBlocks);
    let throughBlock = releaseThrough;
    if (qualified) {
      throughBlock = BigInt(qualified.ref.throughBlock);
      if (deploymentBound) throughBlock = min(throughBlock, releaseThrough);
    }
    const feeWindow = { throughBlock: dec(throughBlock),
      expiresMs: dec(BigInt(admittedAt) + min(input.feeWindowMs, BigInt(fee.maxTimeMs))), blocks: reserve.blocks, durationMs: dec(reserve.durationMs) };
    const funds = await this.b1PayerFunds(record, payer);
    limits.balance = min(limits.balance, funds.balance);
    const totalFee = wholePathPrice(schedule.run, schedule.advance, schedule.settle, ordinaryFee, reserve, effectiveFee, limits, funds.nonce);
    const price = { totalFee, maxFeePerGas: limits.maxFeePerGas, maxPriorityFeePerGas: limits.maxPriorityFeePerGas, calls: reserve.calls, blocks: reserve.blocks,
      marketFeeDisclosure: `${RETURN_MARKET_FEES} This quote reserves funds for ${reserve.blocks} blocks at a base fee up to ${ceiling} wei/gas. `
        + 'Above that ceiling, the wallet pauses payout signing and rebroadcasting. Wait for fees to fall or explicitly fund new terms after the quote expires.',
      durationMs: reserve.durationMs, holderWindowMs: peak.holderWindowMs, timeDeadlineMs: admittedAt + peak.holderWindowMs, sealDeadline: c + 64n,
      ...(peak.finalSettlement && { finalSettlement: settlementPacketHeights(certified.header.number, lastSeal, peak.finalSettlement) }) };
    record.recovery = { generation: hex(recoveryGeneration(deployment.salt, this.domain)), calls: dec(price.calls), totalFee: dec(totalFee),
      runCuts: schedule.run.map(({ shape }) => shape.operations), advanceGaps: peak.advanceBatch,
      admission: { receiptBytes: B1_RECEIPT_BYTES, maxReplacementsPerNonce: fee.maxReplacementsPerNonce, firstFee: dec(bids.first.maxFeePerGas), firstTip: dec(bids.first.maxPriorityFeePerGas),
        ...(deploymentBound ? { baseFeeRule: 'd2-deployment-bound' as const, startingNonce: dec(funds.nonce) } : {}),
        admittedAtMs: dec(admittedAt), block: dec(certified.header.number), blockHash: hex(certified.hash), binding: pins.b1Admission!.expectedBinding!,
        holderWindowMs: peak.holderWindowMs, advanceArrivals: dec(arrivals(peak.arrivals, BigInt(peak.advanceMs))), finalArrivals: dec(reserve.finalArrivals), feeWindow,
        ...(price.finalSettlement && { settlementWindowVersion: IDLE_SETTLEMENT_WINDOW_VERSION,
          finalSettlement: { inclusionBlock: dec(price.finalSettlement.inclusionBlock), paidBlock: dec(price.finalSettlement.paidBlock) } }) },
      observed: dec(c), progressEnd: dec(reserve.progressEnd), receiptP99Ms: dec(BigInt(peak.advanceMs)),
      finalInclusionMs: dec(reserve.final), qualifiedForMs: dec(BigInt(peak.serviceHorizonMs)),
      envelope: { gas: dec(limits.gas), signedBytes: limits.signedBytes, calldataBytes: limits.calldataBytes, maxNonce: dec(limits.maxNonce),
        maxFeePerGas: dec(limits.maxFeePerGas), maxPriorityFeePerGas: dec(limits.maxPriorityFeePerGas) }, ordinary };
    await this.checkErc20FeeWindow(record, true);
    if (peak.finalSettlement) {
      await this.requireLiveB1Tip(certified);
      this.requireFreshB1Observation(certified.header.timestamp, this.now(), peak.observationAgeMs);
    }
    return { cObs: c, pNow, need: 0n, pMax: 0n, gas: ordinary ? undec(ordinary.gas) : 0n, price };
  }

  /** An open block at the boundary can still include a packet in the last qualified block. */
  public async checkErc20FeeWindow(record: ReturnRecord, beforeBurn = false,
    request?: B1Bid, renewal?: B1PayerRenewal, renewedCaps?: B1Bid): Promise<void> {
    const admission = record.recovery?.admission;
    if (admission?.mode === PACED_NATIVE_TEST && beforeBurn) {
      const plan = record.recovery!;
      const { first, caps } = b1PayoutBid(plan);
      b1RecoveryBid(first, caps, 0, await this.evm.fees(), [], true);
      return;
    }
    if (!admission?.baseFeeRule && (!this.cfg.erc20 || !this.requiresB1Admission())) return;
    const window = admission?.feeWindow;
    const caps = record.recovery?.envelope;
    if (!window || !caps) fail('CapacityPreflight', 'return lacks an authenticated B1 fee horizon');
    const market = await this.evm.fees();
    const head = await this.evm.saneHead();
    const blocks = beforeBurn ? BigInt(window.blocks) : 1n;
    const duration = beforeBurn ? undec(window.durationMs) : 0n;
    if (head + blocks > (renewal?.throughBlock ?? undec(window.throughBlock)) ||
        BigInt(this.now()) + duration > (renewal?.expiresMs ?? undec(window.expiresMs))) {
      fail('CapacityPreflight', 'the qualified B1 bid does not cover the remaining time or blocks');
    }
    if (renewal && (!request || !renewedCaps)) fail('CapacityPreflight', 'renewed B1 payer authorization requires an exact packet and fee caps');
    const { ceiling, first, caps: bidCaps } = b1PayoutBid(record.recovery!, renewal, renewedCaps);
    if (market.baseFee > ceiling) {
      if (admission.baseFeeRule && !beforeBurn && !renewal) await this.journal.recordB1FeeBreach(record.returnId, market.baseFee, this.now());
      fail('CapacityPreflight', 'base fee exceeds the authorized B1 ceiling');
    }
    b1RecoveryBid(request ?? first, bidCaps, 0, market);
  }

  private async checkErc20Replacement(record: ReturnRecord, payer: Uint8Array, request: TxRequest, renewal?: B1PayerRenewal, renewedCaps?: B1Bid): Promise<void> {
    const admission = record.recovery?.admission;
    if (!admission?.feeWindow || !this.cfg.erc20) return;
    const signed = record.sends.filter((send) => undec(send.nonce) === request.nonce).map(({ raw }) => decodeSignedTx(unhex(raw)));
    for (const previous of signed) requireFeeOnlyReplacement(request, previous.request);
    const competing = await this.journal.qualifiedPayerBids(record, this.cfg.chainId, payer, request.nonce, signed.map(({ hash }) => hex(hash)));
    const live = await this.evm.fees();
    const { first, caps, replacementLimit } = b1PayoutBid(record.recovery!, renewal, renewedCaps);
    const required = b1RecoveryBid(first, caps, replacementLimit, live, competing);
    if (request.maxFeePerGas !== required.maxFeePerGas || request.maxPriorityFeePerGas !== required.maxPriorityFeePerGas) {
      fail('CapacityPreflight', 'qualified replacement bid does not match the live nonce history');
    }
  }

  private async b1PayerFunds(record: ReturnRecord, payer: Uint8Array): Promise<{ balance: bigint; nonce: bigint }> {
    const [latest, pending, finalized] = await Promise.all([
      this.evm.nonce(payer, 'latest'), this.evm.nonce(payer, 'pending'), this.evm.nonce(payer, 'finalized'),
    ]);
    if (pending !== latest || latest !== finalized) fail('CapacityPreflight', 'payer has unfinalized nonces or unknown pending commitments');
    const [, returns, indexed] = await Promise.all([
      this.cfg.erc20 ? this.checkErc20Payer(record, payer) : undefined, this.journal.allReturns(), this.journal.indexedPayerSends(this.cfg.chainId, payer),
    ]);
    for (const { record: row } of returns) {
      if ((row.returnId === record.returnId && row.domain === record.domain) || row.status === 'planned' || row.status === 'paid' ||
          (row.executionPayer ?? row.payer ?? row.recipient) !== hex(payer)) continue;
      if ((row.domain === record.domain ? this.cfg.chainId : await this.journal.returnChain(row)) === this.cfg.chainId) {
        fail('CapacityPreflight', 'payer has an outstanding local return');
      }
    }
    if ([...indexed.keys()].some((nonce) => nonce >= finalized)) fail('CapacityPreflight', 'payer has local signed nonces awaiting finalization');
    const balance = await this.freeErc20PayerBalance(payer, { fees: 0n, calls: 0n, finalizedNonce: finalized });
    return { balance, nonce: finalized };
  }

  private requireFreshB1Observation(timestamp: bigint, now: number, maxAgeMs: number): void {
    const age = BigInt(now) - timestamp * 1000n;
    if (age < 0n || age > BigInt(maxAgeMs)) fail('CapacityPreflight', 'certified admission observation is stale');
  }

  private b1SettlementTerms() {
    return this.pacedTest?.terms ?? this.b1Envelopes().peak.finalSettlement;
  }

  private b1ObservationAge(): number {
    return this.pacedTest ? 2 * this.pacedTest.terms.maxCertifiedBlockIntervalMs + 999 : this.b1Envelopes().peak.observationAgeMs;
  }

  private async requireLiveB1Tip(block: { header: Header; hash: Uint8Array }) {
    const terms = this.b1SettlementTerms();
    if (!terms) return;
    const { certifiedTipRpc: source, certifiedTipPublicKey: key } = this.opts;
    if (!source || source === this.opts.rpc || !key || key.length !== 33 || b1CalibrationDigest({ publicKey: hex(key) }) !== terms.tipSourcePolicySha256) {
      fail('CapacityPreflight', 'the release-bound independent certified tip source is required');
    }
    const reader = new EvmReader(source);
    let tip;
    try {
      tip = await this.retryingTrust((trust) => reader.attestedCertifiedTip(this.cfg, trust, key, terms.tipMaxLagBlocks));
    } catch (e) {
      fail('CapacityPreflight', `could not verify live certified tip: ${String(e)}`);
    }
    const lag = tip.header.number - block.header.number;
    if (BigInt(this.now()) >= tip.validUntilMs || lag < 0n ||
        (lag === 0n && !eq(tip.hash, block.hash)) || (lag === 1n && !eq(tip.header.parentHash, block.hash))) {
      fail('CapacityPreflight', 'certified tip is expired or does not extend the observation');
    }
    if (lag + BigInt(terms.tipMaxLagBlocks) > 1n) fail('CapacityPreflight', 'certified observation is stale; request a fresh quote');
    return { height: tip.header.number, validUntilMs: tip.validUntilMs };
  }

  private async recheckB1Observation(plan: NonNullable<ReturnRecord['recovery']>, price: AdmissionPrice): Promise<void> {
    const observation = plan.admission!;
    const block = await this.retryingTrust((trust) => this.b1SettlementTerms()
      ? this.evm.certifiedExecutionAt(this.cfg, trust, undec(observation.block))
      : this.evm.certifiedExecutionHead(this.cfg, trust));
    await this.requireLiveB1Tip(block);
    const now = this.now();
    this.requireFreshB1Observation(block.header.timestamp, now, this.b1ObservationAge());
    if (now >= price.timeDeadlineMs || block.header.number !== undec(observation.block) || hex(block.hash) !== observation.blockHash) {
      fail('CapacityPreflight', 'the displayed admission quote expired; request a fresh quote');
    }
  }

  /** Refresh the endpoint before preparing the settlement witnesses. */
  public async certifiedSettlementEndpoint() {
    if (!this.pacedSettlement) return;
    const observedAtMs = BigInt(this.now());
    const block = await this.retryingTrust((trust) => this.evm.certifiedExecutionHead(this.cfg, trust));
    const state = await this.evm.vaultHeadAt(this.cfg, block, this.opts.pins.vaultRuntimeCodeHash, true);
    const tip = (await this.requireLiveB1Tip(block))!;
    this.requireFreshB1Observation(block.header.timestamp, this.now(), this.b1ObservationAge());
    const snapshot = { ...state, block, tip, observedAtMs };
    this.settlementObservations.set(snapshot, structuredClone(snapshot));
    return snapshot;
  }

  private settlementKey(returnId: string): string {
    return `nb2/v1/${toHex(this.domain)}/settlement-window/${returnId.slice(2)}`;
  }

  private async settlementPacket(key: string, calldata: Uint8Array, rescue?: SettlementRescue, drainHash?: string, drain?: bigint) {
    const suffix = drain === undefined ? '' : `/drain/${drain}`;
    const bound = await this.journal.store.get(settlementScope(key, rescue, drainHash) + suffix);
    if (bound) {
      const row = JSON.parse(bound) as SettlementPacketWindow;
      if (row.callHash !== undefined) return row.callHash === hex(HE(calldata)) ? row : undefined;
    }
    const legacy = await this.journal.store.get(settlementPacketKey(key, calldata, rescue, drainHash) + suffix);
    return legacy === null ? undefined : JSON.parse(legacy) as SettlementPacketWindow;
  }

  /** Reconstruct the same prepared call from its retained vault anchor after a restart. */
  public async preparedFinalSettlement(returnId: string, renewal?: B1PayerRenewal): Promise<CertifiedVaultHead | undefined> {
    if (!this.pacedSettlement || renewal?.drain || renewal?.checkpointNonce !== undefined) return;
    const rescue = this.rescueSettlement(renewal);
    const raw = await this.journal.store.get(settlementScope(this.settlementKey(returnId), rescue && settlementRescueFields(rescue)));
    if (!raw) return;
    const packet = JSON.parse(raw) as SettlementPacketWindow;
    if (packet.vaultHead !== undefined) return { segment: undec(packet.segment), head: unhex(packet.vaultHead) };
  }

  /** Read the exact local window that the wallet will back up before calling its signer. */
  public async pacedTestSettlementWindow(returnId: string, calldata: Uint8Array, renewal?: B1PayerRenewal) {
    if (!this.pacedTest) return;
    const limits = this.rescueSettlement(renewal);
    const rescue = limits && settlementRescueFields(limits);
    const key = this.settlementKey(returnId);
    return (rescue && await this.settlementPacket(key, calldata, rescue, undefined, limits.settlementNonce)) ??
      this.settlementPacket(key, calldata, rescue);
  }

  public async pacedTestWindowClosed(window: SettlementWindow): Promise<boolean> {
    if (!this.pacedTest) return false;
    const endpoint = (await this.certifiedSettlementEndpoint())!;
    const terms = this.pacedTest.terms;
    const live = await this.evm.saneHead();
    const head = live > endpoint.tip.height ? live : endpoint.tip.height;
    const landing = settlementLandingLag(terms);
    return head + BigInt(terms.tipMaxLagBlocks) + landing > undec(window.inclusionBlock) ||
      BigInt(this.now()) + (landing + 1n) * BigInt(terms.maxCertifiedBlockIntervalMs) > undec(window.expiresMs);
  }

  /** Only a draft created by this implementation can be dropped, with a compare-and-set on the exact row. */
  public async discardClosedPacedTestDraft(returnId: string): Promise<void> {
    if (!this.pacedTest) return;
    const key = this.settlementKey(returnId);
    const raw = await this.journal.store.get(key);
    if (!raw) return;
    const row = JSON.parse(raw) as SettlementPacketWindow;
    if (row.draft && await this.pacedTestWindowClosed(row) && !await this.journal.store.putIf(key, raw, '')) {
      refuse('JournalConflict', 'settlement draft changed during refresh');
    }
  }

  /** Make the original window ineligible for draft refresh before calling the signer. */
  public async startPacedTestSettlement(returnId: string, window: SettlementPacketWindow): Promise<void> {
    if (!this.pacedTest || !window.draft) return;
    const { draft, ...started } = window;
    if (!await this.journal.store.putIf(this.settlementKey(returnId), JSON.stringify(window), JSON.stringify(started))) {
      refuse('JournalConflict', 'settlement draft changed before signing');
    }
  }

  private async originalSettlementNonce(returnId: string, earlier: Iterable<Uint8Array>): Promise<string | undefined> {
    const record = await this.journal.ret(returnId);
    if (!record) return;
    const payer = unhex(record.payer ?? record.recipient);
    const key = this.settlementKey(returnId);
    let nonce: string | undefined;
    for (const raw of earlier) {
      const { from, request } = decodeSignedTx(raw);
      if (!eq(from, payer) || request.chainId !== this.cfg.chainId || request.value !== 0n ||
          !eq(request.to, this.cfg.vault) || !eq(request.data.subarray(0, 4), assetSelector('redeemRecovered(bytes)')) ||
          !await this.settlementPacket(key, request.data) ||
          !await this.journal.hasQualifiedPayerBid(record, this.cfg.chainId, raw)) continue;
      const matched = dec(request.nonce);
      if (nonce !== undefined && nonce !== matched) return;
      nonce = matched;
    }
    return nonce;
  }

  private rescueSettlement(renewal?: B1PayerRenewal): (B1SettlementLimits & { settlementNonce?: bigint }) | undefined {
    if (!renewal?.freshTerms) return;
    if (renewal.drain) {
      return { inclusionBlock: renewal.throughBlock - 1n, paidBlock: renewal.throughBlock, expiresMs: renewal.expiresMs };
    }
    const limits = renewal.settlement;
    if (!limits && renewal.checkpointNonce !== undefined) return;
    if (!limits || typeof limits.inclusionBlock !== 'bigint' || typeof limits.paidBlock !== 'bigint' ||
        typeof limits.expiresMs !== 'bigint' || limits.inclusionBlock <= 0n || limits.paidBlock !== limits.inclusionBlock + 1n ||
        limits.paidBlock > renewal.throughBlock || limits.expiresMs <= 0n || limits.expiresMs > renewal.expiresMs) {
      fail('CapacityPreflight', 'paced rescue requires absolute settlement limits within its payer authorization');
    }
    const settlementNonce = this.settlementRenewalNonce(renewal);
    if (settlementNonce === undefined) fail('CapacityPreflight', 'fresh settlement requires an explicitly authorized nonce');
    return { ...limits, settlementNonce };
  }

  private settlementRenewalNonce(renewal?: B1PayerRenewal): bigint | undefined {
    if (renewal?.settlementNonce !== undefined &&
        (typeof renewal.settlementNonce !== 'bigint' || renewal.settlementNonce < 0n ||
          renewal.settlementNonce > (1n << 64n) - 1n || !renewal.freshTerms || renewal.drain ||
          renewal.checkpointNonce !== undefined)) fail('CapacityPreflight', 'invalid renewed settlement nonce');
    return renewal?.settlementNonce;
  }

  private checkB1SettlementNonce(renewal: B1PayerRenewal | undefined, nonce: bigint | undefined, settlement: boolean) {
    if (!renewal?.freshTerms || renewal.drain || renewal.checkpointNonce !== undefined) return;
    const expected = this.settlementRenewalNonce(renewal);
    if (!settlement && expected === undefined) return;
    if (expected === undefined) fail('CapacityPreflight', 'fresh settlement requires an explicitly authorized nonce');
    if (!settlement || nonce !== expected) {
      fail('CapacityPreflight', 'another settlement nonce requires fresh payer terms');
    }
  }

  /** Retain the certified observation for these exact settlement bytes before simulation or signing. */
  public async bindFinalSettlement(record: ReturnRecord, packet: GapPacket,
    snapshot: SettlementObservation | undefined, renewal?: B1PayerRenewal, payer = unhex(record.payer ?? record.recipient),
    replacing?: { nonce: bigint; hashes: Uint8Array[]; window: SettlementWindow }) {
    if (renewal?.drain || renewal?.checkpointNonce !== undefined) fail('CapacityPreflight', 'scoped renewal cannot authorize payment');
    if (!this.pacedSettlement) return;
    const endpoint = snapshot && this.settlementObservations.get(snapshot);
    if (record.status === 'paid' || !record.burned || !endpoint || !eq(packet.calldata.subarray(0, 4), assetSelector('redeemRecovered(bytes)')) ||
        (replacing === undefined && (packet.next !== endpoint.segment || !eq(packet.head ?? unhex(record.startHead), endpoint.head)))) {
      fail('CapacityPreflight', 'settlement packet does not match the certified endpoint used to prepare it');
    }
    if (replacing) {
      const key = this.settlementKey(record.returnId);
      const rescue = { ...replacing.window, settlementNonce: dec(replacing.nonce) };
      const call = (row: SettlementPacketWindow | undefined) => row?.nonce === rescue.settlementNonce &&
        row.payer === hex(payer) && row.segment === dec(packet.next) && row.inclusionBlock === rescue.inclusionBlock &&
        row.paidBlock === rescue.paidBlock && row.expiresMs === rescue.expiresMs;
      if (!this.pacedTest || !renewal?.freshTerms ||
          (!call(await this.settlementPacket(key, packet.calldata)) && !call(await this.settlementPacket(key, packet.calldata, rescue)) &&
            !call(await this.settlementPacket(key, packet.calldata, rescue, undefined, replacing.nonce))) ||
          !await this.pacedTestWindowClosed(replacing.window)) {
        fail('CapacityPreflight', 'replacement requires the exact closed settlement window');
      }
    }
    await this.retainFinalSettlement(record, packet.calldata, endpoint, packet.next, payer, renewal, replacing);
  }

  /** Reconcile an exact durable settlement into an explicitly authorized rescue at its existing nonce. */
  public async resumeFinalSettlement(record: ReturnRecord, raw: Uint8Array, earlier: readonly Uint8Array[], renewal?: B1PayerRenewal) {
    if (!renewal?.freshTerms || !this.pacedSettlement || this.pacedTest) return;
    // The first signed relayer packet already bound its payer in the journal.
    record = await this.journal.ret(record.returnId) ?? record;
    const { request, from } = decodeSignedTx(raw);
    if (record.status === 'paid' || !record.burned || request.chainId !== this.cfg.chainId || request.value !== 0n ||
        !eq(from, executionPayerOf(record) ?? unhex(record.payer ?? record.recipient)) ||
        !eq(request.to, this.cfg.vault) || !eq(request.data.subarray(0, 4), assetSelector('redeemRecovered(bytes)'))) {
      fail('CapacityPreflight', 'same-nonce rescue requires a durable settlement for this return');
    }
    if (renewal.checkpointNonce !== undefined) fail('CapacityPreflight', 'checkpoint authorization only covers a checkpoint at its specified nonce');
    const key = this.settlementKey(record.returnId);
    const rescue = settlementRescueFields(this.rescueSettlement(renewal)!);
    this.checkB1SettlementNonce(renewal, request.nonce, true);
    const packets = [raw, ...earlier];
    const candidates = packets.map(decodeSignedTx);
    if (renewal.drain && (request.nonce !== renewal.drain.nonce || !candidates.some(({ hash }) => hex(hash) === renewal.drain!.txHash))) {
      fail('CapacityPreflight', 'drain authorization requires its exact saved settlement and nonce');
    }
    for (const [i, tx] of candidates.entries()) {
      requireFeeOnlyReplacement(request, tx.request);
      if (!eq(tx.from, from)) fail('CapacityPreflight', 'same-nonce rescue has a different payer');
      if (!await this.journal.hasQualifiedPayerBid(record, this.cfg.chainId, packets[i])) {
        fail('CapacityPreflight', 'same-nonce rescue requires a durable settlement for this return');
      }
    }
    await this.journal.qualifiedPayerBids(record, this.cfg.chainId, from, request.nonce,
      candidates.map(({ hash }) => hex(hash)), !!this.cfg.erc20);
    for (const { hash } of candidates) {
      if (await this.evm.receipt(hash)) fail('CapacityPreflight', 'reconcile outstanding settlement receipts before using fresh terms');
    }
    const callHash = hex(HE(request.data));
    let previous = await this.settlementPacket(key, request.data);
    if (!previous) for (const candidate of await this.journal.store.list(key + '/')) {
      const raw = await this.journal.store.get(candidate);
      if (!raw) continue;
      const row = JSON.parse(raw) as Partial<SettlementPacketWindow>;
      if (row.segment !== undefined && (row.callHash === callHash ||
          (row.callHash === undefined && candidate.endsWith('/' + callHash.slice(2))))) {
        previous = row as SettlementPacketWindow;
        break;
      }
    }
    if (!previous) fail('CapacityPreflight', 'settlement packet has no retained certified endpoint');
    const segment = undec(previous.segment);
    const endpoint = (await this.certifiedSettlementEndpoint())!;
    if (renewal.drain && endpoint.segment <= segment + 1n) fail('CapacityPreflight', 'drain authorization requires a proven-stale settlement');
    if (segment + 1n >= endpoint.segment && await this.settlementPacket(key, request.data, rescue)) return;
    await this.retainFinalSettlement(record, request.data, endpoint, segment, from, renewal, {
      nonce: request.nonce, hashes: candidates.map(({ hash }) => hash),
    });
  }

  private checkB1BurnCommitment(record: ReturnRecord): void {
    const terminal = record.burned && decodeToken(unhex(record.burned)).transfersRaw.at(-1);
    if (!terminal || hex(terminal) !== record.burnTx || !eq(parseTransfer(terminal).mask, b1BurnMask(record)) ||
        record.recovery?.admission?.mode !== this.admissionMode ||
        record.recovery?.admission?.binding !== (this.pacedTest?.binding ?? this.opts.pins.b1Admission?.expectedBinding)) {
      fail('CapacityPreflight', 'B1 payer terms are outside the authenticated deployment fee policy');
    }
  }

  private requireIdleSettlementBurn(record: ReturnRecord): void {
    this.checkB1BurnCommitment(record);
    if (record.recovery?.admission?.settlementWindowVersion !== IDLE_SETTLEMENT_WINDOW_VERSION) {
      fail('CapacityPreflight', 'this burn lacks an authorized idle settlement window; fresh payer terms are required');
    }
  }

  private async retainFinalSettlement(record: ReturnRecord, calldata: Uint8Array, endpoint: SettlementObservation, segment: bigint,
    payer: Uint8Array, renewal?: B1PayerRenewal, replacing?: { nonce: bigint; hashes: Uint8Array[] }) {
    const terms = this.b1SettlementTerms()!;
    const height = endpoint.block.header.number;
    const rescue = this.rescueSettlement(renewal);
    const key = this.settlementKey(record.returnId);
    const originalPayer = unhex(record.payer ?? record.recipient);
    if ((!rescue || this.pacedTest) && !eq(payer, originalPayer)) fail('CapacityPreflight', 'another settlement payer requires fresh payer terms');
    // An explicitly authorized drain binds a separate, already-signed nonce.
    const drain = rescue && replacing && segment + 1n < endpoint.segment ? replacing.nonce : undefined;
    const authorized = rescue && settlementRescueFields(rescue);
    const nonce = replacing?.nonce ?? await this.evm.nonce(payer, 'latest');
    this.checkB1SettlementNonce(renewal, nonce, true);
    const scope = settlementScope(key, authorized, renewal?.drain?.txHash) + (drain === undefined ? '' : `/drain/${drain}`);
    const scopeRaw = await this.journal.store.get(scope);
    const retained = await this.settlementPacket(key, calldata, authorized, renewal?.drain?.txHash, drain);
    if (!retained && (scopeRaw || (rescue && drain === undefined &&
        (await this.journal.store.list(scope + '/')).some((path) => /^[0-9a-f]{64}$/.test(path.slice(scope.length + 1)))))) {
      fail('CapacityPreflight', 'another settlement call requires fresh payer terms');
    }
    // Legacy packets keep the deadlines already bound to their exact calldata.
    if (!rescue && (!retained || retained.callHash !== undefined)) this.requireIdleSettlementBurn(record);
    const min = (a: bigint, b: bigint) => a < b ? a : b;
    let { inclusionBlock, paidBlock } = settlementPacketHeights(height, endpoint.lastSeal, terms);
    if (drain === undefined && segment !== endpoint.segment) {
      if (segment + 1n !== endpoint.segment) fail('CapacityPreflight', 'settlement packet no longer matches the certified endpoint');
      const current = settlementHeights(height, endpoint.lastSeal, terms);
      inclusionBlock = current.inclusionBlock - settlementLandingLag(terms);
      paidBlock = current.paidBlock - settlementLandingLag(terms);
    }
    const interval = BigInt(terms.maxCertifiedBlockIntervalMs);
    let expiresMs = endpoint.observedAtMs + (paidBlock - height) * interval;
    const feeWindow = record.recovery?.admission?.feeWindow;
    if (drain === undefined) {
      const through = renewal?.throughBlock ?? (feeWindow && undec(feeWindow.throughBlock));
      const expiry = renewal?.expiresMs ?? (feeWindow && undec(feeWindow.expiresMs));
      if (through !== undefined) {
        paidBlock = min(paidBlock, through);
        inclusionBlock = min(inclusionBlock, paidBlock - 1n);
      }
      if (expiry !== undefined) expiresMs = min(expiresMs, expiry);
    }
    const limit = retained ? min(inclusionBlock, undec(retained.inclusionBlock)) :
      rescue ? min(inclusionBlock, rescue.inclusionBlock) : inclusionBlock;
    if (drain === undefined && endpoint.population + 1n === this.cfg.K &&
        settlementHeights(height, endpoint.lastSeal, terms).inclusionBlock > limit) {
      fail('CapacityPreflight', 'closing settlement cannot be placed within the qualified inclusion window');
    }
    if (retained) {
      if (retained.payer !== undefined && retained.payer !== hex(payer)) {
        fail('CapacityPreflight', 'another settlement payer requires fresh payer terms');
      }
      return;
    }
    if (rescue) {
      await this.checkB1PayoutWindow(record, true, renewal);
      if (drain === undefined) {
        if (rescue.inclusionBlock > inclusionBlock || rescue.paidBlock > paidBlock || rescue.expiresMs > expiresMs) {
          fail('CapacityPreflight', 'rescue settlement limits exceed the certified packet window');
        }
        const live = await this.evm.saneHead();
        const head = live > endpoint.tip.height ? live : endpoint.tip.height;
        if (head + BigInt(terms.tipMaxLagBlocks) + settlementLandingLag(terms) > rescue.inclusionBlock ||
            BigInt(this.now()) + (settlementLandingLag(terms) + 1n) * interval > rescue.expiresMs) {
          fail('CapacityPreflight', 'the last qualified settlement inclusion block has closed');
        }
      }
      if ((await this.checkSettlement(unhex(record.returnId), [this.evm], undefined, undefined, replacing?.hashes)).state !== 'not-paid') {
        refuse('NotPending', 'reconcile the observed settlement before using fresh terms');
      }
      await this.checkB1RenewalNonces(payer, replacing?.nonce, replacing?.hashes.map((hash) => ({ to: this.cfg.vault, hash })));
    } else if (!this.pacedTest) {
      const claim = await this.journal.store.get(`nb2/b1-payer/v1/${this.cfg.chainId}/${toHex(originalPayer)}`);
      if (!claim?.startsWith(`nb2/v1/${toHex(this.domain)}/return/${record.returnId.slice(2)}#sign:`)) {
        fail('CapacityPreflight', 'settlement deadline is unavailable on this journal; fresh payer consent is required after expiry');
      }
    }
    const deadline = authorized ?? b1SettlementFields({ inclusionBlock, paidBlock, expiresMs });
    const bound: SettlementPacketWindow = {
      ...deadline, callHash: hex(HE(calldata)), payer: hex(payer), nonce: dec(nonce),
      segment: dec(segment), height: dec(height), blockHash: hex(endpoint.block.hash), observedAtMs: dec(endpoint.observedAtMs),
      ...(segment === endpoint.segment && { vaultHead: hex(endpoint.head) }),
      ...(this.pacedTest && !rescue && { draft: true as const }),
    };
    if (!await this.journal.store.putIf(scope, scopeRaw, JSON.stringify(bound))) {
      refuse('JournalConflict', 'settlement window changed during preparation');
    }
    if (authorized && drain === undefined) {
      const rescueKey = key + '/rescue';
      const saved = await this.journal.store.get(rescueKey);
      await this.journal.store.putIf(rescueKey, saved, JSON.stringify(authorized));
    }
  }

  /** The portable limits are a record of the rescue. Payer consent still comes from the explicit policy. */
  public async retainedSettlementRescue(returnId: string): Promise<SettlementRescue | undefined> {
    const raw = await this.journal.store.get(this.settlementKey(returnId) + '/rescue');
    if (raw !== null) return JSON.parse(raw) as SettlementRescue;
  }

  /** Check the window and endpoint bound to this packet. A base-version window can use exact original bids from durable history. */
  public async checkFinalSettlement(returnId: string, calldata: Uint8Array, renewal?: B1PayerRenewal, awaitingPaid = false,
    nonce?: bigint, route?: Pick<B1PayoutSchedule, 'calls' | 'drainBeforeFinalMs'>, earlier?: () => Iterable<Uint8Array>, payer?: Uint8Array) {
    if (!this.pacedSettlement) return;
    const terms = this.b1SettlementTerms()!;
    const key = this.settlementKey(returnId);
    const rescue = this.rescueSettlement(renewal);
    let authorized = rescue && settlementRescueFields(rescue);
    if (!awaitingPaid && nonce !== undefined) this.checkB1SettlementNonce(renewal, nonce, true);
    const drain = authorized && nonce !== undefined
      ? await this.settlementPacket(key, calldata, authorized, renewal?.drain?.txHash, nonce) : undefined;
    let packet = drain ?? await this.settlementPacket(key, calldata, authorized, renewal?.drain?.txHash);
    if (awaitingPaid && (!authorized || !packet)) {
      authorized = await this.retainedSettlementRescue(returnId);
      packet = authorized && await this.settlementPacket(key, calldata, authorized);
      if (!packet) {
        authorized = undefined;
        packet = await this.settlementPacket(key, calldata);
      }
    }
    const raw = authorized ? JSON.stringify(authorized) : await this.journal.store.get(key);
    if (!raw || !packet) fail('CapacityPreflight', 'settlement packet has no retained certified endpoint');
    const window = JSON.parse(raw) as SettlementWindow & { nonce?: string };
    if (!awaitingPaid && !authorized && packet.callHash !== undefined) {
      const record = await this.journal.ret(returnId);
      if (!record) fail('CapacityPreflight', 'settlement window has no authenticated burn');
      this.requireIdleSettlementBurn(record);
    }
    if (!awaitingPaid && nonce !== undefined) {
      const retained = packet.nonce ?? (!authorized ? window.nonce ?? (earlier && await this.originalSettlementNonce(returnId, earlier())) : undefined);
      if (retained === undefined) {
        fail('CapacityPreflight', authorized ? 'settlement nonce is unknown; fresh payer terms are required' :
          'original settlement nonce is unknown; fresh payer terms are required');
      }
      if (retained !== dec(nonce)) fail('CapacityPreflight', 'another settlement nonce requires fresh payer terms');
      if (packet.payer !== undefined && payer && packet.payer !== hex(payer)) fail('CapacityPreflight', 'another settlement payer requires fresh payer terms');
    }
    const endpoint = (await this.certifiedSettlementEndpoint())!;
    const max = (a: bigint, b: bigint) => a > b ? a : b;
    const min = (a: bigint, b: bigint) => a < b ? a : b;
    // A known failure has no paying endpoint deadline, including in older journal rows.
    const limit = (field: keyof SettlementWindow) => drain ? undec(window[field]) : min(undec(window[field]), undec(packet[field]));
    let paidBlock = limit('paidBlock');
    if (renewal) paidBlock = min(paidBlock, renewal.throughBlock);
    let inclusionBlock = min(limit('inclusionBlock'), paidBlock - 1n);
    const expires = renewal ? min(limit('expiresMs'), renewal.expiresMs) : limit('expiresMs');
    if (!awaitingPaid) {
      const segment = undec(packet.segment);
      const height = undec(packet.height);
      const matches = drain ? endpoint.segment > segment + 1n : endpoint.segment >= segment && endpoint.segment <= segment + 1n;
      if (!matches || endpoint.block.header.number < height) fail('CapacityPreflight', 'settlement packet no longer matches the certified endpoint');
      if (endpoint.block.header.number > inclusionBlock) fail('CapacityPreflight', 'the last qualified settlement inclusion block has closed');
      let { header, hash } = endpoint.block;
      while (header.number > height) {
        const number = header.number - 1n;
        hash = header.parentHash;
        ({ header } = await this.evm.headerByHash(hash));
        if (header.number !== number) fail('CapacityPreflight', 'settlement packet no longer matches the certified endpoint');
      }
      if (hex(hash) !== packet.blockHash) fail('CapacityPreflight', 'settlement packet no longer matches the certified endpoint');
      if (!drain && endpoint.segment === segment + 1n) {
        const nextSeal = settlementHeights(endpoint.block.header.number, endpoint.lastSeal, terms).inclusionBlock -
          BigInt(terms.inclusionBlocksAfterEligibility);
        inclusionBlock = min(inclusionBlock, nextSeal - 1n);
        paidBlock = min(paidBlock, nextSeal);
      }
    }
    const observedHead = awaitingPaid ? undefined : max(await this.evm.saneHead(), endpoint.tip.height);
    const liveHead = observedHead !== undefined ? observedHead + BigInt(terms.tipMaxLagBlocks) : undefined;
    const now = BigInt(this.now());
    if (now >= endpoint.tip.validUntilMs) fail('CapacityPreflight', 'certified tip expired during settlement refresh');
    const timeLeft = expires - now;
    const interval = BigInt(terms.maxCertifiedBlockIntervalMs);
    const landingLag = settlementLandingLag(terms);
    const certify = BigInt(terms.paidBlocksAfterEligibility - terms.inclusionBlocksAfterEligibility);
    const handoffBlocks = landingLag + certify;
    if (liveHead !== undefined && drain) {
      if (renewal?.drain || this.pacedTest) {
        const durationMs = handoffBlocks * interval;
        if (liveHead + handoffBlocks > paidBlock || durationMs > timeLeft) {
          fail('CapacityPreflight', 'drain authorization does not cover certified failure');
        }
        return { inclusionBlock, paidBlock, durationMs, draining: true };
      }
      if (route?.drainBeforeFinalMs === undefined || route.calls < 2n) {
        fail('CapacityPreflight', 'stale settlement requires a budget for the remaining route');
      }
      // The drain and payout each need inclusion and a certifying child. The
      // intervening route also needs both blocks per call or its longer allowance.
      const interim = 2n * (route.calls - 2n);
      const paidAt = liveHead + 2n * handoffBlocks + max(interim, arrivals(this.b1Envelopes().fee.maxBlocksInWindow, route.drainBeforeFinalMs));
      const durationMs = 2n * handoffBlocks * interval + max(interim * interval, route.drainBeforeFinalMs);
      if (paidAt - certify > inclusionBlock || paidAt > paidBlock || durationMs > timeLeft) {
        fail('CapacityPreflight', 'stale settlement leaves too little time or too few blocks for certified Paid');
      }
      return { inclusionBlock, paidBlock, durationMs, draining: true };
    }
    if (!awaitingPaid && endpoint.population + 1n === this.cfg.K &&
        settlementHeights(endpoint.block.header.number, endpoint.lastSeal, terms).inclusionBlock > inclusionBlock) {
      fail('CapacityPreflight', 'closing settlement cannot be placed within the qualified inclusion window');
    }
    if (awaitingPaid ? timeLeft <= 0n || endpoint.tip.height >= paidBlock
      : liveHead! + landingLag > inclusionBlock || liveHead! + handoffBlocks > paidBlock || handoffBlocks * interval > timeLeft) {
      fail('CapacityPreflight', awaitingPaid ? 'certified Paid was not observable by the settlement deadline' :
        'the last qualified settlement inclusion block has closed');
    }
    if (this.pacedTest && observedHead !== undefined && endpoint.population + 1n === this.cfg.K && endpoint.lastSeal !== undefined) {
      const next = settlementHeights(endpoint.block.header.number, endpoint.lastSeal, terms).inclusionBlock -
        BigInt(terms.inclusionBlocksAfterEligibility);
      if (observedHead + 1n < next) throw new SettlementWaiting(next);
    }
    const blocksLeft = (paidBlock - endpoint.tip.height) * interval;
    return { inclusionBlock, paidBlock, durationMs: min(timeLeft, blocksLeft) };
  }

  /** Price the remaining signed route using the release timings and the payer's applicable fee cap. */
  public async b1PayoutSchedule(record: ReturnRecord, payer: Uint8Array, nonce: bigint, renewal?: B1PayerRenewal,
    caps?: B1Bid, continuation?: B1PayoutSchedule): Promise<B1PayoutSchedule | undefined> {
    const plan = record.recovery;
    if (!plan?.admission) return;
    if (!plan.envelope) fail('CapacityPreflight', 'payout requires the admitted B1 route envelope');
    const used = new Set(record.sends.map(({ raw }) => decodeSignedTx(unhex(raw)))
      .filter(({ from, request }) => eq(from, payer) && request.chainId === this.cfg.chainId && request.nonce < nonce)
      .map(({ request }) => request.nonce));
    const ordinary = remainingOrdinaryAttempts(plan, BigInt(used.size));
    const bid = b1PayoutBid(plan, renewal, caps).caps.maxFeePerGas;
    const ordinaryFee = undec(plan.ordinary?.gas ?? '0') * bid;
    const ordinaryTime = this.pacedTest ? 0n : ordinary * BigInt(this.b1Envelopes().peak.ordinaryMs);
    if (continuation) {
      return { calls: continuation.calls + ordinary, durationMs: continuation.durationMs + ordinaryTime,
        fee: this.cfg.erc20 ? continuationReserve(continuation.fee, ordinaryFee, ordinary)
          : continuation.fee + ordinary * ordinaryFee };
    }
    const progress = await this.journal.finalizedRecoveryProgress(this.cfg.chainId, record,
      (number, hash) => this.evm.isFinalizedBlock(number, hash));
    const completed = progress?.completed ?? 0n;
    const runs = BigInt(plan.runCuts.length);
    const runsLeft = completed < runs ? runs - completed : 0n;
    const calls = remainingRecoveryCalls(plan, completed, BigInt(used.size));
    const advances = calls - ordinary - runsLeft - 1n;
    return { calls, durationMs: this.b1RemainingRunWindow(Number(runsLeft)).durationMs + advances * undec(plan.receiptP99Ms) +
      undec(plan.finalInclusionMs) + ordinaryTime,
      fee: remainingRecoveryFee(plan, progress, BigInt(used.size)) / undec(plan.envelope.maxFeePerGas) * bid };
  }

  /** Receipt reconciliation remains available after expiry. This gate protects sending or signing. */
  public async checkB1PayoutWindow(record: ReturnRecord, started: boolean, renewal?: B1PayerRenewal,
    remaining?: { calls: bigint; durationMs: bigint }, packet?: { request: TxRequest; caps?: B1Bid; checkNextBid?: boolean }): Promise<void> {
    const admission = record.recovery?.admission;
    if (this.pacedTest || admission?.mode !== undefined) {
      this.requireIdleSettlementBurn(record);
      if (!this.pacedTest) fail('CapacityPreflight', 'paced test payout requires its original wallet mode');
      if (renewal) {
        if (renewal.returnId !== record.returnId || !renewal.freshTerms || renewal.drain || renewal.checkpointNonce !== undefined ||
            typeof renewal.throughBlock !== 'bigint' || typeof renewal.expiresMs !== 'bigint') {
          fail('CapacityPreflight', 'paced test renewal requires fresh terms for this settlement');
        }
        this.rescueSettlement(renewal);
        b1PayoutBid(record.recovery!, renewal, packet?.caps);
      }
      if (packet) {
        const { request } = packet;
        const settlement = eq(request.to, this.cfg.vault) && eq(request.data.subarray(0, 4), assetSelector('redeemRecovered(bytes)'));
        if ((renewal && !settlement) || (eq(request.to, this.cfg.vault) && !settlement)) {
          fail('CapacityPreflight', 'paced test payout requires a continuation settlement');
        }
        this.checkB1SettlementNonce(renewal, request.nonce, settlement);
        const { caps } = b1PayoutBid(record.recovery!, renewal, packet.caps);
        const envelope = record.recovery!.envelope!;
        const fee = request.gas * request.maxFeePerGas;
        if (request.nonce < undec(admission!.startingNonce!) || request.gas > undec(envelope.gas) || request.data.length > envelope.calldataBytes ||
            (!renewal && (request.nonce > undec(envelope.maxNonce) || fee > undec(admission!.maxTransactionFee!) ||
              fee > undec(admission!.feeBudget!)))) fail('CapacityPreflight', 'paced test payout exceeds the signed payer limits');
        const live = await this.evm.fees();
        if (renewal && live.baseFee > renewal.baseFeeCeilingWei!) fail('CapacityPreflight', 'base fee exceeds the authorized B1 ceiling');
        b1RecoveryBid(request, caps, 0, live);
      }
      await this.certifiedSettlementEndpoint();
      return;
    }
    if (!admission) {
      if (renewal || this.opts.pins.b1Admission?.fee?.bounds?.baseFeeRule === 'd2-deployment-bound') {
        fail('CapacityPreflight', 'payout requires the original authenticated B1 admission');
      }
      return;
    }
    const { fee, peak } = this.b1Envelopes();
    if (fee.baseFeeRule === 'd2-deployment-bound' && admission.baseFeeRule !== fee.baseFeeRule) {
      fail('CapacityPreflight', 'return lacks its authenticated deployment fee rule');
    }
    if (renewal && (renewal.returnId !== record.returnId || typeof renewal.expiresMs !== 'bigint' ||
      typeof renewal.throughBlock !== 'bigint' || (renewal.freshTerms !== undefined && renewal.freshTerms !== true) ||
      (!renewal.freshTerms && (typeof renewal.firstTip !== 'bigint' || renewal.firstTip < 0n ||
        renewal.inclusionTipWei !== undefined || renewal.replacementFeeCapWei !== undefined)) ||
      (renewal.baseFeeCeilingWei !== undefined && (typeof renewal.baseFeeCeilingWei !== 'bigint' || renewal.baseFeeCeilingWei < 1n || renewal.baseFeeCeilingWei > MAX_BASE_FEE)) ||
      (renewal.checkpointNonce !== undefined && (typeof renewal.checkpointNonce !== 'bigint' || renewal.checkpointNonce < 0n)) ||
      !boundedInt(renewal.maxReplacementsPerNonce, 0, 64))) {
      fail('CapacityPreflight', 'invalid renewed B1 payer authorization');
    }
    this.settlementRenewalNonce(renewal);
    if (peak.finalSettlement && renewal?.freshTerms) this.rescueSettlement(renewal);
    if (packet) this.checkB1SettlementNonce(renewal, packet.request.nonce, eq(packet.request.to, this.cfg.vault));
    if (renewal?.settlement && !renewal.freshTerms) fail('CapacityPreflight', 'settlement limits require fresh payer terms');
    if (renewal?.drain !== undefined && (!renewal.drain || !renewal.freshTerms || !peak.finalSettlement ||
        renewal.settlement !== undefined || renewal.checkpointNonce !== undefined || renewal.baseFeeCeilingWei === undefined ||
        typeof renewal.drain.nonce !== 'bigint' || renewal.drain.nonce < 0n || renewal.drain.nonce > (1n << 64n) - 1n ||
        !/^0x[0-9a-f]{64}$/.test(renewal.drain.txHash) || renewal.throughBlock < 2n)) {
      fail('CapacityPreflight', 'invalid drain authorization');
    }
    const block = await this.retryingTrust((trust) => this.evm.certifiedExecutionHead(this.cfg, trust));
    const firstUse = !renewal && !started;
    const state = firstUse ? await this.evm.vaultHeadAt(this.cfg, block, this.opts.pins.vaultRuntimeCodeHash) : undefined;
    const window = admission.feeWindow;
    const releaseExpiry = undec(admission.admittedAtMs) + BigInt(fee.maxTimeMs);
    const releaseThrough = undec(admission.block) + BigInt(fee.maxBlocks);
    const originalExpiry = window ? undec(window.expiresMs) : releaseExpiry;
    const originalThrough = window ? undec(window.throughBlock) : releaseThrough;
    const deployment = admission.baseFeeRule === 'd2-deployment-bound';
    if (deployment) {
      const pins = this.opts.pins.b1Admission!;
      const { ceiling } = b1PayoutBid(record.recovery!, renewal);
      this.checkB1BurnCommitment(record);
      if (!window || b1CalibrationDigest(pins.fee!.binding) !== pins.expectedBinding ||
        fee.baseFeeRule !== admission.baseFeeRule ||
        undec(admission.firstTip) !== boundedWei(fee.inclusionTipWei, 1n) ||
        undec(admission.firstFee) - undec(admission.firstTip) !== b1BaseFeeCeiling(fee) ||
        (renewal && !renewal.freshTerms &&
          (ceiling > b1BaseFeeCeiling(fee) || renewal.firstTip !== undec(admission.firstTip) ||
            renewal.maxReplacementsPerNonce > admission.maxReplacementsPerNonce ||
            renewal.throughBlock > originalThrough || renewal.expiresMs > originalExpiry))) {
        fail('CapacityPreflight', 'B1 payer terms are outside the authenticated deployment fee policy');
      }
    } else if (renewal && (renewal.baseFeeCeilingWei !== undefined || renewal.freshTerms)) {
      fail('CapacityPreflight', 'deployment-bound renewal requires a deployment-bound admission');
    }
    if (deployment || packet?.checkNextBid || (packet && this.cfg.erc20 && this.requiresB1Admission())) {
      if (packet && renewal && !packet.caps) fail('CapacityPreflight', 'renewed B1 payer authorization requires fee caps');
      const { ceiling, first, caps } = b1PayoutBid(record.recovery!, renewal, packet?.caps);
      const live = await this.evm.fees();
      const base = deployment && block.header.baseFeePerGas > live.baseFee ? block.header.baseFeePerGas : live.baseFee;
      if (base > ceiling) {
        if (deployment && !renewal) await this.journal.recordB1FeeBreach(record.returnId, base, this.now());
        fail('CapacityPreflight', 'base fee exceeds the authorized B1 ceiling');
      }
      if (packet) {
        const market = { ...live, baseFee: base };
        b1RecoveryBid(packet.request, caps, 0, market);
        if (packet.checkNextBid && !renewal?.drain) b1RecoveryBid(first, caps, 0, market);
      }
    }
    const expiresMs = renewal?.expiresMs ?? (originalExpiry < releaseExpiry ? originalExpiry : releaseExpiry);
    const throughBlock = renewal?.throughBlock ?? (originalThrough < releaseThrough ? originalThrough : releaseThrough);
    const time = remaining?.durationMs ?? 0n;
    const blocks = remaining ? (renewal?.drain ? 2n : arrivals(fee.maxBlocksInWindow, time)) : 1n;
    const liveHead = await this.evm.saneHead();
    // The certified parent has an execution child already occupying the next block.
    const head = liveHead > block.header.number ? liveHead : block.header.number + 1n;
    const now = this.now();
    if (deployment && renewal && !renewal.drain && (head >= originalThrough || BigInt(now) >= originalExpiry) !== Boolean(renewal.freshTerms)) {
      fail('CapacityPreflight', 'fresh B1 terms require an expired deployment-bound authorization');
    }
    this.requireFreshB1Observation(block.header.timestamp, now, peak.observationAgeMs);
    if (state && (BigInt(now) >= undec(admission.admittedAtMs) + BigInt(admission.holderWindowMs) ||
        state.segment > undec(record.recovery!.observed) + 64n)) {
      fail('CapacityPreflight', 'the original holder window expired; renewed payer authorization is required');
    }
    if ((remaining && (remaining.calls > blocks || blocks > BigInt(fee.maxBlocks) ||
        remaining.calls > BigInt(fee.maxCalls) || time > BigInt(Math.min(fee.maxTimeMs, peak.serviceHorizonMs)))) ||
        BigInt(now) >= expiresMs || BigInt(now) + time > expiresMs || head + blocks > throughBlock) {
      fail('CapacityPreflight', 'B1 payer authorization does not cover the remaining time or blocks');
    }
  }

  public async checkB1RenewalNonces(payer: Uint8Array, replacing?: bigint,
    known: readonly { to: Uint8Array; hash: Uint8Array }[] = []): Promise<void> {
    const [latest, finalized, pending] = await Promise.all([
      this.evm.nonce(payer, 'latest'), this.evm.nonce(payer, 'finalized'), this.evm.nonce(payer, 'pending'),
    ]);
    const reserved = await this.journal.indexedPayerSends(this.cfg.chainId, payer);
    const knownPool = replacing === latest && pending === latest + 1n && (await Promise.all(known.map(async ({ to, hash }) =>
      (await this.evm.pendingCalls(to).catch(() => [])).some((call) => eq(call.hash, hash))))).some(Boolean);
    if (latest !== finalized || (pending !== latest && !knownPool) || (replacing !== undefined && replacing !== latest) ||
        [...reserved.keys()].some((nonce) => nonce >= finalized && nonce !== replacing)) {
      fail('CapacityPreflight', 'reconcile outstanding payer nonces before using renewed B1 authorization');
    }
  }

  public b1RemainingRunWindow(runs: number): { durationMs: bigint; arrivals: bigint } {
    if (this.pacedTest) {
      const durationMs = BigInt(runs) * 2n * BigInt(this.pacedTest.terms.maxCertifiedBlockIntervalMs);
      return { durationMs, arrivals: arrivals(this.pacedTest.blockRate.sealArrivals!, durationMs) };
    }
    const { peak } = this.b1Envelopes();
    const durationMs = BigInt(runs) * BigInt(peak.runMs);
    return { durationMs, arrivals: arrivals(peak.arrivals, durationMs) };
  }

  private erc20Limits(limits: Erc20ReturnRecovery['limits']): RecoveryLimits {
    const { chainId } = this.cfg;
    return { ...limits, chainId, worstCaseEnvelope: false,
      signedBytes: Math.min(limits.signedBytes, Number(this.opts.pins.maxEncodedTxBytes)),
      gas: limits.gas < this.opts.pins.userGasLimit ? limits.gas : this.opts.pins.userGasLimit };
  }

  private async checkErc20Funds(record: ReturnRecord, limits: RecoveryLimits, replacing?: bigint) {
    const payer = unhex(record.payer ?? record.recipient);
    const other = await this.checkErc20Payer(record, payer);
    const [free, nonce, fees] = await Promise.all([
      this.freeErc20PayerBalance(payer, other), replacing ?? this.evm.nonce(payer), this.evm.fees(),
    ]);
    const currentBid = 2n * fees.baseFee + fees.priority;
    if (currentBid > limits.maxFeePerGas || fees.priority > limits.maxPriorityFeePerGas) {
      fail('CapacityPreflight', 'current fees exceed the continuation bid limits');
    }
    return { nonce: other.finalizedNonce !== undefined && other.finalizedNonce > nonce ? other.finalizedNonce : nonce,
      maxNonce: payerNonceLimit(limits.maxNonce, other), balance: free < limits.balance ? free : limits.balance };
  }

  private async freeErc20PayerBalance(payer: Uint8Array, other: PayerCommitments): Promise<bigint> {
    const [balance, pending, finalized] = await Promise.all([this.evm.balance(payer), this.evm.balance(payer, 'pending'),
      other.finalizedNonce === undefined ? undefined : this.evm.balance(payer, 'finalized')]);
    const visible = balance < pending ? balance : pending;
    const free = (finalized !== undefined && finalized < visible ? finalized : visible) - other.fees;
    return free > 0n ? free : 0n;
  }

  /** Check persisted payer commitments, including nonces omitted from the pending RPC view. */
  public checkErc20Payer(record: ReturnRecord, payer: Uint8Array, reserve = false, fence?: string,
    send?: { nonce: bigint; remainingCalls: bigint; maxNonce?: bigint; renewedB1?: boolean; beforeSigning?: (other: PayerCommitments) => Promise<void> }) {
    return this.journal.checkReturnPayer(this.cfg.chainId, payer, record.returnId, reserve, {
      mode: record.status === 'planned' ? 'admit' : 'drain', finalizedNonce: () => this.evm.nonce(payer, 'finalized'), fence,
      finalizedBlock: (number, hash) => this.evm.isFinalizedBlock(number, hash),
      signingNonce: send?.nonce, remainingCalls: send?.remainingCalls, maxNonce: send?.maxNonce, renewedB1: send?.renewedB1, beforeSigning: send?.beforeSigning,
    });
  }

  private checkErc20Reserve(plan: NonNullable<ReturnRecord['recovery']>, funds: { nonce: bigint; maxNonce: bigint; balance: bigint }): void {
    if (funds.nonce + undec(plan.calls) - 1n > funds.maxNonce) fail('CapacityPreflight', 'continuation schedule exceeds the declared nonce horizon');
    if (undec(plan.totalFee) > funds.balance) fail('CapacityPreflight', 'insufficient free payer balance');
  }

  /** Price a complete ERC20 continuation from release inputs, including when adopting an already signed burn. */
  public async qualifyErc20Recovery(record: ReturnRecord, input: Erc20ReturnRecovery, replacing?: bigint) {
    return this.quoteErc20Continuation(structuredClone(record), structuredClone(input), undefined, replacing);
  }

  private async verifyErc20RecoveryRelease({ deployment, calibration }: Pick<Erc20ReturnRecovery, 'deployment' | 'calibration'>): Promise<void> {
    const token = this.cfg.erc20?.token;
    const pins = this.opts.pins.erc20;
    if (!token || !pins) fail('CapacityPreflight', 'a pinned ERC20 deployment is required');
    const recovery = erc20Create2(pins.factory, HE(addressWord(token)), pins.recoveryInitcodeHash);
    checkRecoveryCalibration(this.cfg, deployment, calibration, this.cfg.chainId);
    const [runtime, vault] = await Promise.all([this.evm.code(recovery), this.evm.code(this.cfg.vault)]);
    if (!eq(deployment.recovery, recovery) || !deployment.vaultRuntimeHash || !eq(deployment.vaultRuntimeHash, this.opts.pins.vaultRuntimeCodeHash) ||
        !eq(HE(runtime), deployment.runtimeHash) || !eq(HE(vault), deployment.vaultRuntimeHash)) {
      fail('CapacityPreflight', 'continuation calibration differs from the deployed graph');
    }
    await verifyRecoveryDependencies(this.evm, recovery);
  }

  private async quoteErc20Continuation(record: ReturnRecord, input: Erc20ReturnRecovery,
    ordinary?: { gas: bigint; calldataBytes: number }, replacing?: bigint): Promise<NonNullable<ReturnRecord['recovery']>> {
    await this.verifyErc20RecoveryRelease(input);
    const { deployment, calibration } = input;
    const limits = this.erc20Limits(input.limits);
    const funds = await this.checkErc20Funds(record, limits, replacing);
    const a = undec(record.a);
    const { segment } = await this.evm.vaultState(this.cfg.vault);
    const observed = segment > a ? segment : a;
    const backlog = { ...input.backlog, signedStart: a, observed };
    const bounds = input.signingBounds && { ...input.signingBounds,
      ordinary: ordinary && { ...ordinary, attemptsBeforeFallback: input.ordinaryAttempts?.attemptsBeforeFallback ?? 0n,
        inclusionMs: input.ordinaryAttempts?.inclusionMs ?? 0n } };
    const plan = await this.retryingTrust((trust) => preflightRecovery(this.opts.pins.gamma, unhex(record.source), trust,
      buildParams(this.opts.pins.build), deployment, calibration, { ...limits, balance: funds.balance }, backlog,
      record.sealReceipt ? unhex(record.sealReceipt) : undefined, bounds));
    const priced = { generation: hex(recoveryGeneration(deployment.salt, this.domain)),
      calls: dec(BigInt(plan.run.length) + plan.advance.calls + 1n + plan.priorAttempts), totalFee: dec(plan.totalFee),
      runCuts: plan.run.map((cut) => cut.shape.operations), advanceGaps: plan.advance.quote.shape.gaps,
      observed: dec(observed), progressEnd: dec(observed + backlog.duringProgress), receiptP99Ms: dec(backlog.receiptP99Ms),
      finalInclusionMs: dec(backlog.finalInclusionMs), qualifiedForMs: dec(backlog.qualifiedForMs),
      envelope: { gas: dec(limits.gas), signedBytes: limits.signedBytes, calldataBytes: limits.calldataBytes, maxNonce: dec(limits.maxNonce),
        maxFeePerGas: dec(limits.maxFeePerGas), maxPriorityFeePerGas: dec(limits.maxPriorityFeePerGas) },
      ordinary: ordinary && { gas: dec(ordinary.gas), calldataBytes: ordinary.calldataBytes,
        maxFeePerGas: dec(limits.maxFeePerGas), attemptsBeforeFallback: dec(plan.priorAttempts) } };
    this.checkErc20Reserve(priced, funds);
    return priced;
  }

  private async admitErc20Return(record: ReturnRecord, amount: bigint, input?: Erc20ReturnRecovery) {
    if (!input) fail('CapacityPreflight', 'a bounded ERC20 continuation quote is required');
    input = structuredClone(input);
    const a = undec(record.a);
    const limits = this.erc20Limits(input.limits);
    let ordinary: Awaited<ReturnType<NativeBridgeV2['preflight']>> | undefined;
    try {
      const candidate = await this.preflight(unhex(record.source), amount, unhex(record.recipient), a, unhex(record.payer ?? record.recipient), {
        ordinaryEnvelope: { encodedBytes: this.opts.pins.maxEncodedTxBytes, gas: limits.gas,
          gasFor: input.ordinaryRanges && ((shape) => quoteOrdinaryExecution(shape, input!.ordinaryRanges!, this.opts.pins.gasReserve)) },
      });
      if (quoteErc20Call(candidate.calldataBytes, candidate.gas, limits)) ordinary = candidate;
    } catch (e) {
      if (!((e instanceof Nb2Error && e.rule === 'CapacityPreflight') || (e instanceof WalletError && e.reason === 'InsufficientFunds'))) throw e;
    }
    record.recovery = await this.quoteErc20Continuation(record, input, ordinary);
    const observed = undec(record.recovery.observed);
    return ordinary ?? { cObs: observed, pNow: observed - a, need: 0n, pMax: 0n, gas: 0n };
  }

  private async verifyReturnAnchor(rec: ReturnRecord): Promise<void> {
    const seal = rec.sealReceipt ? await this.retryingTrust((trust) => verifySealReceipt(this.cfg, this.domain, trust, unhex(rec.sealReceipt!))) : null;
    const anchor = burnIndex(this.cfg, this.domain, seal);
    if (anchor.a !== undec(rec.a) || !eq(anchor.startHead, unhex(rec.startHead)) ||
      undec(rec.fromBlock) !== (seal?.blockNumber ?? this.opts.pins.deploymentBlock)) {
      refuse('BadInput', 'return start does not match its authenticated anchor');
    }
  }

  /** Authenticate the private request before a backup can submit it on another device. */
  private async validatePendingReturn(rec: ReturnRecord): Promise<Uint8Array> {
    const src = unhex(rec.source);
    const held = await this.verifyToken(src);
    const head = headOf(decodeToken(src));
    const receiver = unhex(rec.recipient);
    this.checkReturnRecipient(receiver);
    const a = undec(rec.a);
    const request = parseCertification(unhex(rec.burnRequest!));
    const rawTx = unhex(rec.burnTx!);
    const tx = parseTransfer(rawTx);
    const expected = encodeReturnData({ d: this.domain, asset: this.cfg.asset, recipient: receiver, amount: held.amount, minIndex: a });
    await this.verifyReturnAnchor(rec);
    if (rec.returnId !== hex(HU(src)) || held.amount !== undec(rec.amount) ||
      tx.data === null || !eq(tx.data, expected) || tx.deadline !== null || request.deadline !== null ||
      !eq(encodePredicate(tx.recipient), encodePredicate(burnPredicate(HU(expected)))) ||
      head.owner.type !== 1n || !eq(encodePredicate(head.owner), encodePredicate(request.source)) ||
      !eq(head.state, request.sourceHash) || !eq(HU(rawTx), request.txHash) ||
      rec.certificationLocator !== hex(stateId(request.source, request.sourceHash))) {
      refuse('BadInput', 'backup does not bind the exact signed return and authenticated start');
    }
    verifyUnlock(head.owner.params, head.state, request.txHash, request.unlock);
    return redemptionId(this.domain, burnTransitionId(stateId(request.source, request.sourceHash), request.txHash));
  }

  /** Authenticate the backup and its optional terminal proof before committing a return. */
  public async importPendingReturn(snapshot: ReturnRecord, terminal?: Uint8Array,
    beforeCommit?: (verified: ReturnRecord, incoming: ReturnRecord) => Promise<void | null | NonNullable<ReturnRecord['recovery']>>,
    archives: readonly EvmReader[] = [this.evm], evidence?: ReturnEvidence): Promise<ReturnRecord> {
    const rec = structuredClone(snapshot);
    const burned = terminal && Uint8Array.from(terminal);
    if (rec.domain !== hex(this.domain)) refuse('BadInput', 'return backup belongs to another deployment');
    if (!rec.burnRequest || !rec.burnTx || !rec.certificationLocator) refuse('BadInput', 'backup lacks an exact signed burn');
    const eta = hex(await this.validatePendingReturn(rec));
    if (this.pacedTest || rec.b1Opening || rec.recovery?.admission || this.opts.pins.b1Admission?.fee?.qualification === 'qualified') await this.verifyB1Context(rec, archives);
    const { source, amount, returnId, recipient, a, startHead, fromBlock, sealReceipt, burnTx, burnRequest, certificationLocator } = rec;
    const verified: ReturnRecord = { ...this.journal.base(), kind: 'return', status: 'burn-requested', sends: [],
      source, amount, returnId, recipient, a, startHead, fromBlock, sealReceipt, burnTx, burnRequest, certificationLocator,
      ...(rec.b1Opening ? { b1Opening: rec.b1Opening, recovery: rec.recovery } : {}),
      ...(rec.recovery?.admission?.mode && { payer: rec.payer }) };
    if (this.cfg.erc20) verified.erc20PayerState = 1;
    if (burned) {
      const part = decodeEvidence(evidenceOf(burned));
      const final = part.proofs.at(-1);
      if (!final || !eq(encodeCertification(final.cd), unhex(rec.burnRequest!)) ||
        !eq(appendTransfer(unhex(source), unhex(rec.burnTx!), encodeProof(final)), burned)) {
        refuse('BadInput', 'certified backup terminal does not extend the exact signed request');
      }
      const verdict = await this.retryingTrust((trust) => verifyPart(this.cfg, this.domain, trust, part));
      verified.status = 'burned';
      verified.burned = hex(burned);
      if (hex(verdict.eta) !== eta) refuse('BadInput', 'terminal disagrees with the signed redemption ID');
      verified.eta = eta;
    }
    return this.locked(`return/${returnId.slice(2)}`, async () => {
      const saved = await this.journal.retForUpdate(returnId);
      const existing = saved && this.cfg.erc20 ? await this.journal.requireErc20ReturnState(this.cfg.chainId, saved) : saved;
      if (existing?.burnRequest !== undefined &&
        (existing.burnRequest !== burnRequest || existing.burnTx !== burnTx || existing.returnId !== returnId ||
          existing.source !== source || existing.amount !== amount || existing.recipient !== recipient || existing.a !== a ||
          existing.startHead !== startHead || existing.fromBlock !== fromBlock || existing.certificationLocator !== certificationLocator)) {
        refuse('JournalConflict', 'another signed return is held');
      }
      const row = RETURN_IMPORT[existing?.status ?? 'absent'];
      const action = row[burned ? 'terminal' : 'signed'];
      let selected = action === 'adopt' ? verified : existing!;
      if (action === 'attach' && !selected.burned) {
        selected.burned = verified.burned;
        selected.eta = eta;
        if (selected.status !== 'paid') selected.status = 'burned';
        // The known payment remains authoritative when a later backup supplies the missing burn.
        await this.journal.putReturn(selected);
      }
      if (row.paid === 'keep') return selected;
      // The signed request binds eta even when the holder has yet to obtain a terminal.
      const payment = { ...selected, eta };
      const payout = await this.findPaid(payment, archives, false, evidence);
      selected = payment;
      if (payout) {
        await this.journal.putReturn(payment);
        if (payout.state === 'needs-archive') this.requireReturnArchive(payout.txHash, payout.missing);
        return payment;
      }
      if (action === 'certify') {
        await this.certifyReturn(selected);
        // The signed request is already durable. Keep its verified result if future qualification fails.
        await this.journal.putReturn(selected);
      }
      if (beforeCommit && selected.sends.length) {
        const exact = await this.reconcileSend(selected, archives, false);
        if (exact.state === 'needs-archive') this.requireReturnArchive(exact.txHash, exact.missing);
      }
      if (selected.status === 'paid') return selected;
      const localPlan = await beforeCommit?.(structuredClone(selected), structuredClone(verified));
      if (localPlan !== undefined) selected = { ...selected, recovery: localPlan ?? undefined };
      if (selected !== existing) await this.journal.putReturn(selected);
      return selected;
    });
  }

  private requireReturnArchive(tx: Uint8Array, missing?: string): never {
    return refuse('EvidenceMissing', `needs archive for payment or exact failure ${hexq(tx)}: the node no longer serves ${missing ?? 'its certified block and receipt'}. Add a reader that does, then resume`);
  }

  private async returnRecord(id: Uint8Array): Promise<ReturnRecord> {
    const record = (await this.journal.retForUpdate(hex(id))) ?? refuse('JournalNotPersisted', `no journal entry for return ${hexq(id)}`);
    const staged = await this.journal.stagedB1Payout(record.returnId);
    if (staged?.route === 'ordinary') await this.commitStagedOrdinary(record, staged);
    return this.cfg.erc20 ? this.journal.requireErc20ReturnState(this.cfg.chainId, record) : record;
  }

  private async commitStagedOrdinary(record: ReturnRecord, staged: Extract<StagedB1Payout, { route: 'ordinary' }>): Promise<void> {
    const current = (await this.journal.retForUpdate(record.returnId)) ?? record;
    Object.assign(record, current);
    const alreadySaved = record.sends.some((send) => send.hash === staged.send.hash);
    if (!alreadySaved && (record.status === 'paid' || record.sends.at(-1)?.hash !== staged.previousSend)) {
      await this.journal.clearB1Payout(record.returnId, staged);
      refuse('JournalConflict', 'the ordinary payout changed before this staged attempt could be recorded');
    }
    const raw = unhex(staged.send.raw);
    const tx = decodeSignedTx(raw);
    const payer = executionPayerOf(record);
    if (!record.recovery?.admission || (payer && !eq(payer, tx.from)) || tx.request.chainId !== this.cfg.chainId || !eq(tx.request.to, this.cfg.vault) ||
        hex(tx.hash) !== staged.send.hash || dec(tx.request.nonce) !== staged.send.nonce) {
      refuse('BadInput', 'staged ordinary payout does not match the return');
    }
    if (this.cfg.erc20 || record.recovery.admission.baseFeeRule === 'd2-deployment-bound') await this.journal.retainPayerSend(record, raw);
    await this.journal.indexDurableSend(raw);
    if (!alreadySaved) {
      record.executionPayer ??= hex(tx.from);
      record.sends.push(staged.send);
      if (record.status !== 'paid') record.status = 'submitted';
      record.firstSendBlock ??= staged.firstSendBlock;
      await this.journal.putReturn(record);
    }
    await this.journal.clearB1Payout(record.returnId, staged);
  }

  /**
   * Certify the terminal burn of a planned return: R signs the recipient, the amount and the index. The exact request is journaled
   * before certification, the certified burn before this returns; a second call resumes the same burn and never makes another.
   */
  public burn(returnId: Uint8Array, owner?: OwnerSigner, admission?: ReturnAdmission, expectedRecipient?: Uint8Array,
    options?: ProofRecoveryOptions): Promise<{ burned: Uint8Array; eta: Uint8Array; verdict: Verdict }> {
    returnId = Uint8Array.from(returnId);
    const recipient = expectedRecipient && Uint8Array.from(expectedRecipient);
    const recoverProof = options?.recoverProof;
    return this.locked(`return/${toHex(returnId)}`, async () => {
      const record = await this.returnRecord(returnId);
      return this.burnInner(returnId, record, owner, admission, recipient, recoverProof);
    });
  }

  private async burnInner(returnId: Uint8Array, rec: ReturnRecord, owner?: OwnerSigner, admission?: ReturnAdmission, expectedRecipient?: Uint8Array,
    recoverProof?: boolean): Promise<{ burned: Uint8Array; eta: Uint8Array; verdict: Verdict }> {
    if (rec.status === 'planned') {
      // the last check before the irreversible step: the preflight again, at the journaled index, against a fresh state
      if (owner === undefined) return refuse('BadInput', 'only the holder can sign a new burn');
      const strict = this.requiresB1Admission();
      if (strict) {
        if (!this.pacedTest) this.b1Envelopes();
        const newest = await this.b1SealReceipt();
        const { a, startHead } = burnIndex(this.cfg, this.domain, newest?.receipt ?? null);
        if (a < undec(rec.a)) fail('CapacityPreflight', 'the latest verified anchor is unavailable');
        rec.a = dec(a);
        rec.startHead = hex(startHead);
        rec.fromBlock = dec(newest?.receipt.blockNumber ?? this.opts.pins.deploymentBlock);
        rec.sealReceipt = newest ? hex(newest.encoded) : undefined;
      }
      if (strict || admission || this.cfg.erc20) await this.verifyReturnAnchor(rec);
      const recipient = unhex(rec.recipient);
      this.checkReturnRecipient(recipient);
      if (expectedRecipient && !eq(recipient, expectedRecipient)) refuse('BadInput', 'planned return does not match the authorized recipient');
      const source = unhex(rec.source);
      const held = await this.verifyToken(source);
      if (rec.returnId !== hex(returnId) || !eq(HU(source), returnId) || held.amount !== undec(rec.amount)) {
        refuse('BadInput', 'planned return does not match the verified source and amount');
      }
      const admissionSnapshot = this.cfg.erc20 && admission?.erc20Recovery
        ? { ...admission, erc20Recovery: structuredClone(admission.erc20Recovery) } : admission;
      const { price } = await this.admitReturn(rec, held.amount, admissionSnapshot);
      if (!strict) {
        await previewErc20Recipient(this.evm, this.cfg, recipient, held.amount);
        await this.checkPayoutReceipt(recipient, admissionSnapshot);
      }
      const payer = unhex(rec.payer ?? rec.recipient);
      if (this.pacedTest && !admissionSnapshot?.beforeCertification) fail('CapacityPreflight', 'paced test return requires a durable burn backup');
      if (price && !admissionSnapshot?.showPrice) fail('CapacityPreflight', 'the wallet must display the final quote and market-fee terms before signing');
      const R = encodeReturnData({ d: this.domain, asset: this.cfg.asset, recipient, amount: held.amount, minIndex: undec(rec.a) });
      let cancel: (() => Promise<void>) | undefined;
      let retain: (() => Promise<void>) | undefined;
      let claimB1: Awaited<ReturnType<Journal['claimB1Payer']>> | undefined;
      let signing = false;
      let declined = false;
      let signed: Awaited<ReturnType<typeof transferRequest>>;
      try {
        if (!price && this.cfg.erc20) ({ cancel, retain } = await this.checkErc20Payer(rec, payer, true, hex(freshMask())));
        if (price) {
          await admissionSnapshot!.showPrice!(price);
          await this.recheckB1Observation(rec.recovery!, price);
          await this.journal.registerPayerChain(this.cfg.chainId);
          rec.b1Opening = hex(freshMask());
        } else if (this.cfg.erc20) {
          this.checkErc20Reserve(rec.recovery!, await this.checkErc20Funds(rec, this.erc20Limits(admissionSnapshot!.erc20Recovery!.limits)));
        }
        signed = await transferRequest(source, { publicKey: owner.publicKey, signUnlock: async (message) => {
          if (price) {
            claimB1 = await this.journal.claimB1Payer(this.cfg.chainId, payer, rec.returnId, hex(freshMask()));
            const funds = await this.b1PayerFunds(rec, payer);
            const start = rec.recovery!.admission!.startingNonce;
            if (start !== undefined && funds.nonce !== undec(start)) fail('CapacityPreflight', 'payer nonce changed before burn signing');
            this.checkErc20Reserve(rec.recovery!, { ...funds, maxNonce: undec(rec.recovery!.envelope!.maxNonce) });
            await this.checkErc20FeeWindow(rec, true);
            await claimB1.beginSigning();
            await this.recheckB1Observation(rec.recovery!, price);
          }
          signing = true;
          try { return await owner.signUnlock(message); }
          catch (e) { declined = e instanceof WalletError && e.reason === 'SigningDeclined'; throw e; }
        } }, { recipient: burnPredicate(HU(R)), mask: price ? b1BurnMask(rec) : freshMask(), data: R, deadline: null });
      } catch (e) {
        if (!signing || declined) {
          await cancel?.();
          await claimB1?.cancel();
        } else await retain?.();
        throw e;
      }
      await retain?.();
      const { tx, cd } = signed;
      rec.burnTx = hex(tx);
      rec.burnRequest = hex(cd);
      const request = parseCertification(cd);
      rec.certificationLocator = hex(stateId(request.source, request.sourceHash));
      rec.status = 'burn-requested';
      await this.journal.putReturn(rec);
    }
    if (rec.status === 'burn-requested' || (rec.status === 'paid' && !rec.burned)) {
      if (this.pacedTest || rec.recovery?.admission?.mode) {
        await this.verifyB1Context(rec, [this.evm]);
        if (rec.status === 'burn-requested' && !admission?.beforeCertification) {
          fail('CapacityPreflight', 'paced test return requires a durable burn backup');
        }
      }
      if (!rec.burnRequest || !rec.burnTx) refuse('EvidenceMissing', 'the exact signed burn is unavailable');
      await this.certifyReturn(rec, rec.status === 'burn-requested' && admission?.beforeCertification
        ? (record) => admission.beforeCertification!(record) : undefined, recoverProof);
      await this.journal.putReturn(rec);
    }
    const burned = unhex(rec.burned!);
    const part = decodeEvidence(evidenceOf(burned));
    const verdict = await this.retryingTrust((trust) => verifyPart(this.cfg, this.domain, trust, part));
    return { burned, eta: verdict.eta, verdict };
  }

  private async certifyReturn(rec: ReturnRecord, beforeCertification?: (record: ReturnRecord) => Promise<void>, recoverProof?: boolean): Promise<void> {
    const tx = unhex(rec.burnTx!);
    const { burned, v } = await this.retainedCertification(unhex(rec.burnRequest!), transferProofLimit(tx), rec.burnProof, async (proof) => {
      rec.burnProof = proof;
      await this.journal.putReturn(rec);
    }, async (proof, trust) => {
      const burned = appendTransfer(unhex(rec.source), tx, proof);
      const v = await verifyPart(this.cfg, this.domain, trust, decodeEvidence(evidenceOf(burned)));
      if (v.minSegment !== undec(rec.a) || v.amount !== undec(rec.amount) || !eq(v.recipient, unhex(rec.recipient))) refuse('ProviderFault', 'the certified burn is not the planned one');
      if (rec.eta !== undefined && rec.eta !== hex(v.eta)) refuse('JournalConflict', 'certified burn does not match the journaled redemption ID');
      return { burned, v };
    }, { recoverProof, beforeCertification: beforeCertification && (() => beforeCertification(structuredClone(rec))) });
    rec.burned = hex(burned);
    delete rec.burnProof;
    rec.eta = hex(v.eta);
    if (rec.status !== 'paid') rec.status = 'burned';
  }

  /**
   * Build the redeem transaction of a burned return: one SegmentSealed log per segment a .. c-1 from any provider, each checked
   * (length, order, M_j, head link from the journaled start head), the gap proofs, and the gas limit (expected cost plus gasReserve).
   * A missing or reordered log is missing evidence, never absence. Refuses with `CapacityExceeded` when the claim does not fit.
   */
  public buildRedeem(returnId: Uint8Array, envelope?: RedeemOptions['envelope']): Promise<RedeemTx> {
    returnId = Uint8Array.from(returnId);
    return this.locked(`return/${toHex(returnId)}`, async () => {
      const rec = await this.returnRecord(returnId);
      this.requireRedeemable(rec);
      return this.buildRedeemInner(rec, envelope);
    });
  }

  private requireRedeemable(rec: ReturnRecord): void {
    if (rec.status !== 'burned' && rec.status !== 'submitted') refuse('NotPending', `return ${rec.returnId} is ${rec.status}`);
  }

  private async buildRedeemInner(rec: ReturnRecord, envelope?: RedeemOptions['envelope']): Promise<RedeemTx> {
    const a = undec(rec.a);
    const eta = unhex(rec.eta!);
    const evidence = evidenceOf(unhex(rec.burned!));
    for (let attempt = 0; ; attempt++) {
      const st = await this.evm.vaultState(this.cfg.vault);
      if (st.segment < a) refuse('NotPending', `the vault is at segment ${st.segment}, below the burn index ${a}: wait (FutureIndex)`);
      const logs = await this.evm.segmentLogs(this.cfg.vault, undec(rec.fromBlock), a, st.segment);
      const segs: Segment[] = [];
      let before = unhex(rec.startHead);
      for (const l of logs) {
        const j = BigInt(hexq(l.topics[1]));
        const s = checkSegmentLog(this.domain, this.cfg.K, j, before, l.data);
        segs.push(s);
        before = s.after;
      }
      if (!eq(before, st.head)) {
        // the chain moved between the reads, or the provider is inconsistent: read again once
        if (attempt < 2) continue;
        refuse('ProviderFault', 'the served segment logs do not fold to the vault\'s current head');
      }
      const { history, paid } = buildHistory(segs, eta, a, st.segment, unhex(rec.startHead));
      if (paid !== null) refuse('AlreadyPaid', `the redemption ID is in sealed segment ${paid}: reconcile`);
      const P = st.segment - a;
      const calldata = redeemCalldata(evidence, eta, a, history);
      const pins = this.opts.pins;
      const lO = BigInt(otherBytes(evidence.length));
      const shape = { evidenceBytes: evidence.length, lineage: lineageOf(decodeToken(unhex(rec.burned!))),
        pendingTransactions: 0, proofs: P, K: this.cfg.K };
      const releaseBound = envelope?.gasFor?.(shape);
      if (releaseBound === null) fail('CapacityExceeded', 'ordinary packet is outside the release gas envelope');
      let gasLimit = envelope?.gasFor ? releaseBound ?? null : (await this.gasApplies()) ? this.gas.redeemGasLimit(shape) : null;
      const est = await this.evm.estimateGas({ from: unhex(rec.recipient), to: this.cfg.vault, data: calldata }).catch((e: unknown) => {
        if (releaseBound !== undefined && e instanceof RpcError) return { revert: null, message: e.message };
        throw e;
      });
      if ('gas' in est) {
        const estimated = est.gas + pins.gasReserve;
        if (estimated > (gasLimit ?? 0n) || !envelope?.gasFor) gasLimit = estimated;
      }
      else {
        const e = decodeRevert(est.revert ?? new Uint8Array());
        const action = classifyRedeemError(e);
        if (action === 'rebuild-history' && attempt < 2) continue;
        if (action === 'reconcile') refuse('AlreadyPaid', 'the vault reports AlreadyPaid: reconcile');
        if (e !== null) throw redeemRefusal(e, `simulation refused (${action})`);
        // no rule: an RPC without simulation; the model's bound stands
      }
      if (gasLimit === null) fail('CapacityExceeded', 'the gas cannot be bounded');
      const encoded = envelope && envelope.encodedBytes < pins.maxEncodedTxBytes ? envelope.encodedBytes : pins.maxEncodedTxBytes;
      const gasCap = envelope && envelope.gas < pins.userGasLimit ? envelope.gas : pins.userGasLimit;
      capacityExceeded(encoded, BigInt(evidence.length), lO, this.cfg.K, P, gasLimit!, gasCap);
      return { returnId: unhex(rec.returnId), calldata, gasLimit: gasLimit!, P, endpoint: st.segment, history, eta, claimedStart: a };
    }
  }

  /**
   * Send the redeem. Earlier sends are reconciled first (a pending one is never doubled; a landed one is the answer). Every signed
   * transaction is journaled before broadcast; an ambiguous broadcast is resolved by its receipt. A stale endpoint is rebuilt, never
   * the burn; failures are classified by error selector.
   */
  public submitRedeem(returnId: Uint8Array, signer: EvmSigner, options: RedeemOptions = {}): Promise<ReconcileResult> {
    returnId = Uint8Array.from(returnId);
    const payer: EvmSigner = { address: Uint8Array.from(signer.address), signTransaction: signer.signTransaction.bind(signer) };
    if (options.erc20Policy || options.erc20Recovery || options.b1Renewal) options = {
      ...options, erc20Policy: options.erc20Policy && { ...options.erc20Policy }, erc20Recovery: structuredClone(options.erc20Recovery), b1Renewal: structuredClone(options.b1Renewal),
    };
    return this.locked(`return/${toHex(returnId)}`, () => this.submitRedeemInner(returnId, payer, options));
  }

  private async submitRedeemInner(returnId: Uint8Array, signer: EvmSigner, options: RedeemOptions = {}): Promise<ReconcileResult> {
    const archives = options.archives ?? [this.evm];
    // Reconciliation, construction and the journal CAS share this snapshot.
    const fresh = await this.returnRecord(returnId);
    const stage = await this.journal.stagedB1Payout(fresh.returnId);
    if (stage?.route === 'recovery') {
      return { state: 'route-blocked', route: 'recovery', txHash: decodeSignedTx(unhex(stage.raw)).hash };
    }
    const first = fresh.sends[0] && decodeSignedTx(unhex(fresh.sends[0].raw));
    const payer = executionPayerOf(fresh);
    const different = payer && !eq(payer, signer.address);
    const pending = { recovery: options.recovery };
    let expired: TxRequest | undefined;
    let pooled = false;
    const prior = await this.reconcileRecord(fresh, archives, { readOnly: Boolean(different), pending,
      retryReceiptLimit: options.retryReceiptLimit, b1Renewal: options.b1Renewal, b1PayerLimits: options.erc20Policy },
      different ? undefined : (request, underpriced) => { expired = request; pooled = underpriced; });
    if (prior.state === 'paid' || prior.state === 'needs-archive' || prior.state === 'vanished') return prior;
    if (different) return { state: 'route-blocked', route: 'ordinary', txHash: first?.hash ?? returnId, payer };
    if (prior.state !== 'not-paid') return prior;
    const renewal = options.b1Renewal;
    const renewedLimits = renewal && options.erc20Policy;
    if (renewal && (!fresh.recovery?.admission || !renewedLimits)) {
      fail('CapacityPreflight', 'renewed payer authorization requires an original B1 admission and explicit caps');
    }
    let gasBump = 1n;
    for (let attempt = 0; attempt < 4; attempt++) {
      this.requireRedeemable(fresh);
      const superseded = expired ? fresh.sends.filter((send) => undec(send.nonce) === expired!.nonce).map((send) => unhex(send.hash)) : [];
      const known = superseded.map((hash) => ({ hash, to: this.cfg.vault }));
      const competing = await this.settlementGate(fresh, archives, options.recovery, undefined, superseded);
      if (competing) return competing;
      if (renewal) await this.checkB1RenewalNonces(signer.address, expired?.nonce, known);
      let rtx: RedeemTx;
      try {
        rtx = await this.buildRedeemInner(fresh, options.envelope);
      } catch (error) {
        // A latest-state estimate can refuse a missing epoch before the finalized preflight runs.
        if (error instanceof Nb2Error && error.rule === 'VerifierRefused') await this.checkOrdinaryImport(fresh);
        throw error;
      }
      const gas = rtx.gasLimit * gasBump > this.opts.pins.userGasLimit ? this.opts.pins.userGasLimit : rtx.gasLimit * gasBump;
      const qualified = fresh.recovery?.admission;
      const nonce = expired?.nonce ?? (qualified ? await this.evm.nonce(signer.address) : undefined);
      const signed = fresh.sends.filter((send) => undec(send.nonce) === nonce)
        .map((send) => decodeSignedTx(unhex(send.raw)));
      if (nonce !== undefined) {
        const request = { chainId: this.cfg.chainId, nonce, gas, to: this.cfg.vault, value: 0n, data: rtx.calldata };
        if (expired) requireFeeOnlyReplacement(request, expired);
        for (const previous of signed) {
          if (!eq(previous.from, signer.address)) fail('CapacityPreflight', 'ordinary replacement has a different payer');
          requireFeeOnlyReplacement(request, previous.request);
        }
      }
      const candidates = nonce !== undefined && qualified && (this.cfg.erc20 || qualified.baseFeeRule)
        ? await this.journal.qualifiedPayerBids(fresh, this.cfg.chainId, signer.address, nonce, signed.map(({ hash }) => hex(hash)), !!this.cfg.erc20)
        : signed.map(({ request }) => request);
      await this.checkB1PayoutWindow(fresh, fresh.sends.some((send) => !send.renewals?.length), renewal);
      const firstSendBlock = qualified && (fresh.firstSendBlock ?? dec(await this.evm.saneHead()));
      const replace = expired && { nonce: expired.nonce, pooled, candidates };
      let schedule: B1PayoutSchedule | undefined;
      const tx = await this.signed(signer, this.cfg.vault, rtx.calldata, 0n, gas,
        async (request) => {
          await this.checkErc20FeeWindow(fresh, false, request, renewal, renewedLimits);
          // the final type and padded gas are fixed here: the receipt preflight runs on exactly them (bft-core#1355)
          try {
            await this.preflightReceiptLimit(fresh, signer.address, request, Boolean(options.retryReceiptLimit));
          } catch (error) {
            // an exact simulation the verifier refuses may be an import lag: that classification wins
            if (error instanceof Nb2Error && error.rule === 'VerifierRefused') await this.checkOrdinaryImport(fresh);
            throw error;
          }
          if (qualified) {
            const ordinary = fresh.recovery?.ordinary;
            const atNonce = fresh.sends.filter((send) => undec(send.nonce) === request.nonce).length;
            const payable = new Set(fresh.sends.map((send) => send.nonce)).size;
            if (!ordinary || request.gas > undec(ordinary.gas) || request.data.length > ordinary.calldataBytes ||
              request.maxFeePerGas > (renewedLimits?.maxFeePerGas ?? undec(ordinary.maxFeePerGas)) ||
              request.maxPriorityFeePerGas > (renewedLimits?.maxPriorityFeePerGas ?? undec(fresh.recovery!.envelope!.maxPriorityFeePerGas)) ||
              request.nonce > (renewedLimits?.maxNonce ?? undec(fresh.recovery!.envelope!.maxNonce)) ||
              atNonce > (renewal?.maxReplacementsPerNonce ?? qualified.maxReplacementsPerNonce) || (atNonce === 0 && BigInt(payable) >= undec(ordinary.attemptsBeforeFallback))) {
              fail('CapacityPreflight', 'ordinary attempt exceeds the qualified reserve');
            }
          }
          if (renewal) await this.checkB1RenewalNonces(signer.address, expired?.nonce, known);
          if (this.cfg.erc20) {
            const ordinary = fresh.recovery?.ordinary;
            const prior = new Set(fresh.sends.map((send) => undec(send.nonce)));
            if (!ordinary || (!prior.has(request.nonce) && BigInt(prior.size) >= undec(ordinary.attemptsBeforeFallback)) ||
              !quoteErc20Call(request.data.length, request.gas, {
                ...request, maxNonce: request.nonce, gas: undec(ordinary.gas), calldataBytes: ordinary.calldataBytes,
                maxFeePerGas: renewedLimits?.maxFeePerGas ?? undec(ordinary.maxFeePerGas), signedBytes: Number(this.opts.pins.maxEncodedTxBytes), balance: 0n, feeBudget: 0n,
              }) || request.maxFeePerGas > (renewedLimits?.maxFeePerGas ?? undec(ordinary.maxFeePerGas)) || !options.admit) {
              fail('CapacityPreflight', 'ordinary attempt exceeds its signing reserve');
            }
            await this.reserveOrdinaryPayer(fresh, signer.address, request, options);
          } else {
            await options.admit?.(structuredClone(request), structuredClone(fresh.sends));
          }
          if (qualified) {
            schedule = await this.b1PayoutSchedule(fresh, signer.address, request.nonce, renewal, renewedLimits);
            if (renewal) await this.checkOrdinaryRenewalBudget(fresh, signer.address, request, 0, renewal, renewedLimits, schedule);
            await this.checkB1PayoutWindow(fresh, fresh.sends.some((send) => !send.renewals?.length),
              renewal, schedule, { request, caps: renewedLimits });
          }
        }, replace, qualified && { ...b1PayoutBid(fresh.recovery!, renewal, renewedLimits), nonce });
      if (qualified) {
        const send = this.sendRecord(tx);
        if (renewal && renewedLimits) {
          checkB1RenewedPayout(tx.request, tx.raw.length, renewedLimits);
          send.renewals = [b1PayerRenewalId(renewal, renewedLimits)];
        }
        const staged: Extract<StagedB1Payout, { route: 'ordinary' }> = {
          route: 'ordinary', send, firstSendBlock: firstSendBlock!, previousSend: fresh.sends.at(-1)?.hash,
        };
        await this.journal.stageB1Payout(fresh.returnId, staged);
        await this.commitStagedOrdinary(fresh, staged);
      } else if (this.cfg.erc20) await this.journal.retainPayerSend(fresh, tx.raw);
      // Until the exact call passes preflight it has never been broadcast. Leave
      // the burn rebuildable, including its history and route, on any refusal.
      // the finalized-head simulation of the signed transaction; a bridge-receipt refusal is recorded there, a pass clears an old one
      await this.checkOrdinaryImport(fresh, tx.raw);
      await this.clearReceiptLimit(fresh);
      if (expired && await this.evm.nonce(signer.address, 'latest') !== tx.request.nonce) {
        return { state: 'pending', txHash: unhex(fresh.sends.at(qualified ? -2 : -1)!.hash) };
      }
      if (!qualified) {
        fresh.executionPayer ??= hex(signer.address);
        fresh.sends.push(this.sendRecord(tx));
        fresh.status = 'submitted';
        fresh.firstSendBlock = fresh.firstSendBlock ?? dec(await this.evm.saneHead());
        await this.journal.putReturn(fresh);
      }
      expired = undefined;
      await this.checkErc20FeeWindow(fresh, false, tx.request, renewal, renewedLimits);
      if (this.cfg.erc20) await this.journal.preparePayerBroadcast(fresh, this.cfg.chainId, tx.raw);
      if (qualified) await this.checkB1PayoutWindow(fresh, true, renewal, schedule, { request: tx.request, caps: renewedLimits });
      const r = await this.broadcastAndWait(tx);
      if (r === null) return { state: 'pending', txHash: tx.hash };
      const outcome = await this.reconcileRecord(fresh, archives, { readOnly: true, pending });
      if (outcome.state !== 'not-paid') return outcome;
      // reverted: classify by simulating the same call at the current state
      const re = await this.evm.estimateGas({ from: signer.address, to: this.cfg.vault, data: rtx.calldata });
      const e = 'revert' in re ? decodeRevert(re.revert ?? new Uint8Array()) : null;
      const action = 'gas' in re ? 'retry-later' : classifyRedeemError(e);
      if (action === 'reconcile') return this.reconcileInner(returnId, archives);
      if (action === 'rebuild-history' || action === 'repair-proof') continue;
      if (action === 'retry-later') {
        if (e?.rule === 'VerifierRefused' && e.inner?.rule === 'QuorumNotMet') {
          throw redeemRefusal(e, 'simulation after reverted redeem refused (retry-later)');
        }
        gasBump = 2n; // an out-of-gas or a transient payout failure: one retry with more gas
        continue;
      }
      const detail = `redeem 0x${toHex(tx.hash)} reverted: stop and tell the user`;
      throw e === null ? new Nb2Error('PayoutFailed', detail) : redeemRefusal(e, detail);
    }
    return { state: 'not-paid' };
  }

  private async reserveOrdinaryPayer(record: ReturnRecord, payer: Uint8Array, request: TxRequest, options: RedeemOptions): Promise<void> {
    const plan = record.recovery!;
    const used = new Set<bigint>();
    if (record.sends.length) {
      const finalized = await this.evm.nonce(payer, 'finalized');
      for (const send of record.sends) {
        const tx = decodeSignedTx(unhex(send.raw));
        const { nonce, chainId } = tx.request;
        if (!eq(tx.from, payer) || chainId !== request.chainId || nonce >= finalized || nonce >= request.nonce) continue;
        used.add(nonce);
      }
    }
    const spentCalls = BigInt(used.size);
    const progress = await this.journal.finalizedRecoveryProgress(request.chainId, record,
      (number, hash) => this.evm.isFinalizedBlock(number, hash));
    const completed = progress?.completed ?? 0n;
    await this.checkErc20Payer(record, payer, true, undefined, {
      nonce: request.nonce, maxNonce: options.erc20Policy?.maxNonce, renewedB1: !!options.b1Renewal, remainingCalls: remainingRecoveryCalls(plan, completed, spentCalls),
      beforeSigning: async (other) => {
        const packet = request.gas * request.maxFeePerGas;
        const fees = await this.journal.payerFees(record, request.chainId, payer, request.nonce);
        if (fees.atNonce > 0n && request.nonce < await this.evm.nonce(payer, 'finalized')) {
          fail('CapacityPreflight', 'ordinary replacement nonce is already finalized');
        }
        let needed = fees.atNonce > packet ? fees.atNonce : packet;
        const authorization = options.erc20Policy;
        if (other.contestedDrain) {
          if (!authorization || typeof authorization.maxFeePerGas !== 'bigint' || authorization.maxFeePerGas <= 0n ||
            authorization.maxFeePerGas < request.maxFeePerGas) {
            fail('CapacityPreflight', 'remaining continuation schedule needs an authorized payer fee ceiling');
          }
          const release = options.erc20Recovery;
          if (!release) fail('CapacityPreflight', 'remaining continuation schedule needs authenticated release calibration');
          await this.verifyErc20RecoveryRelease(release);
          if (plan.generation !== hex(recoveryGeneration(release.deployment.salt, this.domain))) {
            fail('CapacityPreflight', 'remaining continuation belongs to another recovery generation');
          }
          const limits = this.erc20Limits({ ...authorization, balance: 0n });
          if (plan.admission?.feeWindow) {
            const ceiling = undec(plan.envelope!.maxFeePerGas);
            const ceilingTip = undec(plan.envelope!.maxPriorityFeePerGas);
            if (limits.maxFeePerGas > ceiling) limits.maxFeePerGas = ceiling;
            if (limits.maxPriorityFeePerGas > ceilingTip) limits.maxPriorityFeePerGas = ceilingTip;
          }
          if (request.maxPriorityFeePerGas > limits.maxPriorityFeePerGas || !quoteErc20Call(request.data.length, request.gas, {
            ...limits, maxNonce: request.nonce, maxFeePerGas: request.maxFeePerGas, maxPriorityFeePerGas: request.maxPriorityFeePerGas,
          })) fail('CapacityPreflight', 'ordinary call is outside the current payer limits');
          const runs = BigInt(plan.runCuts.length);
          const scheduledAdvances = undec(plan.calls) - remainingOrdinaryAttempts(plan) - 1n - runs;
          if (scheduledAdvances < 0n) fail('CapacityPreflight', 'admitted call count does not cover the recovery schedule');
          const advances = scheduledAdvances - (completed > runs ? completed - runs : 0n);
          const fallback = quoteScheduledRecoveryFee(unhex(record.source), this.cfg.K, {
            cuts: plan.runCuts, completedRuns: Number(completed < runs ? completed : runs),
            batch: plan.advanceGaps, advances: advances > 0n ? advances : 0n, receiptBytes: plan.admission?.receiptBytes,
          }, release.calibration, limits);
          const attempts = remainingOrdinaryAttempts(plan, spentCalls);
          const ordinary = undec(plan.ordinary!.gas) * limits.maxFeePerGas;
          const allowance = attempts > 0n ? ordinary : 0n;
          const remainder = continuationReserve(fallback, ordinary, attempts) - allowance;
          needed = remainder + (needed > allowance ? needed : allowance);
        }
        const cumulative = plan.admission?.baseFeeRule === 'd2-deployment-bound';
        if (typeof authorization?.feeBudget === 'bigint' && needed + (options.b1Renewal && !cumulative ? 0n : fees.prior) > authorization.feeBudget) {
          fail('CapacityPreflight', 'remaining continuation schedule exceeds the authorized payer fee budget');
        }
        if (needed > await this.freeErc20PayerBalance(payer, other)) {
          fail('CapacityPreflight', 'remaining continuation schedule exceeds the free payer balance');
        }
        await options.admit!(structuredClone(request), structuredClone(record.sends), needed);
        await this.checkErc20Replacement(record, payer, request, options.b1Renewal, options.erc20Policy);
        await this.checkErc20FeeWindow(record, false, request, options.b1Renewal, options.erc20Policy);
      },
    });
  }

  /**
   * Look for Paid(eta) and the receipts of every journaled send; never changes the burn. A Paid log counts only from the vault and only
   * once its receipt is verified under the block's EVM UC (section 6.2 steps 2 to 5): a provider that invents or withholds Paid can
   * delay the wallet, never stop its redemption.
   */
  public reconcile(returnId: Uint8Array, archives: readonly EvmReader[] = [this.evm], evidence?: ReturnEvidence): Promise<ReconcileResult> {
    returnId = Uint8Array.from(returnId);
    return this.locked(`return/${toHex(returnId)}`, () => this.reconcileInner(returnId, archives, evidence));
  }

  /**
   * Identify an unused nonce held by a stale signed ordinary send. The payer can
   * replay that packet to consume the nonce before switching routes.
   */
  public expiredOrdinaryNonce(returnId: Uint8Array, payer: Uint8Array, archives: readonly EvmReader[],
    retryReceiptLimit = false): Promise<bigint | undefined> {
    return this.locked(`return/${toHex(returnId)}`, async () => {
      const rec = await this.returnRecord(returnId);
      const last = rec.sends.at(-1);
      if (!last || !eq(decodeSignedTx(unhex(last.raw)).from, payer)) return;
      let nonce: bigint | undefined;
      const result = await this.reconcileRecord(rec, archives, { readOnly: true, retryReceiptLimit }, (request) => { nonce = request.nonce; });
      if (result.state === 'not-paid' && nonce !== undefined && await this.evm.nonce(payer) === nonce) return nonce;
    });
  }

  /** A final read-only check before signing a new settlement. */
  public checkSettlement(returnId: Uint8Array, archives: readonly EvmReader[], recovery?: Uint8Array, observed?: Uint8Array, replacing: readonly Uint8Array[] = []): Promise<ReconcileResult> {
    returnId = Uint8Array.from(returnId);
    return this.locked(`return/${toHex(returnId)}`, async () => {
      const rec = await this.returnRecord(returnId);
      if (rec.status === 'paid') return { state: 'paid', txHash: unhex(rec.paid!.txHash), blockNumber: undec(rec.paid!.blockNumber) };
      if (!rec.eta) return { state: 'not-paid' };
      return (await this.settlementGate(rec, archives, recovery, observed, replacing)) ?? { state: 'not-paid' };
    });
  }

  private async settlementGate(rec: ReturnRecord, archives: readonly EvmReader[], recovery?: Uint8Array,
    observed?: Uint8Array, replacing: readonly Uint8Array[] = []): Promise<ReconcileResult | undefined> {
    const pending = await this.pendingSettlements(rec, archives, recovery);
    const settlements = [...pending.values()].filter((hash) => !observed || !eq(hash, observed));
    if (observed) settlements.unshift(observed);
    const proof = await this.findPaid(rec, archives, true, { settlements: [...settlements, ...replacing] });
    if (proof) return proof;
    for (const hash of settlements) {
      if (pending.has(hex(hash)) && !replacing.some((prior) => eq(prior, hash)) && !(await this.exactFailure(hash, archives)).failed) {
        return { state: 'pending', txHash: hash };
      }
    }
  }

  private async pendingSettlements(rec: ReturnRecord, archives: readonly EvmReader[], recovery?: Uint8Array): Promise<Map<string, Uint8Array>> {
    const pending = new Map<string, Uint8Array>();
    const eta = unhex(rec.eta!);
    const failed = new Set(rec.sends.filter((s) => s.failed).map((s) => s.hash));
    for (const reader of archives) {
      let calls;
      try {
        calls = await reader.pendingCalls(this.cfg.vault);
      } catch {
        continue; // Pending-block transactions are optional gateway data.
      }
      for (const { hash, calldata } of calls) {
        if (failed.has(hex(hash))) continue;
        let matches = eq(calldata.subarray(0, 4), SELECTOR.redeem) && eq(calldata.subarray(36, 68), eta);
        if (!matches && recovery) {
          try {
            const claimed = await this.retryingTrust((trust) => recoveredSettlementEta(this.cfg, this.domain, trust, recovery, calldata));
            matches = claimed !== undefined && eq(claimed, eta);
          } catch {
            // A malformed or unverified pending call supplies no evidence.
          }
        }
        if (matches) pending.set(hex(hash), hash);
      }
    }
    return pending;
  }

  private async reconcileInner(returnId: Uint8Array, archives: readonly EvmReader[] = [this.evm], evidence?: ReturnEvidence): Promise<ReconcileResult> {
    return this.reconcileRecord(await this.returnRecord(returnId), archives, evidence);
  }

  private async reconcileRecord(rec: ReturnRecord, archives: readonly EvmReader[], evidence?: ReturnEvidence, onExpired?: (tx: TxRequest, underpriced: boolean) => void): Promise<ReconcileResult> {
    if (rec.status === 'paid') return { state: 'paid', txHash: unhex(rec.paid!.txHash), blockNumber: undec(rec.paid!.blockNumber) };
    if (rec.status === 'burn-requested') {
      const eta = hex(await this.validatePendingReturn(rec));
      return (await this.findPaid({ ...rec, eta }, archives, true, evidence)) ?? { state: 'not-paid' };
    }
    if (rec.eta === undefined) return { state: 'not-paid' };
    const paid = await this.findPaid(rec, archives, true, evidence);
    return paid ?? this.reconcileSend(rec, archives, evidence?.readOnly !== true, onExpired, Boolean(evidence?.retryReceiptLimit), evidence);
  }

  private async findPaid(rec: ReturnRecord, archives: readonly EvmReader[], persist = true, evidence?: ReturnEvidence): Promise<ReconcileResult | undefined> {
    const eta = unhex(rec.eta!);
    if (evidence?.paid?.receipt) {
      const verified = await this.recordPaid(rec, unhex(evidence.paid.txHash), unhex(evidence.paid.receipt), persist);
      if (!verified) refuse('BadInput', 'portable payment does not prove Paid for the signed redemption');
      return verified;
    }
    let available = false;
    let unavailable: unknown;
    const candidates = new Map<string, Uint8Array>();
    // pruned: a reader answered in this call that it no longer holds part of the proof (missing names it)
    // block: the latest block the claim was seen in (receipt or log); gone: a peer claim no reader holds on its canonical chain any more
    const hinted = new Map<string, { tx: Uint8Array; pruned: boolean; missing?: string; block?: bigint; gone?: boolean }>();
    const addHint = (tx: Uint8Array, pruned = false, missing?: string, block?: bigint) => {
      const key = hex(tx);
      const prior = hinted.get(key);
      const seen = prior?.block === undefined || (block !== undefined && block > prior.block) ? block : prior.block;
      hinted.set(key, { tx, pruned: pruned || prior?.pruned === true, missing: prior?.missing ?? missing, block: seen ?? prior?.block });
    };
    if (rec.paidProof) {
      const tx = unhex(rec.paidProof.txHash);
      candidates.set(rec.paidProof.txHash, tx);
      addHint(tx, false, undefined, rec.paidProof.block === undefined ? undefined : undec(rec.paidProof.block));
    }
    for (const tx of evidence?.settlements ?? []) candidates.set(hex(tx), tx);
    for (const send of rec.sends) {
      const { hash } = decodeSignedTx(unhex(send.raw));
      candidates.set(hex(hash), hash);
    }
    const searched = new Set<string>();
    const verify = async () => {
      for (const [hash, tx] of candidates) {
        if (searched.has(hash)) continue;
        searched.add(hash);
        for (const reader of archives) {
          const result = await this.verifiedPaid(rec, tx, reader, persist, archives);
          if (result?.state === 'paid') return result;
          if (result?.state === 'pending') addHint(tx);
          if (result?.state === 'needs-archive') addHint(tx, true, result.missing);
        }
      }
    };
    const localPaid = await verify();
    if (localPaid) return localPaid;

    for (const reader of archives) {
      try {
        const logs = await reader.paid(this.cfg.vault, eta, undec(rec.fromBlock));
        for (const l of logs) {
          const p = decodePaid(l);
          if (p === null || !eq(l.address, this.cfg.vault) || !eq(p.eta, eta) ||
            !eq(p.recipient, unhex(rec.recipient)) || p.amount !== undec(rec.amount) || l.blockNumber < undec(rec.fromBlock)) continue;
          addHint(l.transactionHash, false, undefined, l.blockNumber);
          candidates.set(hex(l.transactionHash), l.transactionHash);
        }
        available = true;
      } catch (e) {
        unavailable = e;
      }
    }
    const discoveredPaid = await verify();
    if (discoveredPaid) return discoveredPaid;

    if (hinted.size && evidence?.pending) {
      for (const [hash, tx] of await this.pendingSettlements(rec, archives, evidence.pending.recovery)) candidates.set(hash, tx);
      const pendingPaid = await verify();
      if (pendingPaid) return pendingPaid;
    }

    // Indexed or remembered claims trigger proof reads. A certified failure retires only that exact claim.
    let changed = false;
    const heads = new Map<EvmReader, bigint>();
    let peerSeen = false;
    // The lowest head any reader reports: peerClaimSince only ever moves down to it, so one spurious high head cannot push the horizon away
    const lowestHead = async () => {
      let low: bigint | undefined;
      for (const reader of archives) {
        let h = heads.get(reader);
        if (h === undefined) heads.set(reader, h = await reader.saneHead());
        if (low === undefined || h < low) low = h;
      }
      return low!;
    };
    if (rec.peerClaimSince !== undefined && hinted.size) {
      const low = await lowestHead();
      if (low < undec(rec.peerClaimSince)) {
        rec.peerClaimSince = dec(low);
        changed = true;
      }
    }
    const own = new Map((evidence?.own ?? []).map((raw) => { const signed = decodeSignedTx(raw); return [hex(signed.hash), signed] as const; }));
    for (const [hash, hint] of hinted) {
      const { tx } = hint;
      const send = rec.sends.find((s) => hex(decodeSignedTx(unhex(s.raw)).hash) === hash);
      const outcome = send?.failed ? undefined : await this.exactFailure(tx, archives);
      const failure = send?.failed ?? outcome?.failed;
      if (!failure) {
        for (const at of outcome?.at ?? []) if (hint.block === undefined || at.number > hint.block) hint.block = at.number;
        const mine = send ? decodeSignedTx(unhex(send.raw)) : own.get(hash);
        if (!mine && outcome) {
          peerSeen = true;
          // Another party's claim that no reader holds on its canonical chain VANISHED_CLAIM_HORIZON blocks after this return first saw
          // such a claim is dropped: a provider that invents Paid can delay the redemption, never stop it. The vault's AlreadyPaid refuses
          // a second payout of eta, so if the claim was real after all, this wallet's own payout is refused, never paid twice.
          if (await this.peerClaimExpired(outcome.at, optional(rec.peerClaimSince), archives, heads)) {
            if (rec.paidProof?.txHash === hash) delete rec.paidProof;
            changed = true;
            hinted.delete(hash);
            continue;
          }
        }
        if (!outcome || !await this.claimGone(outcome.at, hint.block ?? (mine ? optional(rec.firstSendBlock) : undefined), archives, heads)) continue;
        if (!mine) {
          hint.gone = true; // another party's payment: report it, sign nothing
          continue;
        }
        // this wallet's own send or packet is gone from the chain: forget the observation; reconcileSend (or the continuation route's
        // pending packet) offers the identical bytes again
        const signed = mine;
        if (await this.evm.nonce(signed.from, 'latest') > signed.request.nonce) continue; // its nonce is used: not gone, wait
        if (rec.paidProof?.txHash === hash) delete rec.paidProof;
        changed = true;
        hinted.delete(hash);
        continue;
      }
      if (send && !send.failed) {
        if (send.hash !== hash) refuse('BadInput', 'ordinary send hash does not match its signed transaction');
        send.failed = failure;
        delete send.failureProofReads;
        changed = true;
      }
      if (rec.paidProof?.txHash === hash) {
        delete rec.paidProof;
        changed = true;
      }
      hinted.delete(hash);
    }
    // The horizon runs from the first unproven peer claim this return saw (any hash: a provider rotating invented claims gains nothing)
    // (kept once set, never raised: a later claim no reader holds canonically gets no fresh delay; a real one is canonical and is never
    // dropped; a lower head reported later lowers it, so a lying high head delays at most until an honest reader is consulted)
    if (peerSeen && rec.peerClaimSince === undefined) {
      rec.peerClaimSince = dec(await lowestHead());
      changed = true;
    }
    const live = [...hinted.values()].filter(({ gone }) => !gone);
    const next = live.find(({ pruned }) => pruned) ?? live[0] ?? [...hinted.values()][0];
    if (next) {
      const txHash = hex(next.tx);
      // A marker of the claim under proof (a resend waits for it), not a budget: only this read's pruned answer means needs-archive.
      const reads = Math.min(FAILURE_PROOF_READS, (rec.paidProof?.txHash === txHash ? rec.paidProof.reads : 0) + 1);
      const block = next.block === undefined ? undefined : dec(next.block);
      if (rec.paidProof?.txHash !== txHash || rec.paidProof.reads !== reads || rec.paidProof.block !== block) {
        rec.paidProof = { txHash, reads, ...(block === undefined ? {} : { block }) };
        changed = true;
      }
      if (changed && persist) await this.journal.putReturn(rec);
      if (next.gone) return { state: 'vanished', txHash: next.tx };
      return next.pruned ? { state: 'needs-archive', txHash: next.tx, missing: next.missing } : { state: 'pending', txHash: next.tx };
    }
    if (changed && persist) await this.journal.putReturn(rec);
    if (!available && unavailable) throw unavailable;
  }

  /** Reconcile the exact send before signing again, including replay of an expired call at its unused nonce. */
  private async reconcileSend(rec: ReturnRecord, archives: readonly EvmReader[], resubmit: boolean, onExpired?: (tx: TxRequest, underpriced: boolean) => void,
    retryReceiptLimit = false, authorization?: ReturnEvidence): Promise<ReconcileResult> {
    const send = rec.sends.at(-1);
    if (!send) return { state: 'not-paid' };
    const raw = unhex(send.raw);
    const { hash: txHash, from, request } = decodeSignedTx(raw);
    if (hex(txHash) !== send.hash || request.nonce !== undec(send.nonce)) refuse('BadInput', 'ordinary send hash does not match its signed transaction');
    // A certified failure of any replacement at this nonce rules out all the others.
    const sameNonce = rec.sends.filter((prior) => prior.nonce === send.nonce).reverse();
    let evidence: { seen: boolean; pruned: boolean; attempted: boolean; missing?: string; at: SeenReceipt[] } | undefined;
    for (const prior of sameNonce) {
      const signed = decodeSignedTx(unhex(prior.raw));
      if (!eq(signed.from, from) || signed.request.nonce !== request.nonce || hex(signed.hash) !== prior.hash) {
        refuse('BadInput', 'ordinary replacement disagrees with its signed transaction');
      }
      if (prior.failed) {
        if (prior.failed.txHash !== prior.hash || unhex(prior.failed.blockHash).length !== 32) refuse('BadInput', 'certified failure disagrees with its signed transaction');
        return { state: 'not-paid' };
      }
      const outcome = await this.exactFailure(signed.hash, archives);
      if (outcome.failed) {
        prior.failed = outcome.failed;
        delete send.failureProofReads;
        await this.journal.putReturn(rec);
        return { state: 'not-paid' };
      }
      evidence = {
        seen: Boolean(evidence?.seen || outcome.seen),
        pruned: Boolean(evidence?.pruned || outcome.pruned),
        attempted: Boolean(evidence?.attempted || outcome.attempted),
        missing: evidence?.missing ?? outcome.missing,
        at: [...(evidence?.at ?? []), ...outcome.at],
      };
    }
    let { seen, pruned, attempted } = evidence!;
    const { missing, at } = evidence!;
    // A receipt seen before and gone from the chain (rolled back, or only in a block that is not canonical; its nonce unused): the send
    // is alive again, and the same bytes are offered again
    if (seen || send.failureProofReads !== undefined) {
      const ref = send.failureBlock !== undefined ? undec(send.failureBlock) : optional(rec.firstSendBlock);
      if (await this.claimGone(at, ref, archives, new Map()) && await this.evm.nonce(from, 'latest') <= request.nonce) {
        if (send.failureProofReads !== undefined || send.failureBlock !== undefined) {
          delete send.failureProofReads;
          delete send.failureBlock;
          await this.journal.putReturn(rec);
        }
        seen = pruned = attempted = false;
      }
    }
    const failedAt = at.reduce<bigint | undefined>((m, r) => (m === undefined || r.number > m ? r.number : m), undefined);
    if (attempted || send.failureProofReads !== undefined) {
      // A marker that a failed receipt was seen (no blind resend), not a budget: a failure not certified yet stays pending.
      const reads = Math.min((send.failureProofReads ?? 0) + 1, FAILURE_PROOF_READS);
      const block = attempted && failedAt !== undefined ? dec(failedAt) : send.failureBlock;
      if (reads !== send.failureProofReads || block !== send.failureBlock) {
        send.failureProofReads = reads;
        if (block !== undefined) send.failureBlock = block;
        await this.journal.putReturn(rec);
      }
    }
    if (pruned) return { state: 'needs-archive', txHash, missing };
    if (!seen && (resubmit || onExpired) && send.failureProofReads === undefined) {
      // the same durable bridge-receipt guard as a fresh payout before the signed bytes go out again: a recorded refusal of these
      // exact inputs is repeated locally, the exact latest-state simulation of the signed type and fees runs and records, and so
      // does the finalized check below (bft-core#1355)
      // A decoded vault revert at the latest state is left to the finalized check below, which classifies an expired history.
      // The read-only handoff check (onExpired, expiredOrdinaryNonce) honours a recorded refusal too: no repeated finalized call.
      this.knownReceiptRefusal(rec, from, request, retryReceiptLimit);
      if (resubmit) {
        try { await this.preflightReceiptLimit(rec, from, request, retryReceiptLimit); }
        catch (error) { if (!(error instanceof Nb2Error)) throw error; }
      }
      let stale = false;
      try { await this.checkOrdinaryImport(rec, raw); }
      catch (error) {
        if (!(error instanceof Nb2Error) || error.rule !== 'StaleEndpoint') throw error;
        stale = true;
        if (await this.evm.nonce(from, 'latest') !== request.nonce) return { state: 'pending', txHash };
        if (!resubmit && onExpired) {
          onExpired(request, false);
          return { state: 'not-paid' };
        }
      }
      if (!stale) await this.clearReceiptLimit(rec);
      if (resubmit) {
        const renewal = authorization?.b1Renewal;
        if (!renewal && send.renewals?.length) fail('CapacityPreflight', 'this saved payout requires renewed B1 payer authorization');
        for (const candidate of sameNonce) requireFeeOnlyReplacement(request, decodeSignedTx(unhex(candidate.raw)).request);
        if (rec.recovery?.admission && (this.cfg.erc20 || rec.recovery.admission.baseFeeRule)) {
          await this.journal.qualifiedPayerBids(rec, this.cfg.chainId, from, request.nonce, sameNonce.map(({ hash }) => hash), !!this.cfg.erc20);
        }
        await this.checkB1PayoutWindow(rec, true, renewal);
        const caps = authorization?.b1PayerLimits;
        const schedule = await this.b1PayoutSchedule(rec, from, request.nonce, renewal, caps);
        if (renewal) {
          const id = await this.checkOrdinaryRenewalBudget(rec, from, request, raw.length, renewal, caps, schedule);
          await this.checkB1RenewalNonces(from, request.nonce, sameNonce.map((candidate) => ({ to: request.to, hash: unhex(candidate.hash) })));
          if (!send.renewals?.includes(id)) {
            (send.renewals ??= []).push(id);
            await this.journal.putReturn(rec);
          }
        }
        await this.checkErc20FeeWindow(rec, false, request, renewal, authorization?.b1PayerLimits);
        if (this.cfg.erc20) await this.journal.preparePayerBroadcast(rec, this.cfg.chainId, raw);
        if (rec.recovery?.admission) await this.checkB1PayoutWindow(rec, true, renewal, schedule, { request, caps });
        try { await this.evm.sendRaw(raw); }
        catch (error) {
          if (error instanceof RpcError && error.rateLimited) return { state: 'pending', txHash };
          if (!stale && onExpired && error instanceof RpcError && /replacement transaction underpriced/i.test(error.message) &&
              await this.evm.nonce(from, 'latest') === request.nonce) {
            onExpired(request, true);
            return { state: 'not-paid' };
          }
          if (!(error instanceof AmbiguousBroadcast)) throw error;
        }
      }
    }
    return { state: 'pending', txHash };
  }

  private async checkOrdinaryRenewalBudget(record: ReturnRecord, payer: Uint8Array, request: TxRequest, signedBytes: number,
    renewal: B1PayerRenewal, caps: RedeemOptions['erc20Policy'], schedule?: B1PayoutSchedule): Promise<string> {
    if (renewal.drain) fail('CapacityPreflight', 'drain authorization cannot pay an ordinary settlement');
    if (renewal.checkpointNonce !== undefined) fail('CapacityPreflight', 'checkpoint authorization cannot pay an ordinary settlement');
    checkB1RenewedPayout(request, signedBytes, caps);
    const ids = b1PayerRenewalIds(renewal, caps);
    const cumulative = record.recovery?.admission?.baseFeeRule === 'd2-deployment-bound';
    const prior = cumulative ? await this.journal.holderFeeMaxima(record, request.chainId, payer, !!this.cfg.erc20) : new Map<bigint, bigint>();
    const cost = request.gas * request.maxFeePerGas;
    if (cost > (prior.get(request.nonce) ?? 0n)) prior.set(request.nonce, cost);
    for (const send of cumulative ? [] : record.sends) {
      const nonce = undec(send.nonce);
      if (nonce !== request.nonce && !ids.some((id) => send.renewals?.includes(id))) continue;
      const { from, request: tx } = decodeSignedTx(unhex(send.raw));
      if (!eq(from, payer) || tx.chainId !== request.chainId || tx.nonce !== nonce) continue;
      const fee = tx.gas * tx.maxFeePerGas;
      if (fee > (prior.get(nonce) ?? 0n)) prior.set(nonce, fee);
    }
    if (schedule) {
      const plan = record.recovery!;
      const allowance = undec(plan.ordinary?.gas ?? '0') * b1PayoutBid(plan, renewal, caps).caps.maxFeePerGas;
      const atNonce = prior.get(request.nonce)!;
      prior.set(request.nonce, schedule.fee + (atNonce > allowance ? atNonce - allowance : 0n));
    }
    if ((schedule && request.nonce + schedule.calls - 1n > caps.maxNonce) ||
        [...prior.values()].reduce((sum, fee) => sum + fee, 0n) > caps.feeBudget) {
      fail('CapacityPreflight', 'ordinary payout exceeds the remaining renewed B1 fee budget');
    }
    if (schedule) {
      const [finalized, balance] = await Promise.all([this.evm.nonce(payer, 'finalized'), this.evm.balance(payer, 'finalized')]);
      const outstanding = Array.from(prior).reduce((sum, [nonce, fee]) => nonce >= finalized ? sum + fee : sum, 0n);
      if (request.nonce < finalized || outstanding > balance) fail('CapacityPreflight', 'ordinary payout cannot fund the remaining B1 route');
    }
    return ids[0];
  }

  private async checkOrdinaryImport(rec: ReturnRecord, raw?: Uint8Array): Promise<void> {
    const part = decodeToken(unhex(rec.burned!));
    const tx = raw && decodeSignedTx(raw);
    await this.retryingTrust(async (trust) => {
      await verifyPart(this.cfg, this.domain, trust, part);
      const lineage = lineageOf(part);
      const receipt = decodeReceiptBacking(lineage[0].mint.justification!).proof.uc;
      let epoch = decodeUc(receipt).unicitySeal.epoch;
      for (const level of lineage) {
        for (const proof of [level.mintProof, ...level.proofs]) {
          const signer = decodeUc(proof.uc).unicitySeal.epoch;
          if (signer > epoch) epoch = signer;
        }
      }
      try {
        await this.evm.checkReturnImport(this.cfg, epoch, tx && { ...tx.request, from: tx.from });
      } catch (error) {
        // the finalized-head simulation of the signed transaction refused it: recorded as the pre-signing check does, so neither a
        // fresh attempt nor a resume repeats it unchanged
        if (tx && error instanceof WalletError && error.reason === 'ReceiptLimit') {
          const limit = receiptLimitOf(error.cause);
          rec.receiptLimit = { key: this.receiptLimitKey(tx.from, tx.request), length: limit?.length,
            limit: limit?.limit ?? MAX_BRIDGE_RECEIPT_BYTES, at: dec(this.now()) };
          await this.journal.putReturn(rec);
        }
        throw error;
      }
    });
  }

  private async exactFailure(txHash: Uint8Array, archives: readonly EvmReader[]) {
    let seen = false;
    let attempted = false;
    let pruned = false;
    let missing: string | undefined;
    const at: SeenReceipt[] = [];
    for (const reader of archives) {
      try {
        const receipt = await reader.receipt(txHash);
        if (!receipt) continue;
        seen = true;
        at.push({ reader, number: BigInt(receipt.blockNumber), hash: unhex(receipt.blockHash) });
        if (BigInt(receipt.status) !== 0n) continue;
        attempted = true;
        await this.retryingTrust((trust) => reader.verifyFailedReceipt(txHash, this.cfg, trust, receipt, archives));
        return { seen, attempted, pruned, missing, at, failed: { txHash: hex(txHash), blockHash: hex(unhex(receipt.blockHash)) } };
      } catch (e) {
        if (e instanceof WalletError && e.reason === 'TrustInput') throw e;
        if (e instanceof RpcError && e.retryable) throw e; // a transport failure is not an absence of evidence
        if (e instanceof ProofUnavailable && e.pruned || e instanceof Nb2Error && e.rule === 'EvidencePruned') {
          pruned = true;
          missing ??= missingOf(e);
        }
      }
    }
    return { seen, attempted, pruned, missing, at, failed: undefined };
  }

  /**
   * Whether another party's unproven claim has outlived the horizon: every reader's own head is VANISHED_CLAIM_HORIZON past `since` (when
   * this return first saw an unproven peer claim) and no reader serves its receipt in a block that is canonical on that reader. Block
   * numbers a provider attaches to the claim are not trusted here: an invented claim may name any block.
   */
  private async peerClaimExpired(at: readonly SeenReceipt[], since: bigint | undefined, archives: readonly EvmReader[], heads: Map<EvmReader, bigint>): Promise<boolean> {
    if (since === undefined) return false;
    for (const reader of archives) {
      let h = heads.get(reader);
      if (h === undefined) heads.set(reader, h = await reader.saneHead());
      if (h < since + VANISHED_CLAIM_HORIZON) return false;
    }
    for (const { reader, number, hash } of at) {
      const canonical = await reader.headerByNumber(number);
      if (canonical && eq(canonical.hash, hash)) return false;
    }
    return true;
  }

  /**
   * Whether a claim seen before is gone from the chain, by each reader's own head: every receipt still served is in a block that is not
   * canonical on that reader, and every reader's head is CERTIFICATION_DEPTH past it (`ref`, the block it was seen in, when no reader
   * serves a receipt any more). Near the head nothing is gone: a block not certified yet may still be replaced by its repeat.
   */
  private async claimGone(at: readonly SeenReceipt[], ref: bigint | undefined, archives: readonly EvmReader[], heads: Map<EvmReader, bigint>): Promise<boolean> {
    const head = async (reader: EvmReader) => {
      let h = heads.get(reader);
      if (h === undefined) heads.set(reader, h = await reader.saneHead());
      return h;
    };
    const seenAt = at.reduce<bigint | undefined>((m, r) => (m === undefined || r.number > m ? r.number : m), ref);
    if (seenAt === undefined) return false;
    for (const reader of archives) if (await head(reader) < seenAt + CERTIFICATION_DEPTH) return false;
    for (const { reader, number, hash } of at) {
      if (await head(reader) < number + CERTIFICATION_DEPTH) return false;
      const canonical = await reader.headerByNumber(number);
      if (!canonical || eq(canonical.hash, hash)) return false;
    }
    return true;
  }

  /**
   * Verify that transaction `tx` paid this return: its Paid log, from the vault, with topics [Paid, eta, recipient] and data the amount,
   * in a receipt verified under the block's certificate. Journals `paid` and returns it; 'pending' while the block is not certified yet;
   * null when the claim does not verify (it is ignored).
   */
  private async verifiedPaid(rec: ReturnRecord, tx: Uint8Array, reader = this.evm, persist = true, archives: readonly EvmReader[] = []): Promise<ReconcileResult | null> {
    const eta = unhex(rec.eta!);
    let receipt: Uint8Array;
    try {
      const recipientWord = concat(new Uint8Array(12), unhex(rec.recipient));
      const rp = await reader.receiptProof(tx, this.cfg.vault, TOPIC.Paid, false, {
        topics: [TOPIC.Paid, eta, recipientWord], data: u256(undec(rec.amount)),
      }, archives, (raw, encoded) => this.retryingTrust(async (trust) => {
        const uc = await verifyEvmUc(trust, encoded, this.cfg);
        bindHeader(raw, uc.inputRecord.blockHash, uc.inputRecord.nullableHash);
      }));
      receipt = rp.encoded;
    } catch (e) {
      if (e instanceof WalletError && e.reason === 'TrustInput') throw e;
      if (e instanceof RpcError && e.retryable) throw e;
      // not certified yet (no child, companion unknown) is pending; only a node's pruned answer is needs-archive
      if (e instanceof ProofUnavailable) return e.pruned ? { state: 'needs-archive', txHash: tx, missing: missingOf(e) } : { state: 'pending', txHash: tx };
      if (e instanceof WalletError && e.reason === 'CompanionUnknown') return { state: 'pending', txHash: tx };
      if (e instanceof Nb2Error && e.rule === 'EvidencePruned') return { state: 'needs-archive', txHash: tx, missing: missingOf(e) };
      return null; // unavailable from this reader, with no authenticated effect
    }
    try {
      return await this.recordPaid(rec, tx, receipt, persist);
    } catch (e) {
      // A lost compare-and-swap of the journal is never read as an unverified claim
      if (e instanceof WalletError && (e.reason === 'JournalConflict' || e.reason === 'JournalNotPersisted' || e.reason === 'TrustInput')) throw e;
      if (e instanceof Nb2Error || e instanceof WalletError) return null;
      throw e;
    }
  }

  private async recordPaid(rec: ReturnRecord, tx: Uint8Array, receipt: Uint8Array, persist: boolean): Promise<ReconcileResult | null> {
    if (tx.length !== 32) refuse('BadInput', 'payment transaction hint is not a hash');
    const proof = decodeDepositProof(receipt);
    const log = await this.retryingTrust((trust) => verifyReceiptLog(this.cfg, trust, proof));
    const recipient = concat(new Uint8Array(12), unhex(rec.recipient));
    if (log.topics.length !== 3 || !eq(log.topics[0], TOPIC.Paid) || !eq(log.topics[1], unhex(rec.eta!)) ||
      !eq(log.topics[2], recipient) || log.data.length !== 32 || beInt(log.data) !== undec(rec.amount) ||
      log.header.number < undec(rec.fromBlock)) return null;
    rec.paid = { txHash: hex(tx), blockNumber: dec(log.header.number), blockHash: hex(HE(proof.header)),
      receipt: hex(receipt), txIndex: dec(proof.txIndex), logIndex: dec(proof.logIndex) };
    rec.status = 'paid';
    delete rec.paidProof;
    if (persist) await this.journal.putReturn(rec);
    return { state: 'paid', txHash: tx, blockNumber: log.header.number };
  }

  // ==== status ==========================================================================================================

  /** Where every journaled deposit and return stands, in words. */
  public async status(): Promise<string[]> {
    const out: string[] = [];
    const say: Record<string, string> = {
      planned: 'planned: the secret is journaled; send the deposit', submitted: 'sent: waiting for the receipt (submitDeposit again reconciles)',
      deposited: 'deposited: waiting for the block certificate (collectDepositProof)', proven: 'proven: J is journaled; mint', minted: 'minted',
    };
    for (const d of await this.journal.deposits()) out.push(`deposit intent ${d.intent} of ${d.amount}: ${say[d.status]}`);
    const rsay: Record<string, string> = {
      planned: 'planned: preflight passed; burn', 'burn-requested': 'burn requested: call burn again to finish certification',
      burned: 'burned: build and submit the redeem', submitted: 'redeem sent: reconcile', paid: 'paid',
    };
    for (const r of await this.journal.returns()) out.push(`return ${r.returnId.slice(0, 18)} of ${r.amount} to ${r.recipient} (a = ${r.a}): ${rsay[r.status]}`);
    return out;
  }

  // ==== EVM plumbing ====================================================================================================

  private async signed(signer: EvmSigner, to: Uint8Array, data: Uint8Array, value: bigint, gas: bigint, admit?: (request: TxRequest) => Promise<void>, replace?: { nonce: bigint; pooled: boolean; candidates: readonly B1Bid[] },
    bid?: { first: B1Bid; caps: B1Bid; replacementLimit: number; nonce?: bigint; market?: boolean }): Promise<SignedTx> {
    const nonce = await this.evm.nonce(signer.address);
    if (!replace && bid?.nonce !== undefined && nonce !== bid.nonce) refuse('NotPending', 'payout nonce changed before pricing');
    const fees = await this.evm.fees();
    const fee = bid
      ? b1RecoveryBid(bid.first, bid.caps, bid.replacementLimit, fees, replace?.candidates, bid.market)
      : { maxPriorityFeePerGas: fees.priority, maxFeePerGas: 2n * fees.baseFee + fees.priority };
    const request = { chainId: this.cfg.chainId, nonce, ...fee,
      gas, to: Uint8Array.from(to), value, data: Uint8Array.from(data) };
    if (replace) {
      if (await this.evm.nonce(signer.address, 'latest') !== replace.nonce) refuse('NotPending', 'payout nonce changed during replacement');
      request.nonce = replace.nonce;
      if (!bid && (replace.pooled || nonce > replace.nonce)) {
        for (const prior of replace.candidates) {
          const fee = replacementBid(prior.maxFeePerGas);
          const priority = replacementBid(prior.maxPriorityFeePerGas);
          if (fee > request.maxFeePerGas) request.maxFeePerGas = fee;
          if (priority > request.maxPriorityFeePerGas) request.maxPriorityFeePerGas = priority;
        }
      }
    }
    await admit?.(request);
    return signTx(signer, request);
  }

  private sendRecord(tx: SignedTx): SendRecord {
    return { hash: hex(tx.hash), raw: hex(tx.raw), nonce: dec(tx.request.nonce), gas: dec(tx.request.gas), at: dec(this.now()) };
  }

  /** Broadcast and poll the receipt of the locally computed hash; null when none arrived in time (the send stays journaled). */
  private async broadcastAndWait(tx: SignedTx): Promise<ReceiptJson | null> {
    try {
      await this.evm.sendRaw(tx.raw);
    } catch (e) {
      if (e instanceof RpcError && e.rateLimited) return null;
      if (!(e instanceof AmbiguousBroadcast)) throw e;
    }
    const deadline = this.now() + (this.opts.receiptTimeoutMs ?? 60_000);
    for (;;) {
      const r = await this.evm.receipt(tx.hash);
      if (r !== null) return r;
      if (this.now() >= deadline) return null;
      await this.sleep(this.opts.pollMs ?? 1_000);
    }
  }

  /**
   * The outcome of a record's earlier sends: a success receipt (the answer), 'pending', or null (none is alive: a new send is safe).
   * The order defends against a send mined between reads and against load-balanced backends at different heights: the account's MINED
   * nonce is read first, then every send's receipt; a success receipt is the answer whenever it is seen. A send whose nonce is used
   * without a success receipt is dead only after the head has advanced `deadAfterBlocks` since that was first seen (journaled in
   * `nonceUsedAt`), the block at `nonceUsedAt` has a certificate (a found companion), and every receipt is read again; until then it
   * is pending. A send still in a pool is broadcast again (same bytes).
   */
  private async landedSend(sends: SendRecord[], save: () => Promise<void>): Promise<ReceiptJson | 'pending' | null> {
    if (sends.length === 0) return null;
    const last = sends[sends.length - 1];
    const from = decodeSignedTx(unhex(last.raw)).from;
    const mined = await this.evm.nonce(from, 'latest');
    for (const s of sends) {
      const r = await this.evm.receipt(unhex(s.hash));
      if (r !== null && BigInt(r.status) === 1n) return r;
    }
    if (mined <= undec(last.nonce)) {
      // the nonce is unused by any mined transaction: the send is alive, in a pool or lost; offer the same bytes again
      try {
        await this.evm.sendRaw(unhex(last.raw));
      } catch (e) {
        if (!(e instanceof AmbiguousBroadcast || e instanceof RpcError && e.rateLimited)) throw e;
      }
      return 'pending';
    }
    // a mined transaction used the nonce, and no success receipt is visible: wait for depth before calling it dead
    const head = await this.evm.saneHead();
    if (last.nonceUsedAt === undefined) {
      last.nonceUsedAt = dec(head);
      await save();
      return 'pending';
    }
    if (head < undec(last.nonceUsedAt) + (this.opts.deadAfterBlocks ?? 6n)) return 'pending';
    // and the block at which the nonce was seen used is certified (a found companion, section 12.7): depth alone is not finality
    const at = await this.evm.headerByNumber(undec(last.nonceUsedAt));
    if (at === null) return 'pending';
    try {
      await this.evm.certificateOf(at.header, at.hash);
    } catch (e) {
      if (e instanceof WalletError || e instanceof Nb2Error) return 'pending';
      throw e;
    }
    for (const s of sends) {
      const r = await this.evm.receipt(unhex(s.hash));
      if (r !== null && BigInt(r.status) === 1n) return r;
    }
    return null;
  }
}

export { lineageOf };

/**
 * An upper bound of the encoded [burn transfer, inclusion proof] pair with return data of `rLen` bytes: the transfer, the
 * certification data, the reference time, an RSMT path of at most 256 siblings and an aggregator UC at its decoder bound.
 */
export const burnPairBound = (rLen: number): number => {
  const transfer = 3 + 1 + 45 + 34 + 3 + rLen + 9;
  const cd = 3 + 1 + 45 + 34 + 34 + 9 + 67;
  return 4 + 1 + transfer + 3 + 1 + cd + 9 + 3 + 32 + 32 * 256 + (24 << 10);
};

/** Everything of the redeem transaction besides the evidence and the gap proofs: ABI heads and padding, the start head, the envelope. */
export const otherBytes = (evidence: number): number => {
  const calldata = redeemCalldataLength(evidence, 32) + 31; // the start head, and the history's padding at most 31 bytes
  return calldata - evidence + redeemTxFraming(calldata);
};

export { encodeToken, log2, gapProofLen, decodeDepositProof };
