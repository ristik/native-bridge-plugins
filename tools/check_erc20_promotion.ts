/** Check an ERC20 candidate's offline admission quotes. This command never publishes or enables funding. */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { eq } from '../packages/native-bridge-plugin/src/bytes.js';
import { addressWord } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import {
  B1_RECEIPT_BYTES, b1CalibrationDigest, b1IngressLimits, b1PayoutBid, boundedInt, checkB1Lineage, checkGenerationProfile,
  decodeB1Held, forwardReserve, requireB1Envelope, wholePathPrice,
} from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { burnPairBound } from '../packages/native-bridge-plugin/src/nb2/bridge.js';
import { decodeConfig, domainOf, MAX_SEGMENT, PRODUCTION_PARAMS } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { erc20Create2 } from '../packages/native-bridge-plugin/src/nb2/erc20.js';
import { fail } from '../packages/native-bridge-plugin/src/nb2/errors.js';
import { ISSUER_PLANNER, LEGACY_ISSUER_PLANNER, RECEIPT_RULE_V2 } from '../packages/native-bridge-plugin/src/nb2/issuer.js';
import {
  checkRecoveryCalibration, quoteB1Recovery, quoteOrdinaryExecution, quoteRecovery, validRecoveryLimits,
  type RecoveryLimits,
} from '../packages/native-bridge-plugin/src/nb2/recovery-cost.js';
import { lineageOf } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { TrustInput } from '../packages/native-bridge-plugin/src/nb2/trust.js';
import { encodeReturnData, verifyHeld } from '../packages/native-bridge-plugin/src/nb2/verify.js';
import { hx, pinsOf, testValueFlags, unhex, type Wallet } from '../wallet/core.js';
import { readIssuerPolicy, type IssuerProfilePin } from '../wallet/issuer.js';
import { readOrdinaryRanges, readPayerPolicy, readRecoveryRelease, type PayerPolicy } from '../wallet/recovery.js';

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const digest = (value: unknown) => typeof value === 'string' && /^0x[0-9a-f]{64}$/.test(value) && !/^0x0+$/.test(value);
const observation = (value: unknown, label: string): bigint => {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(value)) {
    return fail('CapacityPreflight', `invalid offline ${label}`);
  }
  return BigInt(value);
};

export interface PromotionProbe {
  generationProfile: string;
  trustBundle: string;
  signedStart: string;
  certifiedSegment: string;
  nonce: string;
  freeBalance: string;
  baseFee: string;
  priority: string;
  returns: { held: string; recipient: string }[];
}

/** Run the same quotes as planReturn against the supplied, verified held cases and declared signing conditions. */
export async function checkErc20PromotionCandidate(raw: Uint8Array, expectedSha256: string, probe: PromotionProbe, payer: PayerPolicy,
  issuerProfile?: IssuerProfilePin) {
  const manifestSha256 = sha256(raw);
  if (!/^[0-9a-f]{64}$/.test(expectedSha256) || expectedSha256 !== manifestSha256) {
    fail('CapacityPreflight', 'offline candidate manifest digest does not match the configured pin');
  }
  const release = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) as Wallet['release'];
  if (!testValueFlags(release) || release.pins?.build !== 'production' || release.pins.stateReadOnly !== false ||
      (release.pins.maxEncodedTxBytes !== 131_072 && release.pins.maxEncodedTxBytes !== 524_288)) {
    fail('CapacityPreflight', 'offline candidate requires production pins and disabled funding');
  }
  const generationProfile = unhex(probe.generationProfile);
  const pins = pinsOf(release, generationProfile, manifestSha256, expectedSha256);
  const envelope = pins.b1Admission?.envelope;
  const bounds = requireB1Envelope(envelope);
  const { binding } = envelope!;
  checkGenerationProfile(binding, generationProfile);
  const erc20Pins = pins.erc20;
  if (bounds.assetClass !== 'erc20-exact' || !erc20Pins || bounds.reserveSegments < 64) {
    fail('CapacityPreflight', 'offline candidate requires ERC20 admission and a reserve of at least 64 seals');
  }
  const { ingress } = binding;
  if (!ingress || !boundedInt(ingress.gas, 21_001, 24_000_000) || !boundedInt(ingress.calldataBytes, 68, 393_216) ||
      !boundedInt(ingress.signedBytes, 69, 524_288) || !boundedInt(ingress.peerSignedBytes, ingress.signedBytes, 524_288) ||
      !boundedInt(ingress.frameBytes, ingress.peerSignedBytes, 1_048_576)) {
    fail('CapacityPreflight', 'invalid offline candidate ingress limits');
  }
  const cfg = decodeConfig(pins.gamma, PRODUCTION_PARAMS);
  const domain = domainOf(pins.gamma);
  const { deployment, calibration } = readRecoveryRelease(release, pins.vaultRuntimeCodeHash, domain);
  const ordinaryRanges = readOrdinaryRanges(release) ?? [];
  const bindingDigest = b1CalibrationDigest(binding);
  const erc20 = cfg.erc20;
  if (!erc20 || binding.token !== hx(erc20.token) || !digest(binding.tokenRuntime) ||
      binding.genesis !== hx(cfg.executionGenesis) || binding.gammaSha256 !== '0x' + sha256(pins.gamma) ||
      binding.profileSha256 !== hx(cfg.semanticProfileHash) || binding.verifierRuntime !== hx(cfg.verifierCodeHash) ||
      binding.vaultRuntime !== hx(pins.vaultRuntimeCodeHash) || binding.recoveryRuntime !== hx(deployment.runtimeHash) ||
      binding.recoveryPins !== hx(deployment.pins) ||
      !eq(cfg.vault, erc20Create2(erc20Pins.factory, addressWord(erc20.token), erc20Pins.vaultInitcodeHash)) ||
      !eq(deployment.recovery, erc20Create2(erc20Pins.factory, HE(addressWord(erc20.token)), erc20Pins.recoveryInitcodeHash)) ||
      binding.receiptCodec !== 'cancun-protected-4083' || binding.authorityCodec !== 'b1-16-128-65-256-32' ||
      !digest(binding.receiptRule) || !digest(binding.emitterDigest) || !/^[0-9a-f]{40}$/.test(binding.walletRevision) ||
      binding.calibrationSha256 !== b1CalibrationDigest({ ranges: calibration.ranges, ordinaryRanges })) {
    fail('CapacityPreflight', 'offline calibration differs from the pinned ERC20 deployment or admission');
  }
  checkRecoveryCalibration(cfg, deployment, calibration, cfg.chainId);
  let issuerBatches = false;
  if (release.issuerBinding !== undefined) {
    if (!issuerProfile || issuerProfile.sha256 !== release.issuerProfileSha256 ||
        release.issuerBinding !== bindingDigest || binding.receiptRule !== RECEIPT_RULE_V2 ||
        ![ISSUER_PLANNER, LEGACY_ISSUER_PLANNER].includes(binding.walletRevision)) {
      fail('CapacityPreflight', 'offline issuer quote requires the pinned wallet issuer profile');
    }
    const policy = readIssuerPolicy(issuerProfile);
    const { network } = policy;
    const matchesRows = Object.values(policy.measurements).some(measurement => measurement &&
      b1CalibrationDigest(measurement.bounds) === binding.admissionBoundsSha256 &&
      b1CalibrationDigest({ ranges: measurement.ranges, ordinaryRanges: [] }) === binding.calibrationSha256 &&
      b1CalibrationDigest(measurement.payoutLogs) === b1CalibrationDigest(erc20Pins.payoutLogs));
    if (!matchesRows || policy.planner !== binding.walletRevision || policy.emitterDigest !== binding.emitterDigest ||
        policy.sealSpacingBlocks !== binding.sealSpacingBlocks || b1CalibrationDigest(policy.ingress) !== b1CalibrationDigest(ingress) ||
        !eq(policy.generationProfile, generationProfile) || network.chainId !== cfg.chainId ||
        !eq(network.executionGenesis, cfg.executionGenesis) || !eq(network.rootGenesis, cfg.rootGenesis) ||
        !eq(network.semanticProfileHash, cfg.semanticProfileHash) ||
        !eq(network.factory, erc20Pins.factory) || !eq(network.factoryRuntimeHash, erc20Pins.factoryRuntimeHash) ||
        !eq(network.vaultInitcodeHash, erc20Pins.vaultInitcodeHash) || !eq(network.recoveryInitcodeHash, erc20Pins.recoveryInitcodeHash)) {
      fail('CapacityPreflight', 'offline issuer quote differs from the pinned network or template rows');
    }
    issuerBatches = policy.planner === ISSUER_PLANNER;
  }

  const signedStart = observation(probe.signedStart, 'signed start');
  const certifiedSegment = observation(probe.certifiedSegment, 'certified segment');
  const nonce = observation(probe.nonce, 'payer nonce');
  const freeBalance = observation(probe.freeBalance, 'free payer balance');
  const market = { baseFee: observation(probe.baseFee, 'base fee'), priority: observation(probe.priority, 'priority fee') };
  if (certifiedSegment < signedStart || certifiedSegment > MAX_SEGMENT || (signedStart === 0n && certifiedSegment !== 0n)) {
    fail('CapacityPreflight', 'invalid offline certified backlog');
  }
  const deploymentLimits = b1IngressLimits(ingress, pins);
  const nonceCap = (1n << 64n) - 2n;
  const limits: RecoveryLimits = { ...payer, chainId: cfg.chainId, worstCaseEnvelope: true, balance: freeBalance,
    gas: payer.gas < deploymentLimits.gas ? payer.gas : deploymentLimits.gas,
    maxNonce: payer.maxNonce < nonceCap ? payer.maxNonce : nonceCap,
    calldataBytes: Math.min(payer.calldataBytes, deploymentLimits.calldataBytes),
    signedBytes: Math.min(payer.signedBytes, deploymentLimits.signedBytes) };
  if (!validRecoveryLimits({ ...payer, chainId: cfg.chainId, balance: freeBalance }) || payer.renewal) {
    fail('CapacityPreflight', 'invalid offline payer limits');
  }
  b1PayoutBid(limits, 0, market);
  for (const row of calibration.ranges) {
    if (!boundedInt(row.minReceiptBytes, 0, row.max.receiptBytes) || !boundedInt(row.max.receiptBytes, 0, B1_RECEIPT_BYTES) ||
        !boundedInt(row.maxSignedBytes, 69, ingress.signedBytes) || typeof row.maxGas !== 'bigint' ||
        row.maxGas < 21_001n || row.maxGas > BigInt(ingress.gas) ||
        (row.max.entry === 'run' && !quoteRecovery(row.max, { ...calibration, ranges: [row] }, limits))) {
      fail('CapacityPreflight', 'unquotable offline calibration row');
    }
  }
  if (!Array.isArray(probe.returns) || probe.returns.length === 0) fail('CapacityPreflight', 'offline held cases are required');
  const trust = await TrustInput.fromBundle(unhex(probe.trustBundle), cfg.rootGenesis);
  let fresh = false;
  const quotes = [];
  for (const item of probe.returns) {
    const source = unhex(item.held);
    const recipient = unhex(item.recipient);
    if (recipient.length !== 20 || recipient.every(byte => byte === 0) || eq(recipient, cfg.vault)) {
      fail('CapacityPreflight', 'invalid offline recipient');
    }
    const token = decodeB1Held(source);
    const { amount } = await verifyHeld(cfg, domain, trust, token);
    const operations = checkB1Lineage(token, true);
    fresh ||= operations === 2;
    const schedule = quoteB1Recovery(source, token, cfg.K, bounds.advanceBatch, calibration, limits, true, bounds.maxRunCalls,
      issuerBatches);
    const reserve = forwardReserve(signedStart, certifiedSegment, schedule.run.length, bounds);
    const totalFee = wholePathPrice(schedule.run, schedule.advance, schedule.settle, 0n, reserve, bounds, limits, nonce);
    if (ordinaryRanges.length) {
      // Audit any supplied ordinary rows as well. The current qualified ERC20 route itself is recovered-only.
      const r = encodeReturnData({ d: domain, asset: cfg.asset, amount, recipient, minIndex: signedStart });
      const evidenceBytes = source.length + burnPairBound(r.length);
      const proofs = certifiedSegment - signedStart + 64n;
      const shape = { evidenceBytes, lineage: lineageOf(token), pendingTransactions: 1, proofs, K: cfg.K };
      if (proofs > 1024n || quoteOrdinaryExecution(shape, ordinaryRanges, pins.gasReserve, limits) === null) {
        fail('CapacityPreflight', 'no complete ordinary quote at the observed backlog plus 64 seals');
      }
    }
    quotes.push({ heldSha256: sha256(source), operations, runCuts: schedule.run.map(q => q.shape.operations),
      calls: String(reserve.calls), totalFee: String(totalFee) });
  }
  if (!fresh) fail('CapacityPreflight', 'offline scope must include a fresh mint and its prospective burn');
  return { status: 'offline-quote-compatible', manifestSha256, bindingDigest, walletRevision: binding.walletRevision,
    evidenceSha256: bounds.evidenceSha256, predecessorReceiptBytes: B1_RECEIPT_BYTES, ordinaryEnabled: false, quotes };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [manifest, expected, observationFile, policyFile, issuerFile, issuerSha256] = process.argv.slice(2);
    if (process.argv.length !== 6 && process.argv.length !== 8) {
      throw new Error('usage: check_erc20_promotion.ts MANIFEST MANIFEST_SHA256 OBSERVATIONS PAYER_POLICY [ISSUER_PROFILE ISSUER_PROFILE_SHA256]');
    }
    const raw = readFileSync(observationFile);
    const probe = JSON.parse(raw.toString('utf8')) as PromotionProbe;
    const payer = readPayerPolicy(policyFile);
    const issuerProfile = issuerFile ? { path: issuerFile, sha256: issuerSha256 } : undefined;
    const result = await checkErc20PromotionCandidate(readFileSync(manifest), expected, probe, payer, issuerProfile);
    process.stdout.write(JSON.stringify({ ...result, observationSha256: sha256(raw), payerPolicyDigest: b1CalibrationDigest(payer) }, null, 2) + '\n');
  } catch (error) {
    process.stderr.write((error instanceof Error ? error.message : String(error)) + '\n');
    process.exitCode = 1;
  }
}
