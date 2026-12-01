/** Read a candidate's exact manifest bytes without opening a wallet or contacting a chain. */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { addressWord, redeemCalldataLength } from '../packages/native-bridge-plugin/src/nb2/abi.js';
import { B1_RECEIPT_BYTES, B1_ROOT_REASON_BYTES, b1CalibrationDigest, boundedInt, forwardReserve, ordinaryProofs, qualifiedErc20Fees,
  requireB1Envelopes, type FeeEnvelope } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { otherBytes } from '../packages/native-bridge-plugin/src/nb2/bridge.js';
import { buildParams, configIdentities, decodeConfig, domainOf } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { erc20Create2 } from '../packages/native-bridge-plugin/src/nb2/erc20.js';
import { quoteB1RunSchedule, quoteErc20Call, quoteOrdinaryExecution, quoteRecovery, quoteRecoveryGap, quoteRunCut,
  type RecoveryCalibration, type RecoveryLimits } from '../packages/native-bridge-plugin/src/nb2/recovery-cost.js';
import { capacityPreflight } from '../packages/native-bridge-plugin/src/nb2/rules.js';
import { gapProofLen } from '../packages/native-bridge-plugin/src/nb2/segment.js';
import { MAX_TRANSFER_PAIR } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { hx, pinsOf, type Wallet } from '../wallet/core.js';
import { verifyErc20Review } from '../wallet/erc20-qualification.js';
import { readOrdinaryRanges, readRecoveryRelease } from '../wallet/recovery.js';

function checkHex(value: unknown, label: string, size?: number): void {
  assert(typeof value === 'string' && /^0x(?:[0-9a-f]{2})+$/.test(value)
    && (size === undefined || value.length === 2 + size * 2) && /[1-9a-f]/.test(value.slice(2)), `invalid ${label}`);
}

function checkRunRanges(calibration: RecoveryCalibration, limits: RecoveryLimits): void {
  const pageBytes = 4096;
  for (const range of calibration.ranges) {
    const { entry, pages, operations, receiptBytes } = range.max;
    if (entry !== 'run') continue;
    assert(Number.isSafeInteger(operations) && operations >= 1 && operations <= 16 &&
      Number.isSafeInteger(pages) && pages >= 1 && pages <= 32, 'invalid ERC20 manifest Run range');
    const isolated = { ...calibration, ranges: [range] };
    assert(quoteRecovery(range.max, isolated, limits, true), 'ERC20 wallet manifest Run range exceeds wallet limits');
    const checkCut = (resume: boolean) => {
      const first = resume ? pageBytes : 0;
      const end = first + pages * pageBytes;
      const spans = Array.from({ length: operations }, (_, i) => ({
        start: first + i, end: i === operations - 1 ? end : first + i + 1, claims: !resume && i === 0 ? 2 : 1,
      }));
      if (resume) spans.unshift({ start: 14, end: first, claims: 2 });
      // Full opened pages in a lineage with a later terminal pair. The SDK prices witnesses and the predecessor.
      assert(quoteRunCut(spans, Number(resume), spans.length, end + MAX_TRANSFER_PAIR + 4, isolated, limits, true),
        `ERC20 wallet manifest cannot quote ${resume ? 'Resume' : 'Start'} with ${operations} operations`);
    };
    if (range.minReceiptBytes === 0) checkCut(false);
    if (range.minReceiptBytes <= 1 && receiptBytes === 65_536) {
      checkCut(true);
      if (operations === 1) {
        // Admission must also quote the hypothetical terminal transfer on its own at an unaligned start.
        const start = 2 * pageBytes - 1;
        const end = start + MAX_TRANSFER_PAIR + 4;
        assert(quoteRunCut([{ start: 14, end: start, claims: 2 }, { start, end, claims: 1 }], 1, 2, end, isolated, limits, true),
          'ERC20 wallet manifest cannot quote the terminal Resume');
      }
    }
  }
}

function readManifest(manifest: Wallet['release'], observed: bigint, batch: number) {
  const raw = manifest.pins;
  assert(raw && raw.build === 'production' && raw.stateReadOnly === false, 'production wallet pins require stateReadOnly=false');
  assert(raw.maxEncodedTxBytes === 131_072 || raw.maxEncodedTxBytes === 524_288, 'invalid production maxEncodedTxBytes');
  checkHex(raw.gamma, 'gamma');
  checkHex(raw.vaultRuntimeCodeHash, 'vault runtime hash', 32);
  for (const field of ['returnReserveSegments', 'deploymentBlock'] as const) {
    const value = raw[field];
    assert(typeof value === 'number' && Number.isSafeInteger(value) && value > 0, `invalid ${field}`);
  }
  for (const field of ['userGasLimit', 'gasReserve'] as const) {
    const value = raw[field];
    assert(typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value), `invalid ${field}`);
  }
  const activation = raw.erc20 as Record<string, unknown> | undefined;
  assert(activation && typeof activation.fundingQualified === 'boolean', 'missing ERC20 activation pins');
  checkHex(activation.factory, 'factory address', 20);
  for (const field of ['factoryRuntimeHash', 'vaultInitcodeHash', 'recoveryInitcodeHash', 'activationTx'] as const) {
    checkHex(activation[field], field, 32);
  }

  const pins = pinsOf(manifest);
  const cfg = decodeConfig(pins.gamma, buildParams(pins.build));
  const { erc20 } = cfg;
  assert(erc20 && pins.erc20, 'expected ERC20 configuration in gamma');
  assert.deepEqual({ asset: cfg.asset, ty: cfg.ty, aid: cfg.aid }, configIdentities(cfg), 'gamma asset identities mismatch');
  const { deployment, calibration, signingWindows, backlog } = readRecoveryRelease(manifest, pins.vaultRuntimeCodeHash, domainOf(pins.gamma));
  assert(signingWindows, 'missing recovery signing windows');
  assert.deepEqual(deployment.salt, erc20.generation, 'recovery salt differs from gamma');
  assert.deepEqual(deployment.pins, erc20.pins, 'recovery pins differ from gamma');
  const tokenWord = addressWord(erc20.token);
  assert.deepEqual(cfg.vault, erc20Create2(pins.erc20.factory, tokenWord, pins.erc20.vaultInitcodeHash), 'vault CREATE2 address mismatch');
  assert.deepEqual(deployment.recovery, erc20Create2(pins.erc20.factory, HE(tokenWord), pins.erc20.recoveryInitcodeHash), 'recovery CREATE2 address mismatch');

  const b1 = pins.b1Admission;
  const policy = pins.erc20.fundingQualified || b1?.fee?.qualification === 'qualified' ? requireB1Envelopes(b1?.fee, b1?.peak) : undefined;
  const policyBids = policy && qualifiedErc20Fees(policy.fee);
  const ordinaryRanges = readOrdinaryRanges(manifest) ?? [];
  const binding = policy ? b1!.fee!.binding : undefined;
  if (binding) {
    assert.deepEqual(binding, b1!.peak!.binding, 'B1 fee and service binding mismatch');
    const bridge = manifest.bridge as { sources?: Record<string, string> } | undefined;
    assert(binding.walletRevision === bridge?.sources?.['native-bridge-plugins'] && /^[0-9a-f]{40}$/.test(binding.walletRevision), 'invalid wallet revision');
    assert.equal(binding.calibrationSha256, b1CalibrationDigest({ ranges: calibration.ranges, ordinaryRanges }), 'B1 calibration digest mismatch');
    assert.equal(binding.verifierRuntime, hx(cfg.verifierCodeHash), 'B1 verifier runtime differs from gamma');
    assert(binding.receiptCodec === 'cancun-protected-4083' && binding.authorityCodec === 'b1-16-128-65-256-32', 'invalid B1 proof codecs');
    checkHex(binding.blockPolicySha256, 'B1 block policy', 32);
    checkHex(binding.receiptRule, 'B1 receipt rule', 32);
    const { ingress } = binding;
    assert(ingress && boundedInt(ingress.gas, 21_001, 24_000_000) && boundedInt(ingress.calldataBytes, 68, 393_216) &&
      boundedInt(ingress.signedBytes, 69, 524_288) && boundedInt(ingress.peerSignedBytes, ingress.signedBytes) &&
      boundedInt(ingress.frameBytes, 70, 1_048_576), 'invalid B1 ingress limits');
    assert(calibration.ranges.every((range) => typeof range.maxGas === 'bigint' && range.maxGas >= 21_001n && range.maxGas <= BigInt(ingress.gas) &&
      boundedInt(range.maxSignedBytes, 69, ingress.signedBytes)), 'missing or excessive B1 per-call caps');
  }
  const ingressGas = BigInt(binding?.ingress.gas ?? 24_000_000);
  const limits: RecoveryLimits = { gas: pins.userGasLimit < ingressGas ? pins.userGasLimit : ingressGas,
    calldataBytes: binding?.ingress.calldataBytes ?? 393_216, signedBytes: Math.min(Number(pins.maxEncodedTxBytes),
      binding?.ingress.signedBytes ?? 524_288, binding?.ingress.peerSignedBytes ?? 524_288),
    chainId: cfg.chainId, maxNonce: 0n, maxFeePerGas: policyBids?.maximum.maxFeePerGas ?? 1n, maxPriorityFeePerGas: policyBids?.maximum.maxPriorityFeePerGas ?? 0n,
    balance: 0n, feeBudget: 0n, worstCaseEnvelope: true };
  checkRunRanges(calibration, limits);
  // Price a complete fresh mint and its prospective terminal burn using the production scheduler.
  const rootEnd = 14 + B1_ROOT_REASON_BYTES + 24_576 + 20;
  const end = rootEnd + MAX_TRANSFER_PAIR + 4;
  const spans = [{ start: 14, end: rootEnd, claims: 2 }, { start: rootEnd, end, claims: 1 }];
  quoteB1RunSchedule(spans.length, (from, to) => quoteRunCut(spans, from, to, end, calibration, limits, true, B1_RECEIPT_BYTES),
    true, signingWindows.maxRunCalls);
  for (const entry of ['advanceGaps', 'redeemRecovered'] as const) {
    const first = entry === 'advanceGaps' ? 1 : 0;
    for (let gaps = first; gaps < first + batch; gaps++) {
      const isolated = { ...calibration, ranges: calibration.ranges.filter((row) => row.max.entry === entry && row.max.gaps === gaps) };
      assert(quoteRecoveryGap(entry, gaps, cfg.K, isolated, limits), `ERC20 wallet manifest cannot quote ${entry} ${gaps}`);
    }
  }
  const ordinary = ordinaryRanges.map((range) => {
    assert(range.execution > 0n && range.maxGaps <= 393_216n && range.maxEvidenceBytes <= 393_216, 'invalid ordinary gas range');
    const shape = { evidenceBytes: range.maxEvidenceBytes, lineage: [], pendingTransactions: range.maxOperations, proofs: range.maxGaps, K: cfg.K };
    const history = range.maxGaps === 0n ? 0 : 32 + Number(range.maxGaps) * gapProofLen(cfg.K);
    const calldataBytes = redeemCalldataLength(range.maxEvidenceBytes, history);
    const submittedGas = quoteOrdinaryExecution(shape, [range], pins.gasReserve, policy ? limits : undefined);
    assert(submittedGas !== null, 'ERC20 wallet manifest cannot quote ordinary settlement');
    const bid = quoteErc20Call(calldataBytes, submittedGas, limits);
    assert(bid, 'ERC20 wallet manifest ordinary range exceeds wallet limits');
    capacityPreflight({ lMax: pins.maxEncodedTxBytes, lT: BigInt(range.maxEvidenceBytes), lO: BigInt(otherBytes(range.maxEvidenceBytes)),
      K: cfg.K, a: 0n, cObs: range.maxGaps, reserve: 0n, gasAt: () => submittedGas, userGasLimit: pins.userGasLimit });
    return { calldataBytes, executionGas: range.execution, submittedGas, signedBytes: bid.signedBytes, maxGaps: range.maxGaps };
  });
  if (ordinary.length) {
    const proofs = policy ? ordinaryProofs(observed, BigInt(policy.fee.ordinaryAttempts), policy.peak) : observed + 64n;
    const submitted = quoteOrdinaryExecution({ evidenceBytes: end, lineage: [], pendingTransactions: 2, proofs, K: cfg.K }, ordinaryRanges, pins.gasReserve, limits);
    const calldata = redeemCalldataLength(end, 32 + Number(proofs) * gapProofLen(cfg.K));
    assert(proofs <= 1024n && submitted !== null && quoteErc20Call(calldata, submitted, limits), 'ERC20 wallet manifest ordinary ranges cannot cover preflight history');
  }
  let b1Reserve: ReturnType<typeof forwardReserve> | undefined;
  if (policy) {
    assert(binding && batch === 3 && policy.peak.maxRunCalls <= 32, 'unsupported ERC20 B1 recovery class');
    assert.equal(policy.peak.maxRunCalls, signingWindows.maxRunCalls, 'B1 Run window differs from signing windows');
    assert.equal(batch, policy.peak.advanceBatch, 'B1 Advance batch differs from the qualified calls');
    b1Reserve = forwardReserve(0n, observed, policy.peak.maxRunCalls, policy.fee, policy.peak);
  }
  return {
    fundingQualified: pins.erc20.fundingQualified, gasReserve: pins.gasReserve, userGasLimit: pins.userGasLimit,
    feeEnvelope: b1?.fee, b1Reserve, peakEvidenceSha256: b1?.peak?.bounds?.evidenceSha256,
    emitterDigest: b1?.fee?.binding.emitterDigest ?? manifest.emitterDigest,
    maxEncodedTxBytes: pins.maxEncodedTxBytes, returnReserveSegments: pins.returnReserveSegments,
    semanticProfileSha256: hx(cfg.semanticProfileHash).slice(2),
    deployment: { chainId: cfg.chainId, executionGenesis: hx(cfg.executionGenesis), rootPin: hx(cfg.rootGenesis),
      vault: hx(cfg.vault), token: hx(erc20.token), recovery: hx(deployment.recovery), pins: hx(deployment.pins),
      vaultRuntimeHash: hx(pins.vaultRuntimeCodeHash), recoveryRuntimeHash: hx(deployment.runtimeHash),
      factory: hx(pins.erc20.factory), factoryRuntimeHash: hx(pins.erc20.factoryRuntimeHash), activationTx: hx(pins.erc20.activationTx),
      gammaSha256: createHash('sha256').update(pins.gamma).digest('hex') },
    signingWindows, backlog, ranges: calibration.ranges, ordinary,
  };
}

try {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  if (process.argv[2] === '--review') {
    verifyErc20Review(input.review, input.reviewers);
    process.stdout.write('{}');
  } else {
    const manifest = process.argv[2] === '--fee-quote' ? qualifiedErc20Fees(input as NonNullable<FeeEnvelope['bounds']>) :
      readManifest(input, BigInt(process.argv[2]), Number(process.argv[3]));
    process.stdout.write(JSON.stringify(manifest, (_, value) => typeof value === 'bigint' ? String(value) : value));
  }
} catch (error) {
  process.stderr.write(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
