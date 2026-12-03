import { sha256 } from '@noble/hashes/sha2.js';
import { concat, eq, toHex } from '../bytes.js';
import { addressWord, decodeBytesReturn } from './abi.js';
import { B1_ADMISSION_SCHEMA, b1CalibrationDigest, boundedInt, checkGenerationProfile, HOLDER_TERMS_SPECIFICATION, requireB1Envelope,
  type AdmissionBinding, type AdmissionBounds, type AdmissionEnvelope } from './admission.js';
import { ascii, beInt, u256 } from './cbor.js';
import { configIdentities, decodeConfig, domainOf, PRODUCTION_PARAMS } from './config.js';
import { HE } from './crypto.js';
import { TOPIC, verifyReceiptLog } from './deposit.js';
import { erc20Create2 } from './erc20.js';
import { fail, refuse } from './errors.js';
import { ISSUER_TEMPLATES, issuerDisplay, verifyIssuerCreation, type IssuerTemplate } from './issuer-template.js';
import { B1_RECEIPT_BYTES, quoteRecovery, quoteRecoveryGapBatch, type RecoveryCalibrationRange } from './recovery-cost.js';
import type { EvmReader } from './rpc.js';
import { bindTrust, type TrustInput } from './trust.js';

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
  payoutLogs: readonly { topics: number; dataLength: number; firstByte?: number }[];
}

export interface IssuerAdmissionPolicy {
  network: IssuerNetwork;
  ingress: AdmissionBinding['ingress'];
  emitterDigest: string;
  sealSpacingBlocks: number;
  generationProfile: Uint8Array;
  walletRevision: string;
  measurements: Partial<Record<IssuerTemplate, IssuerMeasurement>>;
}

const hex = (b: Uint8Array) => '0x' + toHex(b);
const sha256Hex = (b: Uint8Array) => hex(sha256(b));
const selector = (s: string) => HE(ascii(s)).subarray(0, 4);
const transfer = HE(ascii('Transfer(address,address,uint256)'));
const zero = new Uint8Array(32);
const roleSlot = (address: Uint8Array) => beInt(HE(addressWord(address), zero));

async function locate(evm: EvmReader, emitter: Uint8Array, topics: string[], from: bigint, through: bigint) {
  // An RPC can withhold history, but only a verified receipt can establish membership.
  for (let start = from; start <= through; start += 10_000n) {
    const end = start + 9_999n < through ? start + 9_999n : through;
    const hits = await evm.logs(emitter, topics, start, end);
    if (hits.length) return hits[0].transactionHash;
  }
  return refuse('EvidenceMissing', 'issuer token: certified history unavailable; supply the original transaction hashes and an archive reader');
}

export async function inspectIssuerCreation(evm: EvmReader, trust: TrustInput, network: IssuerNetwork, token: Uint8Array,
  creationHint?: Uint8Array) {
  network = structuredClone(network);
  token = token.slice();
  creationHint = creationHint?.slice();
  const reject = (reason: string): never => refuse('BadDeployment', `issuer token: ${reason}`);
  if (network.receiptRule !== RECEIPT_RULE_V2 || network.factoryBlock < 0n || token.length !== 20 || token.every(n => n === 0)) {
    return reject('the network does not pin receipt rule v2 or the token address is invalid');
  }
  const chain = await evm.chainId();
  const genesis = await evm.headerByNumber(0n);
  if (chain !== network.chainId || !genesis || !eq(genesis.hash, network.executionGenesis)) return reject('RPC serves another network');
  const tokenWord = addressWord(token);
  const vault = erc20Create2(network.factory, tokenWord, network.vaultInitcodeHash);
  const recovery = erc20Create2(network.factory, HE(tokenWord), network.recoveryInitcodeHash);
  const gamma = decodeBytesReturn(await evm.call(network.factory, concat(selector('config(address)'), tokenWord)));
  const cfg = decodeConfig(gamma, PRODUCTION_PARAMS);
  if (!cfg.erc20 || cfg.chainId !== chain || !eq(cfg.executionGenesis, network.executionGenesis) ||
      !eq(cfg.rootGenesis, network.rootGenesis) || !eq(cfg.erc20.token, token) || !eq(cfg.vault, vault) ||
      !eq(cfg.semanticProfileHash, network.semanticProfileHash)) return reject('the factory returned a different bridge configuration');
  const identities = configIdentities(cfg);
  if (!eq(cfg.asset, identities.asset) || !eq(cfg.ty, identities.ty) || !eq(cfg.aid, identities.aid)) {
    return reject('the bridge asset identifiers do not bind this token');
  }
  bindTrust(trust, cfg);
  const head = await evm.certifiedExecutionHead(cfg, trust);
  const [tokenAccount, , verifier] = await Promise.all([
    evm.accountAt(head, token), evm.storageAt(head, network.factory, network.factoryRuntimeHash, []), evm.accountAt(head, cfg.verifier),
  ]);
  const tokenRuntime = tokenAccount.codeHash;
  if (!tokenRuntime || !Object.values(ISSUER_TEMPLATES).some(t => t.runtimeHash === toHex(tokenRuntime))) {
    return reject('runtime is outside the published templates');
  }
  if (!verifier.codeHash || !eq(verifier.codeHash, cfg.verifierCodeHash)) return reject('certified verifier runtime differs from the factory configuration');
  const creationTx = creationHint ?? await locate(evm, token, [hex(transfer), hex(zero)], 0n, head.header.number);
  const created = await evm.receiptProof(creationTx, token, transfer, false, undefined, [], undefined, true);
  const minted = await verifyReceiptLog(cfg, trust, created.proof, token);
  const creationBlockHash = HE(created.proof.header);
  if (minted.header.number > head.header.number || !await evm.isFinalizedBlock(minted.header.number, creationBlockHash)) {
    return refuse('Unconfirmed', 'issuer token: the certified creation is not finalized');
  }
  const raw = await evm.transactionAt(creationBlockHash, created.proof.txIndex, creationTx);
  const {template, args} = verifyIssuerCreation(raw, chain, token, tokenRuntime);
  const mintTopics = [transfer, zero, addressWord(args.holder)];
  if (minted.topics.length !== mintTopics.length || minted.topics.some((t, i) => !eq(t, mintTopics[i])) ||
      !eq(minted.data, u256(args.initialSupply))) return reject('certified initial mint differs from the template constructor');
  return { cfg, gamma, template, args, token, tokenRuntime, vault, recovery, creationTx, head,
    creationBlock: minted.header.number, creationIndex: created.proof.txIndex };
}

export async function discoverIssuer(evm: EvmReader, trust: TrustInput, network: IssuerNetwork, token: Uint8Array,
  hints: IssuerLocators = {}) {
  network = structuredClone(network);
  hints = structuredClone(hints);
  const reject = (reason: string): never => refuse('BadDeployment', `issuer token: ${reason}`);
  const { cfg, gamma, tokenRuntime, template, args, vault, recovery, creationTx, creationBlock, creationIndex, head } =
    await inspectIssuerCreation(evm, trust, network, token, hints.creationTx);
  token = cfg.erc20!.token;
  const [roles, vaultAccount, recoveryAccount] = await Promise.all([
    evm.storageAt(head, network.factory, network.factoryRuntimeHash, [roleSlot(vault), roleSlot(recovery)]),
    evm.accountAt(head, vault), evm.accountAt(head, recovery),
  ]);
  const vaultRuntime = vaultAccount.codeHash;
  const recoveryRuntime = recoveryAccount.codeHash;
  if (!vaultRuntime || !recoveryRuntime || roles[0] !== 3n || roles[1] !== 4n) {
    return reject('the predicted bridge pair is not registered at the pinned factory');
  }

  const topics = [TOPIC.ERC20Activated, addressWord(token), addressWord(vault), addressWord(recovery)];
  const activationTx = hints.activationTx ?? await locate(evm, network.factory, topics.map(hex), network.factoryBlock, head.header.number);
  const activation = await evm.receiptProof(activationTx, network.factory, topics[0], false, {topics}, [], undefined, true);
  const activated = await verifyReceiptLog(cfg, trust, activation.proof, network.factory);
  const domain = domainOf(gamma);
  if (activated.header.number < network.factoryBlock || activated.header.number > head.header.number || activated.topics.length !== topics.length ||
      activated.topics.some((t, i) => !eq(t, topics[i])) || !eq(activated.data, concat(domain, vaultRuntime, recoveryRuntime))) {
    return reject('certified factory activation differs from the predicted pair or domain');
  }
  const activationBlockHash = HE(activation.proof.header);
  if (!await evm.isFinalizedBlock(activated.header.number, activationBlockHash)) {
    return refuse('Unconfirmed', 'issuer token: the certified activation is not finalized');
  }
  await evm.transactionAt(activationBlockHash, activation.proof.txIndex, activationTx);

  if (creationBlock > activated.header.number ||
      (creationBlock === activated.header.number && creationIndex >= activation.proof.txIndex)) {
    return reject('the token was not created before its activation');
  }
  return { cfg, gamma, domain, template, args, ...issuerDisplay(args), token, tokenRuntime, vault, vaultRuntime,
    recovery, recoveryRuntime, creationTx, activationTx, activationBlock: activated.header.number };
}

export type IssuerIdentity = Awaited<ReturnType<typeof discoverIssuer>>;

/** Use the locally pinned per-template rows. An issuer cannot supply these with its locator. */
export function deriveIssuerAdmission(identity: IssuerIdentity, policy: IssuerAdmissionPolicy) {
  const measured = policy.measurements[identity.template];
  if (!measured) return fail('CapacityPreflight', `issuer token: ${identity.template} has no measured limits for this network`);
  const { cfg, gamma, vaultRuntime, recovery, recoveryRuntime, token, tokenRuntime } = identity;
  const { bounds, ranges, payoutLogs } = structuredClone(measured);
  const { ingress, walletRevision, emitterDigest, sealSpacingBlocks, generationProfile } = policy;
  if (!cfg.erc20 || !eq(cfg.executionGenesis, policy.network.executionGenesis) || cfg.chainId !== policy.network.chainId ||
      !eq(cfg.semanticProfileHash, policy.network.semanticProfileHash) || policy.network.receiptRule !== RECEIPT_RULE_V2 ||
      bounds.assetClass !== 'erc20-exact' || bounds.ordinaryAttempts !== 0 || !/^[0-9a-f]{40}$/.test(walletRevision) ||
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
    calibrationSha256: b1CalibrationDigest({ ranges, ordinaryRanges: [] }), admissionBoundsSha256: b1CalibrationDigest(bounds),
    blockPolicySha256: sha256Hex(generationProfile), receiptRule: RECEIPT_RULE_V2, emitterDigest, token: hex(token),
    tokenRuntime: hex(tokenRuntime), walletRevision, receiptCodec: 'cancun-protected-4083', authorityCodec: 'b1-16-128-65-256-32', ingress,
  };
  const envelope: AdmissionEnvelope = { schema: B1_ADMISSION_SCHEMA, qualification: 'qualified', binding, bounds };
  requireB1Envelope(envelope);
  checkGenerationProfile(binding, generationProfile);
  const deployment = { salt: cfg.erc20.generation, recovery, runtimeHash: recoveryRuntime, vaultRuntimeHash: vaultRuntime, pins: cfg.erc20.pins };
  return { envelope, walletRevision, expectedBinding: b1CalibrationDigest(binding), generationProfile, deployment, calibration, payoutLogs };
}
