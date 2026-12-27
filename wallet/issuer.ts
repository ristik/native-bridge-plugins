import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { AggregatorClient } from '@unicitylabs/state-transition-sdk/lib/api/AggregatorClient.js';

import { eq } from '../packages/native-bridge-plugin/src/bytes.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { isCertificationTrustPending } from '../packages/native-bridge-plugin/src/nb2/trust.js';
import { refreshAll } from './trust.js';

import { b1CalibrationDigest, deriveIssuerAdmission, EvmReader, HttpJsonRpc, RECEIPT_RULE_V2, signTx, TrustInput, WalletError,
  type EvmSigner, type IssuerAdmissionPolicy, type IssuerIdentity, type IssuerMeasurement, type IssuerNetwork, type IssuerTemplate } from '../packages/native-bridge-plugin/src/nb2/index.js';

export interface IssuerProfilePin { path: string; sha256: string }
const hex = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex');

export function pinnedBytes(value: unknown, length: number, label: string): Uint8Array {
  if (typeof value !== 'string' || value.length !== 2 + 2 * length || !/^0x[0-9a-f]+$/.test(value)) {
    throw new Error(`invalid ${label} in issuer profile`);
  }
  return Uint8Array.from(Buffer.from(value.slice(2), 'hex'));
}

const decimal = (n: unknown) => {
  if (typeof n !== 'string' || !/^(0|[1-9][0-9]*)$/.test(n)) throw new Error('issuer profile integer is noncanonical');
  return BigInt(n);
};

export function readIssuerPolicy({path, sha256}: IssuerProfilePin): IssuerAdmissionPolicy {
  const raw = readFileSync(path);
  if (createHash('sha256').update(raw).digest('hex') !== sha256) throw new Error('issuer network profile does not match the trusted digest');
  const p = JSON.parse(raw.toString('utf8'));
  if (p.schema !== 'unicity-nb2-issuer-network-v1' || p.realValueAuthorized !== false || p.receiptRule !== RECEIPT_RULE_V2 ||
      typeof p.planner !== 'string' || !/^[0-9a-f]{40}$/.test(p.planner)) {
    throw new Error('expected a private issuer network with receipt rule v2');
  }
  const measurements: IssuerAdmissionPolicy['measurements'] = {};
  for (const [template, rawMeasurement] of Object.entries(p.measurements ?? {})) {
    if (template !== 'FixedSupplyToken' && template !== 'CappedMintToken') throw new Error('unknown measured issuer template');
    const m = rawMeasurement as IssuerMeasurement;
    measurements[template as IssuerTemplate] = { bounds: m.bounds, payoutLogs: m.payoutLogs,
      ordinaryRanges: m.ordinaryRanges?.map(r => ({ ...r, maxGaps: decimal(r.maxGaps), execution: decimal(r.execution), maxGas: decimal(r.maxGas) })),
      ranges: m.ranges.map(r => ({ ...r, execution: decimal(r.execution), maxGas: decimal(r.maxGas) })) };
  }
  const generationProfile = Buffer.from(readFileSync(resolve(dirname(path), 'b1-profile.json')));
  if (createHash('sha256').update(generationProfile).digest('hex') !== p.blockProfileSha256) throw new Error('issuer block profile does not match its pin');
  return { network: { chainId: decimal(p.chainId), executionGenesis: pinnedBytes(p.executionGenesis, 32, 'genesis'),
    rootGenesis: pinnedBytes(p.rootGenesis, 32, 'root genesis'), semanticProfileHash: pinnedBytes(p.semanticProfileHash, 32, 'profile'),
    receiptRule: p.receiptRule, factory: pinnedBytes(p.factory, 20, 'factory'), factoryRuntimeHash: pinnedBytes(p.factoryRuntimeHash, 32, 'factory runtime'),
    factoryBlock: decimal(p.factoryBlock), vaultInitcodeHash: pinnedBytes(p.vaultInitcodeHash, 32, 'vault initcode'),
    recoveryInitcodeHash: pinnedBytes(p.recoveryInitcodeHash, 32, 'recovery initcode') }, generationProfile,
    emitterDigest: hex(pinnedBytes(p.emitterDigest, 32, 'emitter digest')), ingress: p.ingress, sealSpacingBlocks: p.sealSpacingBlocks,
    planner: p.planner,
    measurements };
}

export async function issuerReader(pin: IssuerProfilePin, rpc: string, aggregator?: string) {
  const policy = readIssuerPolicy(pin);
  const trustBundle = resolve(dirname(pin.path), 'trust-base.bundle.cbor');
  const trustPin = resolve(dirname(pin.path), 'trust-base.genesis.entryid');
  const pinFile = readFileSync(trustPin, 'utf8').trim().replace(/^0x/, '');
  if (pinFile !== hex(policy.network.rootGenesis).slice(2)) throw new Error('issuer trust-base genesis file does not match the network pin');
  const trust = await TrustInput.fromBundle(readFileSync(trustBundle), policy.network.rootGenesis);
  const evm = new EvmReader(new HttpJsonRpc(rpc));
  const genesis = await evm.headerByNumber(0n);
  if (await evm.chainId() !== policy.network.chainId || !genesis || hex(genesis.hash) !== hex(policy.network.executionGenesis)) {
    throw new Error('RPC serves another issuer network');
  }
  const source = new AggregatorClient(aggregator ?? `${new URL(rpc).origin}/aggregator`);
  const certified = <T>(read: (reader: EvmReader, trust: TrustInput) => Promise<T>): Promise<T> => waitForIssuerEvidence(async signal => {
    const reader = new EvmReader(new HttpJsonRpc(rpc, {
      fetch: (input, init) => fetch(input, { ...init, signal: init?.signal ? AbortSignal.any([signal, init.signal]) : signal }),
      sleep: ms => delay(ms, undefined, {signal}),
    }));
    try { return await read(reader, trust); }
    catch (error) {
      if (!isCertificationTrustPending(error)) throw error;
      await refreshAll(trust, source, 64, () => undefined, AbortSignal.any([signal, AbortSignal.timeout(15_000)]));
      return read(reader, trust);
    }
  });
  return {policy, certified, evm, trustBundle, trustPin};
}

/** Wait only for missing certification or finality. The read and its I/O share the polling deadline. */
export async function waitForIssuerEvidence<T>(read: (signal: AbortSignal) => Promise<T>, waitMs = 60_000, pollMs = 2_000): Promise<T> {
  const controller = new AbortController();
  const signal = controller.signal;
  const timer = setTimeout(() => controller.abort(), waitMs);
  let pending: WalletError | undefined;
  try {
    for (;;) {
      signal.throwIfAborted();
      try {
        const result = await read(signal);
        signal.throwIfAborted();
        return result;
      } catch (error) {
        if (!(error instanceof WalletError) || (error.reason !== 'CompanionUnknown' && error.reason !== 'Unconfirmed')) throw error;
        pending = error;
      }
      await delay(pollMs, undefined, {signal});
    }
  } catch (error) {
    if (!signal.aborted) throw error;
    const detail = pending ? ` (${pending.message})` : '';
    throw new Error(`Timed out after ${waitMs / 1_000}s waiting for an authenticated head covering the issuer transaction${detail}.`,
      {cause: pending ?? error});
  } finally {
    clearTimeout(timer);
  }
}

/** Load the release files only after authenticating the factory at the selected head. */
export async function issuerActivationCode(pin: IssuerProfilePin, network: IssuerNetwork, evm: EvmReader, head: Uint8Array) {
  const load = async (file: string, getter: string, expected: Uint8Array) => {
    const path = resolve(dirname(pin.path), file);
    let raw: string;
    try { raw = readFileSync(path, 'utf8').trim(); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') throw new Error(`missing ${path}. Download ${file} beside the issuer network profile`);
      throw error;
    }
    if (!/^0x(?:[0-9a-fA-F]{2})+$/.test(raw)) throw new Error(`${file} must contain hex initcode from the public issuer release`);
    const code = Buffer.from(raw.slice(2), 'hex');
    if (!eq(HE(code), expected)) throw new Error(`${file} does not match the issuer network profile hash`);
    const selector = HE(new TextEncoder().encode(getter)).subarray(0, 4);
    const hash = await evm.rpc.call<unknown>('eth_call', [{to: hex(network.factory), data: hex(selector)},
      {blockHash: hex(head), requireCanonical: true}]);
    if (typeof hash !== 'string' || hash.toLowerCase() !== hex(expected)) throw new Error(`${file} does not match the factory initcode hash`);
    return code;
  };
  return Promise.all([
    load('erc20-vault.initcode', 'VAULT_INITCODE_HASH()', network.vaultInitcodeHash),
    load('erc20-recovery.initcode', 'RECOVERY_INITCODE_HASH()', network.recoveryInitcodeHash),
  ]);
}

/** Local wallet file derived from certified data plus the network package's reusable measurements. */
export function localIssuerRelease(identity: IssuerIdentity, policy: IssuerAdmissionPolicy, profile: IssuerProfilePin) {
  const admitted = deriveIssuerAdmission(identity, policy);
  const n = policy.network;
  const { envelope, deployment, calibration, ordinaryRanges, payoutLogs } = admitted;
  return { status: 'testnet-provisional', realValueAuthorized: false, issuerProfileSha256: profile.sha256,
    profile: {specification: envelope.binding.specification}, admissionEnvelope: envelope,
    pins: {build: 'production', gamma: hex(identity.gamma), vaultRuntimeCodeHash: hex(identity.vaultRuntime),
      sealSpacingBlocks: policy.sealSpacingBlocks, maxEncodedTxBytes: policy.ingress.signedBytes, userGasLimit: policy.ingress.gas,
      gasReserve: 500_000, returnReserveSegments: envelope.bounds!.reserveSegments, deploymentBlock: identity.activationBlock.toString(), stateReadOnly: false,
      erc20: {factory: hex(n.factory), factoryRuntimeHash: hex(n.factoryRuntimeHash), vaultInitcodeHash: hex(n.vaultInitcodeHash),
        recoveryInitcodeHash: hex(n.recoveryInitcodeHash), activationTx: hex(identity.activationTx), creationTx: hex(identity.creationTx), payoutLogs}},
    recovery: {salt: hex(deployment.salt), address: hex(deployment.recovery), runtimeHash: hex(deployment.runtimeHash), pins: hex(deployment.pins),
      ranges: calibration.ranges.map(r => ({ ...r, execution: r.execution.toString(), maxGas: r.maxGas?.toString() })),
      ordinaryRanges: ordinaryRanges.map(r => ({ ...r, maxGaps: r.maxGaps.toString(), execution: r.execution.toString(), maxGas: r.maxGas?.toString() }))},
    issuerBinding: b1CalibrationDigest(envelope.binding) };
}

export interface IssuerFeeCaps {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  maxTotalFee: bigint;
}

export const DEFAULT_ISSUER_FEE_CAPS: Readonly<IssuerFeeCaps> = {
  maxFeePerGas: 5_000_000_000n,
  maxPriorityFeePerGas: 2_000_000_000n,
  maxTotalFee: 50_000_000_000_000_000n,
};

export function checkedIssuerFees(gas: bigint, baseFee: bigint, suggestedTip: bigint, caps: IssuerFeeCaps) {
  const maxPriorityFeePerGas = suggestedTip > 0n ? suggestedTip : 1n;
  const maxFeePerGas = 2n * baseFee + maxPriorityFeePerGas;
  const totalFee = gas * maxFeePerGas;
  if (maxFeePerGas > caps.maxFeePerGas || maxPriorityFeePerGas > caps.maxPriorityFeePerGas || totalFee > caps.maxTotalFee) {
    throw new Error(`issuer fee caps exceeded. RPC suggests ${maxFeePerGas} wei/gas, ${maxPriorityFeePerGas} wei/gas tip and ${totalFee} wei total. `
      + `Caps are ${caps.maxFeePerGas} (--max-fee-per-gas), ${caps.maxPriorityFeePerGas} (--max-priority-fee-per-gas) and ${caps.maxTotalFee} (--max-total-fee)`);
  }
  return { maxFeePerGas, maxPriorityFeePerGas, totalFee };
}

export async function issuerSend(evm: EvmReader, policy: IssuerAdmissionPolicy, signer: EvmSigner, to: Uint8Array,
  data: Uint8Array, caps: IssuerFeeCaps, say: (message: string) => void, sleep: (ms: number) => Promise<void> = delay) {
  const [nonce, fees, estimate] = await Promise.all([evm.nonce(signer.address), evm.fees(),
    evm.estimateGas({from: signer.address, to, data, value: 0n})]);
  if (!('gas' in estimate)) throw new Error(`issuer transaction simulation refused: ${estimate.message}`);
  const gas = (estimate.gas * 6n + 4n) / 5n;
  if (gas > BigInt(policy.ingress.gas) || data.length > policy.ingress.calldataBytes) throw new Error('issuer call exceeds the network ingress limits');
  const { maxFeePerGas, maxPriorityFeePerGas, totalFee } = checkedIssuerFees(gas, fees.baseFee, fees.priority, caps);
  say(`Signing issuer transaction with gas limit ${gas}, fee ${maxFeePerGas} wei/gas, tip ${maxPriorityFeePerGas} wei/gas and maximum total ${totalFee} wei.`);
  const signed = await signTx(signer, {chainId: policy.network.chainId, nonce, gas, to, data, value: 0n, maxPriorityFeePerGas, maxFeePerGas});
  if (signed.raw.length > Math.min(policy.ingress.signedBytes, policy.ingress.peerSignedBytes, policy.ingress.frameBytes)) {
    throw new Error('signed issuer call exceeds the network ingress limits');
  }
  say(`transaction ${hex(signed.hash)}`);
  const sent = await evm.sendSavedRaw(signed.raw, async ms => {
    say(`Gateway busy. Waiting ${ms} ms before retrying the same transaction ${hex(signed.hash)}.`);
    await sleep(ms);
  }, undefined, { maxWaitMs: 120_000, maxRetries: 120 });
  if (!eq(sent, signed.hash)) throw new Error('RPC returned another transaction hash');
  return { ...signed, nonce };
}
