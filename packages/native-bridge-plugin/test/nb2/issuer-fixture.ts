import { readFileSync } from 'node:fs';

import { concat, toHex } from '../../src/bytes.js';
import { addressWord } from '../../src/nb2/abi.js';
import { ERC20_PROFILE_HASH } from '../../src/nb2/bridge.js';
import { beInt, u256 } from '../../src/nb2/cbor.js';
import { configIdentities, decodeConfig, domainOf, PRODUCTION_PARAMS } from '../../src/nb2/config.js';
import { HE } from '../../src/nb2/crypto.js';
import { TOPIC } from '../../src/nb2/deposit.js';
import { erc20Create2 } from '../../src/nb2/erc20.js';
import { LocalKeySigner, signTx } from '../../src/nb2/evm.js';
import { RECEIPT_RULE_V2, type IssuerAdmissionPolicy, type IssuerIdentity, type IssuerNetwork } from '../../src/nb2/issuer.js';
import { issuerDisplay, verifyIssuerCreation } from '../../src/nb2/issuer-template.js';
import type { JsonRpc } from '../../src/nb2/rpc.js';
import { FakeChain, makeConfig, setup } from './world.js';

const read = (file: string) => JSON.parse(readFileSync(new URL(`../../../../protocol/issuer/${file}`, import.meta.url), 'utf8'));
export const vectors = read('test-cases.json');
export const artifacts = read('templates-v1.json').templates;
export const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex.slice(2), 'hex'));


export function admissionFixture() {
  const vector = vectors.admission;
  const gamma = bytes(vector.gamma);
  const cfg = decodeConfig(gamma, PRODUCTION_PARAMS);
  const row = vectors.creation[0];
  const token = cfg.erc20!.token;
  const {template, args} = verifyIssuerCreation(bytes(row.raw), cfg.chainId, token, bytes(row.runtime));
  const identity: IssuerIdentity = {
    cfg, gamma, domain: domainOf(gamma), template, args, ...issuerDisplay(args), token, tokenRuntime: bytes(row.runtime),
    vault: cfg.vault, vaultRuntime: bytes(vector.vaultRuntime), recovery: bytes(vector.recovery), recoveryRuntime: bytes(vector.recoveryRuntime),
    activationBlock: 1n, creationTx: new Uint8Array(32), activationTx: new Uint8Array(32),
  };
  const n = vector.network;
  const policy: IssuerAdmissionPolicy = {
    network: {...n, chainId: BigInt(n.chainId), executionGenesis: bytes(n.executionGenesis), rootGenesis: bytes(n.rootGenesis),
      semanticProfileHash: bytes(n.semanticProfileHash), factory: bytes(n.factory), factoryRuntimeHash: bytes(n.factoryRuntimeHash),
      factoryBlock: BigInt(n.factoryBlock), vaultInitcodeHash: bytes(n.vaultInitcodeHash), recoveryInitcodeHash: bytes(n.recoveryInitcodeHash)},
    ingress: vector.ingress, sealSpacingBlocks: vector.sealSpacingBlocks, emitterDigest: vector.emitterDigest,
    planner: vector.walletRevision, generationProfile: bytes(vector.generationProfile),
    measurements: {FixedSupplyToken: {...vector.measured, ranges: vector.measured.ranges.map(
      (row: {execution: string; maxGas: string}) => ({...row, execution: BigInt(row.execution), maxGas: BigInt(row.maxGas)}))}},
  };
  return {identity, policy};
}

export async function certifiedIssuerFixture() {
  const {root} = await setup();
  const base = makeConfig(root, 64n, 16n);
  const payer = new LocalKeySigner(new Uint8Array(32).fill(41));
  const issuer = vectors.creation[0];
  const token = bytes(issuer.token);
  const factory = new Uint8Array(20).fill(0x10);
  const factoryCode = Uint8Array.of(0x01, 0x02);
  const verifierCode = Uint8Array.of(0x03, 0x04);
  const recoveryCode = Uint8Array.of(0x05, 0x06);
  const vaultInitcodeHash = HE(Uint8Array.of(0x07));
  const recoveryInitcodeHash = HE(Uint8Array.of(0x08));
  const vault = erc20Create2(factory, addressWord(token), vaultInitcodeHash);
  const recovery = erc20Create2(factory, HE(addressWord(token)), recoveryInitcodeHash);
  const cfg = { ...base, vault, semanticProfileHash: bytes('0x' + ERC20_PROFILE_HASH), verifierCodeHash: HE(verifierCode),
    Qmax: (1n << 144n) - 1n, erc20: {token, generation: HE(Uint8Array.of(0x09)), pins: HE(Uint8Array.of(0x0a))} };
  const preliminary = await FakeChain.create(root, {...cfg, ...configIdentities(cfg)}, PRODUCTION_PARAMS);
  cfg.executionGenesis = preliminary.blocks[0].hash;
  Object.assign(cfg, configIdentities(cfg));
  const chain = await FakeChain.create(root, cfg, PRODUCTION_PARAMS, true);
  chain.fund(payer.address, 100_000_000n);
  const initcode = bytes(artifacts[issuer.template].initcode);
  const tokenRuntime = initcode.subarray(initcode.length - artifacts[issuer.template].runtimeBytes);
  chain.code.set(toHex(cfg.verifier), verifierCode);
  chain.code.set(toHex(factory), factoryCode);
  chain.blocks.pop();
  await chain.mine([]); // The factory and verifier are deployed before the issuer creates a token.
  chain.code.set(toHex(token), tokenRuntime);
  const mintTopic = HE(new TextEncoder().encode('Transfer(address,address,uint256)'));
  const creation = bytes(issuer.raw);
  chain.coldCall = async () => [{address: token, topics: [mintTopic, new Uint8Array(32), addressWord(bytes(issuer.args.holder))],
    data: u256(BigInt(issuer.args.initialSupply))}];
  await chain.mine([creation]);
  const slot = (address: Uint8Array) => beInt(HE(addressWord(address), new Uint8Array(32)));
  const roles = new Map([[slot(vault), 3n], [slot(recovery), 4n]]);
  chain.accountSlots.set(toHex(factory), roles);
  chain.code.set(toHex(recovery), recoveryCode);
  const activation = await signTx(payer, {chainId: cfg.chainId, nonce: 1n, gas: 900_000n, to: factory, data: Uint8Array.of(1),
    value: 0n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n});
  chain.coldCall = async () => [{address: factory, topics: [TOPIC.ERC20Activated, addressWord(token), addressWord(vault), addressWord(recovery)],
    data: concat(chain.domain, HE(chain.vaultCode), HE(recoveryCode))}];
  await chain.mine([activation.raw]);
  await chain.mine([]);
  const network: IssuerNetwork = {chainId: cfg.chainId, executionGenesis: cfg.executionGenesis, rootGenesis: cfg.rootGenesis,
    semanticProfileHash: cfg.semanticProfileHash, receiptRule: RECEIPT_RULE_V2, factory, factoryRuntimeHash: HE(factoryCode), factoryBlock: 1n,
    vaultInitcodeHash, recoveryInitcodeHash};
  const gammaResult = (gamma: Uint8Array) => '0x' + toHex(concat(u256(32), u256(gamma.length), gamma, new Uint8Array((32 - gamma.length % 32) % 32)));
  const gammaReturn = gammaResult(chain.gamma);
  const rpc: JsonRpc = { call: async <T>(method: string, params: unknown[]) => {
    if (method === 'eth_call') return gammaReturn as T;
    return chain.call<T>(method, params);
  } };
  return {root, chain, cfg, rpc, network, token, creation, activation, gammaResult, vault, recovery,
    issuer, factory, vaultInitcodeHash, recoveryInitcodeHash, roles, slot};
}
