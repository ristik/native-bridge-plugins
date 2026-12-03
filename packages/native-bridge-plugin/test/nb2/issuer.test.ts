import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { concat, eq, toHex } from '../../src/bytes.js';
import { addressWord } from '../../src/nb2/abi.js';
import { ERC20_PROFILE_HASH, NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { beInt, u256 } from '../../src/nb2/cbor.js';
import { configIdentities, decodeConfig, domainOf, encodeConfig, PRODUCTION_PARAMS } from '../../src/nb2/config.js';
import { HE } from '../../src/nb2/crypto.js';
import { TOPIC } from '../../src/nb2/deposit.js';
import { erc20Create2 } from '../../src/nb2/erc20.js';
import { decodeSignedTx, LocalKeySigner, signTx } from '../../src/nb2/evm.js';
import { discoverIssuer } from '../../src/nb2/issuer-rpc.js';
import { deriveIssuerAdmission, RECEIPT_RULE_V2, type IssuerAdmissionPolicy, type IssuerIdentity, type IssuerNetwork } from '../../src/nb2/issuer.js';
import { issuerDisplay, issuerInitcode, verifyIssuerCreation, verifyIssuerInitcode, type IssuerTemplate } from '../../src/nb2/issuer-template.js';
import { rlpBytes, rlpDecode, rlpList, rlpUintEnc } from '../../src/nb2/rlp.js';

import { EvmReader, type JsonRpc } from '../../src/nb2/rpc.js';
import { FakeChain, makeConfig, setup } from './world.js';

const read = (file: string) => JSON.parse(readFileSync(new URL(`../../../../protocol/issuer/${file}`, import.meta.url), 'utf8'));
const vectors = read('test-cases.json');
const artifacts = read('templates-v1.json').templates;
const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex.slice(2), 'hex'));
const chain = BigInt(vectors.chainId);

for (const vector of vectors.creation) {
  test(`issuer creation verifies ${vector.template} and rejects altered inputs`, () => {
    const raw = bytes(vector.raw);
    const runtime = bytes(vector.runtime);
    const token = bytes(vector.token);
    const {template, args} = verifyIssuerCreation(raw, chain, token, runtime);
    const capped = template === 'CappedMintToken';
    assert.equal(template, vector.template);
    assert.deepEqual(args.name, bytes(vector.args.name));
    assert.deepEqual(args.holder, bytes(vector.args.holder));
    assert.equal(args.initialSupply, BigInt(vector.args.initialSupply));
    assert.deepEqual(issuerDisplay(args), {name: vector.args.displayName ?? undefined, symbol: 'SAME', decimals: 18});
    assert.deepEqual(args.mint, capped ? {cap: BigInt(vector.args.cap), minter: bytes(vector.args.minter)} : undefined);
    const {request} = decodeSignedTx(raw);
    const prefix = bytes(artifacts[template].initcode);
    assert.deepEqual(issuerInitcode(template, prefix, args), request.data);

    assert.throws(() => verifyIssuerCreation(raw, chain + 1n, token, runtime), /another chain/);
    assert.throws(() => verifyIssuerCreation(raw, chain, new Uint8Array(20), runtime), /different token address/);
    assert.throws(() => verifyIssuerCreation(raw, chain, token, new Uint8Array(32)), /published template/);
    assert.throws(() => verifyIssuerCreation(raw.subarray(0, -1), chain, token, runtime), /malformed creation/);
    const fields = rlpDecode(raw.subarray(1)).kids.map(item => item.raw);
    for (const [index, changed] of [[5, rlpBytes(token)], [6, rlpUintEnc(1n)]] as const) {
      const wrong = fields.slice();
      wrong[index] = changed;
      assert.throws(() => verifyIssuerCreation(concat(Uint8Array.of(2), rlpList(wrong)), chain, token, runtime), /direct CREATE.*zero value/);
    }
    const mutate = (index: number, value: number) => {
      const input = request.data.slice();
      input[index] = value;
      return input;
    };
    const abiLength = 32 + (capped ? 192 : 128);
    for (const invalid of [mutate(0, request.data[0] ^ 1), mutate(prefix.length + 31, 1),
      mutate(prefix.length + 64, 1), mutate(prefix.length + abiLength - 1, 65),
      mutate(request.data.length - 1, 1), concat(request.data, Uint8Array.of(0))]) {
      assert.throws(() => verifyIssuerInitcode(invalid, runtime), /issuer token/);
    }
    assert.throws(() => issuerInitcode(template, prefix, {...args, holder: new Uint8Array(20)}), /constructor arguments/);
    assert.throws(() => issuerInitcode(template, prefix, {...args, symbol: new Uint8Array(17)}), /constructor arguments/);
    if (args.mint) {
      assert.throws(() => issuerInitcode(template, prefix, {...args, mint: {...args.mint!, cap: args.initialSupply - 1n}}), /constructor arguments/);
    }
  });
}

function admissionFixture() {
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
    walletRevision: vector.walletRevision, generationProfile: bytes(vector.generationProfile),
    measurements: {FixedSupplyToken: {...vector.measured, ranges: vector.measured.ranges.map(
      (row: {execution: string; maxGas: string}) => ({...row, execution: BigInt(row.execution), maxGas: BigInt(row.maxGas)}))}},
  };
  return {identity, policy};
}

test('issuer admission uses its template measurement and binds the network, token and recovery rows', () => {
  const {identity, policy} = admissionFixture();
  const admitted = deriveIssuerAdmission(identity, policy);
  assert.equal(admitted.expectedBinding, vectors.admission.expectedBinding);
  assert.equal(admitted.envelope.binding.token, vectors.creation[0].token);
  assert(!eq(bytes(vectors.creation[1].token), identity.token));
  const capped = {...identity, template: 'CappedMintToken' as IssuerTemplate};
  assert.throws(() => deriveIssuerAdmission(capped, policy), /no measured limits/);
  const measured = policy.measurements.FixedSupplyToken!;
  const ranges = measured.ranges.filter(r => !(r.max.entry === 'run' && r.max.receiptBytes > 0));
  assert.throws(() => deriveIssuerAdmission(identity, {...policy, measurements: { FixedSupplyToken: {...measured, ranges} }}),
    /do not cover the required recovery calls/);
});

test('address-only import authenticates the creation, activation and both registry roles', async () => {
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
  const chain = await FakeChain.create(root, cfg, PRODUCTION_PARAMS);
  chain.fund(payer.address, 100_000_000n);
  const initcode = bytes(artifacts[issuer.template].initcode);
  const tokenRuntime = initcode.subarray(initcode.length - artifacts[issuer.template].runtimeBytes);
  chain.code.set(toHex(token), tokenRuntime);
  chain.code.set(toHex(cfg.verifier), verifierCode);
  chain.code.set(toHex(factory), factoryCode);
  chain.code.set(toHex(recovery), recoveryCode);
  const mintTopic = HE(new TextEncoder().encode('Transfer(address,address,uint256)'));
  const creation = bytes(issuer.raw);
  chain.coldCall = async () => [{address: token, topics: [mintTopic, new Uint8Array(32), addressWord(bytes(issuer.args.holder))],
    data: u256(BigInt(issuer.args.initialSupply))}];
  await chain.mine([creation]);
  const slot = (address: Uint8Array) => beInt(HE(addressWord(address), new Uint8Array(32)));
  const roles = new Map([[slot(vault), 3n], [slot(recovery), 4n]]);
  chain.accountSlots.set(toHex(factory), roles);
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
  const evm = new EvmReader(rpc);
  const result = await discoverIssuer(evm, root.trust, network, token);
  assert.deepEqual(result.creationTx, HE(creation));
  assert.deepEqual(result.activationTx, activation.hash);
  assert.equal(result.activationBlock, 3n);
  assert.equal(result.cfg.Qmax, cfg.Qmax);
  assert.deepEqual(result.domain, chain.domain);
  assert.deepEqual(result.vault, vault);
  assert.deepEqual(result.recovery, recovery);
  assert.equal(result.symbol, 'SAME');
  await assert.rejects(discoverIssuer(evm, root.trust, network, token, {creationTx: activation.hash}), /log|receipt/i);
  await assert.rejects(discoverIssuer(evm, root.trust, network, token, {activationTx: HE(creation)}), /log|receipt/i);

  const wrongGamma = gammaResult(encodeConfig({...cfg, Qmax: cfg.Qmax - 1n}));
  const forgedConfig: JsonRpc = { call: async <T>(method: string, params: unknown[]) =>
    method === 'eth_call' ? wrongGamma as T : rpc.call<T>(method, params) };
  await assert.rejects(discoverIssuer(new EvmReader(forgedConfig), root.trust, network, token), /pair or domain/);
  let finalized = '0x1';
  const lagging: JsonRpc = { call: async <T>(method: string, params: unknown[]) =>
    method === 'eth_getBlockByNumber' && params[0] === 'finalized' ? {number: finalized} as T : rpc.call<T>(method, params) };
  await assert.rejects(discoverIssuer(new EvmReader(lagging), root.trust, network, token), /creation is not finalized/);
  finalized = '0x2';
  await assert.rejects(discoverIssuer(new EvmReader(lagging), root.trust, network, token), /activation is not finalized/);
  const fakeRaw: JsonRpc = { call: async <T>(method: string, params: unknown[]) =>
    method === 'eth_getRawTransactionByBlockHashAndIndex' ? issuer.raw.slice(0, -2) as T : rpc.call<T>(method, params) };
  await assert.rejects(discoverIssuer(new EvmReader(fakeRaw), root.trust, network, token), /certified transaction block body/);
  const options = {...(await setup()).options('issuer holder'), rpc, trust: root.trust, unsafeTestTrust: false, refreshTrust: async () => root.trust};
  const {policy} = admissionFixture();
  const admitted = deriveIssuerAdmission(result, {...policy, network});
  const pins = {...options.pins, gamma: chain.gamma, build: 'production' as const, deploymentBlock: result.activationBlock,
    vaultRuntimeCodeHash: result.vaultRuntime, maxEncodedTxBytes: 524_288n, userGasLimit: 24_000_000n,
    sealSpacingBlocks: policy.sealSpacingBlocks, b1Admission: admitted,
    erc20: {factory, factoryRuntimeHash: network.factoryRuntimeHash, vaultInitcodeHash, recoveryInitcodeHash, activationTx: result.activationTx,
      payoutLogs: admitted.payoutLogs, issuer: {policy: {...policy, network}, creationTx: result.creationTx}}};
  const wallet = await NativeBridgeV2.open({...options, pins});
  assert.equal(wallet.issuerMetadata()?.symbol, 'SAME');
  assert.throws(() => wallet.planDeposit(cfg.Qmax + 1n, new Uint8Array(33), cfg.Qmax + 1n), /liability cap/);
  await assert.rejects(NativeBridgeV2.open({...options, pins: {...pins, erc20: {...pins.erc20, issuer: undefined}}}),
    /pinned receipt-rule-v2 network profile/);

  await assert.rejects(discoverIssuer(evm, root.trust, network, token, {activationTx: new Uint8Array(32)}), /receipt/i);
  roles.set(slot(recovery), (1n << 248n) + 4n);
  await chain.mine([]);
  await chain.mine([]);
  await assert.rejects(discoverIssuer(evm, root.trust, network, token), /not registered/);
  roles.set(slot(recovery), 4n);
  chain.code.set(toHex(token), Uint8Array.of(0x01));
  await chain.mine([]);
  await chain.mine([]);
  await assert.rejects(discoverIssuer(evm, root.trust, network, token), /runtime is outside the published templates/);
});
