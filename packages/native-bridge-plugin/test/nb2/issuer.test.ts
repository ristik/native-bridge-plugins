import assert from 'node:assert/strict';
import { test } from 'node:test';

import { concat, eq, toHex } from '../../src/bytes.js';
import { NativeBridgeV2 } from '../../src/nb2/bridge.js';
import { encodeConfig } from '../../src/nb2/config.js';
import { HE } from '../../src/nb2/crypto.js';
import { decodeSignedTx } from '../../src/nb2/evm.js';
import { discoverIssuer } from '../../src/nb2/issuer-rpc.js';
import { deriveIssuerAdmission } from '../../src/nb2/issuer.js';
import { issuerDisplay, issuerInitcode, verifyIssuerCreation, verifyIssuerInitcode, type IssuerTemplate } from '../../src/nb2/issuer-template.js';
import { quoteErc20Call } from '../../src/nb2/recovery-cost.js';
import { rlpBytes, rlpDecode, rlpList, rlpUintEnc } from '../../src/nb2/rlp.js';

import { EvmReader, type JsonRpc } from '../../src/nb2/rpc.js';
import { setup } from './world.js';

import { admissionFixture, artifacts, bytes, certifiedIssuerFixture, vectors } from './issuer-fixture.js';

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

test('issuer recovery prices the exact common calldata ceiling', () => {
  const {identity, policy} = admissionFixture();
  const boundary = vectors.calldataBoundary;
  const admitted = deriveIssuerAdmission(identity, {...policy, ingress: {...policy.ingress, calldataBytes: boundary.network}});
  const limits = {chainId: identity.cfg.chainId, maxNonce: 100n, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
    balance: 0n, feeBudget: 0n, signedBytes: policy.ingress.signedBytes, gas: BigInt(policy.ingress.gas),
    calldataBytes: Math.min(boundary.payer, admitted.envelope.binding.ingress.calldataBytes)};
  assert(quoteErc20Call(boundary.network, BigInt(boundary.gas), limits));
  assert.equal(quoteErc20Call(boundary.network + 1, BigInt(boundary.gas), limits), null);
});

test('address-only import authenticates the creation, activation and both registry roles', async () => {
  const {root, chain, cfg, rpc, network, token, creation, activation, gammaResult, vault, recovery,
    issuer, factory, vaultInitcodeHash, recoveryInitcodeHash, roles, slot} = await certifiedIssuerFixture();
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
