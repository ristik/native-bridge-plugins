import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { discoverIssuer, EvmReader, HttpJsonRpc, inspectIssuerCreation, LocalKeySigner, WalletError } from '../packages/native-bridge-plugin/src/nb2/index.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { admissionFixture, certifiedIssuerFixture } from '../packages/native-bridge-plugin/test/nb2/issuer-fixture.js';
import { DEFAULT_ISSUER_FEE_CAPS, issuerSend, waitForIssuerEvidence } from './issuer.js';

for (const scenario of ['retry', 'accepted', 'busy', 'limit'] as const) test(`issuer send after gateway throttling: ${scenario}`, async t => {
  const { policy } = admissionFixture();
  const signer = new LocalKeySigner(new Uint8Array(32).fill(41));
  const sign = t.mock.method(signer, 'signTransaction');
  const sends: string[] = [];
  const reads: string[] = [];
  const waits: number[] = [];
  const messages: string[] = [];
  const events: string[] = [];
  let hash = '';
  const rpc = new HttpJsonRpc('http://gateway', { fetch: async (_url, init) => {
    const { method, params } = JSON.parse(String(init?.body));
    if (method === 'eth_sendRawTransaction') {
      events.push('send');
      sends.push(params[0]);
      hash = '0x' + Buffer.from(HE(Buffer.from(params[0].slice(2), 'hex'))).toString('hex');
      if (sends.length === 1 || scenario === 'limit') {
        return new Response('transaction relay busy before broadcast', {
          status: scenario === 'busy' ? 503 : 429, headers: { 'Retry-After': scenario === 'limit' ? '61' : '1' },
        });
      }
      return Response.json({ result: hash });
    }
    assert.equal(method, 'eth_getTransactionReceipt');
    events.push('receipt');
    reads.push(params[0]);
    return Response.json({ result: scenario === 'accepted' ? { transactionHash: hash } : null });
  } });
  const evm = new EvmReader(rpc);
  const nonce = t.mock.method(evm, 'nonce', async () => 3n);
  t.mock.method(evm, 'fees', async () => ({ baseFee: 10n, priority: 1n }));
  t.mock.method(evm, 'estimateGas', async () => ({ gas: 50_000n }));
  const send = issuerSend(evm, policy, signer, policy.network.factory, Uint8Array.of(1), DEFAULT_ISSUER_FEE_CAPS,
    line => messages.push(line), async ms => { events.push('wait'); waits.push(ms); });
  if (scenario === 'limit') {
    await assert.rejects(send, (error: Error) => error.message.includes('retry limit') && error.message.includes(hash));
  } else {
    assert.equal('0x' + Buffer.from((await send).hash).toString('hex'), hash);
  }
  assert.equal(nonce.mock.callCount(), 1);
  assert.equal(sign.mock.callCount(), 1);
  assert.deepEqual(sends, scenario === 'accepted' ? [sends[0]] : [sends[0], sends[0]]);
  assert.deepEqual(reads, scenario === 'limit' ? [hash, hash] : [hash]);
  assert.deepEqual(waits, scenario === 'accepted' ? [] : [scenario === 'limit' ? 61_000 : 1_000]);
  assert.equal(messages.some(line => line.includes('Waiting') && line.includes(hash)), scenario !== 'accepted');
  assert.deepEqual(events, scenario === 'accepted' ? ['send', 'receipt'] :
    ['send', 'receipt', 'wait', 'send', ...(scenario === 'limit' ? ['receipt'] : [])]);
});

test('issuer commands wait for a certified head covering creation and activation', async () => {
  const {root, chain, rpc, network, token, creation, activation} = await certifiedIssuerFixture();
  const evm = new EvmReader(rpc);
  const [activationBlock, successor] = chain.blocks.splice(3);
  const creationTx = HE(creation);
  assert.equal(await evm.isFinalizedBlock(2n, chain.blocks[2].hash), true);

  let reads = 0;
  const created = await waitForIssuerEvidence(() => {
    if (++reads === 2) chain.blocks.push(activationBlock);
    return inspectIssuerCreation(evm, root.trust, network, token, creationTx);
  }, 10_000, 0);
  assert.equal(reads, 2);
  assert.equal(created.head.header.number, created.creationBlock);
  assert.deepEqual(created.creationTx, creationTx);

  assert.equal(await evm.isFinalizedBlock(3n, activationBlock.hash), true);
  reads = 0;
  const exported = await waitForIssuerEvidence(() => {
    if (++reads === 2) chain.blocks.push(successor);
    return discoverIssuer(evm, root.trust, network, token);
  }, 10_000, 0);
  assert.equal(reads, 2);
  assert.equal(exported.activationBlock, 3n);
  assert.deepEqual(exported.activationTx, activation.hash);
});

test('issuer commands retry an older head even when the receipt is already certified', async t => {
  const {root, rpc, network, token, creation, activation} = await certifiedIssuerFixture();
  const creationTx = HE(creation);
  for (const [phase, height] of [['creation', 2n], ['activation', 3n]] as const) {
    await t.test(phase, async t => {
      const evm = new EvmReader(rpc);
      const currentHeight = evm.blockNumber.bind(evm);
      let samples = 0;
      t.mock.method(evm, 'blockNumber', () => ++samples === 1 ? Promise.resolve(height) : currentHeight());
      const result = await waitForIssuerEvidence(async () => {
        try {
          return await (phase === 'creation'
            ? inspectIssuerCreation(evm, root.trust, network, token, creationTx)
            : discoverIssuer(evm, root.trust, network, token));
        } catch (error) {
          assert(error instanceof WalletError);
          assert.equal(error.reason, 'Unconfirmed');
          assert.match(error.message, new RegExp(`authenticated head has not reached ${phase} block ${height}`));
          throw error;
        }
      }, 10_000, 0);
      // The old head was sampled while the original receipt and its certifying child were both served.
      assert.equal(samples, 2);
      if ('head' in result) {
        assert.equal(result.creationBlock, height);
        assert(result.head.header.number >= height);
      } else {
        assert.equal(result.activationBlock, height);
        assert.deepEqual(result.activationTx, activation.hash);
      }
    });
  }
});

test('a valid certificate for a different block fails issuer inspection without retrying', async () => {
  const {root, chain, cfg, rpc, network, token, creation} = await certifiedIssuerFixture();
  const evm = new EvmReader(rpc);
  const wrongBlock = chain.blocks[1];
  assert.deepEqual((await evm.certifiedExecutionAt(cfg, root.trust, 1n)).hash, wrongBlock.hash);
  assert(wrongBlock.uc);
  chain.blocks.splice(3);
  await chain.mine([], wrongBlock.uc); // The child commits a valid UC for block 1 instead of creation block 2.
  await chain.mine([]);

  let reads = 0;
  await assert.rejects(waitForIssuerEvidence(() => {
    reads++;
    return inspectIssuerCreation(evm, root.trust, network, token, HE(creation));
  }, 10_000), {rule: 'DepositHeader', message: /not the certified block/});
  assert.equal(reads, 1);
});

test('the issuer evidence deadline interrupts both a pending retry and an in-flight read', async () => {
  const pending = new WalletError('CompanionUnknown', 'block 12 has no canonical child');
  await assert.rejects(waitForIssuerEvidence(async () => { throw pending; }, 10, 30_000),
    {message: /timed out.*authenticated head.*block 12/i, cause: pending});
  await assert.rejects(waitForIssuerEvidence(signal => delay(30_000, undefined, {signal}), 10),
    /timed out.*authenticated head/i);
});

test('invalid issuer evidence is immediately rejected', async () => {
  const invalid = new WalletError('BadDeployment', 'runtime is outside the published templates');
  await assert.rejects(waitForIssuerEvidence(async () => { throw invalid; }, 10_000), error => error === invalid);
});
