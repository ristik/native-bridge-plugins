import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { discoverIssuer, EvmReader, inspectIssuerCreation, WalletError } from '../packages/native-bridge-plugin/src/nb2/index.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { certifiedIssuerFixture } from '../packages/native-bridge-plugin/test/nb2/issuer-fixture.js';
import { waitForIssuerEvidence } from './issuer.js';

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
