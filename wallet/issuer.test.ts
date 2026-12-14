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
