import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { InputRecord } from '@unicitylabs/state-transition-sdk/lib/api/bft/InputRecord.js';
import { ShardTreeCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/ShardTreeCertificate.js';
import { UnicityCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicityCertificate.js';
import { HashStep, UnicityTreeCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicityTreeCertificate.js';
import { CborDeserializer as D } from '@unicitylabs/state-transition-sdk/lib/serialization/cbor/CborDeserializer.js';
import { CborSerializer as C } from '@unicitylabs/state-transition-sdk/lib/serialization/cbor/CborSerializer.js';
import { VerificationStatus } from '@unicitylabs/state-transition-sdk/lib/verification/VerificationStatus.js';

import { concat } from '../src/bytes.js';
import { BridgeQuorumRule, certificateFailure, verifyPartitionCertificate } from '../src/trust.js';
import { decodeUc, ucCheck } from '../src/nb2/trust.js';
import { makeRoot, makeUc, signer, type UcSpec } from './rootfixture.js';

function duplicateWitness(uc: UnicityCertificate): Uint8Array {
  const certificate = D.decodeArray(D.decodeTag(uc.toCBOR()).data, 7);
  const seal = D.decodeArray(D.decodeTag(certificate[6]).data, 8);
  const witnesses = D.decodeMap(seal[7]);
  // Encode the duplicate directly so the map constructor cannot remove it.
  seal[7] = concat(Uint8Array.of(0xa0 + witnesses.length + 1), ...witnesses.flatMap(w => [w.key, w.value]),
    witnesses[0].key, witnesses[0].value);
  certificate[6] = C.encodeTag(39005n, C.encodeArray(...seal));
  return C.encodeTag(39001n, C.encodeArray(...certificate));
}

export async function cases() {
  const root = await makeRoot(2, 4, 10, [4, 3, 2, 1]);
  const spec: UcSpec = {
    partition: 8, conf: new Uint8Array(32).fill(1), epochIr: 1n, rootEpoch: 2n, round: 200n,
    timestamp: 1_700_000_000n, stateHash: new Uint8Array(32), blockHash: new Uint8Array(32).fill(2), signers: 2,
  };
  const make = (change: Partial<UcSpec>) => makeUc(root, { ...spec, ...change });
  const good = await make({});
  const { inputRecord, technicalRecordHash, shardConfigurationHash, shardTreeCertificate, unicityTreeCertificate, unicitySeal } = good;
  const change = (ir: InputRecord, tr = technicalRecordHash, shard = shardTreeCertificate, tree = unicityTreeCertificate) =>
    new UnicityCertificate(ir, tr, shardConfigurationHash, shard, tree, unicitySeal);
  const summary = (n: number) => new InputRecord(200n, 1n, null, spec.stateHash, new Uint8Array(n), spec.timestamp, spec.blockHash, 0n, null);
  const step = new HashStep(7n, new Uint8Array(32).fill(1));
  const extra = (n: number): UcSpec['extra'] => Array.from({ length: n }, (_, i) => [`other-${i}`, signer(100 + i)]);
  const vectors = [
    ['weighted threshold', good, 'OK'],
    ['one vote below threshold', await make({ signers: 1, extra: [root.signers[2]] }), 'ErrQuorumNotMet'],
    ['unknown signer', await make({ signers: 1, extra: [['unknown', signer(99)]] }), 'ErrQuorumNotMet'],
    ['wrong key', await make({ signers: 1, extra: [[root.signers[1][0], signer(99)]] }), 'ErrQuorumNotMet'],
    ['wrong partition', await make({ partition: 7 }), 'ErrCertStructure'],
    ['wrong shard', await make({ shard: { bytes: Uint8Array.of(0x40), siblings: [new Uint8Array(32)] } }), 'ErrCertStructure'],
    ['foreign network', await make({ network: 4 }), 'ErrSealNetwork'],
    ['before genesis', await make({ rootEpoch: 1n }), 'ErrSealEpoch'],
    ['future epoch', await make({ rootEpoch: 3n }), 'ErrNoEntryForEpoch'],
    ['sixteen witnesses', await make({ extra: extra(14) }), 'OK'],
    ['seventeen witnesses', await make({ extra: extra(15) }), 'ErrCertStructure'],
    ['empty signer', await make({ extra: [['', signer(99)]] }), 'ErrCertStructure'],
    ['128-byte signer', await make({ extra: [['é'.repeat(64), signer(99)]] }), 'OK'],
    ['overlong signer', await make({ extra: [['é'.repeat(65), signer(99)]] }), 'ErrCertStructure'],
    ['changed technical record', change(inputRecord, new Uint8Array(32)), 'ErrSealRoot'],
    ['short technical record', change(inputRecord, new Uint8Array(31)), 'ErrCertStructure'],
    ['changed path', change(inputRecord, technicalRecordHash, shardTreeCertificate, new UnicityTreeCertificate(8n, [step])), 'ErrSealRoot'],
    ['too many steps', change(inputRecord, technicalRecordHash, shardTreeCertificate, new UnicityTreeCertificate(8n, Array(33).fill(step))), 'ErrCertStructure'],
    ['wrong sibling count', change(inputRecord, technicalRecordHash, new ShardTreeCertificate(shardTreeCertificate.shard, [step.hash])), 'ErrCertStructure'],
    ['long summary', change(summary(257)), 'ErrCertStructure'],
    ['oversized certificate', change(summary(24_576)), 'ErrCertStructure'],
    ['bad input record', await make({ blockHash: null }), 'ErrCertStructure'],
    ['bad seal time', await make({ timestamp: 1n }), 'ErrCertStructure'],
    ['bad root', await make({ sealHash: new Uint8Array(32) }), 'ErrSealRoot'],
  ] as const;
  return { root, vectors, duplicate: duplicateWitness(good) };
}

test('the upstream rules reproduce the recorded fork verdicts on the same certificates', async () => {
  const { root, vectors, duplicate } = await cases();
  const digest = createHash('sha256').update(root.bundle);
  for (const [name, uc, expected] of vectors) {
    const bytes = uc.toCBOR();
    digest.update(bytes);
    const trace = await verifyPartitionCertificate(root.trust.history, uc, 8n);
    const verdict = trace.status === VerificationStatus.OK ? 'OK' : certificateFailure(trace);
    // Network and shard are checked by the bridge before the SDK rules.
    if (name === 'foreign network') assert.equal(verdict, 'ErrSealEpoch', name);
    else if (name === 'wrong shard') assert.equal(verdict, 'OK', name);
    else assert.equal(verdict, expected, name);
    const checked = ucCheck(root.trust, uc, 8, Uint8Array.of(0x80));
    if (expected === 'OK') await checked;
    else await assert.rejects(checked, { rule: expected.slice(3) }, name);
  }
  assert.throws(() => UnicityCertificate.fromCBOR(duplicate));
  assert.throws(() => decodeUc(duplicate), { rule: 'UnsupportedCertificateEncoding' });
  // SHA-256 of the bundle followed by the certificate bytes in order, recorded with c5840ef.
  assert.equal(digest.update(duplicate).digest('hex'), '042e327d478e3250b51d1278c6d9fb91e98364fa2052f0a3834794d74f45ea19');
});

test('proof consolidation retains the bridge witness ceiling', async () => {
  const { root, vectors } = await cases();
  const rule = new BridgeQuorumRule();
  for (const [name, uc, expected] of vectors) {
    if (name !== 'sixteen witnesses' && name !== 'seventeen witnesses' && name !== 'overlong signer') continue;
    const result = await rule.verify(root.trust.history.tip!, uc.unicitySeal);
    assert.equal(result.status === VerificationStatus.OK ? 'OK' : certificateFailure(result), expected, name);
  }
});
