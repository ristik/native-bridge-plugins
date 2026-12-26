import assert from 'node:assert/strict';
import { UnicityCertificate } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicityCertificate.js';
import { UnicitySeal } from '@unicitylabs/state-transition-sdk/lib/api/bft/UnicitySeal.js';
import { array, cArr, cBytes, cTag, cUint, raw, scanNative, tagContent } from '../../src/nb2/cbor.js';
import { TAG } from '../../src/nb2/config.js';
import { decodeUc } from '../../src/nb2/trust.js';
import { nextEpoch } from '../rootfixture.js';
import type { TrustInput } from '../../src/trust.js';
import { roundNow, type FakeAggregator, type FakeChain, type Root } from './world.js';

/** Evidence written under wire version 0x0101, with today's. No signature covers the version. */
export function currentVersion(evidence: Uint8Array): Uint8Array {
  assert.deepEqual([...evidence.slice(4, 6)], [1, 1]);
  return Uint8Array.from(evidence, (byte, i) => i === 5 ? 2 : byte);
}

export const successor = (root: Root, start: bigint) => nextEpoch({ ...root, entries: [root.trust.history.tip!.encode()] }, start, 4, 55);

/** The root chain moves one epoch on: a new committee, known to the aggregator and not yet imported by the EVM (`chain.importEpoch`). */
export async function nextRoot(w: { root: Root; chain: FakeChain; agg: FakeAggregator }): Promise<Root> {
  const held = w.chain.certificateAuthority?.root ?? w.root;
  const entries = held.trust.history.entries.map((e) => e.encode());
  const next = await nextEpoch({ ...held, entries }, roundNow() + 1n, 4, 60 + entries.length);
  Object.assign(w.agg, { root: next, epoch: next.trust.history.tip!.epoch });
  return next;
}

/** The root chain moves one epoch on and the EVM imports it. Offer the result to the wallet. */
export async function nextRootEpoch(w: { root: Root; chain: FakeChain; agg: FakeAggregator }): Promise<TrustInput> {
  const next = await nextRoot(w);
  await w.chain.importEpoch(next);
  return next.trust;
}

export async function withSeal(proof: Uint8Array, root: Root, round: bigint | undefined, signerCount: number, epoch?: bigint): Promise<Uint8Array> {
  const fields = array(tagContent(scanNative(proof), TAG.inclusion), 5);
  const uc = decodeUc(raw(proof, fields[4]));
  const old = uc.unicitySeal;
  const seal = await UnicitySeal.create(old.networkId, round ?? old.rootChainRoundNumber, epoch ?? old.epoch, old.timestamp,
    old.previousHash, old.hash, new Map(root.signers.slice(0, signerCount)));
  const candidate = new UnicityCertificate(uc.inputRecord, uc.technicalRecordHash, uc.shardConfigurationHash,
    uc.shardTreeCertificate, uc.unicityTreeCertificate, seal);
  return cTag(TAG.inclusion, cArr(...fields.slice(0, 4).map((field) => raw(proof, field)), candidate.toCBOR()));
}

export const withoutQuorum = (proof: Uint8Array, root: Root, future: boolean): Promise<Uint8Array> =>
  withSeal(proof, root, future ? 1_000_100n : undefined, 1);

/** Exact outer framing and request binding, with deliberately invalid inner proof data. */
export function framedProof(request: Uint8Array, length: number): Uint8Array {
  const frame = (n: number) => cTag(TAG.inclusion, cArr(cUint(1), request, cUint(0), cBytes(new Uint8Array(31)), cBytes(new Uint8Array(n))));
  const padded = frame(32_768);
  const proof = frame(32_768 + length - padded.length);
  assert.equal(proof.length, length);
  return proof;
}
