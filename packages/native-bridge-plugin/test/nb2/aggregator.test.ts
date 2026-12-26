/** The requests for newer proofs of a token, through the SDK's real client against a fake HTTP transport. */
import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';

import { ShardId } from '@unicitylabs/state-transition-sdk/lib/api/bft/ShardId.js';
import { AggregatorClient } from '@unicitylabs/state-transition-sdk/lib/api/AggregatorClient.js';
import { ShardRouting } from '@unicitylabs/state-transition-sdk/lib/consolidation/ShardRouting.js';

import { eq, toHex } from '../../src/bytes.js';
import { renewProofs, SdkAggregator } from '../../src/nb2/aggregator.js';
import { cArr, cUint, u256 } from '../../src/nb2/cbor.js';
import { HU } from '../../src/nb2/crypto.js';
import { encodeProof, parseInclusionProof, signaturePredicate, stateId, type InclusionProof } from '../../src/nb2/token.js';
import { localOwner } from '../../src/nb2/tokenops.js';
import { decodeUc } from '../../src/nb2/trust.js';
import { AGG_PARTITION, key, makeRoot, makeUc } from './world.js';

const root = await makeRoot();
const source = signaturePredicate(localOwner(key('renewal')).publicKey);
const certificate = (name: string) => makeUc(root, AGG_PARTITION, HU(key(name)), HU(key(`${name} block`)), 1_800_000_000n);
const old = await certificate('old');
/** Proofs of `n` certified transactions, as a token holds them. */
const held: InclusionProof[] = Array.from({ length: 260 }, (_, i) => ({ t: 1_700_000_000n, bitmap: new Uint8Array(32), siblings: [], uc: old,
  cd: { source, sourceHash: HU(u256(BigInt(i))), txHash: HU(u256(BigInt(i + 1000))), deadline: null, unlock: new Uint8Array(65) } }));
const idOf = ({ cd }: InclusionProof) => stateId(cd.source, cd.sourceHash);

interface Request { url: string; method: string; states: string[]; stateRoot?: string }
type Answer = { result: unknown } | { error: { code: number; message: string; data?: unknown } } | { status: number };

/** Aggregators by URL. Each proves every state again under its current certificate, unless `fault` answers. */
function serve(t: TestContext, certificates: Record<string, Uint8Array>, fault?: (r: Request, signal: AbortSignal) => Answer | undefined | Promise<Answer>) {
  const proofs = new Map(held.map((proof) => [toHex(idOf(proof)), proof]));
  const requests: Request[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const { id, method, params } = JSON.parse(init.body as string);
    const states: string[] = params.stateIds ?? [params.stateId];
    const request = { url, method, states, stateRoot: params.stateRoot };
    requests.push(request);
    const answer = (state: string) => toHex(cArr(cUint(7), encodeProof({ ...proofs.get(state)!, uc: certificates[url] })));
    const reply = await fault?.(request, init.signal!) ??
      { result: method === 'get_inclusion_proofs.v1' ? { proofs: states.map(answer) } : answer(states[0]) };
    return 'status' in reply ? new Response('', { status: reply.status }) : Response.json({ jsonrpc: '2.0', id, ...reply });
  });
  return requests;
}
const raw = (proofs: InclusionProof[]) => proofs.map(encodeProof);
/** Every renewed proof certifies the transaction that was asked for, under the given certificate. */
function check(renewed: Uint8Array[], asked: InclusionProof[], certificateOf: (i: number) => Uint8Array): void {
  assert.equal(renewed.length, asked.length);
  for (const [i, proof] of renewed.map(parseInclusionProof).entries()) {
    assert.deepEqual(proof.cd, asked[i].cd);
    assert.ok(eq(proof.uc, certificateOf(i)), `proof ${i}`);
  }
}

const URLS = ['http://left.test/', 'http://right.test/'];
const sharded = () => new ShardRouting({ scheme: ['0', '1'].map((bits) => ShardId.fromBits(bits)),
  endpoints: URLS.map((url, i) => ({ client: new AggregatorClient(url), shard: ShardId.fromBits(String(i)) })) });
const shardOf = (proof: InclusionProof) => idOf(proof)[0] >> 7;

test('the proofs of a token are asked for with one request a shard and come back in order', async (t) => {
  const certificates = Object.fromEntries(await Promise.all(URLS.map(async (url) => [url, await certificate(url)] as const)));
  const requests = serve(t, certificates);
  const token = held.slice(0, 12);
  const shards = token.map(shardOf);
  assert.ok(shards.includes(0) && shards.includes(1) && shards.indexOf(1) < shards.lastIndexOf(0), 'the shards alternate');
  check(await renewProofs(sharded(), raw(token), root.trust), token, (i) => certificates[URLS[shards[i]]]);
  assert.deepEqual(requests.map(({ url }) => url).sort(), URLS);
  for (const { url, states } of requests) {
    assert.deepEqual(states, token.filter((_, i) => URLS[shards[i]] === url).map((proof) => toHex(idOf(proof))));
  }
});

test('a list over the limit of one request is completed from the same state root', async (t) => {
  const [url] = URLS;
  const latest = await certificate('latest');
  const requests = serve(t, { [url]: latest });
  check(await new SdkAggregator(url).renew(raw(held), root.trust), held, () => latest);
  assert.deepEqual(requests.map(({ states, stateRoot }) => [states.length, stateRoot]),
    [[256, 'latest'], [4, toHex(decodeUc(latest).inputRecord.nullableHash!)]]);
});

test('an aggregator without the common request gives every proof by itself', async (t) => {
  const [url] = URLS;
  const latest = await certificate('latest');
  const requests = serve(t, { [url]: latest }, ({ method }) =>
    method === 'get_inclusion_proofs.v1' ? { error: { code: -32601, message: 'method not found' } } : undefined);
  const token = held.slice(0, 3);
  check(await new SdkAggregator(url).renew(raw(token), root.trust), token, () => latest);
  assert.deepEqual(requests.slice(1).map(({ method, states }) => [method, ...states]),
    token.map((proof) => ['get_inclusion_proof.v2', toHex(idOf(proof))]));
});

test('a shard that does not answer is asked again later, a refusal is final', async (t) => {
  const certificates = Object.fromEntries(URLS.map((url) => [url, old]));
  let fault: (signal: AbortSignal) => Answer | Promise<Answer>;
  let single = false;
  serve(t, certificates, ({ url, method }, signal) => {
    if (url !== URLS[1]) return undefined;
    return single && method === 'get_inclusion_proofs.v1' ? { error: { code: -32601, message: 'method not found' } } : fault(signal);
  });
  const silent = (signal: AbortSignal) => new Promise<Answer>((_, reject) => {
    const alive = setInterval(() => undefined, 1_000);
    signal.addEventListener('abort', () => { clearInterval(alive); reject(signal.reason); }, { once: true });
  });
  const cases: [string, typeof fault, boolean][] = [
    ['a refused connection', () => { throw new TypeError('fetch failed'); }, true],
    ['no answer in time', silent, true],
    ['an overloaded gateway', () => ({ status: 503 }), true],
    ['a busy aggregator', () => ({ error: { code: -32006, message: 'busy' } }), true],
    ['an unknown state', () => ({ error: { code: -32008, message: 'no proof', data: { detail: 'state_unknown' } } }), false],
    ['a wrong key', () => ({ status: 401 }), false],
    ['a malformed answer', () => ({ result: 7 }), false],
  ];
  for (single of [false, true]) {
    for (const [name, answer, retryable] of cases) {
      fault = answer;
      await assert.rejects(renewProofs(sharded(), raw(held.slice(0, 12)), root.trust, 50),
        { reason: retryable ? 'AggregatorUnavailable' : 'EvidenceMissing', retryable }, `${name}, ${single ? 'single' : 'common'} request`);
    }
  }
});
