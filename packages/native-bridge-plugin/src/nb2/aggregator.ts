/** The SDK's aggregator client behind the plug-in's {@link Aggregator} seam (a network module: the verifier never imports it). */
import { AggregatorClient } from '@unicitylabs/state-transition-sdk/lib/api/AggregatorClient.js';
import { BatchProofError } from '@unicitylabs/state-transition-sdk/lib/api/BatchProofError.js';
import { SealVerificationSession } from '@unicitylabs/state-transition-sdk/lib/api/bft/verification/SealVerificationSession.js';
import { UnicitySealQuorumSignaturesVerificationRule } from '@unicitylabs/state-transition-sdk/lib/api/bft/verification/rule/UnicitySealQuorumSignaturesVerificationRule.js';
import { CertificationData } from '@unicitylabs/state-transition-sdk/lib/api/CertificationData.js';
import { BATCH_MAX_STATE_IDS, type InclusionProofBatch } from '@unicitylabs/state-transition-sdk/lib/api/IBatchAggregatorClient.js';
import { InclusionProof } from '@unicitylabs/state-transition-sdk/lib/api/InclusionProof.js';
import { StateId } from '@unicitylabs/state-transition-sdk/lib/api/StateId.js';
import { ConsolidationError } from '@unicitylabs/state-transition-sdk/lib/consolidation/ConsolidationError.js';
import { ProofConsolidator } from '@unicitylabs/state-transition-sdk/lib/consolidation/ProofConsolidator.js';
import { ShardRouting, type IShardEndpoint } from '@unicitylabs/state-transition-sdk/lib/consolidation/ShardRouting.js';
import { DataHash } from '@unicitylabs/state-transition-sdk/lib/crypto/hash/DataHash.js';
import { HashAlgorithm } from '@unicitylabs/state-transition-sdk/lib/crypto/hash/HashAlgorithm.js';
import { Secp256k1SignatureVerifier } from '@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/Secp256k1SignatureVerifier.js';

import { eq } from '../bytes.js';
import { refuse } from './errors.js';
import type { Aggregator } from './tokenops.js';
import type { TrustInput } from './trust.js';

export interface SdkAggregatorOptions {
  apiKey?: string | null; allowInsecure?: boolean; pollMs?: number; timeoutMs?: number; sleep?: (ms: number) => Promise<void>;
  /** The shards of a sharded partition and their endpoints. By default the client's URL serves every state. */
  routing?: ShardRouting;
}

/** One shard's proofs of these states, all under one certificate: the latest one, and the rest of a long list by the same root. */
async function shardProofs(endpoint: IShardEndpoint, states: readonly StateId[]): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  let stateRoot: DataHash | undefined;
  for (let from = 0; from < states.length; from += BATCH_MAX_STATE_IDS) {
    let batch: InclusionProofBatch;
    try {
      batch = await endpoint.client.getInclusionProofs(states.slice(from, from + BATCH_MAX_STATE_IDS), { stateRoot });
    } catch (e) {
      if (!BatchProofError.is(e)) throw e;
      const what = `the aggregator did not prove the token's transactions again (${e.detail ?? e.kind})`;
      return refuse('EvidenceMissing', e.retryable ? `${what}. Try again shortly` : what, e);
    }
    for (const { inclusionProof } of batch.proofs) {
      if (!inclusionProof) return refuse('ProviderFault', 'the aggregator answered without a proof');
      out.push(inclusionProof.toCBOR());
      const root = inclusionProof.unicityCertificate.inputRecord.nullableHash;
      if (root) stateRoot ??= new DataHash(HashAlgorithm.SHA256, root);
    }
  }
  return out;
}

/**
 * Ask for the proofs of already certified transactions again: one batch per shard. The proofs of one shard share a certificate. With a
 * partition view all shards share a seal, without one each shard has its own. The answers are untrusted.
 */
export async function renewProofs(routing: ShardRouting, proofs: readonly Uint8Array[], trust: TrustInput): Promise<Uint8Array[]> {
  const held = proofs.map((p) => InclusionProof.fromCBOR(p));
  const states = await Promise.all(held.map((p) => StateId.fromCertificationData(p.certificationData)));
  // two transactions of one state cannot both be certified: the verifier refuses the lineage, a batch request does too
  const groups = new Map<IShardEndpoint, number[]>();
  for (const [i, state] of states.entries()) {
    const endpoint = routing.route(state);
    groups.set(endpoint, [...groups.get(endpoint) ?? [], i]);
  }
  if (groups.size > 1) {
    const rule = new UnicitySealQuorumSignaturesVerificationRule(new Secp256k1SignatureVerifier(), undefined, { maxSignatures: 16 });
    try {
      const attempt = await new ProofConsolidator(routing, new SealVerificationSession(trust.history, rule))
        .consolidate(held.map((proof) => ({ certificationData: proof.certificationData, proof })));
      if (attempt.status === 'consolidated') return attempt.responses.map(({ inclusionProof }) => inclusionProof!.toCBOR());
    } catch (e) {
      if (!ConsolidationError.is(e)) throw e;
    }
  }
  const out: Uint8Array[] = [];
  await Promise.all([...groups].map(async ([endpoint, indexes]) => {
    const renewed = await shardProofs(endpoint, indexes.map((i) => states[i]));
    if (renewed.length !== indexes.length) refuse('ProviderFault', 'the aggregator returned another number of proofs');
    indexes.forEach((index, i) => { out[index] = renewed[i]; });
  }));
  return out;
}

/** The SDK's aggregator client: submit, then wait for the certified proof of exactly this request. */
export class SdkAggregator implements Aggregator {
  private readonly client: AggregatorClient;
  private readonly routing: ShardRouting;
  public constructor(url: string, private readonly opts: SdkAggregatorOptions = {}) {
    this.client = new AggregatorClient(url, opts.apiKey ?? null, opts.allowInsecure ?? false);
    this.routing = opts.routing ?? ShardRouting.single(this.client);
  }

  public renew(proofs: readonly Uint8Array[], trust: TrustInput): Promise<Uint8Array[]> {
    return renewProofs(this.routing, proofs, trust);
  }

  public async certify(request: Uint8Array): Promise<Uint8Array> {
    const cd = CertificationData.fromCBOR(request);
    const r = await this.client.submitCertificationRequest(cd);
    if (!r.isAccepted && !r.isAlreadySubmitted && !r.isStateIdQueued) refuse('Reverted', `the aggregator refused the request: ${r.status}`);
    const sid = await StateId.fromCertificationData(cd);
    const sleep = this.opts.sleep ?? ((ms: number) => new Promise<void>((res) => setTimeout(res, ms)));
    const deadline = Date.now() + (this.opts.timeoutMs ?? 120_000);
    for (;;) {
      const resp = await this.client.getInclusionProof(sid, { waitMs: this.opts.pollMs ?? 2_000 });
      const p = resp.inclusionProof;
      if (p !== null) {
        const bytes = p.toCBOR();
        if (!eq(p.certificationData.toCBOR(), request)) refuse('ProviderFault', 'the aggregator certified another request for this state');
        return bytes;
      }
      if (Date.now() > deadline) refuse('Unconfirmed', 'no inclusion proof yet: call again with the same request');
      await sleep(this.opts.pollMs ?? 2_000);
    }
  }
}
