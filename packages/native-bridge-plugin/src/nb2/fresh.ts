/**
 * Which seals a wallet replaces, and when (bft-core `docs/design/nb2-fresh-seals-block-history.md` section 5). A certificate counts
 * while its epoch is the newest or the one before, on chain by the imported tip and in the wallet by its own history. The aggregator
 * proves the same leaves again under a newer seal; a deposit is proven by its block's place in the chain's history instead. Signed
 * bytes, reference times and the redemption ID stay.
 */
import { toHex } from '../bytes.js';
import { HU } from './crypto.js';
import { refuse } from './errors.js';
import { rootReceipt, type DepositProof } from './deposit.js';
import { decodeToken, encodeProof, lineageOf, parseInclusionProof, proofsOf, replaceProofs, type Token } from './token.js';
import type { Aggregator } from './tokenops.js';
import { sealEpoch, type TrustInput } from './trust.js';

export interface SealEpochs {
  /** By certified transaction, in evidence order. */
  proofs: bigint[];
  /** Of the deposit's certificate. Undefined when the deposit is proven by path, zero when it has neither. */
  deposit?: bigint;
}

/** The deposit receipt of a lineage, with its witness if it has one. */
export function depositOf(token: Token): DepositProof {
  const root = lineageOf(token)[0];
  return rootReceipt(root.mint.justification!, root.allocation).proof;
}

export function sealEpochs(token: Token): SealEpochs {
  const deposit = depositOf(token);
  return { proofs: proofsOf(token).map((p) => sealEpoch(p.uc)), ...(deposit.witness ? {} : { deposit: sealEpoch(deposit.uc) }) };
}

/** Every seal of a lineage: the certified transactions', then the deposit's when it has one. */
export const allSeals = ({ proofs, deposit }: SealEpochs): bigint[] => deposit === undefined ? proofs : [...proofs, deposit];

/** Positions of the seals too old for tip T. They are replaced before a token is handed over. */
export const staleSeals = (tip: bigint, seals: readonly bigint[]): number[] => seals.flatMap((epoch, i) => epoch + 1n < tip ? [i] : []);

export interface ReturnSeals {
  /** The epoch every seal of the return should have. */
  target: bigint;
  /** Positions of the seals to replace. */
  replace: number[];
  /** The EVM hasn't imported the target epoch yet. */
  wait: boolean;
}

/**
 * A return whose seals are all of the imported tip's epoch survives one more switch. With one of the previous epoch it would revert at
 * the next, so that one is replaced too. When a seal is already newer than the tip, the others follow it and the return waits.
 */
export function planReturnSeals(importedTip: bigint, seals: readonly bigint[]): ReturnSeals {
  const target = seals.reduce((a, e) => e > a ? e : a, importedTip);
  return { target, replace: seals.flatMap((e, i) => e < target ? [i] : []), wait: target > importedTip };
}

/** Distinct aggregator certificates of a lineage. The verifier checks and charges each one once. */
export const certificateCount = (token: Token): number => new Set(proofsOf(token).map((p) => toHex(HU(p.uc)))).size;

/**
 * The lineage with every aggregator proof asked for again at once, so that proofs of one shard share a certificate. The result is
 * unverified.
 */
export async function renewLineage(aggregator: Aggregator, trust: TrustInput, token: Token): Promise<Uint8Array> {
  if (!aggregator.renew) return refuse('EvidenceMissing', 'this aggregator client cannot ask for newer proofs of the token');
  const held = proofsOf(token);
  const renewed = await aggregator.renew(held.map(encodeProof), trust);
  if (renewed.length !== held.length) refuse('ProviderFault', `the aggregator returned ${renewed.length} proofs for ${held.length} transactions`);
  const next = renewed.map(parseInclusionProof);
  return replaceProofs(token, (i) => next[i]);
}

/** The lineage with its seals older than `oldest` replaced, the deposit's by `witnessOf`. Undefined when there are none. Unverified. */
export async function replaceOldSeals(aggregator: Aggregator, trust: TrustInput, token: Token, oldest: bigint,
  witnessOf: (deposit: DepositProof) => Promise<Uint8Array>): Promise<Uint8Array | undefined> {
  const { proofs, deposit } = sealEpochs(token);
  const witness = deposit !== undefined && deposit < oldest ? await witnessOf(depositOf(token)) : undefined;
  const renewed = proofs.some((epoch) => epoch < oldest) ? await renewLineage(aggregator, trust, token) : undefined;
  if (!witness) return renewed;
  return replaceProofs(renewed ? decodeToken(renewed) : token, () => undefined, witness);
}
