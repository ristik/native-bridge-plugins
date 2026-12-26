/**
 * The chain's own block hashes as the seal registry keeps them (bft-core `docs/design/nb2-fresh-seals-block-history.md` sections 3
 * and 4): an append-only Merkle tree of depth 32 whose leaf i is the hash of EVM block i, with one stored root per root epoch. A
 * receipt proven against it needs no certificate, so it stays provable after the committee of its block has retired.
 */
import { concat, concatBytes, eq, fromHex } from '../bytes.js';
import { ascii, beInt, u64, u256 } from './cbor.js';
import { HE } from './crypto.js';
import { Nb2Error, fail } from './errors.js';

/** The seal registry's fixed account, 0xff..02. */
export const SEAL_REGISTRY = fromHex('ff00000000000000000000000000000000000002')!;
/** The runtime code hash of that contract, as bft-core's registry artifact has it. The block history is read only from this code. */
export const SEAL_REGISTRY_CODE_HASH = fromHex('0907f0e1f8657d243b055053d2200fd3703cb450900f9cbffe15ab32b3653257')!;
export const HISTORY_DEPTH = 32;
/** u64(epoch) and one sibling a level. */
export const HISTORY_WITNESS_BYTES = 8 + 32 * HISTORY_DEPTH;

const field = (name: string): Uint8Array => HE(ascii(`unicity.seal-registry/${name}`));
export const IMPORTED_TIP_SLOT = beInt(field('b1.importedTipEpoch'));
const EPOCH_RECORD = field('history.epoch');

/** The storage keys of an epoch's record: the root and the number of blocks it covers. */
export const historyRecordSlots = (epoch: bigint): [bigint, bigint] =>
  [0n, 1n].map((i) => beInt(HE(EPOCH_RECORD, u256(epoch), u256(i)))) as [bigint, bigint];

/** The chain a seal registry keeps the history of, as a configuration names it. */
export interface ExecutionChain { evmPartition: number; evmShard: Uint8Array; executionGenesis: Uint8Array }

/** What the registry stored when it installed an epoch: the root over blocks 0 .. count-1. */
export interface HistoryRecord {
  root: Uint8Array;
  count: bigint;
  /** The epoch of the certificate the record was proven under. It counts as long as that certificate would. */
  sealEpoch: bigint;
}

/** A block's place in the tree of one epoch's record. As a node serves it, it is untrusted. */
export interface HistoryWitness { epoch: bigint; siblings: Uint8Array[] }

export const encodeHistoryWitness = (w: HistoryWitness): Uint8Array => concatBytes([u64(w.epoch), ...w.siblings]);

export function decodeHistoryWitness(b: Uint8Array): HistoryWitness {
  if (b.length !== HISTORY_WITNESS_BYTES) fail('Length', 'block history witness');
  return { epoch: beInt(b.subarray(0, 8)), siblings: Array.from({ length: HISTORY_DEPTH }, (_, h) => b.slice(8 + 32 * h, 40 + 32 * h)) };
}

/**
 * Whether block `number` with this hash is one of the blocks the record covers. The path alone decides that, because a leaf at or above
 * the count is empty. The count is checked as well, as defence in depth.
 */
export function historyContains(record: HistoryRecord, number: bigint, blockHash: Uint8Array, siblings: readonly Uint8Array[]): boolean {
  if (number < 0n || number >= record.count || siblings.length !== HISTORY_DEPTH) return false;
  let node = blockHash;
  for (const [h, sibling] of siblings.entries()) {
    node = HE((number >> BigInt(h)) & 1n ? concat(sibling, node) : concat(node, sibling));
  }
  return eq(node, record.root);
}

/** The record of `epoch` isn't proven yet, or was proven under a certificate that no longer counts. Prove it and verify again. */
export class HistoryRecordNeeded extends Nb2Error {
  public constructor(public readonly epoch: bigint) {
    super('BlockHistory', `the block history record of epoch ${epoch} is not proven`);
  }

  /** The one a refusal carries, however deep. */
  public static in(error: unknown): HistoryRecordNeeded | undefined {
    for (let e = error; e instanceof Nb2Error; e = e.inner) if (e instanceof HistoryRecordNeeded) return e;
    return undefined;
  }
}
