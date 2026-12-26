//! The chain's own block hashes as the seal registry keeps them (bft-core `docs/design/nb2-fresh-seals-block-history.md` sections 3
//! and 4; `block-history.ts`): an append-only Merkle tree of depth 32 whose leaf i is the hash of EVM block i, with one stored root
//! per root epoch. A receipt proven against it needs no certificate, so it stays provable after the committee of its block has
//! retired.

use alloc::vec::Vec;

use super::crypto::he;
use super::errors::{fail_d, Result, Rule};
use super::util::{arr, u256_64};

/// The seal registry's fixed account, 0xff..02.
pub const SEAL_REGISTRY: [u8; 20] = [
    0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
];
/// The runtime code hash of that contract, as bft-core's registry artifact has it. The block history is read only from this
/// code.
pub const SEAL_REGISTRY_CODE_HASH: [u8; 32] = [
    0x09, 0x07, 0xf0, 0xe1, 0xf8, 0x65, 0x7d, 0x24, 0x3b, 0x05, 0x50, 0x53, 0xd2, 0x20, 0x0f, 0xd3,
    0x70, 0x3c, 0xb4, 0x50, 0x90, 0x0f, 0x9c, 0xbf, 0xfe, 0x15, 0xab, 0x32, 0xb3, 0x65, 0x32, 0x57,
];
pub const HISTORY_DEPTH: usize = 32;
/// u64(epoch) and one sibling a level.
pub const HISTORY_WITNESS_BYTES: usize = 8 + 32 * HISTORY_DEPTH;

pub fn imported_tip_slot() -> [u8; 32] {
    he(&[b"unicity.seal-registry/b1.importedTipEpoch"])
}

/// The storage keys of an epoch's record: the root and the number of blocks it covers.
pub fn history_record_slots(epoch: u64) -> [[u8; 32]; 2] {
    let field = he(&[b"unicity.seal-registry/history.epoch"]);
    [0, 1].map(|i| he(&[&field, &u256_64(epoch), &u256_64(i)]))
}

/// What the registry stored when it installed an epoch: the root over blocks 0 .. count-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryRecord {
    pub root: [u8; 32],
    pub count: u64,
    /// The epoch of the certificate the record was proven under. It counts as long as that certificate would.
    pub seal_epoch: u64,
}

/// A block's place in the tree of one epoch's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryWitness {
    pub epoch: u64,
    pub siblings: Vec<[u8; 32]>,
}

pub fn encode_history_witness(w: &HistoryWitness) -> Vec<u8> {
    let mut out = w.epoch.to_be_bytes().to_vec();
    for sibling in &w.siblings {
        out.extend_from_slice(sibling);
    }
    out
}

pub fn decode_history_witness(b: &[u8]) -> Result<HistoryWitness> {
    if b.len() != HISTORY_WITNESS_BYTES {
        return fail_d(Rule::Length, "block history witness");
    }
    Ok(HistoryWitness {
        epoch: u64::from_be_bytes(arr(&b[..8])),
        siblings: b[8..].chunks_exact(32).map(arr).collect(),
    })
}

/// Whether block `number` with this hash is one of the blocks the record covers.
pub fn history_contains(
    record: &HistoryRecord,
    number: u64,
    block_hash: &[u8; 32],
    siblings: &[[u8; 32]],
) -> bool {
    // A position from the count on is an empty leaf of the committed tree, so its path fails below too.
    if number >= record.count || siblings.len() != HISTORY_DEPTH {
        return false;
    }
    let mut node = *block_hash;
    for (h, sibling) in siblings.iter().enumerate() {
        node = if (number >> h) & 1 == 1 {
            he(&[sibling, &node])
        } else {
            he(&[&node, sibling])
        };
    }
    node == record.root
}
