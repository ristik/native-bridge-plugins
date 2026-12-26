//! Trust input: the network's Unicity Trust Base history, installed from a release bundle (tag
//! 39015: the genesis entry and every later entry, each witnessed by its predecessor's committee)
//! and pinned by the EntryID of its genesis entry.
//!
//! `trustBaseId` is that genesis EntryID: a lock proof and every manifest entry name it, and a
//! history is the same trust input exactly when it has the same network and genesis. Each
//! certificate is verified by the SDK against the committee of its own epoch (weighted quorum, the
//! upstream seal rule: each signature counts alone and one that is not an exact recoverable signature of a member counts zero; the
//! epoch's round interval); a certificate of an epoch newer than the
//! latest held entry is [`NativeError::NoEntryForEpoch`](crate::NativeError::NoEntryForEpoch),
//! retryable once the history holds the newer entries (fetched by the wallet, never by the
//! plug-in).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use unicity_token::api::bft::{HistoryError, TrustBaseHistory, UnicityCertificate};
use unicity_token::api::NetworkId;
use unicity_token::verify::{verify_certificate_of_partition, SealSession, VerificationError};

use crate::error::{NativeError as E, Result};
use crate::nb2::block_history::HistoryRecord;
use crate::nb2::config::Config;

/// EVM partition, shard, execution genesis and epoch.
type RecordKey = (u32, Vec<u8>, [u8; 32], u64);

fn record_key(cfg: &Config, epoch: u64) -> RecordKey {
    (
        cfg.evm_partition,
        cfg.evm_shard.clone(),
        cfg.execution_genesis,
        epoch,
    )
}

/// The installed trust: the held SDK history and its genesis EntryID.
#[derive(Debug, Clone)]
pub struct TrustInput {
    history: TrustBaseHistory,
    id: [u8; 32],
    /// The seal registries' block history records by chain and epoch, each proven under a certificate this history verified.
    block_history: BTreeMap<RecordKey, HistoryRecord>,
}

/// Two inputs are the same trust when they hold the same history. The proven records are only kept along with it.
impl PartialEq for TrustInput {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.history == other.history
    }
}

impl Eq for TrustInput {}

impl TrustInput {
    /// Install a release bundle: complete (no continuation), contiguous from its genesis, every
    /// link witnessed by the predecessor's quorum, and its genesis EntryID equal to the pin.
    pub fn from_bundle(bundle: &[u8], pin: &[u8; 32]) -> Result<Self> {
        let history = TrustBaseHistory::from_bundle(bundle, Some(*pin)).map_err(|e| match e {
            HistoryError::PinMismatch => E::TrustBaseDigest,
            _ => E::TrustBase,
        })?;
        Ok(TrustInput {
            history,
            id: *pin,
            block_history: BTreeMap::new(),
        })
    }

    /// The held authenticated history.
    pub fn history(&self) -> &TrustBaseHistory {
        &self.history
    }

    /// The newest known root epoch.
    pub fn tip_epoch(&self) -> u64 {
        self.history.latest().epoch
    }

    /// Whether a seal of this epoch counts by its signatures: the newest known epoch or the one before (bft-core#1702).
    pub fn is_fresh(&self, epoch: u64) -> bool {
        let tip = self.tip_epoch();
        epoch <= tip && tip - epoch <= 1
    }

    /// The proven record of an epoch in the block history of a chain, while the certificate it was proven under counts.
    pub fn block_history(&self, cfg: &Config, epoch: u64) -> Option<&HistoryRecord> {
        self.block_history
            .get(&record_key(cfg, epoch))
            .filter(|record| self.is_fresh(record.seal_epoch))
    }

    /// Keep a record the caller has proven under a certificate of `record.seal_epoch`.
    pub fn record_block_history(&mut self, cfg: &Config, epoch: u64, record: HistoryRecord) {
        self.block_history.insert(record_key(cfg, epoch), record);
    }

    /// Keep what was proven under a history this one extends.
    pub fn adopt_block_history(&mut self, from: &TrustInput) {
        for (key, &record) in &from.block_history {
            if self.is_fresh(record.seal_epoch) {
                self.block_history.insert(key.clone(), record);
            }
        }
    }

    pub fn network_id(&self) -> NetworkId {
        self.history.network_id()
    }

    pub fn id(&self) -> [u8; 32] {
        self.id
    }
}

/// The SDK's certificate verification of the embedded EVM certificate for its own partition (the
/// EVM partition, shard and configuration pins are the caller's): native structure, the recomputed
/// unicity-tree root equals the seal hash, and the seal under its epoch's committee and interval
/// with the native (B1) rule, where an unknown signer or an invalid signature fails the seal.
pub fn verify_embedded_uc(input: &TrustInput, uc: &UnicityCertificate) -> Result<()> {
    crate::resources::preflight_uc(&uc.to_cbor())?;
    select_epoch(input, uc)?;
    let mut session = SealSession::new(input.history());
    // the policy only namespaces the session's memo, which lives for this call alone
    verify_certificate_of_partition(
        &mut session,
        uc,
        uc.unicity_tree_certificate.partition_identifier,
        &[0; 32],
    )
    .map_err(|e| certificate_failure(&e).unwrap_or(E::CertStructure))
}

/// Select the committee of the certificate's seal epoch (protocol/trust-base.md steps 1-4, before
/// any structure, root or signature check, as the oracle orders them): another network
/// `SealNetwork`, an epoch newer than the latest held `NoEntryForEpoch`, before the genesis or
/// outside the epoch's round interval `SealEpoch`. The same position rule as the SDK's own seal
/// authentication of a history (an epoch above the tip is the retryable one; an epoch below the
/// genesis, a round before the epoch's start or at the start of the next held epoch is final).
pub fn select_epoch(input: &TrustInput, uc: &UnicityCertificate) -> Result<()> {
    let seal = &uc.unicity_seal;
    if seal.network_id != input.network_id() {
        return Err(E::SealNetwork);
    }
    let history = input.history();
    let Some(entry) = history.get(seal.epoch) else {
        return Err(if seal.epoch < history.genesis().epoch {
            E::SealEpoch
        } else {
            E::NoEntryForEpoch
        });
    };
    if seal.root_chain_round_number < entry.epoch_start {
        return Err(E::SealEpoch);
    }
    if let Some(next) = seal.epoch.checked_add(1).and_then(|e| history.get(e)) {
        if seal.root_chain_round_number >= next.epoch_start {
            return Err(E::SealEpoch);
        }
    }
    Ok(())
}

/// The sentinel of a certificate failure, as the TypeScript projection names it: an epoch newer
/// than the latest held entry is retryable; the seal's epoch and interval, network, tree root and
/// quorum keep their own names; malformed material and native structure failures are
/// [`E::CertStructure`]. `None` for an error that is not a certificate failure.
pub fn certificate_failure(e: &VerificationError) -> Option<E> {
    Some(match e {
        VerificationError::UnknownTrustEpoch { .. } => E::NoEntryForEpoch,
        VerificationError::SealBeforeEpochStart
        | VerificationError::SealEpochMismatch
        | VerificationError::SealAfterAuthorityEnd => E::SealEpoch,
        VerificationError::SealNetworkMismatch => E::SealNetwork,
        VerificationError::SealRootMismatch => E::SealRoot,
        VerificationError::QuorumNotMet => E::QuorumNotMet,
        VerificationError::SealMalformed
        | VerificationError::CertificateBodyInvalid
        | VerificationError::PartitionMismatch => E::CertStructure,
        _ => return None,
    })
}
