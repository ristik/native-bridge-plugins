//! Which seals a wallet replaces, and when (bft-core `docs/design/nb2-fresh-seals-block-history.md` section 5; `fresh.ts`). A
//! certificate counts while its epoch is the newest or the one before, on chain by the imported tip and in the wallet by its own
//! history. The aggregator proves the same leaves again under a newer seal; a deposit is proven by its block's place in the chain's
//! history instead. Signed bytes, reference times and the redemption ID stay.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::cbor::scan_native;
use super::crypto::hu;
use super::deposit::{root_receipt, DepositProof};
use super::errors::{refuse, Result, WalletReason};
use super::token::{decode_proof, decode_token, encode_proof, proofs_of, replace_proofs, Token};
use super::tokenops::Aggregator;
use super::trust::{seal_epoch, TrustInput};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealEpochs {
    /// By certified transaction, in evidence order.
    pub proofs: Vec<u64>,
    /// Of the deposit's certificate. `None` when the deposit is proven by path, zero when it has neither.
    pub deposit: Option<u64>,
}

impl SealEpochs {
    /// Every seal of a lineage: the certified transactions', then the deposit's when it has one.
    pub fn all(&self) -> Vec<u64> {
        self.proofs.iter().copied().chain(self.deposit).collect()
    }
}

/// The deposit receipt of a lineage, with its witness if it has one.
pub fn deposit_of(token: &Token) -> Result<DepositProof> {
    let root = token.levels().next().expect("nonempty lineage");
    Ok(root_receipt(
        root.mint.justification.as_deref().unwrap_or_default(),
        &root.allocation,
    )?
    .proof)
}

pub fn seal_epochs(token: &Token) -> Result<SealEpochs> {
    let deposit = deposit_of(token)?;
    Ok(SealEpochs {
        proofs: proofs_of(token)
            .map(|p| seal_epoch(&p.uc))
            .collect::<Result<_>>()?,
        deposit: match deposit.witness {
            Some(_) => None,
            None => Some(seal_epoch(&deposit.uc)?),
        },
    })
}

/// Positions of the seals too old for tip T. They are replaced before a token is handed over.
pub fn stale_seals(tip: u64, seals: &[u64]) -> Vec<usize> {
    positions(seals, |epoch| epoch < tip.saturating_sub(1))
}

fn positions(seals: &[u64], replace: impl Fn(u64) -> bool) -> Vec<usize> {
    (0..seals.len()).filter(|&i| replace(seals[i])).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnSeals {
    /// The epoch every seal of the return should have.
    pub target: u64,
    /// Positions of the seals to replace.
    pub replace: Vec<usize>,
    /// The EVM hasn't imported the target epoch yet.
    pub wait: bool,
}

/// A return whose seals are all of the imported tip's epoch survives one more switch. With one of the previous epoch it would revert
/// at the next, so that one is replaced too. When a seal is already newer than the tip, the others follow it and the return waits.
pub fn plan_return_seals(imported_tip: u64, seals: &[u64]) -> ReturnSeals {
    let target = seals.iter().copied().fold(imported_tip, u64::max);
    ReturnSeals {
        target,
        replace: positions(seals, |epoch| epoch < target),
        wait: target > imported_tip,
    }
}

/// Distinct aggregator certificates of a lineage. The verifier checks and charges each one once.
pub fn certificate_count(token: &Token) -> usize {
    proofs_of(token)
        .map(|p| hu(&[&p.uc]))
        .collect::<BTreeSet<_>>()
        .len()
}

/// The lineage with every aggregator proof asked for again at once, so that proofs of one shard share a certificate. The result is
/// unverified.
pub fn renew_lineage(
    aggregator: &dyn Aggregator,
    trust: &TrustInput,
    token: &Token,
) -> Result<Vec<u8>> {
    let held: Vec<_> = proofs_of(token).map(encode_proof).collect();
    let renewed = aggregator.renew(&held, trust)?;
    if renewed.len() != held.len() {
        return refuse(
            WalletReason::ProviderFault,
            alloc::format!(
                "the aggregator returned {} proofs for {} transactions",
                renewed.len(),
                held.len()
            ),
        );
    }
    let next = renewed
        .iter()
        .map(|raw| decode_proof(&scan_native(raw)?, raw))
        .collect::<Result<Vec<_>>>()?;
    Ok(replace_proofs(token, |i, _| Some(next[i].clone()), None))
}

/// The lineage with its seals older than `oldest` replaced, the deposit's by `witness_of`. `None` when there are none. Unverified.
pub fn replace_old_seals(
    aggregator: &dyn Aggregator,
    trust: &mut TrustInput,
    token: &Token,
    oldest: u64,
    witness_of: impl FnOnce(&mut TrustInput, &DepositProof) -> Result<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let SealEpochs { proofs, deposit } = seal_epochs(token)?;
    let witness = if deposit.is_some_and(|epoch| epoch < oldest) {
        Some(witness_of(trust, &deposit_of(token)?)?)
    } else {
        None
    };
    let renewed = if proofs.iter().any(|&epoch| epoch < oldest) {
        Some(renew_lineage(aggregator, trust, token)?)
    } else {
        None
    };
    if witness.is_none() {
        return Ok(renewed);
    }
    let next = renewed.as_deref().map(decode_token).transpose()?;
    Ok(Some(replace_proofs(
        next.as_ref().unwrap_or(token),
        |_, _| None,
        witness.as_deref(),
    )))
}
