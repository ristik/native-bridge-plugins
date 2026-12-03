//! The native bridge v2 wallet API (`bridge.ts`, NB2-07 bft-core#1103; this port NB2-08 bft-core#1104). A wallet bridges
//! native UCT with these calls and does not handle segments, gap proofs or receipt tries itself:
//!
//! ```text
//!   EVM -> Unicity   plan_deposit, submit_deposit, collect_deposit_proof, mint
//!   circulation      transfer, split (ordinary token operations; nothing touches the EVM)
//!   Unicity -> EVM   plan_return, burn, build_redeem, submit_redeem, reconcile
//! ```
//!
//! Network adapters fetch bytes; pure functions verify them offline. Every step is journaled BEFORE the step it enables, so a
//! crash at any point resumes by calling the same function again with the same identifier:
//! - the deposit secret's intent and its backed-up high-water mark exist before value is sent (`submit_deposit` refuses
//!   otherwise);
//! - every signed EVM transaction is journaled before it is broadcast, and an earlier send is reconciled before any new one;
//! - a burn's exact request is journaled before it is certified, and the certified burn before success is reported;
//! - the burn index comes from a verified SegmentSealed receipt (or is zero), never from a plain RPC number outside test
//!   deployments.
//!
//! The calls are synchronous; calls on the same journal record are serialized within the process, and the store's
//! compare-and-swap serializes them across processes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::abi::{
    address_word, classify_redeem_error, decode_asset_deposit, decode_paid, decode_revert,
    deposit_calldata, deposit_erc20_calldata, redeem_calldata, redeem_calldata_length, sel,
    DecodedError, ErrArg, RedeemAction,
};
use super::cbor::{c_arr, c_bytes};
use super::config::{build_params, config_identities, decode_config, domain_of, Build, Config};
use super::crypto::{he, hmac_sha256, hu, parse_key};
use super::deposit::{
    decode_receipt_backing, deposit_intent_secret, deposit_salt, encode_receipt_backing,
    first_owner_of, rho_of, topic, verify_deposit_evidence, verify_receipt_log, ReceiptBacking,
};
use super::errors::{fail_d, refuse, Error, Nb2Error, Result, Rule, WalletReason};
use super::evm::{decode_signed_tx, sign_tx, DecodedTx, EvmSigner, SignedTx, TxRequest};
use super::gas::{
    create_address, redeem_tx_framing, DeploymentCode, GasModel, MeasuredGasModel, RedeemShape,
};
use super::header::Header;
use super::journal::*;
use super::recovery::{
    ArchivedSeals, CheckpointPlan, GapCursor, GapEntry, GapPacket, GapPredecessor,
    RecoveryAuthority, RecoveryDeployment, RecoverySession,
};
use super::recovery_cost::{
    admitted_recovery_gas, check_recovery_calibration, preflight_recovery_with_signing_bounds,
    quote_erc20_call, recovery_catch_up_calls, AdmissionContext, Erc20OrdinaryBound,
    Erc20SigningBounds, RecoveryBacklog, RecoveryCalibration, RecoveryLimits, RecoverySuffix,
};
use super::rpc::{
    CertifiedVaultObservation, Estimate, EvmReader, JsonRpc, ReceiptJson, SendError,
    VaultProofSlots,
};
use super::rules::{
    burn_index, capacity_exceeded, capacity_preflight, check_state_read, topic_index,
    verify_seal_receipt, Preflight, PreflightResult, SealReceipt,
};
use super::segment::{build_history, check_segment_log, genesis_head, Segment};
use super::token::{
    burn_predicate, decode_token, signature_predicate, value_data, LineageLevel, MintTx, Token,
    TransferTx, PRED_SIGNATURE,
};
use super::tokenops::{
    append_transfer, certify_checked, child_mint, fresh_mask, mint_request, split_plan,
    token_of_child, token_of_mint, transfer_request, transfer_request_with, Aggregator,
    OwnerSigner, SplitOutput,
};
use super::trust::{bind_trust, TrustInput};
use super::util::{arr, be_int, cat, u256, u256_64};
use super::verify::{
    decode_evidence, encode_return_data, evidence_of, verify_held, verify_part, verify_split,
    ReturnData, Verdict,
};

/// The deployment manifest pins outside D (section 4.3).
#[derive(Debug, Clone)]
pub struct DeploymentPins {
    pub gamma: Vec<u8>,
    pub build: Build,
    pub vault_runtime_code_hash: [u8; 32],
    /// Immutable deployment spacing. New holder burns require a digest-bound value, including explicit zero.
    pub seal_spacing_blocks: Option<u64>,
    pub max_encoded_tx_bytes: u64,
    pub user_gas_limit: u64,
    pub gas_reserve: u64,
    pub return_reserve_segments: u64,
    pub deployment_block: u64,
    pub state_read_only: bool,
    /// The plausibility bound of a stateReadOnly index read (default 64).
    pub max_jump: Option<u64>,
    /// The chain's native gas schedules (CERT_BATCH_V2, the RSMT membership, SHA-256), as the default gas model names them.
    pub native_gas_schedule: Option<String>,
    pub erc20: Option<Erc20ActivationPins>,
}

/// Factory, CREATE2 templates and the certified activation locator.
#[derive(Debug, Clone)]
pub struct Erc20ActivationPins {
    pub factory: [u8; 20],
    pub factory_runtime_hash: [u8; 32],
    pub vault_initcode_hash: [u8; 32],
    pub recovery_initcode_hash: [u8; 32],
    pub activation_tx: [u8; 32],
    pub funding_qualified: bool,
}

fn erc20_create2(factory: &[u8; 20], salt: &[u8; 32], initcode: &[u8; 32]) -> [u8; 20] {
    arr(&he(&[&[0xff], factory, salt, initcode])[12..])
}

type Callback<A, R> = Box<dyn Fn(A) -> R + Send + Sync>;

/// Authenticated continuation calibration, qualified backlog bounds and payer policy.
pub struct Erc20ReturnRecovery {
    pub deployment: RecoveryDeployment,
    pub calibration: Box<dyn RecoveryCalibration + Send + Sync>,
    /// The bridge reads the signed start and the current segment for each quote.
    pub backlog: RecoveryBacklog,
    /// Upper limits for the payer. The bridge further caps them by the deployment and live balance.
    pub limits: RecoveryLimits,
    pub signing_bounds: Erc20SigningBounds,
    /// Maximum mined ordinary attempts before fallback and maximum time per attempt in milliseconds.
    pub ordinary_attempts: Option<(u64, u64)>,
    /// Maximum age of the certified observation when a funded holder window is configured.
    pub observation_age_ms: u64,
    /// Bounds and complete admission identity from the independently pinned release envelopes.
    pub holder_release: Option<HolderReleaseAdmission>,
}

/// Absolute payer-authorized limits through observable certified payment.
#[derive(Clone, Copy)]
pub struct B1SettlementLimits {
    pub inclusion_block: u64,
    pub paid_block: u64,
    pub expires_ms: u64,
}

impl B1SettlementLimits {
    fn fields(self) -> serde_json::Value {
        json!({"inclusionBlock": dec(self.inclusion_block), "paidBlock": dec(self.paid_block), "expiresMs": dec(self.expires_ms)})
    }
}
#[derive(Clone, Copy)]
struct SettlementRescue {
    limits: B1SettlementLimits,
    nonce: Option<u64>,
}

impl SettlementRescue {
    fn fields(self) -> serde_json::Value {
        let mut fields = self.limits.fields();
        if let Some(nonce) = self.nonce {
            fields["settlementNonce"] = json!(dec(nonce));
        }
        fields
    }
}
/// One stale settlement, anchored to its exact signed journal entry.
#[derive(Clone, Copy)]
pub struct B1Drain {
    pub nonce: u64,
    pub tx_hash: [u8; 32],
}

/// The payer accepts fees of attempts missing from the named journal, in addition to the new budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredConsent {
    /// From `NativeBridgeV2::restored_consent`.
    pub journal: [u8; 32],
    /// Worst-case wei the missing attempts can still cost, or could already have cost. `None` states that it is unknown.
    pub earlier_fees: Option<BigUint>,
}

/// Explicit payer terms for an existing B1 return.
#[derive(Clone)]
pub struct B1PayerRenewal {
    pub return_id: [u8; 32],
    pub expires_ms: u64,
    pub through_block: u64,
    /// Inclusion tip for legacy and in-window terms. Use zero with explicit fresh market terms.
    pub first_tip: BigUint,
    /// Required for fresh terms. In-window renewals can inherit the authenticated ceiling.
    pub base_fee_ceiling_wei: Option<u64>,
    pub inclusion_tip_wei: Option<BigUint>,
    pub replacement_fee_cap_wei: Option<BigUint>,
    /// Explicit market terms after the deployment-bound authorization expires.
    pub fresh_terms: bool,
    pub settlement: Option<B1SettlementLimits>,
    /// The only transaction nonce authorized for a fresh settlement.
    pub settlement_nonce: Option<u64>,
    pub checkpoint_nonce: Option<u64>,
    pub drain: Option<B1Drain>,
    /// Required on a journal that lacks the return's earlier attempts. `fee_budget` then bounds every attempt in this journal.
    pub restored: Option<RestoredConsent>,
    pub max_fee_per_gas: BigUint,
    pub max_priority_fee_per_gas: BigUint,
    pub max_nonce: u64,
    pub fee_budget: BigUint,
    pub max_transaction_fee: Option<BigUint>,
    pub max_replacements_per_nonce: usize,
}

impl B1PayerRenewal {
    fn fresh_fee_terms(&self) -> Result<(u64, &BigUint, BigUint)> {
        let invalid = || {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "fresh B1 terms require explicit market fee bounds",
            )
        };
        let ceiling = self
            .base_fee_ceiling_wei
            .filter(|ceiling| (1..MAX_BASE_FEE).contains(ceiling))
            .ok_or_else(invalid)?;
        let tip = self
            .inclusion_tip_wei
            .as_ref()
            .filter(|tip| **tip != BigUint::default())
            .ok_or_else(invalid)?;
        let replacement = self.replacement_fee_cap_wei.as_ref().ok_or_else(invalid)?;
        let first = BigUint::from(ceiling) + tip;
        if first.bits() > 256
            || replacement.bits() > 256
            || self.max_replacements_per_nonce > 64
            || (self.first_tip != BigUint::default() && &self.first_tip != tip)
            || if self.max_replacements_per_nonce == 0 {
                *replacement != BigUint::default()
            } else {
                replacement < &first
            }
        {
            return Err(invalid().into());
        }
        let max_fee = if self.max_replacements_per_nonce == 0 {
            first
        } else {
            replacement.clone()
        };
        Ok((ceiling, tip, max_fee))
    }

    fn fee_cap(&self) -> Result<BigUint> {
        if self.fresh_terms {
            let (_, _, cap) = self.fresh_fee_terms()?;
            return Ok(cap.min(self.max_fee_per_gas.clone()));
        }
        Ok(self.max_fee_per_gas.clone())
    }

    fn check_settlement_nonce(&self, nonce: u64, settlement: bool) -> Result<()> {
        if !self.fresh_terms || self.drain.is_some() || self.checkpoint_nonce.is_some() {
            return Ok(());
        }
        match self.settlement_nonce {
            None if settlement => fail_d(
                Rule::CapacityPreflight,
                "fresh settlement requires an explicitly authorized nonce",
            ),
            Some(expected) if !settlement || expected != nonce => fail_d(
                Rule::CapacityPreflight,
                "another settlement nonce requires fresh payer terms",
            ),
            _ => Ok(()),
        }
    }

    fn journal_fields(&self) -> BTreeMap<&'static str, serde_json::Value> {
        let mut fields = BTreeMap::from([
            ("returnId", json!(hex(&self.return_id))),
            ("expiresMs", json!(dec(self.expires_ms))),
            ("throughBlock", json!(dec(self.through_block))),
            ("firstTip", json!(dec(&self.first_tip))),
            ("maxFeePerGas", json!(dec(&self.max_fee_per_gas))),
            (
                "maxPriorityFeePerGas",
                json!(dec(&self.max_priority_fee_per_gas)),
            ),
            ("maxNonce", json!(dec(self.max_nonce))),
            ("feeBudget", json!(dec(&self.fee_budget))),
            (
                "maxTransactionFee",
                json!(self
                    .max_transaction_fee
                    .as_ref()
                    .map(dec)
                    .unwrap_or_default()),
            ),
            (
                "maxReplacementsPerNonce",
                json!(self.max_replacements_per_nonce),
            ),
        ]);
        if let Some(ceiling) = self.base_fee_ceiling_wei {
            fields.insert("baseFeeCeilingWei", json!(dec(ceiling)));
        }
        if self.fresh_terms {
            fields.insert("freshTerms", json!(true));
            if self.first_tip == BigUint::default() {
                fields.remove("firstTip");
            }
        }
        if let Some(tip) = &self.inclusion_tip_wei {
            fields.insert("inclusionTipWei", json!(dec(tip)));
        }
        if let Some(cap) = &self.replacement_fee_cap_wei {
            fields.insert("replacementFeeCapWei", json!(dec(cap)));
        }
        if let Some(settlement) = self.settlement {
            fields.insert("settlement", settlement.fields());
        }
        if let Some(nonce) = self.settlement_nonce {
            fields.insert("settlementNonce", json!(dec(nonce)));
        }
        if let Some(nonce) = self.checkpoint_nonce {
            fields.insert("checkpointNonce", json!(dec(nonce)));
        }
        if let Some(drain) = self.drain {
            fields.insert(
                "drain",
                json!({"nonce": dec(drain.nonce), "txHash": hex(&drain.tx_hash)}),
            );
        }
        if let Some(restored) = &self.restored {
            let earlier = restored
                .earlier_fees
                .as_ref()
                .map_or_else(|| "unknown".into(), dec);
            fields.insert(
                "restored",
                json!({"journal": hex(&restored.journal), "earlierFees": earlier}),
            );
        }
        fields
    }

    fn journal_id(&self) -> String {
        hex(&Sha256::digest(
            serde_json::to_vec(&self.journal_fields()).expect("renewal fields serialize"),
        ))
    }

    fn journal_ids(&self) -> Vec<String> {
        if self.base_fee_ceiling_wei.is_some()
            || self.inclusion_tip_wei.is_some()
            || self.replacement_fee_cap_wei.is_some()
            || self.fresh_terms
            || self.settlement.is_some()
            || self.settlement_nonce.is_some()
            || self.checkpoint_nonce.is_some()
            || self.drain.is_some()
            || self.restored.is_some()
        {
            return vec![self.journal_id()];
        }
        let mut fields = self.journal_fields();
        fields.insert("checkpointNonce", json!(""));
        let empty_checkpoint = hex(&Sha256::digest(
            serde_json::to_vec(&fields).expect("renewal fields serialize"),
        ));
        let legacy = json!([
            fields["returnId"],
            fields["expiresMs"],
            fields["throughBlock"],
            fields["firstTip"],
            fields["maxFeePerGas"],
            fields["maxPriorityFeePerGas"],
            fields["maxNonce"],
            fields["feeBudget"],
            fields["maxReplacementsPerNonce"]
        ]);
        vec![
            self.journal_id(),
            empty_checkpoint,
            hex(&he(&[legacy.to_string().as_bytes()])),
        ]
    }
}

const MAX_BASE_FEE: u64 = 1 << 62;
const FEE_ONLY_REPLACEMENT: &str =
    "payout replacement may change only fees. Wait for the signed nonce to finalize before rebuilding";
const D2_BASE_FEE_CEILING: u64 = 2_000_000;
const D2_DENOMINATOR: u64 = 8;
const D2_ORDINARY_CAPACITY: u64 = 60_000_000;

/// Fee terms from the independently pinned release's `d2-deployment-bound` envelope.
pub struct D2DeploymentBound {
    authenticated_quote: [u8; 32],
    generation_profile: Option<Vec<u8>>,
    base_fee_ceiling_wei: u64,
    reference_block: u64,
    reference_hash: [u8; 32],
    reference_base_fee_wei: u64,
    through_block: u64,
    max_time_ms: u64,
    replacement_fee_cap_wei: BigUint,
    /// Highest still-live fee cap and tip in the qualified fee reference.
    live_bid: Option<(BigUint, BigUint)>,
    ordinary_capacity: u64,
    d2: Vec<D2Interval>,
    erc20: bool,
    ordinary_attempts: Option<(u64, u64)>,
    ordinary_progress_seals: u64,
    observation_age_ms: u64,
    run_ms: u64,
    arrivals: SealArrivalBound,
    final_settlement: Option<FinalSettlement>,
    signing: Erc20SigningBounds,
    backlog: RecoveryBacklog,
}

const IDLE_SETTLEMENT_WINDOW_VERSION: u64 = 1;

#[derive(Clone, Copy)]
struct FinalSettlement {
    spacing: u64,
    inclusion_after_eligibility: u64,
    paid_after_eligibility: u64,
    max_interval_ms: u64,
    tip_policy_digest: [u8; 32],
    tip_lag: u64,
}

impl FinalSettlement {
    fn landing_lag(self) -> u64 {
        // The payload at the next height is already fixed when a bid is released.
        1 + self.inclusion_after_eligibility
    }

    fn heights(self, height: u64, last_seal: Option<u64>) -> Result<(u64, u64)> {
        let earliest = height.checked_add(1).and_then(|next| match last_seal {
            Some(last) => last
                .checked_add(self.spacing)
                .map(|spaced| next.max(spaced)),
            None => Some(next),
        });
        let earliest = earliest.ok_or_else(|| {
            Nb2Error::with_detail(Rule::CapacityPreflight, "settlement height overflow")
        })?;
        let paid = earliest
            .checked_add(self.paid_after_eligibility)
            .ok_or_else(|| {
                Nb2Error::with_detail(Rule::CapacityPreflight, "settlement height overflow")
            })?;
        Ok((earliest + self.inclusion_after_eligibility, paid))
    }

    fn require_preparation_slack(self, preparation_blocks: u64) -> Result<()> {
        let (inclusion, _) = self.packet_heights(0, None)?;
        if 1 + preparation_blocks + self.tip_lag + self.landing_lag() > inclusion {
            return fail_d(
                Rule::CapacityPreflight,
                "paced settlement policy has no usable payout height",
            );
        }
        Ok(())
    }

    fn packet_heights(self, height: u64, last_seal: Option<u64>) -> Result<(u64, u64)> {
        if last_seal.is_some_and(|seal| {
            u128::from(seal) + u128::from(self.spacing) > u128::from(height) + 1
        }) {
            return self.heights(height, last_seal);
        }
        // With the first seal at height + 1, the second is at height + spacing + 1 or later.
        let paid = height.checked_add(self.spacing).ok_or_else(|| {
            Nb2Error::with_detail(Rule::CapacityPreflight, "settlement height overflow")
        })?;
        Ok((paid - 1, paid))
    }
}

/// A wallet-authenticated endpoint captured before settlement witnesses are prepared.
pub struct SettlementEndpoint {
    domain: [u8; 32],
    release_binding: [u8; 32],
    observation: CertifiedVaultObservation,
    observed_at: u64,
    tip: u64,
    valid_until: u64,
}

impl SettlementEndpoint {
    pub fn segment(&self) -> u64 {
        self.observation.segment
    }

    pub fn population(&self) -> u64 {
        self.observation.population
    }

    pub fn head(&self) -> [u8; 32] {
        self.observation.head.expect("paced observation")
    }
}

fn settlement_scope(key: &str, rescue: SettlementRescue, drain: Option<B1Drain>) -> String {
    let mut scope = format!(
        "{key}/rescue-{}-{}-{}",
        rescue.limits.inclusion_block, rescue.limits.paid_block, rescue.limits.expires_ms
    );
    if let Some(nonce) = rescue.nonce {
        scope.push_str(&format!("-nonce-{nonce}"));
    }
    if let Some(drain) = drain {
        scope.push('-');
        scope.push_str(&hex(&drain.tx_hash));
    }
    scope
}

struct SealArrivalBound {
    burst: u64,
    period_ms: u64,
    per_period: u64,
}

impl SealArrivalBound {
    fn over(&self, ms: u64) -> u64 {
        if ms == 0 {
            return 0;
        }
        self.burst
            .saturating_add(ms.div_ceil(self.period_ms).saturating_mul(self.per_period))
    }
}

struct D2Interval {
    through: u64,
    gas: u64,
    floor: u64,
    denominator: u64,
}

impl D2DeploymentBound {
    fn check_admission_policy(&self, binding: &serde_json::Value) -> Result<()> {
        if self.base_fee_ceiling_wei > D2_BASE_FEE_CEILING {
            return fail_d(
                Rule::CapacityPreflight,
                "D2 base fee ceiling exceeds 2000000 wei",
            );
        }
        if self
            .d2
            .iter()
            .any(|range| range.denominator != D2_DENOMINATOR)
        {
            return fail_d(Rule::CapacityPreflight, "D2 denominator must be 8");
        }
        let Some(profile) = self
            .generation_profile
            .as_deref()
            .filter(|bytes| binding["blockPolicySha256"] == hex(&Sha256::digest(bytes)))
        else {
            return fail_d(
                Rule::CapacityPreflight,
                "missing or mismatched B1 generation profile",
            );
        };
        let profile: serde_json::Value = serde_json::from_slice(profile).map_err(|_| {
            Nb2Error::with_detail(Rule::CapacityPreflight, "invalid B1 generation profile")
        })?;
        let capacity = profile["maxGas"].as_u64().and_then(|max| {
            let system = profile["systemGas"].as_u64().filter(|&gas| gas != 0)?;
            let forced = profile["forcedGas"].as_u64()?;
            max.checked_sub(system)?.checked_sub(forced)
        });
        if capacity != Some(D2_ORDINARY_CAPACITY)
            || profile["ordinaryCapacity"].as_u64() != capacity
            || Some(self.ordinary_capacity) != capacity
        {
            return fail_d(
                Rule::CapacityPreflight,
                "D2 ordinary gas capacity differs from the required generation capacity",
            );
        }
        Ok(())
    }

    fn check_parent(&self, number: u64, base: &BigUint) -> Result<()> {
        let invalid = || {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "certified parent exceeds the D2 projection",
            )
        };
        if number < self.reference_block || number > self.through_block {
            return Err(invalid().into());
        }
        let mut at = self.reference_block;
        let mut bound = self.reference_base_fee_wei;
        for range in &self.d2 {
            while at < range.through {
                if at == number && *base > bound.into() {
                    return Err(invalid().into());
                }
                let target = self.ordinary_capacity / 2;
                let excess = range.gas.saturating_sub(target);
                if excess > 0 {
                    let delta = u128::from(bound) * u128::from(excess)
                        / u128::from(target)
                        / u128::from(range.denominator);
                    bound += (delta as u64).max(1);
                }
                bound = bound.clamp(range.floor, MAX_BASE_FEE);
                if bound > self.base_fee_ceiling_wei {
                    return Err(invalid().into());
                }
                at += 1;
            }
        }
        if at != self.through_block || (at == number && *base > bound.into()) {
            return Err(invalid().into());
        }
        Ok(())
    }
}

pub struct HolderReleaseAdmission {
    /// Independently pinned digest of the published release binding.
    pub binding: [u8; 32],
    /// The published binding object, authenticated against `binding` at new-burn admission.
    /// Older signed returns can resume with only the digest.
    pub deployment_binding: Option<serde_json::Value>,
    /// None selects the legacy protocol maximum. The binding must commit to these terms when present.
    pub deployment_bound: Option<D2DeploymentBound>,
    pub inclusion_tip: BigUint,
    pub max_replacements_per_nonce: usize,
    pub max_calls: u64,
    pub max_blocks: u64,
    pub blocks_burst: u64,
    pub blocks_period_ms: u64,
    pub blocks_per_period: u64,
}

fn release_json_digest(value: &serde_json::Value) -> Result<[u8; 32]> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    Ok(Sha256::digest(
        serde_json::to_vec(&sorted).map_err(|error| Error::Other(error.to_string()))?,
    )
    .into())
}

impl HolderReleaseAdmission {
    /// Supply the exact `b1-profile.json` bytes for new deployment-bound burns.
    /// Admission checks them against the approved release's `blockPolicySha256`.
    pub fn with_generation_profile(mut self, profile: Vec<u8>) -> Self {
        if let Some(terms) = &mut self.deployment_bound {
            terms.generation_profile = Some(profile);
        }
        self
    }

    /// Load deployment terms from published envelopes and an independently pinned binding.
    pub fn from_deployment_envelopes(
        fee: &serde_json::Value,
        peak: &serde_json::Value,
        expected_binding: [u8; 32],
    ) -> Result<Self> {
        Self::from_envelopes(fee, peak, None, expected_binding)
    }

    /// Load the funded wallet policy from a whole published release, including a paced deployment's block rate.
    pub fn from_deployment_release(
        release: &serde_json::Value,
        expected_binding: [u8; 32],
    ) -> Result<Self> {
        let rate = release.get("blockRate");
        let spacing = release["pins"]["sealSpacingBlocks"].as_u64().unwrap_or(0);
        if rate
            .and_then(|rate| rate["sealSpacingBlocks"].as_u64())
            .unwrap_or(0)
            != spacing
        {
            return fail_d(
                Rule::CapacityPreflight,
                "paced deployment and qualified settlement spacing differ",
            );
        }
        Self::from_envelopes(
            &release["feeEnvelope"],
            &release["peakWindowEnvelope"],
            rate,
            expected_binding,
        )
    }

    fn from_envelopes(
        fee: &serde_json::Value,
        peak: &serde_json::Value,
        rate: Option<&serde_json::Value>,
        expected_binding: [u8; 32],
    ) -> Result<Self> {
        let binding = &fee["binding"];
        let bounds = &fee["bounds"];
        let reference = &bounds["erc20Reference"];
        let block_rate = &bounds["maxBlocksInWindow"];
        let bad = || {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "invalid deployment-bound B1 envelope",
            )
        };
        let published = json!({ "fee": bounds, "peak": peak["bounds"] });
        if fee["schema"] != "unicity-nb2-fee-v1"
            || peak["schema"] != "unicity-nb2-peak-v1"
            || fee["qualification"] != "qualified"
            || peak["qualification"] != "qualified"
            || bounds["baseFeeRule"] != "d2-deployment-bound"
            || binding != &peak["binding"]
            || binding["admissionBoundsSha256"].as_str()
                != Some(&hex(&release_json_digest(&published)?))
            || release_json_digest(binding)? != expected_binding
        {
            return Err(bad().into());
        }
        let integer = |value: &serde_json::Value| value.as_u64().ok_or_else(bad);
        let decimal = |value: &serde_json::Value| {
            value
                .as_str()
                .ok_or_else(bad)
                .and_then(|s| s.parse::<u64>().map_err(|_| bad()))
        };
        let amount = |value: &serde_json::Value| undec(value.as_str().unwrap_or(""));
        let live_fee = amount(&reference["liveFeeWei"])?;
        let live_tip = amount(&reference["liveTipWei"])?;
        if (live_fee == BigUint::default()) != (live_tip == BigUint::default()) {
            return Err(bad().into());
        }
        let erc20 = match bounds["assetClass"].as_str() {
            Some("erc20-exact") => true,
            Some("native-eoa") => false,
            _ => return Err(bad().into()),
        };
        let reference_block = integer(&reference["block"])?;
        let through_block = integer(&reference["throughBlock"])?;
        let base_fee_ceiling_wei = decimal(&bounds["baseFeeCeilingWei"])?;
        let reference_base_fee_wei = decimal(&reference["baseFeeWei"])?;
        let ordinary_capacity = integer(&reference["ordinaryGasCapacity"])?;
        if through_block
            .checked_sub(reference_block)
            .map_or(true, |n| !(1..=100_000).contains(&n))
            || !(1..=MAX_BASE_FEE).contains(&base_fee_ceiling_wei)
            || !(1..=base_fee_ceiling_wei).contains(&reference_base_fee_wei)
            || ordinary_capacity < 2
            || ordinary_capacity % 2 != 0
        {
            return Err(bad().into());
        }
        let mut at = reference_block;
        let mut d2 = Vec::new();
        // Keep old terms readable for recovery. New quotes also pass check_admission_policy.
        for range in reference["d2"].as_array().ok_or_else(bad)? {
            let through = integer(&range["throughBlock"])?;
            let gas = integer(&range["maxOrdinaryGas"])?;
            let floor = decimal(&range["floorWei"])?;
            let denominator = integer(&range["denominator"])?;
            if through <= at
                || through > through_block
                || gas > ordinary_capacity
                || !(1..=MAX_BASE_FEE).contains(&floor)
                || denominator == 0
            {
                return Err(bad().into());
            }
            d2.push(D2Interval {
                through,
                gas,
                floor,
                denominator,
            });
            at = through;
        }
        let p = &peak["bounds"];
        let timings = |key| integer(&p[key]);
        let burst = integer(&p["arrivals"]["burst"])?;
        let period = integer(&p["arrivals"]["periodMs"])?;
        let per_period = integer(&p["arrivals"]["perPeriod"])?;
        if period == 0 {
            return Err(bad().into());
        }
        let arrivals = SealArrivalBound {
            burst,
            period_ms: period,
            per_period,
        };
        let runs = timings("maxRunCalls")?;
        let batch = timings("advanceBatch")?;
        let holder = timings("holderWindowMs")?;
        let age = timings("observationAgeMs")?;
        let advance = timings("advanceMs")?;
        let attempts = integer(&bounds["ordinaryAttempts"])?;
        let ordinary_ms = timings("ordinaryMs")?;
        let restore = timings("restoreMs")?
            .saturating_add(timings("burnMs")?)
            .saturating_add(timings("importMs")?);
        let before_ordinary = restore.saturating_add(attempts.saturating_mul(ordinary_ms));
        let refresh = timings("refreshMs")?;
        let final_settlement = if binding.get("blockRateSha256").is_some()
            || rate
                .and_then(|rate| rate["sealSpacingBlocks"].as_u64())
                .unwrap_or(0)
                != 0
        {
            let rate = rate.ok_or_else(bad)?;
            let spacing = integer(&rate["sealSpacingBlocks"])?;
            let interval = &rate["certifiedBlockInterval"];
            let min_interval = integer(&interval["minimumMs"])?;
            let terms = &rate["finalSettlement"];
            let source = &rate["observationFreshness"];
            let implied = &rate["sealArrivals"];
            let max_interval_ms = integer(&terms["maxCertifiedBlockIntervalMs"])?;
            let tip_lag = integer(&source["maxTipLagBlocks"])?;
            let policy_digest = source["tipSourcePolicySha256"].as_str().ok_or_else(bad)?;
            let tip_policy_digest = unhex_n::<32>(policy_digest)?;
            let curve_period = integer(&implied["periodMs"])?;
            if binding["blockRateSha256"].as_str() != Some(&hex(&release_json_digest(rate)?))
                || spacing < 2
                || min_interval == 0
                || max_interval_ms < min_interval
                || interval["policy"] != "v1"
                || rate["observationLagBlocks"] != 1
                || terms["inclusionBlocksAfterEligibility"] != 1
                || terms["paidBlocksAfterEligibility"] != 2
                || source["walletCheck"] != "certified-tip-ancestry-v1"
                || !source["walletRevision"].as_str().is_some_and(|revision| {
                    revision.len() == 40
                        && revision
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                || source["walletRevision"] != binding["walletRevision"]
                || tip_lag > 1
                || policy_digest != hex(&tip_policy_digest)
                || tip_policy_digest == [0; 32]
                || spacing
                    .checked_sub(1)
                    .and_then(|n| n.checked_mul(min_interval))
                    != Some(curve_period)
                || implied["burst"] != 0
                || implied["perPeriod"] != 1
                || period > curve_period
                || arrivals.per_period < 1
                || integer(&block_rate["burst"])? < 1
                || !(1..=min_interval).contains(&integer(&block_rate["periodMs"])?)
                || integer(&block_rate["perPeriod"])? < 1
            {
                return Err(bad().into());
            }
            let final_settlement = FinalSettlement {
                spacing,
                inclusion_after_eligibility: integer(&terms["inclusionBlocksAfterEligibility"])?,
                paid_after_eligibility: integer(&terms["paidBlocksAfterEligibility"])?,
                max_interval_ms,
                tip_policy_digest,
                tip_lag,
            };
            // Older releases may be reopened at their minimum spacing.
            final_settlement.require_preparation_slack(0)?;
            Some(final_settlement)
        } else {
            None
        };
        let (final_ms, final_seals) = if let Some(terms) = final_settlement {
            let (_, paid) = terms.heights(0, Some(0))?;
            (
                paid.checked_mul(terms.max_interval_ms)
                    .filter(|ms| *ms < (1 << 53))
                    .ok_or_else(bad)?,
                1,
            )
        } else {
            let final_ms = timings("finalMs")?.saturating_add(refresh);
            (final_ms, arrivals.over(final_ms))
        };
        let run_ms = timings("runMs")?;
        let progress = before_ordinary.saturating_add(runs.saturating_mul(run_ms));
        let max_time_ms = integer(&bounds["maxTimeMs"])?;
        let service = max_time_ms.min(timings("serviceHorizonMs")?);
        if !(1..=if erc20 { 32 } else { 604 }).contains(&runs)
            || !(1..=1024).contains(&batch)
            || (erc20 && batch != 3)
            || holder == 0
            || age == 0
            || advance == 0
            || run_ms == 0
            || final_ms == 0
            || progress == 0
            || (attempts > 0 && ordinary_ms == 0)
            || service == 0
        {
            return Err(bad().into());
        }
        let deployment_bound = D2DeploymentBound {
            authenticated_quote: [0; 32],
            generation_profile: None,
            base_fee_ceiling_wei,
            reference_block,
            reference_base_fee_wei,
            through_block,
            max_time_ms,
            reference_hash: unhex_n(reference["blockHash"].as_str().ok_or_else(bad)?)?,
            replacement_fee_cap_wei: amount(&bounds["replacementFeeCapWei"])?,
            live_bid: (live_fee != BigUint::default()).then_some((live_fee, live_tip)),
            ordinary_capacity,
            d2,
            erc20,
            observation_age_ms: age,
            run_ms,
            ordinary_attempts: (attempts > 0).then_some((attempts, ordinary_ms)),
            ordinary_progress_seals: arrivals.over(before_ordinary.saturating_add(refresh)),
            signing: Erc20SigningBounds {
                fee_window_ms: service,
                progress_window_ms: progress,
                max_run_calls: runs as usize,
                advance_window_ms: advance,
            },
            backlog: RecoveryBacklog {
                signed_start: 0,
                observed: 0,
                during_progress: arrivals.over(progress),
                peak_seals: 0,
                elapsed_ms: period,
                receipt_p99_ms: advance,
                advance_peak_seals: arrivals.over(advance),
                final_inclusion_ms: final_ms,
                final_peak_seals: final_seals,
                qualified_for_ms: service,
                holder_window_ms: holder,
                holder_window_seals: arrivals.over(holder),
                progress_window_ms: progress,
                advance_batch: Some(batch as usize),
            },
            arrivals,
            final_settlement,
        };
        deployment_bound.check_parent(reference_block, &reference_base_fee_wei.into())?;
        let mut release = Self {
            binding: expected_binding,
            deployment_binding: Some(binding.clone()),
            deployment_bound: Some(deployment_bound),
            inclusion_tip: amount(&bounds["inclusionTipWei"])?,
            max_replacements_per_nonce: usize::try_from(integer(
                &bounds["maxReplacementsPerNonce"],
            )?)
            .map_err(|_| bad())?,
            max_calls: integer(&bounds["maxCalls"])?,
            max_blocks: integer(&bounds["maxBlocks"])?,
            blocks_burst: integer(&block_rate["burst"])?,
            blocks_period_ms: integer(&block_rate["periodMs"])?,
            blocks_per_period: integer(&block_rate["perPeriod"])?,
        };
        let digest = release.quote_digest();
        release
            .deployment_bound
            .as_mut()
            .unwrap()
            .authenticated_quote = digest;
        Ok(release)
    }

    fn quote_digest(&self) -> [u8; 32] {
        Sha256::digest(
            json!([
                hex(&self.binding),
                dec(&self.inclusion_tip),
                self.max_replacements_per_nonce,
                self.max_calls,
                self.max_blocks,
                self.blocks_burst,
                self.blocks_period_ms,
                self.blocks_per_period,
            ])
            .to_string()
            .as_bytes(),
        )
        .into()
    }

    fn check_upper_horizon(&self, calls: u128, duration_ms: u128) -> Result<u128> {
        let period = u128::from(self.blocks_period_ms);
        if period == 0 || self.max_blocks == 0 || self.max_blocks > 100_000 {
            return fail_d(Rule::CapacityPreflight, "invalid qualified block horizon");
        }
        let blocks = duration_ms
            .div_ceil(period)
            .saturating_mul(u128::from(self.blocks_per_period))
            .saturating_add(u128::from(self.blocks_burst));
        if calls > u128::from(self.max_calls) || blocks > u128::from(self.max_blocks) {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery exceeds the release call or block horizon",
            );
        }
        Ok(blocks)
    }

    fn check_horizon(&self, calls: u128, duration_ms: u128) -> Result<u128> {
        let blocks = self.check_upper_horizon(calls, duration_ms)?;
        if blocks < calls {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery exceeds the release call or block horizon",
            );
        }
        Ok(blocks)
    }

    fn base_fee_ceiling(&self) -> u64 {
        self.deployment_bound
            .as_ref()
            .map_or(MAX_BASE_FEE, |terms| terms.base_fee_ceiling_wei)
    }

    fn first_fee(&self) -> BigUint {
        BigUint::from(self.base_fee_ceiling()) + &self.inclusion_tip
    }

    fn maximum_bid(&self) -> Result<(BigUint, BigUint)> {
        let mut fee = self.first_fee();
        let mut tip = self.inclusion_tip.clone();
        let ceiling = BigUint::from(self.base_fee_ceiling());
        if let Some((live_fee, live_tip)) = self
            .deployment_bound
            .as_ref()
            .and_then(|terms| terms.live_bid.as_ref())
        {
            if self.max_replacements_per_nonce == 0
                || *live_tip == BigUint::default()
                || live_tip > live_fee
            {
                return fail_d(Rule::CapacityPreflight, "invalid qualified live B1 bid");
            }
            fee = fee.max(live_fee.clone());
            tip = tip.max(live_tip.clone());
        }
        for _ in 0..self.max_replacements_per_nonce {
            fee = replacement_bid(&fee);
            tip = replacement_bid(&tip);
            if &ceiling + &tip > fee {
                return fail_d(
                    Rule::CapacityPreflight,
                    "replacement cannot cover the release fee ceiling",
                );
            }
        }
        if let Some(terms) = &self.deployment_bound {
            if fee.bits() > 256
                || if self.max_replacements_per_nonce == 0 {
                    terms.replacement_fee_cap_wei != BigUint::default()
                } else {
                    terms.replacement_fee_cap_wei != fee
                }
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "invalid release replacement fee cap",
                );
            }
        }
        Ok((fee, tip))
    }
}

fn replacement_bid(bid: &BigUint) -> BigUint {
    bid + bid / 10u8 + 1u8
}

pub struct HolderAdmissionPrice {
    pub total_fee: BigUint,
    /// Show these market terms alongside the priced limits before owner signing.
    pub market_fee_disclosure: String,
    pub max_fee_per_gas: BigUint,
    pub calls: u64,
    pub time_deadline_ms: u64,
    pub seal_deadline: u64,
    /// Inclusion and observable Paid heights if settlement starts at the quoted endpoint.
    pub final_settlement: Option<(u64, u64)>,
}

pub struct RestoredHolderPrice {
    pub calls: u64,
    pub total_fee: BigUint,
}

#[derive(Clone, Copy)]
struct HolderPayoutWindow {
    calls: u64,
    duration_ms: u128,
    certified_backlog_block: Option<u64>,
}

struct RestoredHolderBacklog {
    backlog: RecoveryBacklog,
    observed: u64,
    progress_end: u64,
    block: u64,
}

pub const HOLDER_COMMITMENT_SPECIFICATION: [(&str, &str); 2] = [
    (
        "docs/design/nb2-continuation-v1.1.md",
        "0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b",
    ),
    (
        "docs/design/nb2-continuation-v1.1-holder-commitment.md",
        "67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504",
    ),
];

fn holder_commitment_binding(specification: Option<&BTreeMap<String, String>>) -> Result<bool> {
    let Some(specification) = specification else {
        return Ok(false);
    };
    if specification.len() != HOLDER_COMMITMENT_SPECIFICATION.len()
        || HOLDER_COMMITMENT_SPECIFICATION
            .into_iter()
            .any(|(path, hash)| specification.get(path).map(String::as_str) != Some(hash))
    {
        return fail_d(
            Rule::CapacityPreflight,
            "release does not bind the approved holder commitment and base v1.1 specification",
        );
    }
    Ok(true)
}

/// A continuation receipt and, for an Advance, the certified segment exclusion witnesses.
pub struct Erc20RecoveryCheckpoint<'a> {
    pub receipt: &'a [u8],
    pub gaps: &'a [Vec<u8>],
}

fn recovery_run_cuts(plan: &serde_json::Value) -> Result<Vec<usize>> {
    Ok(plan["runCuts"]
        .as_array()
        .ok_or_else(|| Error::Other("missing admitted Run cuts".into()))?
        .iter()
        .map(|cut| {
            cut.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0)
        })
        .collect())
}

fn recovery_advance_calls(plan: &serde_json::Value, runs: usize, ordinary: u64) -> Result<u64> {
    let minimum = (runs as u64)
        .checked_add(ordinary)
        .and_then(|n| n.checked_add(1));
    let calls = undec64(plan["calls"].as_str().unwrap_or(""))?;
    minimum
        .and_then(|minimum| calls.checked_sub(minimum))
        .ok_or_else(|| {
            Error::Other("admitted call count does not cover the recovery schedule".into())
        })
}

fn remaining_recovery_advances(
    batch: usize,
    runs: usize,
    original_advances: u64,
    completed: usize,
    covered: Option<u64>,
    holder: Option<&RestoredHolderBacklog>,
    projected_arrivals: Option<u64>,
) -> Result<u64> {
    let Some(RestoredHolderBacklog {
        backlog,
        observed,
        progress_end,
        ..
    }) = holder
    else {
        return Ok(original_advances.saturating_sub(completed.saturating_sub(runs) as u64));
    };
    if completed > runs && covered.is_none() {
        return unsupported_erc20_return();
    }
    let covered = covered.unwrap_or(backlog.signed_start);
    let observed = (*observed).max(covered);
    let target = projected_arrivals.map_or(
        if completed < runs {
            *progress_end
        } else {
            observed
        },
        |arrivals| observed.saturating_add(arrivals),
    );
    recovery_catch_up_calls(batch, backlog, Some((covered, observed, target)))
}

/// The bridge's inputs.
const IMPORTED_TIP_PROFILE_HASH: &str =
    "0x63158aeb61ee273e6c319c19f1663ec3910d6b5403b7affc90dec31813514e7e";
const ERC20_PROFILE_HASH: &str =
    "0xf05dd5c3563165d73c1cf91a5af79ec7afcaa77edc90061c6e7666bf53a8b0b6";
pub const TESTNET_TRUST_FRESHNESS_MS: u64 = 15 * 60 * 1000;
pub const PRODUCTION_TRUST_FRESHNESS_MS: u64 = 7 * 24 * 60 * 60 * 1000;

pub struct BridgeOptions {
    pub pins: DeploymentPins,
    pub trust: TrustInput,
    pub rpc: Arc<dyn JsonRpc>,
    /// Independent RPC serving the release signer's live certified-tip attestations and certificates.
    pub certified_tip_rpc: Option<Arc<dyn JsonRpc>>,
    /// Compressed signer key authenticated by the release tip policy digest.
    pub certified_tip_public_key: Option<[u8; 33]>,
    pub aggregator: Arc<dyn Aggregator + Send + Sync>,
    pub journal: Arc<dyn JournalStore>,
    /// k_w: the 32-byte wallet bridge key, derived from the wallet seed (see [`derive_bridge_key`]).
    pub bridge_key: Zeroizing<Vec<u8>>,
    /// The wallet-versioned name of the k_w derivation, recorded in the journal.
    pub key_scheme: Option<String>,
    /// Back up the intent high-water mark with the seed (section 12.1). Required unless `require_backup` is false.
    pub backup: Option<Callback<IntentsRecord, Result<()>>>,
    /// Default true: a deposit is not sent before its intent's high-water mark is backed up.
    pub require_backup: Option<bool>,
    pub gas: Option<Box<dyn GasModel>>,
    /// Qualified recovery policy for ERC20 and for native releases adopting the holder commitment.
    pub erc20_return_recovery: Option<Erc20ReturnRecovery>,
    /// The two specification entries from the independently pinned release build profile.
    pub release_specification: Option<BTreeMap<String, String>>,
    /// Present the final quote, including the market-fee disclosure, before owner signing.
    pub show_holder_price: Option<Callback<HolderAdmissionPrice, Result<()>>>,
    /// Persist the exact signed burn and private provenance before submitting its certification.
    pub backup_holder_return: Option<Callback<ReturnRecord, Result<()>>>,
    /// Blocks the head must advance, after a send's nonce is seen used without its success receipt, before the send counts as dead.
    pub dead_after_blocks: Option<u64>,
    /// A seal receipt older than this many blocks gives a warning (default 7,200).
    pub max_seal_age_blocks: Option<u64>,
    /// Extend the trust-base history when a certificate's epoch is not held yet: given the current input, return the extended
    /// one. A seal receipt or a token refused with the retryable NoEntryForEpoch is retried once after it.
    pub refresh_trust: Option<Callback<TrustInput, Result<TrustInput>>>,
    /// Required successful UTB sync interval for wallet integrations.
    pub trust_freshness_ms: Option<u64>,
    /// Only for local fixtures that use an old verifier or have no live UTB source.
    pub unsafe_test_trust: bool,
    /// Receipt polling.
    pub receipt_timeout_ms: Option<u64>,
    pub poll_ms: Option<u64>,
    pub sleep: Option<Callback<u64, ()>>,
    pub now: Option<Box<dyn Fn() -> u64 + Send + Sync>>,
}

impl BridgeOptions {
    /// Options with every optional field unset.
    pub fn new(
        pins: DeploymentPins,
        trust: TrustInput,
        rpc: Arc<dyn JsonRpc>,
        aggregator: Arc<dyn Aggregator + Send + Sync>,
        journal: Arc<dyn JournalStore>,
        bridge_key: &[u8],
    ) -> Self {
        BridgeOptions {
            pins,
            trust,
            rpc,
            certified_tip_rpc: None,
            certified_tip_public_key: None,
            aggregator,
            journal,
            bridge_key: Zeroizing::new(bridge_key.to_vec()),
            key_scheme: None,
            backup: None,
            require_backup: None,
            gas: None,
            erc20_return_recovery: None,
            release_specification: None,
            show_holder_price: None,
            backup_holder_return: None,
            dead_after_blocks: None,
            max_seal_age_blocks: None,
            refresh_trust: None,
            trust_freshness_ms: None,
            unsafe_test_trust: false,
            receipt_timeout_ms: None,
            poll_ms: None,
            sleep: None,
            now: None,
        }
    }
}

fn redeem_refusal(e: DecodedError, detail: Option<String>) -> Nb2Error {
    Nb2Error {
        detail,
        args: e
            .args
            .into_iter()
            .map(|arg| match arg {
                ErrArg::Int(v) => v.to_string(),
                ErrArg::Word(w) => hex(&w),
            })
            .collect(),
        inner: e.inner.map(|inner| Box::new(redeem_refusal(*inner, None))),
        ..Nb2Error::new(e.rule)
    }
}

pub const DEFAULT_KEY_SCHEME: &str = "nb2-hmac-sha256-v1";

/// k_w = HMAC-SHA256(key = seed, "unicity-nb2/wallet-bridge-key/v1"): the [`DEFAULT_KEY_SCHEME`] derivation.
pub fn derive_bridge_key(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac_sha256(seed, b"unicity-nb2/wallet-bridge-key/v1"))
}

#[derive(Debug, Clone)]
pub struct DepositPlan {
    pub intent: u64,
    pub amount: BigUint,
    pub rho: [u8; 32],
    pub first_owner: Vec<u8>,
    pub calldata: Vec<u8>,
    pub record: DepositRecord,
}

/// Either a plan or its intent number.
pub enum PlanRef<'a> {
    Plan(&'a DepositPlan),
    Intent(u64),
}

impl<'a> From<&'a DepositPlan> for PlanRef<'a> {
    fn from(p: &'a DepositPlan) -> Self {
        PlanRef::Plan(p)
    }
}

impl From<u64> for PlanRef<'_> {
    fn from(i: u64) -> Self {
        PlanRef::Intent(i)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposited {
    pub tx_hash: Vec<u8>,
    pub deposit_number: u64,
    pub block_number: u64,
}

#[derive(Debug, Clone)]
pub struct ReturnPlan {
    pub return_id: [u8; 32],
    pub amount: BigUint,
    pub recipient: [u8; 20],
    pub a: u64,
    /// The endpoint estimate and the history already owed from a.
    pub c_obs: u64,
    pub p_now: u64,
    /// Ordinary proof capacity and margin. Both are zero on a continuation-only plan.
    pub p_max: u64,
    pub margin_segments: i128,
    /// The ordinary gas quote, or zero when continuation is the only admitted route.
    pub gas_limit: u64,
    /// The bounded continuation is the available route at the observed state.
    pub continuation_only: bool,
    pub warnings: Vec<String>,
    pub record: ReturnRecord,
}

#[derive(Debug, Clone)]
pub struct Burned {
    pub burned: Vec<u8>,
    pub eta: [u8; 32],
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub struct RedeemTx {
    pub return_id: [u8; 32],
    pub calldata: Vec<u8>,
    pub gas_limit: u64,
    pub p: u64,
    pub endpoint: u64,
    pub history: Vec<u8>,
    pub eta: [u8; 32],
    pub claimed_start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileResult {
    Paid {
        tx_hash: Vec<u8>,
        block_number: u64,
    },
    Pending {
        tx_hash: Vec<u8>,
    },
    NotPaid {
        last_failure: Option<(Vec<u8>, RedeemAction, Option<DecodedError>)>,
    },
}

impl ReconcileResult {
    pub fn state(&self) -> &'static str {
        match self {
            ReconcileResult::Paid { .. } => "paid",
            ReconcileResult::Pending { .. } => "pending",
            ReconcileResult::NotPaid { .. } => "not-paid",
        }
    }
}

/// A held token's verified facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldToken {
    pub token_id: [u8; 32],
    pub amount: BigUint,
    pub owner: Option<Vec<u8>>,
    pub state: [u8; 32],
}

#[derive(Debug, Clone)]
struct SeenLog {
    tx: Vec<u8>,
    block_number: u64,
    n: u64,
    amount: BigUint,
    first_owner: Vec<u8>,
}

enum Landed {
    Replace(Box<DecodedTx>, bool),
    Receipt(Box<ReceiptJson>),
    Pending,
    None,
}

fn status_is_ok(r: &ReceiptJson) -> bool {
    r.success()
}

/// The bridge for one pinned deployment.
pub struct NativeBridgeV2 {
    pub cfg: Config,
    pub domain: [u8; 32],
    pub journal: Journal,
    pub evm: EvmReader<dyn JsonRpc>,
    certified_tip: Option<(EvmReader<dyn JsonRpc>, [u8; 33])>,
    pub gas: Box<dyn GasModel>,
    key_scheme: String,
    /// k_w, kept out of the options.
    kw: Zeroizing<[u8; 32]>,
    pins: DeploymentPins,
    trust: RwLock<TrustInput>,
    aggregator: Arc<dyn Aggregator + Send + Sync>,
    backup: Option<Callback<IntentsRecord, Result<()>>>,
    require_backup: bool,
    dead_after_blocks: u64,
    max_seal_age_blocks: u64,
    refresh_trust: Option<Callback<TrustInput, Result<TrustInput>>>,
    trust_freshness_ms: Option<u64>,
    trust_sync: Mutex<Option<Instant>>,
    receipt_timeout_ms: u64,
    poll_ms: u64,
    sleep: Option<Callback<u64, ()>>,
    now: Option<Box<dyn Fn() -> u64 + Send + Sync>>,
    /// In-process serialization per journal key (with the store's compare-and-swap across processes).
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Whether the gas model applies to this deployment's verifier (checked once, from its runtime code).
    gas_fits: Mutex<Option<bool>>,
    erc20_return_recovery: Option<Erc20ReturnRecovery>,
    holder_commitment: bool,
    show_holder_price: Option<Callback<HolderAdmissionPrice, Result<()>>>,
    backup_holder_return: Option<Callback<ReturnRecord, Result<()>>>,
    unsafe_test_trust: bool,
}

impl NativeBridgeV2 {
    fn construct(mut o: BridgeOptions) -> Result<Self> {
        let holder_commitment = holder_commitment_binding(o.release_specification.as_ref())?;
        let cfg = decode_config(&o.pins.gamma, &build_params(o.pins.build))?;
        if let Some(policy) = &mut o.erc20_return_recovery {
            if let Some(release) = policy
                .holder_release
                .as_ref()
                .and_then(|release| release.deployment_bound.as_ref())
            {
                if release.erc20 != cfg.erc20.is_some() {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "holder release asset class differs from the deployment",
                    );
                }
                let payer_window = policy.signing_bounds.fee_window_ms;
                policy.backlog = release.backlog.clone();
                policy.signing_bounds = release.signing.clone();
                policy.signing_bounds.fee_window_ms =
                    payer_window.min(release.signing.fee_window_ms);
                policy.ordinary_attempts = policy
                    .ordinary_attempts
                    .zip(release.ordinary_attempts)
                    .map(|((caller, _), (released, inclusion_ms))| {
                        (caller.min(released), inclusion_ms)
                    })
                    .filter(|(attempts, _)| *attempts > 0);
                policy.observation_age_ms = release.observation_age_ms;
            }
        }
        if o.erc20_return_recovery.as_ref().is_some_and(|policy| {
            (policy.backlog.holder_window_ms > 0) != holder_commitment
                || policy.holder_release.is_some() != holder_commitment
        }) {
            return fail_d(
                Rule::CapacityPreflight,
                "holder window policy differs from the release specification binding",
            );
        }
        let domain = domain_of(&o.pins.gamma);
        bind_trust(&o.trust, &cfg)?;
        let profile = if cfg.erc20.is_some() {
            ERC20_PROFILE_HASH
        } else {
            IMPORTED_TIP_PROFILE_HASH
        };
        if !o.unsafe_test_trust && hex(&cfg.semantic_profile_hash) != profile {
            return refuse(
                WalletReason::BadDeployment,
                "the wallet requires the paired imported-tip NB2 semantic profile",
            );
        }
        if o.trust_freshness_ms == Some(0) {
            return refuse(
                WalletReason::BadInput,
                "the UTB freshness window must be positive",
            );
        }
        if o.bridge_key.len() != 32 {
            return refuse(WalletReason::BadInput, "k_w is 32 bytes");
        }
        let require_backup = o.require_backup != Some(false);
        if require_backup && o.backup.is_none() {
            return refuse(WalletReason::BadInput, "a backup of the intent high-water mark is required (or require_backup: false on a test deployment)");
        }
        Ok(NativeBridgeV2 {
            journal: Journal::new(o.journal, domain),
            certified_tip: o
                .certified_tip_rpc
                .filter(|tip| !Arc::ptr_eq(tip, &o.rpc))
                .map(EvmReader::new)
                .zip(o.certified_tip_public_key),
            evm: EvmReader::new(o.rpc),
            gas: o.gas.unwrap_or_else(|| Box::new(MeasuredGasModel)),
            key_scheme: o.key_scheme.unwrap_or_else(|| DEFAULT_KEY_SCHEME.into()),
            kw: Zeroizing::new(arr(&o.bridge_key)),
            trust: RwLock::new(o.trust),
            aggregator: o.aggregator,
            backup: o.backup,
            require_backup,
            dead_after_blocks: o.dead_after_blocks.unwrap_or(6),
            max_seal_age_blocks: o.max_seal_age_blocks.unwrap_or(7_200),
            refresh_trust: o.refresh_trust,
            trust_freshness_ms: o
                .trust_freshness_ms
                .or((!o.unsafe_test_trust).then_some(PRODUCTION_TRUST_FRESHNESS_MS)),
            trust_sync: Mutex::new(None),
            receipt_timeout_ms: o.receipt_timeout_ms.unwrap_or(60_000),
            poll_ms: o.poll_ms.unwrap_or(1_000),
            sleep: o.sleep,
            now: o.now,
            locks: Mutex::new(HashMap::new()),
            gas_fits: Mutex::new(None),
            erc20_return_recovery: o.erc20_return_recovery,
            holder_commitment,
            show_holder_price: o.show_holder_price,
            backup_holder_return: o.backup_holder_return,
            unsafe_test_trust: o.unsafe_test_trust,
            pins: o.pins,
            cfg,
            domain,
        })
    }

    /// Open the bridge for one pinned deployment. The installation check (section 4.3): the chain ID, the vault's exact Γ through
    /// config() and its runtime code hash. These come from the RPC, which the wallet trusts here exactly as far as its manifest source.
    pub fn open(o: BridgeOptions) -> Result<Self> {
        Self::open_checked(o, true)
    }

    pub fn open_checked(o: BridgeOptions, check: bool) -> Result<Self> {
        let b = Self::construct(o)?;
        if check || b.cfg.erc20.is_some() {
            if b.evm.chain_id()? != b.cfg.chain_id {
                return refuse(WalletReason::BadDeployment, "the RPC serves another chain");
            }
            if b.evm.vault_config(&b.cfg.vault)? != b.pins.gamma {
                return refuse(
                    WalletReason::BadDeployment,
                    "the vault's config() is not the pinned Γ",
                );
            }
            if he(&[&b.evm.code(&b.cfg.vault)?]) != b.pins.vault_runtime_code_hash {
                return refuse(
                    WalletReason::BadDeployment,
                    "the vault runtime code hash is not the pinned one",
                );
            }
        }
        if b.cfg.erc20.is_some() {
            b.verify_erc20_activation()?;
            b.journal.open_erc20_payer_journal(b.cfg.chain_id)?;
        }
        Ok(b)
    }

    fn verify_erc20_activation(&self) -> Result<()> {
        let (Some(e), Some(pins)) = (&self.cfg.erc20, &self.pins.erc20) else {
            return refuse(
                WalletReason::BadDeployment,
                "the ERC20 activation pins are missing",
            );
        };
        let (asset, ty, aid) = config_identities(&self.cfg);
        let token = address_word(&e.token);
        let vault = erc20_create2(&pins.factory, &token, &pins.vault_initcode_hash);
        let recovery = erc20_create2(&pins.factory, &he(&[&token]), &pins.recovery_initcode_hash);
        let Some((_, genesis)) = self.evm.header_by_number(0)? else {
            return refuse(
                WalletReason::BadDeployment,
                "the execution genesis is unavailable",
            );
        };
        let rc = self.evm.code(&recovery)?;
        let call = |sig| self.evm.call(&pins.factory, &sel(sig), None);
        let gamma = self.evm.call(
            &pins.factory,
            &cat(&[&sel("config(address)"), &token]),
            None,
        )?;
        if (asset, ty, aid) != (self.cfg.asset, self.cfg.ty, self.cfg.aid)
            || vault != self.cfg.vault
            || genesis != self.cfg.execution_genesis
            || rc.is_empty()
            || he(&[&self.evm.code(&pins.factory)?]) != pins.factory_runtime_hash
            || he(&[&self.evm.code(&self.cfg.verifier)?]) != self.cfg.verifier_code_hash
            || super::abi::decode_bytes_return(&gamma).as_deref()
                != Some(self.pins.gamma.as_slice())
            || call("VAULT_INITCODE_HASH()")? != pins.vault_initcode_hash
            || call("RECOVERY_INITCODE_HASH()")? != pins.recovery_initcode_hash
            || call("GENERATION()")? != e.generation
            || call("PINS()")? != e.pins
        {
            return refuse(
                WalletReason::BadDeployment,
                "the ERC20 chain or factory graph differs from the release",
            );
        }
        let topics = [
            topic::erc20_activated(),
            token,
            address_word(&vault),
            address_word(&recovery),
        ];
        let data = cat(&[
            &self.domain,
            &self.pins.vault_runtime_code_hash,
            &he(&[&rc]),
        ]);
        let proof = self.evm.matching_mint_receipt_proof(
            &pins.activation_tx,
            &pins.factory,
            &topics,
            Some(&data),
            true,
        )?;
        let log = self.retrying_trust(|t| {
            super::deposit::verify_receipt_log_at(&self.cfg, t, &proof.proof, &pins.factory)
        })?;
        if log.header.number_u64() != self.pins.deployment_block
            || !log
                .topics
                .iter()
                .map(Vec::as_slice)
                .eq(topics.iter().map(|t| t.as_slice()))
            || log.data != data
        {
            return refuse(
                WalletReason::BadDeployment,
                "the certified ERC20 activation differs from the deployment",
            );
        }
        Ok(())
    }

    pub fn pins(&self) -> &DeploymentPins {
        &self.pins
    }

    fn sleep_ms(&self, ms: u64) {
        match &self.sleep {
            Some(f) => f(ms),
            None => std::thread::sleep(std::time::Duration::from_millis(ms)),
        }
    }

    fn now_ms(&self) -> u64 {
        match &self.now {
            Some(f) => f(),
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
        }
    }

    /// Run `f` after every earlier call holding `key` in this instance has finished.
    fn locked<T>(&self, key: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let m = self
            .locks
            .lock()
            .expect("locks")
            .entry(key.to_string())
            .or_default()
            .clone();
        let _g = m.lock().unwrap_or_else(|p| p.into_inner());
        f()
    }

    fn trust(&self) -> TrustInput {
        self.trust.read().expect("trust").clone()
    }

    fn trust_stale(&self, sync: Option<Instant>) -> bool {
        self.trust_freshness_ms.is_some_and(|window| {
            !sync.is_some_and(|start| start.elapsed() < Duration::from_millis(window))
        })
    }

    fn sync_trust(&self, seen: Option<&TrustInput>) -> Result<()> {
        let mut sync = self.trust_sync.lock().expect("trust sync");
        let held = self.trust();
        if let Some(snapshot) = seen {
            if snapshot != &held {
                return Ok(());
            }
        } else if !self.trust_stale(*sync) {
            return Ok(());
        }
        let Some(refresh) = &self.refresh_trust else {
            return refuse(
                WalletReason::TrustInput,
                "a successful UTB sync is required",
            );
        };
        // Failure may leave a verified prefix persisted by the source. Suspend until it can install.
        *sync = None;
        let start = Instant::now();
        let offered = refresh(held.clone())?;
        bind_trust(&offered, &self.cfg)?;
        let old = held.history().entries();
        let incoming = offered.history().entries();
        if incoming.len() < old.len()
            || old
                .iter()
                .zip(incoming)
                .any(|(a, b)| a.entry_id() != b.entry_id())
        {
            return refuse(
                WalletReason::TrustInput,
                "authority refresh does not extend the installed history",
            );
        }
        let key = format!("{}trust-sync", self.journal.prefix);
        let previous = self.journal.store.get(&key)?;
        if let Some(text) = &previous {
            let saved: serde_json::Value = serde_json::from_str(text).map_err(|_| {
                super::errors::wallet_err(
                    WalletReason::TrustInput,
                    "invalid durable UTB checkpoint",
                )
            })?;
            let entry = saved["tipEpoch"]
                .as_str()
                .and_then(|epoch| epoch.parse::<u64>().ok())
                .and_then(|epoch| offered.history().get(epoch));
            if saved["domain"] != hex(&self.domain)
                || saved["genesis"] != hex(&offered.id())
                || !entry.is_some_and(|entry| saved["tipId"] == hex(&entry.entry_id()))
            {
                return refuse(
                    WalletReason::TrustInput,
                    "authority refresh does not extend the durable history",
                );
            }
        }
        if self.trust_freshness_ms.is_some() || previous.is_some() {
            let end = offered.history().latest();
            let Ok(time) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return refuse(WalletReason::TrustInput, "the UTB sync clock is uncertain");
            };
            let record = json!({
                "domain": hex(&self.domain), "genesis": hex(&offered.id()),
                "tipEpoch": end.epoch.to_string(), "tipId": hex(&end.entry_id()),
                "syncedAt": time.as_millis() as u64,
            });
            if !self
                .journal
                .store
                .put_if(&key, previous.as_deref(), &record.to_string())?
            {
                return refuse(WalletReason::JournalConflict, "the UTB sync record changed");
            }
            *sync = Some(start);
        }
        *self.trust.write().expect("trust") = offered;
        Ok(())
    }

    fn retrying_trust<T>(&self, f: impl Fn(&TrustInput) -> Result<T>) -> Result<T> {
        self.sync_trust(None)?;
        let mut refreshed = false;
        loop {
            let held = {
                let sync = self.trust_sync.lock().expect("trust sync");
                if self.trust_stale(*sync) {
                    return refuse(
                        WalletReason::TrustSyncRequired,
                        "the UTB freshness window elapsed before verification",
                    );
                }
                self.trust()
            };
            let result = f(&held);
            {
                let sync = self.trust_sync.lock().expect("trust sync");
                if self.trust() != held {
                    continue;
                }
                if result.is_ok() && self.trust_stale(*sync) {
                    return refuse(
                        WalletReason::TrustSyncRequired,
                        "the UTB freshness window elapsed before publication",
                    );
                }
            }
            if !refreshed
                && self.refresh_trust.is_some()
                && result
                    .as_ref()
                    .is_err_and(|e| e.rule().is_some_and(|rule| rule.retryable()))
            {
                self.sync_trust(Some(&held))?;
                refreshed = true;
                continue;
            }
            return result;
        }
    }

    // ==== EVM -> Unicity ==================================================================================================

    /// r for intent i (never stored unless the wallet asks: it is derivable from k_w and i).
    pub fn secret_of(&self, i: u64) -> [u8; 32] {
        deposit_intent_secret(&self.kw[..], &self.domain, i)
    }

    fn intents_record(&self, next: u64) -> IntentsRecord {
        IntentsRecord {
            base: self.journal.base("intents"),
            key_scheme: self.key_scheme.clone(),
            next: dec(next),
            extra: Default::default(),
        }
    }

    /// Plan a deposit of `amount` to the Unicity owner `owner_key` (compressed key): allocate a never-used intent i, derive r and
    /// rho, and journal the plan with the new high-water mark, which is handed to the backup. Serialized: two plans never share
    /// an intent.
    pub fn plan_deposit(&self, amount: &BigUint, owner_key: &[u8]) -> Result<DepositPlan> {
        self.plan_asset_deposit(amount, owner_key, None)
    }

    pub fn plan_erc20_deposit(
        &self,
        amount: &BigUint,
        min_credit: &BigUint,
        owner_key: &[u8],
    ) -> Result<DepositPlan> {
        self.plan_asset_deposit(amount, owner_key, Some(min_credit))
    }

    fn plan_asset_deposit(
        &self,
        amount: &BigUint,
        owner_key: &[u8],
        min_credit: Option<&BigUint>,
    ) -> Result<DepositPlan> {
        if amount.bits() == 0 || amount.bits() > 256 {
            return refuse(
                WalletReason::BadInput,
                "a deposit amount is a positive uint256",
            );
        }
        if match (&self.cfg.erc20, min_credit) {
            (Some(_), Some(min)) => min.bits() == 0 || min > amount,
            (None, None) => false,
            _ => true,
        } {
            return refuse(
                WalletReason::BadInput,
                "ERC20 deposits require 0 < minCredit <= requested",
            );
        }
        parse_key(owner_key)?;
        self.locked("intents", || {
            let cur = self.journal.intents_for_update()?;
            if let Some(c) = &cur {
                if c.key_scheme != self.key_scheme {
                    return refuse(
                        WalletReason::BadInput,
                        format!("the journal's intents use key scheme {}", c.key_scheme),
                    );
                }
            }
            let i = match &cur {
                None => 0,
                Some(c) => undec64(&c.next)?,
            };
            let mut intents = cur.unwrap_or_else(|| self.intents_record(0));
            let Some(next) = i.checked_add(1) else {
                return refuse(WalletReason::BadInput, "the intent counter is exhausted");
            };
            intents.next = dec(next);
            intents.key_scheme = self.key_scheme.clone();
            // the counter moves first, by compare-and-swap: a crash wastes intent i, another writer makes this one fail; i is never reused
            self.journal.put_intents(&intents)?;
            let r = self.secret_of(i);
            let rho = rho_of(&self.domain, &r);
            let first_owner = first_owner_of(owner_key);
            let mut rec = DepositRecord {
                base: self.journal.base("deposit"),
                key_scheme: self.key_scheme.clone(),
                intent: dec(i),
                amount: dec(amount),
                erc20_token: self.cfg.erc20.as_ref().map(|e| hex(&e.token)),
                requested: min_credit.map(|_| dec(amount)),
                min_credit: min_credit.map(dec),
                approval_sends: Vec::new(),
                owner_key: hex(owner_key),
                first_owner: hex(&first_owner),
                rho: hex(&rho),
                status: "planned".into(),
                backed_up: false,
                sends: Vec::new(),
                deposit_tx: None,
                block_number: None,
                deposit_number: None,
                receipt_proof: None,
                reason: None,
                token: None,
                secret: None,
                planned_block: Some(dec(self.evm.block_number()?)),
                seen_deposits: None,
                extra: Default::default(),
            };
            self.journal.put_deposit(&rec)?;
            if let Some(b) = &self.backup {
                b(intents.clone())?;
                rec.backed_up = true;
                self.journal.put_deposit(&rec)?;
            }
            Ok(DepositPlan {
                intent: i,
                amount: amount.clone(),
                rho,
                calldata: self.deposit_data(&rec)?,
                first_owner,
                record: rec,
            })
        })
    }

    /// Record that the wallet backed up the high-water mark covering this intent by other means.
    pub fn mark_backed_up(&self, intent: u64) -> Result<()> {
        self.locked(&format!("deposit/{intent}"), || {
            let mut rec = self.deposit_record(intent)?;
            rec.backed_up = true;
            self.journal.put_deposit(&rec)
        })
    }

    fn deposit_record(&self, i: u64) -> Result<DepositRecord> {
        match self.journal.deposit_for_update(i)? {
            Some(r) => Ok(r),
            None => refuse(
                WalletReason::JournalNotPersisted,
                format!("no journal entry for intent {i}"),
            ),
        }
    }

    /// Every Deposited event of the vault carrying `rho`, from block `from`, in chain order.
    fn deposits_with_rho(&self, rho: &[u8], from: u64) -> Result<Vec<SeenLog>> {
        let mut out = Vec::new();
        let top = self.evm.block_number()?;
        for l in self.evm.logs(
            &self.cfg.vault,
            &json!([hex(&self.deposit_topic())]),
            from,
            top,
        )? {
            if let Some(d) = decode_asset_deposit(&l.topics, &l.data, self.erc20_token()) {
                if l.address == self.cfg.vault && d.domain == self.domain && d.rho == rho {
                    out.push(SeenLog {
                        tx: l.transaction_hash.clone(),
                        block_number: l.block_number,
                        n: d.n,
                        amount: d.amount,
                        first_owner: d.first_owner,
                    });
                }
            }
        }
        Ok(out)
    }

    fn planned_from(&self, rec: &DepositRecord) -> Result<u64> {
        match &rec.planned_block {
            None => Ok(self.pins.deployment_block),
            Some(b) => undec64(b),
        }
    }

    /// Send the deposit. Refuses a plan whose journal entry is not persisted exactly as planned, or whose high-water mark is not
    /// backed up. Earlier sends of the intent are reconciled first, and before the first send the vault's events are searched for
    /// a deposit that already carries this rho (another device on the same backup), so a retry never deposits twice.
    pub fn submit_deposit<'a>(
        &self,
        plan: impl Into<PlanRef<'a>>,
        signer: &dyn EvmSigner,
    ) -> Result<Deposited> {
        let plan = plan.into();
        let i = match &plan {
            PlanRef::Plan(p) => p.intent,
            PlanRef::Intent(i) => *i,
        };
        let submit = || {
            self.locked(&format!("deposit/{i}"), || {
            let Some(mut rec) = self.journal.deposit_for_update(i)? else {
                return refuse(WalletReason::JournalNotPersisted, format!("intent {i} is not in the journal: plan it first"));
            };
            if let PlanRef::Plan(p) = &plan {
                if rec.rho != hex(&p.rho) || rec.requested.as_ref().unwrap_or(&rec.amount) != &dec(&p.amount) {
                    return refuse(WalletReason::JournalNotPersisted, "the journal entry is not this plan");
                }
            }
            if rho_of(&self.domain, &self.secret_of(i)).as_slice() != unhex(&rec.rho)? {
                return refuse(WalletReason::JournalNotPersisted, "the journal entry does not derive from this wallet key");
            }
            let hw = self.journal.intents_for_update()?;
            match &hw {
                Some(h) if undec64(&h.next)? > i => {}
                _ => return refuse(WalletReason::JournalNotPersisted, "the intent high-water mark does not cover this intent"),
            }
            if self.require_backup && !rec.backed_up {
                return refuse(WalletReason::JournalNotPersisted, "the high-water mark covering this intent is not backed up");
            }
            if rec.status != "planned" && rec.status != "submitted" {
                return Ok(Deposited {
                    tx_hash: unhex(rec.deposit_tx.as_deref().unwrap_or(""))?,
                    deposit_number: undec64(rec.deposit_number.as_deref().unwrap_or(""))?,
                    block_number: undec64(rec.block_number.as_deref().unwrap_or(""))?,
                });
            }
            let mut sends = rec.sends.clone();
            let landed = self.landed_send(&mut sends, None)?;
            if sends != rec.sends {
                rec.sends = sends;
                self.journal.put_deposit(&rec)?;
            }
            match landed {
                Landed::Pending | Landed::Replace(..) => return refuse(WalletReason::Unconfirmed, "an earlier deposit transaction may still be pending: wait or reconcile, never resend blindly"),
                Landed::Receipt(r) => return self.record_deposit(&mut rec, &r),
                Landed::None => {}
            }
            if rec.sends.is_empty() {
                let seen = self.deposits_with_rho(&unhex(&rec.rho)?, self.planned_from(&rec)?)?;
                if !seen.is_empty() {
                    return self.adopt_deposits(&mut rec, &seen);
                }
            }
            let data = self.deposit_data(&rec)?;
            let value = if let Some(erc20) = &self.cfg.erc20 {
                self.require_erc20_qualification()?;
                self.approve_deposit(&mut rec, signer, &erc20.token)?;
                BigUint::default()
            } else {
                undec(&rec.amount)?
            };
            let gas_limit = if self.gas_applies()? {
                self.gas.deposit_gas_limit()
            } else {
                match self.evm.estimate_gas(&signer.address(), &self.cfg.vault, &data, &value)? {
                    Estimate::Gas(gas) => gas.checked_add(gas.div_ceil(5)).unwrap_or_default(),
                    Estimate::Revert { message, .. } => return refuse(WalletReason::Reverted, format!("deposit simulation refused: {message}")),
                }
            };
            if gas_limit == 0 || gas_limit > self.pins.user_gas_limit {
                return fail_d(Rule::CapacityExceeded, "deposit gas exceeds the user limit");
            }
            let tx = self.signed(signer, &self.cfg.vault, &data, value, gas_limit)?;
            rec.sends.push(self.send_record(&tx));
            rec.status = "submitted".into();
            self.journal.put_deposit(&rec)?;
            let Some(r) = self.broadcast_and_wait(&tx)? else {
                return refuse(WalletReason::Unconfirmed, format!("deposit {} has no receipt yet: call submit_deposit again to reconcile", hex(&tx.hash)));
            };
            if !status_is_ok(&r) {
                return refuse(WalletReason::Reverted, format!("deposit {} reverted", hex(&tx.hash)));
            }
            self.record_deposit(&mut rec, &r)
        })
        };
        if self.cfg.erc20.is_some() {
            self.locked(
                &format!("erc20-approval/{}", hex(&signer.address())),
                submit,
            )
        } else {
            submit()
        }
    }

    fn require_erc20_qualification(&self) -> Result<()> {
        if self.cfg.erc20.is_some() && !self.unsafe_test_trust {
            if !self
                .pins
                .erc20
                .as_ref()
                .is_some_and(|e| e.funding_qualified)
                || self.pins.return_reserve_segments < 64
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the ERC20 deployment is awaiting real-value qualification",
                );
            }
            return fail_d(
                Rule::CapacityPreflight,
                "use the reference wallet for the authenticated ERC20 B1 fee envelope",
            );
        }
        Ok(())
    }

    fn erc20_token(&self) -> Option<&[u8; 20]> {
        self.cfg.erc20.as_ref().map(|e| &e.token)
    }

    fn deposit_topic(&self) -> [u8; 32] {
        super::deposit::deposit_topic(self.erc20_token())
    }

    fn credit_bounds(&self, rec: &DepositRecord) -> Result<(BigUint, BigUint)> {
        let (Some(requested), Some(min), Some(token)) =
            (&rec.requested, &rec.min_credit, self.erc20_token())
        else {
            return refuse(
                WalletReason::JournalNotPersisted,
                "the ERC20 intent is missing its token or credit bounds",
            );
        };
        let (requested, min) = (undec(requested)?, undec(min)?);
        if rec.erc20_token.as_deref() != Some(hex(token).as_str())
            || requested.bits() > 256
            || min.bits() == 0
            || min > requested
        {
            return refuse(
                WalletReason::JournalNotPersisted,
                "the ERC20 intent has invalid credit bounds",
            );
        }
        Ok((requested, min))
    }

    fn deposit_data(&self, rec: &DepositRecord) -> Result<Vec<u8>> {
        let owner = unhex(&rec.first_owner)?;
        let rho = unhex(&rec.rho)?;
        if self.cfg.erc20.is_some() {
            let (requested, min) = self.credit_bounds(rec)?;
            Ok(deposit_erc20_calldata(&requested, &min, &owner, &rho))
        } else {
            Ok(deposit_calldata(&owner, &rho))
        }
    }

    fn approve_deposit(
        &self,
        rec: &mut DepositRecord,
        signer: &dyn EvmSigner,
        token: &[u8; 20],
    ) -> Result<()> {
        let (requested, _) = self.credit_bounds(rec)?;
        let address = signer.address();
        let spender = address_word(&self.cfg.vault);
        let allowance = || -> Result<BigUint> {
            let raw = self.evm.call(
                token,
                &cat(&[
                    &sel("allowance(address,address)"),
                    &address_word(&address),
                    &spender,
                ]),
                None,
            )?;
            if raw.len() != 32 {
                return refuse(
                    WalletReason::ProviderFault,
                    "invalid ERC20 allowance response",
                );
            }
            Ok(be_int(&raw))
        };
        if !rec.approval_sends.is_empty() {
            let mut sends = rec.approval_sends.clone();
            let landed = self.landed_send(&mut sends, None)?;
            if matches!(landed, Landed::Pending | Landed::Replace(..)) {
                rec.approval_sends = sends;
                self.journal.put_deposit(rec)?;
                return refuse(
                    WalletReason::Unconfirmed,
                    "an earlier token approval is pending. Call submit_deposit again to reconcile",
                );
            }
            rec.approval_sends.clear();
            self.journal.put_deposit(rec)?;
        }
        let current = allowance()?;
        if current == requested {
            return Ok(());
        }
        let zero = BigUint::default();
        let targets = [&zero, &requested];
        for target in &targets[usize::from(current == zero)..] {
            let data = cat(&[
                &sel("approve(address,uint256)"),
                &spender,
                &super::util::u256(target),
            ]);
            let gas = match self.evm.estimate_gas(&address, token, &data, &zero)? {
                Estimate::Gas(value) => value.checked_add(value.div_ceil(5)).unwrap_or_default(),
                Estimate::Revert { message, .. } => {
                    return refuse(
                        WalletReason::Reverted,
                        format!("token approval simulation refused: {message}"),
                    )
                }
            };
            if gas == 0 || gas > self.pins.user_gas_limit {
                return fail_d(
                    Rule::CapacityExceeded,
                    "approval gas exceeds the user limit",
                );
            }
            let tx = self.signed(signer, token, &data, zero.clone(), gas)?;
            rec.approval_sends = vec![self.send_record(&tx)];
            self.journal.put_deposit(rec)?;
            let Some(receipt) = self.broadcast_and_wait(&tx)? else {
                return refuse(
                    WalletReason::Unconfirmed,
                    "token approval has no receipt yet. Call submit_deposit again to reconcile",
                );
            };
            if !status_is_ok(&receipt) || &allowance()? != *target {
                return refuse(
                    WalletReason::Reverted,
                    "token approval did not set the exact allowance",
                );
            }
            rec.approval_sends.clear();
            self.journal.put_deposit(rec)?;
        }
        Ok(())
    }

    fn record_deposit(&self, rec: &mut DepositRecord, r: &ReceiptJson) -> Result<Deposited> {
        let want_topic = hex(&self.deposit_topic());
        let l = r.logs.iter().find(|x| {
            unhex(&x.address.to_lowercase()).is_ok_and(|a| a == self.cfg.vault)
                && x.topics
                    .first()
                    .is_some_and(|topic| topic.to_lowercase() == want_topic)
        });
        let Some(l) = l else {
            return refuse(
                WalletReason::ProviderFault,
                "the deposit receipt has no Deposited log",
            );
        };
        let topics = l
            .topics
            .iter()
            .map(|x| unhex(&x.to_lowercase()))
            .collect::<Result<Vec<_>>>()?;
        let d = decode_asset_deposit(&topics, &unhex(&l.data.to_lowercase())?, self.erc20_token());
        let Some(d) = d.filter(|d| unhex(&rec.rho).is_ok_and(|rho| d.rho == rho)) else {
            return refuse(
                WalletReason::ProviderFault,
                "the Deposited log is not this intent's",
            );
        };
        // the event's D is this deployment's: the same rho under another vault configuration at this address is not this deposit
        if d.domain != self.domain {
            return refuse(
                WalletReason::ProviderFault,
                "the Deposited log carries another deployment's domain D",
            );
        }
        if self.cfg.erc20.is_some() {
            let (requested, min) = self.credit_bounds(rec)?;
            if d.amount < min || d.amount > requested || hex(&d.first_owner) != rec.first_owner {
                return refuse(
                    WalletReason::ProviderFault,
                    "the ERC20 lock differs from the journaled credit bounds",
                );
            }
            rec.amount = dec(&d.amount);
        }
        let block = super::rpc::qty64(&json!(r.block_number), "blockNumber")?;
        rec.deposit_tx = Some(r.transaction_hash.to_lowercase());
        rec.block_number = Some(dec(block));
        rec.deposit_number = Some(dec(d.n));
        rec.status = "deposited".into();
        // merge, never replace: the record's own deposit, what was journaled before, and every deposit carrying this rho on chain
        let mut entries = vec![SeenDeposit {
            tx: rec.deposit_tx.clone().expect("set"),
            deposit_number: dec(d.n),
            block_number: dec(block),
            amount: dec(&d.amount),
            first_owner: hex(&d.first_owner),
            token: None,
            extra: Default::default(),
        }];
        for x in self.deposits_with_rho(&unhex(&rec.rho)?, self.planned_from(rec)?)? {
            entries.push(seen_entry(&x));
        }
        merge_seen(rec, entries)?;
        self.journal.put_deposit(rec)?;
        Ok(Deposited {
            tx_hash: unhex(rec.deposit_tx.as_deref().expect("set"))?,
            deposit_number: d.n,
            block_number: block,
        })
    }

    /// Journal the deposits found for a record's rho: the first becomes its own, every one is listed (each is a separate root token).
    fn adopt_deposits(&self, rec: &mut DepositRecord, seen: &[SeenLog]) -> Result<Deposited> {
        merge_seen(rec, seen.iter().map(seen_entry).collect())?;
        if rec.status == "planned" || rec.status == "submitted" {
            let first = if self.cfg.erc20.is_some() && rec.requested.is_some() {
                let (requested, min) = self.credit_bounds(rec)?;
                let Some(lock) = seen.iter().find(|s| {
                    s.amount >= min
                        && s.amount <= requested
                        && hex(&s.first_owner) == rec.first_owner
                }) else {
                    return refuse(
                        WalletReason::ProviderFault,
                        "no ERC20 lock matches the journaled credit bounds and owner",
                    );
                };
                lock
            } else {
                &seen[0]
            };
            rec.deposit_tx = Some(hex(&first.tx));
            rec.block_number = Some(dec(first.block_number));
            rec.deposit_number = Some(dec(first.n));
            rec.amount = dec(&first.amount);
            rec.first_owner = hex(&first.first_owner);
            rec.owner_key = hex(&first.first_owner[9..]);
            rec.status = "deposited".into();
        }
        self.journal.put_deposit(rec)?;
        Ok(Deposited {
            tx_hash: unhex(rec.deposit_tx.as_deref().unwrap_or(""))?,
            deposit_number: undec64(rec.deposit_number.as_deref().unwrap_or(""))?,
            block_number: undec64(rec.block_number.as_deref().unwrap_or(""))?,
        })
    }

    /// The receipt proof and J of deposit number `n` of intent `i`, verified offline.
    fn prove_deposit(
        &self,
        i: u64,
        tx: &[u8],
        n: u64,
        amount: &BigUint,
        first_owner: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut topics = vec![self.deposit_topic(), u256_64(n)];
        if let Some(e) = &self.cfg.erc20 {
            topics.push(address_word(&e.token));
        }
        let rp = self.evm.matching_mint_receipt_proof(
            tx,
            &self.cfg.vault,
            &topics,
            None,
            self.cfg.erc20.is_some()
                || hex(&self.cfg.semantic_profile_hash) == IMPORTED_TIP_PROFILE_HASH,
        )?;
        let reason = encode_receipt_backing(&ReceiptBacking {
            d: self.domain,
            n,
            r: self.secret_of(i),
            proof: rp.proof,
        });
        // Enforce the offline verifier's framing before persisting a mint reason.
        let j = Self::decode_deposit_reason(&reason)?;
        let ev =
            self.retrying_trust(|t| verify_deposit_evidence(&self.cfg, &self.domain, t, &j))?;
        if ev.v != *amount || ev.first_owner != first_owner {
            return refuse(
                WalletReason::ProviderFault,
                "the certified deposit is not the planned one",
            );
        }
        Ok((rp.encoded, reason))
    }

    fn decode_deposit_reason(reason: &[u8]) -> Result<ReceiptBacking> {
        decode_receipt_backing(reason).map_err(|err| {
            if err
                .rule()
                .is_some_and(|error| error.innermost() == Rule::InputTooLarge)
            {
                Error::Rule(Nb2Error::with_detail(
                    Rule::InputTooLarge,
                    "this deposit receipt exceeds the offline proof limits for this release",
                ))
            } else {
                err
            }
        })
    }

    /// The ordinary mint with reason J, certified by the aggregator and verified offline.
    fn mint_with(&self, reason: &[u8], owner_key: &[u8], amount: &BigUint) -> Result<Vec<u8>> {
        let j = Self::decode_deposit_reason(reason)?;
        let m = MintTx {
            network: self.cfg.network,
            recipient: signature_predicate(owner_key),
            salt: deposit_salt(&self.domain, j.n, &j.r).to_vec(),
            ty: self.cfg.ty.to_vec(),
            justification: Some(reason.to_vec()),
            data: Some(value_data(&self.cfg.aid, amount)),
            deadline: None,
        };
        let req = mint_request(&m)?;
        let token = token_of_mint(&req.tx, &certify_checked(&*self.aggregator, &req.cd)?);
        let decoded = decode_token(&token)?;
        let held = self.retrying_trust(|t| verify_held(&self.cfg, &self.domain, t, &decoded))?;
        if held.amount != *amount {
            return refuse(WalletReason::ProviderFault, "the minted amount differs");
        }
        Ok(token)
    }

    /// Fetch the certified header evidence and the block's receipts, build the receipt proof and verify it offline (section 6.2
    /// steps 1 to 7), then journal J. Retry `CompanionUnknown` after a round.
    pub fn collect_deposit_proof(&self, intent: u64) -> Result<(Vec<u8>, u64)> {
        self.locked(&format!("deposit/{intent}"), || {
            let mut rec = self.deposit_record(intent)?;
            if rec.status == "proven" || rec.status == "minted" {
                let reason = unhex(rec.reason.as_deref().unwrap_or(""))?;
                if rec.status == "proven" {
                    Self::decode_deposit_reason(&reason)?;
                }
                return Ok((
                    reason,
                    undec64(rec.deposit_number.as_deref().unwrap_or(""))?,
                ));
            }
            if rec.status != "deposited" {
                return refuse(
                    WalletReason::NotPending,
                    format!(
                        "intent {intent} is {}: submit the deposit first",
                        rec.status
                    ),
                );
            }
            let n = undec64(rec.deposit_number.as_deref().unwrap_or(""))?;
            let (proof, reason) = self.prove_deposit(
                intent,
                &unhex(rec.deposit_tx.as_deref().unwrap_or(""))?,
                n,
                &undec(&rec.amount)?,
                &unhex(&rec.first_owner)?,
            )?;
            rec.receipt_proof = Some(hex(&proof));
            rec.reason = Some(hex(&reason));
            rec.status = "proven".into();
            self.journal.put_deposit(&rec)?;
            Ok((reason, n))
        })
    }

    /// The ordinary SDK mint with the receipt-backed reason J, certified by the aggregator and verified offline.
    pub fn mint(&self, intent: u64) -> Result<Vec<u8>> {
        self.locked(&format!("deposit/{intent}"), || {
            let mut rec = self.deposit_record(intent)?;
            if rec.status == "minted" {
                let token = unhex(rec.token.as_deref().unwrap_or(""))?;
                self.verify_token(&token)?;
                return Ok(token);
            }
            if rec.status != "proven" {
                return refuse(
                    WalletReason::NotPending,
                    format!(
                        "intent {intent} is {}: collect the deposit proof first",
                        rec.status
                    ),
                );
            }
            let token = self.mint_with(
                &unhex(rec.reason.as_deref().unwrap_or(""))?,
                &unhex(&rec.owner_key)?,
                &undec(&rec.amount)?,
            )?;
            rec.token = Some(hex(&token));
            rec.status = "minted".into();
            let own = rec.deposit_number.clone();
            if let Some(mine) = rec.seen_deposits.as_mut().and_then(|s| {
                s.iter_mut()
                    .find(|x| Some(&x.deposit_number) == own.as_ref())
            }) {
                mine.token = rec.token.clone();
            }
            self.journal.put_deposit(&rec)?;
            self.verify_token(&token)?;
            Ok(token)
        })
    }

    /// Mint a further deposit that carries this intent's rho (`seenDeposits`): a reused secret, or a second device. Its value is
    /// a separate root token with its own deposit number; nothing is lost.
    pub fn mint_extra_deposit(&self, intent: u64, deposit_number: u64) -> Result<Vec<u8>> {
        self.locked(&format!("deposit/{intent}"), || {
            let mut rec = self.deposit_record(intent)?;
            let want = dec(deposit_number);
            let Some(x) = rec
                .seen_deposits
                .as_ref()
                .and_then(|s| s.iter().find(|s| s.deposit_number == want))
                .cloned()
            else {
                return refuse(
                    WalletReason::NotPending,
                    format!("no deposit number {deposit_number} is journaled for intent {intent}"),
                );
            };
            if let Some(t) = &x.token {
                let token = unhex(t)?;
                self.verify_token(&token)?;
                return Ok(token);
            }
            // the entry's own first owner: another device may have deposited this rho to another key
            let first_owner = unhex(&x.first_owner)?;
            let amount = undec(&x.amount)?;
            let (_, reason) = self.prove_deposit(
                intent,
                &unhex(&x.tx)?,
                deposit_number,
                &amount,
                &first_owner,
            )?;
            let token = self.mint_with(&reason, &first_owner[9..], &amount)?;
            if let Some(e) = rec
                .seen_deposits
                .as_mut()
                .and_then(|s| s.iter_mut().find(|s| s.deposit_number == want))
            {
                e.token = Some(hex(&token));
            }
            self.journal.put_deposit(&rec)?;
            self.verify_token(&token)?;
            Ok(token)
        })
    }

    /// Recover deposits from the seed (k_w) and a backed-up high-water mark (section 5.1): every intent below `next` is matched by
    /// its rho against the vault's Deposited events. A match upgrades a planned or submitted record (or creates the record) to
    /// deposited; every deposit number seen for a rho is journaled. A look-ahead past the mark does not replace it.
    pub fn recover_deposits(&self, next: u64) -> Result<Vec<u64>> {
        self.locked("intents", || {
            let cur = self.journal.intents_for_update()?;
            let behind = match &cur {
                None => true,
                Some(c) => undec64(&c.next)? < next,
            };
            if behind {
                let mut r = cur.unwrap_or_else(|| self.intents_record(next));
                r.next = dec(next);
                r.key_scheme = self.key_scheme.clone();
                self.journal.put_intents(&r)?;
            }
            Ok(())
        })?;
        let mut want: HashMap<[u8; 32], u64> = HashMap::new();
        for i in 0..next {
            want.insert(rho_of(&self.domain, &self.secret_of(i)), i);
        }
        let mut by_intent: BTreeMap<u64, Vec<SeenLog>> = BTreeMap::new();
        let top = self.evm.block_number()?;
        for l in self.evm.logs(
            &self.cfg.vault,
            &json!([hex(&self.deposit_topic())]),
            self.pins.deployment_block,
            top,
        )? {
            let Some(d) = decode_asset_deposit(&l.topics, &l.data, self.erc20_token()) else {
                continue;
            };
            if l.address != self.cfg.vault || d.domain != self.domain {
                continue;
            }
            let Some(&i) = want.get(d.rho.as_slice()) else {
                continue;
            };
            by_intent.entry(i).or_default().push(SeenLog {
                tx: l.transaction_hash.clone(),
                block_number: l.block_number,
                n: d.n,
                amount: d.amount,
                first_owner: d.first_owner,
            });
        }
        let mut found = Vec::new();
        for (i, seen) in by_intent {
            self.locked(&format!("deposit/{i}"), || {
                let mut rec = match self.journal.deposit_for_update(i)? {
                    Some(r) => r,
                    None => DepositRecord {
                        base: self.journal.base("deposit"),
                        key_scheme: self.key_scheme.clone(),
                        intent: dec(i),
                        amount: dec(&seen[0].amount),
                        erc20_token: self.erc20_token().map(|token| hex(token)),
                        requested: None,
                        min_credit: None,
                        approval_sends: Vec::new(),
                        owner_key: hex(&seen[0].first_owner[9..]),
                        first_owner: hex(&seen[0].first_owner),
                        rho: hex(&rho_of(&self.domain, &self.secret_of(i))),
                        status: "planned".into(),
                        backed_up: true,
                        sends: Vec::new(),
                        deposit_tx: None,
                        block_number: None,
                        deposit_number: None,
                        receipt_proof: None,
                        reason: None,
                        token: None,
                        secret: None,
                        planned_block: None,
                        seen_deposits: None,
                        extra: Default::default(),
                    },
                };
                self.adopt_deposits(&mut rec, &seen).map(|_| ())
            })?;
            found.push(i);
        }
        Ok(found)
    }

    // ==== circulation =====================================================================================================

    /// Verify a held token fully offline (receipt origin, lineage, every certificate): its ID, amount, owner and spendable state.
    pub fn verify_token(&self, token: &[u8]) -> Result<HeldToken> {
        let t = decode_token(token)?;
        let h = self.retrying_trust(|tr| verify_held(&self.cfg, &self.domain, tr, &t))?;
        Ok(HeldToken {
            token_id: h.token_id,
            amount: h.amount,
            owner: (h.owner.ty == PRED_SIGNATURE).then_some(h.owner.params),
            state: h.state,
        })
    }

    /// Verify incoming lineage and bind its receipt to the paired RPC's canonical child.
    pub fn verify_received_token(&self, token: &[u8]) -> Result<HeldToken> {
        if self.cfg.erc20.is_none()
            && hex(&self.cfg.semantic_profile_hash) != IMPORTED_TIP_PROFILE_HASH
        {
            return self.verify_token(token);
        }
        let part = decode_token(token)?;
        let mint = &part.levels().next().expect("nonempty lineage").mint;
        let backing = decode_receipt_backing(mint.justification.as_deref().unwrap_or(&[]))?;
        self.retrying_trust(|trust| {
            let held = verify_held(&self.cfg, &self.domain, trust, &part)?;
            self.evm.check_mint_receipt(&backing.proof)?;
            Ok(HeldToken {
                token_id: held.token_id,
                amount: held.amount,
                owner: (held.owner.ty == PRED_SIGNATURE).then_some(held.owner.params),
                state: held.state,
            })
        })
    }

    /// An ordinary transfer to `to_key`; the result is verified before it is returned.
    pub fn transfer(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        to_key: &[u8],
    ) -> Result<Vec<u8>> {
        self.verify_token(token)?;
        parse_key(to_key)?;
        let req = transfer_request(
            token,
            owner,
            &TransferTx {
                recipient: signature_predicate(to_key),
                mask: fresh_mask().to_vec(),
                data: None,
                deadline: None,
            },
        )?;
        let out = append_transfer(
            token,
            &req.tx,
            &certify_checked(&*self.aggregator, &req.cd)?,
        )?;
        self.verify_token(&out)?;
        Ok(out)
    }

    /// The default split ID: H_U(C(b("UNICITY_NB2_WALLET_SPLIT"), b(source))).
    pub fn default_split_id(token: &[u8]) -> [u8; 32] {
        hu(&[&c_arr(&[
            &c_bytes(b"UNICITY_NB2_WALLET_SPLIT"),
            &c_bytes(token),
        ])])
    }

    /// Split a held token into whole parts. The plan is journaled first, then
    /// the burn's exact request, the burned parent and each child as it is minted; a call with the same `split_id` resumes.
    pub fn split(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        outputs: &[(Vec<u8>, BigUint)],
        split_id: Option<[u8; 32]>,
    ) -> Result<Vec<Vec<u8>>> {
        let id = split_id.unwrap_or_else(|| Self::default_split_id(token));
        self.locked(&format!("split/{}", hex(&id)), || {
            self.split_inner(token, owner, outputs, &id)
        })
    }

    fn split_inner(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        outputs: &[(Vec<u8>, BigUint)],
        id: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>> {
        let mut rec = match self.journal.split_for_update(&hex(id))? {
            Some(r) => r,
            None => {
                let held = self.verify_token(token)?;
                if outputs.is_empty() {
                    return refuse(WalletReason::BadInput, "a split requires an output");
                }
                let mut sum = BigUint::default();
                for (k, a) in outputs {
                    if a.bits() == 0 {
                        return refuse(WalletReason::BadInput, "every output amount is positive");
                    }
                    parse_key(k)?;
                    sum += a;
                }
                if sum != held.amount {
                    return refuse(
                        WalletReason::BadInput,
                        format!("the outputs sum to {sum}, the token holds {}", held.amount),
                    );
                }
                let r = SplitRecord {
                    base: self.journal.base("split"),
                    split_id: hex(id),
                    source: hex(token),
                    outputs: outputs
                        .iter()
                        .map(|(k, a)| SplitOutputRecord {
                            owner_key: hex(k),
                            amount: dec(a),
                            salt: hex(&fresh_mask()),
                            token: None,
                            extra: Default::default(),
                        })
                        .collect(),
                    mask: hex(&fresh_mask()),
                    status: "planned".into(),
                    burn_tx: None,
                    burn_request: None,
                    burned: None,
                    extra: Default::default(),
                };
                self.journal.put_split(&r)?;
                r
            }
        };
        let parent = decode_token(&unhex(&rec.source)?)?;
        let outs = rec
            .outputs
            .iter()
            .map(|o| {
                Ok(SplitOutput {
                    owner_key: unhex(&o.owner_key)?,
                    amount: undec(&o.amount)?,
                    salt: unhex(&o.salt)?,
                    deadline: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let plan = split_plan(
            &parent,
            &outs,
            &self.cfg.ty,
            &self.cfg.aid,
            &unhex(&rec.mask)?,
            None,
        )?;
        if rec.status == "planned" {
            let req = transfer_request(&unhex(&rec.source)?, owner, &plan.burn)?;
            rec.burn_tx = Some(hex(&req.tx));
            rec.burn_request = Some(hex(&req.cd));
            rec.status = "burn-requested".into();
            self.journal.put_split(&rec)?;
        }
        let verify_burn = |burned: Vec<u8>| {
            let part = decode_token(&burned)?;
            let split = self.retrying_trust(|t| verify_split(&self.cfg, &self.domain, t, &part))?;
            if split.manifest != plan.tree.root() {
                return refuse(
                    WalletReason::ProviderFault,
                    "certified split manifest differs from the plan",
                );
            }
            Ok((burned, split))
        };
        let refresh_burn = |rec: &mut SplitRecord| -> Result<_> {
            let proof = certify_checked(
                &*self.aggregator,
                &unhex(rec.burn_request.as_deref().unwrap_or(""))?,
            )?;
            let verified = verify_burn(append_transfer(
                &unhex(&rec.source)?,
                &unhex(rec.burn_tx.as_deref().unwrap_or(""))?,
                &proof,
            )?)?;
            rec.burned = Some(hex(&verified.0));
            rec.status = "burned".into();
            self.journal.put_split(rec)?;
            Ok(verified)
        };
        let (burned, split) = if rec.status == "burn-requested" {
            refresh_burn(&mut rec)?
        } else {
            match verify_burn(unhex(rec.burned.as_deref().unwrap_or(""))?) {
                Ok(verified) => verified,
                // A journal from the previous verifier may have recorded an unchecked proof.
                Err(_)
                    if rec.status == "burned"
                        && rec.outputs.iter().all(|output| output.token.is_none()) =>
                {
                    refresh_burn(&mut rec)?
                }
                Err(error) => return Err(error),
            }
        };
        for k in 0..rec.outputs.len() {
            if rec.outputs[k].token.is_some() {
                continue;
            }
            let (m, allocation) = child_mint(&split.link, &plan.tree, &plan.children[k])?;
            let req = mint_request(&m)?;
            let child = token_of_child(
                &burned,
                &allocation,
                &req.tx,
                &certify_checked(&*self.aggregator, &req.cd)?,
            )?;
            let v = self.verify_token(&child)?;
            if v.amount != undec(&rec.outputs[k].amount)? {
                return refuse(
                    WalletReason::ProviderFault,
                    "a split child has another amount",
                );
            }
            rec.outputs[k].token = Some(hex(&child));
            self.journal.put_split(&rec)?;
        }
        rec.status = "minted".into();
        self.journal.put_split(&rec)?;
        rec.outputs
            .iter()
            .map(|o| {
                let token = unhex(o.token.as_deref().unwrap_or(""))?;
                self.verify_token(&token)?;
                Ok(token)
            })
            .collect()
    }

    // ==== Unicity -> EVM ==================================================================================================

    /// The newest verified seal receipt (section 12.2) and its container, or None when the vault has never sealed.
    pub fn newest_seal_receipt(&self) -> Result<Option<(SealReceipt, Vec<u8>)>> {
        let Some(log) = self
            .evm
            .newest_seal(&self.cfg.vault, self.pins.deployment_block)?
        else {
            return Ok(None);
        };
        let rp = self.evm.receipt_proof(
            &log.transaction_hash,
            &self.cfg.vault,
            &topic::segment_sealed(),
        )?;
        let receipt =
            self.retrying_trust(|t| verify_seal_receipt(&self.cfg, &self.domain, t, &rp.encoded))?;
        Ok(Some((receipt, rp.encoded)))
    }

    /// Plan the return of a whole held part to `recipient` on the EVM: verify its full provenance, pick the index from a verified
    /// seal receipt, and price the history owed from `a` plus the reserve under the transaction and payer limits.
    /// ERC20 requires a bounded continuation quote and can use it when ordinary capacity or funding is insufficient.
    /// Journals the plan. `state_read` is the stateReadOnly substitute (Some(verified index)).
    pub fn plan_return(
        &self,
        token: &[u8],
        recipient: &[u8],
        payer: &[u8],
        state_read: Option<u64>,
    ) -> Result<ReturnPlan> {
        let return_id = hu(&[token]);
        self.locked(&format!("return/{}", hex(&return_id)), || {
            let part = decode_token(token)?;
            let held = self.retrying_trust(|t| verify_held(&self.cfg, &self.domain, t, &part))?;
            if recipient.len() != 20 {
                return refuse(WalletReason::BadInput, "an EVM recipient is 20 bytes");
            }
            let recipient: [u8; 20] = arr(recipient);
            if recipient.iter().all(|&x| x == 0) || recipient == self.cfg.vault {
                return refuse(WalletReason::RecipientRefused, "the zero address and the vault are refused");
            }
            let mut warnings = Vec::new();
            if self.cfg.erc20.is_some() {
                self.preview_erc20_recipient(&recipient, &held.amount)?;
                warnings.push("The burn fixes this recipient. Permanent blocking or an outbound tax can strand the claim.".to_string());
            }
            if !self.evm.code(&recipient)?.is_empty() {
                warnings.push("the recipient is a contract: a payout it refuses strands the burn (simulation is not a guarantee)".to_string());
            }
            // the index
            let (a, start_head);
            let mut from_block = self.pins.deployment_block;
            let mut seal_receipt = None;
            if let Some(verified) = state_read {
                let st = self.evm.vault_state(&self.cfg.vault)?;
                check_state_read(self.pins.state_read_only, st.segment, verified, self.pins.max_jump.unwrap_or(64))?;
                a = st.segment;
                start_head = if a == 0 { genesis_head(&self.domain, self.cfg.k) } else { st.head };
            } else {
                let sr = self.newest_seal_receipt()?;
                (a, start_head) = burn_index(&self.cfg, &self.domain, sr.as_ref().map(|x| &x.0));
                if let Some((r, encoded)) = &sr {
                    from_block = r.block_number;
                    seal_receipt = Some(hex(encoded));
                    // availability, not safety: an old receipt anchors the burn low (more history to prove), never in the future
                    let age = self.evm.block_number()?.saturating_sub(r.block_number);
                    if age > self.max_seal_age_blocks {
                        warnings.push(format!("the newest seal receipt served is {age} blocks old: the provider may be hiding newer seals; the burn then owes more history"));
                    }
                }
            }
            let mut record = ReturnRecord {
                base: self.journal.base("return"),
                return_id: hex(&return_id),
                source: hex(token),
                amount: dec(&held.amount),
                recipient: hex(&recipient),
                a: dec(a),
                start_head: hex(&start_head),
                from_block: dec(from_block),
                seal_receipt,
                status: "planned".into(),
                burn_tx: None,
                burn_request: None,
                burned: None,
                eta: None,
                sends: Vec::new(),
                payer: Some(hex(payer)),
                first_send_block: None,
                paid: None,
                extra: Default::default(),
            };
            if self.cfg.erc20.is_some() {
                record.extra.insert("erc20PayerState".into(), json!(1));
            }
            let (c_obs, ordinary) = self.admit_return(&mut record, token, &held.amount, &recipient, a, payer)?;
            if let Some(existing) = self.journal.ret_for_update(&hex(&return_id))? {
                let existing = if self.cfg.erc20.is_some() {
                    self.journal.require_erc20_return_state(self.cfg.chain_id, &existing)?.unwrap_or(existing)
                } else {
                    existing
                };
                if existing.status != "planned" {
                    return refuse(WalletReason::NotPending, format!("this part's return is already {}", existing.status));
                }
            }
            self.journal.put_return(&record)?;
            Ok(ReturnPlan {
                return_id,
                amount: held.amount,
                recipient,
                a,
                c_obs,
                p_now: c_obs - a,
                p_max: ordinary.map_or(0, |pf| pf.p_max),
                margin_segments: ordinary.map_or(0, |pf| pf.p_max as i128 - pf.need as i128),
                gas_limit: ordinary.map_or(0, |pf| pf.gas),
                continuation_only: ordinary.is_none(),
                warnings,
                record,
            })
        })
    }

    /// The section 12.5 preflight for burning `token` at index `a` to `recipient`, with a fresh endpoint estimate
    /// (c_obs = max(c, a); the state read is an availability assumption, not evidence) and the payer's funds for the worst-case
    /// gas limit.
    /// Whether the gas model applies to the deployment (`bridge.ts` gasApplies): a model that says which deployments it is calibrated
    /// for (the default does) is shown the verifier's runtime code (whose hash must be Γ's), the vault's (whose hash must be the
    /// manifest's), the code at the verifier's first CREATE address (its helper) and the manifest's native gas schedule; a model that
    /// does not say is used as supplied.
    fn gas_applies(&self) -> Result<bool> {
        if let Some(f) = *self.gas_fits.lock().unwrap() {
            return Ok(f);
        }
        let empty = DeploymentCode {
            gamma: &[],
            verifier: &[],
            k: 0,
            b: 0,
            qmax: &[],
            verifier_code: &[],
            helper_code: &[],
            vault_code: &[],
            native_gas_schedule: None,
        };
        if self.gas.supports_deployment(&empty).is_none() {
            return Ok(true);
        }
        let verifier_code = self.evm.code(&self.cfg.verifier)?;
        if he(&[&verifier_code]) != self.cfg.verifier_code_hash {
            return refuse(
                WalletReason::BadDeployment,
                "the verifier's runtime code is not the one Γ pins",
            );
        }
        let vault_code = self.evm.code(&self.cfg.vault)?;
        if he(&[&vault_code]) != self.pins.vault_runtime_code_hash {
            return refuse(
                WalletReason::BadDeployment,
                "the vault runtime code hash is not the pinned one",
            );
        }
        let helper_code = if self.cfg.erc20.is_some() {
            let address = self.evm.call(&self.cfg.verifier, &sel("LINEAGE()"), None)?;
            if address.len() != 32 || address[..12] != [0; 12] {
                return refuse(
                    WalletReason::BadDeployment,
                    "the ERC20 ordinary verifier returned an invalid lineage address",
                );
            }
            let code = self.evm.code(&address[12..])?;
            let expected = self
                .evm
                .call(&self.cfg.verifier, &sel("LINEAGE_HASH()"), None)?;
            if code.is_empty() || he(&[&code]).as_slice() != expected {
                return refuse(
                    WalletReason::BadDeployment,
                    "the ERC20 lineage helper runtime differs from the verifier binding",
                );
            }
            code
        } else {
            self.evm.code(&create_address(&self.cfg.verifier, 1))?
        };
        let qmax = self.cfg.qmax.to_bytes_be();
        let fits = self
            .gas
            .supports_deployment(&DeploymentCode {
                gamma: &self.pins.gamma,
                verifier: &self.cfg.verifier,
                k: self.cfg.k,
                b: self.cfg.b,
                qmax: &qmax,
                verifier_code: &verifier_code,
                helper_code: &helper_code,
                vault_code: &vault_code,
                native_gas_schedule: self.pins.native_gas_schedule.as_deref(),
            })
            .unwrap_or(true);
        *self.gas_fits.lock().unwrap() = Some(fits);
        Ok(fits)
    }

    fn preflight(
        &self,
        token: &[u8],
        amount: &BigUint,
        recipient: &[u8; 20],
        a: u64,
        payer: &[u8],
    ) -> Result<(u64, PreflightResult)> {
        if !self.gas_applies()? {
            return fail_d(
                Rule::CapacityPreflight,
                format!("the gas model {} is not calibrated for this deployment (its verifier, helper and vault code, its native gas schedule): supply a GasModel for it", self.gas.name()),
            );
        }
        let st = self.evm.vault_state(&self.cfg.vault)?;
        let c_obs = st.segment.max(a);
        let r = encode_return_data(&ReturnData {
            d: self.domain,
            asset: self.cfg.asset,
            recipient: *recipient,
            amount: amount.clone(),
            min_index: a,
        });
        let l_t = (evidence_of(token).len() + burn_pair_bound(r.len())) as u64;
        let l_o = other_bytes(l_t as usize) as u64;
        let lineage = lineage_of(&decode_token(token)?);
        let gas_at = |p: u64| {
            self.gas.redeem_gas_limit(&RedeemShape {
                evidence_bytes: l_t as usize,
                lineage: &lineage,
                pending_transactions: 1,
                proofs: p,
                k: self.cfg.k,
            })
        };
        let pins = &self.pins;
        let pf = capacity_preflight(&Preflight {
            l_max: pins.max_encoded_tx_bytes,
            l_t,
            l_o,
            k: self.cfg.k,
            a,
            c_obs,
            reserve: pins.return_reserve_segments,
            gas_at: &gas_at,
            user_gas_limit: pins.user_gas_limit,
        })?;
        // the payer must fund the worst-case gas limit at the current fee level (twice the base fee plus the priority fee)
        let (base_fee, priority) = self.evm.fees()?;
        let cost = BigUint::from(pf.gas) * (BigUint::from(2u8) * base_fee + priority);
        let bal = self.evm.balance(payer)?;
        if bal < cost {
            return refuse(
                WalletReason::InsufficientFunds,
                format!(
                    "the payer holds {bal} wei, the worst-case gas limit {} needs {cost}",
                    pf.gas
                ),
            );
        }
        Ok((c_obs, pf))
    }

    fn admit_return(
        &self,
        record: &mut ReturnRecord,
        source: &[u8],
        amount: &BigUint,
        recipient: &[u8; 20],
        a: u64,
        payer: &[u8],
    ) -> Result<(u64, Option<PreflightResult>)> {
        self.require_erc20_qualification()?;
        if self.holder_commitment
            && self.cfg.erc20.is_none()
            && (!self.evm.code(recipient)?.is_empty()
                || self.evm.nonce(recipient, "finalized")? == 0)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "native holder returns require a finalized externally owned recipient",
            );
        }
        let (mut observed, ordinary) = match self.preflight(source, amount, recipient, a, payer) {
            Ok((observed, preflight)) => (observed, Some(preflight)),
            Err(error)
                if (self.cfg.erc20.is_some() || self.holder_commitment)
                    && (error
                        .rule()
                        .is_some_and(|e| e.rule == Rule::CapacityPreflight)
                        || error.reason() == Some(WalletReason::InsufficientFunds)) =>
            {
                (self.evm.vault_state(&self.cfg.vault)?.segment.max(a), None)
            }
            Err(error) => return Err(error),
        };
        let offered =
            self.quote_erc20_continuation(record, source, a, &mut observed, payer, ordinary)?;
        Ok((observed, ordinary.filter(|_| offered)))
    }

    fn return_record(&self, id: &[u8; 32]) -> Result<ReturnRecord> {
        match self.journal.ret_for_update(&hex(id))? {
            Some(r) => {
                if self.cfg.erc20.is_some() {
                    return Ok(self
                        .journal
                        .require_erc20_return_state(self.cfg.chain_id, &r)?
                        .unwrap_or(r));
                }
                Ok(r)
            }
            None => refuse(
                WalletReason::JournalNotPersisted,
                format!("no journal entry for return {}", hex(id)),
            ),
        }
    }

    fn quote_erc20_continuation(
        &self,
        record: &mut ReturnRecord,
        source: &[u8],
        a: u64,
        observed: &mut u64,
        payer: &[u8],
        ordinary: Option<PreflightResult>,
    ) -> Result<bool> {
        if self.cfg.erc20.is_none() && !self.holder_commitment {
            return Ok(ordinary.is_some());
        }
        let Some(quote) = &self.erc20_return_recovery else {
            return fail_d(
                Rule::CapacityPreflight,
                "a bounded ERC20 continuation quote is required",
            );
        };
        if self.holder_commitment && quote.backlog.holder_window_ms == 0 {
            return fail_d(
                Rule::CapacityPreflight,
                "a qualified holder window is required",
            );
        }
        let release = self
            .holder_commitment
            .then(|| self.holder_release())
            .transpose()?;
        if let Some(release) = release {
            self.check_holder_release_deployment(release, &quote.deployment)?;
            if let Some(terms) = self.final_settlement_terms() {
                terms.require_preparation_slack(1)?;
            }
        }
        self.verify_return_recovery_deployment(&quote.deployment)?;
        self.check_erc20_bid(&quote.limits)?;
        let other = self.check_admission_payer(record, payer)?;
        let mut final_snapshot = None;
        let observation = if let Some(release) = release {
            // Even before opening the certified head, the signed holder window owes at least 64 new seals.
            if let Some(net) = quote
                .backlog
                .advance_batch
                .and_then(|batch| (batch as u64).checked_sub(quote.backlog.advance_peak_seals))
                .filter(|net| *net > 0)
            {
                let min_advances = 64u64.div_ceil(net);
                let token = decode_token(source)?;
                let operations = token
                    .ancestors
                    .iter()
                    .map(|level| level.transfers.len() + 1)
                    .sum::<usize>()
                    + token.part.transfers.len()
                    + 2;
                let runs = if self.cfg.erc20.is_some() {
                    operations
                } else {
                    operations.div_ceil(16)
                };
                let min_time = u128::from(quote.backlog.holder_window_ms)
                    + u128::from(quote.signing_bounds.progress_window_ms)
                    + u128::from(min_advances) * u128::from(quote.signing_bounds.advance_window_ms)
                    + u128::from(quote.backlog.final_inclusion_ms);
                release
                    .check_upper_horizon(u128::from(min_advances) + runs as u128 + 1, min_time)?;
            }
            let terms = self.final_settlement_terms();
            let CertifiedVaultObservation {
                header,
                hash,
                segment,
                last_seal,
                ..
            } = self.retrying_trust(|trust| {
                self.evm.certified_vault_observation(
                    &self.cfg,
                    trust,
                    &self.pins.vault_runtime_code_hash,
                    None,
                    VaultProofSlots::Archive,
                )
            })?;
            if self.pins.seal_spacing_blocks != Some(terms.map_or(0, |terms| terms.spacing)) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "holder policy seal spacing differs from the authenticated deployment",
                );
            }
            self.check_vault_pacing(segment, last_seal)?;
            let now = self.now_ms();
            self.check_holder_observation_age(header.timestamp, now, quote.observation_age_ms)?;
            if segment < a {
                return fail_d(
                    Rule::CapacityPreflight,
                    "certified observation precedes the signed anchor",
                );
            }
            let mut admission = json!({
                "admittedAtMs": dec(now), "block": dec(header.number_u64()), "blockHash": hex(&hash),
                "holderWindowMs": quote.backlog.holder_window_ms,
                "advanceArrivals": dec(quote.backlog.advance_peak_seals),
                "finalArrivals": dec(quote.backlog.final_peak_seals),
                "binding": hex(&release.binding), "firstFee": dec(release.first_fee()),
                "firstTip": dec(&release.inclusion_tip), "maxReplacementsPerNonce": release.max_replacements_per_nonce,
                "receiptBytes": super::recovery_cost::B1_RECEIPT_BYTES,
            });
            if let Some(terms) = &release.deployment_bound {
                if header.number_u64() < terms.reference_block
                    || header.base_fee_per_gas > terms.base_fee_ceiling_wei.into()
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "certified head is outside the release fee bounds",
                    );
                }
                terms.check_parent(header.number_u64(), &header.base_fee_per_gas)?;
                admission["startingNonce"] =
                    json!(dec(other.finalized_nonce.ok_or_else(|| {
                        Nb2Error::with_detail(
                            Rule::CapacityPreflight,
                            "missing certified payer nonce",
                        )
                    })?));
                let (base, reference_hash) = if header.number_u64() == terms.reference_block {
                    (header.base_fee_per_gas.clone(), hash)
                } else {
                    let (reference, hash) = self.retrying_trust(|trust| {
                        self.evm
                            .certified_execution_at(&self.cfg, trust, terms.reference_block)
                    })?;
                    (reference.base_fee_per_gas, hash)
                };
                if reference_hash != terms.reference_hash
                    || base != terms.reference_base_fee_wei.into()
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "certified pricing reference differs from the release",
                    );
                }
                admission["baseFeeRule"] = json!("d2-deployment-bound");
            }
            *observed = segment;
            let number = header.number_u64();
            if let Some(terms) = terms {
                admission["settlementWindowVersion"] = json!(IDLE_SETTLEMENT_WINDOW_VERSION);
                let (inclusion, paid) = terms.packet_heights(number, last_seal)?;
                admission["finalSettlement"] =
                    json!({ "inclusionBlock": dec(inclusion), "paidBlock": dec(paid) });
                final_snapshot = Some((header, hash));
            }
            Some((number, now, admission))
        } else {
            None
        };
        let mut limits = quote.limits.clone();
        limits.signed_bytes = limits
            .signed_bytes
            .min(self.pins.max_encoded_tx_bytes as usize);
        limits.gas = limits.gas.min(self.pins.user_gas_limit);
        limits.balance = limits.balance.min(self.erc20_free_balance(payer, &other)?);
        let deployment_bound = observation.as_ref().and_then(|_| {
            quote
                .holder_release
                .as_ref()
                .and_then(|release| release.deployment_bound.as_ref())
        });
        if deployment_bound.is_some() {
            (limits.max_fee_per_gas, limits.max_priority_fee_per_gas) =
                self.holder_release()?.maximum_bid()?;
        }
        let ordinary = ordinary
            .filter(|_| {
                (observation.is_none() || self.cfg.erc20.is_none() || deployment_bound.is_some())
                    && quote.ordinary_attempts.is_some()
            })
            .map(|pf| {
                let return_data = encode_return_data(&ReturnData {
                    d: self.domain,
                    asset: self.cfg.asset,
                    recipient: unhex_n(&record.recipient)?,
                    amount: undec(&record.amount)?,
                    min_index: a,
                });
                let evidence = evidence_of(source).len() + burn_pair_bound(return_data.len());
                let mut gas = pf.gas;
                let mut need = pf.need;
                if let Some(terms) = deployment_bound {
                    need = need.max(
                        observed
                            .saturating_sub(a)
                            .saturating_add(64)
                            .saturating_add(terms.ordinary_progress_seals),
                    );
                    if need > 1024 {
                        return Ok(None);
                    }
                    let token = decode_token(source)?;
                    let Some(bounded) = self.gas.redeem_gas_limit(&RedeemShape {
                        evidence_bytes: evidence,
                        lineage: &lineage_of(&token),
                        pending_transactions: 1,
                        proofs: need,
                        k: self.cfg.k,
                    }) else {
                        return Ok(None);
                    };
                    gas = gas.max(bounded);
                }
                let history = if need == 0 {
                    0
                } else {
                    32 + need as usize * super::segment::gap_proof_len(self.cfg.k)
                };
                let (attempts_before_fallback, inclusion_ms) =
                    quote.ordinary_attempts.unwrap_or_default();
                Ok::<_, Error>(Some(Erc20OrdinaryBound {
                    gas,
                    calldata_bytes: super::abi::redeem_calldata_length(evidence, history),
                    attempts_before_fallback,
                    inclusion_ms,
                }))
            })
            .transpose()?
            .flatten()
            .filter(|call| quote_erc20_call(call.calldata_bytes, call.gas, &limits).is_some());
        if deployment_bound.is_some()
            && self.cfg.erc20.is_some()
            && quote.ordinary_attempts.is_some()
            && ordinary.is_none()
        {
            return fail_d(
                Rule::CapacityPreflight,
                "qualified ordinary WUCT route lacks full history or funding",
            );
        }
        let backlog = RecoveryBacklog {
            signed_start: a,
            observed: *observed,
            receipt_p99_ms: if observation.is_some() {
                quote.signing_bounds.advance_window_ms
            } else {
                quote.backlog.receipt_p99_ms
            },
            progress_window_ms: quote.signing_bounds.progress_window_ms,
            ..quote.backlog.clone()
        };
        let seal = record.seal_receipt.as_deref().map(unhex).transpose()?;
        let admission = self.retrying_trust(|trust| {
            preflight_recovery_with_signing_bounds(
                &AdmissionContext {
                    gamma: &self.pins.gamma,
                    trust,
                    params: &build_params(self.pins.build),
                    deployment: &quote.deployment,
                    calibration: &*quote.calibration,
                    limits: &limits,
                },
                source,
                &backlog,
                seal.as_deref(),
                Some(&quote.signing_bounds),
                ordinary.as_ref(),
            )
        })?;
        let calls = admission.run.len() as u128
            + u128::from(admission.advance_calls)
            + 1
            + u128::from(admission.prior_attempts);
        let observation = if let Some((block, admitted_at, mut observation)) = observation {
            let duration = u128::from(backlog.holder_window_ms)
                + u128::from(backlog.progress_window_ms)
                + u128::from(admission.advance_calls) * u128::from(backlog.receipt_p99_ms)
                + u128::from(backlog.final_inclusion_ms);
            let release = self.holder_release()?;
            let blocks = release.check_horizon(calls, duration)?;
            let mut through = u128::from(block) + u128::from(release.max_blocks);
            let mut fee_time = quote.signing_bounds.fee_window_ms;
            if let Some(terms) = deployment_bound {
                through = through.min(u128::from(terms.through_block));
                fee_time = fee_time.min(terms.max_time_ms);
                if u128::from(self.evm.block_number()?) + blocks > through
                    || duration > u128::from(fee_time)
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "deployment fee policy does not cover the payout horizon",
                    );
                }
            }
            observation["feeWindow"] = json!({
                "throughBlock": dec(through),
                "expiresMs": dec(u128::from(admitted_at) + u128::from(fee_time)),
                "blocks": blocks, "durationMs": dec(duration),
            });
            Some(observation)
        } else {
            None
        };
        self.check_erc20_nonce(payer, calls, limits.max_nonce, &other)?;
        let mut schedule = serde_json::json!({
            "generation": hex(&super::recovery::recovery_generation(&quote.deployment.salt, &self.domain)),
            "calls": dec(calls),
            "totalFee": dec(&admission.total_fee),
            "runCuts": admission.run.iter().map(|call| call.shape.operations).collect::<Vec<_>>(),
            "advanceGaps": admission.settlement_max_gaps + 1,
            "observed": dec(*observed),
            "progressEnd": dec(*observed + backlog.during_progress + if observation.is_some() { 64 } else { 0 }),
            "envelope": { "gas": dec(limits.gas), "signedBytes": limits.signed_bytes, "calldataBytes": limits.calldata_bytes,
                "maxNonce": dec(limits.max_nonce), "maxFeePerGas": dec(&limits.max_fee_per_gas),
                "maxPriorityFeePerGas": dec(&limits.max_priority_fee_per_gas) },
            "receiptP99Ms": dec(backlog.receipt_p99_ms),
            "finalInclusionMs": dec(backlog.final_inclusion_ms),
            "qualifiedForMs": dec(backlog.qualified_for_ms),
        });
        if let Some(observation) = observation {
            schedule["admission"] = observation;
        }
        let offered = ordinary.is_some();
        if let Some(ordinary) = ordinary {
            schedule["ordinary"] = serde_json::json!({
                "gas": dec(ordinary.gas), "calldataBytes": ordinary.calldata_bytes,
                "maxFeePerGas": dec(&limits.max_fee_per_gas), "attemptsBeforeFallback": dec(ordinary.attempts_before_fallback),
            });
        }
        if let Some((header, hash)) = final_snapshot {
            self.require_live_b1_tip(&header, &hash)?;
            self.check_holder_observation_age(
                header.timestamp,
                self.now_ms(),
                quote.observation_age_ms,
            )?;
        }
        record.extra.insert("recovery".into(), schedule);
        Ok(offered)
    }

    fn check_holder_observation_age(&self, timestamp: u64, now: u64, max_age: u64) -> Result<()> {
        if max_age == 0
            || timestamp
                .checked_mul(1000)
                .and_then(|time| now.checked_sub(time))
                .map_or(true, |age| age > max_age)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "certified admission observation is stale",
            );
        }
        Ok(())
    }

    fn final_settlement_terms(&self) -> Option<FinalSettlement> {
        self.erc20_return_recovery
            .as_ref()?
            .holder_release
            .as_ref()?
            .deployment_bound
            .as_ref()?
            .final_settlement
    }

    fn check_vault_pacing(&self, segment: u64, last_seal: Option<u64>) -> Result<()> {
        // Slot 5 is unset for either vault variant before the first seal.
        if segment == 0 {
            return Ok(());
        }
        // A single paced seal at block zero also leaves the slot unset.
        match (last_seal, self.final_settlement_terms().is_some()) {
            (Some(_), false) => fail_d(
                Rule::CapacityPreflight,
                "the certified vault requires paced settlement terms",
            ),
            (None, true) => fail_d(
                Rule::CapacityPreflight,
                "the certified vault has no paced last-seal height",
            ),
            (None, false) if segment == 1 && self.pins.deployment_block == 0 => fail_d(
                Rule::CapacityPreflight,
                "cannot establish vault pacing after a possible block-zero seal",
            ),
            _ => Ok(()),
        }
    }

    fn require_live_b1_tip(&self, header: &Header, hash: &[u8; 32]) -> Result<Option<(u64, u64)>> {
        let Some(terms) = self.final_settlement_terms() else {
            return Ok(None);
        };
        let (reader, key) = self.certified_tip.as_ref().ok_or_else(|| {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "the release-bound independent certified tip source is required",
            )
        })?;
        if release_json_digest(&json!({"publicKey": hex(key)}))? != terms.tip_policy_digest {
            return fail_d(
                Rule::CapacityPreflight,
                "certified tip key differs from the release policy",
            );
        }
        let (tip, tip_hash, valid_until) = self
            .retrying_trust(|trust| {
                reader.attested_certified_tip(&self.cfg, trust, key, terms.tip_lag)
            })
            .map_err(|error| {
                Nb2Error::with_detail(
                    Rule::CapacityPreflight,
                    format!("could not verify live certified tip: {error}"),
                )
            })?;
        let height = tip.number_u64();
        let lag = height.checked_sub(header.number_u64());
        if self.now_ms() >= valid_until
            || lag.is_none()
            || (lag == Some(0) && tip_hash != *hash)
            || (lag == Some(1) && tip.parent_hash != hash)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "certified tip is expired or does not extend the observation",
            );
        }
        if lag.unwrap() > 1 - terms.tip_lag {
            return fail_d(
                Rule::CapacityPreflight,
                "certified observation is stale; request a fresh quote",
            );
        }
        Ok(Some((height, valid_until)))
    }

    /// Capture the certified endpoint before preparing the settlement packet.
    pub fn certified_settlement_endpoint(&self) -> Result<Option<SettlementEndpoint>> {
        if self.final_settlement_terms().is_none() {
            return Ok(None);
        }
        let observed_at = self.now_ms();
        let observation = self.retrying_trust(|trust| {
            self.evm.certified_vault_observation(
                &self.cfg,
                trust,
                &self.pins.vault_runtime_code_hash,
                None,
                VaultProofSlots::Paced,
            )
        })?;
        let (tip, valid_until) = self
            .require_live_b1_tip(&observation.header, &observation.hash)?
            .expect("paced settlement");
        let age = self
            .erc20_return_recovery
            .as_ref()
            .expect("paced settlement")
            .observation_age_ms;
        self.check_holder_observation_age(observation.header.timestamp, self.now_ms(), age)?;
        Ok(Some(SettlementEndpoint {
            domain: self.domain,
            release_binding: self.holder_release()?.binding,
            observation,
            observed_at,
            tip,
            valid_until,
        }))
    }

    fn settlement_key(&self, return_id: &[u8; 32]) -> String {
        format!(
            "nb2/v1/{}/settlement-window/{}",
            super::util::to_hex(&self.domain),
            super::util::to_hex(return_id)
        )
    }

    fn settlement_packet(
        &self,
        key: &str,
        calldata: &[u8],
        rescue: Option<SettlementRescue>,
        drain: Option<B1Drain>,
        nonce: Option<u64>,
    ) -> Result<Option<serde_json::Value>> {
        let scope = rescue.map(|limits| settlement_scope(key, limits, drain));
        let suffix = nonce.map_or_else(String::new, |nonce| format!("/drain/{nonce}"));
        let read = |key: &str| -> Result<Option<serde_json::Value>> {
            self.journal
                .store
                .get(key)?
                .map(|raw| {
                    serde_json::from_str(&raw).map_err(|error| Error::Other(error.to_string()))
                })
                .transpose()
        };
        let call_hash = hex(&he(&[calldata]));
        if let Some(row) = read(&format!("{}{suffix}", scope.as_deref().unwrap_or(key)))? {
            if let Some(saved) = row["callHash"].as_str() {
                return Ok((saved == call_hash).then_some(row));
            }
        }
        let legacy = scope.unwrap_or_else(|| format!("{key}/original"));
        read(&format!("{legacy}/{}{suffix}", &call_hash[2..]))
    }

    fn rescue_settlement(renewal: Option<&B1PayerRenewal>) -> Result<Option<SettlementRescue>> {
        let Some(renewal) = renewal.filter(|terms| terms.fresh_terms) else {
            return Ok(None);
        };
        if renewal.drain.is_some() {
            return Ok(Some(SettlementRescue {
                limits: B1SettlementLimits {
                    inclusion_block: renewal.through_block.saturating_sub(1),
                    paid_block: renewal.through_block,
                    expires_ms: renewal.expires_ms,
                },
                nonce: None,
            }));
        }
        if renewal.checkpoint_nonce.is_some() && renewal.settlement.is_none() {
            return Ok(None);
        }
        let limits = renewal.settlement.filter(|limits| {
            limits.inclusion_block > 0 && limits.inclusion_block.checked_add(1) == Some(limits.paid_block)
                && limits.paid_block <= renewal.through_block
                && limits.expires_ms > 0 && limits.expires_ms <= renewal.expires_ms
        }).ok_or_else(|| Nb2Error::with_detail(
            Rule::CapacityPreflight, "paced rescue requires absolute settlement limits within its payer authorization",
        ))?;
        let nonce = renewal
            .settlement_nonce
            .filter(|_| renewal.checkpoint_nonce.is_none())
            .ok_or_else(|| {
                Nb2Error::with_detail(
                    Rule::CapacityPreflight,
                    "fresh settlement requires an explicitly authorized nonce",
                )
            })?;
        Ok(Some(SettlementRescue {
            limits,
            nonce: Some(nonce),
        }))
    }

    /// Retain the certified observation for these exact settlement bytes. Call after constructing
    /// the witnesses against the captured endpoint and before simulating or pricing a bid.
    pub fn bind_final_settlement(
        &self,
        return_id: &[u8; 32],
        packet: &GapPacket,
        endpoint: &SettlementEndpoint,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        if renewal.is_some_and(|terms| terms.drain.is_some() || terms.checkpoint_nonce.is_some()) {
            return fail_d(
                Rule::CapacityPreflight,
                "scoped renewal cannot authorize payment",
            );
        }
        if self.final_settlement_terms().is_none() {
            return Ok(());
        }
        let record = self.return_record(return_id)?;
        if record.status == "paid"
            || record.burned.is_none()
            || endpoint.domain != self.domain
            || endpoint.release_binding != self.holder_release()?.binding
            || packet.calldata.get(..4) != Some(&sel("redeemRecovered(bytes)"))
            || packet.next != endpoint.segment()
            || packet.head.unwrap_or(unhex_n(&record.start_head)?) != endpoint.head()
        {
            return fail_d(
                Rule::CapacityPreflight,
                "settlement packet does not match the certified endpoint used to prepare it",
            );
        }
        self.retain_final_settlement(
            &record,
            &packet.calldata,
            endpoint,
            endpoint.segment(),
            renewal,
            None,
        )
    }

    fn resume_final_settlement(
        &self,
        record: &ReturnRecord,
        request: &TxRequest,
        renewal: &B1PayerRenewal,
        durable: &PayerBids,
        packets: &BTreeMap<[u8; 32], TxRequest>,
    ) -> Result<bool> {
        let key = self.settlement_key(&renewal.return_id);
        let rescue = Self::rescue_settlement(Some(renewal))?;
        if renewal.drain.is_some_and(|drain| {
            drain.nonce != request.nonce || !packets.contains_key(&drain.tx_hash)
        }) {
            return fail_d(
                Rule::CapacityPreflight,
                "drain authorization requires its exact saved settlement and nonce",
            );
        }
        if packets.is_empty() || packets.keys().any(|hash| !durable.contains_key(hash)) {
            return fail_d(
                Rule::CapacityPreflight,
                "same-nonce rescue requires a durable settlement for this return",
            );
        }
        let hashes: Vec<_> = packets.keys().copied().collect();
        for hash in &hashes {
            if self.evm.receipt(hash)?.is_some() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "reconcile outstanding settlement receipts before using fresh terms",
                );
            }
        }
        let call_hash = hex(&he(&[&request.data]));
        let mut old = self.settlement_packet(&key, &request.data, None, None, None)?;
        if old.is_none() {
            for path in self.journal.store.list(&(key.clone() + "/"))? {
                let Some(raw) = self.journal.store.get(&path)? else {
                    continue;
                };
                let row: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|error| Error::Other(error.to_string()))?;
                if row["segment"].is_string()
                    && (row["callHash"] == call_hash
                        || (row["callHash"].is_null()
                            && path.rsplit('/').next() == Some(&call_hash[2..])))
                {
                    old = Some(row);
                    break;
                }
            }
        }
        let old = old.ok_or_else(|| {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "settlement packet has no retained certified endpoint",
            )
        })?;
        let segment = undec64(old["segment"].as_str().unwrap_or(""))?;
        let endpoint = self
            .certified_settlement_endpoint()?
            .expect("paced settlement");
        let draining = segment.saturating_add(1) < endpoint.segment();
        if renewal.drain.is_some() && !draining {
            return fail_d(
                Rule::CapacityPreflight,
                "drain authorization requires a proven-stale settlement",
            );
        }
        if !draining
            && self
                .settlement_packet(&key, &request.data, rescue, None, None)?
                .is_some()
        {
            return Ok(false);
        }
        self.retain_final_settlement(
            record,
            &request.data,
            &endpoint,
            segment,
            Some(renewal),
            Some((request.nonce, &hashes)),
        )?;
        Ok(draining)
    }

    fn holder_recovery_payer(
        record: &ReturnRecord,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<[u8; 20]> {
        let holder = unhex_n::<20>(record.payer.as_deref().unwrap_or(&record.recipient))?;
        let payer = record.execution_payer()?.unwrap_or(holder);
        if payer != holder && !renewal.is_some_and(|terms| terms.fresh_terms) {
            return fail_d(
                Rule::CapacityPreflight,
                "another settlement payer requires fresh payer terms",
            );
        }
        Ok(payer)
    }

    fn retain_final_settlement(
        &self,
        record: &ReturnRecord,
        calldata: &[u8],
        endpoint: &SettlementEndpoint,
        segment: u64,
        renewal: Option<&B1PayerRenewal>,
        replacing: Option<(u64, &[[u8; 32]])>,
    ) -> Result<()> {
        let terms = self.final_settlement_terms().expect("paced settlement");
        let return_id = unhex_n::<32>(&record.return_id)?;
        let height = endpoint.observation.header.number_u64();
        let rescue = Self::rescue_settlement(renewal)?;
        let key = self.settlement_key(&return_id);
        let payer = Self::holder_recovery_payer(record, renewal)?;
        let nonce = if let Some((nonce, _)) = replacing {
            nonce
        } else {
            self.evm.nonce(&payer, "latest")?
        };
        if let Some(terms) = renewal {
            terms.check_settlement_nonce(nonce, true)?;
        }
        let drain_scope = renewal.and_then(|terms| terms.drain);
        // An explicitly authorized drain binds a separate, already-signed nonce.
        let drain = replacing
            .filter(|_| rescue.is_some() && segment.saturating_add(1) < endpoint.segment());
        let mut scope = rescue.map_or_else(
            || key.clone(),
            |limits| settlement_scope(&key, limits, drain_scope),
        );
        if let Some((nonce, _)) = drain {
            scope.push_str(&format!("/drain/{nonce}"));
        }
        let retained = self.settlement_packet(
            &key,
            calldata,
            rescue,
            drain_scope,
            drain.map(|(nonce, _)| nonce),
        )?;
        if retained.is_none()
            && (self.journal.store.get(&scope)?.is_some()
                || (rescue.is_some()
                    && drain.is_none()
                    && self
                        .journal
                        .store
                        .list(&(scope.clone() + "/"))?
                        .iter()
                        .any(|path| {
                            let suffix = &path[scope.len() + 1..];
                            suffix.len() == 64
                                && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "another settlement call requires fresh payer terms",
            );
        }
        // Legacy packets keep the deadlines already bound to their exact calldata.
        if rescue.is_none()
            && retained
                .as_ref()
                .map_or(true, |packet| packet["callHash"].is_string())
        {
            self.require_idle_settlement_burn(record)?;
        }
        let (mut inclusion, mut paid) =
            terms.packet_heights(height, endpoint.observation.last_seal)?;
        if drain.is_none() && segment != endpoint.segment() {
            if segment + 1 != endpoint.segment() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "settlement packet no longer matches the certified endpoint",
                );
            }
            let current = terms.heights(height, endpoint.observation.last_seal)?;
            inclusion = current.0 - terms.landing_lag();
            paid = current.1 - terms.landing_lag();
        }
        let mut expiry = u128::from(endpoint.observed_at)
            + u128::from(paid - height) * u128::from(terms.max_interval_ms);
        if drain.is_none() {
            let committed = &record.extra["recovery"]["admission"]["feeWindow"];
            let (through, expires) = if let Some(renewal) = renewal {
                (renewal.through_block, renewal.expires_ms)
            } else {
                (
                    undec64(committed["throughBlock"].as_str().unwrap_or(""))?,
                    undec64(committed["expiresMs"].as_str().unwrap_or(""))?,
                )
            };
            paid = paid.min(through);
            inclusion = inclusion.min(paid.saturating_sub(1));
            expiry = expiry.min(u128::from(expires));
            let limit = if let Some(retained) = &retained {
                undec64(retained["inclusionBlock"].as_str().unwrap_or(""))?
            } else {
                rescue.map_or(inclusion, |rescue| rescue.limits.inclusion_block)
            };
            self.check_closing_settlement(endpoint, terms, inclusion.min(limit))?;
        }
        if let Some(retained) = retained {
            if retained["payer"]
                .as_str()
                .is_some_and(|saved| saved != hex(&payer))
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "another settlement payer requires fresh payer terms",
                );
            }
            return Ok(());
        }
        let rescue_key = format!("{key}/rescue");
        if let Some(rescue) = rescue {
            let rescue = rescue.limits;
            self.check_b1_payout_window_with_progress(record, renewal, true, None, None)?;
            if drain.is_none() {
                if rescue.inclusion_block > inclusion
                    || rescue.paid_block > paid
                    || u128::from(rescue.expires_ms) > expiry
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "rescue settlement limits exceed the certified packet window",
                    );
                }
                if self.settlement_live_head(endpoint, terms)? + u128::from(terms.landing_lag())
                    > u128::from(rescue.inclusion_block)
                    || u128::from(self.now_ms())
                        + u128::from(terms.landing_lag() + 1) * u128::from(terms.max_interval_ms)
                        > u128::from(rescue.expires_ms)
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "the last qualified settlement inclusion block has closed",
                    );
                }
            }
            let eta = unhex(record.eta.as_deref().unwrap_or(""))?;
            if self.find_paid_receipt(record, &eta)?.is_some() {
                return refuse(
                    WalletReason::NotPending,
                    "reconcile the observed settlement before using fresh terms",
                );
            }
            let latest = self.evm.nonce(&payer, "latest")?;
            let pending = self.evm.nonce(&payer, "pending")?;
            let known_pool = replacing.is_some_and(|(nonce, hashes)| {
                nonce == latest
                    && latest.checked_add(1) == Some(pending)
                    && hashes
                        .iter()
                        .any(|hash| self.evm.has_pending_transaction(hash))
            });
            let replacing = replacing.map(|(nonce, _)| nonce);
            if self.evm.nonce(&payer, "finalized")? != latest
                || (pending != latest && !known_pool)
                || replacing.is_some_and(|nonce| nonce != latest)
                || self
                    .journal
                    .holder_fee_maxima(record, self.cfg.chain_id, &payer, self.cfg.erc20.is_some())?
                    .keys()
                    .any(|nonce| *nonce >= latest && Some(*nonce) != replacing)
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "reconcile outstanding payer nonces before using renewed B1 authorization",
                );
            }
        } else {
            let payer_scope = format!("{}/{}", self.cfg.chain_id, super::util::to_hex(&payer));
            let claim = self
                .journal
                .store
                .get(&format!("nb2/b1-payer/v1/{payer_scope}"))?;
            let expected = format!(
                "{}return/{}#sign:",
                self.journal.prefix,
                super::util::to_hex(&return_id)
            );
            if !claim.is_some_and(|claim| claim.starts_with(&expected)) {
                return fail_d(Rule::CapacityPreflight, "settlement deadline is unavailable on this journal; fresh payer consent is required after expiry");
            }
        }
        let mut bound = if let Some(limits) = rescue {
            limits.fields()
        } else {
            json!({"inclusionBlock": dec(inclusion), "paidBlock": dec(paid), "expiresMs": dec(expiry)})
        };
        bound["callHash"] = json!(hex(&he(&[calldata])));
        bound["payer"] = json!(hex(&payer));
        bound["nonce"] = json!(dec(nonce));
        bound["segment"] = json!(dec(segment));
        bound["height"] = json!(dec(height));
        bound["blockHash"] = json!(hex(&endpoint.observation.hash));
        bound["observedAtMs"] = json!(dec(endpoint.observed_at));
        if segment == endpoint.segment() {
            bound["vaultHead"] = json!(hex(&endpoint.head()));
        }
        if !self
            .journal
            .store
            .put_if(&scope, None, &bound.to_string())?
        {
            return refuse(
                WalletReason::JournalConflict,
                "settlement window changed during preparation",
            );
        }
        if let Some(limits) = rescue.filter(|_| drain.is_none()) {
            let saved = self.journal.store.get(&rescue_key)?;
            self.journal.store.put_if(
                &rescue_key,
                saved.as_deref(),
                &limits.fields().to_string(),
            )?;
        }
        Ok(())
    }

    fn settlement_live_head(
        &self,
        endpoint: &SettlementEndpoint,
        terms: FinalSettlement,
    ) -> Result<u128> {
        Ok(u128::from(self.evm.block_number()?.max(endpoint.tip)) + u128::from(terms.tip_lag))
    }

    fn check_closing_settlement(
        &self,
        endpoint: &SettlementEndpoint,
        terms: FinalSettlement,
        inclusion: u64,
    ) -> Result<()> {
        if endpoint.population() + 1 == self.cfg.k
            && terms
                .heights(
                    endpoint.observation.header.number_u64(),
                    endpoint.observation.last_seal,
                )?
                .0
                > inclusion
        {
            return fail_d(
                Rule::CapacityPreflight,
                "closing settlement cannot be placed within the qualified inclusion window",
            );
        }
        Ok(())
    }

    /// Check the window and endpoint bound to this packet, including for fee-only replacements.
    /// When awaiting Paid, reconcile the receipt before this check.
    pub fn check_final_settlement(
        &self,
        return_id: &[u8; 32],
        calldata: &[u8],
        renewal: Option<&B1PayerRenewal>,
        awaiting_paid: bool,
    ) -> Result<Option<(u64, u64, u64)>> {
        self.check_settlement_handoff(return_id, calldata, renewal, awaiting_paid, None, None)
    }

    fn check_settlement_handoff(
        &self,
        return_id: &[u8; 32],
        calldata: &[u8],
        renewal: Option<&B1PayerRenewal>,
        awaiting_paid: bool,
        drain: Option<(u64, HolderPayoutWindow)>,
        payer_nonce: Option<(&[u8; 20], u64)>,
    ) -> Result<Option<(u64, u64, u64)>> {
        let Some(terms) = self.final_settlement_terms() else {
            return Ok(None);
        };
        let read = |key: &str| -> Result<serde_json::Value> {
            let saved = self.journal.store.get(key)?.ok_or_else(|| {
                Nb2Error::with_detail(
                    Rule::CapacityPreflight,
                    "settlement packet has no retained certified endpoint",
                )
            })?;
            serde_json::from_str(&saved).map_err(|error| Error::Other(error.to_string()))
        };
        let key = self.settlement_key(return_id);
        let mut rescue = Self::rescue_settlement(renewal)?;
        let drain_scope = renewal.and_then(|terms| terms.drain);
        let lookup = |rescue| {
            self.settlement_packet(
                &key,
                calldata,
                rescue,
                drain_scope,
                drain.map(|(nonce, _)| nonce),
            )
        };
        let mut packet = lookup(rescue)?;
        if awaiting_paid && (rescue.is_none() || packet.is_none()) {
            rescue = None;
            let base = key.clone() + "/rescue";
            if self.journal.store.get(&base)?.is_some() {
                let limits = read(&base)?;
                let saved = SettlementRescue {
                    limits: B1SettlementLimits {
                        inclusion_block: undec64(limits["inclusionBlock"].as_str().unwrap_or(""))?,
                        paid_block: undec64(limits["paidBlock"].as_str().unwrap_or(""))?,
                        expires_ms: undec64(limits["expiresMs"].as_str().unwrap_or(""))?,
                    },
                    nonce: limits["settlementNonce"]
                        .as_str()
                        .map(undec64)
                        .transpose()?,
                };
                if let Some(retained) = lookup(Some(saved))? {
                    rescue = Some(saved);
                    packet = Some(retained);
                }
            }
        }
        let window = match rescue {
            Some(limits) => limits.fields(),
            None => read(&key)?,
        };
        let packet = packet.ok_or_else(|| {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "settlement packet has no retained certified endpoint",
            )
        })?;
        if !awaiting_paid && rescue.is_none() && packet["callHash"].is_string() {
            self.require_idle_settlement_burn(&self.return_record(return_id)?)?;
        }
        if let Some((payer, nonce)) = payer_nonce {
            if packet["payer"]
                .as_str()
                .is_some_and(|saved| saved != hex(payer))
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "another settlement payer requires fresh payer terms",
                );
            }
            let retained_nonce = packet["nonce"].as_str().map(undec64).transpose()?;
            if retained_nonce.is_none() && rescue.is_some() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "settlement nonce is unknown; fresh payer terms are required",
                );
            }
            if retained_nonce.is_some_and(|saved| saved != nonce) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "another settlement nonce requires fresh payer terms",
                );
            }
        }
        let endpoint = self
            .certified_settlement_endpoint()?
            .expect("paced settlement");
        let field =
            |value: &serde_json::Value, name: &str| undec64(value[name].as_str().unwrap_or(""));
        // A known failure has no paying endpoint deadline, including in older journal rows.
        let bound = |name| {
            let authorized = field(&window, name)?;
            Ok::<_, Error>(if drain.is_some() {
                authorized
            } else {
                authorized.min(field(&packet, name)?)
            })
        };
        let mut paid = bound("paidBlock")?;
        let mut expires = bound("expiresMs")?;
        if let Some(terms) = renewal {
            paid = paid.min(terms.through_block);
            expires = expires.min(terms.expires_ms);
        }
        let mut inclusion = bound("inclusionBlock")?.min(paid.saturating_sub(1));
        if !awaiting_paid {
            let segment = field(&packet, "segment")?;
            let height = field(&packet, "height")?;
            let current = endpoint.observation.header.number_u64();
            let end = segment.saturating_add(1);
            let matches = if drain.is_some() {
                endpoint.segment() > end
            } else {
                (segment..=end).contains(&endpoint.segment())
            };
            if !matches || current < height {
                return fail_d(
                    Rule::CapacityPreflight,
                    "settlement packet no longer matches the certified endpoint",
                );
            }
            if current > inclusion {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the last qualified settlement inclusion block has closed",
                );
            }
            let mut header = endpoint.observation.header.clone();
            let mut hash = endpoint.observation.hash;
            while header.number_u64() > height {
                let number = header.number_u64() - 1;
                hash = arr(&header.parent_hash);
                (header, _) = self.evm.header_by_hash(&hash)?;
                if header.number_u64() != number {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "settlement packet no longer matches the certified endpoint",
                    );
                }
            }
            if packet["blockHash"] != hex(&hash) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "settlement packet no longer matches the certified endpoint",
                );
            }
            if drain.is_none() && endpoint.segment() == end {
                let next_seal = terms.heights(current, endpoint.observation.last_seal)?.0
                    - terms.inclusion_after_eligibility;
                inclusion = inclusion.min(next_seal - 1);
                paid = paid.min(next_seal);
            }
        }
        let live_head = (!awaiting_paid)
            .then(|| self.settlement_live_head(&endpoint, terms))
            .transpose()?;
        let now = self.now_ms();
        if now >= endpoint.valid_until {
            return fail_d(
                Rule::CapacityPreflight,
                "certified tip expired during settlement refresh",
            );
        }
        let interval = u128::from(terms.max_interval_ms);
        let landing = u128::from(terms.landing_lag());
        let certify = u128::from(terms.paid_after_eligibility - terms.inclusion_after_eligibility);
        let handoff = landing + certify;
        if let (Some((_, route)), Some(head)) = (drain, live_head) {
            if drain_scope.is_some() {
                let duration = interval * handoff;
                if head + handoff > u128::from(paid)
                    || u128::from(now) + duration > u128::from(expires)
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "drain authorization does not cover certified failure",
                    );
                }
                return Ok(Some((inclusion, paid, duration as u64)));
            }
            // The drain and payout each need inclusion and a certifying child. The
            // intervening route also needs both blocks per call or its longer allowance.
            let interim = u128::from(route.calls.saturating_sub(2)) * 2;
            let allowance = if route.duration_ms == 0 {
                0
            } else {
                self.holder_release()?
                    .check_upper_horizon(0, route.duration_ms)?
            };
            let paid_at = head + 2 * handoff + interim.max(allowance);
            let duration = 2 * handoff * interval + (interim * interval).max(route.duration_ms);
            if paid_at - certify > u128::from(inclusion)
                || paid_at > u128::from(paid)
                || u128::from(now) + duration > u128::from(expires)
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "stale settlement leaves too little time or too few blocks for certified Paid",
                );
            }
            return Ok(Some((inclusion, paid, duration as u64)));
        }
        if !awaiting_paid {
            self.check_closing_settlement(&endpoint, terms, inclusion)?;
        }
        if match live_head {
            Some(head) => {
                head + landing > u128::from(inclusion)
                    || head + handoff > u128::from(paid)
                    || u128::from(now) + handoff * interval > u128::from(expires)
            }
            None => now >= expires || endpoint.tip >= paid,
        } {
            return fail_d(
                Rule::CapacityPreflight,
                if awaiting_paid {
                    "certified Paid was not observable by the settlement deadline"
                } else {
                    "the last qualified settlement inclusion block has closed"
                },
            );
        }
        Ok(Some((
            inclusion,
            paid,
            (expires - now).min((paid - endpoint.tip).saturating_mul(terms.max_interval_ms)),
        )))
    }

    fn check_holder_quote(
        &self,
        plan: &serde_json::Value,
        deadline: u64,
        max_age: u64,
    ) -> Result<()> {
        let (header, hash) = self.retrying_trust(|trust| {
            if self.final_settlement_terms().is_some() {
                let height = undec64(plan["block"].as_str().unwrap_or(""))?;
                self.evm.certified_execution_at(&self.cfg, trust, height)
            } else {
                let (header, hash, _) = self.evm.certified_vault_segment(
                    &self.cfg,
                    trust,
                    &self.pins.vault_runtime_code_hash,
                    None,
                )?;
                Ok((header, hash))
            }
        })?;
        self.require_live_b1_tip(&header, &hash)?;
        let now = self.now_ms();
        self.check_holder_observation_age(header.timestamp, now, max_age)?;
        if now >= deadline
            || plan["block"].as_str() != Some(&dec(header.number_u64()))
            || plan["blockHash"].as_str() != Some(&hex(&hash))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "the displayed admission quote expired",
            );
        }
        Ok(())
    }

    fn check_deployment_burn_window(&self, admission: &serde_json::Value) -> Result<()> {
        if admission["baseFeeRule"] != "d2-deployment-bound" {
            return Ok(());
        }
        let window = &admission["feeWindow"];
        let blocks = window["blocks"].as_u64().unwrap_or(u64::MAX);
        let through = undec64(window["throughBlock"].as_str().unwrap_or(""))?;
        let time = undec64(window["durationMs"].as_str().unwrap_or(""))?;
        let expires = undec64(window["expiresMs"].as_str().unwrap_or(""))?;
        let head = self.evm.block_number()?;
        let parent = undec64(admission["block"].as_str().unwrap_or(""))?;
        if parent.checked_add(1) != Some(head)
            || head.checked_add(blocks).map_or(true, |end| end > through)
            || self.now_ms().saturating_add(time) > expires
        {
            return fail_d(
                Rule::CapacityPreflight,
                "deployment fee policy does not cover the payout horizon",
            );
        }
        Ok(())
    }

    fn claim_holder_signing(
        &self,
        record: &ReturnRecord,
        payer: &[u8],
    ) -> Result<(String, String)> {
        let key = format!(
            "nb2/b1-payer/v1/{}/{}",
            self.cfg.chain_id,
            super::util::to_hex(payer)
        );
        let target = format!(
            "nb2/v1/{}/return/{}",
            super::util::to_hex(&self.domain),
            record.return_id.trim_start_matches("0x")
        );
        let next = format!("{target}#sign:{}", hex(&fresh_mask()));
        loop {
            let previous = self.journal.store.get(&key)?;
            if let Some((owner, phase)) = previous
                .as_deref()
                .filter(|state| !state.is_empty())
                .and_then(|state| state.split_once('#'))
            {
                if !phase.starts_with("prepare:") {
                    let active = self.journal.store.get(owner)?.ok_or_else(|| {
                        super::errors::wallet_err(
                            WalletReason::JournalNotPersisted,
                            "unknown holder payer claim",
                        )
                    })?;
                    let active: ReturnRecord = serde_json::from_str(&active)
                        .map_err(|error| Error::Other(error.to_string()))?;
                    if active.status != "paid" || active.paid.is_none() {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "payer already has a qualified return reserved",
                        );
                    }
                }
            } else if previous.as_deref().is_some_and(|state| !state.is_empty()) {
                return fail_d(Rule::CapacityPreflight, "invalid holder payer claim");
            }
            if self
                .journal
                .store
                .put_if(&key, previous.as_deref(), &next)?
            {
                return Ok((key, next));
            }
        }
    }

    fn require_idle_settlement_burn(&self, record: &ReturnRecord) -> Result<()> {
        let admission = &record.extra["recovery"]["admission"];
        self.check_holder_burn_commitment(record, admission, self.holder_release()?)?;
        if admission["settlementWindowVersion"].as_u64() != Some(IDLE_SETTLEMENT_WINDOW_VERSION) {
            return fail_d(Rule::CapacityPreflight, "this burn lacks an authorized idle settlement window; fresh payer terms are required");
        }
        Ok(())
    }

    fn check_holder_burn_commitment(
        &self,
        record: &ReturnRecord,
        original: &serde_json::Value,
        release: &HolderReleaseAdmission,
    ) -> Result<()> {
        let tx = unhex(record.burn_tx.as_deref().unwrap_or(""))?;
        if !self.holder_commitment || original["binding"].as_str() != Some(&hex(&release.binding)) {
            return fail_d(
                Rule::CapacityPreflight,
                "restore uses another holder commitment release",
            );
        }
        let terminal = decode_token(&unhex(record.burned.as_deref().unwrap_or(""))?)?;
        if terminal.part.transfers_raw.last() != Some(&tx) {
            return fail_d(
                Rule::CapacityPreflight,
                "original admission names a different certified burn",
            );
        }
        let burn = super::token::decode_transfer(&super::cbor::scan_one(&tx)?)?;
        if burn.mask != b1_burn_mask(record)? {
            return fail_d(
                Rule::CapacityPreflight,
                "holder admission does not open the signed burn",
            );
        }
        Ok(())
    }

    fn restored_holder_backlog(
        &self,
        record: &ReturnRecord,
        policy: &Erc20ReturnRecovery,
    ) -> Result<Option<RestoredHolderBacklog>> {
        let Some(plan) = record.extra.get("recovery") else {
            return fail_d(
                Rule::CapacityPreflight,
                "return lacks its original recovery schedule",
            );
        };
        let original = &plan["admission"];
        if original.is_null() {
            if self.holder_commitment || record.extra.contains_key("b1Opening") {
                return fail_d(
                    Rule::CapacityPreflight,
                    "return lacks its original holder admission",
                );
            }
            return Ok(None);
        }
        self.check_holder_burn_commitment(record, original, self.holder_release()?)?;
        let field = |key| undec64(original[key].as_str().unwrap_or(""));
        let height = field("block")?;
        let (header, hash, segment) = self.retrying_trust(|trust| {
            self.evm.certified_vault_segment(
                &self.cfg,
                trust,
                &self.pins.vault_runtime_code_hash,
                Some(height),
            )
        })?;
        self.check_holder_observation_age(
            header.timestamp,
            field("admittedAtMs")?,
            policy.observation_age_ms,
        )?;
        if original["blockHash"].as_str() != Some(&hex(&hash))
            || segment != undec64(plan["observed"].as_str().unwrap_or(""))?
        {
            return fail_d(
                Rule::CapacityPreflight,
                "original admission differs from certified state",
            );
        }
        let (current, _, observed) = self.retrying_trust(|trust| {
            self.evm.certified_vault_segment(
                &self.cfg,
                trust,
                &self.pins.vault_runtime_code_hash,
                None,
            )
        })?;
        let backlog = RecoveryBacklog {
            signed_start: undec64(&record.a)?,
            observed: segment,
            receipt_p99_ms: undec64(plan["receiptP99Ms"].as_str().unwrap_or(""))?,
            advance_peak_seals: field("advanceArrivals")?,
            final_inclusion_ms: undec64(plan["finalInclusionMs"].as_str().unwrap_or(""))?,
            final_peak_seals: field("finalArrivals")?,
            qualified_for_ms: undec64(plan["qualifiedForMs"].as_str().unwrap_or(""))?,
            ..policy.backlog.clone()
        };
        Ok(Some(RestoredHolderBacklog {
            backlog,
            observed,
            progress_end: undec64(plan["progressEnd"].as_str().unwrap_or(""))?,
            block: current.number_u64(),
        }))
    }

    fn verify_erc20_recovery_deployment(&self, deployment: &RecoveryDeployment) -> Result<()> {
        let (Some(erc20), Some(pins)) = (&self.cfg.erc20, &self.pins.erc20) else {
            return fail_d(
                Rule::CapacityPreflight,
                "a pinned ERC20 deployment is required",
            );
        };
        let recovery = erc20_create2(
            &pins.factory,
            &he(&[&address_word(&erc20.token)]),
            &pins.recovery_initcode_hash,
        );
        if deployment.recovery != recovery
            || deployment.vault_runtime_hash != Some(self.pins.vault_runtime_code_hash)
            || he(&[&self.evm.code(&recovery)?]) != deployment.runtime_hash
        {
            return fail_d(
                Rule::CapacityPreflight,
                "continuation calibration differs from the deployed graph",
            );
        }
        self.verify_recovery_dependencies(&recovery)
    }

    fn verify_return_recovery_deployment(&self, deployment: &RecoveryDeployment) -> Result<()> {
        if self.cfg.erc20.is_some() {
            return self.verify_erc20_recovery_deployment(deployment);
        }
        let address = address_word(&deployment.recovery);
        let generation = super::recovery::recovery_generation(&deployment.salt, &self.domain);
        for (getter, expected) in [
            ("RECOVERY()", &address),
            ("RECOVERY_RUNTIME()", &deployment.runtime_hash),
            ("RECOVERY_PINS()", &deployment.pins),
            ("RECOVERY_GENERATION()", &generation),
        ] {
            if self.evm.call(&self.cfg.vault, &sel(getter), None)? != expected.as_slice() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "continuation calibration differs from the deployed graph",
                );
            }
        }
        if deployment.vault_runtime_hash != Some(self.pins.vault_runtime_code_hash)
            || he(&[&self.evm.code(&deployment.recovery)?]) != deployment.runtime_hash
        {
            return fail_d(
                Rule::CapacityPreflight,
                "continuation runtime differs from its release pin",
            );
        }
        self.verify_recovery_dependencies(&deployment.recovery)
    }

    fn verify_erc20_recovery_release(&self, policy: &Erc20ReturnRecovery) -> Result<()> {
        check_recovery_calibration(
            &self.cfg,
            &policy.deployment,
            &*policy.calibration,
            policy.limits.chain_id,
        )?;
        self.verify_return_recovery_deployment(&policy.deployment)
    }

    fn verify_recovery_dependencies(&self, recovery: &[u8; 20]) -> Result<()> {
        let address = |getter| {
            let word = self.evm.call(recovery, &sel(getter), None)?;
            if word.len() != 32 || word[..12].iter().any(|v| *v != 0) {
                return fail_d(Rule::CapacityPreflight, "invalid recovery helper address");
            }
            Ok(arr::<20>(&word[12..]))
        };
        let registry = [255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        for (helper, getter) in [
            (address("RECEIPTS()")?, "RECEIPTS_HASH()"),
            (address("LINEAGE()")?, "LINEAGE_HASH()"),
            (registry, "REGISTRY_HASH()"),
        ] {
            let runtime = self.evm.code(&helper)?;
            let expected = self.evm.call(recovery, &sel(getter), None)?;
            if runtime.is_empty() || he(&[&runtime]).as_slice() != expected {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery dependency runtime differs from its pinned hash",
                );
            }
        }
        Ok(())
    }

    fn check_erc20_bid(&self, limits: &RecoveryLimits) -> Result<()> {
        let (base_fee, priority) = self.evm.fees()?;
        if self.holder_commitment {
            let release = self.holder_release()?;
            let (last_fee, last_tip) = release.maximum_bid()?;
            if base_fee > BigUint::from(release.base_fee_ceiling())
                || priority > release.inclusion_tip
                || last_fee > limits.max_fee_per_gas
                || last_tip > limits.max_priority_fee_per_gas
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "current fees exceed the continuation bid limits",
                );
            }
        } else if priority > limits.max_priority_fee_per_gas
            || BigUint::from(2u8) * base_fee + &priority > limits.max_fee_per_gas
        {
            return fail_d(
                Rule::CapacityPreflight,
                "current fees exceed the continuation bid limits",
            );
        }
        Ok(())
    }

    fn check_holder_release_deployment(
        &self,
        release: &HolderReleaseAdmission,
        deployment: &RecoveryDeployment,
    ) -> Result<()> {
        let Some(binding) = &release.deployment_binding else {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release lacks its deployment binding",
            );
        };
        if release_json_digest(binding)? != release.binding {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release deployment binding differs from the pinned digest",
            );
        }
        if let Some(terms) = &release.deployment_bound {
            terms.check_admission_policy(binding)?;
        } else if binding.get("admissionBoundsSha256").is_some() {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release lacks its bound D2 terms",
            );
        }
        if !self
            .pins
            .seal_spacing_blocks
            .is_some_and(|spacing| binding["sealSpacingBlocks"].as_u64() == Some(spacing))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release lacks matching authenticated deployment seal spacing",
            );
        }
        let token = self.cfg.erc20.as_ref().map(|erc20| erc20.token);
        // Γ includes the vault address. The runtime hash is pinned separately.
        if binding["gammaSha256"] != hex(&Sha256::digest(&self.pins.gamma))
            || binding["vaultRuntime"] != hex(&self.pins.vault_runtime_code_hash)
            || binding["genesis"] != hex(&self.cfg.execution_genesis)
            || binding["verifierRuntime"] != hex(&self.cfg.verifier_code_hash)
            || binding["profileSha256"] != hex(&self.cfg.semantic_profile_hash)
            || binding["recoveryRuntime"] != hex(&deployment.runtime_hash)
            || binding["recoveryPins"] != hex(&deployment.pins)
            || binding.get("token") != Some(&json!(token.map(|token| hex(&token))))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release binding differs from the deployment",
            );
        }
        let token_runtime = if let Some(token) = token {
            let code = self.evm.code(&token)?;
            if code.is_empty() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "qualified token runtime is missing",
                );
            }
            json!(hex(&he(&[&code])))
        } else {
            serde_json::Value::Null
        };
        if binding.get("tokenRuntime") != Some(&token_runtime) {
            return fail_d(
                Rule::CapacityPreflight,
                "holder release token runtime differs from the deployment",
            );
        }
        if token.is_none()
            && !self.evm.header_by_number(0)?.is_some_and(|(header, hash)| {
                header.number_u64() == 0 && hash == self.cfg.execution_genesis
            })
        {
            return fail_d(
                Rule::CapacityPreflight,
                "RPC execution genesis differs from the release",
            );
        }
        Ok(())
    }

    fn holder_release(&self) -> Result<&HolderReleaseAdmission> {
        let release = self
            .erc20_return_recovery
            .as_ref()
            .and_then(|quote| quote.holder_release.as_ref())
            .filter(|release| {
                release.binding != [0; 32]
                    && release.max_replacements_per_nonce <= 64
                    && release.deployment_bound.as_ref().map_or(true, |terms| {
                        terms.authenticated_quote == release.quote_digest()
                            && (1..=MAX_BASE_FEE).contains(&terms.base_fee_ceiling_wei)
                            && (1..=terms.base_fee_ceiling_wei)
                                .contains(&terms.reference_base_fee_wei)
                            && terms.reference_hash != [0; 32]
                            && terms
                                .through_block
                                .checked_sub(terms.reference_block)
                                .is_some_and(|blocks| {
                                    ((if self.cfg.erc20.is_some() { 1579 } else { 1 })..=100_000)
                                        .contains(&blocks)
                                })
                            && terms.max_time_ms != 0
                            && release.inclusion_tip != BigUint::default()
                    })
            });
        match release {
            Some(release) => Ok(release),
            None => fail_d(
                Rule::CapacityPreflight,
                "missing qualified holder release bounds",
            ),
        }
    }

    fn check_admission_payer(
        &self,
        record: &ReturnRecord,
        payer: &[u8],
    ) -> Result<PayerCommitments> {
        let finalized = self
            .holder_commitment
            .then(|| self.check_holder_payer(record, payer))
            .transpose()?;
        let mut commitments = if self.cfg.erc20.is_some() {
            self.check_erc20_payer(record, payer, false, None)?
        } else {
            PayerCommitments::default()
        };
        if let Some(finalized) = finalized {
            if commitments
                .finalized_nonce
                .is_some_and(|nonce| nonce != finalized)
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "payer nonce changed during admission",
                );
            }
            commitments.finalized_nonce = Some(finalized);
        }
        Ok(commitments)
    }

    fn check_holder_payer(&self, record: &ReturnRecord, payer: &[u8]) -> Result<u64> {
        self.check_holder_payer_except(record, payer, None)
    }

    fn check_holder_payer_except(
        &self,
        record: &ReturnRecord,
        payer: &[u8],
        replacing: Option<u64>,
    ) -> Result<u64> {
        let finalized = self.evm.nonce(payer, "finalized")?;
        if self.evm.nonce(payer, "latest")? != finalized {
            return fail_d(Rule::CapacityPreflight, "payer has unfinalized nonces");
        }
        let pending = self.evm.nonce(payer, "pending")?;
        let mut known_pool = false;
        if replacing == Some(finalized) && finalized.checked_add(1) == Some(pending) {
            for send in &record.sends {
                let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
                if tx.from == payer
                    && tx.request.chain_id == self.cfg.chain_id
                    && tx.request.nonce == finalized
                    && self.evm.has_pending_transaction(&tx.hash)
                {
                    known_pool = true;
                    break;
                }
            }
        }
        if pending != finalized && !known_pool {
            return fail_d(Rule::CapacityPreflight, "payer has unfinalized nonces");
        }
        self.journal.register_payer_chain(self.cfg.chain_id)?;
        let payer_hex = hex(payer);
        let prefix = format!(
            "nb2/sends-by-payer/v1/{}/{}/",
            self.cfg.chain_id,
            payer_hex.trim_start_matches("0x")
        );
        for key in self.journal.store.list(&prefix)? {
            let nonce = undec64(&key[prefix.len()..])?;
            if nonce >= finalized && Some(nonce) != replacing {
                return fail_d(
                    Rule::CapacityPreflight,
                    "payer has local signed nonces awaiting finalization",
                );
            }
        }
        for key in self.journal.store.list("nb2/v1/")? {
            let Some(raw) = self.journal.store.get(&key)? else {
                continue;
            };
            let fields: Vec<_> = key.split('/').collect();
            if fields.len() != 5 || !matches!(fields[3], "return" | "deposit") {
                continue;
            }
            let row: serde_json::Value =
                serde_json::from_str(&raw).map_err(|error| Error::Other(error.to_string()))?;
            if fields[3] == "return"
                && (row["returnId"].as_str() != Some(&record.return_id)
                    || row["domain"].as_str() != Some(&record.base.domain))
                && !matches!(row["status"].as_str(), Some("planned" | "paid"))
                && row["executionPayer"]
                    .as_str()
                    .or(row["payer"].as_str())
                    .or(row["recipient"].as_str())
                    == Some(&payer_hex)
            {
                let chain_key = format!("nb2/domain-chain/v1/{}", fields[2]);
                if self
                    .journal
                    .store
                    .get(&chain_key)?
                    .map(|chain| undec64(&chain))
                    .transpose()?
                    == Some(self.cfg.chain_id)
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "payer has an outstanding local return",
                    );
                }
            }
            for send in ["sends", "approvalSends"]
                .into_iter()
                .filter_map(|field| row[field].as_array())
                .flatten()
            {
                let tx = decode_signed_tx(&unhex(send["raw"].as_str().unwrap_or(""))?)
                    .map_err(Error::Other)?;
                if tx.request.chain_id == self.cfg.chain_id
                    && tx.from == payer
                    && tx.request.nonce >= finalized
                    && !(Some(tx.request.nonce) == replacing
                        && row["returnId"].as_str() == Some(&record.return_id)
                        && row["domain"].as_str() == Some(&record.base.domain))
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "payer has local signed nonces awaiting finalization",
                    );
                }
            }
        }
        Ok(finalized)
    }

    fn check_erc20_nonce(
        &self,
        payer: &[u8],
        calls: u128,
        max_nonce: u64,
        other: &PayerCommitments,
    ) -> Result<()> {
        let nonce = self
            .evm
            .nonce(payer, "pending")?
            .max(other.finalized_nonce.unwrap_or(0));
        if other
            .nonce_limit(max_nonce)
            .map_or(true, |cap| u128::from(nonce) + calls - 1 > u128::from(cap))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "continuation schedule exceeds the declared nonce horizon",
            );
        }
        Ok(())
    }

    fn preview_erc20_recipient(&self, recipient: &[u8; 20], amount: &BigUint) -> Result<()> {
        if self.cfg.erc20.is_none() {
            return Ok(());
        }
        let data = cat(&[
            &sel("previewPayout(address,uint256)"),
            &address_word(recipient),
            &u256(amount),
        ]);
        if !self.evm.call_reverts_with(
            &self.cfg.vault,
            &data,
            350_000,
            &sel("PayoutPreviewPassed()"),
        ) {
            return refuse(
                WalletReason::RecipientRefused,
                "the ERC20 payout simulation did not confirm an exact transfer",
            );
        }
        Ok(())
    }

    /// Certify the terminal burn of a planned return: R signs the recipient, the amount and the index. The exact request is
    /// journaled before certification, the certified burn before this returns; a second call resumes the same burn and never
    /// makes another.
    pub fn burn(&self, return_id: &[u8; 32], owner: &dyn OwnerSigner) -> Result<Burned> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            self.burn_inner(return_id, owner, self.return_record(return_id)?)
        })
    }

    fn burn_inner(
        &self,
        return_id: &[u8; 32],
        owner: &dyn OwnerSigner,
        mut rec: ReturnRecord,
    ) -> Result<Burned> {
        let recipient: [u8; 20] = unhex_n(&rec.recipient)?;
        let amount = undec(&rec.amount)?;
        let mut a = undec64(&rec.a)?;
        if rec.status == "planned" {
            if self.holder_commitment && self.backup_holder_return.is_none() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the wallet must back up the holder return before submission",
                );
            }
            if self.cfg.erc20.is_some() {
                if recipient == [0; 20] || recipient == self.cfg.vault {
                    return refuse(
                        WalletReason::RecipientRefused,
                        "the zero address and the vault are refused",
                    );
                }
                let source = unhex(&rec.source)?;
                let held = self.verify_token(&source)?;
                if hu(&[&source]) != *return_id || held.amount != amount {
                    return refuse(
                        WalletReason::BadInput,
                        "planned return differs from the verified source and amount",
                    );
                }
            }
            // the last check before the irreversible step: the preflight again, at the journaled index, against a fresh state
            let payer = match &rec.payer {
                None => recipient.to_vec(),
                Some(p) => unhex(p)?,
            };
            let source = unhex(&rec.source)?;
            let holder_policy = self
                .erc20_return_recovery
                .as_ref()
                .filter(|_| self.holder_commitment);
            if holder_policy.is_some() {
                let seal = self.newest_seal_receipt()?;
                let (latest, head) = burn_index(
                    &self.cfg,
                    &self.domain,
                    seal.as_ref().map(|(receipt, _)| receipt),
                );
                if latest < a {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "the latest verified anchor is unavailable",
                    );
                }
                a = latest;
                rec.a = dec(a);
                rec.start_head = hex(&head);
                rec.from_block = dec(seal
                    .as_ref()
                    .map_or(self.pins.deployment_block, |(receipt, _)| {
                        receipt.block_number
                    }));
                rec.seal_receipt = seal.map(|(_, encoded)| hex(&encoded));
            }
            self.admit_return(&mut rec, &source, &amount, &recipient, a, &payer)?;
            self.preview_erc20_recipient(&recipient, &amount)?;
            let mut deadline = None;
            let mask = if let Some(policy) = holder_policy {
                let plan = &rec.extra["recovery"];
                let original = &plan["admission"];
                let original_time = undec64(original["admittedAtMs"].as_str().unwrap_or(""))?;
                let time_deadline_ms =
                    original_time
                        .checked_add(policy.backlog.holder_window_ms)
                        .ok_or_else(|| Error::Other("holder deadline overflow".into()))?;
                let Some(show) = &self.show_holder_price else {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "the wallet must display the final quote and market-fee terms before signing",
                    );
                };
                let blocks = original["feeWindow"]["blocks"].as_u64().ok_or_else(|| {
                    Nb2Error::with_detail(Rule::CapacityPreflight, "missing quoted block horizon")
                })?;
                let ceiling = self.holder_release()?.base_fee_ceiling();
                show(HolderAdmissionPrice {
                    total_fee: undec(plan["totalFee"].as_str().unwrap_or(""))?,
                    market_fee_disclosure: format!(
                        "Your return competes with other EVM transactions at market fees. Higher fees can delay payout. \
                         This quote reserves funds for {blocks} blocks at a base fee up to {ceiling} wei/gas. \
                         Above that ceiling, the wallet pauses payout signing and rebroadcasting. \
                         Wait for fees to fall or explicitly fund new terms after the quote expires."
                    ),
                    max_fee_per_gas: undec(
                        plan["envelope"]["maxFeePerGas"].as_str().unwrap_or(""),
                    )?,
                    calls: undec64(plan["calls"].as_str().unwrap_or(""))?,
                    time_deadline_ms,
                    seal_deadline: undec64(plan["observed"].as_str().unwrap_or(""))? + 64,
                    final_settlement: if original["finalSettlement"].is_null() {
                        None
                    } else {
                        let heights = &original["finalSettlement"];
                        Some((
                            undec64(heights["inclusionBlock"].as_str().unwrap_or(""))?,
                            undec64(heights["paidBlock"].as_str().unwrap_or(""))?,
                        ))
                    },
                })?;
                self.check_holder_quote(original, time_deadline_ms, policy.observation_age_ms)?;
                deadline = Some((time_deadline_ms, policy.observation_age_ms));
                rec.extra
                    .insert("b1Opening".into(), json!(hex(&fresh_mask())));
                b1_burn_mask(&rec)?
            } else {
                fresh_mask()
            };
            let r = encode_return_data(&ReturnData {
                d: self.domain,
                asset: self.cfg.asset,
                recipient,
                amount: amount.clone(),
                min_index: a,
            });
            let claim = if self.cfg.erc20.is_some() && !self.holder_commitment {
                self.check_erc20_payer(&rec, &payer, true, Some(&hex(&fresh_mask())))?
                    .fence
            } else {
                None
            };
            let mut signing = false;
            let mut holder_claim = None;
            let signed = (|| {
                if let Some(policy) = self
                    .erc20_return_recovery
                    .as_ref()
                    .filter(|_| self.cfg.erc20.is_some() || self.holder_commitment)
                {
                    self.check_erc20_bid(&policy.limits)?;
                    let other = self.check_admission_payer(&rec, &payer)?;
                    let schedule = &rec.extra["recovery"];
                    if let Some(start) = schedule["admission"]["startingNonce"].as_str() {
                        if other.finalized_nonce != Some(undec64(start)?) {
                            return fail_d(
                                Rule::CapacityPreflight,
                                "payer nonce changed before burn signing",
                            );
                        }
                    }
                    let calls = undec64(schedule["calls"].as_str().unwrap_or(""))?;
                    self.check_erc20_nonce(
                        &payer,
                        u128::from(calls),
                        policy.limits.max_nonce,
                        &other,
                    )?;
                    let total = undec(schedule["totalFee"].as_str().unwrap_or(""))?;
                    if total > self.erc20_free_balance(&payer, &other)? {
                        return fail_d(Rule::CapacityPreflight, "insufficient free payer balance");
                    }
                }
                transfer_request_with(
                    &source,
                    owner,
                    &TransferTx {
                        recipient: burn_predicate(&hu(&[&r])),
                        mask: mask.to_vec(),
                        data: Some(r),
                        deadline: None,
                    },
                    |message| {
                        if let Some((deadline, age)) = deadline {
                            if rec.has_deployment_fee_bound() {
                                let policy = self
                                    .erc20_return_recovery
                                    .as_ref()
                                    .expect("B1 holder policy");
                                self.check_erc20_bid(&policy.limits)?;
                            }
                            self.check_deployment_burn_window(&rec.extra["recovery"]["admission"])?;
                            holder_claim = Some(self.claim_holder_signing(&rec, &payer)?);
                            self.check_holder_quote(
                                &rec.extra["recovery"]["admission"],
                                deadline,
                                age,
                            )?;
                        }
                        signing = true;
                        if self.cfg.erc20.is_some() || self.holder_commitment {
                            owner.sign_unlock_for_burn(message)
                        } else {
                            owner.sign_unlock(message).map_err(Error::Other)
                        }
                    },
                )
            })();
            let req = match signed {
                Ok(req) => req,
                Err(error) => {
                    if let Some((key, claim)) = holder_claim {
                        if !signing || error.reason() == Some(WalletReason::SigningDeclined) {
                            self.journal.store.put_if(&key, Some(&claim), "")?;
                        }
                    }
                    if let Some(fence) = claim {
                        if !signing || error.reason() == Some(WalletReason::SigningDeclined) {
                            self.journal.cancel_unsigned_return(&rec.return_id, fence)?;
                        } else {
                            self.journal.retain_return_attempt(&rec.return_id, fence)?;
                        }
                    }
                    return Err(error);
                }
            };
            if let Some(fence) = claim {
                self.journal.retain_return_attempt(&rec.return_id, fence)?;
            }
            rec.burn_tx = Some(hex(&req.tx));
            rec.burn_request = Some(hex(&req.cd));
            if self.holder_commitment {
                let request = super::token::decode_cd(&super::cbor::scan_one(&req.cd)?)?;
                let locator = super::token::state_id(&request.source, &request.source_hash);
                rec.extra
                    .insert("certificationLocator".into(), json!(hex(&locator)));
            }
            rec.status = "burn-requested".into();
            self.journal.put_return(&rec)?;
        }
        if rec.status == "burn-requested" {
            if self.holder_commitment {
                let Some(backup) = &self.backup_holder_return else {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "the wallet must back up the holder return before submission",
                    );
                };
                backup(rec.clone())?;
            }
            let proof = certify_checked(
                &*self.aggregator,
                &unhex(rec.burn_request.as_deref().unwrap_or(""))?,
            )?;
            let burned = append_transfer(
                &unhex(&rec.source)?,
                &unhex(rec.burn_tx.as_deref().unwrap_or(""))?,
                &proof,
            )?;
            let part = decode_evidence(&evidence_of(&burned))?;
            let v =
                self.retrying_trust(|trust| verify_part(&self.cfg, &self.domain, trust, &part))?;
            if v.min_segment != a || v.amount != amount || v.recipient != recipient {
                return refuse(
                    WalletReason::ProviderFault,
                    "the certified burn is not the planned one",
                );
            }
            rec.burned = Some(hex(&burned));
            rec.eta = Some(hex(&v.eta));
            rec.status = "burned".into();
            self.journal.put_return(&rec)?;
        }
        let burned = unhex(rec.burned.as_deref().unwrap_or(""))?;
        let part = decode_evidence(&evidence_of(&burned))?;
        let verdict =
            self.retrying_trust(|trust| verify_part(&self.cfg, &self.domain, trust, &part))?;
        Ok(Burned {
            burned,
            eta: verdict.eta,
            verdict,
        })
    }

    /// Build the redeem transaction of a burned return: one SegmentSealed log per segment a .. c-1 from any provider, each checked
    /// (length, order, M_j, head link from the journaled start head), the gap proofs, and the gas limit (expected cost plus
    /// gasReserve). A missing or reordered log is missing evidence, never absence. Refuses with `CapacityExceeded` when the claim
    /// does not fit.
    pub fn build_redeem(&self, return_id: &[u8; 32]) -> Result<RedeemTx> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            self.build_redeem_inner(return_id)
        })
    }

    fn build_redeem_inner(&self, return_id: &[u8; 32]) -> Result<RedeemTx> {
        let rec = self.return_record(return_id)?;
        if rec.status != "burned" && rec.status != "submitted" {
            return refuse(
                WalletReason::NotPending,
                format!("return {} is {}", hex(return_id), rec.status),
            );
        }
        let a = undec64(&rec.a)?;
        let eta: [u8; 32] = unhex_n(rec.eta.as_deref().unwrap_or(""))?;
        let burned = unhex(rec.burned.as_deref().unwrap_or(""))?;
        let evidence = evidence_of(&burned);
        let start_head = unhex(&rec.start_head)?;
        let mut attempt = 0;
        loop {
            let st = self.evm.vault_state(&self.cfg.vault)?;
            if st.segment < a {
                return refuse(
                    WalletReason::NotPending,
                    format!(
                        "the vault is at segment {}, below the burn index {a}: wait (FutureIndex)",
                        st.segment
                    ),
                );
            }
            let logs =
                self.evm
                    .segment_logs(&self.cfg.vault, undec64(&rec.from_block)?, a, st.segment)?;
            let mut segs: Vec<Segment> = Vec::new();
            let mut before = start_head.clone();
            for l in &logs {
                let s = check_segment_log(
                    &self.domain,
                    self.cfg.k,
                    topic_index(&l.topics[1]),
                    &before,
                    &l.data,
                )?;
                before = s.after.to_vec();
                segs.push(s);
            }
            if before != st.head {
                // the chain moved between the reads, or the provider is inconsistent: read again once
                if attempt < 2 {
                    attempt += 1;
                    continue;
                }
                return refuse(
                    WalletReason::ProviderFault,
                    "the served segment logs do not fold to the vault's current head",
                );
            }
            let h = build_history(&segs, &eta, a, st.segment, &start_head)?;
            if let Some(j) = h.paid {
                return refuse(
                    WalletReason::AlreadyPaid,
                    format!("the redemption ID is in sealed segment {j}: reconcile"),
                );
            }
            let p = st.segment - a;
            let calldata = redeem_calldata(&evidence, &eta, a, &h.history);
            let l_o = other_bytes(evidence.len()) as u64;
            let lineage = lineage_of(&decode_token(&burned)?);
            // the model only where it applies; the simulation, when the RPC has one, sets the limit
            let mut gas_limit = if self.gas_applies()? {
                self.gas.redeem_gas_limit(&RedeemShape {
                    evidence_bytes: evidence.len(),
                    lineage: &lineage,
                    pending_transactions: 0,
                    proofs: p,
                    k: self.cfg.k,
                })
            } else {
                None
            };
            match self
                .evm
                .estimate_gas(&rec.recipient_bytes()?, &self.cfg.vault, &calldata, 0)?
            {
                Estimate::Gas(g) => {
                    // fail closed: a limit that overflows is not bounded
                    let Some(l) = g.checked_add(self.pins.gas_reserve) else {
                        return fail_d(Rule::CapacityExceeded, "the gas cannot be bounded");
                    };
                    gas_limit = Some(l);
                }
                Estimate::Revert { data, .. } => {
                    let e = decode_revert(data.as_deref().unwrap_or(&[]));
                    let action = classify_redeem_error(e.as_ref());
                    if action == RedeemAction::RebuildHistory && attempt < 2 {
                        attempt += 1;
                        continue;
                    }
                    if action == RedeemAction::Reconcile {
                        return refuse(
                            WalletReason::AlreadyPaid,
                            "the vault reports AlreadyPaid: reconcile",
                        );
                    }
                    if let Some(e) = e {
                        return Err(redeem_refusal(
                            e,
                            Some(format!("simulation refused ({})", action.name())),
                        )
                        .into());
                    }
                    // no rule: an RPC without simulation; the model's bound stands
                }
            }
            let Some(gas_limit) = gas_limit else {
                return fail_d(Rule::CapacityExceeded, "the gas cannot be bounded");
            };
            capacity_exceeded(
                self.pins.max_encoded_tx_bytes,
                evidence.len() as u64,
                l_o,
                self.cfg.k,
                p,
                gas_limit,
                self.pins.user_gas_limit,
            )?;
            return Ok(RedeemTx {
                return_id: *return_id,
                calldata,
                gas_limit,
                p,
                endpoint: st.segment,
                history: h.history,
                eta,
                claimed_start: a,
            });
        }
    }

    /// Send the redeem. Earlier sends are reconciled first (a pending one is never doubled; a landed one is the answer). Every
    /// signed transaction is journaled before broadcast; an ambiguous broadcast is resolved by its receipt. A stale endpoint is
    /// rebuilt, never the burn; failures are classified by error selector.
    pub fn submit_redeem(
        &self,
        return_id: &[u8; 32],
        signer: &dyn EvmSigner,
    ) -> Result<ReconcileResult> {
        self.submit_redeem_authorized(return_id, signer, None)
    }

    /// Continue the same return under explicit new payer terms.
    pub fn submit_redeem_with_renewal(
        &self,
        return_id: &[u8; 32],
        signer: &dyn EvmSigner,
        renewal: &B1PayerRenewal,
    ) -> Result<ReconcileResult> {
        self.submit_redeem_authorized(return_id, signer, Some(renewal))
    }

    fn submit_redeem_authorized(
        &self,
        return_id: &[u8; 32],
        signer: &dyn EvmSigner,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<ReconcileResult> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            self.submit_redeem_inner(return_id, signer, renewal)
        })
    }

    fn check_b1_payout_window(
        &self,
        record: &ReturnRecord,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        self.check_b1_payout_window_with_progress(record, renewal, false, None, None)
    }

    /// What the payer must accept before an unpaid return can spend from this journal: its name and the most
    /// the burn's own authorization could spend elsewhere. `None` when the journal holds every attempt.
    /// Renewals approved elsewhere are unknown here.
    pub fn restored_consent(&self, return_id: &[u8; 32]) -> Result<Option<([u8; 32], BigUint)>> {
        let Some(record) = self.journal.ret(&hex(return_id))? else {
            return Ok(None);
        };
        let plan = record.extra.get("recovery");
        if record.status == "paid"
            || !plan.is_some_and(|plan| plan.get("admission").is_some_and(|v| !v.is_null()))
        {
            return Ok(None);
        }
        let original = undec(
            plan.and_then(|plan| plan["totalFee"].as_str())
                .unwrap_or(""),
        )?;
        Ok(self
            .journal
            .restored_journal(self.cfg.chain_id, &record)?
            .map(|journal| (journal, original)))
    }

    /// Every signature and broadcast of a qualified payout passes here through `check_b1_payout_window`.
    fn check_restored_consent(
        &self,
        record: &ReturnRecord,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        let consent = renewal.and_then(|terms| terms.restored.as_ref());
        let Some(journal) = self.journal.restored_journal(self.cfg.chain_id, record)? else {
            if consent.is_some() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "this journal holds every attempt. Remove the restored-journal consent",
                );
            }
            return Ok(());
        };
        let original = undec(record.extra["recovery"]["totalFee"].as_str().unwrap_or(""))?;
        let Some(consent) = consent else {
            return Err(Nb2Error::with_detail(
                Rule::CapacityPreflight,
                format!(
                    "this journal was restored without the return's earlier attempts, so its fee budget cannot be reused. \
                     Attempts under the original authorization can cost up to {original} wei, and any renewal approved elsewhere adds to that. \
                     Renew the payer authorization with the restored journal {} and earlier fees of at least that total, or unknown",
                    hex(&journal)
                ),
            )
            .into());
        };
        if consent.journal != journal {
            return fail_d(
                Rule::CapacityPreflight,
                "the restored-journal consent belongs to another copy of this return",
            );
        }
        if consent
            .earlier_fees
            .as_ref()
            .is_some_and(|fees| *fees < original)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "the restored-journal consent states less than the original authorization can cost",
            );
        }
        Ok(())
    }

    fn check_b1_payout_window_with_progress(
        &self,
        record: &ReturnRecord,
        renewal: Option<&B1PayerRenewal>,
        recovery_started: bool,
        packet: Option<&TxRequest>,
        remaining: Option<HolderPayoutWindow>,
    ) -> Result<()> {
        let admission = record
            .extra
            .get("recovery")
            .and_then(|plan| plan.get("admission"))
            .filter(|value| !value.is_null());
        let deployment_release = self
            .erc20_return_recovery
            .as_ref()
            .and_then(|policy| policy.holder_release.as_ref())
            .is_some_and(|release| release.deployment_bound.is_some());
        if deployment_release && !record.has_deployment_fee_bound() {
            return fail_d(
                Rule::CapacityPreflight,
                "return lacks its authenticated deployment fee rule",
            );
        }
        if admission.is_none() && renewal.is_none() {
            return Ok(());
        }
        if admission.is_some() {
            self.check_restored_consent(record, renewal)?;
        } else if renewal.is_some_and(|terms| terms.restored.is_some()) {
            return fail_d(
                Rule::CapacityPreflight,
                "restored-journal consent requires the original B1 admission",
            );
        }
        if let Some(terms) = renewal {
            if terms.settlement_nonce.is_some()
                && (!terms.fresh_terms || terms.drain.is_some() || terms.checkpoint_nonce.is_some())
            {
                return fail_d(Rule::CapacityPreflight, "invalid renewed settlement nonce");
            }
            if let Some(request) = packet {
                terms.check_settlement_nonce(request.nonce, request.to == self.cfg.vault)?;
            }
        }
        if self.final_settlement_terms().is_some() {
            Self::rescue_settlement(renewal)?;
        }
        if renewal.is_some_and(|terms| terms.settlement.is_some() && !terms.fresh_terms) {
            return fail_d(
                Rule::CapacityPreflight,
                "settlement limits require fresh payer terms",
            );
        }
        let drain_only = renewal.is_some_and(|terms| terms.drain.is_some());
        if drain_only
            && renewal.is_some_and(|terms| {
                !terms.fresh_terms
                    || self.final_settlement_terms().is_none()
                    || terms.settlement.is_some()
                    || terms.checkpoint_nonce.is_some()
                    || !terms
                        .base_fee_ceiling_wei
                        .is_some_and(|cap| (1..=MAX_BASE_FEE).contains(&cap))
                    || terms.through_block < 2
            })
        {
            return fail_d(Rule::CapacityPreflight, "invalid drain authorization");
        }
        let deployment_bound =
            admission.filter(|value| value["baseFeeRule"] == "d2-deployment-bound");
        let ceiling = if let Some(admission) = deployment_bound {
            let release = self.holder_release()?;
            let Some(qualified) = release
                .deployment_bound
                .as_ref()
                .filter(|_| admission["binding"].as_str() == Some(&hex(&release.binding)))
            else {
                return fail_d(
                    Rule::CapacityPreflight,
                    "return uses another deployment fee release",
                );
            };
            self.check_holder_burn_commitment(record, admission, release)?;
            if let Some(terms) = renewal {
                let window = &admission["feeWindow"];
                let through = undec64(window["throughBlock"].as_str().unwrap_or(""))?;
                let expires = undec64(window["expiresMs"].as_str().unwrap_or(""))?;
                if terms.fresh_terms {
                    terms.fresh_fee_terms()?;
                } else if !(1..=qualified.base_fee_ceiling_wei).contains(
                    &terms
                        .base_fee_ceiling_wei
                        .unwrap_or(qualified.base_fee_ceiling_wei),
                ) || terms.first_tip != release.inclusion_tip
                    || terms.inclusion_tip_wei.is_some()
                    || terms.replacement_fee_cap_wei.is_some()
                    || terms.max_replacements_per_nonce > release.max_replacements_per_nonce
                    || terms.through_block > through
                    || terms.expires_ms > expires
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "B1 payer terms are outside the authenticated deployment fee policy",
                    );
                }
            }
            let first_fee = undec(admission["firstFee"].as_str().unwrap_or(""))?;
            let first_tip = undec(admission["firstTip"].as_str().unwrap_or(""))?;
            let original = BigUint::from(qualified.base_fee_ceiling_wei);
            if first_fee != &original + &first_tip || first_tip != release.inclusion_tip {
                return fail_d(
                    Rule::CapacityPreflight,
                    "journaled bid differs from the deployment fee release",
                );
            }
            Some(
                renewal
                    .and_then(|terms| terms.base_fee_ceiling_wei)
                    .map_or(original, BigUint::from),
            )
        } else {
            if renewal.is_some_and(|terms| {
                terms.base_fee_ceiling_wei.is_some()
                    || terms.inclusion_tip_wei.is_some()
                    || terms.replacement_fee_cap_wei.is_some()
                    || terms.fresh_terms
            }) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "deployment-bound renewal requires a deployment-bound admission",
                );
            }
            None
        };
        let (expires_ms, through_block) = if let Some(terms) = renewal {
            if admission.is_none()
                || record.return_id != hex(&terms.return_id)
                || terms.max_replacements_per_nonce > 64
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "invalid renewed B1 payer authorization",
                );
            }
            (terms.expires_ms, terms.through_block)
        } else {
            let committed = &admission.expect("the original admission is present")["feeWindow"];
            let (Some(time), Some(block)) = (
                committed["expiresMs"].as_str(),
                committed["throughBlock"].as_str(),
            ) else {
                return fail_d(
                    Rule::CapacityPreflight,
                    "missing original B1 payout deadlines; use renewed payer authorization",
                );
            };
            (undec64(time)?, undec64(block)?)
        };
        let first_holder_use = renewal.is_none()
            && !recovery_started
            && !record
                .sends
                .iter()
                .any(|send| !send.extra.contains_key("renewals"));
        let holder_expiry = || {
            fail_d::<()>(
                Rule::CapacityPreflight,
                "the original holder window expired; renewed payer authorization is required",
            )
        };
        let (blocks, duration) = if let Some(window) = remaining {
            let release = self.holder_release()?;
            if release.deployment_bound.as_ref().is_some_and(|terms| {
                window.duration_ms > u128::from(terms.backlog.qualified_for_ms)
            }) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery exceeds the release service horizon",
                );
            }
            let blocks = release.check_horizon(u128::from(window.calls), window.duration_ms)?;
            (if drain_only { 2 } else { blocks }, window.duration_ms)
        } else {
            (1, 0)
        };
        let fits = |head, now| {
            now < expires_ms
                && u128::from(now) + duration <= u128::from(expires_ms)
                && u128::from(head) + blocks <= u128::from(through_block)
        };
        // The execution head is already occupied. The next inclusion needs another block.
        if self.now_ms() < expires_ms {
            let head = self.evm.block_number()?;
            if fits(head, self.now_ms()) {
                let height = head.checked_sub(1).ok_or_else(|| {
                    super::errors::wallet_err(
                        WalletReason::EvidenceMissing,
                        "no certified execution head for B1 payout",
                    )
                })?;
                let (header, holder_deadline) = if first_holder_use {
                    let admission = admission.expect("the original admission is present");
                    let admitted = undec64(admission["admittedAtMs"].as_str().unwrap_or(""))?;
                    let window = admission["holderWindowMs"].as_u64().ok_or_else(|| {
                        Nb2Error::with_detail(
                            Rule::CapacityPreflight,
                            "missing original holder window",
                        )
                    })?;
                    let deadline = admitted.saturating_add(window);
                    if self.now_ms() >= deadline {
                        return holder_expiry();
                    }
                    let (header, _, segment) = self.retrying_trust(|trust| {
                        self.evm.certified_vault_segment(
                            &self.cfg,
                            trust,
                            &self.pins.vault_runtime_code_hash,
                            Some(height),
                        )
                    })?;
                    let observed =
                        undec64(record.extra["recovery"]["observed"].as_str().unwrap_or(""))?;
                    if segment > observed.saturating_add(64) {
                        return holder_expiry();
                    }
                    (header, Some(deadline))
                } else {
                    (
                        self.retrying_trust(|trust| {
                            self.evm.certified_execution_at(&self.cfg, trust, height)
                        })?
                        .0,
                        None,
                    )
                };
                let timestamp = header.timestamp;
                if let Some(ceiling) = ceiling {
                    let (live_base, live_tip) = self.evm.fees()?;
                    let base = header.base_fee_per_gas.max(live_base);
                    if base > ceiling {
                        if renewal.is_none() {
                            self.journal.record_b1_fee_breach(
                                &record.return_id,
                                &base,
                                self.now_ms(),
                            )?;
                        }
                        return fail_d(
                            Rule::CapacityPreflight,
                            "base fee exceeds the authorized B1 ceiling",
                        );
                    }
                    if let Some(packet) = packet {
                        let envelope = &record.extra["recovery"]["envelope"];
                        if let Some(terms) = renewal.filter(|terms| terms.fresh_terms) {
                            if packet.max_fee_per_gas > terms.fee_cap()?
                                || packet.max_priority_fee_per_gas > terms.max_priority_fee_per_gas
                            {
                                return fail_d(
                                    Rule::CapacityPreflight,
                                    "payout exceeds the renewed B1 payer limits",
                                );
                            }
                        }
                        let within_deployment = !renewal.is_some_and(|terms| terms.fresh_terms);
                        if live_tip > packet.max_priority_fee_per_gas
                            || &base + &packet.max_priority_fee_per_gas > packet.max_fee_per_gas
                            || (within_deployment
                                && (packet.max_fee_per_gas
                                    > undec(envelope["maxFeePerGas"].as_str().unwrap_or(""))?
                                    || packet.max_priority_fee_per_gas
                                        > undec(
                                            envelope["maxPriorityFeePerGas"].as_str().unwrap_or(""),
                                        )?))
                        {
                            return fail_d(
                                Rule::CapacityPreflight,
                                "B1 packet cannot cover current fees within the authorized limits",
                            );
                        }
                    }
                }
                let handoff_head = self.evm.block_number()?;
                let now = self.now_ms();
                if holder_deadline.is_some_and(|deadline| now >= deadline) {
                    return holder_expiry();
                }
                if self.holder_commitment {
                    let age = self
                        .erc20_return_recovery
                        .as_ref()
                        .map(|quote| quote.observation_age_ms)
                        .ok_or_else(|| {
                            Nb2Error::with_detail(
                                Rule::CapacityPreflight,
                                "missing qualified B1 observation age",
                            )
                        })?;
                    self.check_holder_observation_age(timestamp, now, age)?;
                }
                if let (Some(original), Some(terms)) = (deployment_bound, renewal) {
                    let window = &original["feeWindow"];
                    let through = undec64(window["throughBlock"].as_str().unwrap_or(""))?;
                    let expiry = undec64(window["expiresMs"].as_str().unwrap_or(""))?;
                    if !drain_only
                        && (handoff_head >= through || now >= expiry) != terms.fresh_terms
                    {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "fresh B1 terms require an expired deployment-bound authorization",
                        );
                    }
                }
                if fits(handoff_head, now) {
                    if remaining
                        .and_then(|route| route.certified_backlog_block)
                        .is_some_and(|priced| handoff_head.checked_sub(1) != Some(priced))
                    {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "certified recovery head changed. Reprice the remaining route",
                        );
                    }
                    return Ok(());
                }
            }
        }
        fail_d(
            Rule::CapacityPreflight,
            if remaining.is_some() {
                "B1 payer authorization does not cover the remaining time or blocks"
            } else {
                "B1 payer authorization expired"
            },
        )
    }

    fn check_b1_renewed_request(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &TxRequest,
        terms: &B1PayerRenewal,
    ) -> Result<()> {
        if terms.drain.is_some() || terms.checkpoint_nonce.is_some() {
            return fail_d(
                Rule::CapacityPreflight,
                "scoped renewal cannot pay an ordinary settlement",
            );
        }
        // A copied journal charges every local attempt, whichever authorization signed it.
        let mut fees = if terms.restored.is_some() {
            self.journal.holder_fee_maxima(
                record,
                self.cfg.chain_id,
                payer,
                self.cfg.erc20.is_some(),
            )?
        } else {
            BTreeMap::new()
        };
        let cost = &request.max_fee_per_gas * request.gas;
        let reserved = fees.entry(request.nonce).or_default();
        if cost > *reserved {
            *reserved = cost;
        }
        let ids = terms.journal_ids();
        let mut known = None;
        for send in &record.sends {
            let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
            if tx.from != *payer || tx.request.chain_id != request.chain_id {
                continue;
            }
            if tx.request.nonce == request.nonce {
                known = Some(request.nonce);
            } else if !send
                .extra
                .get("renewals")
                .and_then(|v| v.as_array())
                .is_some_and(|tags| {
                    tags.iter()
                        .any(|tag| ids.iter().any(|id| tag.as_str() == Some(id)))
                })
            {
                continue;
            }
            let fee = tx.request.max_fee_per_gas * tx.request.gas;
            let reserved = fees.entry(tx.request.nonce).or_default();
            if fee > *reserved {
                *reserved = fee;
            }
        }
        let nonce = self.check_holder_payer_except(record, payer, known)?;
        let cost = &request.max_fee_per_gas * request.gas;
        if request.nonce != nonce
            || request.nonce > terms.max_nonce
            || request.max_fee_per_gas > terms.fee_cap()?
            || request.max_priority_fee_per_gas > terms.max_priority_fee_per_gas
            || terms
                .max_transaction_fee
                .as_ref()
                .is_some_and(|limit| &cost > limit)
            || fees.values().sum::<BigUint>() > terms.fee_budget
            || cost > self.evm.balance_at(payer, "finalized")?
        {
            return fail_d(
                Rule::CapacityPreflight,
                "payout exceeds the renewed B1 payer limits",
            );
        }
        Ok(())
    }

    fn check_ordinary_import(&self, rec: &ReturnRecord, raw: Option<&[u8]>) -> Result<()> {
        let part = decode_token(&unhex(rec.burned.as_deref().unwrap_or(""))?)?;
        let tx = raw
            .map(decode_signed_tx)
            .transpose()
            .map_err(Error::Other)?;
        self.retrying_trust(|trust| {
            use super::trust::decode_uc;
            super::verify::verify_part(&self.cfg, &self.domain, trust, &part)?;
            let root = part.levels().next().expect("nonempty lineage");
            let receipt =
                decode_receipt_backing(root.mint.justification.as_deref().unwrap_or(&[]))?;
            let mut epoch = decode_uc(&receipt.proof.uc)?.unicity_seal.epoch;
            for level in part.levels() {
                for proof in std::iter::once(&level.mint_proof).chain(&level.proofs) {
                    epoch = epoch.max(decode_uc(&proof.uc)?.unicity_seal.epoch);
                }
            }
            self.evm.check_return_import(&self.cfg, epoch, tx.as_ref())
        })
    }

    fn submit_redeem_inner(
        &self,
        return_id: &[u8; 32],
        signer: &dyn EvmSigner,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<ReconcileResult> {
        let mut expired = None;
        let prior = self.reconcile_inner_with_expiry(
            return_id,
            &mut expired,
            (self.cfg.erc20.is_some() || self.holder_commitment)
                .then(|| signer.address())
                .as_ref(),
            renewal,
        )?;
        if !matches!(prior, ReconcileResult::NotPaid { .. })
            && !expired
                .as_ref()
                .is_some_and(|(tx, _)| tx.from == signer.address())
        {
            return Ok(prior);
        }
        let mut gas_bump = 1u64;
        for _ in 0..4 {
            let mut fresh = self.return_record(return_id)?;
            let rtx = match self.build_redeem_inner(return_id) {
                Err(e) if e.rule().is_some_and(|r| r.rule == Rule::VerifierRefused) => {
                    self.check_ordinary_import(&fresh, None)?;
                    return Err(e);
                }
                other => other?,
            };
            let gas = (rtx.gas_limit.saturating_mul(gas_bump)).min(self.pins.user_gas_limit);
            let replacement = if let Some((old, underpriced)) = &expired {
                let expected = TxRequest {
                    chain_id: self.cfg.chain_id,
                    to: self.cfg.vault,
                    value: BigUint::default(),
                    data: rtx.calldata.clone(),
                    gas,
                    ..old.request.clone()
                };
                if !expected.same_call(&old.request) {
                    return fail_d(Rule::CapacityPreflight, FEE_ONLY_REPLACEMENT);
                }
                let mut bid = old.request.clone();
                for (fee, tip) in self
                    .ordinary_bid_history(&fresh, &signer.address(), &expected)?
                    .into_values()
                {
                    bid.max_fee_per_gas = bid.max_fee_per_gas.max(fee);
                    bid.max_priority_fee_per_gas = bid.max_priority_fee_per_gas.max(tip);
                }
                Some((bid, *underpriced))
            } else {
                None
            };
            if replacement.is_none() && fresh.has_deployment_fee_bound() {
                let proposed = TxRequest {
                    chain_id: self.cfg.chain_id,
                    nonce: self.evm.nonce(&signer.address(), "pending")?,
                    to: self.cfg.vault,
                    value: BigUint::default(),
                    data: rtx.calldata.clone(),
                    gas,
                    max_fee_per_gas: BigUint::default(),
                    max_priority_fee_per_gas: BigUint::default(),
                };
                self.ordinary_bid_history(&fresh, &signer.address(), &proposed)?;
            }
            self.check_b1_payout_window(&fresh, renewal)?;
            let mut request = self.transaction_request(
                &signer.address(),
                &self.cfg.vault,
                &rtx.calldata,
                BigUint::default(),
                gas,
                replacement.as_ref(),
            )?;
            if self.holder_commitment
                && (self.cfg.erc20.is_none() || fresh.has_deployment_fee_bound())
            {
                self.apply_admitted_ordinary_bid_with_renewal(
                    &fresh,
                    &signer.address(),
                    &mut request,
                    renewal,
                )?;
            }
            let tx = self.sign_redeem_tx(&fresh, signer, &request, renewal)?;
            self.check_ordinary_import(&fresh, Some(&tx.raw))?;
            if let Some((old, _)) = &expired {
                if self.evm.nonce(&old.from, "latest")? != old.request.nonce {
                    return Ok(ReconcileResult::Pending {
                        tx_hash: old.hash.to_vec(),
                    });
                }
            }
            if self.cfg.erc20.is_some() || self.holder_commitment {
                fresh
                    .extra
                    .entry("executionPayer")
                    .or_insert_with(|| serde_json::Value::String(hex(&signer.address())));
            }
            let mut send = self.send_record(&tx);
            if let Some(terms) = renewal {
                send.extra
                    .insert("renewals".into(), json!([terms.journal_id()]));
            }
            fresh.sends.push(send);
            fresh.status = "submitted".into();
            if fresh.first_send_block.is_none() {
                fresh.first_send_block = Some(dec(self.evm.block_number()?));
            }
            self.journal.put_return(&fresh)?;
            expired = None;
            if self.cfg.erc20.is_some() {
                self.journal
                    .prepare_payer_broadcast(&fresh, self.cfg.chain_id, &tx.raw)?;
            }
            self.check_ordinary_handoff(&fresh, &signer.address(), &tx.request, renewal)?;
            let Some(r) = self.broadcast_and_wait(&tx)? else {
                return Ok(ReconcileResult::Pending {
                    tx_hash: tx.hash.to_vec(),
                });
            };
            if status_is_ok(&r) {
                let rec = self.return_record(return_id)?;
                return Ok(self.verified_paid(rec, &tx.hash)?.unwrap_or(
                    ReconcileResult::Pending {
                        tx_hash: tx.hash.to_vec(),
                    },
                ));
            }
            // reverted: classify by simulating the same call at the current state
            let (action, e) =
                match self
                    .evm
                    .estimate_gas(&signer.address(), &self.cfg.vault, &rtx.calldata, 0)?
                {
                    Estimate::Gas(_) => (RedeemAction::RetryLater, None),
                    Estimate::Revert { data, .. } => {
                        let e = decode_revert(data.as_deref().unwrap_or(&[]));
                        (classify_redeem_error(e.as_ref()), e)
                    }
                };
            match action {
                RedeemAction::Reconcile => {
                    return self.reconcile_inner_with_expiry(return_id, &mut None, None, renewal)
                }
                RedeemAction::RebuildHistory | RedeemAction::RepairProof => continue,
                RedeemAction::RetryLater => {
                    if let Some(e) = e.filter(|e| {
                        e.rule == Rule::VerifierRefused
                            && e.inner
                                .as_ref()
                                .is_some_and(|i| i.rule == Rule::QuorumNotMet)
                    }) {
                        return Err(redeem_refusal(
                            e,
                            Some("simulation after reverted redeem refused (retry-later)".into()),
                        )
                        .into());
                    }
                    // an out-of-gas or a transient payout failure: one retry with more gas
                    gas_bump = 2;
                    continue;
                }
                _ => {
                    let detail =
                        format!("redeem {} reverted: stop and tell the user", hex(&tx.hash));
                    let error = match e {
                        Some(e) => redeem_refusal(e, Some(detail)),
                        None => Nb2Error::with_detail(Rule::PayoutFailed, detail),
                    };
                    return Err(error.into());
                }
            }
        }
        Ok(ReconcileResult::NotPaid { last_failure: None })
    }

    /// Look for Paid(eta) and the receipts of every journaled send; never changes the burn. A Paid log counts only from the vault
    /// and only once its receipt is verified under the block's EVM UC (section 6.2 steps 2 to 5): a provider that invents or
    /// withholds Paid can delay the wallet, never stop its redemption.
    pub fn reconcile(&self, return_id: &[u8; 32]) -> Result<ReconcileResult> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            self.reconcile_inner(return_id)
        })
    }

    /// Read certified payment first, and offer an outstanding packet only under the supplied terms.
    pub fn reconcile_with_renewal(
        &self,
        return_id: &[u8; 32],
        renewal: &B1PayerRenewal,
    ) -> Result<ReconcileResult> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            self.reconcile_inner_with_expiry(return_id, &mut None, None, Some(renewal))
        })
    }

    fn reconcile_inner(&self, return_id: &[u8; 32]) -> Result<ReconcileResult> {
        self.reconcile_inner_with_expiry(return_id, &mut None, None, None)
    }

    fn reconcile_inner_with_expiry(
        &self,
        return_id: &[u8; 32],
        expired: &mut Option<(DecodedTx, bool)>,
        payer: Option<&[u8; 20]>,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<ReconcileResult> {
        let mut rec = self.return_record(return_id)?;
        if rec.status == "paid" {
            let p = rec.paid.as_ref().expect("a paid record has paid");
            return Ok(ReconcileResult::Paid {
                tx_hash: unhex(&p.tx_hash)?,
                block_number: undec64(&p.block_number)?,
            });
        }
        let Some(eta_hex) = rec.eta.clone() else {
            if let Some(payer) = payer {
                rec.require_execution_payer(payer)?;
            }
            return Ok(ReconcileResult::NotPaid { last_failure: None });
        };
        if let Some(result) = self.find_paid_receipt(&rec, &unhex(&eta_hex)?)? {
            return Ok(result);
        }
        if let Some(payer) = payer {
            rec.require_execution_payer(payer)?;
        }
        let mut sends = rec.sends.clone();
        let landed = self.landed_send(&mut sends, Some((&rec, renewal)))?;
        if sends != rec.sends {
            rec.sends = sends;
            self.journal.put_return(&rec)?;
        }
        let result = match landed {
            Landed::Replace(tx, pooled) => {
                let tx_hash = tx.hash.to_vec();
                *expired = Some((*tx, pooled));
                ReconcileResult::Pending { tx_hash }
            }
            Landed::Pending => ReconcileResult::Pending {
                tx_hash: unhex(&rec.sends.last().expect("a send").hash)?,
            },
            Landed::Receipt(r) => {
                let tx = unhex(&r.transaction_hash.to_lowercase())?;
                self.verified_paid(rec, &tx)?
                    .unwrap_or(ReconcileResult::Pending { tx_hash: tx })
            }
            Landed::None => ReconcileResult::NotPaid { last_failure: None },
        };
        Ok(result)
    }

    fn find_paid_receipt(&self, rec: &ReturnRecord, eta: &[u8]) -> Result<Option<ReconcileResult>> {
        for log in self
            .evm
            .paid(&self.cfg.vault, eta, undec64(&rec.from_block)?)?
        {
            let Some(paid) = decode_paid(&log) else {
                continue;
            };
            if log.address == self.cfg.vault && paid.eta == eta {
                if let Some(result) = self.verified_paid(rec.clone(), &log.transaction_hash)? {
                    return Ok(Some(result));
                }
            }
        }
        Ok(None)
    }

    /// Verify that transaction `tx` paid this return: its Paid log, from the vault, with topics [Paid, eta, recipient] and data the
    /// amount, in a receipt verified under the block's certificate. Journals `paid` and returns it; Pending while the block is not
    /// certified yet; None when the claim does not verify (it is ignored).
    fn verified_paid(&self, mut rec: ReturnRecord, tx: &[u8]) -> Result<Option<ReconcileResult>> {
        let r = (|| -> Result<Option<ReconcileResult>> {
            let eta = unhex(rec.eta.as_deref().unwrap_or(""))?;
            let rp = self
                .evm
                .receipt_proof(tx, &self.cfg.vault, &topic::paid())?;
            let log = self.retrying_trust(|t| verify_receipt_log(&self.cfg, t, &rp.proof))?;
            let recipient_word = cat(&[&[0u8; 12], &unhex(&rec.recipient)?]);
            if log.topics.len() != 3
                || log.topics[0] != topic::paid()
                || log.topics[1] != eta
                || log.topics[2] != recipient_word
                || log.data.len() != 32
                || be_int(&log.data) != undec(&rec.amount)?
            {
                return Ok(None);
            }
            rec.paid = Some(PaidRecord {
                tx_hash: hex(tx),
                block_number: dec(rp.block_number),
                extra: Default::default(),
            });
            rec.status = "paid".into();
            self.journal.put_return(&rec)?;
            Ok(Some(ReconcileResult::Paid {
                tx_hash: tx.to_vec(),
                block_number: rp.block_number,
            }))
        })();
        match r {
            Err(Error::Wallet(w)) if w.reason == WalletReason::CompanionUnknown => {
                Ok(Some(ReconcileResult::Pending {
                    tx_hash: tx.to_vec(),
                }))
            }
            // a lost compare-and-swap of the journal is never read as an unverified claim
            Err(Error::Wallet(w))
                if w.reason == WalletReason::JournalConflict
                    || w.reason == WalletReason::JournalNotPersisted =>
            {
                Err(Error::Wallet(w))
            }
            Err(Error::Rule(_)) | Err(Error::Wallet(_)) => Ok(None),
            r => r,
        }
    }

    // ==== status ==========================================================================================================

    /// Where every journaled deposit and return stands, in words.
    pub fn status(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for d in self.journal.deposits()? {
            let say = match d.status.as_str() {
                "planned" => "planned: the secret is journaled; send the deposit",
                "submitted" => "sent: waiting for the receipt (submit_deposit again reconciles)",
                "deposited" => {
                    "deposited: waiting for the block certificate (collect_deposit_proof)"
                }
                "proven" => "proven: J is journaled; mint",
                "minted" => "minted",
                _ => "unknown",
            };
            out.push(format!(
                "deposit intent {} of {}: {say}",
                d.intent, d.amount
            ));
        }
        for r in self.journal.returns()? {
            let say = match r.status.as_str() {
                "planned" => "planned: preflight passed; burn",
                "burn-requested" => "burn requested: call burn again to finish certification",
                "burned" => "burned: build and submit the redeem",
                "submitted" => "redeem sent: reconcile",
                "paid" => "paid",
                _ => "unknown",
            };
            out.push(format!(
                "return {} of {} to {} (a = {}): {say}",
                r.return_id.chars().take(18).collect::<String>(),
                r.amount,
                r.recipient,
                r.a
            ));
        }
        Ok(out)
    }

    // ==== EVM plumbing ====================================================================================================

    fn signed(
        &self,
        signer: &dyn EvmSigner,
        to: &[u8; 20],
        data: &[u8],
        value: BigUint,
        gas: u64,
    ) -> Result<SignedTx> {
        sign_tx(
            signer,
            &self.transaction_request(&signer.address(), to, data, value, gas, None)?,
        )
    }

    /// Replay the admitted recovery prefix and publish it for wallets sharing this payer store.
    pub fn index_erc20_recovery_progress(
        &self,
        return_id: &[u8; 32],
        checkpoints: &[Erc20RecoveryCheckpoint<'_>],
    ) -> Result<()> {
        self.replay_recovery_progress(return_id, checkpoints, true)
            .map(|_| ())
    }

    /// Reopen a certified holder burn, replay its independently verified checkpoints, and price the remaining work.
    pub fn quote_restored_holder_work(
        &self,
        return_id: &[u8; 32],
        checkpoints: &[Erc20RecoveryCheckpoint<'_>],
    ) -> Result<RestoredHolderPrice> {
        if !self.holder_commitment {
            return fail_d(
                Rule::CapacityPreflight,
                "restore requires the bound holder commitment",
            );
        }
        self.replay_recovery_progress(return_id, checkpoints, false)?
            .ok_or_else(|| Error::Other("missing restored holder quote".into()))
    }

    /// Price a continuation packet from the journaled holder terms. After reconciling receipts,
    /// supply every earlier signed recovery packet, including mined failures and packets from a prior
    /// process. Bind a paced settlement with [Self::bind_final_settlement] before pricing it.
    /// Retain the signed packet with the payer journal before offering it to the network.
    /// Use [Self::offer_holder_recovery] to repeat these checks at broadcast time.
    pub fn holder_recovery_bid(
        &self,
        return_id: &[u8; 32],
        request: &TxRequest,
        earlier_packets: &[&[u8]],
        recovery_started: bool,
        renewal: Option<&B1PayerRenewal>,
        rebroadcast_hash: Option<[u8; 32]>,
    ) -> Result<(BigUint, BigUint)> {
        let record = self.return_record(return_id)?;
        let Some(plan) = record.extra.get("recovery") else {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery requires an original holder admission",
            );
        };
        if record.status == "paid" || record.burned.is_none() || plan["admission"].is_null() {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery requires an unpaid holder burn",
            );
        }
        let payer = Self::holder_recovery_payer(&record, renewal)?;
        if let Some(terms) = renewal {
            terms.check_settlement_nonce(request.nonce, request.to == self.cfg.vault)?;
        }
        if request.chain_id != self.cfg.chain_id
            || self.evm.nonce(&payer, "latest")? != request.nonce
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery packet does not use the payer's next nonce",
            );
        }
        let policy = self.erc20_return_recovery.as_ref().ok_or_else(|| {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "recovery requires a qualified deployment",
            )
        })?;
        let ordinary = request.to == self.cfg.vault
            && request.data.get(..4) != Some(&sel("redeemRecovered(bytes)"));
        if request.value != BigUint::default()
            || ordinary
            || (request.to != policy.deployment.recovery && request.to != self.cfg.vault)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery packet is outside the admitted route",
            );
        }
        let paced_settlement =
            request.to == self.cfg.vault && self.final_settlement_terms().is_some();
        if paced_settlement {
            let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
            if self.find_paid_receipt(&record, &eta)?.is_some() {
                return refuse(
                    WalletReason::NotPending,
                    "reconcile the observed settlement before using payer terms",
                );
            }
        }
        let drain_only = renewal.is_some_and(|terms| terms.drain.is_some());
        if drain_only && request.to != self.cfg.vault {
            return fail_d(
                Rule::CapacityPreflight,
                "drain authorization requires its exact saved settlement and nonce",
            );
        }
        if let Some(nonce) = renewal.and_then(|terms| terms.checkpoint_nonce) {
            if request.to != policy.deployment.recovery
                || request.nonce != nonce
                || !(request.data.get(..4) == Some(&sel("run(bytes)"))
                    || request.data.get(..4) == Some(&sel("advanceGaps(bytes)")))
                || self.evm.nonce(&payer, "finalized")? != nonce
            {
                return fail_d(Rule::CapacityPreflight, "checkpoint authorization only covers a checkpoint at its specified finalized nonce");
            }
            // A fresh nonce has no signed bytes to compare. Bind the calldata to this return's
            // session at its finalized checkpoint before pricing it.
            let progress = self.journal.finalized_recovery_progress(
                self.cfg.chain_id,
                &record,
                Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
            )?;
            let completed = usize::try_from(progress.as_ref().map_or(0, |p| p.completed))
                .map_err(|_| Error::Other("invalid recovery checkpoint count".into()))?;
            let covered = progress.as_ref().and_then(|p| p.covered);
            let cuts = recovery_run_cuts(plan)?;
            let burned = unhex(record.burned.as_deref().unwrap_or(""))?;
            let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
            let start_head = unhex_n(&record.start_head)?;
            let checkpoint = CheckpointPlan {
                run_cuts: &cuts,
                advance_gaps: plan["advanceGaps"].as_u64().unwrap_or(0) as usize,
                completed,
                covered,
                start_head,
            };
            let from_block = undec64(&record.from_block)?;
            // The archived seals from the Advance's start through the segment count read with the
            // archive head from certified vault storage, never the last log a listing returned.
            let archive = |start: u64, trust: &TrustInput| -> Result<ArchivedSeals> {
                let observation = self.evm.certified_vault_observation(
                    &self.cfg,
                    trust,
                    &self.pins.vault_runtime_code_hash,
                    None,
                    VaultProofSlots::Archive,
                )?;
                let Some(head) = observation.head.filter(|_| observation.segment > start) else {
                    return refuse(
                        WalletReason::EvidenceMissing,
                        "the certified vault has no sealed segment beyond the checkpoint",
                    );
                };
                self.check_vault_pacing(observation.segment, observation.last_seal)?;
                let logs = self.evm.segment_logs(
                    &self.cfg.vault,
                    from_block,
                    start,
                    observation.segment,
                )?;
                Ok(ArchivedSeals {
                    logs: logs
                        .into_iter()
                        .map(|log| (topic_index(&log.topics[1]), log.data))
                        .collect(),
                    segment: observation.segment,
                    head,
                })
            };
            self.retrying_trust(|trust| {
                let session = RecoverySession::create(
                    &self.pins.gamma,
                    &evidence_of(&burned),
                    RecoveryAuthority::new(trust.clone(), |_| Ok(())),
                    &build_params(self.pins.build),
                    policy.deployment.clone(),
                )?;
                if session.redemption_id() != eta {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "checkpoint session has the wrong redemption ID",
                    );
                }
                session.check_checkpoint(trust, &request.data, &checkpoint, &archive)
            })?;
        }
        let durable = self.holder_payer_bids(&record, &payer, request.nonce)?;
        let mut bids = durable.clone();
        let mut exposure = self.journal.holder_fee_maxima(
            &record,
            self.cfg.chain_id,
            &payer,
            self.cfg.erc20.is_some(),
        )?;
        let mut packets = BTreeMap::new();
        let original_key = (request.to == self.cfg.vault
            && self.final_settlement_terms().is_some()
            && !renewal.is_some_and(|terms| terms.fresh_terms))
        .then(|| self.settlement_key(return_id));
        let original_nonce = if let Some(key) = &original_key {
            let raw = self.journal.store.get(key)?.ok_or_else(|| {
                Nb2Error::with_detail(
                    Rule::CapacityPreflight,
                    "settlement packet has no retained certified endpoint",
                )
            })?;
            let saved: serde_json::Value =
                serde_json::from_str(&raw).map_err(|error| Error::Other(error.to_string()))?;
            saved["nonce"].as_str().map(undec64).transpose()?
        } else {
            None
        };
        let mut history_nonces = BTreeSet::new();
        for send in &record.sends {
            let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
            if tx.request.nonce == request.nonce {
                packets.insert(tx.hash, tx.request);
            }
        }
        for raw in earlier_packets {
            let tx = decode_signed_tx(raw).map_err(Error::Other)?;
            if tx.from != payer
                || tx.request.chain_id != self.cfg.chain_id
                || tx.request.nonce > request.nonce
                || (tx.request.to != self.cfg.vault && tx.request.to != policy.deployment.recovery)
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery bid history differs from the payer and nonce",
                );
            }
            if let Some(key) = original_key.as_ref().filter(|_| original_nonce.is_none()) {
                if tx.request.to == self.cfg.vault
                    && tx.request.value == BigUint::default()
                    && tx.request.data.get(..4) == Some(&sel("redeemRecovered(bytes)"))
                    && self
                        .settlement_packet(key, &tx.request.data, None, None, None)?
                        .is_some()
                    && self
                        .holder_payer_bids(&record, &payer, tx.request.nonce)?
                        .contains_key(&tx.hash)
                {
                    history_nonces.insert(tx.request.nonce);
                }
            }
            let cost = BigUint::from(tx.request.gas) * &tx.request.max_fee_per_gas;
            let old = exposure.entry(tx.request.nonce).or_default();
            if cost > *old {
                *old = cost;
            }
            if tx.request.nonce == request.nonce {
                bids.insert(
                    tx.hash,
                    (
                        tx.request.max_fee_per_gas.clone(),
                        tx.request.max_priority_fee_per_gas.clone(),
                    ),
                );
                packets.insert(tx.hash, tx.request);
            }
        }
        if bids.keys().any(|hash| !packets.contains_key(hash)) {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery replacement requires the signed packet at the reserved nonce",
            );
        }
        if packets.values().any(|old| !request.same_call(old)) {
            return fail_d(Rule::CapacityPreflight, FEE_ONLY_REPLACEMENT);
        }
        if paced_settlement {
            for hash in packets.keys() {
                if self.evm.receipt(hash)?.is_some() {
                    return refuse(
                        WalletReason::NotPending,
                        "reconcile outstanding settlement receipts before signing or broadcasting",
                    );
                }
            }
        }
        let replay = if let Some(hash) = rebroadcast_hash {
            let Some(saved) = packets.get(&hash) else {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery replay requires the exact saved packet",
                );
            };
            bids.remove(&hash);
            Some(saved)
        } else {
            if bids.is_empty() && self.evm.nonce(&payer, "pending")? != request.nonce {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery payer has an unknown pending nonce",
                );
            }
            None
        };
        self.check_b1_payout_window_with_progress(
            &record,
            renewal,
            recovery_started || !earlier_packets.is_empty(),
            None,
            None,
        )?;
        let fresh_settlement = renewal.filter(|terms| {
            terms.fresh_terms
                && request.to == self.cfg.vault
                && self.final_settlement_terms().is_some()
        });
        let draining = if let Some(terms) = fresh_settlement.filter(|_| !packets.is_empty()) {
            self.resume_final_settlement(&record, request, terms, &durable, &packets)?
        } else {
            false
        };
        if drain_only && !draining {
            return fail_d(
                Rule::CapacityPreflight,
                "drain authorization requires its exact proven-stale saved settlement",
            );
        }
        let mut packet = request.clone();
        let envelope = &plan["envelope"];
        if let (Some(terms), Some(saved)) = (fresh_settlement, replay) {
            if saved.max_fee_per_gas > terms.fee_cap()?
                || saved.max_priority_fee_per_gas > terms.max_priority_fee_per_gas
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "saved settlement bid exceeds fresh payer terms",
                );
            }
            packet = saved.clone();
        } else {
            self.apply_holder_bid(plan, envelope, &mut packet, renewal, &bids)?;
            if replay.is_some_and(|saved| *saved != packet) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery replay bid differs from the original signed packet",
                );
            }
        }
        let cost = BigUint::from(packet.gas) * &packet.max_fee_per_gas;
        if packet.gas > undec64(envelope["gas"].as_str().unwrap_or(""))?
            || packet.data.len() as u64 > envelope["calldataBytes"].as_u64().unwrap_or(0)
            || packet.nonce
                > renewal.map_or(
                    undec64(envelope["maxNonce"].as_str().unwrap_or(""))?,
                    |terms| terms.max_nonce,
                )
            || renewal
                .and_then(|terms| terms.max_transaction_fee.as_ref())
                .is_some_and(|cap| &cost > cap)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery payout exceeds the funded holder terms",
            );
        }
        let mut remaining =
            self.check_holder_fee_budget(&record, &payer, &packet, renewal, exposure, draining)?;
        let final_ms = undec64(plan["finalInclusionMs"].as_str().unwrap_or("0"))?;
        let before_final = remaining.duration_ms.saturating_sub(u128::from(final_ms));
        let drain = draining.then_some((
            packet.nonce,
            HolderPayoutWindow {
                duration_ms: before_final,
                ..remaining
            },
        ));
        let settlement = if packet.to == self.cfg.vault {
            self.check_settlement_handoff(
                return_id,
                &packet.data,
                renewal,
                false,
                drain,
                Some((&payer, packet.nonce)),
            )?
        } else {
            None
        };
        if let Some((_, _, duration)) = settlement {
            remaining.duration_ms = u128::from(duration) + if draining { 0 } else { before_final };
        }
        self.check_b1_payout_window_with_progress(
            &record,
            renewal,
            recovery_started || !earlier_packets.is_empty() || rebroadcast_hash.is_some(),
            Some(&packet),
            Some(remaining),
        )?;
        if draining && !drain_only {
            // The saved bid can still be viable when the authorization's first
            // bid at the next nonce falls below the market.
            let mut next = packet.clone();
            self.apply_holder_bid(plan, envelope, &mut next, renewal, &BTreeMap::new())?;
        }
        if settlement.is_some() {
            if original_key.is_some() {
                let retained = original_nonce.or_else(|| {
                    history_nonces
                        .first()
                        .copied()
                        .filter(|_| history_nonces.len() == 1)
                });
                match retained {
                    None => {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "original settlement nonce is unknown; fresh payer terms are required",
                        )
                    }
                    Some(nonce) if nonce != packet.nonce => {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "another settlement nonce requires fresh payer terms",
                        )
                    }
                    Some(_) => (),
                }
            }
            self.check_settlement_handoff(
                return_id,
                &packet.data,
                renewal,
                false,
                drain,
                Some((&payer, packet.nonce)),
            )?;
        }
        Ok((packet.max_fee_per_gas, packet.max_priority_fee_per_gas))
    }

    /// Offer exact journaled recovery bytes after refreshing the market and settlement deadline.
    /// A throttled send returns `false` so the caller can reconcile receipts before retrying.
    pub fn offer_holder_recovery(
        &self,
        return_id: &[u8; 32],
        raw: &[u8],
        earlier_packets: &[&[u8]],
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<bool> {
        let record = self.return_record(return_id)?;
        let tx = decode_signed_tx(raw).map_err(Error::Other)?;
        if tx.from != Self::holder_recovery_payer(&record, renewal)?
            || !self
                .holder_payer_bids(&record, &tx.from, tx.request.nonce)?
                .contains_key(&tx.hash)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery broadcast requires the exact durable signed packet",
            );
        }
        if self.cfg.erc20.is_some() {
            self.journal
                .prepare_payer_broadcast(&record, self.cfg.chain_id, raw)?;
        }
        let mut history = earlier_packets.to_vec();
        history.push(raw);
        let bid = self.holder_recovery_bid(
            return_id,
            &tx.request,
            &history,
            true,
            renewal,
            Some(tx.hash),
        )?;
        if bid
            != (
                tx.request.max_fee_per_gas,
                tx.request.max_priority_fee_per_gas,
            )
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery broadcast bid differs from the signed packet",
            );
        }
        self.send_raw_tolerant(raw)
    }

    /// Reprice the remaining admitted route at the authorized cap. A signed packet
    /// shares its reserved slot only with bids at the same nonce. Certified
    /// progress releases route gas, while mined failures still use payer budget.
    fn check_holder_fee_budget(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        packet: &TxRequest,
        renewal: Option<&B1PayerRenewal>,
        mut exposure: BTreeMap<u64, BigUint>,
        draining: bool,
    ) -> Result<HolderPayoutWindow> {
        let plan = &record.extra["recovery"];
        if let Some(terms) = renewal.filter(|terms| terms.drain.is_some()) {
            let fee = (BigUint::from(packet.gas) * &packet.max_fee_per_gas)
                .max(exposure.remove(&packet.nonce).unwrap_or_default());
            let spent = if terms.restored.is_some() {
                exposure.values().sum::<BigUint>()
            } else {
                BigUint::default()
            };
            if &fee + spent > terms.fee_budget || fee > self.evm.balance_at(payer, "finalized")? {
                return fail_d(
                    Rule::CapacityPreflight,
                    "drain bid exceeds the authorized fee budget or balance",
                );
            }
            return Ok(HolderPayoutWindow {
                calls: 1,
                duration_ms: 0,
                certified_backlog_block: None,
            });
        }
        let checkpoint = renewal.and_then(|terms| terms.checkpoint_nonce).is_some();
        let envelope = &plan["envelope"];
        let original_cap = undec(envelope["maxFeePerGas"].as_str().unwrap_or(""))?;
        if original_cap == BigUint::default() {
            return fail_d(Rule::CapacityPreflight, "missing admitted recovery fee cap");
        }
        let cap = match renewal {
            Some(terms) if !record.has_deployment_fee_bound() || terms.fresh_terms => {
                terms.fee_cap()?
            }
            Some(terms) => original_cap.clone().min(terms.max_fee_per_gas.clone()),
            None => original_cap.clone(),
        };
        let maximum_nonce = renewal.map_or(
            undec64(envelope["maxNonce"].as_str().unwrap_or(""))?,
            |terms| terms.max_nonce,
        );
        let budget = match renewal {
            Some(terms) => terms.fee_budget.clone(),
            None => undec(plan["totalFee"].as_str().unwrap_or(""))?,
        };
        let holder = unhex_n::<20>(record.payer.as_deref().unwrap_or(&record.recipient))?;
        // The starting nonce in the signed quote belongs to the original payer.
        // Another payer's budget uses their own durable fee index for this return. A copied journal
        // lacks the nonces its consent already accounts for.
        let restored = renewal.is_some_and(|terms| terms.restored.is_some());
        if !restored && !(renewal.is_some_and(|terms| terms.fresh_terms) && *payer != holder) {
            if let Some(start) = plan["admission"]["startingNonce"].as_str() {
                let start = undec64(start)?;
                if start > packet.nonce
                    || exposure.range(start..packet.nonce).count() as u64 != packet.nonce - start
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "missing signed exposure for consumed holder nonce",
                    );
                }
            }
        }
        let used = record
            .sends
            .iter()
            .filter_map(|send| undec64(&send.nonce).ok())
            .filter(|&nonce| nonce < packet.nonce)
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u64;
        let progress = self.journal.finalized_recovery_progress(
            self.cfg.chain_id,
            record,
            Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
        )?;
        let completed = progress.as_ref().map_or(0, |p| p.completed);
        let attempts = undec64(
            plan["ordinary"]["attemptsBeforeFallback"]
                .as_str()
                .unwrap_or("0"),
        )?;
        let ordinary_left = attempts.saturating_sub(used);
        let ordinary = packet.to == self.cfg.vault
            && packet.data.get(..4) != Some(&sel("redeemRecovered(bytes)"));
        let policy = self
            .erc20_return_recovery
            .as_ref()
            .expect("holder recovery policy");
        let release = policy
            .holder_release
            .as_ref()
            .and_then(|release| release.deployment_bound.as_ref());
        let ordinary_gas = undec64(plan["ordinary"]["gas"].as_str().unwrap_or("0"))?;
        let (required_calls, reserved, slot_gas, certified_backlog_block) = if ordinary {
            (
                remaining_recovery_calls(plan, completed, used)?,
                remaining_recovery_fee(plan, progress.as_ref(), used)? / &original_cap,
                ordinary_gas,
                None,
            )
        } else {
            let cuts = recovery_run_cuts(plan)?;
            let completed = usize::try_from(completed)
                .map_err(|_| Error::Other("invalid recovery checkpoint count".into()))?;
            let runs = completed.min(cuts.len());
            let batch = plan["advanceGaps"].as_u64().unwrap_or(0) as usize;
            let holder = self.restored_holder_backlog(record, policy)?;
            let projected_arrivals = if draining {
                holder
                    .as_ref()
                    .map(|holder| holder.backlog.final_peak_seals)
            } else {
                release
                    .filter(|_| renewal.is_some() && runs < cuts.len())
                    .map(|terms| {
                        terms
                            .arrivals
                            .over(((cuts.len() - runs) as u64).saturating_mul(terms.run_ms))
                    })
            };
            let advances = if checkpoint {
                u64::from(packet.data.get(..4) == Some(&sel("advanceGaps(bytes)")))
            } else {
                remaining_recovery_advances(
                    batch,
                    cuts.len(),
                    recovery_advance_calls(plan, cuts.len(), attempts)?,
                    completed,
                    progress.as_ref().and_then(|progress| progress.covered),
                    holder.as_ref(),
                    projected_arrivals,
                )?
            };
            let mut limits = policy.limits.clone();
            limits.gas = undec64(envelope["gas"].as_str().unwrap_or(""))?;
            limits.calldata_bytes = envelope["calldataBytes"].as_u64().unwrap_or(0) as usize;
            limits.signed_bytes = envelope["signedBytes"].as_u64().unwrap_or(0) as usize;
            limits.max_nonce = maximum_nonce;
            limits.max_fee_per_gas = cap.clone();
            let original_tip = undec(envelope["maxPriorityFeePerGas"].as_str().unwrap_or(""))?;
            limits.max_priority_fee_per_gas = match renewal {
                Some(terms) if terms.fresh_terms => {
                    terms.max_priority_fee_per_gas.clone().min(cap.clone())
                }
                Some(terms) if !record.has_deployment_fee_bound() => {
                    terms.max_priority_fee_per_gas.clone()
                }
                Some(terms) => original_tip.min(terms.max_priority_fee_per_gas.clone()),
                None => original_tip,
            };
            if let Some(terms) = renewal {
                limits.max_transaction_fee = terms.max_transaction_fee.clone();
            }
            let gas = admitted_recovery_gas(
                &unhex(&record.source)?,
                RecoverySuffix {
                    cuts: &cuts,
                    completed_runs: runs,
                    batch,
                    advances,
                    b1: self.holder_commitment,
                    erc20: self.cfg.erc20.is_some(),
                },
                self.cfg.k,
                &*policy.calibration,
                &limits,
            )?;
            let slot = match packet.data.get(..4) {
                Some(method) if method == sel("run(bytes)") => {
                    gas.run.first().copied().unwrap_or(0)
                }
                Some(method) if runs == cuts.len() && method == sel("advanceGaps(bytes)") => {
                    gas.advance
                }
                Some(method) if runs == cuts.len() && method == sel("redeemRecovered(bytes)") => {
                    gas.settle
                }
                _ => 0,
            };
            let continuation = gas.run.iter().fold(
                BigUint::from(advances) * gas.advance + gas.settle,
                |sum, call| sum + call,
            );
            let route = if self.cfg.erc20.is_some() && ordinary_left > 0 {
                continuation.max(BigUint::from(ordinary_gas))
            } else {
                continuation
            };
            (
                gas.run.len() as u64 + advances + 1 + ordinary_left,
                route + BigUint::from(ordinary_left) * ordinary_gas,
                slot,
                holder.map(|backlog| backlog.block),
            )
        };
        if slot_gas == 0
            || (!draining && packet.gas > slot_gas)
            || BigUint::from(slot_gas) > reserved
        {
            return fail_d(
                Rule::CapacityPreflight,
                "payout packet cannot preserve the admitted fallback reserve",
            );
        }
        let packet_cost = BigUint::from(packet.gas) * &packet.max_fee_per_gas;
        let at_nonce = exposure.remove(&packet.nonce).unwrap_or_default();
        let slot_fee = BigUint::from(slot_gas) * &cap;
        let mut route = HolderPayoutWindow {
            calls: if checkpoint {
                1
            } else {
                required_calls + u64::from(draining)
            },
            duration_ms: 0,
            certified_backlog_block,
        };
        let advance_ms = undec64(plan["receiptP99Ms"].as_str().unwrap_or("0"))?;
        let final_ms = undec64(plan["finalInclusionMs"].as_str().unwrap_or("0"))?;
        let (ordinary_ms, run_ms) = release.map_or((0, 0), |terms| {
            (
                terms.ordinary_attempts.map_or(0, |(_, ms)| ms),
                terms.run_ms,
            )
        });
        let runs =
            (plan["runCuts"].as_array().map_or(0, Vec::len) as u64).saturating_sub(completed);
        let advances = required_calls.saturating_sub(ordinary_left + runs + 1);
        route.duration_ms = if release.is_some() {
            u128::from(runs) * u128::from(run_ms)
                + u128::from(advances) * u128::from(advance_ms)
                + u128::from(ordinary_left) * u128::from(ordinary_ms)
                + u128::from(final_ms)
        } else {
            // Older burns commit to the total inclusion window rather than individual Run
            // and ordinary timings. Retain that bound when pricing their remaining route.
            u128::from(undec64(
                plan["admission"]["feeWindow"]["durationMs"]
                    .as_str()
                    .unwrap_or("0"),
            )?)
        };
        let at_nonce = at_nonce.max(packet_cost);
        if checkpoint {
            route.duration_ms = u128::from(
                if packet.data.get(..4) == Some(&sel("advanceGaps(bytes)")) {
                    advance_ms
                } else {
                    run_ms
                },
            );
        }
        let fallback = if checkpoint {
            at_nonce
        } else if draining {
            reserved * &cap + at_nonce
        } else {
            (&reserved - slot_gas) * &cap + at_nonce.max(slot_fee)
        };
        if u128::from(packet.nonce) + u128::from(route.calls) > u128::from(maximum_nonce) + 1 {
            return fail_d(
                Rule::CapacityPreflight,
                "payout packet cannot preserve the admitted fallback nonce slots",
            );
        }
        let finalized = self.evm.nonce(payer, "finalized")?;
        if &fallback + exposure.values().sum::<BigUint>() > budget
            || fallback
                + exposure
                    .range(finalized..)
                    .map(|(_, fee)| fee)
                    .sum::<BigUint>()
                > self.evm.balance_at(payer, "finalized")?
        {
            return fail_d(
                Rule::CapacityPreflight,
                "payout exposure and fallback exceed the funded holder budget",
            );
        }
        Ok(route)
    }

    fn replay_recovery_progress(
        &self,
        return_id: &[u8; 32],
        checkpoints: &[Erc20RecoveryCheckpoint<'_>],
        index_progress: bool,
    ) -> Result<Option<RestoredHolderPrice>> {
        let Some(policy) = &self.erc20_return_recovery else {
            return fail_d(
                Rule::CapacityPreflight,
                "continuation lacks an authenticated ERC20 release",
            );
        };
        self.verify_erc20_recovery_release(policy)?;
        let Some(record) = self
            .journal
            .ret(&hex(return_id))?
            .filter(|r| r.burned.is_some())
        else {
            return refuse(
                WalletReason::NotPending,
                "continuation needs a certified return",
            );
        };
        let Some(plan) = record.extra.get("recovery") else {
            return fail_d(
                Rule::CapacityPreflight,
                "return lacks its original recovery schedule",
            );
        };
        let generation = hex(&super::recovery::recovery_generation(
            &policy.deployment.salt,
            &self.domain,
        ));
        if plan["generation"].as_str() != Some(&generation) {
            return refuse(
                WalletReason::BadDeployment,
                "continuation belongs to another generation",
            );
        }
        let cuts = recovery_run_cuts(plan)?;
        let batch = plan["advanceGaps"].as_u64().unwrap_or(0);
        let holder = self.restored_holder_backlog(&record, policy)?;
        let burned = unhex(record.burned.as_deref().unwrap_or(""))?;
        let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
        let receipts = self.retrying_trust(|trust| {
            let session = RecoverySession::create(
                &self.pins.gamma,
                &evidence_of(&burned),
                RecoveryAuthority::new(trust.clone(), |_| Ok(())),
                &build_params(self.pins.build),
                policy.deployment.clone(),
            )?;
            if session.redemption_id() != eta {
                return refuse(
                    WalletReason::BadInput,
                    "continuation session has the wrong redemption ID",
                );
            }
            let mut from = 0;
            let mut prior = None;
            let mut cursor: Option<GapCursor> = None;
            let mut verified = Vec::new();
            for (index, checkpoint) in checkpoints.iter().enumerate() {
                let event = if let Some(cut) = cuts.get(index) {
                    if !checkpoint.gaps.is_empty() {
                        return fail_d(Rule::CapacityPreflight, "Run checkpoint has gap witnesses");
                    }
                    let packet = session.run(from, *cut, trust, prior)?;
                    from = packet.end;
                    packet.event
                } else {
                    let Some((seq, receipt)) = prior.filter(|_| from == session.operation_count())
                    else {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "Advance requires the completed Run schedule",
                        );
                    };
                    if batch == 0 || checkpoint.gaps.len() as u64 != batch {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "Advance must cover the admitted gap batch",
                        );
                    }
                    let start = if cursor.is_none() {
                        Some(unhex_n(&record.start_head)?)
                    } else {
                        None
                    };
                    let packet = session.gaps(
                        GapEntry::Advance,
                        trust,
                        &GapPredecessor {
                            seq,
                            receipt,
                            cursor: cursor.take(),
                        },
                        checkpoint.gaps,
                        start,
                    )?;
                    cursor = Some(GapCursor {
                        next: packet.next,
                        head: packet.head.expect("Advance has an endpoint"),
                    });
                    packet.event.expect("Advance has a checkpoint")
                };
                verified.push((
                    session.verify_event(trust, checkpoint.receipt, &event)?,
                    cursor.as_ref().map(|cursor| cursor.next),
                ));
                prior = Some((index as u64 + 1, checkpoint.receipt));
            }
            Ok(verified)
        })?;
        let envelope = &plan["envelope"];
        let saved_bid = envelope["maxFeePerGas"]
            .as_str()
            .or_else(|| plan["ordinary"]["maxFeePerGas"].as_str());
        let prices =
            if let Some(bid) = saved_bid.filter(|_| !receipts.is_empty() || holder.is_some()) {
                let limits = RecoveryLimits {
                    signed_bytes: envelope["signedBytes"]
                        .as_u64()
                        .unwrap_or(self.pins.max_encoded_tx_bytes)
                        as usize,
                    calldata_bytes: envelope["calldataBytes"].as_u64().unwrap_or(393_216) as usize,
                    gas: envelope["gas"]
                        .as_str()
                        .map(undec64)
                        .transpose()?
                        .unwrap_or(self.pins.user_gas_limit),
                    chain_id: self.cfg.chain_id,
                    max_nonce: envelope["maxNonce"]
                        .as_str()
                        .map(undec64)
                        .transpose()?
                        .unwrap_or(u64::MAX),
                    max_fee_per_gas: undec(bid)?,
                    max_priority_fee_per_gas: undec(
                        envelope["maxPriorityFeePerGas"].as_str().unwrap_or(bid),
                    )?,
                    max_transaction_fee: None,
                    balance: BigUint::default(),
                    fee_budget: BigUint::default(),
                };
                let ordinary = undec64(
                    plan["ordinary"]["attemptsBeforeFallback"]
                        .as_str()
                        .unwrap_or("0"),
                )?;
                let advances = recovery_advance_calls(plan, cuts.len(), ordinary)?;
                let gas = admitted_recovery_gas(
                    &unhex(&record.source)?,
                    RecoverySuffix {
                        cuts: &cuts,
                        completed_runs: 0,
                        batch: usize::try_from(batch).unwrap_or(0),
                        advances: if holder.is_some() { 1 } else { advances },
                        b1: self.holder_commitment,
                        erc20: self.cfg.erc20.is_some(),
                    },
                    self.cfg.k,
                    &*policy.calibration,
                    &limits,
                )?;
                Some((gas, advances))
            } else {
                None
            };
        let price = |completed: usize, covered: Option<u64>| -> Result<Option<(u64, BigUint)>> {
            if let Some((quotes, advances)) = &prices {
                let remaining = remaining_recovery_advances(
                    batch as usize,
                    quotes.run.len(),
                    *advances,
                    completed,
                    covered,
                    holder.as_ref(),
                    None,
                )?;
                let gas = quotes.run.iter().skip(completed).fold(
                    BigUint::from(remaining) * quotes.advance + quotes.settle,
                    |gas, amount| gas + *amount,
                );
                Ok(Some((
                    remaining + quotes.run.len().saturating_sub(completed) as u64 + 1,
                    gas,
                )))
            } else {
                Ok(None)
            }
        };
        if index_progress {
            for (index, (receipt, covered)) in receipts.iter().enumerate() {
                let completed = index + 1;
                let gas = match price(completed, *covered) {
                    Ok(price) => price.map(|(_, gas)| gas),
                    // A certified checkpoint still advances the cursor when the
                    // rest of the route cannot be quoted in one window.
                    Err(error)
                        if error.rule().is_some_and(|rule| {
                            rule.rule == Rule::CapacityPreflight
                                && rule.detail.as_deref() == Some("unqualified catch-up horizon")
                        }) =>
                    {
                        None
                    }
                    Err(error) => return Err(error),
                };
                self.journal.index_recovery_progress(
                    self.cfg.chain_id,
                    &record,
                    completed as u64,
                    receipt,
                    gas,
                    *covered,
                )?;
            }
            return Ok(None);
        }
        if let Some((calls, gas)) = price(
            receipts.len(),
            receipts.last().and_then(|(_, covered)| *covered),
        )? {
            return Ok(Some(RestoredHolderPrice {
                calls,
                total_fee: gas * undec(saved_bid.unwrap_or(""))?,
            }));
        }
        Ok(None)
    }

    fn check_ordinary_handoff(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &TxRequest,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        let plan = record.extra.get("recovery");
        let remaining = if self.holder_commitment
            || plan
                .is_some_and(|plan| plan["envelope"].is_object() && plan["admission"].is_object())
        {
            let fees = self.journal.holder_fee_maxima(
                record,
                self.cfg.chain_id,
                payer,
                self.cfg.erc20.is_some(),
            )?;
            Some(self.check_holder_fee_budget(record, payer, request, renewal, fees, false)?)
        } else {
            None
        };
        self.check_b1_payout_window_with_progress(record, renewal, false, Some(request), remaining)
    }

    fn sign_redeem_tx(
        &self,
        record: &ReturnRecord,
        signer: &dyn EvmSigner,
        request: &TxRequest,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<SignedTx> {
        if let Some(terms) = renewal {
            self.check_b1_renewed_request(record, &signer.address(), request, terms)?;
        }
        if self.cfg.erc20.is_none() {
            if self.holder_commitment {
                let Some(plan) = record.extra.get("recovery") else {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "ordinary return lacks a funded holder quote",
                    );
                };
                let ordinary = &plan["ordinary"];
                let count = record
                    .sends
                    .iter()
                    .map(|send| &send.nonce)
                    .collect::<std::collections::BTreeSet<_>>();
                let nonce = dec(request.nonce);
                if ordinary.is_null()
                    || request.gas > undec64(ordinary["gas"].as_str().unwrap_or(""))?
                    || request.data.len() as u64 > ordinary["calldataBytes"].as_u64().unwrap_or(0)
                    || (renewal.is_none()
                        && (request.max_fee_per_gas
                            > undec(ordinary["maxFeePerGas"].as_str().unwrap_or(""))?
                            || request.max_priority_fee_per_gas
                                > undec(
                                    plan["envelope"]["maxPriorityFeePerGas"]
                                        .as_str()
                                        .unwrap_or(""),
                                )?
                            || request.nonce
                                > undec64(plan["envelope"]["maxNonce"].as_str().unwrap_or(""))?))
                    || (!count.contains(&nonce)
                        && count.len() as u64
                            >= undec64(ordinary["attemptsBeforeFallback"].as_str().unwrap_or(""))?)
                {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "ordinary attempt exceeds the qualified reserve",
                    );
                }
            }
            self.check_ordinary_handoff(record, &signer.address(), request, renewal)?;
            let tx = sign_tx(signer, request)?;
            if record.has_deployment_fee_bound() {
                self.journal.retain_payer_send(record, &tx.raw)?;
            }
            return Ok(tx);
        }
        let payer = signer.address();
        record.require_execution_payer(&payer)?;
        let Some(policy) = &self.erc20_return_recovery else {
            return fail_d(Rule::CapacityPreflight, "ordinary route lacks payer limits");
        };
        let mut used = std::collections::BTreeSet::new();
        if !record.sends.is_empty() {
            let finalized = self.evm.nonce(&payer, "finalized")?;
            for send in &record.sends {
                let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
                let nonce = tx.request.nonce;
                if tx.from != payer
                    || tx.request.chain_id != request.chain_id
                    || nonce >= finalized
                    || nonce >= request.nonce
                {
                    continue;
                }
                used.insert(nonce);
            }
        }
        let spent_calls = used.len() as u64;
        let plan = &record.extra["recovery"];
        let progress = self.journal.finalized_recovery_progress(
            self.cfg.chain_id,
            record,
            Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
        )?;
        let completed = progress.map_or(0, |p| p.completed);
        self.journal.check_payer(
            self.cfg.chain_id,
            &payer,
            &record.return_id,
            true,
            &PayerCheck {
                drain: true,
                finalized_nonce: Some(&|| self.evm.nonce(&payer, "finalized")),
                finalized_block: Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
                signing_nonce: Some(request.nonce),
                remaining_calls: Some(remaining_recovery_calls(plan, completed, spent_calls)?),
                max_nonce: Some(policy.limits.max_nonce),
                before_signing: Some(&|other| {
                    self.check_b1_payout_window(record, renewal)?;
                    self.check_erc20_ordinary_attempt(
                        record,
                        &payer,
                        request,
                        other,
                        completed,
                        spent_calls,
                    )
                }),
                ..Default::default()
            },
        )?;
        self.check_ordinary_handoff(record, &payer, request, renewal)?;
        let tx = sign_tx(signer, request)?;
        self.journal.retain_payer_send(record, &tx.raw)?;
        Ok(tx)
    }

    fn check_erc20_ordinary_attempt(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &TxRequest,
        other: &PayerCommitments,
        completed: u64,
        spent_calls: u64,
    ) -> Result<()> {
        if self.cfg.erc20.is_none() {
            return Ok(());
        }
        let plan = &record.extra["recovery"];
        let Some(ordinary) = plan.get("ordinary") else {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary route lacks a signing reserve",
            );
        };
        let Some(policy) = &self.erc20_return_recovery else {
            return fail_d(Rule::CapacityPreflight, "ordinary route lacks payer limits");
        };
        let field = |name| {
            ordinary
                .get(name)
                .and_then(|value| value.as_str())
                .unwrap_or("")
        };
        let prior = record
            .sends
            .iter()
            .map(|sent| sent.nonce.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut fallback_limits = policy.limits.clone();
        fallback_limits.gas = fallback_limits.gas.min(self.pins.user_gas_limit);
        fallback_limits.signed_bytes = fallback_limits
            .signed_bytes
            .min(self.pins.max_encoded_tx_bytes as usize);
        let mut limits = fallback_limits.clone();
        let ordinary_gas = undec64(field("gas"))?;
        let attempts = undec64(field("attemptsBeforeFallback"))?;
        limits.gas = limits.gas.min(ordinary_gas);
        limits.calldata_bytes = limits
            .calldata_bytes
            .min(ordinary["calldataBytes"].as_u64().unwrap_or(0) as usize);
        limits.max_fee_per_gas = limits.max_fee_per_gas.min(undec(field("maxFeePerGas"))?);
        limits.max_priority_fee_per_gas = limits
            .max_priority_fee_per_gas
            .min(limits.max_fee_per_gas.clone());
        let Some((_, fee)) = quote_erc20_call(request.data.len(), request.gas, &limits) else {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary call is outside the ERC20 admission limits",
            );
        };
        if (!prior.contains(dec(request.nonce).as_str()) && prior.len() as u64 >= attempts)
            || request.max_fee_per_gas > limits.max_fee_per_gas
            || request.max_priority_fee_per_gas > limits.max_priority_fee_per_gas
            || fee > limits.fee_budget
            || fee > limits.balance
        {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary attempt exceeds its signing reserve",
            );
        }
        let fees = self
            .journal
            .payer_fees(record, request.chain_id, payer, request.nonce)?;
        if fees.at_nonce != BigUint::default()
            && request.nonce < self.evm.nonce(payer, "finalized")?
        {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary replacement nonce is already finalized",
            );
        }
        let mut required = fee.max(fees.at_nonce);
        if other.contested_drain {
            self.verify_erc20_recovery_release(policy)?;
            let generation = hex(&super::recovery::recovery_generation(
                &policy.deployment.salt,
                &self.domain,
            ));
            if plan["generation"].as_str() != Some(&generation) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "remaining continuation belongs to another recovery generation",
                );
            }
            let cuts = recovery_run_cuts(plan)?;
            let advances = recovery_advance_calls(plan, cuts.len(), attempts)?
                .saturating_sub(completed.saturating_sub(cuts.len() as u64));
            let suffix = admitted_recovery_gas(
                &unhex(&record.source)?,
                RecoverySuffix {
                    cuts: &cuts,
                    completed_runs: usize::try_from(completed)
                        .unwrap_or(usize::MAX)
                        .min(cuts.len()),
                    batch: plan["advanceGaps"]
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(0),
                    advances,
                    b1: self.holder_commitment,
                    erc20: true,
                },
                self.cfg.k,
                &*policy.calibration,
                &fallback_limits,
            )?;
            let continuation_gas = suffix.run.into_iter().fold(
                BigUint::from(advances) * suffix.advance + suffix.settle,
                |sum, gas| sum + gas,
            );
            let attempts = attempts.saturating_sub(spent_calls);
            let route = if attempts > 0 {
                continuation_gas.max(ordinary_gas.into())
            } else {
                continuation_gas
            };
            let ceiling = &fallback_limits.max_fee_per_gas;
            let allowance = if attempts > 0 {
                BigUint::from(ordinary_gas) * ceiling
            } else {
                BigUint::default()
            };
            let other_work =
                (route + BigUint::from(attempts.saturating_sub(1)) * ordinary_gas) * ceiling;
            required = other_work + required.max(allowance);
        }
        if &required + fees.prior > limits.fee_budget {
            return fail_d(
                Rule::CapacityPreflight,
                "remaining continuation schedule exceeds the authorized payer fee budget",
            );
        }
        if required > limits.balance || required > self.erc20_free_balance(payer, other)? {
            return fail_d(
                Rule::CapacityPreflight,
                "remaining continuation schedule exceeds the free payer balance",
            );
        }
        Ok(())
    }

    fn check_erc20_payer(
        &self,
        record: &ReturnRecord,
        payer: &[u8],
        reserve: bool,
        fence: Option<&str>,
    ) -> Result<PayerCommitments> {
        self.journal.check_payer(
            self.cfg.chain_id,
            payer,
            &record.return_id,
            reserve,
            &PayerCheck {
                drain: record.status != "planned",
                finalized_nonce: Some(&|| self.evm.nonce(payer, "finalized")),
                finalized_block: Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
                fence,
                ..Default::default()
            },
        )
    }

    fn erc20_free_balance(&self, payer: &[u8], other: &PayerCommitments) -> Result<BigUint> {
        let mut balance = self
            .evm
            .balance(payer)?
            .min(self.evm.balance_at(payer, "pending")?);
        if other.finalized_nonce.is_some() {
            balance = balance.min(self.evm.balance_at(payer, "finalized")?);
        }
        Ok(if balance > other.fees {
            balance - &other.fees
        } else {
            BigUint::default()
        })
    }

    fn transaction_request(
        &self,
        payer: &[u8; 20],
        to: &[u8; 20],
        data: &[u8],
        value: BigUint,
        gas: u64,
        replace: Option<&(TxRequest, bool)>,
    ) -> Result<TxRequest> {
        let (base_fee, mut priority) = self.evm.fees()?;
        let mut max_fee = BigUint::from(2u8) * base_fee + &priority;
        let nonce = if let Some((prior, pooled)) = replace {
            if self.evm.nonce(payer, "latest")? != prior.nonce {
                return refuse(
                    WalletReason::NotPending,
                    "payout nonce changed during replacement",
                );
            }
            if *pooled || self.evm.nonce(payer, "pending")? > prior.nonce {
                max_fee = max_fee.max(replacement_bid(&prior.max_fee_per_gas));
                priority = priority.max(replacement_bid(&prior.max_priority_fee_per_gas));
            }
            prior.nonce
        } else {
            self.evm.nonce(payer, "pending")?
        };
        Ok(TxRequest {
            chain_id: self.cfg.chain_id,
            nonce,
            max_priority_fee_per_gas: priority,
            max_fee_per_gas: max_fee,
            gas,
            to: *to,
            value,
            data: data.to_vec(),
        })
    }

    fn apply_admitted_ordinary_bid_with_renewal(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &mut TxRequest,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        let Some(plan) = record.extra.get("recovery") else {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary return lacks a funded holder quote",
            );
        };
        let prior = self.ordinary_bid_history(record, payer, request)?;
        self.apply_holder_bid(plan, &plan["ordinary"], request, renewal, &prior)
    }

    fn ordinary_bid_history(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &TxRequest,
    ) -> Result<PayerBids> {
        let bids = self.holder_payer_bids(record, payer, request.nonce)?;
        let mut known = std::collections::BTreeSet::new();
        let nonce = dec(request.nonce);
        for send in record.sends.iter().filter(|send| send.nonce == nonce) {
            let old = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
            if old.from != *payer || !request.same_call(&old.request) {
                return fail_d(Rule::CapacityPreflight, FEE_ONLY_REPLACEMENT);
            }
            known.insert(old.hash);
        }
        if bids.keys().any(|hash| !known.contains(hash)) {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary replacement requires the signed packet at the reserved nonce",
            );
        }
        Ok(bids)
    }

    fn holder_payer_bids(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        nonce: u64,
    ) -> Result<PayerBids> {
        let mut bids = if record.has_deployment_fee_bound() {
            self.journal.qualified_payer_bids(
                record,
                self.cfg.chain_id,
                payer,
                nonce,
                self.cfg.erc20.is_some(),
            )?
        } else {
            PayerBids::new()
        };
        let nonce = dec(nonce);
        let local = record
            .sends
            .iter()
            .filter(|send| send.nonce == nonce)
            .map(|send| {
                let old = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
                Ok((
                    old.hash,
                    (
                        old.request.max_fee_per_gas,
                        old.request.max_priority_fee_per_gas,
                    ),
                ))
            })
            .collect::<Result<PayerBids>>()?;
        bids.extend(local);
        Ok(bids)
    }

    fn apply_holder_bid(
        &self,
        plan: &serde_json::Value,
        caps: &serde_json::Value,
        request: &mut TxRequest,
        renewal: Option<&B1PayerRenewal>,
        prior: &PayerBids,
    ) -> Result<()> {
        let admission = &plan["admission"];
        let deployment = admission["baseFeeRule"] == "d2-deployment-bound";
        let (mut fee, mut tip, limit, mut max_fee, mut max_tip) = if let Some(terms) = renewal {
            let (ceiling, tip) = if terms.fresh_terms {
                if !deployment {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "fresh market terms require a deployment-bound admission",
                    );
                }
                let (ceiling, tip, _) = terms.fresh_fee_terms()?;
                (BigUint::from(ceiling), tip)
            } else {
                let ceiling = if let Some(ceiling) = terms.base_fee_ceiling_wei {
                    BigUint::from(ceiling)
                } else if deployment {
                    let first = undec(admission["firstFee"].as_str().unwrap_or(""))?;
                    let tip = undec(admission["firstTip"].as_str().unwrap_or(""))?;
                    if first < tip {
                        return fail_d(Rule::CapacityPreflight, "invalid saved B1 bid");
                    }
                    first - tip
                } else {
                    BigUint::from(MAX_BASE_FEE)
                };
                (ceiling, &terms.first_tip)
            };
            (
                ceiling + tip,
                tip.clone(),
                terms.max_replacements_per_nonce,
                terms.fee_cap()?,
                terms.max_priority_fee_per_gas.clone(),
            )
        } else {
            (
                undec(admission["firstFee"].as_str().unwrap_or(""))?,
                undec(admission["firstTip"].as_str().unwrap_or(""))?,
                admission["maxReplacementsPerNonce"].as_u64().unwrap_or(0) as usize,
                undec(caps["maxFeePerGas"].as_str().unwrap_or(""))?,
                undec(
                    plan["envelope"]["maxPriorityFeePerGas"]
                        .as_str()
                        .unwrap_or(""),
                )?,
            )
        };
        if deployment && renewal.is_some_and(|terms| !terms.fresh_terms) {
            max_fee = max_fee.min(undec(caps["maxFeePerGas"].as_str().unwrap_or(""))?);
            max_tip = max_tip.min(undec(
                plan["envelope"]["maxPriorityFeePerGas"]
                    .as_str()
                    .unwrap_or(""),
            )?);
        }
        if fee < tip {
            return fail_d(Rule::CapacityPreflight, "invalid saved B1 bid");
        }
        let ceiling = &fee - &tip;
        if prior.len() > limit {
            return fail_d(
                Rule::CapacityPreflight,
                "replacement count exceeds the admitted limit",
            );
        }
        for (old_fee, old_tip) in prior.values() {
            fee = fee.max(replacement_bid(old_fee));
            tip = tip.max(replacement_bid(old_tip));
        }
        let (base, live_tip) = self.evm.fees()?;
        if base > ceiling || tip < live_tip || fee < base + &tip || fee > max_fee || tip > max_tip {
            return fail_d(
                Rule::CapacityPreflight,
                "B1 bid is outside the authorized limits or cannot cover inclusion",
            );
        }
        request.max_fee_per_gas = fee;
        request.max_priority_fee_per_gas = tip;
        Ok(())
    }

    fn send_record(&self, tx: &SignedTx) -> SendRecord {
        SendRecord {
            hash: hex(&tx.hash),
            raw: hex(&tx.raw),
            nonce: dec(tx.request.nonce),
            gas: dec(tx.request.gas),
            at: dec(self.now_ms()),
            nonce_used_at: None,
            extra: Default::default(),
        }
    }

    /// Offer a journaled send, returning whether to poll now instead of waiting for the next invocation.
    fn send_raw_tolerant(&self, raw: &[u8]) -> Result<bool> {
        match self.evm.send_raw(raw) {
            Ok(_) | Err(SendError::Ambiguous { .. }) => Ok(true),
            Err(SendError::Failed(e)) if e.reason() == Some(WalletReason::Unconfirmed) => Ok(false),
            Err(SendError::Failed(e)) => Err(e),
        }
    }

    /// Broadcast and poll the receipt of the locally computed hash; None when none arrived in time (the send stays journaled).
    fn broadcast_and_wait(&self, tx: &SignedTx) -> Result<Option<ReceiptJson>> {
        if !self.send_raw_tolerant(&tx.raw)? {
            return Ok(None);
        }
        let deadline = self.now_ms() + self.receipt_timeout_ms;
        loop {
            if let Some(r) = self.evm.receipt(&tx.hash)? {
                return Ok(Some(r));
            }
            if self.now_ms() >= deadline {
                return Ok(None);
            }
            self.sleep_ms(self.poll_ms);
        }
    }

    /// The outcome of a record's earlier sends: a success receipt (the answer), Pending, or None (none is alive: a new send is
    /// safe). The account's MINED nonce is read first, then every send's receipt; a success receipt is the answer whenever it is
    /// seen. A send whose nonce is used without a success receipt is dead only after the head has advanced `dead_after_blocks`
    /// since that was first seen (journaled in `nonceUsedAt`; the caller persists `sends` when this changes them), the block at
    /// `nonceUsedAt` has a certificate (a found companion), and every receipt is read again; until then it is pending. A send
    /// still in a pool is broadcast again (same bytes).
    fn landed_send(
        &self,
        sends: &mut [SendRecord],
        return_record: Option<(&ReturnRecord, Option<&B1PayerRenewal>)>,
    ) -> Result<Landed> {
        let Some(last) = sends.last() else {
            return Ok(Landed::None);
        };
        let raw = unhex(&last.raw)?;
        let tx = decode_signed_tx(&raw).map_err(Error::Other)?;
        let last_nonce = undec64(&last.nonce)?;
        let mined = self.evm.nonce(&tx.from, "latest")?;
        let mut seen = false;
        for s in sends.iter() {
            if let Some(r) = self.evm.receipt(&unhex(&s.hash)?)? {
                if status_is_ok(&r) {
                    return Ok(Landed::Receipt(Box::new(r)));
                }
                seen |= s.nonce == last.nonce;
            }
        }
        if mined <= last_nonce {
            let mut stale = false;
            if let Some((rec, renewal)) = return_record {
                if renewal.is_none() && last.extra.contains_key("renewals") {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "saved payout requires renewed B1 payer authorization",
                    );
                }
                if let Err(error) = self.check_ordinary_import(rec, Some(&raw)) {
                    if !error
                        .rule()
                        .is_some_and(|rule| rule.rule == Rule::StaleEndpoint)
                    {
                        return Err(error);
                    }
                    if seen
                        || tx.request.nonce != last_nonce
                        || self.evm.nonce(&tx.from, "latest")? != last_nonce
                    {
                        return Ok(Landed::Pending);
                    }
                    stale = true;
                }
                self.ordinary_bid_history(rec, &tx.from, &tx.request)?;
                self.check_b1_payout_window(rec, renewal)?;
                if let Some(terms) = renewal {
                    self.check_b1_renewed_request(rec, &tx.from, &tx.request, terms)?;
                }
                if let Some(terms) = renewal {
                    let id = json!(terms.journal_id());
                    let last = sends.last_mut().expect("a send");
                    let mut tags = last
                        .extra
                        .get("renewals")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    if !tags.contains(&id) {
                        tags.push(id);
                        last.extra.insert("renewals".into(), json!(tags));
                        let mut record = rec.clone();
                        record.sends = sends.to_vec();
                        self.journal.put_return(&record)?;
                    }
                }
                if self.cfg.erc20.is_some() {
                    self.journal
                        .prepare_payer_broadcast(rec, self.cfg.chain_id, &raw)?;
                }
                self.check_ordinary_handoff(rec, &tx.from, &tx.request, renewal)?;
            }
            if let Err(error) = self.send_raw_tolerant(&raw) {
                if return_record.is_some()
                    && !stale
                    && !seen
                    && matches!(&error, Error::Other(message) if message.to_ascii_lowercase().contains("replacement transaction underpriced"))
                    && self.evm.nonce(&tx.from, "latest")? == tx.request.nonce
                {
                    return Ok(Landed::Replace(Box::new(tx), true));
                }
                return Err(error);
            }
            return Ok(Landed::Pending);
        }
        // a mined transaction used the nonce, and no success receipt is visible: wait for depth before calling it dead
        let head = self.evm.block_number()?;
        let last = sends.last_mut().expect("a send");
        let Some(used_at) = last.nonce_used_at.clone() else {
            last.nonce_used_at = Some(dec(head));
            return Ok(Landed::Pending);
        };
        let used_at = undec64(&used_at)?;
        if head < used_at.saturating_add(self.dead_after_blocks) {
            return Ok(Landed::Pending);
        }
        // and the block at which the nonce was seen used is certified (a found companion, section 12.7): depth alone is not finality
        let Some((header, hash)) = self.evm.header_by_number(used_at)? else {
            return Ok(Landed::Pending);
        };
        match self.evm.certificate_of(&header, &hash) {
            Ok(_) => {}
            Err(Error::Wallet(_)) | Err(Error::Rule(_)) => return Ok(Landed::Pending),
            Err(e) => return Err(e),
        }
        for s in sends.iter() {
            if let Some(r) = self.evm.receipt(&unhex(&s.hash)?)? {
                if status_is_ok(&r) {
                    return Ok(Landed::Receipt(Box::new(r)));
                }
            }
        }
        Ok(Landed::None)
    }
}

impl ReturnRecord {
    fn recipient_bytes(&self) -> Result<Vec<u8>> {
        unhex(&self.recipient)
    }
}

fn seen_entry(s: &SeenLog) -> SeenDeposit {
    SeenDeposit {
        tx: hex(&s.tx),
        deposit_number: dec(s.n),
        block_number: dec(s.block_number),
        amount: dec(&s.amount),
        first_owner: hex(&s.first_owner),
        token: None,
        extra: Default::default(),
    }
}

/// Merge deposit entries into `seenDeposits` by deposit number, keeping journaled tokens, in number order.
fn merge_seen(rec: &mut DepositRecord, entries: Vec<SeenDeposit>) -> Result<()> {
    let mut known: Vec<SeenDeposit> = rec.seen_deposits.take().unwrap_or_default();
    for e in entries {
        if !known.iter().any(|k| k.deposit_number == e.deposit_number) {
            known.push(e);
        }
    }
    let mut keyed = Vec::new();
    for k in known {
        keyed.push((undec(&k.deposit_number)?, k));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    rec.seen_deposits = Some(keyed.into_iter().map(|x| x.1).collect());
    Ok(())
}

/// The lineage of a part, root first.
pub fn lineage_of(part: &Token) -> Vec<LineageLevel> {
    part.levels().cloned().collect()
}

/// An upper bound of the encoded [burn transfer, inclusion proof] pair with return data of `r_len` bytes: the transfer, the
/// certification data, the reference time, an RSMT path of at most 256 siblings and an aggregator UC at its decoder bound.
pub fn burn_pair_bound(r_len: usize) -> usize {
    let transfer = 3 + 1 + 45 + 34 + 3 + r_len + 9;
    let cd = 3 + 1 + 45 + 34 + 34 + 9 + 67;
    4 + 1 + transfer + 3 + 1 + cd + 9 + 3 + 32 + 32 * 256 + (24 << 10)
}

/// Everything of the redeem transaction besides the evidence and the gap proofs: ABI heads and padding, the start head, the envelope.
pub fn other_bytes(evidence: usize) -> usize {
    // the start head, and the history's padding at most 31 bytes
    let calldata = redeem_calldata_length(evidence, 32) + 31;
    calldata - evidence + redeem_tx_framing(calldata)
}

#[cfg(test)]
#[path = "bridge_erc20_tests.rs"]
mod erc20_tests;
