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
    deposit_calldata, deposit_erc20_calldata, redeem_calldata, redeem_calldata_length,
    redeem_evidence, sel, DecodedError, ErrArg, RedeemAction,
};
use super::cbor::{c_arr, c_bytes};
use super::config::{
    build_params, config_identities, decode_config, domain_of, Build, Config, MAX_SEGMENT,
};
use super::crypto::{he, hmac_sha256, hu, parse_key};
use super::deposit::{
    decode_deposit_proof, decode_receipt_backing, deposit_intent_secret, deposit_salt,
    encode_deposit_proof, encode_receipt_backing, first_owner_of, rho_of, topic,
    verify_deposit_evidence, verify_receipt_log, ReceiptBacking,
};
use super::errors::{
    fail_d, fee_budget_exceeded, refuse, Error, Nb2Error, Result, Rule, WalletReason,
};
use super::evm::{decode_signed_tx, sign_tx, DecodedTx, EvmSigner, SignedTx, TxRequest};
use super::fresh::{
    certificate_count, deposit_of, plan_return_seals, renew_lineage, replace_old_seals, seal_epochs,
};
use super::gas::{
    create_address, redeem_tx_framing, DeploymentCode, GasModel, MeasuredGasModel, RedeemShape,
};
use super::issuer::{
    derive_issuer_admission, discover_issuer, CirculationAdmission, IssuerActivation,
    IssuerAdmission, IssuerLocators, IssuerOperation, IssuerReturnHeadroom, ISSUER_PLANNER,
    LEGACY_ISSUER_PLANNER, PREVIOUS_ISSUER_PLANNER,
};
use super::journal::*;
use super::recovery::{
    ArchivedSeals, CheckedPacket, CheckpointPlan, GapCursor, GapEntry, GapPredecessor,
    RecoveryAuthority, RecoveryDeployment, RecoverySession,
};
use super::recovery_cost::{
    admitted_recovery_gas, check_qualified_lineage, check_recovery_calibration, plan_session_runs,
    preflight_recovery_with_signing_bounds, quote_b1_call, quote_erc20_call,
    quote_qualified_recovery, AdmissionContext, Erc20OrdinaryBound, Erc20SigningBounds,
    RecoveryBacklog, RecoveryCalibration, RecoveryLimits, RecoverySuffix, RunBatchPolicy,
    MAX_QUALIFIED_OPERATIONS,
};
use super::rpc::{
    CertifiedBlock, CertifiedVault, Estimate, EvmReader, JsonRpc, ReceiptJson, ReceiptQuery,
    ReceiptWitness,
};
use super::rules::{
    burn_index, capacity_exceeded, capacity_preflight, check_state_read, topic_index,
    verify_seal_receipt, Preflight, PreflightResult, SealReceipt,
};
use super::segment::{build_history, check_segment_log, genesis_head, Segment};
use super::token::{
    burn_predicate, decode_token, encode_token, lineage_id, signature_predicate, signed_lineage,
    value_data, LineageLevel, MintTx, Token, TransferTx, PRED_SIGNATURE,
};
use super::tokenops::{
    append_transfer, certify_checked, child_mint, fresh_mask, mint_request, split_plan,
    token_of_child, token_of_mint, transfer_request, transfer_request_with, Aggregator,
    OwnerSigner, SplitOutput,
};
use super::trust::{bind_trust, seal_epoch, TrustInput};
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
    pub issuer: Option<IssuerActivation>,
}

fn erc20_create2(factory: &[u8; 20], salt: &[u8; 32], initcode: &[u8; 32]) -> [u8; 20] {
    arr(&he(&[&[0xff], factory, salt, initcode])[12..])
}

type Callback<A, R> = Box<dyn Fn(A) -> R + Send + Sync>;

/// Authenticated continuation calibration, admission bounds and payer policy.
pub struct Erc20ReturnRecovery {
    pub deployment: RecoveryDeployment,
    pub calibration: Box<dyn RecoveryCalibration + Send + Sync>,
    /// Upper limits for the payer. The bridge further caps them by the deployment and live balance.
    pub limits: RecoveryLimits,
    /// Maximum mined ordinary attempts before fallback.
    pub ordinary_attempts: u64,
    pub admission: ReturnAdmission,
}

/// What bounds the route of a new burn.
pub enum ReturnAdmission {
    /// The bounds of a qualified release. The payer's fee budget has no expiry.
    Qualified(Box<HolderReleaseAdmission>),
    /// Measured arrivals and times of a test deployment. The bridge reads the signed start and the current segment for each quote.
    Timed {
        backlog: RecoveryBacklog,
        signing_bounds: Erc20SigningBounds,
        /// Maximum time per ordinary attempt in milliseconds.
        ordinary_inclusion_ms: u64,
    },
}

impl Erc20ReturnRecovery {
    fn release(&self) -> Option<&HolderReleaseAdmission> {
        match &self.admission {
            ReturnAdmission::Qualified(release) => Some(release),
            ReturnAdmission::Timed { .. } => None,
        }
    }
}

/// The payer accepts fees of attempts missing from the named journal, in addition to the new budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredConsent {
    /// From `NativeBridgeV2::restored_consent`.
    pub journal: [u8; 32],
    /// Worst-case wei the missing attempts can still cost, or could already have cost. `None` states that it is unknown.
    pub earlier_fees: Option<BigUint>,
}

/// New payer terms for the remaining work of one existing B1 return. Nothing in them expires.
#[derive(Clone)]
pub struct B1PayerRenewal {
    pub return_id: [u8; 32],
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
    fn journal_fields(&self) -> BTreeMap<&'static str, serde_json::Value> {
        let mut fields = BTreeMap::from([
            ("returnId", json!(hex(&self.return_id))),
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
}

const FEE_ONLY_REPLACEMENT: &str =
    "payout replacement may change only fees. Wait for the signed nonce to finalize before rebuilding";
const D2_ORDINARY_CAPACITY: u64 = 60_000_000;
/// Blocks over which a new certified head is also linked to the saved one by its parent hashes.
const CERTIFIED_HEAD_WALK: u64 = 32;
/// The longest history one ordinary settlement can carry.
const ORDINARY_GAPS: u64 = 1_024;
pub const RETURN_MARKET_FEES: &str =
    "Your return competes with other EVM transactions at market fees. Higher fees can delay payout.";

/// Round up to six significant digits, keeping small positive amounts visible.
fn format_uct_fee(wei: &BigUint) -> String {
    let places = wei.to_string().len().saturating_sub(6);
    let scale = BigUint::from(10u8).pow(places as u32);
    let rounded = (wei + &scale - 1u8) / &scale * scale;
    format_uct_decimal(&rounded, 18)
}

fn format_uct_decimal(value: &BigUint, places: usize) -> String {
    let digits = format!("{value:0width$}", width = places + 1);
    let (whole, fraction) = digits.split_at(digits.len() - places);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        format!("{whole} UCT")
    } else {
        format!("{whole}.{fraction} UCT")
    }
}

fn fee_rate(wei_per_gas: &BigUint) -> String {
    format_uct_decimal(wei_per_gas, 12)
}

fn return_fee_text(
    calls: u64,
    gas: &BigUint,
    fee: &BigUint,
    reserve: &BigUint,
    max_calls: u64,
    cap: &BigUint,
) -> String {
    let transactions = |n| {
        if n == 1 {
            "1 transaction".to_owned()
        } else {
            format!("{n} transactions")
        }
    };
    let digits = gas.to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    format!(
        "Expect {} using up to {grouped} gas. At current fees, that costs about {}.\n\
         Keep {} available for up to {}. Your fee cap is {} per million gas.\n\
         The wallet may need more transactions if someone else makes the 64th payment in the vault’s current group before you. \
         Higher market fees can also use more of the reserve. Other returns can delay yours.\n\
         If fees exceed your cap or the reserve runs out, the wallet pauses. Wait for fees to fall or raise the cap or budget. \
         Fees can use up the reserve before you are paid. Your funds stay in the vault for this return until it is paid. There is no deadline.",
        transactions(calls), format_uct_fee(fee), format_uct_fee(reserve),
        transactions(max_calls), fee_rate(cap)
    )
}

/// Execution bounds of a qualified release. Fee amounts are the payer's choice and are not part of it.
#[derive(Debug, Clone, Copy)]
struct AdmissionBounds {
    erc20: bool,
    ordinary_attempts: u64,
    max_run_calls: usize,
    advance_batch: usize,
    reserve_segments: u64,
    settlement_retries: u64,
    max_calls: u64,
    max_replacements_per_nonce: usize,
}

/// A release authenticated against its independently pinned binding.
#[derive(Clone)]
pub struct HolderReleaseAdmission {
    binding: [u8; 32],
    deployment: serde_json::Value,
    bounds: AdmissionBounds,
    generation_profile: Option<Vec<u8>>,
}

pub(crate) fn release_json_digest(value: &serde_json::Value) -> Result<[u8; 32]> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    Ok(Sha256::digest(
        serde_json::to_vec(&sorted).map_err(|error| Error::Other(error.to_string()))?,
    )
    .into())
}

impl HolderReleaseAdmission {
    /// Load the `admissionEnvelope` of a published release. `expected_binding` comes from the wallet's own release pin.
    pub fn from_envelope(envelope: &serde_json::Value, expected_binding: [u8; 32]) -> Result<Self> {
        let invalid =
            || Nb2Error::with_detail(Rule::CapacityPreflight, "invalid B1 admission bounds");
        let (binding, bounds) = (&envelope["binding"], &envelope["bounds"]);
        if envelope["schema"] != B1_ADMISSION_SCHEMA
            || envelope["qualification"] != "qualified"
            || !bounds.is_object()
        {
            return fail_d(
                Rule::CapacityPreflight,
                "the release has no qualified B1 admission bounds",
            );
        }
        if release_json_digest(binding)? != expected_binding
            || binding["admissionBoundsSha256"].as_str()
                != Some(&hex(&release_json_digest(bounds)?))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "B1 admission bounds differ from the release binding",
            );
        }
        let specification = serde_json::from_value(binding["specification"].clone()).ok();
        if !holder_terms_binding(specification.as_ref())? {
            return Err(invalid().into());
        }
        let erc20 = match bounds["assetClass"].as_str() {
            Some("erc20-exact") => true,
            Some("native-eoa") => false,
            _ => return Err(invalid().into()),
        };
        let evidence = bounds["evidenceSha256"].as_str().unwrap_or("");
        let evidence = evidence.strip_prefix("0x").unwrap_or(evidence);
        if evidence.len() != 64
            || !evidence
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || evidence.bytes().all(|b| b == b'0')
        {
            return Err(invalid().into());
        }
        let bounded = |key: &str, range: core::ops::RangeInclusive<u64>| {
            bounds[key]
                .as_u64()
                .filter(|value| range.contains(value))
                .ok_or_else(invalid)
        };
        Ok(Self {
            binding: expected_binding,
            deployment: binding.clone(),
            bounds: AdmissionBounds {
                erc20,
                ordinary_attempts: bounded("ordinaryAttempts", 0..=if erc20 { 1 } else { 64 })?,
                max_run_calls: bounded("maxRunCalls", 1..=MAX_QUALIFIED_OPERATIONS as u64)?
                    as usize,
                advance_batch: bounded("advanceBatch", if erc20 { 3..=64 } else { 1..=1024 })?
                    as usize,
                reserve_segments: bounded("reserveSegments", 1..=1024)?,
                settlement_retries: bounded("settlementRetries", 0..=64)?,
                max_calls: bounded("maxCalls", 1..=(1 << 53) - 1)?,
                max_replacements_per_nonce: bounded("maxReplacementsPerNonce", 0..=64)? as usize,
            },
            generation_profile: None,
        })
    }

    pub(crate) fn circulation_run_capacity(&self) -> usize {
        let b = &self.bounds;
        let fixed_calls = b1_advances(b.reserve_segments, b.advance_batch)
            + 1
            + b.settlement_retries
            + b.ordinary_attempts;
        b.max_run_calls
            .min(b.max_calls.saturating_sub(fixed_calls) as usize)
    }

    /// Supply the exact `b1-profile.json` bytes, which new burns check against the release's `blockPolicySha256`.
    pub fn with_generation_profile(mut self, profile: Vec<u8>) -> Self {
        self.generation_profile = Some(profile);
        self
    }

    pub(crate) fn check_generation_profile(&self) -> Result<()> {
        let Some(profile) = self
            .generation_profile
            .as_deref()
            .filter(|bytes| self.deployment["blockPolicySha256"] == hex(&Sha256::digest(bytes)))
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
        {
            return fail_d(
                Rule::CapacityPreflight,
                "D2 ordinary gas capacity differs from the required generation capacity",
            );
        }
        Ok(())
    }

    /// Count the calls from the signed start through payment, with the release's reserve of later seals.
    fn forward_reserve(
        &self,
        a: u64,
        c: u64,
        runs: usize,
        ordinary: u64,
    ) -> Result<ForwardReserve> {
        let bounds = &self.bounds;
        let target = c.saturating_add(bounds.reserve_segments);
        if c < a || target > MAX_SEGMENT || runs > bounds.max_run_calls {
            return fail_d(Rule::CapacityPreflight, "unqualified head or Run schedule");
        }
        let advances = b1_advances(target - a, bounds.advance_batch);
        let settlements = 1 + bounds.settlement_retries;
        let calls = runs as u64 + advances + settlements + ordinary;
        if calls > bounds.max_calls {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery exceeds the release call bound",
            );
        }
        Ok(ForwardReserve {
            advances,
            settlements,
            calls,
        })
    }
}

fn recovery_ingress(
    ingress: &serde_json::Value,
    user_gas_limit: u64,
    max_encoded_tx_bytes: u64,
) -> Result<(u64, usize, usize)> {
    let width = |key| {
        ingress[key].as_u64().ok_or_else(|| {
            Nb2Error::with_detail(
                Rule::CapacityPreflight,
                "missing native circulation ingress bound",
            )
        })
    };
    let gas = width("gas")?.min(user_gas_limit);
    let signed = width("signedBytes")?
        .min(width("peerSignedBytes")?)
        .min(width("frameBytes")?)
        .min(max_encoded_tx_bytes);
    Ok((gas, signed as usize, width("calldataBytes")? as usize))
}

struct ForwardReserve {
    advances: u64,
    settlements: u64,
    calls: u64,
}

/// Count the Advances a settlement carrying up to `batch - 1` gaps still needs for `owed` sealed segments.
fn b1_advances(owed: u64, batch: usize) -> u64 {
    owed / batch as u64
}

fn replacement_bid(bid: &BigUint) -> BigUint {
    bid + bid / 10u8 + 1u8
}

/// A fee cap and a priority fee cap, in wei per gas.
type B1Bid = (BigUint, BigUint);

struct PayoutCaps {
    fee: BigUint,
    tip: BigUint,
    max_replacements: usize,
}

/// Current fees: the base fee of a certified block and the node's tip suggestion.
struct Market {
    base_fee: BigUint,
    priority: BigUint,
}

impl PayoutCaps {
    /// Bid twice the certified base fee plus the tip, or the replacement minimum, and never more than these caps.
    fn bid(&self, market: &Market, prior: &PayerBids) -> Result<B1Bid> {
        if self.max_replacements > 64 || prior.len() > self.max_replacements {
            return fail_d(
                Rule::CapacityPreflight,
                "replacement count exceeds the admitted limit",
            );
        }
        let mut tip = market.priority.clone().max(1u8.into());
        let mut fee = (BigUint::from(2u8) * &market.base_fee + &tip).min(self.fee.clone());
        for (old_fee, old_tip) in prior.values() {
            fee = fee.max(replacement_bid(old_fee));
            tip = tip.max(replacement_bid(old_tip));
        }
        self.check(&(fee.clone(), tip.clone()), market)?;
        Ok((fee, tip))
    }

    /// A bid must stay within these caps and be able to pay for the next block.
    fn check(&self, bid: &B1Bid, market: &Market) -> Result<()> {
        let (fee, tip) = bid;
        if *fee > self.fee
            || *tip > self.tip
            || *tip < market.priority
            || *fee < &market.base_fee + tip
        {
            return fail_d(
                Rule::CapacityPreflight,
                format!(
                    "Your fee caps cannot cover current fees. Per million gas, the base fee is {} \
                     and the tip is {}. Your caps are {} total and {} for the tip. \
                     Wait for fees to fall or raise the caps.",
                    fee_rate(&market.base_fee),
                    fee_rate(&market.priority),
                    fee_rate(&self.fee),
                    fee_rate(&self.tip)
                ),
            );
        }
        Ok(())
    }
}

/// Vault state, payer nonce and payer balance proven at one certified block.
struct CertifiedPayerState {
    block: CertifiedBlock,
    vault: CertifiedVault,
    live: Vec<[u8; 32]>,
    nonce: u64,
    balance: BigUint,
    code_hash: Option<Vec<u8>>,
}

struct PayoutState {
    nonce: u64,
    segment: u64,
    balance: BigUint,
    market: Market,
    /// The sealed segments from the signed start to the certified head, when they fit in an ordinary settlement.
    sealed: Option<Arc<Vec<Segment>>>,
}

/// Sealed history already proven free of a return.
#[derive(Clone)]
struct UnpaidHistory {
    segment: u64,
    head: [u8; 32],
    sealed: Option<Arc<Vec<Segment>>>,
}

struct PayoutCall<'a> {
    nonce: u64,
    to: &'a [u8; 20],
    bid: Option<B1Bid>,
    /// The last sealed segment a recovered settlement covers. The vault accepts its current segment and the one before.
    endpoint: Option<u64>,
    /// The exact calldata of an ordinary settlement. It must carry the certified history up to one of those two segments.
    ordinary: Option<&'a [u8]>,
    /// This return already has a signed packet at the nonce, so it can be replaced.
    replaceable: bool,
}

pub struct HolderAdmissionPrice {
    /// The reserve: every priced call at its gas limit and the payer's fee cap.
    pub total_fee: BigUint,
    /// The selected route at its gas limits, the certified base fee and the current tip.
    pub estimated_fee: BigUint,
    pub base_fee_per_gas: BigUint,
    /// Show these market terms alongside the priced limits before owner signing.
    pub market_fee_disclosure: String,
    pub max_fee_per_gas: BigUint,
    pub max_priority_fee_per_gas: BigUint,
    /// Maximum transactions covered by the reserve.
    pub calls: u64,
    /// Seals after the quote that the reserve still covers.
    pub reserve_segments: u64,
    pub settlement_retries: u64,
}

pub struct RestoredHolderPrice {
    pub calls: u64,
    pub total_fee: BigUint,
}

/// The wire specification and the holder terms every qualified admission binds.
pub const HOLDER_TERMS_SPECIFICATION: [(&str, &str); 2] = [
    (
        "docs/design/nb2-continuation-v1.1.md",
        "0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b",
    ),
    (
        "docs/design/nb2-continuation-v1.2-holder-terms.md",
        "c46cd260b0e9031244efa0406f4167457f8f4cb15ab4a3bdd955003c105005af",
    ),
];

fn holder_terms_binding(specification: Option<&BTreeMap<String, String>>) -> Result<bool> {
    let Some(specification) = specification else {
        return Ok(false);
    };
    if specification.len() != HOLDER_TERMS_SPECIFICATION.len()
        || HOLDER_TERMS_SPECIFICATION
            .into_iter()
            .any(|(path, hash)| specification.get(path).map(String::as_str) != Some(hash))
    {
        return fail_d(
            Rule::CapacityPreflight,
            "release does not bind the v1.2 holder terms and the base v1.1 specification",
        );
    }
    Ok(true)
}

/// A continuation receipt and, for an Advance, the certified segment exclusion witnesses.
pub struct Erc20RecoveryCheckpoint<'a> {
    pub receipt: &'a [u8],
    pub gaps: &'a [Vec<u8>],
}

/// The lineage the Runs in use were planned on: the held token, or the burned one of a later session.
fn session_lineage(record: &ReturnRecord) -> &str {
    match &record.burned {
        Some(burned) if current_session(record).is_some() => burned,
        _ => &record.source,
    }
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

fn signed_at(record: &ReturnRecord, nonce: u64) -> bool {
    let nonce = dec(nonce);
    record.sends.iter().any(|send| send.nonce == nonce)
}

/// The bridge's inputs.
const IMPORTED_TIP_PROFILE_HASH: &str =
    "0xf6429a83c08cf153557cd90d89e425ead2c5565ce933eb644ddeee5eaf63ca6d";
const ERC20_PROFILE_HASH: &str =
    "0x87c4e0e4d82985e8d4612c52e4521796938fa62ee7461cc673c985c2f9def477";
pub const TESTNET_TRUST_FRESHNESS_MS: u64 = 15 * 60 * 1000;
pub const PRODUCTION_TRUST_FRESHNESS_MS: u64 = 7 * 24 * 60 * 60 * 1000;

pub struct BridgeOptions {
    pub pins: DeploymentPins,
    pub trust: TrustInput,
    pub rpc: Arc<dyn JsonRpc>,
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
    /// The bytes to keep, with newer seals than the given ones when those no longer counted.
    pub token: Vec<u8>,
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
    issuer_admission: Option<IssuerAdmission>,
    holder_commitment: bool,
    /// Sealed history already proven free of each return. It only ever grows.
    unpaid_history: Mutex<HashMap<String, UnpaidHistory>>,
    /// Transactions whose certified failure this process has verified.
    certified_failures: Mutex<BTreeSet<[u8; 32]>>,
    show_holder_price: Option<Callback<HolderAdmissionPrice, Result<()>>>,
    backup_holder_return: Option<Callback<ReturnRecord, Result<()>>>,
    unsafe_test_trust: bool,
}

impl NativeBridgeV2 {
    fn construct(o: BridgeOptions) -> Result<Self> {
        let holder_commitment = holder_terms_binding(o.release_specification.as_ref())?;
        let cfg = decode_config(&o.pins.gamma, &build_params(o.pins.build))?;
        if let Some(policy) = &o.erc20_return_recovery {
            if policy.release().is_some() != holder_commitment {
                return fail_d(
                    Rule::CapacityPreflight,
                    "return admission differs from the release specification binding",
                );
            }
            if policy
                .release()
                .is_some_and(|release| release.bounds.erc20 != cfg.erc20.is_some())
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "holder release asset class differs from the deployment",
                );
            }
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
            issuer_admission: None,
            holder_commitment,
            unpaid_history: Mutex::new(HashMap::new()),
            certified_failures: Mutex::new(BTreeSet::new()),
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
        let mut b = Self::construct(o)?;
        if if b.cfg.erc20.is_some() {
            b.unsafe_test_trust
        } else {
            check
        } {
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
            if b.unsafe_test_trust
                && b.pins
                    .erc20
                    .as_ref()
                    .is_some_and(|pins| pins.issuer.is_none())
            {
                b.verify_erc20_activation()?;
            } else {
                b.authenticate_issuer()?;
            }
            b.journal.open_erc20_payer_journal(b.cfg.chain_id)?;
        }
        Ok(b)
    }

    fn authenticate_issuer(&mut self) -> Result<()> {
        let Some((pins, issuer)) = self
            .pins
            .erc20
            .as_ref()
            .and_then(|pins| pins.issuer.as_ref().map(|issuer| (pins, issuer)))
        else {
            return refuse(
                WalletReason::BadDeployment,
                "issuer token: import by address with a pinned receipt-rule-v2 network profile",
            );
        };
        let policy = &issuer.policy;
        let network = &policy.network;
        if pins.factory != network.factory
            || pins.factory_runtime_hash != network.factory_runtime_hash
            || pins.vault_initcode_hash != network.vault_initcode_hash
            || pins.recovery_initcode_hash != network.recovery_initcode_hash
        {
            return refuse(
                WalletReason::BadDeployment,
                "issuer token: wallet factory pins differ from the trusted network",
            );
        }
        let token = self.erc20_token().expect("an ERC20 deployment");
        let hints = IssuerLocators {
            creation_tx: issuer.creation_tx,
            activation_tx: Some(pins.activation_tx),
        };
        let identity =
            self.retrying_trust(|trust| discover_issuer(&self.evm, trust, network, token, &hints))?;
        let derived = derive_issuer_admission(&identity, policy)?;
        if identity.gamma != self.pins.gamma
            || identity.vault_runtime != self.pins.vault_runtime_code_hash
            || identity.activation_block != self.pins.deployment_block
            || self.pins.seal_spacing_blocks != Some(policy.seal_spacing_blocks)
            || Some(self.pins.user_gas_limit) != policy.ingress["gas"].as_u64()
            || Some(self.pins.max_encoded_tx_bytes) != policy.ingress["signedBytes"].as_u64()
            || self.pins.return_reserve_segments != derived.reserve_segments
            || self.pins.state_read_only
        {
            return refuse(
                WalletReason::BadDeployment,
                "issuer token: wallet deployment differs from the certified template",
            );
        }
        if let Some(return_policy) = self.erc20_return_recovery.take() {
            if return_policy.release().map(|release| release.binding) != Some(derived.binding)
                || return_policy.limits.chain_id != network.chain_id
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "issuer token: wallet admission differs from the certified template",
                );
            }
            self.erc20_return_recovery = Some(derived.return_policy(return_policy.limits));
        }
        self.issuer_admission = Some(derived);
        Ok(())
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
        let query = ReceiptQuery::exact(
            &pins.activation_tx,
            &pins.factory,
            &topics,
            Some(&data),
            ReceiptWitness::Mint,
        );
        let log = self.retrying_trust(|t| {
            let activation = self.evm.current_receipt_proof(&self.cfg, t, &query)?;
            super::deposit::verify_receipt_log_at(&self.cfg, t, &activation.proof, &pins.factory)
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

    /// Keep what a decision proved about the block history, if the wallet still holds the same history.
    fn adopt_proven(&self, used: &TrustInput) {
        let mut held = self.trust.write().expect("trust");
        if *held == *used {
            held.adopt_block_history(used);
        }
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
        let mut current = self.trust.write().expect("trust");
        let mut offered = offered;
        offered.adopt_block_history(&current);
        *current = offered;
        Ok(())
    }

    fn retrying_trust<T>(&self, f: impl Fn(&mut TrustInput) -> Result<T>) -> Result<T> {
        self.sync_trust(None)?;
        let mut refreshed = false;
        let mut missing = None;
        let mut proven = BTreeSet::new();
        loop {
            let mut held = {
                let sync = self.trust_sync.lock().expect("trust sync");
                if self.trust_stale(*sync) {
                    return refuse(
                        WalletReason::TrustSyncRequired,
                        "the UTB freshness window elapsed before verification",
                    );
                }
                self.trust()
            };
            let result = match missing.take() {
                Some(epoch) => {
                    proven.insert((epoch, held.tip_epoch()));
                    self.evm
                        .prove_history_record(&self.cfg, &mut held, epoch)
                        .and_then(|()| f(&mut held))
                }
                None => f(&mut held),
            };
            self.adopt_proven(&held);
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
            let needed = result
                .as_ref()
                .err()
                .and_then(|e| e.rule().and_then(Nb2Error::history_needed));
            // A record of an epoch the wallet doesn't know can't be proven. Unless the history is behind, the refusal is final.
            let unknown = needed.is_some_and(|epoch| epoch > held.tip_epoch());
            if let Some(epoch) =
                needed.filter(|&e| !unknown && !proven.contains(&(e, held.tip_epoch())))
            {
                missing = Some(epoch);
                continue;
            }
            if !refreshed
                && self.refresh_trust.is_some()
                && (unknown
                    || result
                        .as_ref()
                        .is_err_and(|e| e.rule().is_some_and(|rule| rule.retryable())))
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
        if self.cfg.erc20.is_some() && !self.unsafe_test_trust {
            if min_credit != Some(amount) {
                return refuse(
                    WalletReason::BadInput,
                    "issuer token deposits require exact credit",
                );
            }
            if amount > &self.cfg.qmax {
                return refuse(
                    WalletReason::BadInput,
                    "issuer token deposit exceeds the vault liability cap",
                );
            }
        }
        self.check_issuer_planner()?;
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
            self.check_issuer_planner()?;
            let data = self.deposit_data(&rec)?;
            let value = if let Some(erc20) = &self.cfg.erc20 {
                let requested = rec.requested.as_ref().unwrap_or(&rec.amount);
                if !self.unsafe_test_trust && (rec.min_credit.as_ref() != Some(requested) || undec(requested)? > self.cfg.qmax) {
                    return refuse(WalletReason::BadInput, "issuer token deposit requires exact credit within the vault liability cap");
                }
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
        let query = ReceiptQuery::exact(
            tx,
            &self.cfg.vault,
            &topics,
            None,
            ReceiptWitness::mint(
                self.cfg.erc20.is_some()
                    || hex(&self.cfg.semantic_profile_hash) == IMPORTED_TIP_PROFILE_HASH,
            ),
        );
        self.retrying_trust(|trust| {
            let held = self.evm.receipt_proof_mode(&query, None)?.proof;
            // The reason always holds the block's certificate, however old, so every device builds the same mint from the seed. A
            // witness that gives an old certificate its authority goes beside it.
            let proof = self.evm.current_receipt(&self.cfg, trust, held)?;
            let witness = proof.witness.clone();
            let receipt_proof = encode_deposit_proof(&proof);
            let reason = encode_receipt_backing(&ReceiptBacking {
                d: self.domain,
                n,
                r: self.secret_of(i),
                proof,
            });
            // Enforce the offline verifier's framing before persisting a mint reason.
            let mut j = Self::decode_deposit_reason(&reason)?;
            j.proof.witness = witness;
            let ev = verify_deposit_evidence(&self.cfg, &self.domain, trust, &j)?;
            if ev.v != *amount || ev.first_owner != first_owner {
                return refuse(
                    WalletReason::ProviderFault,
                    "the certified deposit is not the planned one",
                );
            }
            Ok((receipt_proof, reason))
        })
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
        let proof = certify_checked(&*self.aggregator, &req.cd)?;
        let held = self.verify_token(&token_of_mint(&req.tx, &proof, None))?;
        if held.amount != *amount {
            return refuse(WalletReason::ProviderFault, "the minted amount differs");
        }
        Ok(held.token)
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
                return Ok(self.verify_token(&token)?.token);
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
            Ok(self.verify_token(&token)?.token)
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
                return Ok(self.verify_token(&unhex(t)?)?.token);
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
            Ok(self.verify_token(&token)?.token)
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

    fn circulation_admission(&self) -> Result<Option<CirculationAdmission<'_>>> {
        if let Some(admission) = &self.issuer_admission {
            self.check_issuer_planner()?;
            return Ok(Some(admission.circulation(self.run_batch_policy())));
        }
        let Some(policy) = self
            .erc20_return_recovery
            .as_ref()
            .filter(|_| self.cfg.erc20.is_none())
        else {
            return Ok(None);
        };
        let Some(release) = policy.release() else {
            return Ok(None);
        };
        let binding = &release.deployment;
        if release.bounds.erc20
            || binding["gammaSha256"] != hex(&Sha256::digest(&self.pins.gamma))
            || binding["recoveryPins"] != hex(&policy.deployment.pins)
            || binding["recoveryRuntime"] != hex(&policy.deployment.runtime_hash)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "native circulation calibration differs from the deployment",
            );
        }
        check_recovery_calibration(
            &self.cfg,
            &policy.deployment,
            &*policy.calibration,
            self.cfg.chain_id,
        )?;
        let (gas, signed_bytes, calldata_bytes) = recovery_ingress(
            &binding["ingress"],
            self.pins.user_gas_limit,
            self.pins.max_encoded_tx_bytes,
        )?;
        let max_bid = (BigUint::from(1u8) << 256usize) - BigUint::from(1u8);
        Ok(Some(CirculationAdmission {
            calibration: &*policy.calibration,
            limits: RecoveryLimits {
                gas,
                signed_bytes,
                calldata_bytes,
                chain_id: self.cfg.chain_id,
                max_nonce: u64::MAX,
                max_fee_per_gas: max_bid.clone(),
                max_priority_fee_per_gas: max_bid,
                max_transaction_fee: None,
                balance: BigUint::default(),
                fee_budget: BigUint::default(),
            },
            max_runs: release.circulation_run_capacity(),
            batches: RunBatchPolicy::Native,
        }))
    }

    fn check_circulation(&self, token: &[u8], next: Option<IssuerOperation>) -> Result<()> {
        if let Some(admission) = self.circulation_admission()? {
            admission.check_circulation(token, next)?;
        }
        Ok(())
    }

    /// Return the measured issuer capacity, or a capacity error for an already over-limit holding.
    pub fn issuer_return_headroom(&self, token: &[u8]) -> Result<Option<IssuerReturnHeadroom>> {
        if self.cfg.erc20.is_none() {
            return Ok(None);
        }
        self.circulation_headroom(token)
    }

    /// Return the calibrated operation and packet capacity for a native or issuer holding.
    pub fn circulation_headroom(&self, token: &[u8]) -> Result<Option<IssuerReturnHeadroom>> {
        let Some(admission) = self.circulation_admission()? else {
            return Ok(None);
        };
        admission.circulation_headroom(token).map(Some)
    }

    /// Verify a held token fully offline (receipt origin, lineage, every certificate): its ID, amount, owner and spendable state.
    pub fn verify_token(&self, token: &[u8]) -> Result<HeldToken> {
        self.retrying_trust(|trust| {
            let current = self.with_current_seals(token, trust, None)?;
            self.held_token(trust, current).map(|(held, _)| held)
        })
    }

    fn held_token(&self, trust: &TrustInput, token: Vec<u8>) -> Result<(HeldToken, Token)> {
        let part = decode_token(&token)?;
        let held = verify_held(&self.cfg, &self.domain, trust, &part)?;
        let held = HeldToken {
            token,
            token_id: held.token_id,
            amount: held.amount,
            owner: (held.owner.ty == PRED_SIGNATURE).then_some(held.owner.params),
            state: held.state,
        };
        Ok((held, part))
    }

    /// The lineage with every seal older than `oldest` replaced, by default those that no longer count. The same bytes when there
    /// are none. The caller verifies the result.
    fn with_current_seals(
        &self,
        token: &[u8],
        trust: &mut TrustInput,
        oldest: Option<u64>,
    ) -> Result<Vec<u8>> {
        let oldest = oldest.unwrap_or_else(|| trust.tip_epoch().saturating_sub(1));
        // malformed bytes stay as they are: their verification names the defect
        let Ok(part) = decode_token(token) else {
            return Ok(token.to_vec());
        };
        if seal_epochs(&part).is_err() {
            return Ok(token.to_vec());
        }
        let renewed =
            replace_old_seals(&*self.aggregator, trust, &part, oldest, |trust, deposit| {
                let number = super::header::decode_header(&deposit.header)?.number_u64();
                let hash = he(&[&deposit.header]);
                match self.evm.history_witness(&self.cfg, trust, number, &hash) {
                    Err(e)
                        if e.rule().is_some_and(|r| r.rule == Rule::EvidencePruned)
                            && trust.is_fresh(seal_epoch(&deposit.uc)?) =>
                    {
                        Ok(None)
                    }
                    witness => witness.map(Some),
                }
            })?;
        Ok(renewed.unwrap_or_else(|| token.to_vec()))
    }

    /// Verify incoming lineage and bind its receipt to the paired RPC's canonical child.
    pub fn verify_received_token(&self, token: &[u8]) -> Result<HeldToken> {
        self.verify_received_token_with_options(token, false)
    }

    /// An explicit opt-in permits a verified holding outside the issuer's recovery class.
    pub fn verify_received_token_with_options(
        &self,
        token: &[u8],
        allow_unreturnable: bool,
    ) -> Result<HeldToken> {
        if !allow_unreturnable {
            self.check_circulation(token, None)?;
        }
        if self.cfg.erc20.is_none()
            && hex(&self.cfg.semantic_profile_hash) != IMPORTED_TIP_PROFILE_HASH
        {
            return self.verify_token(token);
        }
        self.retrying_trust(|trust| {
            let current = self.with_current_seals(token, trust, None)?;
            let (held, part) = self.held_token(trust, current)?;
            let deposit = deposit_of(&part)?;
            if deposit.witness.is_none() {
                self.evm.check_mint_receipt(&deposit)?;
            }
            Ok(held)
        })
    }

    /// Verify and durably accept an incoming payment for this owner. A second
    /// acceptance of the same state is refused, including after local spending.
    /// A valid aggregator proof of a spend also prevents acceptance. In its
    /// absence, only ownership is authenticated and remote spend status is unknown.
    /// Use the same durable journal when reopening this wallet.
    pub fn accept_received_token(
        &self,
        token: &[u8],
        owner: &[u8],
        allow_unreturnable: bool,
    ) -> Result<HeldToken> {
        let held = self.verify_received_token_with_options(token, allow_unreturnable)?;
        if held.owner.as_deref() != Some(owner) {
            return Err(Error::Other(
                "the verified token belongs to another owner".into(),
            ));
        }
        let sid = super::token::state_id(&signature_predicate(owner), &held.state);
        if self
            .aggregator
            .lookup_certified_spend(&sid)
            .is_some_and(|proof| {
                self.retrying_trust(|trust| {
                    super::verify::verify_certified_spend(&self.cfg, trust, &sid, &proof)
                })
                .is_ok()
            })
        {
            return Err(Error::Other(
                "certified evidence shows this payment state was already spent".into(),
            ));
        }
        let key = format!(
            "{}received/{}/{}",
            self.journal.prefix,
            hex(&held.token_id),
            hex(&held.state)
        );
        if !self.journal.store.put_if(&key, None, &hex(&held.token))? {
            return Err(Error::Other(
                "this payment state is already recorded".into(),
            ));
        }
        Ok(held)
    }

    /// An ordinary transfer to `to_key`; the result is verified before it is returned.
    pub fn transfer(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        to_key: &[u8],
    ) -> Result<Vec<u8>> {
        self.transfer_with_options(token, owner, to_key, false)
    }

    pub fn transfer_with_options(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        to_key: &[u8],
        allow_unreturnable: bool,
    ) -> Result<Vec<u8>> {
        let token = &self.verify_token(token)?.token[..];
        if !allow_unreturnable {
            self.check_circulation(token, Some(IssuerOperation::Transfer))?;
        }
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
        Ok(self.verify_token(&out)?.token)
    }

    /// The default split ID: H_U(C(b("UNICITY_NB2_WALLET_SPLIT"), b(lineage ID of the source))).
    pub fn default_split_id(token: &[u8]) -> Result<[u8; 32]> {
        Ok(hu(&[&c_arr(&[
            &c_bytes(b"UNICITY_NB2_WALLET_SPLIT"),
            &c_bytes(&lineage_id(&decode_token(token)?)),
        ])]))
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
        self.split_with_options(token, owner, outputs, split_id, false)
    }

    pub fn split_with_options(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        outputs: &[(Vec<u8>, BigUint)],
        split_id: Option<[u8; 32]>,
        allow_unreturnable: bool,
    ) -> Result<Vec<Vec<u8>>> {
        let id = split_id.map_or_else(|| Self::default_split_id(token), Ok)?;
        self.locked(&format!("split/{}", hex(&id)), || {
            self.split_inner(token, owner, outputs, &id, allow_unreturnable)
        })
    }

    fn split_inner(
        &self,
        token: &[u8],
        owner: &dyn OwnerSigner,
        outputs: &[(Vec<u8>, BigUint)],
        id: &[u8; 32],
        allow_unreturnable: bool,
    ) -> Result<Vec<Vec<u8>>> {
        let mut rec = match self.journal.split_for_update(&hex(id))? {
            Some(r) => r,
            None => {
                let held = self.verify_token(token)?;
                if !allow_unreturnable {
                    self.check_circulation(token, Some(IssuerOperation::Split))?;
                }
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
            let (burned, split) = self.retrying_trust(|trust| {
                let current = self.with_current_seals(&burned, trust, None)?;
                let split = verify_split(&self.cfg, &self.domain, trust, &decode_token(&current)?)?;
                Ok((current, split))
            })?;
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
            rec.outputs[k].token = Some(hex(&v.token));
            self.journal.put_split(&rec)?;
        }
        rec.status = "minted".into();
        self.journal.put_split(&rec)?;
        rec.outputs
            .iter()
            .map(|o| {
                let token = unhex(o.token.as_deref().unwrap_or(""))?;
                Ok(self.verify_token(&token)?.token)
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
        let sealed = topic::segment_sealed();
        let query = ReceiptQuery::first(
            &log.transaction_hash,
            &self.cfg.vault,
            &sealed,
            ReceiptWitness::Default,
        );
        self.retrying_trust(|trust| {
            let encoded = self
                .evm
                .current_receipt_proof(&self.cfg, trust, &query)?
                .encoded;
            let receipt = verify_seal_receipt(&self.cfg, &self.domain, trust, &encoded)?;
            Ok(Some((receipt, encoded)))
        })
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
        let return_id = lineage_id(&decode_token(token)?);
        self.locked(&format!("return/{}", hex(&return_id)), || {
            // the proofs the burn will carry
            let held = self.verify_token(token)?;
            let token = &held.token[..];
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
            let (c_obs, ordinary, _) = self.admit_return(&mut record, token, &held.amount, &recipient, a, payer)?;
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
    ) -> Result<(u64, Option<PreflightResult>, Option<HolderAdmissionPrice>)> {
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
        let release = self
            .erc20_return_recovery
            .as_ref()
            .and_then(Erc20ReturnRecovery::release);
        let (offered, price) = if let Some(release) = release {
            let payer = payer
                .try_into()
                .map_err(|_| Error::Other("invalid payer address".into()))?;
            let (offered, price) = self.quote_holder_return(
                record,
                source,
                a,
                &mut observed,
                payer,
                ordinary,
                release,
            )?;
            (offered, Some(price))
        } else {
            let offered =
                self.quote_erc20_continuation(record, source, a, observed, payer, ordinary)?;
            (offered, None)
        };
        Ok((observed, ordinary.filter(|_| offered), price))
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

    fn check_issuer_planner(&self) -> Result<()> {
        if self
            .pins
            .erc20
            .as_ref()
            .and_then(|pins| pins.issuer.as_ref())
            .is_some_and(|issuer| {
                ![
                    ISSUER_PLANNER,
                    PREVIOUS_ISSUER_PLANNER,
                    LEGACY_ISSUER_PLANNER,
                ]
                .contains(&issuer.policy.planner.as_str())
            })
        {
            return fail_d(
                Rule::CapacityPreflight,
                "issuer measurements do not match this wallet planner",
            );
        }
        Ok(())
    }

    fn run_batch_policy(&self) -> RunBatchPolicy {
        match self.pins.erc20.as_ref() {
            Some(pins)
                if pins.issuer.as_ref().is_some_and(|issuer| {
                    [ISSUER_PLANNER, PREVIOUS_ISSUER_PLANNER]
                        .contains(&issuer.policy.planner.as_str())
                }) =>
            {
                RunBatchPolicy::IssuerMeasured
            }
            Some(_) => RunBatchPolicy::IssuerSingle,
            None => RunBatchPolicy::Native,
        }
    }

    /// Price a qualified return from one certified block: the whole recovered route and the offered ordinary settlements at
    /// the payer's cap, with the release's reserve of later seals and settlement retries.
    #[allow(clippy::too_many_arguments)]
    fn quote_holder_return(
        &self,
        record: &mut ReturnRecord,
        source: &[u8],
        a: u64,
        observed: &mut u64,
        payer: &[u8; 20],
        ordinary: Option<PreflightResult>,
        release: &HolderReleaseAdmission,
    ) -> Result<(bool, HolderAdmissionPrice)> {
        self.check_issuer_planner()?;
        let policy = self.holder_policy()?;
        let bounds = &release.bounds;
        self.check_holder_release_deployment(release, &policy.deployment)?;
        self.verify_erc20_recovery_release(policy)?;
        let token = decode_token(source)?;
        let operations = check_qualified_lineage(&token, bounds.erc20)?;
        let state = self.certified_payer_state(payer)?;
        if !bounds.erc20 {
            // Once an account has sent a transaction it can never hold contract code.
            let recipient = unhex_n::<20>(&record.recipient)?;
            let other;
            let (nonce, code_hash) = if recipient == *payer {
                (state.nonce, &state.code_hash)
            } else {
                other = self.evm.account_at(&state.block, &recipient)?;
                (other.nonce, &other.code_hash)
            };
            if nonce == 0 || code_hash.as_deref() != Some(&he(&[])[..]) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the recipient is outside the qualified native class: it must be an account without code that has already sent a transaction",
                );
            }
        }
        let segment = state.vault.segment;
        if segment < a
            || (a == 0 && segment != 0)
            || (a == segment && hex(&state.vault.head) != record.start_head)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "signed start differs from the certified vault head",
            );
        }
        *observed = segment;
        let other = self.check_holder_payer(record, payer, state.nonce)?;
        let market = self.market(&state.block)?;
        let mut limits = policy.limits.clone();
        limits.signed_bytes = limits
            .signed_bytes
            .min(self.pins.max_encoded_tx_bytes as usize);
        limits.gas = limits.gas.min(self.pins.user_gas_limit);
        limits.balance = limits
            .balance
            .min(self.erc20_free_balance(payer, &other)?)
            .min(state.balance.clone());
        let caps = PayoutCaps {
            fee: limits.max_fee_per_gas.clone(),
            tip: limits.max_priority_fee_per_gas.clone(),
            max_replacements: bounds.max_replacements_per_nonce,
        };
        let (_, tip) = caps.bid(&market, &PayerBids::new())?;
        let route = quote_qualified_recovery(
            source,
            &token,
            self.cfg.k,
            bounds.advance_batch,
            &*policy.calibration,
            &limits,
            self.run_batch_policy(),
        )?;
        if route.run.len() > bounds.max_run_calls {
            return fail_d(
                Rule::CapacityPreflight,
                "the Run schedule exceeds the release limit",
            );
        }
        let run_cuts: Vec<_> = route.run.iter().map(|call| call.shape.operations).collect();
        if run_cuts.iter().sum::<usize>() != operations {
            return fail_d(Rule::CapacityPreflight, "incomplete lineage schedule");
        }
        let attempts = bounds.ordinary_attempts.min(policy.ordinary_attempts);
        let ordinary = ordinary
            .filter(|_| attempts > 0)
            .and_then(|preflight| {
                let proofs = preflight.need.max(segment - a + bounds.reserve_segments);
                if proofs > 1024 {
                    return None;
                }
                let return_data = encode_return_data(&ReturnData {
                    d: self.domain,
                    asset: self.cfg.asset,
                    recipient: unhex_n(&record.recipient).ok()?,
                    amount: undec(&record.amount).ok()?,
                    min_index: a,
                });
                let evidence = evidence_of(source).len() + burn_pair_bound(return_data.len());
                let gas = self.gas.redeem_gas_limit(&RedeemShape {
                    evidence_bytes: evidence,
                    lineage: &lineage_of(&token),
                    pending_transactions: 1,
                    proofs,
                    k: self.cfg.k,
                })?;
                let history = 32 + proofs as usize * super::segment::gap_proof_len(self.cfg.k);
                Some((
                    gas.max(preflight.gas),
                    redeem_calldata_length(evidence, history),
                ))
            })
            .and_then(|(gas, bytes)| {
                quote_b1_call(bytes, gas, &limits).map(|(_, fee)| (gas, bytes, fee))
            });
        let attempts = if ordinary.is_some() { attempts } else { 0 };
        let reserve = release.forward_reserve(a, segment, run_cuts.len(), attempts)?;
        let mut total_fee = route.run.iter().map(|call| &call.fee).sum::<BigUint>()
            + &route.advance.fee * reserve.advances
            + &route.settle.fee * reserve.settlements;
        if let Some((_, _, fee)) = &ordinary {
            total_fee += fee * attempts;
        }
        if total_fee > limits.fee_budget || total_fee > limits.balance {
            return fail_d(
                Rule::CapacityPreflight,
                format!(
                    "this return reserves {}. Fund the payer or approve a larger fee budget",
                    format_uct_fee(&total_fee)
                ),
            );
        }
        self.check_erc20_nonce(payer, u128::from(reserve.calls), limits.max_nonce, &other)?;
        let mut plan = json!({
            "generation": hex(&super::recovery::recovery_generation(&policy.deployment.salt, &self.domain)),
            "calls": dec(reserve.calls),
            "totalFee": dec(&total_fee),
            "runCuts": run_cuts,
            "advanceGaps": bounds.advance_batch,
            "observed": dec(segment),
            "admission": {
                "schema": B1_ADMISSION_SCHEMA, "binding": hex(&release.binding),
                "receiptBytes": super::recovery_cost::B1_RECEIPT_BYTES,
                "maxReplacementsPerNonce": bounds.max_replacements_per_nonce,
                "block": dec(state.block.header.number_u64()), "blockHash": hex(&state.block.hash),
                "startingNonce": dec(state.nonce),
            },
            "envelope": { "gas": dec(limits.gas), "signedBytes": limits.signed_bytes, "calldataBytes": limits.calldata_bytes,
                "maxNonce": dec(limits.max_nonce), "maxFeePerGas": dec(&limits.max_fee_per_gas),
                "maxPriorityFeePerGas": dec(&limits.max_priority_fee_per_gas) },
        });
        if let Some((gas, bytes, _)) = &ordinary {
            plan["ordinary"] = json!({
                "gas": dec(gas), "calldataBytes": bytes,
                "maxFeePerGas": dec(&limits.max_fee_per_gas), "attemptsBeforeFallback": dec(attempts),
            });
        }
        record.extra.insert("recovery".into(), plan);
        // The reserve covers future seals and retries. The estimate uses the selected route at this head.
        let (calls, gas) = if let Some((gas, _, _)) = &ordinary {
            (1, BigUint::from(*gas))
        } else {
            let advances = b1_advances(segment - a, bounds.advance_batch);
            let runs = route
                .run
                .iter()
                .map(|call| BigUint::from(call.gas))
                .sum::<BigUint>();
            (
                route.run.len() as u64 + advances + 1,
                runs + BigUint::from(route.advance.gas) * advances + route.settle.gas,
            )
        };
        let estimated_fee = &gas * (&market.base_fee + tip);
        let price = HolderAdmissionPrice {
            market_fee_disclosure: return_fee_text(
                calls,
                &gas,
                &estimated_fee,
                &total_fee,
                reserve.calls,
                &limits.max_fee_per_gas,
            ),
            estimated_fee,
            base_fee_per_gas: market.base_fee,
            max_fee_per_gas: limits.max_fee_per_gas,
            max_priority_fee_per_gas: limits.max_priority_fee_per_gas,
            calls: reserve.calls,
            reserve_segments: bounds.reserve_segments,
            settlement_retries: bounds.settlement_retries,
            total_fee,
        };
        Ok((ordinary.is_some(), price))
    }

    fn quote_erc20_continuation(
        &self,
        record: &mut ReturnRecord,
        source: &[u8],
        a: u64,
        observed: u64,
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
        let ReturnAdmission::Timed {
            backlog,
            signing_bounds,
            ordinary_inclusion_ms,
        } = &quote.admission
        else {
            return fail_d(Rule::CapacityPreflight, "missing timed admission bounds");
        };
        self.verify_return_recovery_deployment(&quote.deployment)?;
        self.check_erc20_bid(&quote.limits)?;
        let other = self.check_admission_payer(record, payer)?;
        let mut limits = quote.limits.clone();
        limits.signed_bytes = limits
            .signed_bytes
            .min(self.pins.max_encoded_tx_bytes as usize);
        limits.gas = limits.gas.min(self.pins.user_gas_limit);
        limits.balance = limits.balance.min(self.erc20_free_balance(payer, &other)?);
        let ordinary = ordinary
            .filter(|_| quote.ordinary_attempts > 0)
            .map(|pf| {
                let return_data = encode_return_data(&ReturnData {
                    d: self.domain,
                    asset: self.cfg.asset,
                    recipient: unhex_n(&record.recipient)?,
                    amount: undec(&record.amount)?,
                    min_index: a,
                });
                let history = if pf.need == 0 {
                    0
                } else {
                    32 + pf.need as usize * super::segment::gap_proof_len(self.cfg.k)
                };
                Ok::<_, Error>(Erc20OrdinaryBound {
                    gas: pf.gas,
                    calldata_bytes: redeem_calldata_length(
                        evidence_of(source).len() + burn_pair_bound(return_data.len()),
                        history,
                    ),
                    attempts_before_fallback: quote.ordinary_attempts,
                    inclusion_ms: *ordinary_inclusion_ms,
                })
            })
            .transpose()?
            .filter(|call| quote_erc20_call(call.calldata_bytes, call.gas, &limits).is_some());
        let backlog = RecoveryBacklog {
            signed_start: a,
            observed,
            progress_window_ms: signing_bounds.progress_window_ms,
            ..backlog.clone()
        };
        let seal = record.seal_receipt.as_deref().map(unhex).transpose()?;
        let admission = self.retrying_trust(|trust| {
            // Neither the token nor the anchor of an earlier plan has to carry seals that still count.
            let source = &self.with_current_seals(source, trust, None)?[..];
            let seal = seal
                .as_deref()
                .map(|raw| {
                    self.evm
                        .current_receipt(&self.cfg, trust, decode_deposit_proof(raw)?)
                        .map(|proof| encode_deposit_proof(&proof))
                })
                .transpose()?;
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
                Some(signing_bounds),
                ordinary.as_ref(),
            )
        })?;
        let calls = admission.run.len() as u128
            + u128::from(admission.advance_calls)
            + 1
            + u128::from(admission.prior_attempts);
        self.check_erc20_nonce(payer, calls, limits.max_nonce, &other)?;
        let mut schedule = serde_json::json!({
            "generation": hex(&super::recovery::recovery_generation(&quote.deployment.salt, &self.domain)),
            "calls": dec(calls),
            "totalFee": dec(&admission.total_fee),
            "runCuts": admission.run.iter().map(|call| call.shape.operations).collect::<Vec<_>>(),
            "advanceGaps": admission.settlement_max_gaps + 1,
            "observed": dec(observed),
            "progressEnd": dec(observed + backlog.during_progress),
            "envelope": { "gas": dec(limits.gas), "signedBytes": limits.signed_bytes, "calldataBytes": limits.calldata_bytes,
                "maxNonce": dec(limits.max_nonce), "maxFeePerGas": dec(&limits.max_fee_per_gas),
                "maxPriorityFeePerGas": dec(&limits.max_priority_fee_per_gas) },
            "receiptP99Ms": dec(backlog.receipt_p99_ms),
            "finalInclusionMs": dec(backlog.final_inclusion_ms),
            "qualifiedForMs": dec(backlog.qualified_for_ms),
        });
        let offered = ordinary.is_some();
        if let Some(ordinary) = ordinary {
            schedule["ordinary"] = serde_json::json!({
                "gas": dec(ordinary.gas), "calldataBytes": ordinary.calldata_bytes,
                "maxFeePerGas": dec(&limits.max_fee_per_gas), "attemptsBeforeFallback": dec(ordinary.attempts_before_fallback),
            });
        }
        record.extra.insert("recovery".into(), schedule);
        Ok(offered)
    }

    fn holder_policy(&self) -> Result<&Erc20ReturnRecovery> {
        self.erc20_return_recovery
            .as_ref()
            .filter(|policy| policy.release().is_some())
            .ok_or_else(|| {
                Nb2Error::with_detail(
                    Rule::CapacityPreflight,
                    "missing qualified holder release bounds",
                )
                .into()
            })
    }

    fn holder_release(&self) -> Result<&HolderReleaseAdmission> {
        Ok(self.holder_policy()?.release().expect("a qualified policy"))
    }

    /// Authenticate this RPC's newest certified block from the trust pin. A block behind the highest one this journal has
    /// verified is a replay or a lagging node, so the caller waits.
    fn certified_head(&self) -> Result<CertifiedBlock> {
        let block =
            self.retrying_trust(|trust| self.evm.certified_execution_head(&self.cfg, trust))?;
        self.retain_certified_head(&block)?;
        Ok(block)
    }

    /// Durably raise the highest verified head to `block`, which must match or extend it. The chain has one finalized execution
    /// history, so any higher certified block descends from the saved one. The parent links are only checked over a short distance.
    fn retain_certified_head(&self, block: &CertifiedBlock) -> Result<()> {
        let height = block.header.number_u64();
        loop {
            let saved = self.journal.certified_head()?;
            if let Some((_, number, saved_hash)) = &saved {
                let Some(ahead) = height.checked_sub(*number) else {
                    return refuse(
                        WalletReason::EvidenceMissing,
                        format!("certified execution head is behind the highest verified block {number}. Wait for this RPC to catch up or use another"),
                    );
                };
                if ahead <= CERTIFIED_HEAD_WALK {
                    let mut hash = block.hash.to_vec();
                    let mut parent = block.header.parent_hash.clone();
                    for at in (*number..height).rev() {
                        hash = parent;
                        if at == *number {
                            break;
                        }
                        let (header, _) = self.evm.header_by_hash(&hash)?;
                        if header.number_u64() != at {
                            return refuse(
                                WalletReason::ProviderFault,
                                "certified execution ancestry is inconsistent",
                            );
                        }
                        parent = header.parent_hash;
                    }
                    if hash != saved_hash {
                        return refuse(
                            WalletReason::ProviderFault,
                            "conflicting certified execution heads: the new head does not extend the highest verified block",
                        );
                    }
                }
                if ahead == 0 {
                    return Ok(());
                }
            }
            if self.journal.put_certified_head(
                saved.as_ref().map(|(raw, _, _)| raw.as_str()),
                height,
                &block.hash,
            )? {
                return Ok(());
            }
        }
    }

    /// Vault state, payer nonce and payer balance at one certified block. Nodes keep recent proofs only, so every proof is read
    /// before the slower sealed history.
    fn certified_payer_state(&self, payer: &[u8; 20]) -> Result<CertifiedPayerState> {
        let block = self.certified_head()?;
        let vault = self.evm.vault_at(
            &self.cfg,
            &block,
            &self.pins.vault_runtime_code_hash,
            self.pins.seal_spacing_blocks.unwrap_or(0),
        )?;
        let live = self.evm.vault_ids_at(&self.cfg, &block, &vault)?;
        let account = self.evm.account_at(&block, payer)?;
        Ok(CertifiedPayerState {
            block,
            vault,
            live,
            nonce: account.nonce,
            balance: account.balance,
            code_hash: account.code_hash,
        })
    }

    fn market(&self, block: &CertifiedBlock) -> Result<Market> {
        Ok(Market {
            base_fee: block.header.base_fee_per_gas.clone(),
            priority: self.evm.fees()?.1,
        })
    }

    /// Prove that the return is unpaid at the block `state` was read from: every sealed segment from its signed start folds to
    /// the proven vault head without its identifier, and so do the live slots. Missing logs mean wait. Returns the sealed
    /// segments when an ordinary settlement could carry them.
    fn prove_unpaid(
        &self,
        record: &ReturnRecord,
        state: &CertifiedPayerState,
    ) -> Result<Option<Arc<Vec<Segment>>>> {
        let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
        let paid = |place: String| {
            refuse(
                WalletReason::AlreadyPaid,
                format!(
                    "the return is already paid in {place} at certified block {}. Reconcile its Paid receipt",
                    state.block.header.number_u64()
                ),
            )
        };
        let target = state.vault.segment;
        let cached = self
            .unpaid_history
            .lock()
            .expect("unpaid history")
            .get(&record.return_id)
            .filter(|known| known.segment <= target)
            .cloned();
        let a = undec64(&record.a)?;
        let UnpaidHistory {
            segment: start,
            mut head,
            sealed,
        } = match cached {
            Some(known) => known,
            None => UnpaidHistory {
                segment: a,
                head: unhex_n(&record.start_head)?,
                sealed: Some(Default::default()),
            },
        };
        if start > target {
            return refuse(
                WalletReason::EvidenceMissing,
                "the certified vault state precedes the signed start",
            );
        }
        let logs = if start == target {
            Vec::new()
        } else {
            self.evm
                .segment_logs(&self.cfg.vault, undec64(&record.from_block)?, start, target)?
        };
        let mut segment = start;
        let mut added = Vec::with_capacity(logs.len());
        for log in logs {
            if topic_index(&log.topics[1]) != segment {
                return refuse(
                    WalletReason::EvidenceMissing,
                    format!("the RPC omitted the seal of segment {segment}"),
                );
            }
            let seal = check_segment_log(&self.domain, self.cfg.k, segment, &head, &log.data)?;
            head = seal.after;
            added.push(seal);
            segment += 1;
        }
        if segment != target {
            return refuse(
                WalletReason::EvidenceMissing,
                format!("the RPC returned seals up to segment {segment} of {target}"),
            );
        }
        if head != state.vault.head {
            return refuse(
                WalletReason::ProviderFault,
                "sealed vault history does not fold to the certified head",
            );
        }
        // Only logs that fold to the certified head can say that the return is paid.
        if let Some(seal) = added.iter().find(|seal| seal.z.contains(&eta)) {
            return paid(format!("sealed segment {}", seal.index));
        }
        let sealed = match sealed.filter(|_| target - a <= ORDINARY_GAPS) {
            Some(known) if added.is_empty() => Some(known),
            Some(known) => Some(Arc::new([&known[..], &added[..]].concat())),
            None => None,
        };
        self.unpaid_history.lock().expect("unpaid history").insert(
            record.return_id.clone(),
            UnpaidHistory {
                segment: target,
                head,
                sealed: sealed.clone(),
            },
        );
        if state.live.contains(&eta) {
            return paid("the open segment".into());
        }
        Ok(sealed)
    }

    /// The vault accepts a history up to its current segment or the one before. A seal may follow the certified block.
    fn check_ordinary_history(
        &self,
        record: &ReturnRecord,
        segment: u64,
        sealed: Option<&[Segment]>,
        calldata: &[u8],
    ) -> Result<()> {
        let a = undec64(&record.a)?;
        let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
        let start_head = unhex(&record.start_head)?;
        // A packet signed earlier may carry other seals of the same burn.
        let evidence = redeem_evidence(calldata)?;
        let burned = unhex(record.burned.as_deref().unwrap_or(""))?;
        if signed_lineage(&decode_evidence(&evidence)?) != signed_lineage(&decode_token(&burned)?) {
            return fail_d(Rule::ClaimMismatch, "this settlement carries another burn");
        }
        for endpoint in [Some(segment), segment.checked_sub(1)]
            .into_iter()
            .flatten()
            .filter(|endpoint| *endpoint >= a)
        {
            let Some(sealed) = sealed else { break };
            let history = build_history(sealed, &eta, a, endpoint, &start_head)?.history;
            if redeem_calldata(&evidence, &eta, a, &history) == calldata {
                return Ok(());
            }
        }
        fail_d(
            Rule::StaleEndpoint,
            "this settlement does not carry the certified vault history. Retry to rebuild it for the same return",
        )
    }

    /// The caps the payer authorized at the burn, or the renewed ones.
    fn payout_caps(
        plan: &serde_json::Value,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<PayoutCaps> {
        if let Some(terms) = renewal {
            if terms.max_fee_per_gas == BigUint::default()
                || terms.max_priority_fee_per_gas == BigUint::default()
                || terms.max_priority_fee_per_gas > terms.max_fee_per_gas
                || terms.max_fee_per_gas.bits() > 256
                || terms.max_replacements_per_nonce > 64
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "invalid renewed B1 payer authorization",
                );
            }
            return Ok(PayoutCaps {
                fee: terms.max_fee_per_gas.clone(),
                tip: terms.max_priority_fee_per_gas.clone(),
                max_replacements: terms.max_replacements_per_nonce,
            });
        }
        let envelope = &plan["envelope"];
        Ok(PayoutCaps {
            fee: undec(envelope["maxFeePerGas"].as_str().unwrap_or(""))?,
            tip: undec(envelope["maxPriorityFeePerGas"].as_str().unwrap_or(""))?,
            max_replacements: plan["admission"]["maxReplacementsPerNonce"]
                .as_u64()
                .unwrap_or(0) as usize,
        })
    }

    /// The gate for every signature and broadcast of a qualified payout, on either route. It proves the payer's nonce and the
    /// unpaid return at one certified block, which covers every earlier nonce this account used. The caller runs it again after
    /// a slow signature. Reading a certified payment never needs it. Returns `None` for a return without a qualified admission.
    fn check_b1_payout(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        call: PayoutCall<'_>,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<Option<PayoutState>> {
        let plan = record
            .extra
            .get("recovery")
            .filter(|plan| !plan["admission"].is_null());
        let Some(plan) = plan else {
            if self.holder_commitment || renewal.is_some() {
                return fail_d(
                    Rule::CapacityPreflight,
                    "payout requires the original authenticated B1 admission",
                );
            }
            return Ok(None);
        };
        if !record.has_payer_budget() {
            return fail_d(
                Rule::CapacityPreflight,
                "this qualified return predates the payer budget and can no longer be signed or broadcast. \
                 Its certified payment can still be read",
            );
        }
        self.check_restored_consent(record, renewal)?;
        self.check_holder_burn_commitment(record, &plan["admission"], self.holder_release()?)?;
        if renewal.is_some_and(|terms| record.return_id != hex(&terms.return_id)) {
            return fail_d(
                Rule::CapacityPreflight,
                "the renewed payer authorization belongs to another return",
            );
        }
        let caps = Self::payout_caps(plan, renewal)?;
        let state = self.certified_payer_state(payer)?;
        if state.nonce != call.nonce {
            return refuse(
                WalletReason::NotPending,
                format!(
                    "the payer's certified nonce is {}, not {}. Reconcile the earlier transaction and wait for its certified result",
                    state.nonce, call.nonce
                ),
            );
        }
        self.check_payer_nonce(payer, call.nonce, call.replaceable)?;
        let sealed = self.prove_unpaid(record, &state)?;
        let vault = &state.vault;
        if let Some(calldata) = call.ordinary {
            self.check_ordinary_history(
                record,
                vault.segment,
                sealed.as_ref().map(|sealed| &sealed[..]),
                calldata,
            )?;
        }
        if call
            .endpoint
            .is_some_and(|endpoint| endpoint + 1 < vault.segment)
        {
            return fail_d(
                Rule::StaleEndpoint,
                "the vault sealed past this settlement. Retry to rebuild it for the same return",
            );
        }
        if let Some(until) = vault
            .last_seal
            .map(|last| last + self.pins.seal_spacing_blocks.unwrap_or(0))
            .filter(|until| {
                *call.to == self.cfg.vault
                    && vault.population + 1 == self.cfg.k
                    && state.block.header.number_u64() < *until
            })
        {
            return Err(super::errors::seal_too_soon(until));
        }
        let market = self.market(&state.block)?;
        let bid = call
            .bid
            .unwrap_or_else(|| (caps.fee.clone(), market.priority.clone().max(1u8.into())));
        caps.check(&bid, &market)?;
        Ok(Some(PayoutState {
            nonce: state.nonce,
            segment: vault.segment,
            balance: state.balance,
            market,
            sealed,
        }))
    }

    /// No other transaction of this account may be waiting. A known packet at the same nonce can be replaced.
    fn check_payer_nonce(&self, payer: &[u8; 20], nonce: u64, replaceable: bool) -> Result<()> {
        let latest = self.evm.nonce(payer, "latest")?;
        if latest > nonce {
            return refuse(
                WalletReason::NotPending,
                "the payer has a newer transaction that is not certified yet. Wait for its certified result",
            );
        }
        let pending = self.evm.nonce(payer, "pending")?;
        if latest < nonce
            || pending > nonce + u64::from(replaceable)
            || self
                .payer_send_nonces(payer)?
                .into_iter()
                .any(|saved| saved > nonce || (saved == nonce && !replaceable))
        {
            return fail_d(
                Rule::CapacityPreflight,
                "reconcile the payer's outstanding nonces before another payout",
            );
        }
        Ok(())
    }

    /// Every nonce at which this journal keeps a signed transaction of the payer.
    fn payer_send_nonces(&self, payer: &[u8; 20]) -> Result<BTreeSet<u64>> {
        self.journal.register_payer_chain(self.cfg.chain_id)?;
        let prefix = format!(
            "nb2/sends-by-payer/v1/{}/{}/",
            self.cfg.chain_id,
            super::util::to_hex(payer)
        );
        let mut nonces = self
            .journal
            .store
            .list(&prefix)?
            .iter()
            .map(|key| undec64(&key[prefix.len()..]))
            .collect::<Result<BTreeSet<_>>>()?;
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
            for send in ["sends", "approvalSends"]
                .into_iter()
                .filter_map(|field| row[field].as_array())
                .flatten()
            {
                let tx = decode_signed_tx(&unhex(send["raw"].as_str().unwrap_or(""))?)
                    .map_err(Error::Other)?;
                if tx.request.chain_id == self.cfg.chain_id && tx.from == *payer {
                    nonces.insert(tx.request.nonce);
                }
            }
        }
        Ok(nonces)
    }

    /// The displayed quote still has to fit right before the burn is signed, however long the holder took to approve it.
    fn check_holder_quote(&self, record: &ReturnRecord, payer: &[u8; 20]) -> Result<()> {
        let release = self.holder_release()?;
        let plan = &record.extra["recovery"];
        let state = self.certified_payer_state(payer)?;
        let other = self.check_holder_payer(record, payer, state.nonce)?;
        if state.nonce != undec64(plan["admission"]["startingNonce"].as_str().unwrap_or(""))? {
            return fail_d(
                Rule::CapacityPreflight,
                "payer nonce changed before burn signing",
            );
        }
        let calls = undec64(plan["calls"].as_str().unwrap_or(""))?;
        let max_nonce = undec64(plan["envelope"]["maxNonce"].as_str().unwrap_or(""))?;
        self.check_erc20_nonce(payer, u128::from(calls), max_nonce, &other)?;
        if undec(plan["totalFee"].as_str().unwrap_or(""))?
            > self.erc20_free_balance(payer, &other)?.min(state.balance)
        {
            return fail_d(Rule::CapacityPreflight, "insufficient free payer balance");
        }
        let attempts = undec64(
            plan["ordinary"]["attemptsBeforeFallback"]
                .as_str()
                .unwrap_or("0"),
        )?;
        let runs = recovery_run_cuts(plan)?.len();
        let start = undec64(&record.a)?;
        if release
            .forward_reserve(start, state.vault.segment, runs, attempts)?
            .calls
            > calls
        {
            return fail_d(
                Rule::CapacityPreflight,
                "new seals outgrew the displayed quote; request a fresh quote",
            );
        }
        Self::payout_caps(plan, None)?
            .bid(&self.market(&state.block)?, &PayerBids::new())
            .map(|_| ())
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
        if priority > limits.max_priority_fee_per_gas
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
        let binding = &release.deployment;
        release.check_generation_profile()?;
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

    fn check_admission_payer(
        &self,
        record: &ReturnRecord,
        payer: &[u8],
    ) -> Result<PayerCommitments> {
        if self.cfg.erc20.is_some() {
            self.check_erc20_payer(record, payer, false, None)
        } else {
            Ok(PayerCommitments::default())
        }
    }

    /// A new qualified return needs the payer's certified nonce and no other outstanding local work.
    fn check_holder_payer(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        nonce: u64,
    ) -> Result<PayerCommitments> {
        self.check_payer_nonce(payer, nonce, false)?;
        for key in self.journal.store.list("nb2/v1/")? {
            let fields: Vec<_> = key.split('/').collect();
            if fields.len() != 5 || fields[3] != "return" {
                continue;
            }
            let Some(raw) = self.journal.store.get(&key)? else {
                continue;
            };
            let row: serde_json::Value =
                serde_json::from_str(&raw).map_err(|error| Error::Other(error.to_string()))?;
            if (row["returnId"].as_str() == Some(&record.return_id)
                && row["domain"].as_str() == Some(&record.base.domain))
                || matches!(row["status"].as_str(), Some("planned" | "paid"))
                || row["executionPayer"]
                    .as_str()
                    .or(row["payer"].as_str())
                    .or(row["recipient"].as_str())
                    != Some(&hex(payer))
            {
                continue;
            }
            let chain = self
                .journal
                .store
                .get(&format!("nb2/domain-chain/v1/{}", fields[2]))?;
            if chain.map(|chain| undec64(&chain)).transpose()? == Some(self.cfg.chain_id) {
                return fail_d(
                    Rule::CapacityPreflight,
                    "payer has an outstanding local return",
                );
            }
        }
        let mut commitments = self.check_admission_payer(record, payer)?;
        commitments.finalized_nonce = Some(nonce);
        Ok(commitments)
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
            if self.cfg.erc20.is_some() && (recipient == [0; 20] || recipient == self.cfg.vault) {
                return refuse(
                    WalletReason::RecipientRefused,
                    "the zero address and the vault are refused",
                );
            }
            // the burn is planned and signed on the proofs it will carry
            let held = self.verify_token(&unhex(&rec.source)?)?;
            let source = held.token;
            if lineage_id(&decode_token(&source)?) != *return_id || held.amount != amount {
                return refuse(
                    WalletReason::BadInput,
                    "planned return differs from the verified source and amount",
                );
            }
            rec.source = hex(&source);
            // the last check before the irreversible step: the preflight again, at the journaled index, against a fresh state
            let payer = match &rec.payer {
                None => recipient.to_vec(),
                Some(p) => unhex(p)?,
            };
            if self.holder_commitment {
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
            let (_, _, price) =
                self.admit_return(&mut rec, &source, &amount, &recipient, a, &payer)?;
            self.preview_erc20_recipient(&recipient, &amount)?;
            let mask = if let Some(price) = price {
                let Some(show) = &self.show_holder_price else {
                    return fail_d(
                        Rule::CapacityPreflight,
                        "the wallet must display the final quote and market-fee terms before signing",
                    );
                };
                show(price)?;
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
                    .filter(|_| self.cfg.erc20.is_some() && !self.holder_commitment)
                {
                    self.check_erc20_bid(&policy.limits)?;
                    let other = self.check_admission_payer(&rec, &payer)?;
                    let schedule = &rec.extra["recovery"];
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
                        if self.holder_commitment {
                            self.check_holder_quote(&rec, &arr(&payer))?;
                            holder_claim = Some(self.claim_holder_signing(&rec, &payer)?);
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
            let (burned, v) = self.verify_burn(&burned)?;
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
        let (burned, verdict) = self.verify_burn(&unhex(rec.burned.as_deref().unwrap_or(""))?)?;
        self.keep_burn(&mut rec, &burned, &verdict)?;
        Ok(Burned {
            burned,
            eta: verdict.eta,
            verdict,
        })
    }

    /// Verify a certified burn, with the seals that no longer count replaced.
    fn verify_burn(&self, burned: &[u8]) -> Result<(Vec<u8>, Verdict)> {
        self.verify_burn_from(burned, None)
    }

    fn verify_burn_from(&self, burned: &[u8], oldest: Option<u64>) -> Result<(Vec<u8>, Verdict)> {
        self.retrying_trust(|trust| {
            let current = self.with_current_seals(burned, trust, oldest)?;
            let part = decode_evidence(&evidence_of(&current))?;
            let verdict = verify_part(&self.cfg, &self.domain, trust, &part)?;
            Ok((current, verdict))
        })
    }

    /// Journal the same burn under other seals. A recovery session is bound to the exact bytes, so they stay once it has progress.
    fn keep_burn(&self, rec: &mut ReturnRecord, burned: &[u8], verdict: &Verdict) -> Result<()> {
        if rec
            .eta
            .as_ref()
            .is_some_and(|eta| *eta != hex(&verdict.eta))
        {
            return refuse(
                WalletReason::JournalConflict,
                "certified burn does not match the journaled redemption ID",
            );
        }
        let burned = hex(burned);
        if rec.burned.as_ref() == Some(&burned)
            || rec.extra.contains_key("recoverySession")
            || self.journal.has_recovery_progress(self.cfg.chain_id, rec)?
        {
            return Ok(());
        }
        rec.burned = Some(burned);
        self.journal.put_return(rec)
    }

    /// Bring the seals of a certified burn up to date before a recovery session is opened on it. The returned record holds the bytes
    /// to open the session with. Replaced proofs need a new session, so a session opened on earlier bytes ends here and its published
    /// progress no longer counts. Its Runs are planned again and kept with the return in the same write ([Self::recovery_session_cuts]).
    pub fn settle_return_seals(&self, return_id: &[u8; 32]) -> Result<ReturnRecord> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            let mut rec = self.return_record(return_id)?;
            self.require_redeemable(&rec)?;
            let held = unhex(rec.burned.as_deref().unwrap_or(""))?;
            let burned = self.settle_seals(&rec, &held, false)?;
            let mut changed = false;
            if rec.burned.as_deref() != Some(&hex(&burned)) {
                rec.burned = Some(hex(&burned));
                changed = true;
            }
            if let Some(session) = self.plan_session(&rec, &burned)? {
                rec.extra.insert("recoverySession".into(), session);
                changed = true;
            }
            if changed {
                self.journal.put_return(&rec)?;
            }
            Ok(rec)
        })
    }

    /// The Runs of the recovery session in use, by their number of operations. A session on replaced proofs has its own.
    pub fn recovery_session_cuts(&self, return_id: &[u8; 32]) -> Result<Vec<usize>> {
        recovery_run_cuts(&session_plan(&self.return_record(return_id)?))
    }

    /// The plan of a session on `burned`, unless the Runs in use were already planned for these proofs.
    fn plan_session(
        &self,
        record: &ReturnRecord,
        burned: &[u8],
    ) -> Result<Option<serde_json::Value>> {
        let Some(plan) = record.extra.get("recovery") else {
            return Ok(None);
        };
        let id = hex(&hu(&[burned]))[2..].to_string();
        let planned = match record.extra.get("recoverySession") {
            Some(session) => session["id"].as_str() == Some(&id),
            None => {
                let mut held = decode_token(burned)?;
                held.part.transfers.pop();
                held.part.transfers_raw.pop();
                held.part.proofs.pop();
                encode_token(&held) == unhex(&record.source)?
            }
        };
        if planned {
            return Ok(None);
        }
        let Some(policy) = &self.erc20_return_recovery else {
            return fail_d(
                Rule::CapacityPreflight,
                "a new recovery session needs the authenticated release calibration",
            );
        };
        let envelope = &plan["envelope"];
        let number = |field: &str| undec64(envelope[field].as_str().unwrap_or(""));
        let max_fee_per_gas = undec(envelope["maxFeePerGas"].as_str().unwrap_or(""))?;
        let limits = RecoveryLimits {
            gas: number("gas")?,
            calldata_bytes: envelope["calldataBytes"].as_u64().unwrap_or(0) as usize,
            signed_bytes: envelope["signedBytes"].as_u64().unwrap_or(0) as usize,
            chain_id: self.cfg.chain_id,
            max_nonce: number("maxNonce")?,
            max_priority_fee_per_gas: undec(
                envelope["maxPriorityFeePerGas"].as_str().unwrap_or(""),
            )?,
            max_fee_per_gas,
            max_transaction_fee: policy.limits.max_transaction_fee.clone(),
            balance: BigUint::default(),
            fee_budget: BigUint::default(),
        };
        let b1 = !plan["admission"].is_null();
        let cuts = plan_session_runs(
            burned,
            b1,
            &*policy.calibration,
            &limits,
            self.run_batch_policy(),
        )?;
        let ordinary = &plan["ordinary"];
        let attempts = undec64(ordinary["attemptsBeforeFallback"].as_str().unwrap_or("0"))?;
        let ordinary_gas = undec64(ordinary["gas"].as_str().unwrap_or("0"))?;
        let advances = recovery_advance_calls(plan, recovery_run_cuts(plan)?.len(), attempts)?;
        let suffix = admitted_recovery_gas(
            burned,
            RecoverySuffix {
                cuts: &cuts,
                completed_runs: 0,
                batch: plan["advanceGaps"].as_u64().unwrap_or(0) as usize,
                advances,
                b1,
                erc20: self.cfg.erc20.is_some(),
                signed: true,
            },
            self.cfg.k,
            &*policy.calibration,
            &limits,
        )?;
        let mut gas = suffix.run.into_iter().fold(
            BigUint::from(advances) * suffix.advance + suffix.settle,
            |sum, gas| sum + gas,
        );
        if attempts > 0 {
            gas = gas.max(ordinary_gas.into()) + BigUint::from(attempts) * ordinary_gas;
        }
        Ok(Some(json!({
            "id": id,
            "runCuts": cuts,
            "calls": dec(cuts.len() as u64 + advances + 1 + attempts),
            "totalFee": dec(gas * limits.max_fee_per_gas),
        })))
    }

    /// Bring the seals of the return's burn, given as `held`, to the epoch the vault's chain has imported, right before its payout is built. Aggregator proofs asked
    /// for together share one certificate, which the vault checks and charges once, so with `join` a burn with several certificates is
    /// asked for again too. That last step only saves gas: the held proofs stay when it fails.
    fn settle_seals(&self, rec: &ReturnRecord, held: &[u8], join: bool) -> Result<Vec<u8>> {
        let same_burn = |verdict: &Verdict| {
            if rec.eta.as_deref() != Some(&hex(&verdict.eta)) {
                return refuse(
                    WalletReason::JournalConflict,
                    "certified burn does not match the journaled redemption ID",
                );
            }
            Ok(())
        };
        let (mut burned, verdict) = self.verify_burn(held)?;
        same_burn(&verdict)?;
        let (tip, _) = self.evm.finalized_imported_tip(&self.cfg)?;
        let plan = |burned: &[u8]| -> Result<_> {
            let part = decode_token(burned)?;
            Ok((
                plan_return_seals(tip, &seal_epochs(&part)?.all()),
                certificate_count(&part),
                part,
            ))
        };
        let (mut next, mut certificates, mut part) = plan(&burned)?;
        // A replaced proof can bring a newer epoch, and the others follow it. Until the EVM has imported that epoch nothing is asked
        // for: the registry has no record yet that covers the blocks of the last one.
        for _ in 0..3 {
            if next.wait || next.replace.is_empty() {
                break;
            }
            let current = self.verify_burn_from(&burned, Some(next.target))?.0;
            if current == burned {
                break; // there is nothing newer, and the check before the send judges what is held
            }
            burned = current;
            (next, certificates, part) = plan(&burned)?;
        }
        if join && !next.wait && certificates > 1 {
            let joined = renew_lineage(&*self.aggregator, &self.trust(), &part)
                .and_then(|joined| self.verify_burn(&joined))
                .and_then(|(joined, _)| Ok((plan(&joined)?, joined)));
            // the held proofs pay as well
            if let Ok(((seals, count, _), joined)) = joined {
                if !seals.wait && seals.replace.len() <= next.replace.len() && count < certificates
                {
                    burned = joined;
                }
            }
        }
        if next.wait {
            return refuse(
                WalletReason::ImportLag,
                format!("waiting for finalized B1 import of epoch {}", next.target),
            );
        }
        Ok(burned)
    }

    fn require_redeemable(&self, rec: &ReturnRecord) -> Result<()> {
        if rec.status != "burned" && rec.status != "submitted" {
            return refuse(
                WalletReason::NotPending,
                format!("return {} is {}", rec.return_id, rec.status),
            );
        }
        Ok(())
    }

    /// Build the redeem transaction of a burned return: one SegmentSealed log per segment a .. c-1 from any provider, each checked
    /// (length, order, M_j, head link from the journaled start head), the gap proofs, and the gas limit (expected cost plus
    /// gasReserve). A missing or reordered log is missing evidence, never absence. Refuses with `CapacityExceeded` when the claim
    /// does not fit.
    pub fn build_redeem(&self, return_id: &[u8; 32]) -> Result<RedeemTx> {
        self.locked(&format!("return/{}", hex(return_id)), || {
            let rec = self.return_record(return_id)?;
            let burned = unhex(rec.burned.as_deref().unwrap_or(""))?;
            self.build_redeem_inner(return_id, &burned, None)
        })
    }

    /// The segment the vault reports, and the sealed history that folds to its head.
    fn vault_history(&self, rec: &ReturnRecord) -> Result<(u64, Arc<Vec<Segment>>)> {
        let a = undec64(&rec.a)?;
        let start_head = unhex_n::<32>(&rec.start_head)?;
        for _ in 0..3 {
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
            let mut sealed: Vec<Segment> = Vec::new();
            let mut before = start_head;
            for l in &logs {
                let s = check_segment_log(
                    &self.domain,
                    self.cfg.k,
                    topic_index(&l.topics[1]),
                    &before,
                    &l.data,
                )?;
                before = s.after;
                sealed.push(s);
            }
            if before == st.head {
                return Ok((st.segment, Arc::new(sealed)));
            }
            // the chain moved between the reads, or the provider is inconsistent: read again
        }
        refuse(
            WalletReason::ProviderFault,
            "the served segment logs do not fold to the vault's current head",
        )
    }

    /// With a certified state, the calldata depends on nothing the RPC can choose.
    fn build_redeem_inner(
        &self,
        return_id: &[u8; 32],
        burned: &[u8],
        certified: Option<&PayoutState>,
    ) -> Result<RedeemTx> {
        let rec = self.return_record(return_id)?;
        self.require_redeemable(&rec)?;
        let a = undec64(&rec.a)?;
        let eta: [u8; 32] = unhex_n(rec.eta.as_deref().unwrap_or(""))?;
        let evidence = evidence_of(burned);
        let start_head = unhex(&rec.start_head)?;
        let mut attempt = 0;
        loop {
            let (segment, sealed) = match certified {
                None => self.vault_history(&rec)?,
                Some(state) => match &state.sealed {
                    Some(sealed) => (state.segment, sealed.clone()),
                    None => {
                        return fail_d(
                            Rule::CapacityPreflight,
                            "the sealed history is too long for an ordinary settlement. Use the recovery route",
                        )
                    }
                },
            };
            let h = build_history(&sealed, &eta, a, segment, &start_head)?;
            if let Some(j) = h.paid {
                return refuse(
                    WalletReason::AlreadyPaid,
                    format!("the redemption ID is in sealed segment {j}: reconcile"),
                );
            }
            let p = segment - a;
            let calldata = redeem_calldata(&evidence, &eta, a, &h.history);
            let l_o = other_bytes(evidence.len()) as u64;
            let lineage = lineage_of(&decode_token(burned)?);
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
                    if action == RedeemAction::RebuildHistory && certified.is_none() && attempt < 2
                    {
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
                endpoint: segment,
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

    /// Bind a held qualified return to the account that signed `raw`, a payout packet for this deployment already
    /// kept with [`Journal::retain_payer_send`]. A return never changes its execution payer.
    pub fn bind_execution_payer(&self, return_id: &[u8; 32], raw: &[u8]) -> Result<()> {
        let id = hex(return_id);
        self.locked(&format!("return/{id}"), || {
            self.journal
                .bind_execution_payer(self.cfg.chain_id, &id, raw)
        })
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

    /// Every signature and broadcast of a qualified payout passes here through `check_b1_payout`.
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
                     Renew the payer authorization with the restored journal {} and your own upper bound for the earlier fees, at least that total, or unknown. \
                     An unknown total has no guaranteed limit",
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

    /// Judge a signed packet by the seals it carries.
    fn check_signed_import(&self, raw: &[u8]) -> Result<()> {
        let tx = decode_signed_tx(raw).map_err(Error::Other)?;
        self.check_import(&redeem_evidence(&tx.request.data)?, Some(&tx))
    }

    fn check_import(&self, burned: &[u8], tx: Option<&DecodedTx>) -> Result<()> {
        let part = decode_token(burned)?;
        let seals = seal_epochs(&part)?.all();
        let newest = seals.iter().copied().max().unwrap_or(0);
        self.retrying_trust(|trust| {
            verify_part(&self.cfg, &self.domain, trust, &part)?;
            self.evm
                .check_return_import(&self.cfg, newest, seals.iter().copied().min(), tx)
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
            let payer = signer.address();
            let nonce = match &expired {
                Some((old, _)) => old.request.nonce,
                None => self.evm.nonce(&payer, "pending")?,
            };
            let call = PayoutCall {
                nonce,
                to: &self.cfg.vault,
                bid: None,
                endpoint: None,
                ordinary: None,
                replaceable: signed_at(&fresh, nonce),
            };
            // An unqualified replacement must repeat the signed call exactly.
            let qualified = fresh
                .extra
                .get("recovery")
                .is_some_and(|plan| !plan["admission"].is_null());
            let burned = match &expired {
                Some((old, _)) if !qualified => redeem_evidence(&old.request.data)?,
                _ => {
                    self.require_redeemable(&fresh)?;
                    // The journaled burn stays: a recovery session may be bound to its bytes. An earlier payout already has the
                    // newer seals, so a higher bid repeats its call.
                    let sent = fresh.sends.iter().rev().find_map(|send| {
                        let tx = decode_signed_tx(&unhex(&send.raw).ok()?).ok()?;
                        redeem_evidence(&tx.request.data).ok()
                    });
                    let held = match sent {
                        Some(evidence) => evidence,
                        None => unhex(fresh.burned.as_deref().unwrap_or(""))?,
                    };
                    self.settle_seals(&fresh, &held, true)?
                }
            };
            let state = self.check_b1_payout(&fresh, &payer, call, renewal)?;
            let rtx = match self.build_redeem_inner(return_id, &burned, state.as_ref()) {
                Err(e) if e.rule().is_some_and(|r| r.rule == Rule::VerifierRefused) => {
                    self.check_import(&burned, None)?;
                    return Err(e);
                }
                other => other?,
            };
            let gas = (rtx.gas_limit.saturating_mul(gas_bump)).min(self.pins.user_gas_limit);
            let mut proposed = TxRequest {
                chain_id: self.cfg.chain_id,
                nonce,
                to: self.cfg.vault,
                value: BigUint::default(),
                data: rtx.calldata.clone(),
                gas,
                max_fee_per_gas: BigUint::default(),
                max_priority_fee_per_gas: BigUint::default(),
            };
            let request = if let Some(state) = &state {
                let prior = self.ordinary_bid_history(&fresh, &payer, &proposed)?;
                let caps = Self::payout_caps(&fresh.extra["recovery"], renewal)?;
                (proposed.max_fee_per_gas, proposed.max_priority_fee_per_gas) =
                    caps.bid(&state.market, &prior)?;
                proposed
            } else {
                let replacement = if let Some((old, underpriced)) = &expired {
                    if !proposed.same_call(&old.request) {
                        return fail_d(Rule::CapacityPreflight, FEE_ONLY_REPLACEMENT);
                    }
                    let mut bid = old.request.clone();
                    for (fee, tip) in self
                        .ordinary_bid_history(&fresh, &payer, &proposed)?
                        .into_values()
                    {
                        bid.max_fee_per_gas = bid.max_fee_per_gas.max(fee);
                        bid.max_priority_fee_per_gas = bid.max_priority_fee_per_gas.max(tip);
                    }
                    Some((bid, *underpriced))
                } else {
                    None
                };
                self.transaction_request(
                    &payer,
                    &self.cfg.vault,
                    &rtx.calldata,
                    BigUint::default(),
                    gas,
                    replacement.as_ref(),
                )?
            };
            let tx = self.sign_redeem_tx(&fresh, signer, &request, state.as_ref(), renewal)?;
            // Signed qualified bytes may leave this process, so they are kept before any check can refuse them.
            if state.is_none() {
                self.check_signed_import(&tx.raw)?;
                if let Some((old, _)) = &expired {
                    if self.evm.nonce(&old.from, "latest")? != old.request.nonce {
                        return Ok(ReconcileResult::Pending {
                            tx_hash: old.hash.to_vec(),
                        });
                    }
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
            if state.is_some() {
                self.journal.retain_payer_send(&fresh, &tx.raw)?;
                self.check_signed_import(&tx.raw)?;
            }
            expired = None;
            if self.cfg.erc20.is_some() {
                self.journal
                    .prepare_payer_broadcast(&fresh, self.cfg.chain_id, &tx.raw)?;
            }
            // The signer may have taken a while. The signed packet stays reserved whatever this finds.
            let call = PayoutCall {
                nonce: tx.request.nonce,
                to: &self.cfg.vault,
                bid: Some((
                    tx.request.max_fee_per_gas.clone(),
                    tx.request.max_priority_fee_per_gas.clone(),
                )),
                endpoint: None,
                ordinary: Some(&tx.request.data),
                replaceable: true,
            };
            self.check_b1_payout(&fresh, &payer, call, renewal)?;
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
            if let Some(DecodedError {
                rule: Rule::SealTooSoon,
                args,
                ..
            }) = &e
            {
                if let Some(ErrArg::Int(until)) = args.first() {
                    return Err(super::errors::seal_too_soon(until));
                }
            }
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
            let paid = topic::paid();
            let query = ReceiptQuery::first(tx, &self.cfg.vault, &paid, ReceiptWitness::Default);
            let (rp, log) = self.retrying_trust(|trust| {
                let rp = self.evm.current_receipt_proof(&self.cfg, trust, &query)?;
                let log = verify_receipt_log(&self.cfg, trust, &rp.proof)?;
                Ok((rp, log))
            })?;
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
    /// For a qualified return the first receipt may be a portable Complete, followed by its Advances.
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

    fn holder_recovery_payer(
        record: &ReturnRecord,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<[u8; 20]> {
        let holder = unhex_n::<20>(record.payer.as_deref().unwrap_or(&record.recipient))?;
        let payer = record.execution_payer()?.unwrap_or(holder);
        if payer != holder && renewal.is_none() {
            return fail_d(
                Rule::CapacityPreflight,
                "another settlement payer requires renewed payer terms",
            );
        }
        Ok(payer)
    }

    /// Price a continuation packet under the payer's terms, after proving the payer's nonce and the unpaid return. After reconciling
    /// receipts, supply every earlier signed recovery packet, including mined failures and packets from a prior process.
    ///
    /// A packet at a fresh nonce has to continue this return's session from its finalized progress. A Run or Advance already
    /// signed at the nonce can only be replaced by a higher bid for the same call. A signed vault settlement can be replaced by
    /// any next step, because one packet at most is mined at the nonce and the vault pays the return at most once.
    ///
    /// A successful call reserves the packet's maximum fee in the payer journal, because an external signer can
    /// keep usable bytes that never reach it. Call this for the exact packet, immediately before signing. The
    /// reservation stays if the signature is refused or lost, and each nonce counts once at its highest fee.
    /// Retain the signed packet with the payer journal before offering it to the network.
    /// Use [Self::offer_holder_recovery] to repeat these checks at broadcast time.
    pub fn holder_recovery_bid(
        &self,
        return_id: &[u8; 32],
        request: &TxRequest,
        earlier_packets: &[&[u8]],
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<(BigUint, BigUint)> {
        let record = self.return_record(return_id)?;
        let packet = self.price_holder_packet(&record, request, earlier_packets, renewal, None)?;
        let payer = Self::holder_recovery_payer(&record, renewal)?;
        self.journal.reserve_payer_fee(&record, &payer, &packet)?;
        Ok((packet.max_fee_per_gas, packet.max_priority_fee_per_gas))
    }

    /// The packet with the bid the payer's terms allow now. `replay` is the hash of signed bytes, whose bid cannot change.
    fn price_holder_packet(
        &self,
        record: &ReturnRecord,
        request: &TxRequest,
        earlier_packets: &[&[u8]],
        renewal: Option<&B1PayerRenewal>,
        replay: Option<[u8; 32]>,
    ) -> Result<TxRequest> {
        let Some(plan) = record
            .extra
            .get("recovery")
            .filter(|plan| !plan["admission"].is_null())
        else {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery requires an original holder admission",
            );
        };
        if record.status == "paid" || record.burned.is_none() {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery requires an unpaid holder burn",
            );
        }
        let payer = Self::holder_recovery_payer(record, renewal)?;
        let recovery = self.holder_policy()?.deployment.recovery;
        let method = request.data.get(..4);
        let checkpoint = request.to == recovery
            && (method == Some(&sel("run(bytes)")) || method == Some(&sel("advanceGaps(bytes)")));
        let settlement =
            request.to == self.cfg.vault && method == Some(&sel("redeemRecovered(bytes)"));
        if request.chain_id != self.cfg.chain_id
            || request.value != BigUint::default()
            || !(checkpoint || settlement)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery packet is outside the admitted route",
            );
        }
        let mut bids = self.holder_payer_bids(record, &payer, request.nonce)?;
        let mut exposure = self.journal.holder_fee_maxima(
            record,
            self.cfg.chain_id,
            &payer,
            self.cfg.erc20.is_some(),
        )?;
        let mut packets = BTreeMap::new();
        let mut earlier = BTreeMap::new();
        for send in &record.sends {
            let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
            if tx.from == payer && tx.request.nonce == request.nonce {
                packets.insert(tx.hash, tx.request);
            } else if tx.from == payer {
                earlier.insert(tx.hash, tx.request);
            }
        }
        for raw in earlier_packets {
            let tx = decode_signed_tx(raw).map_err(Error::Other)?;
            if tx.from != payer
                || tx.request.chain_id != self.cfg.chain_id
                || tx.request.nonce > request.nonce
                || (tx.request.to != self.cfg.vault && tx.request.to != recovery)
            {
                return fail_d(
                    Rule::CapacityPreflight,
                    "recovery bid history differs from the payer and nonce",
                );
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
            } else {
                earlier.insert(tx.hash, tx.request);
            }
        }
        if bids.keys().any(|hash| !packets.contains_key(hash)) {
            return fail_d(
                Rule::CapacityPreflight,
                "recovery replacement requires the signed packet at the reserved nonce",
            );
        }
        if packets
            .values()
            .any(|old| old.to != self.cfg.vault && !request.same_call(old))
        {
            return fail_d(Rule::CapacityPreflight, FEE_ONLY_REPLACEMENT);
        }
        for hash in packets.keys() {
            if self.evm.receipt(hash)?.is_some() {
                return refuse(
                    WalletReason::NotPending,
                    "reconcile outstanding payout receipts before signing or broadcasting",
                );
            }
        }
        // Certified progress can overtake a signed Run or Advance. Its nonce still has to be used before the route goes on.
        // The same holds when its proofs have expired, while a new call is only signed with proofs that count.
        let signed = checkpoint && packets.values().any(|old| request.same_call(old));
        let checked = self
            .check_holder_checkpoint(record, &request.data)
            .and_then(|packet| {
                if !signed {
                    let (newest, oldest) = (packet.newest_seal, packet.oldest_seal);
                    self.evm
                        .check_return_import(&self.cfg, newest, oldest, None)?;
                }
                Ok(packet.endpoint)
            });
        let (endpoint, lower) = match checked {
            Ok(endpoint) => (endpoint, false),
            Err(error) => {
                let rule = |is: Rule| {
                    error
                        .rule()
                        .is_some_and(|rule| rule.rule == is || rule.innermost() == is)
                };
                let expired =
                    rule(Rule::StaleSeal) || error.reason() == Some(WalletReason::SealsExpired);
                if signed && (expired || rule(Rule::CapacityPreflight)) {
                    (None, true)
                } else if expired {
                    return refuse(
                        WalletReason::SealsExpired,
                        if method == Some(&sel("run(bytes)")) {
                            "a certificate of this Run or a later one has expired. Call settle_return_seals and open a new session on the burn it returns. When it returns the same burn, only the predecessor receipt needs its path (current_receipt)"
                        } else {
                            "the certificate of the predecessor receipt has expired. Give the receipt its path (current_receipt) and build the packet again"
                        },
                    );
                } else {
                    return Err(error);
                }
            }
        };
        self.check_earlier_checkpoints(record, &payer, request.nonce, &earlier)?;
        let mut packet = request.clone();
        let bid = replay.map(|_| {
            (
                request.max_fee_per_gas.clone(),
                request.max_priority_fee_per_gas.clone(),
            )
        });
        let call = PayoutCall {
            nonce: request.nonce,
            to: &request.to,
            bid,
            endpoint,
            ordinary: None,
            replaceable: !packets.is_empty(),
        };
        let state = self
            .check_b1_payout(record, &payer, call, renewal)?
            .expect("a qualified admission");
        if replay.is_none() {
            (packet.max_fee_per_gas, packet.max_priority_fee_per_gas) =
                Self::payout_caps(plan, renewal)?.bid(&state.market, &bids)?;
        }
        self.check_holder_fee_budget(record, &payer, &packet, renewal, exposure, &state, lower)?;
        Ok(packet)
    }

    /// Certified nonces do not say what their transactions did. A Run or Advance signed at an earlier nonce has to be behind the
    /// indexed progress or have a certified failed receipt, or the same step could be paid for twice. The unpaid return already
    /// covers earlier settlements.
    fn check_earlier_checkpoints(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        nonce: u64,
        earlier: &BTreeMap<[u8; 32], TxRequest>,
    ) -> Result<()> {
        let signed = self.journal.signed_fee_maxima(
            record,
            self.cfg.chain_id,
            payer,
            self.cfg.erc20.is_some(),
        )?;
        for (&at, _) in signed.range(..nonce) {
            let bids = self.holder_payer_bids(record, payer, at)?;
            if bids.keys().any(|hash| !earlier.contains_key(hash)) {
                return fail_d(
                    Rule::CapacityPreflight,
                    format!(
                        "supply every signed packet of this return, including those at nonce {at}"
                    ),
                );
            }
        }
        let mut open = BTreeMap::<&[u8], bool>::new();
        let mut waiting = BTreeMap::<u64, bool>::new();
        for request in earlier
            .values()
            .filter(|request| request.nonce < nonce && request.to != self.cfg.vault)
        {
            let next = match open.get(&request.data[..]) {
                Some(next) => *next,
                None => {
                    let next = match self.check_holder_checkpoint(record, &request.data) {
                        Ok(_) => true,
                        // too old by the wallet's history, but the chain can lag behind that: its result decides
                        Err(error)
                            if error
                                .rule()
                                .is_some_and(|rule| rule.innermost() == Rule::StaleSeal) =>
                        {
                            true
                        }
                        Err(error)
                            if error
                                .rule()
                                .is_some_and(|rule| rule.rule == Rule::CapacityPreflight) =>
                        {
                            false
                        }
                        Err(error) => return Err(error),
                    };
                    open.insert(&request.data, next);
                    next
                }
            };
            *waiting.entry(request.nonce).or_default() |= next;
        }
        for at in waiting
            .into_iter()
            .filter_map(|(at, next)| next.then_some(at))
        {
            let mut failed = false;
            for hash in earlier
                .iter()
                .filter_map(|(hash, request)| (request.nonce == at).then_some(hash))
            {
                failed = failed || self.certified_failure(hash)?;
            }
            if !failed {
                return refuse(
                    WalletReason::NotPending,
                    format!(
                        "the checkpoint signed at nonce {at} has no certified result yet. Index its progress or wait for its receipt"
                    ),
                );
            }
        }
        Ok(())
    }

    fn certified_failure(&self, hash: &[u8; 32]) -> Result<bool> {
        let known = || self.certified_failures.lock().expect("certified failures");
        if known().contains(hash) {
            return Ok(true);
        }
        let Some(receipt) = self.evm.receipt(hash)?.filter(|receipt| !receipt.success()) else {
            return Ok(false);
        };
        self.retrying_trust(|trust| {
            self.evm
                .verify_failed_receipt(&self.cfg, trust, hash, &receipt)
        })?;
        known().insert(*hash);
        Ok(true)
    }

    /// Bind calldata to this return's session at its finalized checkpoint.
    fn check_holder_checkpoint(
        &self,
        record: &ReturnRecord,
        calldata: &[u8],
    ) -> Result<CheckedPacket> {
        let policy = self.holder_policy()?;
        let plan = &session_plan(record);
        let progress = self.journal.finalized_recovery_progress(
            self.cfg.chain_id,
            record,
            Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
        )?;
        let cuts = recovery_run_cuts(plan)?;
        let checkpoint = CheckpointPlan {
            run_cuts: &cuts,
            advance_gaps: plan["advanceGaps"].as_u64().unwrap_or(0) as usize,
            completed: usize::try_from(progress.as_ref().map_or(0, |p| p.completed))
                .map_err(|_| Error::Other("invalid recovery checkpoint count".into()))?,
            sequence: progress
                .as_ref()
                .map_or(0, |p| p.sequence.unwrap_or(p.completed)),
            covered: progress.as_ref().and_then(|p| p.covered),
            start_head: unhex_n(&record.start_head)?,
        };
        let burned = unhex(record.burned.as_deref().unwrap_or(""))?;
        let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
        let from_block = undec64(&record.from_block)?;
        // The archived seals from the packet's start through the segment count read with the
        // archive head from certified vault storage, never the last log a listing returned.
        let archive = |start: u64, _: &TrustInput| -> Result<ArchivedSeals> {
            let block = self.certified_head()?;
            let vault = self.evm.vault_at(
                &self.cfg,
                &block,
                &self.pins.vault_runtime_code_hash,
                self.pins.seal_spacing_blocks.unwrap_or(0),
            )?;
            if vault.segment <= start {
                return refuse(
                    WalletReason::EvidenceMissing,
                    "the certified vault has no sealed segment beyond the checkpoint",
                );
            }
            let logs = self
                .evm
                .segment_logs(&self.cfg.vault, from_block, start, vault.segment)?;
            Ok(ArchivedSeals {
                logs: logs
                    .into_iter()
                    .map(|log| (topic_index(&log.topics[1]), log.data))
                    .collect(),
                segment: vault.segment,
                head: vault.head,
            })
        };
        self.retrying_trust(|trust| {
            let session = self.resume_session(&burned, trust, &policy.deployment)?;
            if session.redemption_id() != eta {
                return fail_d(
                    Rule::CapacityPreflight,
                    "checkpoint session has the wrong redemption ID",
                );
            }
            session.check_checkpoint(trust, calldata, &checkpoint, &archive)
        })
    }

    /// The session bound to `burned`, also after its own seals have expired.
    fn resume_session(
        &self,
        burned: &[u8],
        trust: &mut TrustInput,
        deployment: &RecoveryDeployment,
    ) -> Result<RecoverySession> {
        let current = self.with_current_seals(burned, trust, None)?;
        RecoverySession::resume(
            &self.pins.gamma,
            &evidence_of(burned),
            &current,
            RecoveryAuthority::new(trust.clone(), |_| Ok(())),
            &build_params(self.pins.build),
            deployment.clone(),
        )
    }

    /// Offer exact journaled recovery bytes after repeating every check for them.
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
        let mut history = earlier_packets.to_vec();
        history.push(raw);
        self.price_holder_packet(&record, &tx.request, &history, renewal, Some(tx.hash))?;
        if self.cfg.erc20.is_some() {
            self.journal
                .prepare_payer_broadcast(&record, self.cfg.chain_id, raw)?;
        }
        self.send_raw_tolerant(raw)
    }

    /// The calls still needed, including `packet`, have to fit the payer's remaining budget, balance and nonces at the payer's fee cap.
    /// Otherwise the return pauses until the payer raises them. Every attempt this journal knows keeps its maximum fee. `lower` is a
    /// packet the route no longer needs, whose nonce has to be used first.
    #[allow(clippy::too_many_arguments)]
    fn check_holder_fee_budget(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        packet: &TxRequest,
        renewal: Option<&B1PayerRenewal>,
        mut exposure: BTreeMap<u64, BigUint>,
        state: &PayoutState,
        lower: bool,
    ) -> Result<()> {
        let plan = &session_plan(record);
        let envelope = &plan["envelope"];
        let PayoutCaps { fee: cap, tip, .. } = Self::payout_caps(plan, renewal)?;
        let (budget, max_nonce) = match renewal {
            Some(terms) => (terms.fee_budget.clone(), terms.max_nonce),
            None => (
                undec(record.extra["recovery"]["totalFee"].as_str().unwrap_or(""))?,
                undec64(envelope["maxNonce"].as_str().unwrap_or(""))?,
            ),
        };
        let cost = BigUint::from(packet.gas) * &packet.max_fee_per_gas;
        if packet.gas > undec64(envelope["gas"].as_str().unwrap_or(""))?
            || packet.data.len() as u64 > envelope["calldataBytes"].as_u64().unwrap_or(0)
            || renewal
                .and_then(|terms| terms.max_transaction_fee.as_ref())
                .is_some_and(|limit| &cost > limit)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "payout packet exceeds the authorized payer limits",
            );
        }
        let progress = self.journal.finalized_recovery_progress(
            self.cfg.chain_id,
            record,
            Some(&|number, hash| self.evm.is_finalized_block(number, hash)),
        )?;
        let completed = progress.as_ref().map_or(0, |p| p.completed);
        let ordinary = &plan["ordinary"];
        let ordinary_gas = undec64(ordinary["gas"].as_str().unwrap_or("0"))?;
        let attempts = undec64(ordinary["attemptsBeforeFallback"].as_str().unwrap_or("0"))?;
        let mut used = BTreeSet::new();
        for send in &record.sends {
            let tx = decode_signed_tx(&unhex(&send.raw)?).map_err(Error::Other)?;
            if tx.from == *payer && tx.request.nonce < packet.nonce {
                used.insert(tx.request.nonce);
            }
        }
        let used = used.len() as u64;
        let ordinary_left = attempts.saturating_sub(used);
        let method = packet.data.get(..4);
        let recovered = method == Some(&sel("redeemRecovered(bytes)"));
        let (mut calls, gas, slot) = if packet.to == self.cfg.vault && !recovered {
            let original = undec(envelope["maxFeePerGas"].as_str().unwrap_or(""))?;
            (
                remaining_recovery_calls(plan, completed, used)?,
                remaining_recovery_fee(plan, progress.as_ref(), used)? / original,
                ordinary_gas,
            )
        } else {
            let policy = self.holder_policy()?;
            let cuts = recovery_run_cuts(plan)?;
            let runs = usize::try_from(completed)
                .unwrap_or(usize::MAX)
                .min(cuts.len());
            let batch = plan["advanceGaps"].as_u64().unwrap_or(0) as usize;
            let covered = match progress.as_ref().and_then(|p| p.covered) {
                Some(covered) => covered,
                None => undec64(&record.a)?,
            };
            let advances = b1_advances(state.segment.saturating_sub(covered), batch);
            let limits = RecoveryLimits {
                gas: undec64(envelope["gas"].as_str().unwrap_or(""))?,
                calldata_bytes: envelope["calldataBytes"].as_u64().unwrap_or(0) as usize,
                signed_bytes: envelope["signedBytes"].as_u64().unwrap_or(0) as usize,
                chain_id: self.cfg.chain_id,
                max_nonce,
                max_fee_per_gas: cap.clone(),
                max_priority_fee_per_gas: tip.min(cap.clone()),
                max_transaction_fee: renewal.and_then(|terms| terms.max_transaction_fee.clone()),
                balance: BigUint::default(),
                fee_budget: BigUint::default(),
            };
            let quote = admitted_recovery_gas(
                &unhex(session_lineage(record))?,
                RecoverySuffix {
                    cuts: &cuts,
                    completed_runs: runs,
                    batch,
                    advances: advances.max(1),
                    b1: true,
                    erc20: self.cfg.erc20.is_some(),
                    signed: current_session(record).is_some(),
                },
                self.cfg.k,
                &*policy.calibration,
                &limits,
            )?;
            let slot = if method == Some(&sel("run(bytes)")) {
                // A packet certified progress has overtaken is no longer one of the priced Runs.
                quote.run.first().copied().unwrap_or(packet.gas)
            } else if recovered {
                quote.settle
            } else {
                quote.advance
            };
            let route = quote.run.iter().sum::<u64>();
            (
                quote.run.len() as u64 + advances + 1 + ordinary_left,
                BigUint::from(route)
                    + BigUint::from(advances) * quote.advance
                    + quote.settle
                    + BigUint::from(ordinary_left) * ordinary_gas,
                slot,
            )
        };
        if !lower && packet.gas > slot {
            return fail_d(
                Rule::CapacityPreflight,
                "payout packet exceeds the gas priced for this step",
            );
        }
        let at_nonce = exposure.remove(&packet.nonce).unwrap_or_default().max(cost);
        let mut fee = gas * &cap;
        if lower {
            calls += 1;
            fee += at_nonce;
        } else {
            let slot = BigUint::from(slot) * &cap;
            if at_nonce > slot {
                fee += at_nonce - slot;
            }
        }
        let reserved = |from: u64| exposure.range(from..).map(|(_, fee)| fee).sum::<BigUint>();
        let needed = &fee + reserved(0);
        if needed > budget {
            return Err(fee_budget_exceeded(&needed, &budget, renewal.is_some()));
        }
        if &fee + reserved(state.nonce) > state.balance
            || u128::from(packet.nonce) + u128::from(calls) > u128::from(max_nonce) + 1
        {
            return fail_d(
                Rule::CapacityPreflight,
                format!(
                    "the remaining route needs up to {fee} wei and {calls} nonces, more than the {} payer authorization or balance leaves. \
                     Fund the payer or approve a renewed authorization to continue",
                    if renewal.is_some() { "renewed" } else { "original" }
                ),
            );
        }
        Ok(())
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
        if !record.extra.contains_key("recovery") {
            return fail_d(
                Rule::CapacityPreflight,
                "return lacks its original recovery schedule",
            );
        }
        let plan = &session_plan(&record);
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
        let burned = unhex(record.burned.as_deref().unwrap_or(""))?;
        let eta = unhex_n::<32>(record.eta.as_deref().unwrap_or(""))?;
        let receipts = self.retrying_trust(|trust| {
            let session = self.resume_session(&burned, trust, &policy.deployment)?;
            // The bytes of a replayed packet don't matter here, so a receipt can take the authority that counts now.
            let current = checkpoints
                .iter()
                .map(|checkpoint| {
                    let proof = decode_deposit_proof(checkpoint.receipt)?;
                    let proof = self.evm.current_receipt(&self.cfg, trust, proof)?;
                    Ok(encode_deposit_proof(&proof))
                })
                .collect::<Result<Vec<_>>>()?;
            if session.redemption_id() != eta {
                return refuse(
                    WalletReason::BadInput,
                    "continuation session has the wrong redemption ID",
                );
            }
            let mut from = 0;
            let mut completed = 0;
            let mut prior = None;
            let mut cursor: Option<GapCursor> = None;
            let mut verified = Vec::new();
            for (checkpoint, current) in checkpoints.iter().zip(&current) {
                let event = if let Some(cut) = cuts.get(completed) {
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
                let (receipt, complete_sequence) = if self.holder_commitment && completed == 0 {
                    session.verify_first_checkpoint(trust, current, &event)?
                } else {
                    (session.verify_event(trust, current, &event)?, None)
                };
                let sequence = if let Some(sequence) = complete_sequence {
                    from = session.operation_count();
                    completed = cuts.len();
                    sequence
                } else {
                    completed += 1;
                    prior.map_or(1, |(seq, _)| seq + 1)
                };
                verified.push((
                    receipt,
                    RecoveryProgress {
                        completed: completed as u64,
                        sequence: Some(sequence),
                        continuation_gas: None,
                        covered: cursor.as_ref().map(|cursor| cursor.next),
                    },
                ));
                prior = Some((sequence, &current[..]));
            }
            Ok(verified)
        })?;
        let envelope = &plan["envelope"];
        let saved_bid = envelope["maxFeePerGas"]
            .as_str()
            .or_else(|| plan["ordinary"]["maxFeePerGas"].as_str());
        let ordinary = undec64(
            plan["ordinary"]["attemptsBeforeFallback"]
                .as_str()
                .unwrap_or("0"),
        )?;
        // New seals can outgrow the original call count, so a qualified return counts the Advances still needed from the certified head.
        let segment = if self.holder_commitment && !index_progress {
            let head = self.certified_head()?;
            let vault = self.evm.vault_at(
                &self.cfg,
                &head,
                &self.pins.vault_runtime_code_hash,
                self.pins.seal_spacing_blocks.unwrap_or(0),
            )?;
            Some(vault.segment)
        } else {
            None
        };
        let start = undec64(&record.a)?;
        let prices =
            if let Some(bid) = saved_bid.filter(|_| !receipts.is_empty() || segment.is_some()) {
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
                let advances = recovery_advance_calls(plan, cuts.len(), ordinary)?;
                let gas = admitted_recovery_gas(
                    &unhex(session_lineage(&record))?,
                    RecoverySuffix {
                        cuts: &cuts,
                        completed_runs: 0,
                        batch: usize::try_from(batch).unwrap_or(0),
                        advances: advances.max(u64::from(segment.is_some())),
                        b1: self.holder_commitment,
                        erc20: self.cfg.erc20.is_some(),
                        signed: current_session(&record).is_some(),
                    },
                    self.cfg.k,
                    &*policy.calibration,
                    &limits,
                )?;
                Some((gas, advances))
            } else {
                None
            };
        let price = |completed: usize, covered: Option<u64>| -> Option<(u64, BigUint)> {
            prices.as_ref().map(|(quotes, admitted)| {
                let remaining = match segment {
                    Some(segment) => b1_advances(
                        segment.saturating_sub(covered.unwrap_or(start)),
                        batch as usize,
                    ),
                    None => {
                        admitted.saturating_sub(completed.saturating_sub(quotes.run.len()) as u64)
                    }
                };
                let gas = quotes.run.iter().skip(completed).fold(
                    BigUint::from(remaining) * quotes.advance + quotes.settle,
                    |gas, amount| gas + *amount,
                );
                (
                    remaining + quotes.run.len().saturating_sub(completed) as u64 + 1,
                    gas,
                )
            })
        };
        if index_progress {
            for (receipt, mut progress) in receipts {
                progress.continuation_gas =
                    price(progress.completed as usize, progress.covered).map(|(_, gas)| gas);
                self.journal.index_recovery_progress(
                    self.cfg.chain_id,
                    &record,
                    &receipt,
                    progress,
                )?;
            }
            return Ok(None);
        }
        let (completed, covered) = receipts.last().map_or((0, None), |(_, progress)| {
            (progress.completed as usize, progress.covered)
        });
        if let Some((calls, gas)) = price(completed, covered) {
            return Ok(Some(RestoredHolderPrice {
                calls,
                total_fee: gas * undec(saved_bid.unwrap_or(""))?,
            }));
        }
        Ok(None)
    }

    /// An ordinary attempt of a qualified return has to fit its priced attempt and leave the whole fallback funded.
    fn check_ordinary_attempt(
        &self,
        record: &ReturnRecord,
        payer: &[u8; 20],
        request: &TxRequest,
        state: &PayoutState,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<()> {
        let ordinary = &record.extra["recovery"]["ordinary"];
        let nonces = record
            .sends
            .iter()
            .map(|send| &send.nonce)
            .collect::<BTreeSet<_>>();
        if ordinary.is_null()
            || request.gas > undec64(ordinary["gas"].as_str().unwrap_or(""))?
            || request.data.len() as u64 > ordinary["calldataBytes"].as_u64().unwrap_or(0)
            || (!nonces.contains(&dec(request.nonce))
                && nonces.len() as u64
                    >= undec64(ordinary["attemptsBeforeFallback"].as_str().unwrap_or(""))?)
        {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary attempt exceeds the qualified reserve",
            );
        }
        let fees = self.journal.holder_fee_maxima(
            record,
            self.cfg.chain_id,
            payer,
            self.cfg.erc20.is_some(),
        )?;
        self.check_holder_fee_budget(record, payer, request, renewal, fees, state, false)
    }

    fn sign_redeem_tx(
        &self,
        record: &ReturnRecord,
        signer: &dyn EvmSigner,
        request: &TxRequest,
        state: Option<&PayoutState>,
        renewal: Option<&B1PayerRenewal>,
    ) -> Result<SignedTx> {
        if let Some(state) = state {
            let payer = signer.address();
            self.check_ordinary_attempt(record, &payer, request, state, renewal)?;
            // Pricing and simulation took time. The payer is only asked for a packet that can still pay.
            let call = PayoutCall {
                nonce: request.nonce,
                to: &request.to,
                bid: Some((
                    request.max_fee_per_gas.clone(),
                    request.max_priority_fee_per_gas.clone(),
                )),
                endpoint: None,
                ordinary: Some(&request.data),
                replaceable: signed_at(record, request.nonce),
            };
            self.check_b1_payout(record, &payer, call, renewal)?;
            self.journal.reserve_payer_fee(record, &payer, request)?;
        }
        if state.is_some() || self.cfg.erc20.is_none() {
            return sign_tx(signer, request);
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
        let plan = &session_plan(record);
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
        let plan = &session_plan(record);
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
                &unhex(session_lineage(record))?,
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
                    erc20: self.cfg.erc20.is_some(),
                    signed: current_session(record).is_some(),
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
            if old.from != *payer
                || (!record.has_payer_budget() && !request.same_call(&old.request))
            {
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
        let mut bids = if record.has_payer_budget() {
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
        self.evm.send_saved_raw(raw, |ms| self.sleep_ms(ms))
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
                if let Err(error) = self.check_signed_import(&raw) {
                    // An expired history or an expired seal: the vault refuses these exact bytes from now on.
                    let expired = error.reason() == Some(WalletReason::SealsExpired)
                        || error.rule().is_some_and(|rule| {
                            rule.rule == Rule::StaleEndpoint || rule.innermost() == Rule::StaleSeal
                        });
                    if !expired {
                        return Err(error);
                    }
                    if seen
                        || tx.request.nonce != last_nonce
                        || self.evm.nonce(&tx.from, "latest")? != last_nonce
                    {
                        return Ok(Landed::Pending);
                    }
                    // A rebuilt payout takes this nonce instead of paying for the stale one to fail.
                    if rec.has_payer_budget() {
                        return Ok(Landed::Replace(Box::new(tx), true));
                    }
                    stale = true;
                }
                self.ordinary_bid_history(rec, &tx.from, &tx.request)?;
                let call = PayoutCall {
                    nonce: last_nonce,
                    to: &tx.request.to,
                    bid: None,
                    endpoint: None,
                    ordinary: Some(&tx.request.data),
                    replaceable: true,
                };
                let state = match self.check_b1_payout(rec, &tx.from, call, renewal) {
                    Err(error)
                        if !seen
                            && error
                                .rule()
                                .is_some_and(|rule| rule.rule == Rule::StaleEndpoint) =>
                    {
                        return Ok(Landed::Replace(Box::new(tx), true));
                    }
                    state => state?,
                };
                if let Some(state) = state {
                    let bid = &tx.request;
                    if !seen
                        && (bid.max_priority_fee_per_gas < state.market.priority
                            || bid.max_fee_per_gas
                                < &state.market.base_fee + &bid.max_priority_fee_per_gas)
                    {
                        return Ok(Landed::Replace(Box::new(tx), true));
                    }
                    Self::payout_caps(&rec.extra["recovery"], renewal)?.check(
                        &(
                            bid.max_fee_per_gas.clone(),
                            bid.max_priority_fee_per_gas.clone(),
                        ),
                        &state.market,
                    )?;
                    self.check_ordinary_attempt(rec, &tx.from, bid, &state, renewal)?;
                    self.journal.retain_payer_send(rec, &raw)?;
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
