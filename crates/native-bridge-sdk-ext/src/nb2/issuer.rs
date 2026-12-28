//! Address-based discovery using the caller's trusted network profile and certified EVM state.

use std::collections::BTreeMap;
use std::sync::Arc;

use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::abi::{address_word, decode_bytes_return, sel};
use super::bridge::{
    release_json_digest, Erc20ReturnRecovery, HolderReleaseAdmission, ReturnAdmission,
    HOLDER_TERMS_SPECIFICATION,
};
use super::config::{config_identities, decode_config, domain_of, production_params, Config};
use super::crypto::he;
use super::deposit::{topic, verify_receipt_log_at};
use super::errors::{fail_d, refuse, Nb2Error, Result, Rule, WalletReason};
use super::issuer_template::{verify_issuer_creation, IssuerConstructor, IssuerTemplate};
use super::journal::{hex, B1_ADMISSION_SCHEMA};
use super::recovery::RecoveryDeployment;
use super::recovery_cost::{
    check_circulation_run_widths, check_issuer_gap_ranges, check_qualified_lineage,
    qualified_lineage_counts, quote_erc20_recovery, RecoveryCalibration, RecoveryCalibrationRange,
    RecoveryEntry, RecoveryLimits, RecoveryShape, RunBatchPolicy, B1_RECEIPT_BYTES,
    ISSUER_CHILD_SPAN, ISSUER_TRANSFER_SPAN, MAX_QUALIFIED_OPERATIONS, MAX_QUALIFIED_SPLITS,
    MAX_QUALIFIED_TRANSFERS,
};
use super::rpc::{EvmReader, JsonRpc, ReceiptQuery, ReceiptWitness};
use super::token::decode_token;
use super::trust::{bind_trust, TrustInput};
use super::util::{arr, cat, hex0x, u256};

/// Update this identifier when issuer recovery packet widths or planning change.
pub const LEGACY_ISSUER_PLANNER: &str = "3444c89fc0039115bbc335ff4dfc07c439dbba2d";
pub const PREVIOUS_ISSUER_PLANNER: &str = "80bcb180cfe310050246f84a076b44f38b52769b";
pub const ISSUER_PLANNER: &str = "46c9f924cf0b133ae230dbcccfd5380e7152ddb4";

pub const RECEIPT_RULE_V2: &str =
    "0x2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94";

/// Configure this with the trusted network package, independently of issuer-supplied locators.
#[derive(Debug, Clone)]
pub struct IssuerNetwork {
    pub chain_id: u64,
    pub execution_genesis: [u8; 32],
    pub root_genesis: [u8; 32],
    pub semantic_profile_hash: [u8; 32],
    pub receipt_rule: [u8; 32],
    pub factory: [u8; 20],
    pub factory_runtime_hash: [u8; 32],
    pub factory_block: u64,
    pub vault_initcode_hash: [u8; 32],
    pub recovery_initcode_hash: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct IssuerLocators {
    pub creation_tx: Option<[u8; 32]>,
    pub activation_tx: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct IssuerIdentity {
    pub config: Config,
    pub gamma: Vec<u8>,
    pub domain: [u8; 32],
    pub template: IssuerTemplate,
    pub constructor: IssuerConstructor,
    pub token_runtime: [u8; 32],
    pub vault_runtime: [u8; 32],
    pub recovery: [u8; 20],
    pub recovery_runtime: [u8; 32],
    pub creation_tx: [u8; 32],
    pub activation_tx: [u8; 32],
    pub activation_block: u64,
}

impl IssuerIdentity {
    pub const fn decimals(&self) -> u8 {
        18
    }

    pub fn display_name(&self) -> Option<&str> {
        let name = &self.constructor.name;
        if name.iter().all(|n| (0x20..=0x7e).contains(n)) && name.iter().any(|n| *n != 0x20) {
            return core::str::from_utf8(name).ok();
        }
        None
    }

    pub fn display_symbol(&self) -> Option<&str> {
        let symbol = &self.constructor.symbol;
        if !symbol.is_empty() && symbol.iter().all(|n| (0x21..=0x7e).contains(n)) {
            return core::str::from_utf8(symbol).ok();
        }
        None
    }
}

fn bad<T>(message: &str) -> Result<T> {
    refuse(
        WalletReason::BadDeployment,
        format!("issuer token: {message}"),
    )
}

fn locate<R: JsonRpc + ?Sized>(
    evm: &EvmReader<R>,
    emitter: &[u8; 20],
    topics: &[[u8; 32]],
    mut from: u64,
    through: u64,
) -> Result<[u8; 32]> {
    let topics = json!(topics.iter().map(|t| hex0x(t)).collect::<Vec<_>>());
    while from <= through {
        let end = from.saturating_add(9_999).min(through);
        if let Some(log) = evm.logs(emitter, &topics, from, end)?.into_iter().next() {
            return log.transaction_hash.try_into().map_err(|_| {
                super::errors::wallet_err(
                    WalletReason::ProviderFault,
                    "invalid issuer transaction hash",
                )
            });
        }
        if end == through {
            break;
        }
        from = end + 1;
    }
    refuse(WalletReason::EvidenceMissing, "issuer token: certified history unavailable; supply the original transaction hashes and an archive reader")
}

pub fn discover_issuer<R: JsonRpc + ?Sized>(
    evm: &EvmReader<R>,
    trust: &mut TrustInput,
    network: &IssuerNetwork,
    token: &[u8; 20],
    hints: &IssuerLocators,
) -> Result<IssuerIdentity> {
    if hex0x(&network.receipt_rule) != RECEIPT_RULE_V2 || *token == [0; 20] {
        return bad("the network does not pin receipt rule v2 or the token address is invalid");
    }
    let chain = evm.chain_id()?;
    if chain != network.chain_id
        || evm.header_by_number(0)?.map(|(_, hash)| hash) != Some(network.execution_genesis)
    {
        return bad("RPC serves another network");
    }
    let token_word = address_word(token);
    let create2 = |salt: &[u8; 32], template: &[u8; 32]| {
        arr(&he(&[&[0xff], &network.factory, salt, template])[12..])
    };
    let vault = create2(&token_word, &network.vault_initcode_hash);
    let recovery = create2(&he(&[&token_word]), &network.recovery_initcode_hash);
    let Some(gamma) = decode_bytes_return(&evm.call(
        &network.factory,
        &cat(&[&sel("config(address)"), &token_word]),
        None,
    )?) else {
        return bad("invalid factory configuration");
    };
    let cfg = decode_config(&gamma, &production_params())?;
    if cfg.erc20.as_ref().map(|asset| &asset.token) != Some(token)
        || cfg.chain_id != chain
        || cfg.vault != vault
        || cfg.execution_genesis != network.execution_genesis
        || cfg.root_genesis != network.root_genesis
        || cfg.semantic_profile_hash != network.semantic_profile_hash
        || config_identities(&cfg) != (cfg.asset, cfg.ty, cfg.aid)
    {
        return bad("the factory returned a different bridge configuration");
    }
    bind_trust(trust, &cfg)?;
    let head = evm.certified_execution_head(&cfg, trust)?;
    let runtime = |address| -> Result<[u8; 32]> {
        let account = evm.account_at(&head, address)?;
        match account.code_hash.and_then(|hash| hash.try_into().ok()) {
            Some(hash) => Ok(hash),
            None => bad("a certified token or bridge account is missing"),
        }
    };
    let token_runtime = runtime(token)?;
    if !super::issuer_template::supported_runtime(&token_runtime) {
        return bad("runtime is outside the published templates");
    }
    let vault_runtime = runtime(&vault)?;
    let recovery_runtime = runtime(&recovery)?;
    let role_slot = |child| he(&[&address_word(child), &[0; 32]]);
    if evm.storage_at(
        &head,
        &network.factory,
        &network.factory_runtime_hash,
        &[role_slot(&vault), role_slot(&recovery)],
        &[vault, recovery],
    )? != [BigUint::from(3u8), BigUint::from(4u8)]
        || runtime(&cfg.verifier)? != cfg.verifier_code_hash
    {
        return bad("the predicted bridge pair is not registered at the pinned factory");
    }
    let topics = [
        topic::erc20_activated(),
        token_word,
        address_word(&vault),
        address_word(&recovery),
    ];
    let activation_tx = match hints.activation_tx {
        Some(tx) => tx,
        None => locate(
            evm,
            &network.factory,
            &topics,
            network.factory_block,
            head.header.number_u64(),
        )?,
    };
    let domain = domain_of(&gamma);
    let data = cat(&[&domain, &vault_runtime, &recovery_runtime]);
    let query = ReceiptQuery::exact(
        &activation_tx,
        &network.factory,
        &topics,
        Some(&data),
        ReceiptWitness::Mint,
    );
    let activation = evm.current_receipt_proof(&cfg, trust, &query)?;
    let activated = verify_receipt_log_at(&cfg, trust, &activation.proof, &network.factory)?;
    let activation_block = activated.header.number_u64();
    if activation_block < network.factory_block
        || activation_block > head.header.number_u64()
        || activated.data != data
        || !activated
            .topics
            .iter()
            .map(Vec::as_slice)
            .eq(topics.iter().map(|t| t.as_slice()))
    {
        return bad("certified factory activation differs from the predicted pair or domain");
    }
    let activation_hash = he(&[&activation.proof.header]);
    if !evm.is_finalized_block(activation_block, &activation_hash)? {
        return refuse(
            WalletReason::Unconfirmed,
            "issuer token: the certified activation is not finalized",
        );
    }
    evm.transaction_at(&activation_hash, activation.proof.tx_index, &activation_tx)?;

    let transfer = he(&[b"Transfer(address,address,uint256)"]);
    let creation_tx = match hints.creation_tx {
        Some(tx) => tx,
        None => locate(evm, token, &[transfer, [0; 32]], 0, activation_block)?,
    };
    let query = ReceiptQuery::first(&creation_tx, token, &transfer, ReceiptWitness::Mint);
    let creation = evm.current_receipt_proof(&cfg, trust, &query)?;
    let minted = verify_receipt_log_at(&cfg, trust, &creation.proof, token)?;
    let creation_block = minted.header.number_u64();
    if (creation_block, creation.proof.tx_index) >= (activation_block, activation.proof.tx_index) {
        return bad("the token was not created before its activation");
    }
    let creation_hash = he(&[&creation.proof.header]);
    if !evm.is_finalized_block(creation_block, &creation_hash)? {
        return refuse(
            WalletReason::Unconfirmed,
            "issuer token: the certified creation is not finalized",
        );
    }
    let raw = evm.transaction_at(&creation_hash, creation.proof.tx_index, &creation_tx)?;
    let (template, constructor) = verify_issuer_creation(&raw, chain, token, &token_runtime)?;
    let mint_topics = [transfer, [0; 32], address_word(&constructor.holder)];
    if !minted
        .topics
        .iter()
        .map(Vec::as_slice)
        .eq(mint_topics.iter().map(|t| t.as_slice()))
        || minted.data != u256(&constructor.initial_supply)
    {
        return bad("certified initial mint differs from the template constructor");
    }
    Ok(IssuerIdentity {
        config: cfg,
        gamma,
        domain,
        template,
        constructor,
        token_runtime,
        vault_runtime,
        recovery,
        recovery_runtime,
        creation_tx,
        activation_tx,
        activation_block,
    })
}

/// A policy pin from the application's trusted network package and an optional lookup hint.
#[derive(Debug, Clone)]
pub struct IssuerActivation {
    pub policy: Arc<IssuerAdmissionPolicy>,
    pub creation_tx: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct IssuerMeasurement {
    /// B1 bounds, encoded exactly as in the pinned network profile.
    pub bounds: serde_json::Value,
    /// Recovery rows with decimal execution and gas and integral byte counts.
    pub ranges: Vec<serde_json::Value>,
    /// Ordinary payout rows from the same profile, empty for a recovery-only release.
    pub ordinary_ranges: Vec<serde_json::Value>,
    pub payout_logs: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct IssuerAdmissionPolicy {
    pub network: IssuerNetwork,
    pub ingress: serde_json::Value,
    pub emitter_digest: [u8; 32],
    pub seal_spacing_blocks: u64,
    pub generation_profile: Vec<u8>,
    pub planner: String,
    pub fixed_supply: Option<IssuerMeasurement>,
    pub capped_mint: Option<IssuerMeasurement>,
}

/// Admission and reusable measurement bound to one certified factory deployment.
pub struct IssuerAdmission {
    pub envelope: serde_json::Value,
    pub binding: [u8; 32],
    pub deployment: RecoveryDeployment,
    pub(crate) reserve_segments: u64,
    calldata_bytes: usize,
    release: HolderReleaseAdmission,
    calibration: IssuerCalibration,
    network_limits: RecoveryLimits,
}

#[derive(Clone, Copy)]
pub(crate) enum IssuerOperation {
    Transfer,
    Split,
}

/// A structural estimate before pricing the holder's fees or reading the vault backlog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerReturnHeadroom {
    pub runs: usize,
    pub remaining_operations: usize,
    pub transfers: usize,
    pub splits: usize,
}

impl IssuerAdmission {
    pub fn return_policy(&self, mut limits: RecoveryLimits) -> Erc20ReturnRecovery {
        limits.calldata_bytes = limits.calldata_bytes.min(self.calldata_bytes);
        Erc20ReturnRecovery {
            deployment: self.deployment.clone(),
            calibration: Box::new(self.calibration.clone()),
            limits,
            // The Rust issuer policy selects recovery. The wallet also prices the ordinary rows.
            ordinary_attempts: 0,
            admission: ReturnAdmission::Qualified(Box::new(self.release.clone())),
        }
    }

    pub(crate) fn circulation(&self, batches: RunBatchPolicy) -> CirculationAdmission<'_> {
        CirculationAdmission {
            calibration: &self.calibration,
            limits: self.network_limits.clone(),
            max_runs: self.release.circulation_run_capacity(),
            batches,
        }
    }
}

pub(crate) struct CirculationAdmission<'a> {
    pub calibration: &'a dyn RecoveryCalibration,
    pub limits: RecoveryLimits,
    pub max_runs: usize,
    pub batches: RunBatchPolicy,
}

impl CirculationAdmission<'_> {
    pub(crate) fn check_circulation(
        &self,
        held: &[u8],
        next: Option<IssuerOperation>,
    ) -> Result<()> {
        let token = decode_token(held)?;
        check_qualified_lineage(&token, self.batches != RunBatchPolicy::Native)?;
        let (transfers, splits, _) = qualified_lineage_counts(&token);
        let widths = match next {
            Some(IssuerOperation::Transfer) if transfers == MAX_QUALIFIED_TRANSFERS => {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the transfer limit is reached. Return the token first",
                );
            }
            Some(IssuerOperation::Split) if splits == MAX_QUALIFIED_SPLITS => {
                return fail_d(
                    Rule::CapacityPreflight,
                    "the split limit is reached. Return the token first",
                );
            }
            Some(IssuerOperation::Transfer) => &[ISSUER_TRANSFER_SPAN][..],
            Some(IssuerOperation::Split) => &[ISSUER_TRANSFER_SPAN, ISSUER_CHILD_SPAN][..],
            None => &[],
        };
        let result = check_circulation_run_widths(
            held,
            &token,
            self.calibration,
            &self.limits,
            self.max_runs,
            self.batches,
            widths,
        );
        match result {
            Err(error)
                if error
                    .rule()
                    .is_some_and(|e| e.rule == Rule::CapacityPreflight) =>
            {
                let context = if next.is_some() {
                    "the operation would make this holding unreturnable. Return the token first"
                } else {
                    "this holding cannot return under the network profile"
                };
                fail_d(Rule::CapacityPreflight, format!("{context}. {error}"))
            }
            value => value.map(|_| ()),
        }
    }

    pub(crate) fn circulation_headroom(&self, held: &[u8]) -> Result<IssuerReturnHeadroom> {
        self.check_circulation(held, None)?;
        let token = decode_token(held)?;
        let (used_transfers, used_splits, operations) = qualified_lineage_counts(&token);
        let (transfers, splits) = (
            MAX_QUALIFIED_TRANSFERS - used_transfers,
            MAX_QUALIFIED_SPLITS - used_splits,
        );
        let runs = check_circulation_run_widths(
            held,
            &token,
            self.calibration,
            &self.limits,
            self.max_runs,
            self.batches,
            &[],
        )?;
        let mut fits = 0;
        let maximum = if self.batches == RunBatchPolicy::IssuerSingle {
            self.max_runs
        } else {
            MAX_QUALIFIED_OPERATIONS
        };
        let mut ceiling = (maximum - operations).min(transfers + 2 * splits);
        while fits < ceiling {
            let candidate = (fits + ceiling).div_ceil(2);
            let child_slots = (candidate / 2).min(splits);
            let mut widths = vec![ISSUER_TRANSFER_SPAN; candidate];
            widths[candidate - child_slots..].fill(ISSUER_CHILD_SPAN);
            match check_circulation_run_widths(
                held,
                &token,
                self.calibration,
                &self.limits,
                self.max_runs,
                self.batches,
                &widths,
            ) {
                Ok(_) => fits = candidate,
                Err(error)
                    if error
                        .rule()
                        .is_some_and(|e| e.rule == Rule::CapacityPreflight) =>
                {
                    ceiling = candidate - 1
                }
                Err(error) => return Err(error),
            }
        }
        Ok(IssuerReturnHeadroom {
            runs,
            remaining_operations: fits,
            transfers: fits.min(transfers),
            splits: (fits / 2).min(splits),
        })
    }
}

#[derive(Clone)]
struct IssuerCalibration {
    pins: [u8; 32],
    runtime: [u8; 32],
    vault_runtime: [u8; 32],
    ranges: Vec<RecoveryCalibrationRange>,
    caps: Vec<(u64, usize)>,
}

impl RecoveryCalibration for IssuerCalibration {
    fn pins(&self) -> [u8; 32] {
        self.pins
    }
    fn runtime_hash(&self) -> [u8; 32] {
        self.runtime
    }
    fn vault_runtime_hash(&self) -> Option<[u8; 32]> {
        Some(self.vault_runtime)
    }
    fn ranges(&self) -> &[RecoveryCalibrationRange] {
        &self.ranges
    }
    fn row_limits(&self, index: usize) -> Option<(u64, usize)> {
        self.caps.get(index).copied()
    }
}

fn issuer_row(row: &serde_json::Value) -> Option<(RecoveryCalibrationRange, (u64, usize))> {
    let count = |value: &serde_json::Value| {
        value
            .as_u64()
            .filter(|n| *n < (1 << 53))
            .and_then(|n| usize::try_from(n).ok())
    };
    let decimal = |name| {
        let value = row[name].as_str()?;
        let n = value.parse::<u64>().ok()?;
        (value == n.to_string()).then_some(n)
    };
    let max = &row["max"];
    let receipt_bytes = count(&max["receiptBytes"]).filter(|n| *n <= B1_RECEIPT_BYTES)?;
    let min_receipt_bytes = count(&row["minReceiptBytes"]).filter(|n| *n <= receipt_bytes)?;
    let entry = match max["entry"].as_str()? {
        "run" => RecoveryEntry::Run,
        "advanceGaps" => RecoveryEntry::AdvanceGaps,
        "redeemRecovered" => RecoveryEntry::RedeemRecovered,
        _ => return None,
    };
    Some((
        RecoveryCalibrationRange {
            min_receipt_bytes,
            max: RecoveryShape {
                entry,
                receipt_bytes,
                operations: count(&max["operations"])?,
                calldata_bytes: count(&max["calldataBytes"])?,
                pages: count(&max["pages"])?,
                gaps: count(&max["gaps"])?,
                opening_bytes: count(&max["openingBytes"])?,
            },
            execution: decimal("execution").filter(|n| *n > 0)?,
        },
        (
            decimal("maxGas").filter(|n| *n >= 21_001)?,
            count(&row["maxSignedBytes"]).filter(|n| *n >= 69)?,
        ),
    ))
}

pub fn derive_issuer_admission(
    identity: &IssuerIdentity,
    policy: &IssuerAdmissionPolicy,
) -> Result<IssuerAdmission> {
    let measured = match identity.template {
        IssuerTemplate::FixedSupplyToken => &policy.fixed_supply,
        IssuerTemplate::CappedMintToken => &policy.capped_mint,
    };
    let measured = measured.as_ref().ok_or_else(|| {
        Nb2Error::with_detail(
            Rule::CapacityPreflight,
            "issuer token: template has no measured limits for this network",
        )
    })?;
    let cfg = &identity.config;
    let inconsistent = || {
        Nb2Error::with_detail(
            Rule::CapacityPreflight,
            "issuer token: inconsistent measured network limits",
        )
    };
    let erc20 = cfg.erc20.as_ref().ok_or_else(inconsistent)?;
    let ingress = &policy.ingress;
    let ingress_value = |key| {
        ingress[key]
            .as_u64()
            .filter(|n| *n > 0 && *n < (1 << 53))
            .ok_or_else(inconsistent)
    };
    let gas = ingress_value("gas")?;
    let signed_bytes =
        usize::try_from(ingress_value("signedBytes")?).map_err(|_| inconsistent())?;
    let calldata_bytes =
        usize::try_from(ingress_value("calldataBytes")?).map_err(|_| inconsistent())?;
    if cfg.execution_genesis != policy.network.execution_genesis
        || cfg.chain_id != policy.network.chain_id
        || cfg.semantic_profile_hash != policy.network.semantic_profile_hash
        || hex(&policy.network.receipt_rule) != RECEIPT_RULE_V2
        || policy.planner.len() != 40
        || !policy
            .planner
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || policy.emitter_digest == [0; 32]
        || policy.seal_spacing_blocks >= 1 << 53
        || measured.bounds["assetClass"] != "erc20-exact"
        || (measured.bounds["ordinaryAttempts"] == 1) == measured.ordinary_ranges.is_empty()
        || measured.payout_logs != json!([{"topics": 3, "dataLength": 32}])
        || !(21_001..=24_000_000).contains(&gas)
        || !(68..=393_216).contains(&calldata_bytes)
        || !(69..=524_288).contains(&signed_bytes)
        || ingress_value("peerSignedBytes")? < signed_bytes as u64
        || !(signed_bytes as u64..=1_048_576).contains(&ingress_value("frameBytes")?)
    {
        return Err(inconsistent().into());
    }
    let (ranges, caps) = measured
        .ranges
        .iter()
        .map(issuer_row)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(inconsistent)?
        .into_iter()
        .unzip();
    let calibration = IssuerCalibration {
        pins: erc20.pins,
        runtime: identity.recovery_runtime,
        vault_runtime: identity.vault_runtime,
        ranges,
        caps,
    };
    let max_bid = (BigUint::from(1u8) << 256usize) - BigUint::from(1u8);
    let limits = RecoveryLimits {
        gas,
        signed_bytes,
        calldata_bytes,
        chain_id: cfg.chain_id,
        max_nonce: u64::MAX,
        max_fee_per_gas: max_bid.clone(),
        max_priority_fee_per_gas: max_bid,
        max_transaction_fee: None,
        balance: BigUint::default(),
        fee_budget: BigUint::default(),
    };
    let binding = json!({
        "genesis": hex(&cfg.execution_genesis), "gammaSha256": hex(&Sha256::digest(&identity.gamma)),
        "vaultRuntime": hex(&identity.vault_runtime), "sealSpacingBlocks": policy.seal_spacing_blocks,
        "verifierRuntime": hex(&cfg.verifier_code_hash), "recoveryRuntime": hex(&identity.recovery_runtime),
        "recoveryPins": hex(&erc20.pins), "profileSha256": hex(&cfg.semantic_profile_hash),
        "specification": HOLDER_TERMS_SPECIFICATION.into_iter().collect::<BTreeMap<_, _>>(),
        "calibrationSha256": hex(&release_json_digest(&json!({"ranges": measured.ranges, "ordinaryRanges": measured.ordinary_ranges}))?),
        "admissionBoundsSha256": hex(&release_json_digest(&measured.bounds)?),
        "blockPolicySha256": hex(&Sha256::digest(&policy.generation_profile)), "receiptRule": RECEIPT_RULE_V2,
        "emitterDigest": hex(&policy.emitter_digest), "token": hex(&erc20.token), "tokenRuntime": hex(&identity.token_runtime),
        "walletRevision": policy.planner, "receiptCodec": "cancun-protected-4083",
        "authorityCodec": "b1-16-128-65-256-32", "ingress": ingress,
    });
    let digest = release_json_digest(&binding)?;
    let envelope = json!({"schema": B1_ADMISSION_SCHEMA, "qualification": "qualified", "binding": binding, "bounds": measured.bounds});
    let batch = measured.bounds["advanceBatch"]
        .as_u64()
        .ok_or_else(inconsistent)? as usize;
    let reserve_segments = measured.bounds["reserveSegments"]
        .as_u64()
        .ok_or_else(inconsistent)?;
    let release = HolderReleaseAdmission::from_envelope(&envelope, digest)?
        .with_generation_profile(policy.generation_profile.clone());
    release.check_generation_profile()?;
    if calibration
        .caps
        .iter()
        .any(|&(gas, bytes)| gas > limits.gas || bytes > limits.signed_bytes)
        || ![0, B1_RECEIPT_BYTES].into_iter().all(|receipt| {
            calibration.ranges.iter().any(|row| {
                row.max.entry == RecoveryEntry::Run
                    && row.max.operations == 1
                    && row.max.receipt_bytes == receipt
                    && quote_erc20_recovery(row.max, &calibration, &limits).is_some()
            })
        })
        || !check_issuer_gap_ranges(cfg.k, batch, &calibration, &limits)
    {
        return fail_d(
            Rule::CapacityPreflight,
            "issuer token: measured limits do not cover the required recovery calls",
        );
    }
    let deployment = RecoveryDeployment {
        salt: erc20.generation,
        recovery: identity.recovery,
        runtime_hash: identity.recovery_runtime,
        vault_runtime_hash: Some(identity.vault_runtime),
        pins: erc20.pins,
    };
    Ok(IssuerAdmission {
        envelope,
        binding: digest,
        reserve_segments,
        calldata_bytes,
        deployment,
        release,
        calibration,
        network_limits: limits,
    })
}
