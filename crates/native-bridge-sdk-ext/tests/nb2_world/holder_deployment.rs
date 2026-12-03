use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use native_bridge_sdk_ext::nb2::abi::address_word;
use native_bridge_sdk_ext::nb2::bridge::{
    B1Drain, B1PayerRenewal, B1SettlementLimits, BridgeOptions, Erc20ActivationPins,
    Erc20RecoveryCheckpoint, Erc20ReturnRecovery, HolderReleaseAdmission, NativeBridgeV2,
    ReconcileResult, RestoredConsent, HOLDER_COMMITMENT_SPECIFICATION,
};
use native_bridge_sdk_ext::nb2::config::{
    asset_uct, config_identities, encode_config, production_params, Build, Erc20Config,
};
use native_bridge_sdk_ext::nb2::crypto::{he, hu, sign_recoverable};
use native_bridge_sdk_ext::nb2::deposit::{
    deposit_salt, deposited_data, encode_receipt_backing, first_owner_of, rho_of, topic,
    ReceiptBacking,
};
use native_bridge_sdk_ext::nb2::errors::{Error, Rule, WalletReason};
use native_bridge_sdk_ext::nb2::evm::{decode_signed_tx, sign_tx, EvmSigner, TxRequest};
use native_bridge_sdk_ext::nb2::gas::{GasModel, RedeemShape};
use native_bridge_sdk_ext::nb2::header::bind_header;
use native_bridge_sdk_ext::nb2::journal::{
    b1_burn_mask, hex, unhex, Journal, JournalStore, ReturnRecord,
};
use native_bridge_sdk_ext::nb2::mpt::mpt_verify;
use native_bridge_sdk_ext::nb2::recovery::{
    recovery_generation, recovery_rpc_source, GapCursor, GapEntry, GapPacket, GapPredecessor,
    RecoveryAuthority, RecoveryDeployment, RecoverySession,
};
use native_bridge_sdk_ext::nb2::recovery_cost::{
    Erc20SigningBounds, RecoveryBacklog, RecoveryCalibration, RecoveryCalibrationRange,
    RecoveryEntry, RecoveryLimits, RecoveryShape,
};
use native_bridge_sdk_ext::nb2::rlp::rlp_index_key;
use native_bridge_sdk_ext::nb2::rpc::{encode_receipt_json, qty, EvmReader, JsonRpc, RpcError};
use native_bridge_sdk_ext::nb2::segment::{
    encode_history, gap_proof_len, next_head, segment_sealed_data, GapTree,
};
use native_bridge_sdk_ext::nb2::token::{
    burn_predicate, signature_predicate, value_data, MintTx, TransferTx,
};
use native_bridge_sdk_ext::nb2::tokenops::{
    append_transfer, certify_checked, local_owner, mint_request, token_of_mint, transfer_request,
    LocalOwner, OwnerSigner,
};
use native_bridge_sdk_ext::nb2::trust::verify_evm_uc;
use native_bridge_sdk_ext::nb2::util::{arr, hex0x, u256, u256_64};
use native_bridge_sdk_ext::nb2::vaultmodel::{RecipientBehaviour, VaultEvent, VerifierAnswer};
use native_bridge_sdk_ext::nb2::verify::{
    encode_return_data, evidence_of, verdict_abi, verify_return, ReturnData,
};
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::nb2_world::*;

struct CountOwner(LocalOwner, AtomicUsize);

impl OwnerSigner for CountOwner {
    fn public_key(&self) -> [u8; 33] {
        self.0.public_key()
    }
    fn sign_unlock(&self, message: &[u8; 32]) -> core::result::Result<[u8; 65], String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_unlock(message)
    }
}

struct CountPayer<'a>(&'a dyn EvmSigner, AtomicUsize);

impl EvmSigner for CountPayer<'_> {
    fn address(&self) -> [u8; 20] {
        self.0.address()
    }

    fn sign_transaction(&self, request: &TxRequest) -> core::result::Result<Vec<u8>, String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_transaction(request)
    }
}

struct TestGas;

impl GasModel for TestGas {
    fn name(&self) -> &str {
        "holder fixture"
    }
    fn redeem_gas_limit(&self, _: &RedeemShape<'_>) -> Option<u64> {
        Some(1_000_000)
    }
    fn deposit_gas_limit(&self) -> u64 {
        150_000
    }
}

struct Calibration(RecoveryDeployment, Vec<RecoveryCalibrationRange>);

impl RecoveryCalibration for Calibration {
    fn pins(&self) -> [u8; 32] {
        self.0.pins
    }
    fn runtime_hash(&self) -> [u8; 32] {
        self.0.runtime_hash
    }
    fn vault_runtime_hash(&self) -> Option<[u8; 32]> {
        self.0.vault_runtime_hash
    }
    fn ranges(&self) -> &[RecoveryCalibrationRange] {
        &self.1
    }
}

fn sel(name: &str) -> [u8; 4] {
    arr(&he(&[name.as_bytes()])[..4])
}

fn world(wuct: bool) -> (World, RecoveryDeployment) {
    let root = Arc::new(make_root(4));
    let mut cfg = make_config(&root, 64, 16);
    let factory = [0x41; 20];
    let token = [0x42; 20];
    let token_word = address_word(&token);
    let generation = [0x43; 32];
    let graph_pins = [0x44; 32];
    let vault_template = [0x45; 32];
    let recovery_template = [0x46; 32];
    let predict =
        |salt: &[u8; 32], init: &[u8; 32]| arr::<20>(&he(&[&[0xff], &factory, salt, init])[12..]);
    let recovery = if wuct {
        predict(&he(&[&token_word]), &recovery_template)
    } else {
        [0x47; 20]
    };
    let verifier_code = vec![0x60, 0x48];
    cfg.verifier_code_hash = he(&[&verifier_code]);
    if wuct {
        cfg.vault = predict(&token_word, &vault_template);
        cfg.erc20 = Some(Erc20Config {
            token,
            generation,
            pins: graph_pins,
        });
    }
    cfg.execution_genesis =
        FakeChain::create(root.clone(), cfg.clone()).with(|chain| chain.blocks[0].hash);
    (cfg.asset, cfg.ty, cfg.aid) = config_identities(&cfg);
    let chain = FakeChain::create(root.clone(), cfg.clone());
    chain.holder_proofs.store(true, Ordering::SeqCst);
    let mut pins = pins_of(&chain);
    pins.build = Build::Production;
    pins.user_gas_limit = 24_000_000;
    let helper = [0x49; 20];
    let registry = [255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let code = [0x60, 0x4a];
    let runtime = he(&[&code]);
    let deployment = RecoveryDeployment {
        salt: generation,
        recovery,
        runtime_hash: runtime,
        pins: graph_pins,
        vault_runtime_hash: Some(pins.vault_runtime_code_hash),
    };
    chain.with(|state| {
        for address in [factory, recovery, helper, registry] {
            state.code.insert(address, code.to_vec());
        }
        if wuct {
            state.code.insert(token, code.to_vec());
        }
        state.code.insert(cfg.verifier, verifier_code);
        state.code.insert(cfg.vault, chain.vault_code.clone());
    });
    let vault = cfg.vault;
    let domain = chain.domain();
    let mut gamma = [
        u256_64(32).as_slice(),
        &u256_64(chain.gamma.len() as u64),
        &chain.gamma,
    ]
    .concat();
    gamma.resize(gamma.len().div_ceil(32) * 32, 0);
    chain.set_pre(Some(Box::new(move |method, params| {
        if method != "eth_call" {
            return None;
        }
        let to = params[0]["to"].as_str()?;
        let data = params[0]["data"].as_str()?;
        let is = |name| data == hex0x(&sel(name));
        let answer = if to == hex0x(&vault) && is("config()") {
            gamma.clone()
        } else if to == hex0x(&vault) && is("RECOVERY()") {
            address_word(&recovery).to_vec()
        } else if to == hex0x(&vault) && is("RECOVERY_RUNTIME()") {
            runtime.to_vec()
        } else if to == hex0x(&vault) && is("RECOVERY_PINS()") {
            graph_pins.to_vec()
        } else if to == hex0x(&vault) && is("RECOVERY_GENERATION()") {
            recovery_generation(&generation, &domain).to_vec()
        } else if to == hex0x(&vault) && wuct && is("state()") {
            vec![0; 192]
        } else if to == hex0x(&vault)
            && data.starts_with(&hex0x(&sel("previewPayout(address,uint256)")))
        {
            return Some(Err(RpcError {
                status: 200,
                code: 3,
                message: "execution reverted".into(),
                data: Some(json!(hex0x(&sel("PayoutPreviewPassed()")))),
            }));
        } else if to == hex0x(&recovery) && (is("RECEIPTS()") || is("LINEAGE()")) {
            address_word(&helper).to_vec()
        } else if to == hex0x(&recovery)
            && (is("RECEIPTS_HASH()") || is("LINEAGE_HASH()") || is("REGISTRY_HASH()"))
        {
            runtime.to_vec()
        } else if to == hex0x(&factory) && data.starts_with(&hex0x(&sel("config(address)"))) {
            gamma.clone()
        } else if to == hex0x(&factory) && is("VAULT_INITCODE_HASH()") {
            vault_template.to_vec()
        } else if to == hex0x(&factory) && is("RECOVERY_INITCODE_HASH()") {
            recovery_template.to_vec()
        } else if to == hex0x(&factory) && is("GENERATION()") {
            generation.to_vec()
        } else if to == hex0x(&factory) && is("PINS()") {
            graph_pins.to_vec()
        } else {
            return None;
        };
        Some(Ok(json!(hex0x(&answer))))
    })));
    if wuct {
        let tx = [0x4b; 32];
        pins.deployment_block = chain.mine_external_logs(
            factory,
            tx,
            vec![Log {
                address: factory.to_vec(),
                topics: [
                    topic::erc20_activated(),
                    token_word,
                    address_word(&vault),
                    address_word(&recovery),
                ]
                .into_iter()
                .map(|word| word.to_vec())
                .collect(),
                data: [domain, pins.vault_runtime_code_hash, runtime].concat(),
            }],
        );
        pins.erc20 = Some(Erc20ActivationPins {
            factory,
            factory_runtime_hash: runtime,
            vault_initcode_hash: vault_template,
            recovery_initcode_hash: recovery_template,
            activation_tx: tx,
            funding_qualified: true,
        });
    }
    let agg = Arc::new(FakeAggregator::new(root.clone()));
    (
        World {
            root,
            cfg,
            chain,
            agg,
            pins,
        },
        deployment,
    )
}

fn mint(world: &World, bridge: &NativeBridgeV2, owner: &CountOwner) -> Vec<u8> {
    let amount = 100u64.into();
    let domain = bridge.domain;
    let secret = [0x50; 32];
    let tx = [0x51; 32];
    let mut topics = vec![topic::deposited(), u256_64(1)];
    if let Some(erc20) = &world.cfg.erc20 {
        topics[0] = topic::erc20_deposited();
        topics.push(address_word(&erc20.token));
    }
    let rho = rho_of(&domain, &secret);
    let first_owner = first_owner_of(&owner.public_key());
    world
        .chain
        .with(|state| state.vault.deposit(&amount, &first_owner, &rho).unwrap());
    world.chain.mine_external_logs(
        [0x52; 20],
        tx,
        vec![Log {
            address: world.cfg.vault.to_vec(),
            topics: topics.iter().map(|word| word.to_vec()).collect(),
            data: deposited_data(&domain, &amount, &rho, &first_owner),
        }],
    );
    let proof = bridge
        .evm
        .receipt_proof(&tx, &world.cfg.vault, &topics[0])
        .unwrap();
    let reason = encode_receipt_backing(&ReceiptBacking {
        d: domain,
        n: 1,
        r: secret,
        proof: proof.proof,
    });
    let mint = mint_request(&MintTx {
        network: world.cfg.network,
        recipient: signature_predicate(&owner.public_key()),
        salt: deposit_salt(&domain, 1, &secret).to_vec(),
        ty: world.cfg.ty.to_vec(),
        justification: Some(reason),
        data: Some(value_data(&world.cfg.aid, &amount)),
        deadline: None,
    })
    .unwrap();
    token_of_mint(&mint.tx, &certify_checked(&*world.agg, &mint.cd).unwrap())
}

/// Burn another holder return in an identical, independent world. Its session is valid under
/// the same configuration, trust and deployment, but belongs to another return.
fn foreign_burn(wuct: bool) -> Vec<u8> {
    let (world, deployment) = world(wuct);
    let store = World::store();
    let clock_offset = Arc::new(AtomicU64::new(0));
    let owner = CountOwner(local_owner(&key("foreign owner")), AtomicUsize::new(0));
    let payer = world.evm_account("foreign payer");
    world.chain.with(|state| {
        state.nonces.insert(payer.address(), 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    let bridge = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        9,
        &clock_offset,
    );
    let token = mint(&world, &bridge, &owner);
    let reference = world
        .chain
        .with(|state| state.blocks[state.blocks.len() - 2].header.number_u64());
    let bridge = open(
        &world,
        store,
        release(&world, &deployment, 90, Some(reference)),
        &deployment,
        9,
        &clock_offset,
    );
    let plan = bridge
        .plan_return(&token, &payer.address(), &payer.address(), None)
        .unwrap();
    bridge.burn(&plan.return_id, &owner).unwrap();
    let record = bridge.journal.ret(&hex(&plan.return_id)).unwrap().unwrap();
    unhex(record.burned.as_deref().unwrap()).unwrap()
}

fn release(
    world: &World,
    deployment: &RecoveryDeployment,
    max_blocks: u64,
    reference: Option<u64>,
) -> HolderReleaseAdmission {
    release_with_arrivals(world, deployment, max_blocks, reference, 0)
}

fn release_with_arrivals(
    world: &World,
    deployment: &RecoveryDeployment,
    max_blocks: u64,
    reference: Option<u64>,
    per_period: u64,
) -> HolderReleaseAdmission {
    let (fee, peak) = deployment_envelopes(world, deployment, max_blocks, reference, per_period);
    HolderReleaseAdmission::from_deployment_envelopes(&fee, &peak, digest(&fee["binding"]))
        .unwrap()
        .with_generation_profile(GENERATION_PROFILE.to_vec())
}

fn digest(value: &Value) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(value).unwrap()).into()
}

const GENERATION_PROFILE: &[u8] = include_bytes!("../../../../tests/nb2-journal/b1-profile.json");

fn deployment_envelopes(
    world: &World,
    deployment: &RecoveryDeployment,
    max_blocks: u64,
    reference: Option<u64>,
    per_period: u64,
) -> (Value, Value) {
    let evm = EvmReader::new(world.chain.clone());
    let (parent, hash, _) = evm
        .certified_vault_segment(
            &world.cfg,
            &world.root.trust,
            &world.pins.vault_runtime_code_hash,
            reference,
        )
        .unwrap();
    let wuct = world.cfg.erc20.is_some();
    let through = parent.number_u64() + 1579;
    let fee = json!({
        "assetClass": if wuct { "erc20-exact" } else { "native-eoa" }, "baseFeeRule": "d2-deployment-bound",
        "baseFeeCeilingWei": "2000000", "inclusionTipWei": "100000", "replacementFeeCapWei": "2310001",
        "maxReplacementsPerNonce": 1, "ordinaryAttempts": if wuct {0} else {1},
        "maxCalls": 80, "maxBlocks": max_blocks, "maxTimeMs": 15_000,
        "maxBlocksInWindow": {"burst": 80, "periodMs": 1000, "perPeriod": 0},
        "erc20Reference": {"block": parent.number_u64(), "blockHash": hex(&hash), "baseFeeWei": "7", "throughBlock": through,
            "ordinaryGasCapacity": 60_000_000, "liveFeeWei": "0", "liveTipWei": "0",
            "d2": [{"throughBlock": through, "maxOrdinaryGas": 30_000_000, "floorWei": "7", "denominator": 8}]},
    });
    let peak = json!({
        "holderWindowMs": 1000, "observationAgeMs": 12_000, "serviceHorizonMs": 15_000,
        "advanceMs": 1, "ordinaryMs": 1, "restoreMs": 0, "burnMs": 1, "importMs": 0,
        "refreshMs": 0, "finalMs": 1, "runMs": 1, "maxRunCalls": 16, "advanceBatch": 3,
        "arrivals": {"burst": 0, "periodMs": 1000, "perPeriod": per_period},
    });
    let token = world.cfg.erc20.as_ref().map(|erc20| erc20.token);
    let binding = json!({
        "admissionBoundsSha256": hex(&digest(&json!({"fee": fee, "peak": peak}))),
        "genesis": hex(&world.cfg.execution_genesis),
        "gammaSha256": hex(&Sha256::digest(&world.pins.gamma)),
        "vaultRuntime": hex(&world.pins.vault_runtime_code_hash),
        "sealSpacingBlocks": world.pins.seal_spacing_blocks,
        "verifierRuntime": hex(&world.cfg.verifier_code_hash),
        "profileSha256": hex(&world.cfg.semantic_profile_hash),
        "blockPolicySha256": hex(&Sha256::digest(GENERATION_PROFILE)),
        "recoveryRuntime": hex(&deployment.runtime_hash),
        "recoveryPins": hex(&deployment.pins),
        "token": token.map(|token| hex(&token)),
        "tokenRuntime": token.map(|token| hex(&he(&[&evm.code(&token).unwrap()]))),
    });
    (
        json!({"schema": "unicity-nb2-fee-v1", "qualification": "qualified", "binding": binding, "bounds": fee}),
        json!({"schema": "unicity-nb2-peak-v1", "qualification": "qualified", "binding": binding, "bounds": peak}),
    )
}

fn open(
    world: &World,
    store: Arc<dyn JournalStore>,
    release: HolderReleaseAdmission,
    deployment: &RecoveryDeployment,
    caller_attempts: u64,
    clock_offset: &Arc<AtomicU64>,
) -> NativeBridgeV2 {
    NativeBridgeV2::open(holder_options(
        world,
        store,
        release,
        deployment,
        caller_attempts,
        clock_offset,
    ))
    .unwrap()
}

fn holder_options(
    world: &World,
    store: Arc<dyn JournalStore>,
    release: HolderReleaseAdmission,
    deployment: &RecoveryDeployment,
    caller_attempts: u64,
    clock_offset: &Arc<AtomicU64>,
) -> BridgeOptions {
    let mut opts = world.options("holder", store);
    opts.backup_holder_return = Some(Box::new(|_| Ok(())));
    opts.show_holder_price = Some(Box::new(|_| Ok(())));
    opts.release_specification = Some(
        HOLDER_COMMITMENT_SPECIFICATION
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    );
    let chain = world.chain.clone();
    let offset = clock_offset.clone();
    opts.now = Some(Box::new(move || {
        chain.with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000)
            + offset.load(Ordering::SeqCst)
    }));
    opts.gas = Some(Box::new(TestGas));
    let row = |entry, operations, gaps| RecoveryCalibrationRange {
        min_receipt_bytes: 0,
        max: RecoveryShape {
            entry,
            operations,
            gaps,
            receipt_bytes: 26_489,
            calldata_bytes: 393_216,
            pages: 32,
            opening_bytes: 393_216,
        },
        execution: 1_000_000,
    };
    let rows = (1..=16)
        .map(|n| row(RecoveryEntry::Run, n, 0))
        .chain((1..=3).map(|n| row(RecoveryEntry::AdvanceGaps, 0, n)))
        .chain((0..3).map(|n| row(RecoveryEntry::RedeemRecovered, 0, n)))
        .collect();
    opts.erc20_return_recovery = Some(Erc20ReturnRecovery {
        deployment: deployment.clone(),
        calibration: Box::new(Calibration(deployment.clone(), rows)),
        signing_bounds: Erc20SigningBounds {
            fee_window_ms: 15_000,
            progress_window_ms: 0,
            max_run_calls: 0,
            advance_window_ms: 0,
        },
        // These upstream values deliberately differ from the authenticated release.
        ordinary_attempts: Some((caller_attempts, 1)),
        observation_age_ms: 0,
        holder_release: Some(release),
        backlog: RecoveryBacklog {
            signed_start: 0,
            observed: 0,
            during_progress: 0,
            peak_seals: 0,
            elapsed_ms: 0,
            receipt_p99_ms: 0,
            advance_peak_seals: 0,
            final_inclusion_ms: 0,
            final_peak_seals: 0,
            qualified_for_ms: 0,
            holder_window_ms: 0,
            holder_window_seals: 0,
            progress_window_ms: 0,
            advance_batch: None,
        },
        limits: RecoveryLimits {
            signed_bytes: 524_288,
            calldata_bytes: 393_216,
            gas: 24_000_000,
            chain_id: world.cfg.chain_id,
            max_nonce: 255,
            max_fee_per_gas: 2_310_001u64.into(),
            max_priority_fee_per_gas: 110_001u64.into(),
            max_transaction_fee: None,
            balance: u64::MAX.into(),
            fee_budget: u64::MAX.into(),
        },
    });
    opts
}

#[test]
fn deployment_bound_burn_requires_the_pinned_d2_policy_and_generation_capacity() {
    let (world, deployment) = world(false);
    let store = World::store();
    let clock_offset = Arc::new(AtomicU64::new(0));
    let owner = CountOwner(local_owner(&key("D2 holder")), AtomicUsize::new(0));
    let payer = world.evm_account("D2 payer").address();
    world.chain.with(|state| {
        state.nonces.insert(payer, 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    world.chain.set_balance(&payer, u64::MAX.into());
    let open_with = |release| {
        open(
            &world,
            store.clone(),
            release,
            &deployment,
            0,
            &clock_offset,
        )
    };
    let valid = open_with(release(&world, &deployment, 90, None));
    let token = mint(&world, &valid, &owner);
    let plan = valid.plan_return(&token, &payer, &payer, None).unwrap();
    let (fee, peak) = deployment_envelopes(&world, &deployment, 90, None, 0);
    let wrong_profile =
        br#"{"maxGas":182732739,"systemGas":124732739,"forcedGas":0,"ordinaryCapacity":58000000}"#;
    let mismatched_reservation =
        br#"{"maxGas":184732739,"systemGas":124732739,"forcedGas":100000,"ordinaryCapacity":60000000}"#;
    for (profile, denominator, capacity, rebind, message) in [
        (
            Some(GENERATION_PROFILE),
            9,
            60_000_000,
            false,
            "D2 denominator must be 8",
        ),
        (
            Some(GENERATION_PROFILE),
            8,
            58_000_000,
            false,
            "ordinary gas capacity differs",
        ),
        (
            Some(wrong_profile.as_slice()),
            8,
            58_000_000,
            true,
            "ordinary gas capacity differs",
        ),
        (
            Some(mismatched_reservation.as_slice()),
            8,
            60_000_000,
            true,
            "ordinary gas capacity differs",
        ),
        (
            Some(wrong_profile.as_slice()),
            8,
            60_000_000,
            false,
            "mismatched B1 generation profile",
        ),
        (
            None,
            8,
            60_000_000,
            false,
            "missing or mismatched B1 generation profile",
        ),
    ] {
        let (mut fee, mut peak) = (fee.clone(), peak.clone());
        let reference = &mut fee["bounds"]["erc20Reference"];
        let mut later = reference["d2"][0].clone();
        reference["d2"][0]["throughBlock"] = json!(reference["throughBlock"].as_u64().unwrap() - 1);
        later["denominator"] = json!(denominator);
        reference["d2"].as_array_mut().unwrap().push(later);
        reference["ordinaryGasCapacity"] = json!(capacity);
        if rebind {
            fee["binding"]["blockPolicySha256"] = json!(hex(&Sha256::digest(profile.unwrap())));
        }
        fee["binding"]["admissionBoundsSha256"] = json!(hex(&digest(
            &json!({"fee": fee["bounds"], "peak": peak["bounds"]})
        )));
        peak["binding"] = fee["binding"].clone();
        let release =
            HolderReleaseAdmission::from_deployment_envelopes(&fee, &peak, digest(&fee["binding"]))
                .unwrap();
        let release = match profile {
            Some(profile) => release.with_generation_profile(profile.to_vec()),
            None => release,
        };
        let bridge = open_with(release);
        let plan_error = bridge
            .plan_return(&token, &payer, &payer, None)
            .unwrap_err();
        let burn_error = bridge.burn(&plan.return_id, &owner).unwrap_err();
        for error in [plan_error, burn_error] {
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(error.to_string().contains(message), "{error}");
        }
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
        assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
    }
    let matching_reservation =
        br#"{"maxGas":184832739,"systemGas":124732739,"forcedGas":100000,"ordinaryCapacity":60000000}"#;
    let (mut fee, mut peak) = (fee, peak);
    fee["binding"]["blockPolicySha256"] = json!(hex(&Sha256::digest(matching_reservation)));
    peak["binding"] = fee["binding"].clone();
    let release =
        HolderReleaseAdmission::from_deployment_envelopes(&fee, &peak, digest(&fee["binding"]))
            .unwrap()
            .with_generation_profile(matching_reservation.to_vec());
    let bridge = open_with(release);
    let plan = bridge.plan_return(&token, &payer, &payer, None).unwrap();
    bridge.burn(&plan.return_id, &owner).unwrap();
    assert_eq!(owner.1.load(Ordering::SeqCst), 1);
}

#[test]
fn foreign_release_with_its_own_digest_is_refused_before_burn_signing() {
    for wuct in [false, true] {
        let (world, deployment) = world(wuct);
        let store = World::store();
        let clock_offset = Arc::new(AtomicU64::new(0));
        let owner = CountOwner(local_owner(&key("holder owner")), AtomicUsize::new(0));
        let payer = world.evm_account("holder payer").address();
        world.chain.with(|state| {
            state.nonces.insert(payer, 1);
            world.chain.mine(state, vec![]);
            world.chain.mine(state, vec![]);
        });
        let open_with = |release| {
            open(
                &world,
                store.clone(),
                release,
                &deployment,
                9,
                &clock_offset,
            )
        };
        let bridge = open_with(release(&world, &deployment, 90, None));
        let token = mint(&world, &bridge, &owner);
        let (fee, peak) = deployment_envelopes(&world, &deployment, 90, None, 0);
        let approved =
            HolderReleaseAdmission::from_deployment_envelopes(&fee, &peak, digest(&fee["binding"]))
                .unwrap()
                .with_generation_profile(GENERATION_PROFILE.to_vec());
        let bridge = open_with(approved);
        let plan = bridge.plan_return(&token, &payer, &payer, None).unwrap();

        let mut foreign_config = world.cfg.clone();
        foreign_config.vault[0] ^= 1;
        let mut foreign_runtime = world.pins.vault_runtime_code_hash;
        foreign_runtime[0] ^= 1;
        for (field, value) in [
            (
                "gammaSha256",
                hex(&Sha256::digest(encode_config(&foreign_config))),
            ),
            ("vaultRuntime", hex(&foreign_runtime)),
        ] {
            let (mut fee, mut peak) = (fee.clone(), peak.clone());
            fee["binding"][field] = json!(value);
            peak["binding"] = fee["binding"].clone();
            let foreign = HolderReleaseAdmission::from_deployment_envelopes(
                &fee,
                &peak,
                digest(&fee["binding"]),
            )
            .unwrap()
            .with_generation_profile(GENERATION_PROFILE.to_vec());
            let bridge = open_with(foreign);
            let plan_error = bridge
                .plan_return(&token, &payer, &payer, None)
                .unwrap_err();
            let burn_error = bridge.burn(&plan.return_id, &owner).unwrap_err();
            for error in [plan_error, burn_error] {
                assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
                assert!(
                    error
                        .to_string()
                        .contains("binding differs from the deployment"),
                    "{error}"
                );
            }
            assert_eq!(owner.1.load(Ordering::SeqCst), 0);
            assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
        }
    }
}

#[test]
fn holder_admission_requires_its_deployment_binding_and_resumes_signed_work() {
    let (world, deployment) = world(false);
    let store = World::store();
    let clock_offset = Arc::new(AtomicU64::new(0));
    let owner = CountOwner(local_owner(&key("bound holder")), AtomicUsize::new(0));
    let payer = world.evm_account("bound payer").address();
    world.chain.set_balance(&payer, BigUint::from(10u8).pow(30));
    world.chain.with(|state| {
        state.nonces.insert(payer, 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    let opening = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &clock_offset,
    );
    let token = mint(&world, &opening, &owner);
    let reference = world
        .chain
        .with(|state| state.blocks[state.blocks.len() - 2].header.number_u64());
    let options = |binding: Option<Value>| {
        let mut release = release(&world, &deployment, 90, Some(reference));
        release.deployment_binding = binding;
        holder_options(
            &world,
            store.clone(),
            release,
            &deployment,
            0,
            &clock_offset,
        )
    };
    let binding =
        deployment_envelopes(&world, &deployment, 90, Some(reference), 0).0["binding"].clone();
    let mut opts = options(Some(binding.clone()));
    opts.backup_holder_return = Some(Box::new(|_| Err(Error::Other("backup paused".into()))));
    let approved = NativeBridgeV2::open(opts).unwrap();
    let plan = approved.plan_return(&token, &payer, &payer, None).unwrap();

    let mut foreign = binding;
    foreign["vaultRuntime"] = json!(hex(&[0x91; 32]));
    for (binding, detail) in [
        (None, "lacks its deployment binding"),
        (Some(foreign), "binding differs from the pinned digest"),
    ] {
        let bridge = NativeBridgeV2::open(options(binding)).unwrap();
        for error in [
            bridge
                .plan_return(&token, &payer, &payer, None)
                .unwrap_err(),
            bridge.burn(&plan.return_id, &owner).unwrap_err(),
        ] {
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(error.to_string().contains(detail), "{error}");
        }
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
        assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
    }

    let error = approved.burn(&plan.return_id, &owner).unwrap_err();
    assert!(error.to_string().contains("backup paused"), "{error}");
    assert_eq!(owner.1.load(Ordering::SeqCst), 1);
    let resumed = NativeBridgeV2::open(options(None)).unwrap();
    resumed.burn(&plan.return_id, &owner).unwrap();
    assert_eq!(owner.1.load(Ordering::SeqCst), 1);
    assert!(
        resumed
            .quote_restored_holder_work(&plan.return_id, &[])
            .unwrap()
            .calls
            > 0
    );
}

#[test]
fn native_holder_admission_checks_rpc_block_zero_again_before_signing() {
    let (world, deployment) = world(false);
    let store = World::store();
    let owner = CountOwner(local_owner(&key("native holder")), AtomicUsize::new(0));
    let payer = world.evm_account("native payer").address();
    world.chain.with(|state| {
        state.nonces.insert(payer, 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    let bridge = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &Arc::new(AtomicU64::new(0)),
    );
    let token = mint(&world, &bridge, &owner);
    let plan = bridge.plan_return(&token, &payer, &payer, None).unwrap();

    for missing in [false, true] {
        world
            .chain
            .set_post(Some(Box::new(move |method, params, mut answer| {
                if method == "eth_getBlockByNumber" && params[0] == "0x0" {
                    if missing {
                        return Value::Null;
                    }
                    // Keep the advertised hash and change the header that determines it.
                    answer["extraData"] = json!("0x01");
                }
                answer
            })));
        for error in [
            bridge
                .plan_return(&token, &payer, &payer, None)
                .unwrap_err(),
            bridge.burn(&plan.return_id, &owner).unwrap_err(),
        ] {
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(
                error
                    .to_string()
                    .contains("RPC execution genesis differs from the release"),
                "{error}"
            );
        }
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
        assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
    }
    world.chain.set_post(None);
    bridge.burn(&plan.return_id, &owner).unwrap();
    assert_eq!(owner.1.load(Ordering::SeqCst), 1);
}

#[test]
fn legacy_holder_release_requires_an_authenticated_zero_spacing_before_the_first_seal() {
    let (world, deployment) = world(false);
    let store = World::store();
    let clock_offset = Arc::new(AtomicU64::new(0));
    let owner = CountOwner(local_owner(&key("unsealed owner")), AtomicUsize::new(0));
    let payer = world.evm_account("unsealed payer").address();
    world.chain.with(|state| {
        state.nonces.insert(payer, 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    world.chain.set_balance(&payer, u64::MAX.into());
    let unpaced = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &clock_offset,
    );
    let token = mint(&world, &unpaced, &owner);
    let admitted = unpaced.plan_return(&token, &payer, &payer, None).unwrap();
    assert_eq!(admitted.c_obs, 0);

    let (mut fee, mut peak) = deployment_envelopes(&world, &deployment, 90, None, 0);
    fee["binding"]["sealSpacingBlocks"] = json!(11);
    peak["binding"] = fee["binding"].clone();
    for (spacing, detail) in [
        (Some(11), "holder policy seal spacing differs"),
        (
            Some(0),
            "lacks matching authenticated deployment seal spacing",
        ),
        (None, "lacks matching authenticated deployment seal spacing"),
    ] {
        let release =
            HolderReleaseAdmission::from_deployment_envelopes(&fee, &peak, digest(&fee["binding"]))
                .unwrap()
                .with_generation_profile(GENERATION_PROFILE.to_vec());
        let mut opts = holder_options(
            &world,
            store.clone(),
            release,
            &deployment,
            0,
            &clock_offset,
        );
        opts.pins.seal_spacing_blocks = spacing;
        let bridge = NativeBridgeV2::open(opts).unwrap();
        let planning = bridge.plan_return(&token, &payer, &payer, None);
        let burn = bridge.burn(&admitted.return_id, &owner);
        for error in [planning.unwrap_err(), burn.unwrap_err()] {
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(error.to_string().contains(detail), "{error}");
        }
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
    }
    unpaced.burn(&admitted.return_id, &owner).unwrap();
    assert_eq!(owner.1.load(Ordering::SeqCst), 1);
}

#[test]
fn legacy_holder_release_refuses_certified_pacing_before_burn() {
    let (world, deployment) = world(false);
    let store = World::store();
    let owner = CountOwner(local_owner(&key("pacing owner")), AtomicUsize::new(0));
    let payer = world.evm_account("pacing payer").address();
    world.chain.with(|state| {
        state.nonces.insert(payer, 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    world.chain.set_balance(&payer, u64::MAX.into());
    let bridge = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &Arc::new(AtomicU64::new(0)),
    );
    let token = mint(&world, &bridge, &owner);
    let plan = || bridge.plan_return(&token, &payer, &payer, None);
    let admitted = plan().unwrap();

    // The first seal becomes certified after planning and before the owner can sign.
    let ids: Vec<_> = (1..=world.cfg.k).map(u256_64).collect();
    let root = GapTree::build(&ids).unwrap().root();
    let (before, after) = world.chain.with(|state| {
        let vault = state.vault.state();
        let after = next_head(&bridge.domain, 0, &vault.head, &root);
        state
            .vault
            .set_state(
                vault.deposits,
                1,
                0,
                vault.outstanding,
                after,
                vault.head,
                &[],
                &ids,
            )
            .unwrap();
        world
            .chain
            .holder_last_seal
            .store(state.blocks.len() as u64, Ordering::SeqCst);
        (vault.head, after)
    });
    world.chain.mine_external_logs(
        payer,
        [0x73; 32],
        vec![Log {
            address: world.cfg.vault.to_vec(),
            topics: vec![topic::segment_sealed().to_vec(), u256_64(0).to_vec()],
            data: segment_sealed_data(&before, &after, &ids),
        }],
    );

    for error in [
        plan().unwrap_err(),
        bridge.burn(&admitted.return_id, &owner).unwrap_err(),
    ] {
        assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
        assert!(
            error
                .to_string()
                .contains("requires paced settlement terms"),
            "{error}"
        );
    }
    assert_eq!(owner.1.load(Ordering::SeqCst), 0);
    let record = bridge
        .journal
        .ret(&hex(&admitted.return_id))
        .unwrap()
        .unwrap();
    assert_eq!(record.status, "planned");
    assert!(record.burn_tx.is_none());
    assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
}

#[test]
fn public_native_and_wuct_deployment_burn_and_restart_enforce_funding_and_renewal() {
    for wuct in [false, true] {
        let (world, deployment) = world(wuct);
        let store = World::store();
        let clock_offset = Arc::new(AtomicU64::new(0));
        let now = || {
            world
                .chain
                .with(|s| s.blocks[s.blocks.len() - 2].header.timestamp * 1000)
        };
        let owner = CountOwner(local_owner(&key("holder owner")), AtomicUsize::new(0));
        let payer = world.evm_account("holder payer");
        world.chain.with(|state| {
            state.nonces.insert(payer.address(), 1);
        });
        // Mine a certified parent before opening the bridge for the synthetic deposit.
        world.chain.with(|state| {
            world.chain.mine(state, vec![]);
            world.chain.mine(state, vec![]);
        });
        let bridge = open(
            &world,
            store.clone(),
            release(&world, &deployment, 90, None),
            &deployment,
            9,
            &clock_offset,
        );
        let token = mint(&world, &bridge, &owner);
        let reference = world
            .chain
            .with(|state| state.blocks[state.blocks.len() - 2].header.number_u64());
        let approved = || release(&world, &deployment, 90, Some(reference));
        let bridge = open(
            &world,
            store.clone(),
            approved(),
            &deployment,
            9,
            &clock_offset,
        );
        if !wuct {
            let recovery_only = open(
                &world,
                World::store(),
                approved(),
                &deployment,
                0,
                &clock_offset,
            );
            let restricted = recovery_only
                .plan_return(&token, &payer.address(), &payer.address(), None)
                .unwrap();
            assert!(restricted.record.extra["recovery"]["ordinary"].is_null());
        }
        let plan = bridge
            .plan_return(&token, &payer.address(), &payer.address(), None)
            .unwrap();
        let schedule = &plan.record.extra["recovery"];
        assert_eq!(schedule["admission"]["holderWindowMs"], 1000);
        assert_eq!(schedule["admission"]["firstFee"], "2100000");
        assert_eq!(
            schedule["ordinary"]["attemptsBeforeFallback"].as_str(),
            if wuct { None } else { Some("1") }
        );
        let exact: BigUint = schedule["totalFee"].as_str().unwrap().parse().unwrap();
        let calls: u64 = schedule["calls"].as_str().unwrap().parse().unwrap();
        // The current vault still has no seals. Renewal funds the Runs, settlement
        // and any ordinary slot, while the initial burn also reserves Advances.
        let renewed_calls =
            schedule["runCuts"].as_array().unwrap().len() as u64 + 1 + u64::from(!wuct);
        let receipt_bytes = schedule["admission"]["receiptBytes"].as_u64().unwrap() as usize;
        let advance_payload = 42 + 1 + 4 + receipt_bytes + 2 + 32 + 3 * gap_proof_len(world.cfg.k);
        let advance_gas = 1_221_000 + 16 * (68 + advance_payload.next_multiple_of(32));
        let renewed_fee =
            &exact - BigUint::from(advance_gas) * (calls - renewed_calls) * 2_310_001u64;
        let refused = |bridge: &NativeBridgeV2, message: &str| {
            let error = bridge.burn(&plan.return_id, &owner).unwrap_err();
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(owner.1.load(Ordering::SeqCst), 0);
            assert_eq!(
                bridge
                    .journal
                    .ret(&hex(&plan.return_id))
                    .unwrap()
                    .unwrap()
                    .status,
                "planned"
            );
            assert!(store.list("nb2/b1-payer/v1/").unwrap().is_empty());
        };
        world.chain.set_balance(&payer.address(), &exact - 1u8);
        refused(&bridge, "insufficient");
        world.chain.set_balance(&payer.address(), exact.clone());
        let short = open(
            &world,
            store.clone(),
            release(&world, &deployment, 80, Some(reference)),
            &deployment,
            9,
            &clock_offset,
        );
        refused(&short, "does not cover the payout horizon");
        for base in [8, 7] {
            world.chain.holder_base_fee.store(base, Ordering::SeqCst);
            world.chain.with(|state| {
                world.chain.mine(state, vec![]);
                world.chain.mine(state, vec![]);
            });
            if base == 8 {
                refused(&bridge, "certified parent exceeds the D2 projection");
            }
        }
        let journal = store.clone();
        world
            .chain
            .set_post(Some(Box::new(move |method, _, answer| {
                if method == "eth_maxPriorityFeePerGas" {
                    assert!(
                        journal.list("nb2/b1-payer/v1/").unwrap().is_empty(),
                        "remote preflight follows the signing claim"
                    );
                }
                answer
            })));
        bridge.burn(&plan.return_id, &owner).unwrap();
        world.chain.set_post(None);
        assert_eq!(owner.1.load(Ordering::SeqCst), 1);

        let record = bridge.journal.ret(&hex(&plan.return_id)).unwrap().unwrap();
        let window = &record.extra["recovery"]["admission"]["feeWindow"];
        if !wuct {
            let admission = &record.extra["recovery"]["admission"];
            let quoted: u64 = admission["admittedAtMs"].as_str().unwrap().parse().unwrap();
            let deadline = quoted + admission["holderWindowMs"].as_u64().unwrap();
            let offset = clock_offset.clone();
            let expires_in = deadline - now();
            let fees = AtomicUsize::new(0);
            world
                .chain
                .set_post(Some(Box::new(move |method, _, answer| {
                    if method == "eth_maxPriorityFeePerGas"
                        && fees.fetch_add(1, Ordering::SeqCst) == 3
                    {
                        offset.store(expires_in, Ordering::SeqCst);
                    }
                    answer
                })));
            let signer = CountPayer(&payer, AtomicUsize::new(0));
            let error = bridge.submit_redeem(&plan.return_id, &signer).unwrap_err();
            assert!(
                error.to_string().contains("original holder window expired"),
                "{error}"
            );
            assert_eq!(now() + clock_offset.load(Ordering::SeqCst), deadline);
            assert_eq!(signer.1.load(Ordering::SeqCst), 0);
            world.chain.set_post(None);
            clock_offset.store(0, Ordering::SeqCst);
        }
        let initial_terms = || B1PayerRenewal {
            return_id: plan.return_id,
            expires_ms: window["expiresMs"].as_str().unwrap().parse().unwrap(),
            through_block: window["throughBlock"].as_str().unwrap().parse().unwrap(),
            first_tip: 100_000u64.into(),
            base_fee_ceiling_wei: None,
            inclusion_tip_wei: None,
            replacement_fee_cap_wei: None,
            fresh_terms: false,
            settlement: None,
            settlement_nonce: None,
            checkpoint_nonce: None,
            drain: None,
            restored: None,
            max_fee_per_gas: 3_000_000u64.into(),
            max_priority_fee_per_gas: 200_000u64.into(),
            max_nonce: 255,
            fee_budget: exact.clone(),
            max_transaction_fee: None,
            max_replacements_per_nonce: 1,
        };
        let mut terms = initial_terms();
        if !wuct {
            let mut short = initial_terms();
            short.through_block = world
                .chain
                .with(|state| state.blocks.last().unwrap().header.number_u64())
                + 1;
            let signer = CountPayer(&payer, AtomicUsize::new(0));
            let error = bridge
                .submit_redeem_with_renewal(&plan.return_id, &signer, &short)
                .unwrap_err();
            assert!(
                error.to_string().contains("remaining time or blocks"),
                "{error}"
            );
            assert_eq!(signer.1.load(Ordering::SeqCst), 0);
        }
        let request = TxRequest {
            chain_id: world.cfg.chain_id,
            nonce: 1,
            gas: 100_000,
            to: deployment.recovery,
            value: 0u8.into(),
            data: sel("run(bytes)").to_vec(),
            max_fee_per_gas: 0u8.into(),
            max_priority_fee_per_gas: 0u8.into(),
        };
        let result = |b: &NativeBridgeV2, request: &TxRequest, renewal: &B1PayerRenewal| {
            b.holder_recovery_bid(&plan.return_id, request, &[], false, Some(renewal), None)
        };
        let (fee, tip) = result(&bridge, &request, &terms).unwrap();
        assert_eq!(fee, 2_100_000u64.into());
        let competing = |b: &NativeBridgeV2, older: &TxRequest, renewal: &B1PayerRenewal| {
            let older = sign_tx(
                &payer,
                &TxRequest {
                    max_fee_per_gas: fee.clone(),
                    max_priority_fee_per_gas: tip.clone(),
                    ..older.clone()
                },
            )
            .unwrap();
            b.holder_recovery_bid(
                &plan.return_id,
                &request,
                &[&older.raw],
                true,
                Some(renewal),
                None,
            )
        };
        let mut capped = initial_terms();
        capped.max_nonce = request.nonce + calls - 1;
        if !wuct {
            let ordinary = TxRequest {
                to: world.cfg.vault,
                gas: schedule["ordinary"]["gas"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
                data: bridge.build_redeem(&plan.return_id).unwrap().calldata,
                ..request.clone()
            };
            assert!(competing(&bridge, &ordinary, &terms)
                .unwrap_err()
                .to_string()
                .contains("replacement may change only fees"));
            let reopened = open(
                &world,
                store.clone(),
                approved(),
                &deployment,
                0,
                &clock_offset,
            );
            capped.expires_ms = now() + renewed_calls - 1;
            assert!(competing(&reopened, &request, &capped)
                .unwrap_err()
                .to_string()
                .contains("remaining time or blocks"));
            capped.expires_ms += 1;
            assert!(competing(&reopened, &request, &capped).is_ok());
            capped.expires_ms = terms.expires_ms;
        }
        let different_run = TxRequest {
            data: [request.data.as_slice(), &[1]].concat(),
            ..request.clone()
        };
        capped.fee_budget *= 2u8;
        world
            .chain
            .set_balance(&payer.address(), capped.fee_budget.clone());
        let lower_gas = TxRequest {
            gas: request.gas - 1,
            ..request.clone()
        };
        capped.max_nonce = 255;
        let market = Arc::new(AtomicUsize::new(0));
        let market_reads = market.clone();
        world
            .chain
            .set_post(Some(Box::new(move |method, _, answer| {
                if method == "eth_maxPriorityFeePerGas" {
                    market_reads.fetch_add(1, Ordering::SeqCst);
                }
                answer
            })));
        for incumbent in [&different_run, &lower_gas] {
            assert!(competing(&bridge, incumbent, &capped)
                .unwrap_err()
                .to_string()
                .contains("replacement may change only fees"));
        }
        assert_eq!(market.load(Ordering::SeqCst), 0);
        world.chain.set_post(None);
        assert_eq!(
            competing(&bridge, &request, &capped).unwrap().0,
            2_310_001u64.into()
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_at_handoff = reads.clone();
        let last = terms.through_block;
        world
            .chain
            .set_post(Some(Box::new(move |method, _, answer| {
                if method == "eth_maxPriorityFeePerGas" {
                    reads_at_handoff.fetch_add(1, Ordering::SeqCst);
                }
                if method == "eth_blockNumber" && reads_at_handoff.load(Ordering::SeqCst) >= 3 {
                    return json!(format!("0x{last:x}"));
                }
                answer
            })));
        assert!(result(&bridge, &request, &terms).is_err());
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        world.chain.set_post(None);
        terms.max_replacements_per_nonce = 2;
        assert!(result(&bridge, &request, &terms)
            .unwrap_err()
            .to_string()
            .contains("outside the authenticated deployment fee policy"));
        terms.max_replacements_per_nonce = 1;
        let tx = sign_tx(
            &payer,
            &TxRequest {
                max_fee_per_gas: fee.clone(),
                max_priority_fee_per_gas: tip.clone(),
                ..request.clone()
            },
        )
        .unwrap();
        bridge.journal.retain_payer_send(&record, &tx.raw).unwrap();
        world.chain.with(|state| state.pool.push(tx.raw.clone()));
        let reopened = open(
            &world,
            store.clone(),
            approved(),
            &deployment,
            9,
            &clock_offset,
        );
        assert_eq!(
            reopened
                .holder_recovery_bid(
                    &plan.return_id,
                    &request,
                    &[&tx.raw],
                    true,
                    None,
                    Some(tx.hash)
                )
                .unwrap(),
            (fee, tip)
        );
        let (fee, tip) = reopened
            .holder_recovery_bid(
                &plan.return_id,
                &request,
                &[&tx.raw],
                true,
                Some(&terms),
                None,
            )
            .unwrap();
        assert_eq!(fee, 2_310_001u64.into());
        let replacement = sign_tx(
            &payer,
            &TxRequest {
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: tip,
                ..request.clone()
            },
        )
        .unwrap();
        reopened
            .journal
            .retain_payer_send(&record, &replacement.raw)
            .unwrap();
        world.chain.with(|state| {
            state.pool.clear();
            world.chain.mine(state, vec![replacement.raw]);
            assert_eq!(state.blocks.last().unwrap().receipts[0].status, 0);
            world.chain.mine(state, vec![]);
        });
        world.chain.set_balance(&payer.address(), exact.clone());
        let next = TxRequest {
            nonce: 2,
            ..request
        };
        terms.fee_budget = renewed_fee;
        assert!(result(&reopened, &next, &terms)
            .unwrap_err()
            .to_string()
            .contains("fallback exceed"));
        // The losing bid at nonce 1 is not a second liability. The mined failure
        // still costs the greatest exposure at that nonce, with the Run still due.
        terms.fee_budget += 231_000_099_999u64;
        assert!(result(&reopened, &next, &terms).is_err());
        terms.fee_budget += 1u8;
        assert_eq!(
            result(&reopened, &next, &terms).unwrap().0,
            2_100_000u64.into()
        );
        world.chain.with(|state| {
            for _ in 0..16 {
                world.chain.mine(state, vec![]);
            }
        });
        terms.expires_ms += 30_000;
        assert!(result(&reopened, &next, &terms).is_err());
        let maximum = 2_000_000u64;
        terms.fresh_terms = true;
        terms.base_fee_ceiling_wei = Some(maximum);
        terms.inclusion_tip_wei = Some(terms.first_tip.clone());
        terms.replacement_fee_cap_wei = Some(0u8.into());
        terms.max_replacements_per_nonce = 0;
        terms.max_fee_per_gas = BigUint::from(maximum) + &terms.first_tip;
        terms.fee_budget = BigUint::from(10u8).pow(30);
        world
            .chain
            .set_balance(&payer.address(), terms.fee_budget.clone());
        let head = world
            .chain
            .with(|state| state.blocks.last().unwrap().header.number_u64());
        terms.expires_ms = now() + renewed_calls;
        for blocks in [1, 79] {
            terms.through_block = head + blocks;
            assert!(result(&reopened, &next, &terms)
                .unwrap_err()
                .to_string()
                .contains("remaining time or blocks"));
        }
        terms.through_block = head + 80;
        terms.expires_ms -= 1;
        assert!(result(&reopened, &next, &terms)
            .unwrap_err()
            .to_string()
            .contains("remaining time or blocks"));
        terms.expires_ms += 1;
        assert_eq!(
            result(&reopened, &next, &terms).unwrap().0,
            terms.max_fee_per_gas
        );
        terms.expires_ms = now() + 30_000;
        terms.through_block += 8;
        let trust = &world.root.trust;
        let burned = unhex(record.burned.as_deref().unwrap()).unwrap();
        let session = RecoverySession::create(
            &world.chain.gamma,
            &evidence_of(&burned),
            RecoveryAuthority::new(trust.clone(), |_| Ok(())),
            &production_params(),
            deployment.clone(),
        )
        .unwrap();
        let reader = EvmReader::new(world.chain.clone());
        let cuts = record.extra["recovery"]["runCuts"].as_array().unwrap();
        let mut receipts = Vec::new();
        let mut from = 0;
        let mut next_nonce = next.nonce;
        for cut in cuts {
            let count = cut.as_u64().unwrap() as usize;
            let run = session
                .run(
                    from,
                    count,
                    trust,
                    receipts
                        .last()
                        .map(|proof: &Vec<u8>| (receipts.len() as u64, proof.as_slice())),
                )
                .unwrap();
            let mut request = TxRequest {
                nonce: next_nonce,
                data: run.calldata,
                ..next.clone()
            };
            (request.max_fee_per_gas, request.max_priority_fee_per_gas) =
                result(&reopened, &request, &terms).unwrap();
            let signed = sign_tx(&payer, &request).unwrap();
            reopened
                .journal
                .retain_payer_send(&record, &signed.raw)
                .unwrap();
            world.chain.mine_holder_recovery(
                signed.raw,
                vec![Log {
                    address: deployment.recovery.to_vec(),
                    topics: run
                        .event
                        .topics
                        .iter()
                        .map(|topic| topic.to_vec())
                        .collect(),
                    data: run.event.data.clone(),
                }],
            );
            receipts.push(
                recovery_rpc_source(&reader, signed.hash)(&deployment.recovery, &run.event)
                    .unwrap(),
            );
            let checkpoints: Vec<_> = receipts
                .iter()
                .map(|receipt| Erc20RecoveryCheckpoint { receipt, gaps: &[] })
                .collect();
            reopened
                .index_erc20_recovery_progress(&plan.return_id, &checkpoints)
                .unwrap();
            from += count;
            next_nonce += 1;
        }
        let restarted = open(&world, store, approved(), &deployment, 9, &clock_offset);
        let settle = session
            .gaps(
                GapEntry::Redeem,
                trust,
                &GapPredecessor {
                    seq: receipts.len() as u64,
                    receipt: receipts.last().unwrap(),
                    cursor: None,
                },
                &[],
                None,
            )
            .unwrap();
        let mut request = TxRequest {
            nonce: next_nonce,
            to: world.cfg.vault,
            data: settle.calldata,
            ..next
        };
        terms.settlement_nonce = Some(next_nonce);
        (request.max_fee_per_gas, request.max_priority_fee_per_gas) =
            result(&restarted, &request, &terms).unwrap();
        let signed = sign_tx(&payer, &request).unwrap();
        restarted
            .journal
            .retain_payer_send(&record, &signed.raw)
            .unwrap();
        let paid = topic::paid();
        let eta = session.redemption_id();
        let mut verdict = verify_return(
            &world.chain.gamma,
            &evidence_of(&burned),
            trust,
            &production_params(),
        )
        .unwrap();
        assert_eq!(verdict.asset, world.cfg.asset);
        // The fixture uses the native vault model for payout accounting after verifying the asset.
        verdict.asset = asset_uct();
        world.chain.with(|state| {
            state
                .vault
                .redeem(
                    &eta,
                    verdict.min_segment,
                    &[],
                    &VerifierAnswer::Ret(verdict_abi(&verdict)),
                    RecipientBehaviour::Accepts,
                )
                .unwrap();
            assert_eq!(state.vault.state().outstanding, 0u8.into());
        });
        world.chain.mine_holder_recovery(
            signed.raw,
            vec![Log {
                address: world.cfg.vault.to_vec(),
                topics: vec![
                    paid.to_vec(),
                    eta.to_vec(),
                    address_word(&verdict.recipient).to_vec(),
                ],
                data: u256(&verdict.amount).to_vec(),
            }],
        );
        for _ in 0..2 {
            assert!(matches!(restarted.reconcile(&plan.return_id).unwrap(),
                ReconcileResult::Paid { tx_hash, .. } if tx_hash == signed.hash));
        }
        let payouts = world.chain.with(|s| {
            s.blocks
                .iter()
                .flat_map(|b| &b.receipts)
                .flat_map(|r| &r.logs)
                .filter(|l| {
                    l.topics.first().is_some_and(|t| t == &paid)
                        && l.topics.get(1).is_some_and(|t| t == &eta)
                })
                .count()
        });
        assert_eq!(payouts, 1);
        assert_eq!(owner.1.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn fresh_recovery_prices_the_current_certified_backlog() {
    check_fresh_recovery_backlog(0);
}

#[test]
fn fresh_recovery_reserves_seals_arriving_during_remaining_runs() {
    check_fresh_recovery_backlog(1);
}

fn check_fresh_recovery_backlog(per_period: u64) {
    let (world, deployment) = world(true);
    let store = World::store();
    let owner = CountOwner(local_owner(&key("backlog owner")), AtomicUsize::new(0));
    let payer = world.evm_account("backlog payer");
    let clock_offset = Arc::new(AtomicU64::new(0));
    world.chain.with(|state| {
        state.nonces.insert(payer.address(), 1);
        world.chain.mine(state, vec![]);
        world.chain.mine(state, vec![]);
    });
    let bridge = open(
        &world,
        store.clone(),
        release_with_arrivals(&world, &deployment, 90, None, per_period),
        &deployment,
        0,
        &clock_offset,
    );
    let token = mint(&world, &bridge, &owner);
    let rules = release_with_arrivals(&world, &deployment, 90, None, per_period);
    let bridge = open(&world, store, rules, &deployment, 0, &clock_offset);
    let plan = bridge
        .plan_return(&token, &payer.address(), &payer.address(), None)
        .unwrap();
    bridge.burn(&plan.return_id, &owner).unwrap();
    let original = bridge
        .quote_restored_holder_work(&plan.return_id, &[])
        .unwrap();
    let (head, now) = world.chain.with(|state| {
        let vault = state.vault.state();
        state
            .vault
            .set_state(
                vault.deposits,
                if per_period == 0 { 67 } else { 68 },
                0,
                vault.outstanding,
                vault.head,
                vault.previous_head,
                &[],
                &[],
            )
            .unwrap();
        for _ in 0..16 {
            world.chain.mine(state, vec![]);
        }
        let head = state.blocks.last().unwrap().header.number_u64();
        (
            head,
            state.blocks[state.blocks.len() - 2].header.timestamp * 1000,
        )
    });
    let current = bridge
        .quote_restored_holder_work(&plan.return_id, &[])
        .unwrap();
    assert!(current.calls > original.calls);
    assert!(current.total_fee > original.total_fee);
    let maximum = 2_000_000u64;
    let cap = BigUint::from(maximum) + 100_000u64;
    let current_fee = &current.total_fee / 2_310_001u64 * &cap;
    world
        .chain
        .set_balance(&payer.address(), &current_fee * 2u8);
    let mut terms = B1PayerRenewal {
        return_id: plan.return_id,
        expires_ms: now + 30_000,
        through_block: head + 80,
        first_tip: 100_000u64.into(),
        base_fee_ceiling_wei: Some(maximum),
        inclusion_tip_wei: Some(100_000u64.into()),
        replacement_fee_cap_wei: Some(0u8.into()),
        fresh_terms: true,
        settlement: None,
        settlement_nonce: None,
        checkpoint_nonce: None,
        drain: None,
        restored: None,
        max_fee_per_gas: cap.clone(),
        max_priority_fee_per_gas: 100_000u64.into(),
        // With an arrival of one, the 68 uncovered seals already use all
        // 34 Advances (batch three less one arrival per Advance). One more
        // seal during the remaining Run requires a 35th Advance.
        max_nonce: current.calls - u64::from(per_period == 0),
        fee_budget: &current_fee * 2u8,
        max_transaction_fee: None,
        max_replacements_per_nonce: 0,
    };
    let request = TxRequest {
        chain_id: world.cfg.chain_id,
        nonce: 1,
        gas: 100_000,
        to: deployment.recovery,
        value: 0u8.into(),
        data: sel("run(bytes)").to_vec(),
        max_fee_per_gas: 0u8.into(),
        max_priority_fee_per_gas: 0u8.into(),
    };
    let bid = |terms: &B1PayerRenewal| {
        bridge.holder_recovery_bid(&plan.return_id, &request, &[], false, Some(terms), None)
    };
    assert!(bid(&terms)
        .unwrap_err()
        .to_string()
        .contains("fallback nonce slots"));
    terms.max_nonce += 1;
    let advance_fee = (&current.total_fee - &original.total_fee)
        / (current.calls - original.calls)
        / 2_310_001u64
        * &cap;
    let required_fee = current_fee + advance_fee * per_period;
    terms.fee_budget = &required_fee - 1u8;
    assert!(bid(&terms)
        .unwrap_err()
        .to_string()
        .contains("funded holder budget"));
    terms.fee_budget = required_fee;
    assert_eq!(bid(&terms).unwrap().0, cap);
}

/// A portable backup carries no signed fees, so a second copy of the journal starts with an empty fee index.
#[test]
fn a_copied_journal_does_not_restart_a_spent_fee_budget() {
    check_copied_journal(true);
}

#[test]
fn a_run_signed_before_an_interruption_still_counts_on_a_copied_journal() {
    check_copied_journal(false);
}

fn check_copied_journal(retained: bool) {
    let (world, deployment) = world(false);
    let store = World::store();
    let owner = CountOwner(local_owner(&key("copied owner")), AtomicUsize::new(0));
    let payer = world.evm_account("copied holder");
    let relay = world.evm_account("copied relay");
    let clock_offset = Arc::new(AtomicU64::new(0));
    world.chain.with(|state| {
        state.nonces.insert(payer.address(), 1);
    });
    world
        .chain
        .set_balance(&payer.address(), BigUint::from(10u8).pow(30));
    // Mine a certified parent before opening the bridge for the synthetic deposit.
    world.chain.mine_empty();
    world.chain.mine_empty();
    let bridge = open(
        &world,
        store.clone(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &clock_offset,
    );
    let token = mint(&world, &bridge, &owner);
    let reference = world
        .chain
        .with(|state| state.blocks[state.blocks.len() - 2].header.number_u64());
    let policy = || release(&world, &deployment, 90, Some(reference));
    let bridge = open(&world, store, policy(), &deployment, 0, &clock_offset);
    let plan = bridge
        .plan_return(&token, &payer.address(), &payer.address(), None)
        .unwrap();
    bridge.burn(&plan.return_id, &owner).unwrap();
    let mut record = bridge.journal.ret(&hex(&plan.return_id)).unwrap().unwrap();
    record.payer = None;
    record
        .extra
        .insert("executionPayer".into(), json!(hex(&relay.address())));
    let device = |store| open(&world, store, policy(), &deployment, 0, &clock_offset);
    let copy = |store| {
        let device = device(store);
        device.journal.restore_return(&record).unwrap();
        device
    };
    let first_store = World::store();
    let first = copy(first_store.clone());
    for _ in 0..16 {
        world.chain.mine_empty();
    }
    let (head, now) = world.chain.with(|state| {
        (
            state.blocks.last().unwrap().header.number_u64(),
            state.blocks[state.blocks.len() - 2].header.timestamp * 1000,
        )
    });
    let ceiling = 2_000_000u64;
    let cap = BigUint::from(ceiling) + 100_000u64;
    let quote = first
        .quote_restored_holder_work(&plan.return_id, &[])
        .unwrap();
    let reader = &first.evm;
    let nonce = reader.nonce(&relay.address(), "latest").unwrap();
    let mut terms = B1PayerRenewal {
        return_id: plan.return_id,
        expires_ms: now + 30_000,
        through_block: head + 85,
        first_tip: 100_000u64.into(),
        base_fee_ceiling_wei: Some(ceiling),
        inclusion_tip_wei: Some(100_000u64.into()),
        replacement_fee_cap_wei: Some(0u8.into()),
        fresh_terms: true,
        settlement: None,
        settlement_nonce: None,
        checkpoint_nonce: None,
        drain: None,
        restored: None,
        max_fee_per_gas: cap.clone(),
        max_priority_fee_per_gas: 100_000u64.into(),
        max_nonce: nonce + quote.calls,
        fee_budget: quote.total_fee.clone(),
        max_transaction_fee: None,
        max_replacements_per_nonce: 0,
    };
    world
        .chain
        .set_balance(&relay.address(), &quote.total_fee * 2u8);
    let mut request = TxRequest {
        chain_id: world.cfg.chain_id,
        nonce,
        gas: 100_000,
        to: deployment.recovery,
        value: 0u8.into(),
        data: sel("run(bytes)").to_vec(),
        max_fee_per_gas: 0u8.into(),
        max_priority_fee_per_gas: 0u8.into(),
    };
    let bid = |device: &NativeBridgeV2, request: &TxRequest, terms: &B1PayerRenewal| {
        device.holder_recovery_bid(&plan.return_id, request, &[], false, Some(terms), None)
    };
    let refused =
        |device: &NativeBridgeV2, request: &TxRequest, terms: &B1PayerRenewal, message| {
            let error = bid(device, request, terms).unwrap_err();
            assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
            assert!(error.to_string().contains(message), "{error}");
        };
    let original: BigUint = record.extra["recovery"]["totalFee"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(bridge.restored_consent(&plan.return_id).unwrap(), None);
    let (name, earlier) = first.restored_consent(&plan.return_id).unwrap().unwrap();
    assert_eq!(earlier, original);
    let lacking = "restored without the return's earlier attempts";
    refused(&first, &request, &terms, lacking);
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(&original - 1u8),
    });
    refused(&first, &request, &terms, "states less than");
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(original.clone()),
    });
    // Approve exactly the fees of the remaining route.
    let mut low = BigUint::default();
    while low < terms.fee_budget {
        let high = terms.fee_budget.clone();
        terms.fee_budget = (&low + &high) / 2u8;
        if bid(&first, &request, &terms).is_err() {
            low = &terms.fee_budget + 1u8;
            terms.fee_budget = high;
        }
    }
    let budget = terms.fee_budget.clone();
    (request.max_fee_per_gas, request.max_priority_fee_per_gas) =
        bid(&first, &request, &terms).unwrap();
    let spent = &request.max_fee_per_gas * request.gas;
    // Interrupted before signing: the same request at the same nonce still fits the exact budget.
    drop(first);
    let first = device(first_store.clone());
    bid(&first, &request, &terms).unwrap();
    let signed = sign_tx(&relay, &request).unwrap();
    if retained {
        first
            .journal
            .retain_payer_send(&record, &signed.raw)
            .unwrap();
    }
    // Interrupted after signing: a retained packet is offered again, and a lost one can still land.
    drop(first);
    let first = device(first_store);
    let offer = |terms: &B1PayerRenewal| {
        first.offer_holder_recovery(&plan.return_id, &signed.raw, &[], Some(terms))
    };
    let sends = || {
        world.chain.with(|state| {
            state
                .calls
                .iter()
                .filter(|method| *method == "eth_sendRawTransaction")
                .count()
        })
    };
    let sent = sends();
    if retained {
        let short = B1PayerRenewal {
            fee_budget: &budget - 1u8,
            ..terms.clone()
        };
        let error = offer(&short).unwrap_err();
        assert!(
            error.to_string().contains("funded holder budget"),
            "{error}"
        );
        assert_eq!(sends(), sent);
        assert!(offer(&terms).unwrap());
    } else {
        let error = offer(&terms).unwrap_err();
        assert!(
            error.to_string().contains("exact durable signed packet"),
            "{error}"
        );
        assert_eq!(sends(), sent);
        bid(&first, &request, &terms).unwrap();
        reader_of(&world).send_raw(&signed.raw).unwrap();
    }
    assert_eq!(sends(), sent + 1);
    // The Run fails on chain and consumes its nonce. The first journal has to count its fee.
    let reader = reader_of(&world);
    assert_eq!(reader.receipt(&signed.hash).unwrap().unwrap().status, "0x0");
    assert_eq!(reader.nonce(&relay.address(), "latest").unwrap(), nonce + 1);
    world.chain.mine_empty();
    request.nonce += 1;
    refused(&first, &request, &terms, "funded holder budget");
    // Another authorization does not reset the budget of this copy.
    terms.expires_ms += 1;
    refused(&first, &request, &terms, "funded holder budget");
    terms.fee_budget = &budget + &spent;
    bid(&first, &request, &terms).unwrap();

    // The payer claim can survive although the return and its later attempts are gone.
    let claim_key = format!(
        "nb2/b1-payer/v1/{}/{}",
        world.cfg.chain_id,
        &hex(&payer.address())[2..]
    );
    let claim = bridge.journal.store.get(&claim_key).unwrap().unwrap();
    assert!(claim.contains("#sign:"));
    let partial_store = World::store();
    assert!(partial_store.put_if(&claim_key, None, &claim).unwrap());
    let partial = copy(partial_store);
    terms.restored = None;
    refused(&partial, &request, &terms, lacking);
    let (partial_name, _) = partial.restored_consent(&plan.return_id).unwrap().unwrap();
    // A backup never replaces a return this journal holds, so local sends stay and nothing is marked.
    for (journal, marked) in [
        (&bridge.journal, None),
        (&partial.journal, Some(partial_name)),
    ] {
        let before = journal.ret(&hex(&plan.return_id)).unwrap();
        let error = journal.restore_return(&record).unwrap_err();
        assert_eq!(error.reason(), Some(WalletReason::JournalConflict));
        assert_eq!(journal.ret(&hex(&plan.return_id)).unwrap(), before);
        let device = if marked.is_some() { &partial } else { &bridge };
        let name = device.restored_consent(&plan.return_id).unwrap();
        assert_eq!(name.map(|(name, _)| name), marked);
    }

    // An import stopped after either of its two writes never gains the original journal's authority, even with
    // the original claim present and after `burn` finishes the imported burn.
    struct StopAfter(Arc<dyn JournalStore>, AtomicUsize);
    impl JournalStore for StopAfter {
        fn get(&self, key: &str) -> Result<Option<String>, Error> {
            self.0.get(key)
        }
        fn put_if(&self, key: &str, expected: Option<&str>, value: &str) -> Result<bool, Error> {
            let written = self.0.put_if(key, expected, value)?;
            if self.1.fetch_sub(1, Ordering::SeqCst) == 1 {
                return Err(Error::Other("stopped import".into()));
            }
            Ok(written)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
            self.0.list(prefix)
        }
    }
    let mut pending = record.clone();
    pending.status = "burn-requested".into();
    pending.burned = None;
    pending.eta = None;
    let unsigned = owner.1.load(Ordering::SeqCst);
    for writes in [1, 2] {
        let store = World::store();
        assert!(store.put_if(&claim_key, None, &claim).unwrap());
        let stopping = Arc::new(StopAfter(store.clone(), AtomicUsize::new(writes)));
        let error = Journal::new(stopping, bridge.domain)
            .restore_return(&pending)
            .unwrap_err();
        assert!(error.to_string().contains("stopped import"), "{error}");
        let reopened = device(store);
        let held = reopened.journal.ret(&hex(&plan.return_id)).unwrap();
        assert_eq!(held.is_some(), writes == 2);
        assert_eq!(
            reopened.burn(&plan.return_id, &owner).is_ok(),
            held.is_some()
        );
        let message = if held.is_some() {
            lacking
        } else {
            reopened.journal.restore_return(&pending).unwrap();
            reopened.burn(&plan.return_id, &owner).unwrap();
            "Import the backup into a fresh wallet directory"
        };
        refused(&reopened, &request, &terms, message);
    }
    assert_eq!(owner.1.load(Ordering::SeqCst), unsigned);
    terms.fee_budget = budget;
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(original),
    });
    // The name of a restored copy can survive too, without the return and the fees charged to that name.
    let name_key = format!(
        "nb2/restored/v1/{}/{}",
        &hex(&bridge.domain)[2..],
        &hex(&plan.return_id)[2..]
    );
    let saved_name = first.journal.store.get(&name_key).unwrap().unwrap();
    assert_eq!(saved_name, hex(&name));
    let emptied_store = World::store();
    assert!(emptied_store.put_if(&name_key, None, &saved_name).unwrap());
    let fresh_wallet = "Import the backup into a fresh wallet directory";
    for emptied in [copy(emptied_store.clone()), device(emptied_store)] {
        refused(&emptied, &request, &terms, fresh_wallet);
        let error = emptied.restored_consent(&plan.return_id).unwrap_err();
        assert!(error.to_string().contains(fresh_wallet), "{error}");
        assert!(emptied
            .offer_holder_recovery(&plan.return_id, &signed.raw, &[], Some(&terms))
            .is_err());
    }
    assert_eq!(sends(), sent + 1);

    let second = copy(World::store());
    refused(&second, &request, &terms, "belongs to another copy");
    let (other, _) = second.restored_consent(&plan.return_id).unwrap().unwrap();
    assert_ne!(other, name);
    terms.restored = None;
    refused(&second, &request, &terms, lacking);
    terms.restored = Some(RestoredConsent {
        journal: other,
        earlier_fees: None,
    });
    bid(&second, &request, &terms).unwrap();
}

fn reader_of(world: &World) -> EvmReader<FakeChain> {
    EvmReader::new(world.chain.clone())
}

/// Every attempt on either route counts towards one budget, when a payout is signed and when it is replayed.
#[test]
fn an_ordinary_payout_after_a_failed_run_stays_within_one_fee_budget() {
    struct Interrupted<'a>(&'a dyn EvmSigner, bool, AtomicUsize);
    impl EvmSigner for Interrupted<'_> {
        fn address(&self) -> [u8; 20] {
            self.0.address()
        }
        fn sign_transaction(&self, tx: &TxRequest) -> core::result::Result<Vec<u8>, String> {
            self.2.fetch_add(1, Ordering::SeqCst);
            if self.1 {
                self.0.sign_transaction(tx)?;
            }
            Err("interrupted signer".into())
        }
    }
    let (world, deployment) = world(false);
    let store = World::store();
    let owner = CountOwner(local_owner(&key("mixed owner")), AtomicUsize::new(0));
    let payer = world.evm_account("mixed payer");
    let clock_offset = Arc::new(AtomicU64::new(0));
    world.chain.with(|state| {
        state.nonces.insert(payer.address(), 1);
    });
    world
        .chain
        .set_balance(&payer.address(), BigUint::from(10u8).pow(30));
    world.chain.mine_empty();
    world.chain.mine_empty();
    let device = |reference| {
        open(
            &world,
            store.clone(),
            release(&world, &deployment, 90, reference),
            &deployment,
            9,
            &clock_offset,
        )
    };
    let token = mint(&world, &device(None), &owner);
    let reference = world
        .chain
        .with(|state| state.blocks[state.blocks.len() - 2].header.number_u64());
    let bridge = device(Some(reference));
    let plan = bridge
        .plan_return(&token, &payer.address(), &payer.address(), None)
        .unwrap();
    bridge.burn(&plan.return_id, &owner).unwrap();
    let recovery = &plan.record.extra["recovery"];
    let window = &recovery["admission"]["feeWindow"];
    let total: BigUint = recovery["totalFee"].as_str().unwrap().parse().unwrap();
    let mut terms = B1PayerRenewal {
        return_id: plan.return_id,
        expires_ms: window["expiresMs"].as_str().unwrap().parse().unwrap(),
        through_block: window["throughBlock"].as_str().unwrap().parse().unwrap(),
        first_tip: 100_000u64.into(),
        base_fee_ceiling_wei: None,
        inclusion_tip_wei: None,
        replacement_fee_cap_wei: None,
        fresh_terms: false,
        settlement: None,
        settlement_nonce: None,
        checkpoint_nonce: None,
        drain: None,
        restored: None,
        max_fee_per_gas: 3_000_000u64.into(),
        max_priority_fee_per_gas: 200_000u64.into(),
        max_nonce: 255,
        fee_budget: &total * 4u8,
        max_transaction_fee: None,
        max_replacements_per_nonce: 1,
    };
    // The signed Run is lost before it is retained, then lands and fails.
    let mut run = TxRequest {
        chain_id: world.cfg.chain_id,
        nonce: 1,
        gas: 100_000,
        to: deployment.recovery,
        value: 0u8.into(),
        data: sel("run(bytes)").to_vec(),
        max_fee_per_gas: 0u8.into(),
        max_priority_fee_per_gas: 0u8.into(),
    };
    (run.max_fee_per_gas, run.max_priority_fee_per_gas) = bridge
        .holder_recovery_bid(&plan.return_id, &run, &[], false, Some(&terms), None)
        .unwrap();
    let lost = sign_tx(&payer, &run).unwrap();
    let spent = &run.max_fee_per_gas * run.gas;
    let reader = reader_of(&world);
    reader.send_raw(&lost.raw).unwrap();
    assert_eq!(reader.receipt(&lost.hash).unwrap().unwrap().status, "0x0");
    world.chain.mine_empty();

    let exact = &spent + &total;
    let bridge = device(Some(reference));
    let never = Interrupted(&payer, false, AtomicUsize::new(0));
    let refused = |error: Error| {
        assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
        assert!(
            error.to_string().contains("funded holder budget"),
            "{error}"
        );
    };
    terms.fee_budget = &exact - 1u8;
    refused(
        bridge
            .submit_redeem_with_renewal(&plan.return_id, &never, &terms)
            .unwrap_err(),
    );
    assert_eq!(never.2.load(Ordering::SeqCst), 0);
    // Interruptions on either side of the signature reserve this nonce once, so each retry fits the exact budget.
    terms.fee_budget = exact.clone();
    let reservations = || store.list("nb2/payer-reservations/v1/").unwrap().len();
    assert_eq!(reservations(), 1);
    for signs in [false, true, false] {
        let signer = Interrupted(&payer, signs, AtomicUsize::new(0));
        let error = device(Some(reference))
            .submit_redeem_with_renewal(&plan.return_id, &signer, &terms)
            .unwrap_err();
        assert!(error.to_string().contains("interrupted signer"), "{error}");
        assert_eq!(signer.2.load(Ordering::SeqCst), 1);
        assert_eq!(reservations(), 2);
    }

    let sends = Arc::new(AtomicUsize::new(0));
    let offered = sends.clone();
    world.chain.set_pre(Some(Box::new(move |method, _| {
        (method == "eth_sendRawTransaction").then(|| {
            offered.fetch_add(1, Ordering::SeqCst);
            Err(RpcError {
                status: 429,
                code: 0,
                message: "rate limited".into(),
                data: None,
            })
        })
    })));
    let signer = CountPayer(&payer, AtomicUsize::new(0));
    assert_eq!(
        bridge
            .submit_redeem_with_renewal(&plan.return_id, &signer, &terms)
            .unwrap()
            .state(),
        "pending"
    );
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    let reopened = device(Some(reference));
    terms.fee_budget = &exact - 1u8;
    refused(
        reopened
            .reconcile_with_renewal(&plan.return_id, &terms)
            .unwrap_err(),
    );
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    terms.fee_budget = exact;
    assert_eq!(
        reopened
            .reconcile_with_renewal(&plan.return_id, &terms)
            .unwrap()
            .state(),
        "pending"
    );
    assert_eq!(sends.load(Ordering::SeqCst), 2);
    assert_eq!(signer.1.load(Ordering::SeqCst), 1);

    // A wallet that kept only its restore name can't spend, and still reads the certified payment.
    world.chain.set_pre(None);
    let record = reopened
        .journal
        .ret(&hex(&plan.return_id))
        .unwrap()
        .unwrap();
    reader_of(&world)
        .send_raw(&unhex(&record.sends[0].raw).unwrap())
        .unwrap();
    let emptied = open(
        &world,
        World::store(),
        release(&world, &deployment, 90, Some(reference)),
        &deployment,
        9,
        &clock_offset,
    );
    let name_key = format!(
        "nb2/restored/v1/{}/{}",
        &hex(&bridge.domain)[2..],
        &hex(&plan.return_id)[2..]
    );
    assert!(emptied
        .journal
        .store
        .put_if(&name_key, None, &hex(&key("lost name")))
        .unwrap());
    let mut portable = record.clone();
    portable.sends.clear();
    portable.status = "burned".into();
    portable.first_send_block = None;
    emptied.journal.restore_return(&portable).unwrap();
    assert!(emptied.restored_consent(&plan.return_id).is_err());
    assert_eq!(emptied.reconcile(&plan.return_id).unwrap().state(), "paid");
    assert_eq!(emptied.restored_consent(&plan.return_id).unwrap(), None);
}

fn mine_holder_runs(
    world: &World,
    bridge: &NativeBridgeV2,
    record: &ReturnRecord,
    payer: &dyn EvmSigner,
    session: &RecoverySession,
    request: &mut TxRequest,
) -> Vec<Vec<u8>> {
    let trust = &world.root.trust;
    let mut receipts: Vec<Vec<u8>> = Vec::new();
    let mut from = 0;
    let schedule = &record.extra["recovery"];
    for cut in schedule["runCuts"].as_array().unwrap() {
        let count = cut.as_u64().unwrap() as usize;
        let run = session
            .run(
                from,
                count,
                trust,
                receipts
                    .last()
                    .map(|proof| (receipts.len() as u64, proof.as_slice())),
            )
            .unwrap();
        request.data = run.calldata;
        let signed = sign_tx(payer, request).unwrap();
        bridge
            .journal
            .retain_payer_send(record, &signed.raw)
            .unwrap();
        world.chain.mine_holder_recovery(
            signed.raw,
            vec![Log {
                address: request.to.to_vec(),
                topics: run
                    .event
                    .topics
                    .iter()
                    .map(|topic| topic.to_vec())
                    .collect(),
                data: run.event.data.clone(),
            }],
        );
        receipts
            .push(recovery_rpc_source(&bridge.evm, signed.hash)(&request.to, &run.event).unwrap());
        request.nonce += 1;
        from += count;
    }
    receipts
}

#[test]
fn unpaced_vault_accepts_single_checkpoint_advance_renewal() {
    check_single_checkpoint_advance_renewal(false);
}

#[test]
fn paced_vault_refuses_single_checkpoint_advance_with_legacy_envelope() {
    check_single_checkpoint_advance_renewal(true);
}

fn check_single_checkpoint_advance_renewal(paced_vault: bool) {
    let (world, deployment) = world(false);
    let owner = CountOwner(local_owner(&key("unpaced owner")), AtomicUsize::new(0));
    let payer = world.evm_account("unpaced payer");
    let clock_offset = Arc::new(AtomicU64::new(0));
    world
        .chain
        .with(|state| state.nonces.insert(payer.address(), 1));
    world.chain.mine_empty();
    world.chain.mine_empty();
    world.chain.set_balance(&payer.address(), u64::MAX.into());
    let bridge = open(
        &world,
        World::store(),
        release(&world, &deployment, 90, None),
        &deployment,
        0,
        &clock_offset,
    );
    assert!(bridge.certified_settlement_endpoint().unwrap().is_none());
    let token = mint(&world, &bridge, &owner);
    let admitted = bridge
        .plan_return(&token, &payer.address(), &payer.address(), None)
        .unwrap();
    bridge.burn(&admitted.return_id, &owner).unwrap();
    let record = bridge
        .journal
        .ret(&hex(&admitted.return_id))
        .unwrap()
        .unwrap();
    let burned = unhex(record.burned.as_deref().unwrap()).unwrap();
    let trust = &world.root.trust;
    let session = RecoverySession::create(
        &world.chain.gamma,
        &evidence_of(&burned),
        RecoveryAuthority::new(trust.clone(), |_| Ok(())),
        &production_params(),
        deployment.clone(),
    )
    .unwrap();
    let reader = EvmReader::new(world.chain.clone());
    let mut request = TxRequest {
        chain_id: world.cfg.chain_id,
        nonce: reader.nonce(&payer.address(), "latest").unwrap(),
        gas: 1_000_000,
        to: deployment.recovery,
        value: BigUint::default(),
        data: Vec::new(),
        max_fee_per_gas: 2_100_000u64.into(),
        max_priority_fee_per_gas: 100_000u64.into(),
    };
    let receipts = mine_holder_runs(&world, &bridge, &record, &payer, &session, &mut request);
    let checkpoints: Vec<_> = receipts
        .iter()
        .map(|receipt| Erc20RecoveryCheckpoint { receipt, gaps: &[] })
        .collect();
    bridge
        .index_erc20_recovery_progress(&admitted.return_id, &checkpoints)
        .unwrap();

    let start = world.chain.with(|state| state.vault.state());
    let mut head = start.head;
    let mut gaps = Vec::new();
    let batch = record.extra["recovery"]["advanceGaps"].as_u64().unwrap();
    for segment in start.segment..start.segment + batch {
        if paced_vault && segment > start.segment {
            // Mining the seal and its certifying child accounts for two of the eleven blocks.
            for _ in 0..9 {
                world.chain.mine_empty();
            }
        }
        let ids: Vec<_> = (0..world.cfg.k).map(|id| u256_64(id + 1)).collect();
        let tree = GapTree::build(&ids).unwrap();
        let after = next_head(&bridge.domain, segment, &head, &tree.root());
        gaps.push(tree.prove(&session.redemption_id()).unwrap());
        let seal_block = world.chain.with(|state| {
            state
                .vault
                .set_state(
                    start.deposits,
                    segment + 1,
                    0,
                    start.outstanding.clone(),
                    after,
                    head,
                    &[],
                    &[],
                )
                .unwrap();
            state.blocks.len() as u64
        });
        if paced_vault {
            world
                .chain
                .holder_last_seal
                .store(seal_block, Ordering::SeqCst);
        }
        world.chain.mine_external_logs(
            payer.address(),
            he(&[b"unpaced seal", &u256_64(segment)]),
            vec![Log {
                address: world.cfg.vault.to_vec(),
                topics: vec![topic::segment_sealed().to_vec(), u256_64(segment).to_vec()],
                data: segment_sealed_data(&head, &after, &ids),
            }],
        );
        head = after;
    }
    let prior = GapPredecessor {
        seq: receipts.len() as u64,
        receipt: receipts.last().unwrap(),
        cursor: None,
    };
    let advance = session
        .gaps(GapEntry::Advance, trust, &prior, &gaps, Some(start.head))
        .unwrap();
    request.data = advance.calldata;
    // Let the original fee window expire while keeping the certified head fresh.
    for _ in 0..16 {
        world.chain.mine_empty();
    }
    let now = world
        .chain
        .with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000);
    let ceiling = 2_000_000u64;
    let fee = BigUint::from(ceiling) + 100_000u64;
    let terms = B1PayerRenewal {
        return_id: admitted.return_id,
        expires_ms: now + 30_000,
        through_block: reader.block_number().unwrap() + 90,
        first_tip: 100_000u64.into(),
        base_fee_ceiling_wei: Some(ceiling),
        inclusion_tip_wei: Some(100_000u64.into()),
        replacement_fee_cap_wei: Some(0u8.into()),
        fresh_terms: true,
        settlement: None,
        settlement_nonce: None,
        checkpoint_nonce: Some(request.nonce),
        drain: None,
        restored: None,
        max_fee_per_gas: fee.clone(),
        max_priority_fee_per_gas: 100_000u64.into(),
        max_nonce: request.nonce,
        fee_budget: (&fee + &request.max_fee_per_gas * receipts.len()) * request.gas,
        max_transaction_fee: None,
        max_replacements_per_nonce: 0,
    };
    world
        .chain
        .set_balance(&payer.address(), terms.fee_budget.clone());
    let proof_slots = Arc::new(Mutex::new(Vec::new()));
    let observed = proof_slots.clone();
    world
        .chain
        .set_post(Some(Box::new(move |method, params, answer| {
            if method == "eth_getProof" {
                observed.lock().unwrap().push(params[1].clone());
            }
            answer
        })));
    let bid =
        || bridge.holder_recovery_bid(&admitted.return_id, &request, &[], true, Some(&terms), None);
    if paced_vault {
        let error = bid().unwrap_err();
        assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
        assert!(
            error
                .to_string()
                .contains("requires paced settlement terms"),
            "{error}"
        );
    } else {
        assert_eq!(bid().unwrap(), (fee, terms.first_tip.clone()));
        world
            .chain
            .set_post(Some(Box::new(|method, params, mut answer| {
                if method == "eth_getProof" && params[1][3] == hex0x(&u256_64(5)) {
                    answer["storageProof"][3]["proof"] = json!([]);
                }
                answer
            })));
        assert!(matches!(
            bid(),
            Err(Error::Wallet(error)) if error.reason == WalletReason::ProviderFault
        ));
    }
    let proof_slots = proof_slots.lock().unwrap();
    let archive = json!([0, 1, 2, 5].map(|slot| hex0x(&u256_64(slot))));
    let segment = json!([0, 1, 2].map(|slot| hex0x(&u256_64(slot))));
    assert!(proof_slots.contains(&archive));
    if !paced_vault {
        assert!(proof_slots.contains(&segment));
    }
}

struct TipRpc {
    chain: Arc<FakeChain>,
    signing_key: [u8; 32],
    policy_lag: u64,
    gap: Arc<AtomicU64>,
    after_one_read: Arc<AtomicU64>,
    valid_until: Arc<AtomicU64>,
}

impl JsonRpc for TipRpc {
    fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
        if method != "unicity_getCertifiedTipV1" {
            return self.chain.call(method, params);
        }
        let genesis = self.chain.cfg.execution_genesis;
        assert_eq!(params, json!([hex(&genesis)]));
        let gap = self.gap.load(Ordering::SeqCst);
        let new_gap = self.after_one_read.swap(u64::MAX, Ordering::SeqCst);
        if new_gap != u64::MAX {
            self.gap.store(new_gap, Ordering::SeqCst);
        }
        let (number, hash) = self.chain.with(|state| {
            let block = &state.blocks[state.blocks.len() - 4 + gap as usize];
            (block.header.number_u64(), block.hash)
        });
        let until = self.valid_until.load(Ordering::SeqCst);
        let digest = hu(&[
            b"nb2/certified-tip/v1",
            &genesis,
            &number.to_be_bytes(),
            &hash,
            &self.policy_lag.to_be_bytes(),
            &until.to_be_bytes(),
        ]);
        Ok(json!({
            "number": format!("0x{number:x}"), "hash": hex(&hash),
            "validUntilMs": format!("0x{until:x}"),
            "signature": hex(&sign_recoverable(&self.signing_key, &digest)),
        }))
    }
}

fn certify_legacy_paced_burn(
    world: &World,
    bridge: &NativeBridgeV2,
    mut record: ReturnRecord,
    owner: &dyn OwnerSigner,
    payer: &[u8; 20],
) {
    // Sign the old quote itself so the regression reaches version enforcement.
    let admission = record.extra["recovery"]["admission"]
        .as_object_mut()
        .unwrap();
    assert_eq!(admission.remove("settlementWindowVersion"), Some(json!(1)));
    let height: u64 = admission["block"].as_str().unwrap().parse().unwrap();
    admission.insert(
        "finalSettlement".into(),
        json!({
            "inclusionBlock": (height + 3).to_string(),
            "paidBlock": (height + 4).to_string(),
        }),
    );
    record
        .extra
        .insert("b1Opening".into(), json!(hex(&key("legacy burn opening"))));
    let source = unhex(&record.source).unwrap();
    let data = encode_return_data(&ReturnData {
        d: bridge.domain,
        asset: world.cfg.asset,
        recipient: arr(&unhex(&record.recipient).unwrap()),
        amount: record.amount.parse().unwrap(),
        min_index: record.a.parse().unwrap(),
    });
    let request = transfer_request(
        &source,
        owner,
        &TransferTx {
            recipient: burn_predicate(&hu(&[&data])),
            mask: b1_burn_mask(&record).unwrap().to_vec(),
            data: Some(data),
            deadline: None,
        },
    )
    .unwrap();
    let proof = certify_checked(&*world.agg, &request.cd).unwrap();
    let burned = append_transfer(&source, &request.tx, &proof).unwrap();
    let verdict = verify_return(
        &world.chain.gamma,
        &evidence_of(&burned),
        &world.root.trust,
        &production_params(),
    )
    .unwrap();
    record.burn_tx = Some(hex(&request.tx));
    record.burn_request = Some(hex(&request.cd));
    record.burned = Some(hex(&burned));
    record.eta = Some(hex(&verdict.eta));
    record.status = "burned".into();
    put_return(&bridge.journal, &record);
    let claim = format!(
        "nb2/v1/{}/return/{}#sign:{}",
        &hex(&bridge.domain)[2..],
        &record.return_id[2..],
        hex(&key("legacy payer claim"))
    );
    let payer_key = format!(
        "nb2/b1-payer/v1/{}/{}",
        world.cfg.chain_id,
        &hex(payer)[2..]
    );
    let previous = bridge.journal.store.get(&payer_key).unwrap();
    assert!(bridge
        .journal
        .store
        .put_if(&payer_key, previous.as_deref(), &claim)
        .unwrap());
}

#[test]
fn paced_native_and_wuct_admission_verify_live_tip_and_preserve_settlement_deadlines() {
    exercise_paced_settlement_cases(None);
}

#[test]
fn separate_payer_certifies_one_paced_payout_with_fresh_market_terms() {
    exercise_paced_settlement_cases(Some(false));
}

#[test]
fn unchanged_fresh_settlement_nonce_is_refused_after_certified_failure_on_both_devices() {
    exercise_paced_settlement_cases(Some(true));
}

fn exercise_paced_settlement_cases(relay_failure: Option<bool>) {
    for (
        wuct,
        policy_lag,
        uncovered,
        failed_settlement,
        idle_boundary,
        funding_height,
        legacy_burn,
        separate_payer,
    ) in [
        (false, 0, 0, false, false, None, true, false),
        (false, 0, 1, true, false, None, false, false),
        (false, 0, 2, false, false, None, false, false),
        (true, 0, 16, false, false, None, false, false),
        (true, 0, 120, false, false, None, false, false),
        (true, 1, 0, false, false, None, false, false),
        (false, 0, 0, false, true, None, false, false),
        (false, 1, 0, false, true, None, false, false),
        (false, 0, 0, false, false, Some(630), false, false),
        (true, 0, 0, false, false, Some(811), false, false),
        (false, 0, 0, false, false, None, false, true),
    ] {
        if separate_payer != relay_failure.is_some() {
            continue;
        }
        let spacing = if idle_boundary { policy_lag + 5 } else { 11 };
        let tranches = uncovered == 120;
        let (mut world, deployment) = world(wuct);
        world.pins.seal_spacing_blocks = Some(spacing);
        let store = World::store();
        let clock_offset = Arc::new(AtomicU64::new(0));
        let owner = CountOwner(local_owner(&key("paced owner")), AtomicUsize::new(0));
        let payer = world.evm_account("paced payer");
        world.chain.with(|state| {
            state.nonces.insert(payer.address(), 1);
            world.chain.mine(state, vec![]);
            world.chain.mine(state, vec![]);
        });
        let initial = open(
            &world,
            store.clone(),
            release(&world, &deployment, 200, None),
            &deployment,
            0,
            &clock_offset,
        );
        let token = mint(&world, &initial, &owner);
        if let Some(height) = funding_height {
            world.chain.with(|state| {
                while state.blocks.len() as u64 - 2 < height - 20 {
                    world.chain.mine(state, vec![]);
                }
            });
        }
        let (mut fee, mut peak) = deployment_envelopes(&world, &deployment, 200, None, 1);
        let tip_key = key("independent paced tip");
        fee["bounds"]["ordinaryAttempts"] = json!(0);
        fee["bounds"]["maxTimeMs"] = json!(120_000);
        fee["bounds"]["maxBlocksInWindow"] = json!({"burst": 1, "periodMs": 1000, "perPeriod": 1});
        peak["bounds"]["serviceHorizonMs"] = json!(120_000);
        peak["bounds"]["observationAgeMs"] = json!(300_000);
        peak["bounds"]["advanceMs"] = json!(1000);
        peak["bounds"]["arrivals"]["periodMs"] = json!((spacing - 1) * 1000);
        peak["bounds"]["finalMs"] = json!(65_000);
        let tip_public_key = local_owner(&tip_key).public_key();
        let wallet_revision = "a".repeat(40);
        let rate = json!({
            "sealSpacingBlocks": spacing,
            "certifiedBlockInterval": {"policy": "v1", "minimumMs": 1000},
            "observationLagBlocks": 1,
            "observationFreshness": {
                "tipSourcePolicySha256": hex(&digest(&json!({"publicKey": hex(&tip_public_key)}))),
                "maxTipLagBlocks": policy_lag, "walletCheck": "certified-tip-ancestry-v1", "walletRevision": wallet_revision
            },
            "finalSettlement": {"inclusionBlocksAfterEligibility": 1, "paidBlocksAfterEligibility": 2, "maxCertifiedBlockIntervalMs": 5000},
            "sealArrivals": {"burst": 0, "periodMs": (spacing - 1) * 1000, "perPeriod": 1},
        });
        fee["binding"]["blockRateSha256"] = json!(hex(&digest(&rate)));
        fee["binding"]["walletRevision"] = json!(wallet_revision);
        fee["binding"]["admissionBoundsSha256"] = json!(hex(&digest(
            &json!({"fee": fee["bounds"], "peak": peak["bounds"]})
        )));
        peak["binding"] = fee["binding"].clone();
        let expected = digest(&fee["binding"]);
        let doc = json!({"pins": {"sealSpacingBlocks": spacing}, "feeEnvelope": fee, "peakWindowEnvelope": peak, "blockRate": rate});
        let mut modified = doc.clone();
        modified["blockRate"]["finalSettlement"]["paidBlocksAfterEligibility"] = json!(3);
        assert!(HolderReleaseAdmission::from_deployment_release(&modified, expected).is_err());
        assert!(HolderReleaseAdmission::from_deployment_envelopes(
            &doc["feeEnvelope"],
            &doc["peakWindowEnvelope"],
            expected,
        )
        .is_err());
        if uncovered <= 2 && !idle_boundary {
            for short in [2, policy_lag + 4, policy_lag + 5] {
                let mut adjusted = doc.clone();
                adjusted["pins"]["sealSpacingBlocks"] = json!(short);
                adjusted["blockRate"]["sealSpacingBlocks"] = json!(short);
                adjusted["blockRate"]["sealArrivals"]["periodMs"] = json!((short - 1) * 1000);
                adjusted["peakWindowEnvelope"]["bounds"]["arrivals"]["periodMs"] =
                    json!((short - 1) * 1000);
                let mut binding = doc["feeEnvelope"]["binding"].clone();
                binding["sealSpacingBlocks"] = json!(short);
                binding["blockRateSha256"] = json!(hex(&digest(&adjusted["blockRate"])));
                binding["admissionBoundsSha256"] = json!(hex(&digest(&json!({
                    "fee": adjusted["feeEnvelope"]["bounds"],
                    "peak": adjusted["peakWindowEnvelope"]["bounds"],
                }))));
                adjusted["feeEnvelope"]["binding"] = binding.clone();
                adjusted["peakWindowEnvelope"]["binding"] = binding.clone();
                let result =
                    HolderReleaseAdmission::from_deployment_release(&adjusted, digest(&binding));
                if short == policy_lag + 5 {
                    assert!(result.is_ok());
                } else if short == policy_lag + 4 {
                    let mut options = holder_options(
                        &world,
                        World::store(),
                        result
                            .unwrap()
                            .with_generation_profile(GENERATION_PROFILE.to_vec()),
                        &deployment,
                        0,
                        &clock_offset,
                    );
                    options.pins.seal_spacing_blocks = Some(short);
                    options.certified_tip_public_key = Some(tip_public_key);
                    options.certified_tip_rpc = Some(Arc::new(TipRpc {
                        chain: world.chain.clone(),
                        signing_key: tip_key,
                        policy_lag,
                        gap: Arc::new(AtomicU64::new(2)),
                        after_one_read: Arc::new(AtomicU64::new(u64::MAX)),
                        valid_until: Arc::new(AtomicU64::new(u64::MAX)),
                    }));
                    let reopened = NativeBridgeV2::open(options).unwrap();
                    assert!(reopened.certified_settlement_endpoint().unwrap().is_some());
                    let error = reopened
                        .plan_return(&token, &payer.address(), &payer.address(), None)
                        .unwrap_err();
                    assert!(error.to_string().contains("no usable payout height"));
                    assert_eq!(owner.1.load(Ordering::SeqCst), 0);
                } else {
                    let error = result.err().unwrap();
                    assert_eq!(error.rule().unwrap().rule, Rule::CapacityPreflight);
                    assert!(error.to_string().contains("no usable payout height"));
                    assert_eq!(owner.1.load(Ordering::SeqCst), 0);
                }
            }
        }
        let release = HolderReleaseAdmission::from_deployment_release(&doc, expected)
            .unwrap()
            .with_generation_profile(GENERATION_PROFILE.to_vec());
        let mut opts = holder_options(
            &world,
            store.clone(),
            release,
            &deployment,
            0,
            &clock_offset,
        );
        opts.erc20_return_recovery
            .as_mut()
            .unwrap()
            .signing_bounds
            .fee_window_ms = 120_000;
        world.chain.with(|state| {
            world.chain.mine(state, vec![]);
            world.chain.mine(state, vec![]);
        });
        let height = world
            .chain
            .with(|state| state.blocks[state.blocks.len() - 4].header.number_u64());
        let primary_head = Arc::new(AtomicU64::new(height + 1));
        let head = primary_head.clone();
        world
            .chain
            .set_post(Some(Box::new(move |method, _, answer| {
                let head = head.load(Ordering::SeqCst);
                if method == "eth_blockNumber" && head != 0 {
                    json!(format!("0x{head:x}"))
                } else {
                    answer
                }
            })));
        let gap = Arc::new(AtomicU64::new(1 - policy_lag));
        let after_one_read = Arc::new(AtomicU64::new(u64::MAX));
        let valid_until = Arc::new(AtomicU64::new(u64::MAX));
        opts.certified_tip_public_key = Some(tip_public_key);
        opts.certified_tip_rpc = Some(Arc::new(TipRpc {
            chain: world.chain.clone(),
            signing_key: tip_key,
            policy_lag,
            gap: gap.clone(),
            after_one_read: after_one_read.clone(),
            valid_until: valid_until.clone(),
        }));
        let move_on_price = Arc::new(AtomicU64::new(u64::MAX));
        let move_tip = move_on_price.clone();
        opts.show_holder_price = Some(Box::new(move |price| {
            assert_eq!(
                price.final_settlement,
                Some((height + spacing - 1, height + spacing))
            );
            assert!(price
                .market_fee_disclosure
                .contains("competes with other EVM transactions at market fees"));
            assert!(price
                .market_fee_disclosure
                .contains("blocks at a base fee up to 2000000 wei/gas"));
            assert!(price.market_fee_disclosure.contains(
                "Wait for fees to fall or explicitly fund new terms after the quote expires."
            ));
            after_one_read.store(move_tip.load(Ordering::SeqCst), Ordering::SeqCst);
            Ok(())
        }));
        let tip_rpc = opts.certified_tip_rpc.clone();
        let bridge = NativeBridgeV2::open(opts).unwrap();
        let plan = || bridge.plan_return(&token, &payer.address(), &payer.address(), None);
        let admitted = plan().unwrap();
        assert_eq!(
            admitted.record.extra["recovery"]["finalInclusionMs"],
            ((spacing + 2) * 5000).to_string()
        );
        assert_eq!(
            admitted.record.extra["recovery"]["admission"]["finalArrivals"],
            "1"
        );
        gap.store(2 - policy_lag, Ordering::SeqCst);
        assert!(plan()
            .unwrap_err()
            .to_string()
            .contains("request a fresh quote"));
        assert!(bridge
            .burn(&admitted.return_id, &owner)
            .unwrap_err()
            .to_string()
            .contains("request a fresh quote"));
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
        gap.store(1 - policy_lag, Ordering::SeqCst);
        valid_until.store(1, Ordering::SeqCst);
        assert!(plan()
            .unwrap_err()
            .to_string()
            .contains("certified tip is expired"));
        valid_until.store(u64::MAX, Ordering::SeqCst);
        move_on_price.store(2 - policy_lag, Ordering::SeqCst);
        assert!(bridge
            .burn(&admitted.return_id, &owner)
            .unwrap_err()
            .to_string()
            .contains("request a fresh quote"));
        assert_eq!(owner.1.load(Ordering::SeqCst), 0);
        move_on_price.store(u64::MAX, Ordering::SeqCst);
        gap.store(1 - policy_lag, Ordering::SeqCst);
        if funding_height.is_some() {
            world.chain.set_balance(
                &payer.address(),
                admitted.record.extra["recovery"]["totalFee"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
        }
        if legacy_burn {
            certify_legacy_paced_burn(
                &world,
                &bridge,
                admitted.record.clone(),
                &owner,
                &payer.address(),
            );
        } else {
            bridge.burn(&admitted.return_id, &owner).unwrap();
        }
        assert_eq!(owner.1.load(Ordering::SeqCst), 1);

        primary_head.store(0, Ordering::SeqCst);
        gap.store(2, Ordering::SeqCst);
        if policy_lag == 0 || idle_boundary {
            let record = bridge
                .journal
                .ret(&hex(&admitted.return_id))
                .unwrap()
                .unwrap();
            let burned = unhex(record.burned.as_deref().unwrap()).unwrap();
            let trust = &world.root.trust;
            let session = RecoverySession::create(
                &world.chain.gamma,
                &evidence_of(&burned),
                RecoveryAuthority::new(trust.clone(), |_| Ok(())),
                &production_params(),
                deployment.clone(),
            )
            .unwrap();
            let mut request = TxRequest {
                chain_id: world.cfg.chain_id,
                nonce: 1,
                gas: 100_000,
                to: deployment.recovery,
                value: BigUint::default(),
                data: Vec::new(),
                max_fee_per_gas: 2_100_000u64.into(),
                max_priority_fee_per_gas: 100_000u64.into(),
            };
            let reader = EvmReader::new(world.chain.clone());
            let mut receipts =
                mine_holder_runs(&world, &bridge, &record, &payer, &session, &mut request);
            let checkpoints: Vec<_> = receipts
                .iter()
                .map(|receipt| Erc20RecoveryCheckpoint { receipt, gaps: &[] })
                .collect();
            bridge
                .index_erc20_recovery_progress(&admitted.return_id, &checkpoints)
                .unwrap();

            if separate_payer {
                let relay = world.evm_account("separate paced relayer");
                let relay_nonce = 9;
                let fail_first = relay_failure == Some(true);
                let relay_balance = BigUint::from(1_000_000_000_000_000u64);
                world
                    .chain
                    .set_balance(&relay.address(), relay_balance.clone());
                world.chain.with(|state| {
                    state.nonces.insert(relay.address(), relay_nonce);
                    world.chain.mine(state, vec![]);
                    world.chain.mine(state, vec![]);
                });
                let new_journal = || {
                    let mut options = holder_options(
                        &world,
                        World::store(),
                        HolderReleaseAdmission::from_deployment_release(&doc, expected).unwrap(),
                        &deployment,
                        0,
                        &clock_offset,
                    );
                    options.certified_tip_rpc = tip_rpc.clone();
                    options.certified_tip_public_key = Some(tip_public_key);
                    NativeBridgeV2::open(options).unwrap()
                };
                let relay_bridge = new_journal();
                let mut relay_record = record.clone();
                relay_record
                    .extra
                    .insert("executionPayer".into(), json!(hex(&relay.address())));
                relay_bridge.journal.restore_return(&relay_record).unwrap();
                relay_bridge
                    .index_erc20_recovery_progress(&admitted.return_id, &checkpoints)
                    .unwrap();
                let predecessor = GapPredecessor {
                    seq: receipts.len() as u64,
                    receipt: receipts.last().unwrap(),
                    cursor: None,
                };
                let packet = session
                    .gaps(GapEntry::Redeem, trust, &predecessor, &[], None)
                    .unwrap();
                let mut settlement = TxRequest {
                    nonce: relay_nonce,
                    to: world.cfg.vault,
                    data: packet.calldata.clone(),
                    ..request.clone()
                };
                let signer = CountPayer(&relay, AtomicUsize::new(0));
                let (head, wall) = world.chain.with(|state| {
                    (
                        state.blocks.last().unwrap().header.number_u64(),
                        state.blocks[state.blocks.len() - 2].header.timestamp * 1000,
                    )
                });
                let original = &record.extra["recovery"]["admission"]["feeWindow"];
                let mut terms = B1PayerRenewal {
                    return_id: admitted.return_id,
                    expires_ms: original["expiresMs"].as_str().unwrap().parse().unwrap(),
                    through_block: original["throughBlock"].as_str().unwrap().parse().unwrap(),
                    first_tip: 100_000u64.into(),
                    base_fee_ceiling_wei: None,
                    inclusion_tip_wei: None,
                    replacement_fee_cap_wei: None,
                    fresh_terms: false,
                    settlement: None,
                    settlement_nonce: None,
                    checkpoint_nonce: None,
                    drain: None,
                    restored: None,
                    max_fee_per_gas: 2_310_001u64.into(),
                    max_priority_fee_per_gas: 110_001u64.into(),
                    max_nonce: relay_nonce + if fail_first { 5 } else { 0 },
                    fee_budget: &relay_balance / 2u8,
                    max_transaction_fee: None,
                    max_replacements_per_nonce: 1,
                };
                let bind = |terms: &B1PayerRenewal| {
                    let endpoint = relay_bridge
                        .certified_settlement_endpoint()
                        .unwrap()
                        .unwrap();
                    relay_bridge.bind_final_settlement(
                        &admitted.return_id,
                        &packet,
                        &endpoint,
                        Some(terms),
                    )
                };
                assert!(bind(&terms)
                    .unwrap_err()
                    .to_string()
                    .contains("another settlement payer requires fresh payer terms"));
                let consent = |device: &NativeBridgeV2| {
                    let (journal, earlier) = device
                        .restored_consent(&admitted.return_id)
                        .unwrap()
                        .unwrap();
                    Some(RestoredConsent {
                        journal,
                        earlier_fees: Some(earlier),
                    })
                };
                terms.fresh_terms = true;
                terms.settlement_nonce = Some(relay_nonce);
                terms.base_fee_ceiling_wei = Some(2_000_000);
                terms.first_tip = 0u8.into();
                terms.inclusion_tip_wei = Some(100_000u64.into());
                terms.replacement_fee_cap_wei = Some(2_310_001u64.into());
                terms.through_block = head + 200;
                terms.expires_ms = wall + 100_000;
                terms.settlement = Some(B1SettlementLimits {
                    inclusion_block: head + if fail_first { 8 } else { 3 },
                    paid_block: head + if fail_first { 9 } else { 4 },
                    expires_ms: wall + if fail_first { 55_000 } else { 15_000 },
                });
                assert!(bind(&terms)
                    .unwrap_err()
                    .to_string()
                    .contains("restored without the return's earlier attempts"));
                terms.restored = consent(&relay_bridge);
                assert!(bind(&terms)
                    .unwrap_err()
                    .to_string()
                    .contains("require an expired deployment-bound authorization"));
                clock_offset.store(120_000, Ordering::SeqCst);
                terms.expires_ms += 120_000;
                terms.settlement.as_mut().unwrap().expires_ms += 120_000;
                for (nonce, detail) in [
                    (
                        None,
                        "fresh settlement requires an explicitly authorized nonce",
                    ),
                    (
                        Some(relay_nonce + 1),
                        "another settlement nonce requires fresh payer terms",
                    ),
                ] {
                    let invalid = B1PayerRenewal {
                        settlement_nonce: nonce,
                        ..terms.clone()
                    };
                    assert!(bind(&invalid).unwrap_err().to_string().contains(detail));
                }
                bind(&terms).unwrap();

                let bid = |terms: &B1PayerRenewal| {
                    relay_bridge.holder_recovery_bid(
                        &admitted.return_id,
                        &settlement,
                        &[],
                        true,
                        Some(terms),
                        None,
                    )
                };
                for invalid in [
                    B1PayerRenewal {
                        base_fee_ceiling_wei: Some(1u64 << 62),
                        ..terms.clone()
                    },
                    B1PayerRenewal {
                        inclusion_tip_wei: None,
                        ..terms.clone()
                    },
                    B1PayerRenewal {
                        replacement_fee_cap_wei: Some(2_099_999u64.into()),
                        ..terms.clone()
                    },
                ] {
                    assert!(bid(&invalid)
                        .unwrap_err()
                        .to_string()
                        .contains("fresh B1 terms require explicit market fee bounds"));
                }
                world
                    .chain
                    .set_post(Some(Box::new(|method, params, mut answer| {
                        if method == "eth_getBlockByNumber" && params[0] == "latest" {
                            answer["baseFeePerGas"] = json!(qty(2_000_001));
                        }
                        answer
                    })));
                assert!(bid(&terms)
                    .unwrap_err()
                    .to_string()
                    .contains("base fee exceeds the authorized B1 ceiling"));
                assert_eq!(signer.1.load(Ordering::SeqCst), 0);
                world.chain.set_post(None);
                let market = bid(&terms).unwrap();
                assert_eq!(market, (2_100_000u64.into(), 100_000u64.into()));
                (
                    settlement.max_fee_per_gas,
                    settlement.max_priority_fee_per_gas,
                ) = market;
                let signed = sign_tx(&signer, &settlement).unwrap();
                relay_bridge
                    .journal
                    .retain_payer_send(&relay_record, &signed.raw)
                    .unwrap();
                let rpc_sends = || {
                    world.chain.with(|state| {
                        state
                            .calls
                            .iter()
                            .filter(|method| *method == "eth_sendRawTransaction")
                            .count()
                    })
                };
                let prior_sends = rpc_sends();
                let offered = Arc::new(AtomicUsize::new(0));
                if !fail_first {
                    let sends = offered.clone();
                    world.chain.set_pre(Some(Box::new(move |method, params| {
                        if method != "eth_sendRawTransaction" {
                            return None;
                        }
                        sends.fetch_add(1, Ordering::SeqCst);
                        let raw = unhex(params[0].as_str().unwrap()).unwrap();
                        Some(Ok(json!(hex(&he(&[&raw])))))
                    })));
                }
                assert!(relay_bridge
                    .offer_holder_recovery(&admitted.return_id, &signed.raw, &[], Some(&terms))
                    .unwrap());
                if fail_first {
                    // The fixture's real RPC mines the unsupported recovery call as a failure.
                    let receipt = reader.receipt(&signed.hash).unwrap().unwrap();
                    assert_eq!(receipt.status, "0x0");
                    let hash = unhex(&receipt.block_hash).unwrap();
                    let (header, raw) = reader.header_by_hash(&hash).unwrap();
                    let certificate = reader.certificate_of(&header, &hash).unwrap();
                    let uc = verify_evm_uc(trust, &certificate, &world.cfg).unwrap();
                    bind_header(
                        &raw,
                        uc.input_record.block_hash.as_deref(),
                        uc.input_record.hash.as_deref(),
                    )
                    .unwrap();
                    let path = reader.receipt_path(&header, &hash, 0).unwrap();
                    assert_eq!(
                        mpt_verify(&header.receipts_root, &rlp_index_key(0), &path).unwrap(),
                        encode_receipt_json(&receipt).unwrap()
                    );

                    let next = reader.nonce(&relay.address(), "finalized").unwrap();
                    assert_eq!(next, relay_nonce + 1);
                    assert!(next < terms.max_nonce);
                    assert!(
                        reader.balance_at(&relay.address(), "finalized").unwrap()
                            > terms.fee_budget
                    );
                    let window = terms.settlement.unwrap();
                    assert!(reader.block_number().unwrap() + 2 < window.inclusion_block);
                    assert!(header.timestamp * 1000 + 120_000 + 15_000 < window.expires_ms);
                    let second = new_journal();
                    // A resolved Complete imports the burn and certified checkpoints.
                    // It carries no local sends or fee reservations from the first device.
                    assert!(relay_record.sends.is_empty());
                    second.journal.restore_return(&relay_record).unwrap();
                    second
                        .index_erc20_recovery_progress(&admitted.return_id, &checkpoints)
                        .unwrap();
                    let second_signer = CountPayer(&relay, AtomicUsize::new(0));
                    for (device, signer) in [(&relay_bridge, &signer), (&second, &second_signer)] {
                        let terms = B1PayerRenewal {
                            restored: consent(device),
                            ..terms.clone()
                        };
                        assert!(matches!(
                            device.reconcile(&admitted.return_id).unwrap(),
                            ReconcileResult::NotPaid { .. }
                        ));
                        let endpoint = device.certified_settlement_endpoint().unwrap().unwrap();
                        let sign_again = || {
                            device.bind_final_settlement(
                                &admitted.return_id,
                                &packet,
                                &endpoint,
                                Some(&terms),
                            )?;
                            let mut retry = TxRequest {
                                nonce: next,
                                ..settlement.clone()
                            };
                            (retry.max_fee_per_gas, retry.max_priority_fee_per_gas) = device
                                .holder_recovery_bid(
                                    &admitted.return_id,
                                    &retry,
                                    &[],
                                    true,
                                    Some(&terms),
                                    None,
                                )?;
                            sign_tx(signer, &retry)
                        };
                        assert!(sign_again()
                            .err()
                            .unwrap()
                            .to_string()
                            .contains("another settlement nonce requires fresh payer terms"));
                        let retry = TxRequest {
                            nonce: next,
                            ..settlement.clone()
                        };
                        assert!(device
                            .holder_recovery_bid(
                                &admitted.return_id,
                                &retry,
                                &[],
                                true,
                                Some(&terms),
                                None
                            )
                            .unwrap_err()
                            .to_string()
                            .contains("another settlement nonce requires fresh payer terms"));
                    }
                    assert_eq!(signer.1.load(Ordering::SeqCst), 1);
                    assert_eq!(second_signer.1.load(Ordering::SeqCst), 0);
                    assert_eq!(rpc_sends(), prior_sends + 1);
                    continue;
                }
                let verdict = verify_return(
                    &world.chain.gamma,
                    &evidence_of(&burned),
                    trust,
                    &production_params(),
                )
                .unwrap();
                world.chain.mine_empty();
                world.chain.with(|state| {
                    state
                        .vault
                        .redeem(
                            &verdict.eta,
                            verdict.min_segment,
                            &[],
                            &VerifierAnswer::Ret(verdict_abi(&verdict)),
                            RecipientBehaviour::Accepts,
                        )
                        .unwrap();
                    assert_eq!(
                        state
                            .vault
                            .events
                            .iter()
                            .filter(|event| matches!(
                                event, VaultEvent::Paid { eta, recipient, .. }
                                if eta == &verdict.eta && recipient == &payer.address()
                            ))
                            .count(),
                        1
                    );
                });
                world.chain.mine_holder_recovery(
                    signed.raw,
                    vec![Log {
                        address: world.cfg.vault.to_vec(),
                        topics: vec![
                            topic::paid().to_vec(),
                            verdict.eta.to_vec(),
                            address_word(&verdict.recipient).to_vec(),
                        ],
                        data: u256(&verdict.amount).to_vec(),
                    }],
                );
                for _ in 0..2 {
                    assert!(matches!(
                        relay_bridge.reconcile(&admitted.return_id).unwrap(),
                        ReconcileResult::Paid { tx_hash, .. } if tx_hash == signed.hash
                    ));
                }
                assert_eq!(
                    reader.nonce(&relay.address(), "finalized").unwrap(),
                    relay_nonce + 1
                );
                assert_eq!(signer.1.load(Ordering::SeqCst), 1);
                assert_eq!(offered.load(Ordering::SeqCst), 1);
                continue;
            }

            if legacy_burn {
                let mut options = holder_options(
                    &world,
                    store.clone(),
                    HolderReleaseAdmission::from_deployment_release(&doc, expected).unwrap(),
                    &deployment,
                    0,
                    &clock_offset,
                );
                options.certified_tip_rpc = tip_rpc.clone();
                options.certified_tip_public_key = Some(tip_public_key);
                let reopened = NativeBridgeV2::open(options).unwrap();
                let endpoint = reopened.certified_settlement_endpoint().unwrap().unwrap();
                let height = reader.block_number().unwrap() - 1;
                let packet = session
                    .gaps(
                        GapEntry::Redeem,
                        trust,
                        &GapPredecessor {
                            seq: receipts.len() as u64,
                            receipt: receipts.last().unwrap(),
                            cursor: None,
                        },
                        &[],
                        None,
                    )
                    .unwrap();
                let window_key = format!(
                    "nb2/v1/{}/settlement-window/{}",
                    &hex(&bridge.domain)[2..],
                    &hex(&admitted.return_id)[2..]
                );
                assert!(store.get(&window_key).unwrap().is_none());
                world.chain.mine_empty();
                assert_eq!(reader.block_number().unwrap(), height + 2);
                // The old packet would have missed its H+3 inclusion limit.
                let signer = CountPayer(&payer, AtomicUsize::new(0));
                request.to = world.cfg.vault;
                request.data = packet.calldata.clone();
                let result = reopened
                    .bind_final_settlement(&admitted.return_id, &packet, &endpoint, None)
                    .and_then(|_| {
                        reopened.holder_recovery_bid(
                            &admitted.return_id,
                            &request,
                            &[],
                            true,
                            None,
                            None,
                        )
                    })
                    .and_then(|_| sign_tx(&signer, &request));
                assert!(result.err().unwrap().to_string().contains(
                    "lacks an authorized idle settlement window; fresh payer terms are required"
                ));
                assert_eq!(signer.1.load(Ordering::SeqCst), 0);
                assert!(store.get(&window_key).unwrap().is_none());
                continue;
            }

            if idle_boundary || funding_height.is_some() {
                let predecessor = GapPredecessor {
                    seq: receipts.len() as u64,
                    receipt: receipts.last().unwrap(),
                    cursor: None,
                };
                let packet = session
                    .gaps(GapEntry::Redeem, trust, &predecessor, &[], None)
                    .unwrap();
                if let Some(height) = funding_height {
                    world.chain.with(|state| {
                        while state.blocks.len() as u64 - 2 < height {
                            world.chain.mine(state, vec![]);
                        }
                    });
                }
                let endpoint = bridge.certified_settlement_endpoint().unwrap().unwrap();
                let (height, observed_at) = world.chain.with(|state| {
                    let header = &state.blocks[state.blocks.len() - 2].header;
                    (header.number_u64(), header.timestamp * 1000)
                });
                if let Some(expected) = funding_height {
                    assert_eq!(height, expected);
                }
                world.chain.mine_empty(); // The next block arrives during preparation.
                bridge
                    .bind_final_settlement(&admitted.return_id, &packet, &endpoint, None)
                    .unwrap();
                let limits = |bridge: &NativeBridgeV2| {
                    bridge
                        .check_final_settlement(&admitted.return_id, &packet.calldata, None, false)
                        .map(|saved| saved.map(|(inclusion, paid, _)| (inclusion, paid)))
                };
                assert_eq!(
                    limits(&bridge).unwrap(),
                    Some((height + spacing - 1, height + spacing))
                );
                request.to = world.cfg.vault;
                request.data = packet.calldata.clone();
                (request.max_fee_per_gas, request.max_priority_fee_per_gas) = bridge
                    .holder_recovery_bid(&admitted.return_id, &request, &[], true, None, None)
                    .unwrap();
                let signer = CountPayer(&payer, AtomicUsize::new(0));
                let tx = sign_tx(&signer, &request).unwrap();
                bridge.journal.retain_payer_send(&record, &tx.raw).unwrap();
                let window_key = format!(
                    "nb2/v1/{}/settlement-window/{}",
                    &hex(&bridge.domain)[2..],
                    &hex(&admitted.return_id)[2..]
                );
                let bound = store.get(&window_key).unwrap().unwrap();
                let window: serde_json::Value = serde_json::from_str(&bound).unwrap();
                assert_eq!(window["callHash"], hex(&he(&[&request.data])));
                assert_eq!(window["payer"], hex(&payer.address()));
                assert_eq!(window["nonce"], request.nonce.to_string());
                assert_eq!(window["height"], height.to_string());
                assert_eq!(
                    window["expiresMs"],
                    (observed_at + spacing * 5000).to_string()
                );

                let mut options = holder_options(
                    &world,
                    store.clone(),
                    HolderReleaseAdmission::from_deployment_release(&doc, expected).unwrap(),
                    &deployment,
                    0,
                    &clock_offset,
                );
                options.certified_tip_rpc = tip_rpc.clone();
                options.certified_tip_public_key = Some(tip_public_key);
                let reopened = NativeBridgeV2::open(options).unwrap();
                let offer =
                    || reopened.offer_holder_recovery(&admitted.return_id, &tx.raw, &[], None);

                world
                    .chain
                    .set_post(Some(Box::new(|method, params, mut answer| {
                        if method == "eth_getBlockByNumber" && params[0] == "latest" {
                            answer["baseFeePerGas"] = json!(qty(2_000_001));
                        }
                        answer
                    })));
                assert!(offer()
                    .unwrap_err()
                    .to_string()
                    .contains("base fee exceeds the authorized B1 ceiling"));
                world.chain.set_post(None);
                clock_offset.store(spacing * 5000, Ordering::SeqCst);
                assert!(offer()
                    .unwrap_err()
                    .to_string()
                    .contains("last qualified settlement inclusion block has closed"));
                clock_offset.store(0, Ordering::SeqCst);
                assert!(reader.receipt(&tx.hash).unwrap().is_none());

                let last = height + spacing - 3 - policy_lag;
                world.chain.with(|state| {
                    while state.blocks.last().unwrap().header.number_u64() < last {
                        world.chain.mine(state, vec![]);
                    }
                });
                assert_eq!(
                    limits(&reopened).unwrap(),
                    Some((height + spacing - 1, height + spacing))
                );
                let reads = AtomicUsize::new(0);
                world
                    .chain
                    .set_post(Some(Box::new(move |method, _, answer| {
                        if method == "eth_blockNumber" && reads.fetch_add(1, Ordering::SeqCst) == 1
                        {
                            json!(qty(last + 1))
                        } else {
                            answer
                        }
                    })));
                assert!(limits(&reopened)
                    .unwrap_err()
                    .to_string()
                    .contains("last qualified settlement inclusion block has closed"));
                world.chain.set_post(None);

                let offered = Arc::new(AtomicUsize::new(0));
                let sends = offered.clone();
                world.chain.set_pre(Some(Box::new(move |method, params| {
                    if method != "eth_sendRawTransaction" {
                        return None;
                    }
                    sends.fetch_add(1, Ordering::SeqCst);
                    let raw = unhex(params[0].as_str().unwrap()).unwrap();
                    Some(Ok(json!(hex(&he(&[&raw])))))
                })));
                assert!(offer().unwrap());
                assert_eq!(offered.load(Ordering::SeqCst), 1);
                assert_eq!(signer.1.load(Ordering::SeqCst), 1);
                let mut verdict = verify_return(
                    &world.chain.gamma,
                    &evidence_of(&burned),
                    trust,
                    &production_params(),
                )
                .unwrap();
                assert_eq!(verdict.asset, world.cfg.asset);
                verdict.asset = asset_uct(); // The fixture uses the native vault model for payout accounting.
                let answer = VerifierAnswer::Ret(verdict_abi(&verdict));
                world.chain.mine_empty(); // Builders already fixed the next payload.
                world.chain.with(|state| {
                    state
                        .vault
                        .redeem(
                            &verdict.eta,
                            verdict.min_segment,
                            &[],
                            &answer,
                            RecipientBehaviour::Accepts,
                        )
                        .unwrap();
                    assert_eq!(
                        state
                            .vault
                            .events
                            .iter()
                            .filter(
                                |event| matches!(event, VaultEvent::Paid { eta, recipient, .. }
                        if eta == &verdict.eta && recipient == &verdict.recipient)
                            )
                            .count(),
                        1
                    );
                });
                world.chain.mine_holder_recovery(
                    tx.raw,
                    vec![Log {
                        address: world.cfg.vault.to_vec(),
                        topics: vec![
                            topic::paid().to_vec(),
                            verdict.eta.to_vec(),
                            address_word(&verdict.recipient).to_vec(),
                        ],
                        data: u256(&verdict.amount).to_vec(),
                    }],
                );
                assert_eq!(
                    reader.receipt(&tx.hash).unwrap().unwrap().block_number,
                    qty(last + 2)
                );
                assert_eq!(
                    reader.nonce(&payer.address(), "finalized").unwrap(),
                    request.nonce + 1
                );
                assert!(
                    matches!(reopened.reconcile(&admitted.return_id).unwrap(), ReconcileResult::Paid { tx_hash, .. } if tx_hash == tx.hash)
                );
                assert_eq!(store.get(&window_key).unwrap().unwrap(), bound);

                if funding_height.is_some() {
                    for segment in 1..=2 {
                        world.chain.with(|state| {
                            let old = state.vault.state();
                            let head = he(&[&old.head]);
                            state
                                .vault
                                .set_state(
                                    old.deposits,
                                    segment,
                                    0,
                                    old.outstanding,
                                    head,
                                    old.head,
                                    &[],
                                    &[],
                                )
                                .unwrap();
                            world
                                .chain
                                .holder_last_seal
                                .store(state.blocks.len() as u64, Ordering::SeqCst);
                            for _ in 0..spacing {
                                world.chain.mine(state, vec![]);
                            }
                        });
                    }
                    assert!(limits(&reopened)
                        .unwrap_err()
                        .to_string()
                        .contains("no longer matches the certified endpoint"));
                }
                continue;
            }

            if failed_settlement {
                let v = world.chain.with(|state| state.vault.state());
                let ids: Vec<_> = (1..=world.cfg.k).map(u256_64).collect();
                let tree = GapTree::build(&ids).unwrap();
                let after = next_head(&bridge.domain, v.segment, &v.head, &tree.root());
                let seal = world.chain.with(|state| {
                    state
                        .vault
                        .set_state(
                            v.deposits,
                            v.segment + 1,
                            0,
                            v.outstanding.clone(),
                            after,
                            v.head,
                            &[],
                            &ids,
                        )
                        .unwrap();
                    state.blocks.len() as u64
                });
                world.chain.holder_last_seal.store(seal, Ordering::SeqCst);
                world.chain.mine_external_logs(
                    payer.address(),
                    he(&[b"seal before failed settlement"]),
                    vec![Log {
                        address: world.cfg.vault.to_vec(),
                        topics: vec![
                            topic::segment_sealed().to_vec(),
                            u256_64(v.segment).to_vec(),
                        ],
                        data: segment_sealed_data(&v.head, &after, &ids),
                    }],
                );
                let eligible = seal + 11;
                let head = || {
                    world
                        .chain
                        .with(|state| state.blocks.last().unwrap().header.number_u64())
                };
                while head() < eligible - 4 {
                    world.chain.mine_empty();
                }
                let predecessor = GapPredecessor {
                    seq: receipts.len() as u64,
                    receipt: receipts.last().unwrap(),
                    cursor: None,
                };
                let gaps = [tree.prove(&session.redemption_id()).unwrap()];
                let packet = session
                    .gaps(GapEntry::Redeem, trust, &predecessor, &gaps, Some(v.head))
                    .unwrap();
                let prepare = |population| {
                    let endpoint = bridge.certified_settlement_endpoint().unwrap().unwrap();
                    assert_eq!(endpoint.population(), population);
                    bridge
                        .bind_final_settlement(&admitted.return_id, &packet, &endpoint, None)
                        .unwrap();
                };
                let count_payer = CountPayer(&payer, AtomicUsize::new(0));
                let sign = |nonce, earlier: &[&[u8]]| {
                    let mut request = TxRequest {
                        to: world.cfg.vault,
                        nonce,
                        data: packet.calldata.clone(),
                        ..request.clone()
                    };
                    (request.max_fee_per_gas, request.max_priority_fee_per_gas) = bridge
                        .holder_recovery_bid(
                            &admitted.return_id,
                            &request,
                            earlier,
                            true,
                            None,
                            None,
                        )?;
                    sign_tx(&count_payer, &request)
                };
                prepare(0);
                let window_key = format!(
                    "nb2/v1/{}/settlement-window/{}",
                    &hex(&bridge.domain)[2..],
                    &hex(&admitted.return_id)[2..],
                );
                let original_window = store.get(&window_key).unwrap().unwrap();
                let original = sign(request.nonce, &[]).unwrap();
                bridge
                    .journal
                    .retain_payer_send(&record, &original.raw)
                    .unwrap();
                let offered = Arc::new(AtomicUsize::new(0));
                let sends = offered.clone();
                world.chain.set_pre(Some(Box::new(move |method, params| {
                    if method != "eth_sendRawTransaction" {
                        return None;
                    }
                    sends.fetch_add(1, Ordering::SeqCst);
                    let raw = unhex(params[0].as_str().unwrap()).unwrap();
                    Some(Ok(json!(hex(&he(&[&raw])))))
                })));
                assert!(bridge
                    .offer_holder_recovery(&admitted.return_id, &original.raw, &[], None)
                    .unwrap());
                world.chain.with(|state| {
                    let refill: Vec<_> = (1000..1000 + world.cfg.k - 1).map(u256_64).collect();
                    state
                        .vault
                        .set_state(
                            v.deposits,
                            v.segment + 1,
                            world.cfg.k - 1,
                            v.outstanding.clone(),
                            after,
                            v.head,
                            &refill,
                            &ids,
                        )
                        .unwrap();
                    world.chain.mine(state, vec![]);
                });
                let failure = [
                    sel("LiabilityUnderflow(uint256,uint256)").as_slice(),
                    &u256_64(0),
                    &u256_64(1),
                ]
                .concat();
                world
                    .chain
                    .mine_holder_failure(original.raw.clone(), failure.clone());
                assert_eq!(head(), eligible - 1);
                let failed = reader.receipt(&original.hash).unwrap().unwrap();
                assert_eq!(failed.status, "0x0");
                assert_eq!(failed.block_number, qty(eligible - 2));
                world.chain.with(|state| {
                    let mined = &state.blocks[state.blocks.len() - 2];
                    assert_eq!(
                        mined.receipts[0].revert.as_deref(),
                        Some(failure.as_slice())
                    );
                });
                let failed_block = failed.block_hash;
                let calldata = hex(&packet.calldata);
                let historical_replays = Arc::new(AtomicUsize::new(0));
                let replays = historical_replays.clone();
                let revert = [sel("SealTooSoon(uint256)").as_slice(), &u256_64(eligible)].concat();
                let sends = offered.clone();
                world.chain.set_pre(Some(Box::new(move |method, params| {
                    if method == "eth_call"
                        && params[0]["data"] == calldata
                        && params[1]["blockHash"] == failed_block
                        && params.as_array().unwrap().len() == 2
                    {
                        replays.fetch_add(1, Ordering::SeqCst);
                        return Some(Err(RpcError {
                            status: 200,
                            code: 3,
                            message: "SealTooSoon".into(),
                            data: Some(json!(hex(&revert))),
                        }));
                    }
                    if method != "eth_sendRawTransaction" {
                        return None;
                    }
                    sends.fetch_add(1, Ordering::SeqCst);
                    let raw = unhex(params[0].as_str().unwrap()).unwrap();
                    Some(Ok(json!(hex(&he(&[&raw])))))
                })));
                prepare(world.cfg.k - 1);
                assert_eq!(
                    bridge
                        .check_final_settlement(&admitted.return_id, &packet.calldata, None, false)
                        .unwrap()
                        .map(|(inclusion, paid, _)| (inclusion, paid)),
                    Some((eligible + 1, eligible + 2))
                );
                let err = sign(request.nonce + 1, &[&original.raw]).err().unwrap();
                assert!(err
                    .to_string()
                    .contains("another settlement nonce requires fresh payer terms"));
                assert_eq!(store.get(&window_key).unwrap().unwrap(), original_window);
                let mut base_packet: serde_json::Value =
                    serde_json::from_str(&original_window).unwrap();
                let fields = base_packet.as_object_mut().unwrap();
                assert_eq!(
                    fields.remove("nonce").unwrap(),
                    json!(request.nonce.to_string())
                );
                for field in ["callHash", "payer", "vaultHead"] {
                    fields.remove(field);
                }
                let base_window = json!({
                    "inclusionBlock": base_packet["inclusionBlock"],
                    "paidBlock": base_packet["paidBlock"],
                    "expiresMs": base_packet["expiresMs"],
                })
                .to_string();
                let digest = hex(&he(&[&packet.calldata]));
                assert!(store
                    .put_if(
                        &format!("{window_key}/original/{}", &digest[2..]),
                        None,
                        &base_packet.to_string()
                    )
                    .unwrap());
                assert!(store
                    .put_if(&window_key, Some(&original_window), &base_window)
                    .unwrap());
                let unknown = sign(request.nonce + 1, &[]).err().unwrap();
                assert!(unknown
                    .to_string()
                    .contains("original settlement nonce is unknown; fresh payer terms"));
                let retired = sign(request.nonce + 1, &[&original.raw]).err().unwrap();
                assert!(retired
                    .to_string()
                    .contains("another settlement nonce requires fresh payer terms"));
                assert_eq!(store.get(&window_key).unwrap().unwrap(), base_window);
                assert_eq!(historical_replays.load(Ordering::SeqCst), 0);
                assert_eq!(count_payer.1.load(Ordering::SeqCst), 1);
                assert_eq!(offered.load(Ordering::SeqCst), 1);
                continue;
            }

            let endpoint = bridge.certified_settlement_endpoint().unwrap().unwrap();
            let predecessor = GapPredecessor {
                seq: receipts.len() as u64,
                receipt: receipts.last().unwrap(),
                cursor: None,
            };
            let packet = session
                .gaps(GapEntry::Redeem, trust, &predecessor, &[], None)
                .unwrap();
            let settlement = TxRequest {
                to: world.cfg.vault,
                data: packet.calldata.clone(),
                ..request.clone()
            };
            let count_payer = CountPayer(&payer, AtomicUsize::new(0));
            let sign = |renewal| {
                let (max_fee_per_gas, max_priority_fee_per_gas) = bridge.holder_recovery_bid(
                    &admitted.return_id,
                    &settlement,
                    &[],
                    true,
                    renewal,
                    None,
                )?;
                sign_tx(
                    &count_payer,
                    &TxRequest {
                        max_fee_per_gas,
                        max_priority_fee_per_gas,
                        ..settlement.clone()
                    },
                )
            };
            bridge
                .bind_final_settlement(&admitted.return_id, &packet, &endpoint, None)
                .unwrap();
            let original = sign(None).unwrap();
            bridge
                .journal
                .retain_payer_send(&record, &original.raw)
                .unwrap();
            assert!(bridge.evm.receipt(&original.hash).unwrap().is_none());
            world.chain.with(|state| {
                for _ in 0..spacing - 3 {
                    world.chain.mine(state, vec![]);
                }
            });
            assert!(bridge
                .offer_holder_recovery(&admitted.return_id, &original.raw, &[], None)
                .unwrap_err()
                .to_string()
                .contains("last qualified settlement inclusion block has closed"));
            assert_eq!(count_payer.1.load(Ordering::SeqCst), 1);

            let mut portable = holder_options(
                &world,
                World::store(),
                HolderReleaseAdmission::from_deployment_release(&doc, expected).unwrap(),
                &deployment,
                0,
                &clock_offset,
            );
            portable.certified_tip_rpc = tip_rpc.clone();
            portable.certified_tip_public_key = Some(tip_public_key);
            let portable = NativeBridgeV2::open(portable).unwrap();
            portable.journal.restore_return(&record).unwrap();
            portable
                .quote_restored_holder_work(&admitted.return_id, &checkpoints)
                .unwrap();
            let portable_endpoint = portable.certified_settlement_endpoint().unwrap().unwrap();
            if !wuct {
                assert!(portable
                    .bind_final_settlement(&admitted.return_id, &packet, &portable_endpoint, None)
                    .unwrap_err()
                    .to_string()
                    .contains("fresh payer consent is required"));
            }

            let head = world
                .chain
                .with(|state| state.blocks.last().unwrap().header.number_u64());
            let capped = 2_000_000u64;
            let mut renewal = B1PayerRenewal {
                return_id: admitted.return_id,
                expires_ms: 0,
                through_block: head + 200,
                first_tip: 0u8.into(),
                base_fee_ceiling_wei: Some(capped),
                inclusion_tip_wei: Some(100_000u64.into()),
                replacement_fee_cap_wei: Some(2_310_001u64.into()),
                fresh_terms: true,
                settlement: None,
                settlement_nonce: None,
                checkpoint_nonce: None,
                drain: None,
                restored: None,
                max_fee_per_gas: 2_310_001u64.into(),
                max_priority_fee_per_gas: 200_000u64.into(),
                max_nonce: 200,
                fee_budget: BigUint::from(10u8).pow(30),
                max_transaction_fee: None,
                max_replacements_per_nonce: 1,
            };
            let wall = world
                .chain
                .with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000);
            renewal.expires_ms = wall + 100_000;
            renewal.settlement_nonce = Some(settlement.nonce);
            renewal.settlement = Some(B1SettlementLimits {
                inclusion_block: head + 2,
                paid_block: head + 3,
                expires_ms: wall + 15_000,
            });
            if tranches {
                let drain = B1PayerRenewal {
                    settlement: None,
                    settlement_nonce: None,
                    drain: Some(B1Drain {
                        nonce: settlement.nonce,
                        tx_hash: original.hash,
                    }),
                    ..renewal.clone()
                };
                assert!(bridge
                    .holder_recovery_bid(
                        &admitted.return_id,
                        &settlement,
                        &[&original.raw],
                        true,
                        Some(&drain),
                        Some(original.hash)
                    )
                    .unwrap_err()
                    .to_string()
                    .contains("requires a proven-stale settlement"));
            }
            let ready = bridge.certified_settlement_endpoint().unwrap().unwrap();
            assert!(bridge
                .bind_final_settlement(&admitted.return_id, &packet, &ready, Some(&renewal))
                .unwrap_err()
                .to_string()
                .contains("require an expired deployment-bound authorization"));

            clock_offset.store(120_000, Ordering::SeqCst);
            renewal.expires_ms += 120_000;
            renewal.settlement.as_mut().unwrap().expires_ms += 120_000;
            world
                .chain
                .set_balance(&payer.address(), renewal.fee_budget.clone());
            let rescue_endpoint = bridge.certified_settlement_endpoint().unwrap().unwrap();
            let accepted = renewal.settlement.unwrap();
            for oversized in [
                B1SettlementLimits {
                    inclusion_block: head + 11,
                    paid_block: head + 12,
                    ..accepted
                },
                B1SettlementLimits {
                    expires_ms: wall + 120_000 + 55_001,
                    ..accepted
                },
            ] {
                let terms = B1PayerRenewal {
                    settlement: Some(oversized),
                    ..renewal.clone()
                };
                assert!(bridge
                    .bind_final_settlement(
                        &admitted.return_id,
                        &packet,
                        &rescue_endpoint,
                        Some(&terms)
                    )
                    .unwrap_err()
                    .to_string()
                    .contains("rescue settlement limits exceed the certified packet window"));
            }
            let pending = sign_tx(&payer, &settlement).unwrap();
            world.chain.with(|state| state.pool.push(pending.raw));
            assert!(bridge
                .bind_final_settlement(
                    &admitted.return_id,
                    &packet,
                    &rescue_endpoint,
                    Some(&renewal)
                )
                .unwrap_err()
                .to_string()
                .contains("reconcile outstanding payer nonces"));
            world.chain.with(|state| state.pool.clear());
            let restart = || {
                let mut options = holder_options(
                    &world,
                    store.clone(),
                    HolderReleaseAdmission::from_deployment_release(&doc, expected).unwrap(),
                    &deployment,
                    0,
                    &clock_offset,
                );
                options.certified_tip_rpc = tip_rpc.clone();
                options.certified_tip_public_key = Some(tip_public_key);
                NativeBridgeV2::open(options).unwrap()
            };
            let reopened = restart();
            let bid = |hash| {
                reopened.holder_recovery_bid(
                    &admitted.return_id,
                    &settlement,
                    &[&original.raw],
                    true,
                    Some(&renewal),
                    hash,
                )
            };
            let old = decode_signed_tx(&original.raw).unwrap().request;
            assert_eq!(
                bid(Some(original.hash)).unwrap(),
                (
                    old.max_fee_per_gas.clone(),
                    old.max_priority_fee_per_gas.clone()
                )
            );
            let (max_fee_per_gas, max_priority_fee_per_gas) = bid(None).unwrap();
            let replacement = sign_tx(
                &count_payer,
                &TxRequest {
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                    ..settlement.clone()
                },
            )
            .unwrap();
            let replacement = decode_signed_tx(&replacement.raw).unwrap().request;
            assert!(replacement.max_fee_per_gas > old.max_fee_per_gas);
            assert_eq!(
                replacement,
                TxRequest {
                    max_fee_per_gas: replacement.max_fee_per_gas.clone(),
                    max_priority_fee_per_gas: replacement.max_priority_fee_per_gas.clone(),
                    ..old.clone()
                }
            );
            assert_eq!(count_payer.1.load(Ordering::SeqCst), 2);

            world.chain.with(|state| {
                for _ in 0..2 {
                    world.chain.mine(state, vec![]);
                }
            });
            assert!(wall + 122_000 < renewal.expires_ms);
            assert!(wall + 122_000 < renewal.settlement.unwrap().expires_ms);
            let newer = portable.certified_settlement_endpoint().unwrap().unwrap();
            if !wuct {
                assert!(portable
                    .bind_final_settlement(
                        &admitted.return_id,
                        &packet,
                        &newer,
                        Some(&B1PayerRenewal {
                            restored: Some(RestoredConsent {
                                journal: portable
                                    .restored_consent(&admitted.return_id)
                                    .unwrap()
                                    .unwrap()
                                    .0,
                                earlier_fees: None,
                            }),
                            ..renewal.clone()
                        }),
                    )
                    .unwrap_err()
                    .to_string()
                    .contains("last qualified settlement inclusion block has closed"));
            }
            assert!(bid(None)
                .unwrap_err()
                .to_string()
                .contains("last qualified settlement inclusion block has closed"));
            assert_eq!(count_payer.1.load(Ordering::SeqCst), 2);

            let eta = session.redemption_id();
            let mut verdict = verify_return(
                &world.chain.gamma,
                &evidence_of(&burned),
                trust,
                &production_params(),
            )
            .unwrap();
            assert_eq!(verdict.asset, world.cfg.asset);
            // The fixture uses the native vault model for payout accounting.
            verdict.asset = asset_uct();
            let answer = VerifierAnswer::Ret(verdict_abi(&verdict));
            let start_head = endpoint.head();
            let mut gaps = Vec::new();
            for index in 0..uncovered {
                let (block, log) = world.chain.with(|state| {
                    if index > 0 {
                        for _ in 0..9 {
                            world.chain.mine(state, vec![]);
                        }
                    }
                    for i in 0..world.cfg.k {
                        let id = he(&[&u256_64(index * world.cfg.k + i + 1)]);
                        state
                            .vault
                            .deposit(&1u8.into(), &first_owner_of(&owner.public_key()), &id)
                            .unwrap();
                        let mut dummy = verdict.clone();
                        dummy.eta = id;
                        dummy.min_segment = index;
                        dummy.amount = 1u8.into();
                        state
                            .vault
                            .redeem(
                                &id,
                                index,
                                &[],
                                &VerifierAnswer::Ret(verdict_abi(&dummy)),
                                RecipientBehaviour::Accepts,
                            )
                            .unwrap();
                    }
                    let VaultEvent::SegmentSealed {
                        segment,
                        before,
                        after,
                        ids,
                    } = state.vault.events.last().unwrap()
                    else {
                        panic!("expected a seal");
                    };
                    gaps.push(GapTree::build(ids).unwrap().prove(&eta).unwrap());
                    let block = state.blocks.len() as u64;
                    world.chain.holder_last_seal.store(block, Ordering::SeqCst);
                    (
                        block,
                        Log {
                            address: world.cfg.vault.to_vec(),
                            topics: vec![
                                topic::segment_sealed().to_vec(),
                                u256_64(*segment).to_vec(),
                            ],
                            data: segment_sealed_data(before, after, ids),
                        },
                    )
                });
                assert_eq!(
                    world.chain.mine_external_logs(
                        payer.address(),
                        he(&[&u256_64(block)]),
                        vec![log]
                    ),
                    block
                );
            }
            // Restart after the seal spacing has already elapsed, with the old call absent from the pool.
            for _ in 0..11 {
                world.chain.mine_empty();
            }
            let reopened = restart();
            assert!(reader.receipt(&original.hash).unwrap().is_none());
            assert_eq!(
                reader.nonce(&payer.address(), "pending").unwrap(),
                settlement.nonce
            );
            assert_eq!(
                reopened
                    .certified_settlement_endpoint()
                    .unwrap()
                    .unwrap()
                    .segment(),
                verdict.min_segment + uncovered
            );
            world.chain.with(|state| {
                assert!(matches!(
                    state.vault.redeem(&eta, verdict.min_segment, &[], &answer, RecipientBehaviour::Accepts),
                    Err(Error::Rule(error)) if error.rule == Rule::StaleEndpoint
                ));
            });
            let (height, wall) = world.chain.with(|state| {
                let header = &state.blocks[state.blocks.len() - 2].header;
                (header.number_u64(), header.timestamp * 1000 + 120_000)
            });
            renewal.through_block = height + 200;
            renewal.expires_ms = wall + 125_000;
            renewal.settlement = Some(B1SettlementLimits {
                inclusion_block: height + 40,
                paid_block: height + 41,
                expires_ms: wall + 120_000,
            });
            let replay = |terms: &B1PayerRenewal| {
                reopened.holder_recovery_bid(
                    &admitted.return_id,
                    &settlement,
                    &[&original.raw],
                    true,
                    Some(terms),
                    Some(original.hash),
                )
            };
            let sends = || {
                world.chain.with(|state| {
                    state
                        .calls
                        .iter()
                        .filter(|method| *method == "eth_sendRawTransaction")
                        .count()
                })
            };
            let attempts = sends();
            let signatures = count_payer.1.load(Ordering::SeqCst);
            let limits = renewal.settlement.unwrap();
            let mut drain = renewal.clone();
            if tranches {
                assert!(replay(&renewal)
                    .unwrap_err()
                    .to_string()
                    .contains("unqualified catch-up horizon"));
                let checkpoint = B1PayerRenewal {
                    checkpoint_nonce: Some(settlement.nonce),
                    settlement: None,
                    settlement_nonce: None,
                    ..renewal.clone()
                };
                assert!(replay(&checkpoint)
                    .unwrap_err()
                    .to_string()
                    .contains("checkpoint authorization only covers a checkpoint"));
                drain = B1PayerRenewal {
                    expires_ms: wall + 15_000,
                    through_block: height + 4,
                    base_fee_ceiling_wei: Some(2_000_000),
                    settlement: None,
                    settlement_nonce: None,
                    drain: Some(B1Drain {
                        nonce: settlement.nonce,
                        tx_hash: original.hash,
                    }),
                    max_nonce: settlement.nonce,
                    max_fee_per_gas: old.max_fee_per_gas.clone(),
                    max_priority_fee_per_gas: old.max_priority_fee_per_gas.clone(),
                    // The unused replacement above reserved its higher fee at this nonce.
                    fee_budget: BigUint::from(old.gas) * &replacement.max_fee_per_gas,
                    ..renewal.clone()
                };
                let wrong = B1PayerRenewal {
                    drain: Some(B1Drain {
                        nonce: settlement.nonce,
                        tx_hash: [1; 32],
                    }),
                    ..drain.clone()
                };
                assert!(replay(&wrong)
                    .unwrap_err()
                    .to_string()
                    .contains("exact saved settlement"));
                let short = B1PayerRenewal {
                    expires_ms: wall + 14_999,
                    ..drain.clone()
                };
                assert!(replay(&short)
                    .unwrap_err()
                    .to_string()
                    .contains("does not cover certified failure"));
                let underfunded = B1PayerRenewal {
                    fee_budget: &drain.fee_budget - 1u8,
                    ..drain.clone()
                };
                assert!(replay(&underfunded)
                    .unwrap_err()
                    .to_string()
                    .contains("exceeds the authorized fee budget"));
                // The same settlement signed by a restored copy. Its consent names one budget for everything signed there.
                let mut earlier = BigUint::default();
                for key in store.list("nb2/").unwrap() {
                    if key.starts_with("nb2/b1-payer/v1/") || key.contains("/return/") {
                        continue;
                    }
                    let value = store.get(&key).unwrap().unwrap();
                    if key.starts_with("nb2/payer-fees/v1/")
                        && !key.ends_with(&format!("/{}", settlement.nonce))
                    {
                        earlier += value.parse::<BigUint>().unwrap();
                    }
                    let copied = &portable.journal.store;
                    let previous = copied.get(&key).unwrap();
                    assert!(copied.put_if(&key, previous.as_deref(), &value).unwrap());
                }
                assert!(earlier > BigUint::default());
                // Only the exact retained packet on this deployment's chain can bind the payer.
                let held = portable.journal.ret(&hex(&admitted.return_id)).unwrap();
                let unbound = |raw: &[u8], message: &str| {
                    let error = portable
                        .bind_execution_payer(&admitted.return_id, raw)
                        .unwrap_err();
                    assert_eq!(error.reason(), Some(WalletReason::BadInput));
                    assert!(error.to_string().contains(message), "{error}");
                    assert_eq!(
                        portable.journal.ret(&hex(&admitted.return_id)).unwrap(),
                        held
                    );
                };
                let mut unindexed = old.clone();
                unindexed.gas -= 1;
                unbound(
                    &sign_tx(&payer, &unindexed).unwrap().raw,
                    "has not retained that signed payout packet",
                );
                let mut foreign = old.clone();
                foreign.chain_id += 1;
                let foreign = sign_tx(&payer, &foreign).unwrap();
                portable
                    .journal
                    .retain_payer_send(held.as_ref().unwrap(), &foreign.raw)
                    .unwrap();
                unbound(&foreign.raw, "belongs to another chain");
                portable
                    .bind_execution_payer(&admitted.return_id, &original.raw)
                    .unwrap();
                let (journal, _) = portable
                    .restored_consent(&admitted.return_id)
                    .unwrap()
                    .unwrap();
                let restored_drain = |fee_budget: BigUint| {
                    portable.holder_recovery_bid(
                        &admitted.return_id,
                        &settlement,
                        &[&original.raw],
                        true,
                        Some(&B1PayerRenewal {
                            restored: Some(RestoredConsent {
                                journal,
                                earlier_fees: None,
                            }),
                            fee_budget,
                            ..drain.clone()
                        }),
                        Some(original.hash),
                    )
                };
                let both = &drain.fee_budget + &earlier;
                for short in [drain.fee_budget.clone(), &both - 1u8] {
                    let error = restored_drain(short).unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .contains("exceeds the authorized fee budget"),
                        "{error}"
                    );
                }
                assert_eq!(
                    restored_drain(both).unwrap(),
                    (
                        old.max_fee_per_gas.clone(),
                        old.max_priority_fee_per_gas.clone()
                    )
                );
                let replacement = B1PayerRenewal {
                    max_fee_per_gas: 3_000_000u64.into(),
                    max_priority_fee_per_gas: 200_000u64.into(),
                    fee_budget: BigUint::from(old.gas) * 3_000_000u64,
                    ..drain.clone()
                };
                assert!(
                    reopened
                        .holder_recovery_bid(
                            &admitted.return_id,
                            &settlement,
                            &[&original.raw],
                            true,
                            Some(&replacement),
                            None
                        )
                        .unwrap()
                        .0
                        > old.max_fee_per_gas
                );
            } else {
                for settlement in [
                    B1SettlementLimits {
                        inclusion_block: height + 1,
                        paid_block: height + 2,
                        ..limits
                    },
                    B1SettlementLimits {
                        inclusion_block: height + 5,
                        paid_block: height + 6,
                        ..limits
                    },
                    B1SettlementLimits {
                        expires_ms: wall + 25_000,
                        ..limits
                    },
                ] {
                    renewal.settlement = Some(settlement);
                    assert!(replay(&renewal).unwrap_err().to_string().contains(
                    "stale settlement leaves too little time or too few blocks for certified Paid"
                ));
                    assert_eq!(sends(), attempts);
                    assert_eq!(count_payer.1.load(Ordering::SeqCst), signatures);
                }
                renewal.settlement = Some(limits);
                let first_tip = renewal.inclusion_tip_wei.replace(1u8.into());
                world.chain.set_post(Some(Box::new(|method, _, answer| {
                    if method == "eth_maxPriorityFeePerGas" {
                        json!("0x2")
                    } else {
                        answer
                    }
                })));
                assert!(replay(&renewal)
                    .unwrap_err()
                    .to_string()
                    .contains("cannot cover inclusion"));
                world.chain.set_post(None);
                renewal.inclusion_tip_wei = first_tip;

                let max_nonce = renewal.max_nonce;
                // The saved failure plus one Advance and settlement fits. Reserve
                // the second Advance allowed by a seal during the failed call.
                renewal.max_nonce = settlement.nonce + 2;
                assert!(replay(&renewal)
                    .unwrap_err()
                    .to_string()
                    .contains("fallback nonce slots"));
                renewal.max_nonce = max_nonce;
            }
            assert_eq!(sends(), attempts);
            assert_eq!(count_payer.1.load(Ordering::SeqCst), signatures);
            assert_eq!(
                replay(&drain).unwrap(),
                (old.max_fee_per_gas, old.max_priority_fee_per_gas)
            );
            assert_eq!(reader.send_raw(&original.raw).unwrap(), original.hash);
            let failed = reader.receipt(&original.hash).unwrap().unwrap();
            assert_eq!(failed.status, "0x0");
            let block_hash = unhex(&failed.block_hash).unwrap();
            let (header, raw) = reader.header_by_hash(&block_hash).unwrap();
            let certificate = reader.certificate_of(&header, &block_hash).unwrap();
            let uc = verify_evm_uc(trust, &certificate, &world.cfg).unwrap();
            bind_header(
                &raw,
                uc.input_record.block_hash.as_deref(),
                uc.input_record.hash.as_deref(),
            )
            .unwrap();
            let path = reader.receipt_path(&header, &block_hash, 0).unwrap();
            assert_eq!(
                mpt_verify(&header.receipts_root, &rlp_index_key(0), &path).unwrap(),
                encode_receipt_json(&failed).unwrap()
            );
            assert!(matches!(
                reopened.reconcile(&admitted.return_id).unwrap(),
                ReconcileResult::NotPaid { .. }
            ));

            let run_count = receipts.len();
            let foreign = tranches.then(|| {
                RecoverySession::create(
                    &world.chain.gamma,
                    &evidence_of(&foreign_burn(wuct)),
                    RecoveryAuthority::new(trust.clone(), |_| Ok(())),
                    &production_params(),
                    deployment.clone(),
                )
                .unwrap()
            });
            let mut cursor = None;
            let mut nonce = settlement.nonce + 1;
            let mut chunks = gaps.chunks_exact(3);
            for witnesses in &mut chunks {
                let prior = GapPredecessor {
                    seq: receipts.len() as u64,
                    receipt: receipts.last().unwrap(),
                    cursor: cursor.take(),
                };
                let advance = session
                    .gaps(
                        GapEntry::Advance,
                        trust,
                        &prior,
                        witnesses,
                        prior.cursor.is_none().then_some(start_head),
                    )
                    .unwrap();
                let mut request = TxRequest {
                    nonce,
                    to: deployment.recovery,
                    data: advance.calldata,
                    ..settlement.clone()
                };
                let tranche = B1PayerRenewal {
                    checkpoint_nonce: Some(nonce),
                    settlement: None,
                    settlement_nonce: None,
                    max_nonce: nonce,
                    through_block: reader.block_number().unwrap() + 50,
                    expires_ms: world
                        .chain
                        .with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000)
                        + 130_000,
                    ..renewal.clone()
                };
                if tranches {
                    assert!(reopened
                        .holder_recovery_bid(
                            &admitted.return_id,
                            &request,
                            &[],
                            true,
                            Some(&drain),
                            None
                        )
                        .unwrap_err()
                        .to_string()
                        .contains("drain authorization requires"));
                }
                if let Some(other) = foreign.as_ref().filter(|_| nonce < settlement.nonce + 3) {
                    // Another return's valid checkpoint, and this Advance moved into the other
                    // session, are refused at the authorized nonce before any signature.
                    let signed = count_payer.1.load(Ordering::SeqCst);
                    let run = other
                        .run(0, other.operation_count().min(16), trust, None)
                        .unwrap();
                    let mut moved = request.data.clone();
                    moved[68..110].copy_from_slice(&run.calldata[68..110]);
                    assert_ne!(moved, request.data);
                    // A well-formed Advance in this session with a short batch, or with a
                    // witness for a segment the vault never sealed, is refused as well.
                    let rebuilt = |witnesses: &[Vec<u8>]| {
                        let prior = GapPredecessor {
                            seq: prior.seq,
                            receipt: prior.receipt,
                            cursor: prior.cursor.as_ref().map(|c| GapCursor {
                                next: c.next,
                                head: c.head,
                            }),
                        };
                        session
                            .gaps(
                                GapEntry::Advance,
                                trust,
                                &prior,
                                witnesses,
                                prior.cursor.is_none().then_some(start_head),
                            )
                            .unwrap()
                            .calldata
                    };
                    let mut ids: Vec<[u8; 32]> = (0..world.cfg.k)
                        .map(|i| he(&[b"unsealed", &u256_64(i)]))
                        .collect();
                    ids.sort();
                    let mut forged = witnesses.to_vec();
                    forged[0] = GapTree::build(&ids).unwrap().prove(&eta).unwrap();
                    for (data, refusal) in [
                        (moved, "does not continue the authorized recovery session"),
                        (
                            run.calldata,
                            "does not continue the authorized recovery session",
                        ),
                        (
                            rebuilt(&witnesses[..2]),
                            "Advance must cover the admitted gap batch",
                        ),
                        (
                            rebuilt(&forged),
                            "Advance witnesses differ from the certified vault history",
                        ),
                    ] {
                        let error = reopened
                            .holder_recovery_bid(
                                &admitted.return_id,
                                &TxRequest {
                                    data,
                                    ..request.clone()
                                },
                                &[],
                                true,
                                Some(&tranche),
                                None,
                            )
                            .unwrap_err();
                        assert!(error.to_string().contains(refusal), "{error}");
                    }
                    // A listing that withholds the newest certified seal cannot end the archive
                    // early, even though the authorized Advance's own witnesses are genuine.
                    let newest = verdict.min_segment + uncovered - 1;
                    let sent = sends();
                    world
                        .chain
                        .with(|state| state.faults.hide_segments.insert(newest));
                    let error = reopened
                        .holder_recovery_bid(
                            &admitted.return_id,
                            &request,
                            &[],
                            true,
                            Some(&tranche),
                            None,
                        )
                        .unwrap_err();
                    world
                        .chain
                        .with(|state| state.faults.hide_segments.remove(&newest));
                    assert!(
                        error
                            .to_string()
                            .contains(&format!("no SegmentSealed log of segment {newest}")),
                        "{error}"
                    );
                    assert_eq!(sends(), sent);
                    assert_eq!(count_payer.1.load(Ordering::SeqCst), signed);
                }
                (request.max_fee_per_gas, request.max_priority_fee_per_gas) = reopened
                    .holder_recovery_bid(
                        &admitted.return_id,
                        &request,
                        &[],
                        true,
                        Some(&tranche),
                        None,
                    )
                    .unwrap();
                let signed = sign_tx(&count_payer, &request).unwrap();
                reopened
                    .journal
                    .retain_payer_send(&record, &signed.raw)
                    .unwrap();
                let event = advance.event.unwrap();
                world.chain.mine_holder_recovery(
                    signed.raw,
                    vec![Log {
                        address: deployment.recovery.to_vec(),
                        topics: event.topics.iter().map(|topic| topic.to_vec()).collect(),
                        data: event.data.clone(),
                    }],
                );
                receipts.push(
                    recovery_rpc_source(&reader, signed.hash)(&deployment.recovery, &event)
                        .unwrap(),
                );
                let checkpoints: Vec<_> = receipts
                    .iter()
                    .enumerate()
                    .map(|(index, receipt)| {
                        let covered = index
                            .checked_sub(run_count)
                            .map(|i| &gaps[3 * i..3 * (i + 1)])
                            .unwrap_or(&[]);
                        Erc20RecoveryCheckpoint {
                            receipt,
                            gaps: covered,
                        }
                    })
                    .collect();
                reopened
                    .index_erc20_recovery_progress(&admitted.return_id, &checkpoints)
                    .unwrap();
                cursor = Some(GapCursor {
                    next: advance.next,
                    head: advance.head.unwrap(),
                });
                nonce += 1;
            }
            renewal.settlement_nonce = Some(nonce);
            let refreshed = reopened.certified_settlement_endpoint().unwrap().unwrap();
            let prepared_at = reader.block_number().unwrap() - 1;
            let now = world
                .chain
                .with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000)
                + 120_000;
            if tranches {
                renewal.through_block = prepared_at + 50;
                renewal.expires_ms = now + 30_000;
                renewal.settlement = Some(B1SettlementLimits {
                    inclusion_block: prepared_at + 3,
                    paid_block: prepared_at + 4,
                    expires_ms: now + 15_000,
                });
            } else {
                renewal.settlement = Some(B1SettlementLimits {
                    inclusion_block: prepared_at + spacing - 1,
                    paid_block: prepared_at + spacing,
                    expires_ms: now + spacing * 5000,
                });
            }
            let prior = GapPredecessor {
                seq: receipts.len() as u64,
                receipt: receipts.last().unwrap(),
                cursor,
            };
            let updated = session
                .gaps(
                    GapEntry::Redeem,
                    trust,
                    &prior,
                    chunks.remainder(),
                    prior.cursor.is_none().then_some(start_head),
                )
                .unwrap();
            reopened
                .bind_final_settlement(&admitted.return_id, &updated, &refreshed, Some(&renewal))
                .unwrap();
            let mut next = TxRequest {
                nonce,
                data: updated.calldata,
                ..settlement
            };
            assert_eq!(
                reopened
                    .check_final_settlement(&admitted.return_id, &next.data, Some(&renewal), false)
                    .unwrap(),
                Some(if tranches {
                    (prepared_at + 3, prepared_at + 4, 15_000)
                } else {
                    (
                        prepared_at + spacing - 1,
                        prepared_at + spacing,
                        spacing * 5000,
                    )
                })
            );
            (next.max_fee_per_gas, next.max_priority_fee_per_gas) = reopened
                .holder_recovery_bid(&admitted.return_id, &next, &[], true, Some(&renewal), None)
                .unwrap();
            let paid = sign_tx(&count_payer, &next).unwrap();
            reopened
                .journal
                .retain_payer_send(&record, &paid.raw)
                .unwrap();
            world.chain.with(|state| {
                state
                    .vault
                    .redeem(
                        &eta,
                        verdict.min_segment,
                        &encode_history(&start_head, &gaps),
                        &answer,
                        RecipientBehaviour::Accepts,
                    )
                    .unwrap();
                assert_eq!(
                    state
                        .vault
                        .events
                        .iter()
                        .filter(
                            |event| matches!(event, VaultEvent::Paid { eta: id, .. } if id == &eta)
                        )
                        .count(),
                    1
                );
            });
            world.chain.mine_holder_recovery(
                paid.raw,
                vec![Log {
                    address: world.cfg.vault.to_vec(),
                    topics: vec![
                        topic::paid().to_vec(),
                        eta.to_vec(),
                        address_word(&verdict.recipient).to_vec(),
                    ],
                    data: u256(&verdict.amount).to_vec(),
                }],
            );
            assert!(
                matches!(reopened.reconcile(&admitted.return_id).unwrap(), ReconcileResult::Paid { tx_hash, .. } if tx_hash == paid.hash)
            );
            assert_eq!(
                world.chain.with(|state| state.vault.state().segment),
                verdict.min_segment + uncovered
            );
            continue;
        }
        let seal = world.chain.with(|state| {
            let seal = state.blocks.len() as u64;
            world.chain.holder_last_seal.store(seal, Ordering::SeqCst);
            let v = state.vault.state();
            state
                .vault
                .set_state(
                    v.deposits,
                    1,
                    63,
                    v.outstanding,
                    v.head,
                    v.previous_head,
                    &[],
                    &[],
                )
                .unwrap();
            world.chain.mine(state, vec![]);
            world.chain.mine(state, vec![]);
            seal
        });
        let endpoint = bridge.certified_settlement_endpoint().unwrap().unwrap();
        let packet = GapPacket {
            required_signer_epoch: 0,
            shape: RecoveryShape {
                entry: RecoveryEntry::RedeemRecovered,
                calldata_bytes: 4,
                operations: 0,
                pages: 0,
                gaps: 0,
                receipt_bytes: 0,
                opening_bytes: 0,
            },
            calldata: sel("redeemRecovered(bytes)").to_vec(),
            event: None,
            next: endpoint.segment(),
            head: Some(endpoint.head()),
        };
        bridge
            .bind_final_settlement(&admitted.return_id, &packet, &endpoint, None)
            .unwrap();
        let limit = |waiting| {
            bridge.check_final_settlement(&admitted.return_id, &packet.calldata, None, waiting)
        };
        assert_eq!(limit(false).unwrap(), Some((seal + 12, seal + 13, 65_000)));
        let mine = |count| {
            world.chain.with(|state| {
                for _ in 0..count {
                    world.chain.mine(state, vec![]);
                }
            })
        };
        mine(9 - policy_lag);
        assert_eq!(limit(false).unwrap().unwrap().0, seal + 12);
        mine(1);
        assert!(limit(false)
            .unwrap_err()
            .to_string()
            .contains("inclusion block has closed"));
        mine(2 + policy_lag);
        assert_eq!(limit(true).unwrap().unwrap().1, seal + 13);
        mine(1);
        assert!(limit(true)
            .unwrap_err()
            .to_string()
            .contains("certified Paid was not observable"));
    }
}
