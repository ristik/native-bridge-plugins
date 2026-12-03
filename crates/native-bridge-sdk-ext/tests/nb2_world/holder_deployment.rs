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
use native_bridge_sdk_ext::nb2::journal::{
    b1_burn_mask, hex, unhex, Journal, JournalStore, ReturnRecord,
};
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

fn digest(value: &Value) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(value).unwrap()).into()
}

const GENERATION_PROFILE: &[u8] = include_bytes!("../../../../tests/nb2-journal/b1-profile.json");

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
    world.chain.mine_empty();
    world.chain.mine_empty();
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

impl JsonRpc for TipRpc {
}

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
