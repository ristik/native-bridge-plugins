use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use native_bridge_sdk_ext::nb2::abi::{address_word, redeem_calldata, selector};
use native_bridge_sdk_ext::nb2::bridge::{
    B1PayerRenewal, BridgeOptions, Erc20ActivationPins, Erc20RecoveryCheckpoint,
    Erc20ReturnRecovery, HolderAdmissionPrice, HolderReleaseAdmission, NativeBridgeV2,
    RestoredConsent, ReturnAdmission, HOLDER_TERMS_SPECIFICATION,
};
use native_bridge_sdk_ext::nb2::config::{
    asset_uct, config_identities, production_params, Build, Erc20Config,
};
use native_bridge_sdk_ext::nb2::crypto::he;
use native_bridge_sdk_ext::nb2::deposit::{
    decode_deposit_proof, deposit_salt, deposited_data, encode_deposit_proof,
    encode_receipt_backing, first_owner_of, rho_of, topic, ReceiptBacking,
};
use native_bridge_sdk_ext::nb2::errors::{Error, Result, Rule, WalletReason};
use native_bridge_sdk_ext::nb2::evm::{
    decode_signed_tx, sign_tx, EvmSigner, LocalKeySigner, SignedTx, TxRequest,
};
use native_bridge_sdk_ext::nb2::gas::{GasModel, RedeemShape};
use native_bridge_sdk_ext::nb2::journal::{
    hex, unhex, Journal, JournalStore, MemoryJournalStore, ReturnRecord,
};
use native_bridge_sdk_ext::nb2::recovery::{
    recovery_generation, recovery_rpc_source, GapCursor, GapEntry, GapPredecessor,
    RecoveryAuthority, RecoveryDeployment, RecoveryEvent, RecoverySession,
};
use native_bridge_sdk_ext::nb2::recovery_cost::{
    RecoveryCalibration, RecoveryCalibrationRange, RecoveryEntry, RecoveryLimits, RecoveryShape,
};
use native_bridge_sdk_ext::nb2::rpc::{EvmReader, RpcError};
use native_bridge_sdk_ext::nb2::segment::{
    encode_history, next_head, segment_sealed_data, GapTree,
};
use native_bridge_sdk_ext::nb2::token::{signature_predicate, value_data, MintTx, TransferTx};
use native_bridge_sdk_ext::nb2::tokenops::{
    append_transfer, certify_checked, local_owner, mint_request, token_of_mint, transfer_request,
    LocalOwner, OwnerSigner,
};
use native_bridge_sdk_ext::nb2::trust::TrustInput;
use native_bridge_sdk_ext::nb2::util::{arr, hex0x, u256, u256_64};
use native_bridge_sdk_ext::nb2::vaultmodel::{ModelState, RecipientBehaviour, VerifierAnswer};
use native_bridge_sdk_ext::nb2::verify::{evidence_of, verdict_abi, verify_return};
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::nb2_world::*;

/// The vault admits one seal per this many blocks.
const SPACING: u64 = 11;
const BATCH: usize = 3;
const FEE_CAP: u64 = 100;
const CALL_GAS: u64 = 1_000_000;
const GENERATION_PROFILE: &[u8] = include_bytes!("../../../../tests/nb2-journal/b1-profile.json");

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

/// Runs a hook while the payer is being asked to sign.
struct SlowPayer<'a>(
    &'a dyn EvmSigner,
    AtomicUsize,
    Box<dyn Fn() + Send + Sync + 'a>,
);

impl<'a> SlowPayer<'a> {
    fn new(payer: &'a dyn EvmSigner, during: impl Fn() + Send + Sync + 'a) -> Self {
        Self(payer, AtomicUsize::new(0), Box::new(during))
    }
    fn count(&self) -> usize {
        self.1.load(Ordering::SeqCst)
    }
}

impl EvmSigner for SlowPayer<'_> {
    fn address(&self) -> [u8; 20] {
        self.0.address()
    }

    fn sign_transaction(&self, request: &TxRequest) -> core::result::Result<Vec<u8>, String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.2();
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
    pins.seal_spacing_blocks = Some(SPACING);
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
        for address in [factory, recovery, helper] {
            state.code.insert(address, code.to_vec());
        }
        state.code.insert(registry, registry_code());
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
        } else if to == hex0x(&recovery) && (is("RECEIPTS_HASH()") || is("LINEAGE_HASH()")) {
            runtime.to_vec()
        } else if to == hex0x(&recovery) && is("REGISTRY_HASH()") {
            he(&[&registry_code()]).to_vec()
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
            issuer: None,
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

fn mint(world: &World, bridge: &NativeBridgeV2, owner: &CountOwner, n: u64) -> Vec<u8> {
    let amount = 100u64.into();
    let domain = bridge.domain;
    let secret = [0x4f + n as u8; 32];
    let tx = [0x5f + n as u8; 32];
    let mut topics = vec![topic::deposited(), u256_64(n)];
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
        n,
        r: secret,
        proof: proof.proof,
    });
    let mint = mint_request(&MintTx {
        network: world.cfg.network,
        recipient: signature_predicate(&owner.public_key()),
        salt: deposit_salt(&domain, n, &secret).to_vec(),
        ty: world.cfg.ty.to_vec(),
        justification: Some(reason),
        data: Some(value_data(&world.cfg.aid, &amount)),
        deadline: None,
    })
    .unwrap();
    let proof = certify_checked(&*world.agg, &mint.cd).unwrap();
    token_of_mint(&mint.tx, &proof, None)
}

fn digest(value: &Value) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(value).unwrap()).into()
}

fn rebind(envelope: &mut Value) {
    envelope["binding"]["admissionBoundsSha256"] = json!(hex(&digest(&envelope["bounds"])));
}

fn admission(envelope: &Value) -> Result<HolderReleaseAdmission> {
    HolderReleaseAdmission::from_envelope(envelope, digest(&envelope["binding"]))
}

fn refused<T>(result: Result<T>, rule: Rule, text: &str) -> Error {
    let Err(error) = result else {
        panic!("expected {rule:?}: {text}");
    };
    assert_eq!(error.rule().map(|e| e.rule), Some(rule), "{error}");
    assert!(error.to_string().contains(text), "{error}");
    error
}

fn waits<T>(result: Result<T>, reason: WalletReason, text: &str) {
    let Err(error) = result else {
        panic!("expected {reason:?}: {text}");
    };
    assert_eq!(error.reason(), Some(reason), "{error}");
    assert!(error.to_string().contains(text), "{error}");
}

fn recorded(record: &ReturnRecord, field: &str) -> BigUint {
    record.extra["recovery"][field]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn seal_segment(chain: &FakeChain, paid: Option<&[u8; 32]>) -> GapTree {
    let domain = chain.domain();
    let (segment, before, after, ids) = chain.with(|state| {
        let vault = state.vault.state();
        let mut ids: Vec<_> = (1..=chain.cfg.k)
            .map(|i| u256_64(vault.segment * 1000 + i))
            .collect();
        if let Some(eta) = paid {
            ids[0] = *eta;
            ids.sort();
        }
        let root = GapTree::build(&ids).unwrap().root();
        let after = next_head(&domain, vault.segment, &vault.head, &root);
        state
            .vault
            .set_state(
                vault.deposits,
                vault.segment + 1,
                0,
                vault.outstanding,
                after,
                vault.head,
                &[],
                &ids,
            )
            .unwrap();
        chain
            .holder_last_seal
            .store(state.blocks.len() as u64, Ordering::SeqCst);
        (vault.segment, vault.head, after, ids)
    });
    chain.mine_external_logs(
        [0x71; 20],
        he(&[&u256_64(segment)]),
        vec![Log {
            address: chain.cfg.vault.to_vec(),
            topics: vec![topic::segment_sealed().to_vec(), u256_64(segment).to_vec()],
            data: segment_sealed_data(&before, &after, &ids),
        }],
    );
    GapTree::build(&ids).unwrap()
}

/// One holder with a minted token and a payer whose state is certified.
struct Holder {
    world: World,
    deployment: RecoveryDeployment,
    store: Arc<MemoryJournalStore>,
    owner: CountOwner,
    payer: LocalKeySigner,
    token: Vec<u8>,
    envelope: Value,
    prices: Arc<Mutex<Vec<HolderAdmissionPrice>>>,
    /// Exclusion proofs of this holder's return in each sealed segment.
    gaps: Mutex<Vec<Vec<u8>>>,
}

impl Holder {
    fn new(wuct: bool) -> Self {
        let (world, deployment) = world(wuct);
        let payer = world.evm_account("holder payer");
        world.chain.with(|state| {
            state.nonces.insert(payer.address(), 1);
        });
        world.chain.mine_empty();
        world.chain.mine_empty();
        let token = world.cfg.erc20.as_ref().map(|erc20| erc20.token);
        let code = |address: [u8; 20]| {
            EvmReader::new(world.chain.clone())
                .code(&address)
                .map(|code| hex(&he(&[&code])))
                .unwrap()
        };
        let mut envelope = json!({
            "schema": "unicity-nb2-admission-v2", "qualification": "qualified",
            "bounds": {
                "evidenceSha256": hex(&[7; 32]), "assetClass": if wuct { "erc20-exact" } else { "native-eoa" },
                "ordinaryAttempts": if wuct { 0 } else { 2 }, "maxRunCalls": 16, "advanceBatch": BATCH,
                "reserveSegments": 4, "settlementRetries": 1, "maxCalls": 80, "maxReplacementsPerNonce": 2,
            },
            "binding": {
                "specification": HOLDER_TERMS_SPECIFICATION.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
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
                "tokenRuntime": token.map(code),
            },
        });
        rebind(&mut envelope);
        let mut holder = Self {
            world,
            deployment,
            store: World::store(),
            owner: CountOwner(local_owner(&key("holder owner")), AtomicUsize::new(0)),
            payer,
            token: vec![],
            envelope,
            prices: Default::default(),
            gaps: Default::default(),
        };
        holder.token = mint(&holder.world, &holder.open(), &holder.owner, 1);
        holder
    }

    fn options(&self, store: Arc<dyn JournalStore>, envelope: &Value) -> BridgeOptions {
        let world = &self.world;
        let mut opts = world.options("holder", store);
        opts.backup_holder_return = Some(Box::new(|_| Ok(())));
        let prices = self.prices.clone();
        opts.show_holder_price = Some(Box::new(move |price| {
            prices.lock().unwrap().push(price);
            Ok(())
        }));
        opts.release_specification = Some(
            HOLDER_TERMS_SPECIFICATION
                .into_iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        );
        let chain = world.chain.clone();
        opts.now = Some(Box::new(move || {
            chain.with(|state| state.blocks[state.blocks.len() - 2].header.timestamp * 1000)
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
            execution: CALL_GAS,
        };
        let rows = (1..=16)
            .map(|n| row(RecoveryEntry::Run, n, 0))
            .chain((1..=BATCH).map(|n| row(RecoveryEntry::AdvanceGaps, 0, n)))
            .chain((0..BATCH).map(|n| row(RecoveryEntry::RedeemRecovered, 0, n)))
            .collect();
        opts.erc20_return_recovery = Some(Erc20ReturnRecovery {
            deployment: self.deployment.clone(),
            calibration: Box::new(Calibration(self.deployment.clone(), rows)),
            ordinary_attempts: 9,
            admission: ReturnAdmission::Qualified(Box::new(
                admission(envelope)
                    .unwrap()
                    .with_generation_profile(GENERATION_PROFILE.to_vec()),
            )),
            limits: RecoveryLimits {
                signed_bytes: 524_288,
                calldata_bytes: 393_216,
                gas: 24_000_000,
                chain_id: world.cfg.chain_id,
                max_nonce: 255,
                max_fee_per_gas: FEE_CAP.into(),
                max_priority_fee_per_gas: 20u8.into(),
                max_transaction_fee: None,
                balance: BigUint::from(10u8).pow(30),
                fee_budget: BigUint::from(10u8).pow(30),
            },
        });
        opts
    }

    fn open_at(&self, store: Arc<MemoryJournalStore>) -> NativeBridgeV2 {
        NativeBridgeV2::open(self.options(store, &self.envelope)).unwrap()
    }

    /// Open the wallet again, as after a restart.
    fn open(&self) -> NativeBridgeV2 {
        self.open_at(self.store.clone())
    }

    fn plan(&self, bridge: &NativeBridgeV2) -> Result<[u8; 32]> {
        let payer = self.payer.address();
        bridge
            .plan_return(&self.token, &payer, &payer, None)
            .map(|plan| plan.return_id)
    }

    fn burned(&self) -> ([u8; 32], ReturnRecord) {
        let bridge = self.open();
        let id = self.plan(&bridge).unwrap();
        bridge.burn(&id, &self.owner).unwrap();
        (id, bridge.journal.ret(&hex(&id)).unwrap().unwrap())
    }

    /// The newest history, with every record of the chain's block history.
    fn trust(&self) -> TrustInput {
        self.world.chain.with(|state| state.verifier_trust.clone())
    }

    fn session(&self, record: &ReturnRecord) -> RecoverySession {
        RecoverySession::create(
            &self.world.chain.gamma,
            &evidence_of(&unhex(record.burned.as_deref().unwrap()).unwrap()),
            RecoveryAuthority::new(self.trust(), |_| Ok(())),
            &production_params(),
            self.deployment.clone(),
        )
        .unwrap()
    }

    fn request(&self, nonce: u64, to: [u8; 20], data: Vec<u8>) -> TxRequest {
        TxRequest {
            chain_id: self.world.cfg.chain_id,
            nonce,
            gas: CALL_GAS,
            to,
            value: 0u8.into(),
            data,
            max_fee_per_gas: 0u8.into(),
            max_priority_fee_per_gas: 0u8.into(),
        }
    }

    fn sends(&self) -> usize {
        self.world.chain.with(|state| {
            state
                .calls
                .iter()
                .filter(|method| *method == "eth_sendRawTransaction")
                .count()
        })
    }

    fn certified(&self) -> u64 {
        self.world
            .chain
            .with(|state| state.blocks.last().unwrap().header.number_u64() - 1)
    }

    /// Fill and seal the open segment with other holders' payments, or with this return's own payment among them.
    fn seal(&self, eta: &[u8; 32], paid: bool) {
        let tree = seal_segment(&self.world.chain, paid.then_some(eta));
        if !paid {
            self.gaps.lock().unwrap().push(tree.prove(eta).unwrap());
        }
    }

    /// Put `count` other holders' payments into the open segment.
    fn fill(&self, count: u64) {
        self.world.chain.with(|state| {
            let vault = state.vault.state();
            let previous = state.vault.live_ids().1;
            let ids: Vec<_> = (1..=count).map(|i| u256_64(900_000 + i)).collect();
            state
                .vault
                .set_state(
                    vault.deposits,
                    vault.segment,
                    count,
                    vault.outstanding,
                    vault.head,
                    vault.previous_head,
                    &ids,
                    &previous,
                )
                .unwrap();
        });
        self.world.chain.mine_empty();
        self.world.chain.mine_empty();
    }

    /// Mine a signed Run or Advance as accepted by the recovery contract.
    fn accept(&self, signed: &SignedTx, event: &RecoveryEvent) -> Vec<u8> {
        self.world.chain.with(|state| state.pool.clear());
        self.world.chain.mine_holder_recovery(
            signed.raw.clone(),
            vec![Log {
                address: self.deployment.recovery.to_vec(),
                topics: event.topics.iter().map(|topic| topic.to_vec()).collect(),
                data: event.data.clone(),
            }],
        );
        let reader = EvmReader::new(self.world.chain.clone());
        let receipt = recovery_rpc_source(&reader, signed.hash)(&self.deployment.recovery, event);
        receipt.unwrap()
    }

    /// Mine a signed recovered settlement through the vault model, which checks the history and pays at most once.
    fn pay(&self, signed: &SignedTx, record: &ReturnRecord) {
        let world = &self.world;
        let evidence = evidence_of(&unhex(record.burned.as_deref().unwrap()).unwrap());
        // the recovery contract checked the seals in its Runs, maybe before they expired
        let mut verdict = [world.root.trust.clone(), self.trust()]
            .iter()
            .find_map(|trust| {
                verify_return(&world.chain.gamma, &evidence, trust, &production_params()).ok()
            })
            .unwrap();
        assert_eq!(verdict.asset, world.cfg.asset);
        // The fixture uses the native vault model for payout accounting after verifying the asset.
        verdict.asset = asset_uct();
        let start: [u8; 32] = arr(&unhex(&record.start_head).unwrap());
        let history = encode_history(&start, &self.gaps.lock().unwrap());
        world.chain.with(|state| {
            state.pool.clear();
            state
                .vault
                .redeem(
                    &verdict.eta,
                    verdict.min_segment,
                    &history,
                    &VerifierAnswer::Ret(verdict_abi(&verdict)),
                    RecipientBehaviour::Accepts,
                )
                .unwrap();
        });
        world.chain.mine_holder_recovery(
            signed.raw.clone(),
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
    }

    /// Another account pays this return through the ordinary route.
    fn paid_by_another(&self, calldata: Vec<u8>) -> [u8; 32] {
        let other = self.world.evm_account("another payer");
        let mut request = self.request(0, self.world.cfg.vault, calldata);
        request.max_fee_per_gas = FEE_CAP.into();
        request.max_priority_fee_per_gas = 1u8.into();
        let tx = sign_tx(&other, &request).unwrap();
        self.world.chain.with(|state| {
            self.world.chain.mine(state, vec![tx.raw.clone()]);
            assert_eq!(state.blocks.last().unwrap().receipts[0].status, 1);
            self.world.chain.mine(state, vec![]);
        });
        tx.hash
    }

    fn terms(&self, id: &[u8; 32]) -> B1PayerRenewal {
        B1PayerRenewal {
            return_id: *id,
            restored: None,
            max_fee_per_gas: FEE_CAP.into(),
            max_priority_fee_per_gas: 20u8.into(),
            max_nonce: 255,
            fee_budget: BigUint::from(10u8).pow(22),
            max_transaction_fee: None,
            max_replacements_per_nonce: 2,
        }
    }
}

/// Replays the recovered route of one return, as a wallet on this SDK does.
struct Route<'a> {
    holder: &'a Holder,
    id: [u8; 32],
    record: ReturnRecord,
    session: RecoverySession,
    receipts: Vec<Vec<u8>>,
    cuts: Vec<usize>,
    /// The segment and head covered by the last Advance.
    cursor: Option<(u64, [u8; 32])>,
    batches: Vec<Vec<Vec<u8>>>,
    /// Every packet signed for this return, as the wallet has to keep them.
    signed: Mutex<Vec<Vec<u8>>>,
}

impl<'a> Route<'a> {
    fn new(holder: &'a Holder, id: [u8; 32], record: ReturnRecord) -> Self {
        let plan = record.extra.get("recoverySession");
        let cuts = plan.unwrap_or(&record.extra["recovery"])["runCuts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cut| cut.as_u64().unwrap() as usize)
            .collect();
        Self {
            holder,
            id,
            session: holder.session(&record),
            record,
            receipts: vec![],
            cuts,
            cursor: None,
            batches: vec![],
            signed: Default::default(),
        }
    }

    fn prior(&self) -> Option<(u64, &[u8])> {
        self.receipts
            .last()
            .map(|receipt| (self.receipts.len() as u64, receipt.as_slice()))
    }

    fn run(&self) -> (Vec<u8>, RecoveryEvent) {
        let done = self.receipts.len();
        let from = self.cuts[..done].iter().sum();
        let trust = &self.holder.trust();
        let run = self
            .session
            .run(from, self.cuts[done], trust, self.prior())
            .unwrap();
        (run.calldata, run.event)
    }

    /// The Advance or settlement that carries `count` more sealed segments.
    fn gaps(
        &self,
        entry: GapEntry,
        count: usize,
    ) -> (Vec<u8>, Option<RecoveryEvent>, u64, Option<[u8; 32]>) {
        let (seq, receipt) = self.prior().unwrap();
        let from = self.cursor.map_or(0, |(next, _)| next) as usize;
        let gaps = self.holder.gaps.lock().unwrap()[from..from + count].to_vec();
        let start = (self.cursor.is_none() && count > 0)
            .then(|| arr(&unhex(&self.record.start_head).unwrap()));
        let packet = self
            .session
            .gaps(
                entry,
                &self.holder.trust(),
                &GapPredecessor {
                    seq,
                    receipt,
                    cursor: self.cursor.map(|(next, head)| GapCursor { next, head }),
                },
                &gaps,
                start,
            )
            .unwrap();
        (packet.calldata, packet.event, packet.next, packet.head)
    }

    fn index(&self, bridge: &NativeBridgeV2) {
        let checkpoints: Vec<_> = self
            .receipts
            .iter()
            .enumerate()
            .map(|(index, receipt)| Erc20RecoveryCheckpoint {
                receipt,
                gaps: index
                    .checked_sub(self.cuts.len())
                    .map_or(&[], |batch| &self.batches[batch]),
            })
            .collect();
        bridge
            .index_erc20_recovery_progress(&self.id, &checkpoints)
            .unwrap();
    }

    fn signed_before(&self, nonce: u64) -> Vec<Vec<u8>> {
        let mut kept = self.signed.lock().unwrap().clone();
        kept.retain(|raw| decode_signed_tx(raw).unwrap().request.nonce < nonce);
        kept
    }

    /// Price, sign and retain one packet.
    fn sign(
        &self,
        bridge: &NativeBridgeV2,
        mut request: TxRequest,
        earlier: &[&[u8]],
        terms: Option<&B1PayerRenewal>,
    ) -> Result<SignedTx> {
        let kept = self.signed_before(request.nonce);
        let history: Vec<_> = kept
            .iter()
            .map(Vec::as_slice)
            .chain(earlier.iter().copied())
            .collect();
        (request.max_fee_per_gas, request.max_priority_fee_per_gas) =
            bridge.holder_recovery_bid(&self.id, &request, &history, terms)?;
        let signed = sign_tx(&self.holder.payer, &request)?;
        self.signed.lock().unwrap().push(signed.raw.clone());
        bridge
            .journal
            .retain_payer_send(&self.record, &signed.raw)?;
        Ok(signed)
    }

    fn run_request(&self, nonce: u64) -> TxRequest {
        self.holder
            .request(nonce, self.holder.deployment.recovery, self.run().0)
    }

    /// Finish every remaining Run from `nonce`, restarting the wallet before each. Returns the next nonce.
    fn finish_runs(&mut self, mut nonce: u64, terms: Option<&B1PayerRenewal>) -> u64 {
        while self.receipts.len() < self.cuts.len() {
            let bridge = self.holder.open();
            let event = self.run().1;
            let signed = self
                .sign(&bridge, self.run_request(nonce), &[], terms)
                .unwrap();
            self.receipts.push(self.holder.accept(&signed, &event));
            self.index(&bridge);
            nonce += 1;
        }
        nonce
    }

    fn eta(&self) -> [u8; 32] {
        self.session.redemption_id()
    }

    fn paid_count(&self) -> usize {
        self.holder.world.chain.with(|state| {
            state
                .blocks
                .iter()
                .flat_map(|block| &block.receipts)
                .flat_map(|receipt| &receipt.logs)
                .filter(|log| {
                    log.topics.len() > 1
                        && log.topics[0] == topic::paid()
                        && log.topics[1] == self.eta()
                })
                .count()
        })
    }
}

#[test]
fn a_release_admission_is_authenticated_and_bounded() {
    let holder = Holder::new(false);
    assert!(admission(&holder.envelope).is_ok());
    let binding = digest(&holder.envelope["binding"]);
    let mut changed = holder.envelope.clone();
    changed["bounds"]["maxCalls"] = json!(81);
    refused(
        HolderReleaseAdmission::from_envelope(&changed, binding).map(|_| ()),
        Rule::CapacityPreflight,
        "differ from the release binding",
    );
    rebind(&mut changed);
    refused(
        HolderReleaseAdmission::from_envelope(&changed, binding).map(|_| ()),
        Rule::CapacityPreflight,
        "differ from the release binding",
    );
    assert!(admission(&changed).is_ok());
    for (field, value) in [
        ("schema", json!("unicity-nb2-fee-v1")),
        ("qualification", json!("unqualified")),
        ("bounds", Value::Null),
    ] {
        let mut envelope = holder.envelope.clone();
        envelope[field] = value;
        refused(
            admission(&envelope).map(|_| ()),
            Rule::CapacityPreflight,
            "no qualified B1 admission bounds",
        );
    }
    for (field, value) in [
        ("evidenceSha256", json!(hex(&[0; 32]))),
        ("assetClass", json!("erc20")),
        ("ordinaryAttempts", json!(65)),
        ("maxRunCalls", json!(0)),
        ("advanceBatch", json!(1025)),
        ("reserveSegments", json!(0)),
        ("settlementRetries", json!(65)),
        ("maxCalls", json!("80")),
        ("maxReplacementsPerNonce", json!(65)),
    ] {
        let mut envelope = holder.envelope.clone();
        envelope["bounds"][field] = value;
        rebind(&mut envelope);
        refused(
            admission(&envelope).map(|_| ()),
            Rule::CapacityPreflight,
            "invalid B1 admission bounds",
        );
    }
    let mut envelope = holder.envelope.clone();
    envelope["binding"]["specification"] = json!({});
    assert!(admission(&envelope).is_err());

    // A release of the other asset class cannot price this deployment.
    let mut erc20 = holder.envelope.clone();
    erc20["bounds"]["assetClass"] = json!("erc20-exact");
    erc20["bounds"]["ordinaryAttempts"] = json!(0);
    rebind(&mut erc20);
    refused(
        NativeBridgeV2::open(holder.options(World::store(), &erc20)).map(|_| ()),
        Rule::CapacityPreflight,
        "asset class differs",
    );
}

#[test]
fn a_burn_checks_the_release_deployment_and_market_before_signing() {
    for wuct in [false, true] {
        let holder = Holder::new(wuct);
        let bridge = holder.open();
        let id = holder.plan(&bridge).unwrap();
        let unsigned = || {
            assert_eq!(holder.owner.1.load(Ordering::SeqCst), 0);
            assert!(holder.store.list("nb2/b1-payer/v1/").unwrap().is_empty());
            let record = bridge.journal.ret(&hex(&id)).unwrap().unwrap();
            assert_eq!(record.status, "planned");
            assert!(record.burn_tx.is_none());
        };
        for (field, value, text) in [
            ("gammaSha256", json!(hex(&[9; 32])), "binding differs"),
            ("vaultRuntime", json!(hex(&[9; 32])), "binding differs"),
            ("sealSpacingBlocks", json!(0), "seal spacing"),
            ("sealSpacingBlocks", Value::Null, "seal spacing"),
            (
                "blockPolicySha256",
                json!(hex(&[9; 32])),
                "mismatched B1 generation profile",
            ),
        ] {
            let mut envelope = holder.envelope.clone();
            envelope["binding"][field] = value;
            let foreign =
                NativeBridgeV2::open(holder.options(holder.store.clone(), &envelope)).unwrap();
            refused(holder.plan(&foreign), Rule::CapacityPreflight, text);
            refused(
                foreign.burn(&id, &holder.owner),
                Rule::CapacityPreflight,
                text,
            );
            unsigned();
        }
        // Current fees above the payer's cap pause the burn. It continues once they fall.
        let base = &holder.world.chain.holder_base_fee;
        base.store(FEE_CAP, Ordering::SeqCst);
        holder.world.chain.mine_empty();
        holder.world.chain.mine_empty();
        refused(
            bridge.burn(&id, &holder.owner),
            Rule::CapacityPreflight,
            "cannot cover current fees",
        );
        unsigned();
        base.store(7, Ordering::SeqCst);
        holder.world.chain.mine_empty();
        holder.world.chain.mine_empty();

        // The reserve has to be funded at a certified block.
        let payer = holder.payer.address();
        let record = bridge.journal.ret(&hex(&id)).unwrap().unwrap();
        let reserve = recorded(&record, "totalFee");
        holder.world.chain.set_balance(&payer, &reserve - 1u8);
        holder.world.chain.mine_empty();
        holder.world.chain.mine_empty();
        refused(
            bridge.burn(&id, &holder.owner),
            Rule::CapacityPreflight,
            "this return reserves",
        );
        unsigned();
        holder.world.chain.set_balance(&payer, reserve.clone());
        holder.world.chain.mine_empty();
        holder.world.chain.mine_empty();

        // Fees or seals while the holder reads the price can outgrow the quote. A fresh quote covers them.
        for (seals, text) in [
            (false, "cannot cover current fees"),
            (true, "outgrew the displayed quote"),
        ] {
            let mut opts = holder.options(holder.store.clone(), &holder.envelope);
            let chain = holder.world.chain.clone();
            opts.show_holder_price = Some(Box::new(move |_| {
                if seals {
                    seal_segment(&chain, None);
                    seal_segment(&chain, None);
                } else {
                    chain.holder_base_fee.store(FEE_CAP, Ordering::SeqCst);
                    chain.mine_empty();
                    chain.mine_empty();
                }
                Ok(())
            }));
            let slow = NativeBridgeV2::open(opts).unwrap();
            refused(slow.burn(&id, &holder.owner), Rule::CapacityPreflight, text);
            unsigned();
            base.store(7, Ordering::SeqCst);
            holder.world.chain.mine_empty();
            holder.world.chain.mine_empty();
        }

        bridge.burn(&id, &holder.owner).unwrap();
        assert_eq!(holder.owner.1.load(Ordering::SeqCst), 1);
        let prices = holder.prices.lock().unwrap();
        let price = prices.last().unwrap();
        let record = bridge.journal.ret(&hex(&id)).unwrap().unwrap();
        assert_eq!(price.total_fee, recorded(&record, "totalFee"));
        assert_eq!(BigUint::from(price.calls), recorded(&record, "calls"));
        assert_eq!(price.max_fee_per_gas, FEE_CAP.into());
        assert_eq!(price.base_fee_per_gas, 7u8.into());
        let max_fee = &price.total_fee / FEE_CAP * 8u8;
        assert!(price.estimated_fee < max_fee);
        assert_eq!((price.reserve_segments, price.settlement_retries), (4, 1));
        let text = &price.market_fee_disclosure;
        assert!(text.starts_with(if wuct {
            "Expect 3 transactions"
        } else {
            "Expect 1 transaction"
        }));
        assert!(text.contains("Your fee cap is 0.0000000001 UCT per million gas."));
        assert!(text.contains("Your funds stay in the vault for this return until it is paid."));
        assert!(!text.contains("wei"));
        assert!(price.market_fee_disclosure.contains("no deadline"));
        let plan = &record.extra["recovery"];
        assert_eq!(plan["admission"]["schema"], "unicity-nb2-admission-v2");
        assert_eq!(plan["admission"]["startingNonce"], "1");
        assert_eq!(
            plan["ordinary"]["attemptsBeforeFallback"].as_str(),
            (!wuct).then_some("2")
        );
        // Runs, one Advance for four later seals, the settlement with one retry, and the ordinary attempts.
        let runs = plan["runCuts"].as_array().unwrap().len() as u64;
        assert_eq!(price.calls, runs + 1 + 2 + if wuct { 0 } else { 2 });
    }
}

/// Deposits and approvals of every domain on this chain share the payer's nonces, and one payer funds one qualified return.
#[test]
fn a_burn_counts_the_other_transactions_of_its_payer() {
    let holder = Holder::new(false);
    let bridge = holder.open();
    let id = holder.plan(&bridge).unwrap();
    let raw = |chain_id| {
        let mut request = holder.request(1, [0xcc; 20], vec![]);
        request.chain_id = chain_id;
        hex(&sign_tx(&holder.payer, &request).unwrap().raw)
    };
    let key = format!("nb2/v1/{}/deposit/7", "aa".repeat(32));
    let chain = holder.world.cfg.chain_id;
    let mut previous: Option<String> = None;
    for (field, chain) in [
        ("approvalSends", chain),
        ("sends", chain),
        ("sends", chain + 1),
    ] {
        let row = json!({(field): [{"raw": raw(chain)}]}).to_string();
        assert!(holder
            .store
            .put_if(&key, previous.as_deref(), &row)
            .unwrap());
        previous = Some(row);
        if chain == holder.world.cfg.chain_id {
            refused(
                bridge.burn(&id, &holder.owner),
                Rule::CapacityPreflight,
                "outstanding nonces",
            );
            assert_eq!(holder.owner.1.load(Ordering::SeqCst), 0);
        }
    }
    bridge.burn(&id, &holder.owner).unwrap();
    assert_eq!(holder.owner.1.load(Ordering::SeqCst), 1);
}

#[test]
fn native_holder_admission_checks_rpc_block_zero_again_before_signing() {
    let holder = Holder::new(false);
    let bridge = holder.open();
    let id = holder.plan(&bridge).unwrap();
    for missing in [false, true] {
        holder
            .world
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
        for result in [
            holder.plan(&bridge).map(|_| ()),
            bridge.burn(&id, &holder.owner).map(|_| ()),
        ] {
            refused(
                result,
                Rule::CapacityPreflight,
                "RPC execution genesis differs from the release",
            );
        }
        assert_eq!(holder.owner.1.load(Ordering::SeqCst), 0);
        assert!(holder.store.list("nb2/b1-payer/v1/").unwrap().is_empty());
    }
    holder.world.chain.set_post(None);
    bridge.burn(&id, &holder.owner).unwrap();
    assert_eq!(holder.owner.1.load(Ordering::SeqCst), 1);
}

/// The whole recovered route, restarted before every packet, with a failed Run, seals by others, a stale settlement and a budget
/// that runs out and is raised.
#[test]
fn a_recovered_return_pauses_continues_and_pays_once() {
    for wuct in [false, true] {
        let holder = Holder::new(wuct);
        let (id, record) = holder.burned();
        holder.world.chain.with(|state| state.auto_mine = false);
        let recovery = holder.deployment.recovery;
        let mut route = Route::new(&holder, id, record);
        let eta = route.eta();
        let bridge = holder.open();

        // Only the next step of this return's session can be priced.
        let mut foreign = route.run_request(1);
        *foreign.data.last_mut().unwrap() ^= 1;
        refused(
            bridge.holder_recovery_bid(&id, &foreign, &[], None),
            Rule::CapacityPreflight,
            "does not continue",
        );
        waits(
            bridge.holder_recovery_bid(&id, &route.run_request(2), &[], None),
            WalletReason::NotPending,
            "certified nonce is 1, not 2",
        );
        let reservations = || {
            holder
                .store
                .list("nb2/payer-reservations/v1/")
                .unwrap()
                .len()
        };
        assert_eq!(reservations(), 0);
        let first = route
            .sign(&bridge, route.run_request(1), &[], None)
            .unwrap();
        assert_eq!(first.request.max_fee_per_gas, 15u8.into());
        assert_eq!(reservations(), 1);

        // A restart replays the exact bytes. Once they cannot pay for the next block, a higher bid replaces them.
        let bridge = holder.open();
        assert!(bridge
            .offer_holder_recovery(&id, &first.raw, &[], None)
            .unwrap());
        let base = &holder.world.chain.holder_base_fee;
        let set_base = |fee| {
            base.store(fee, Ordering::SeqCst);
            holder.world.chain.with(|state| {
                holder.world.chain.mine(state, vec![]);
                holder.world.chain.mine(state, vec![]);
            });
        };
        set_base(20);
        refused(
            bridge.offer_holder_recovery(&id, &first.raw, &[], None),
            Rule::CapacityPreflight,
            "cannot cover current fees",
        );
        let bumped = route
            .sign(&bridge, route.run_request(1), &[&first.raw], None)
            .unwrap();
        assert_eq!(bumped.request.max_fee_per_gas, 41u8.into());
        assert_eq!(reservations(), 1);
        set_base(7);

        // Each failed Run uses its nonce and keeps its maximum fee in the budget until the rest no longer fits.
        holder.world.chain.with(|state| state.pool.clear());
        holder
            .world
            .chain
            .mine_holder_failure(bumped.raw.clone(), vec![]);
        let mut nonce = 2;
        let mut history = vec![first.raw, bumped.raw];
        let paused = loop {
            let bridge = holder.open();
            let earlier: Vec<_> = history.iter().map(Vec::as_slice).collect();
            match route.sign(&bridge, route.run_request(nonce), &earlier, None) {
                Ok(signed) => {
                    holder
                        .world
                        .chain
                        .mine_holder_failure(signed.raw.clone(), vec![]);
                    history.push(signed.raw);
                    nonce += 1;
                }
                Err(error) => break error,
            }
            assert!(nonce < 60, "the budget never ran out");
        };
        assert_eq!(
            paused.rule().unwrap().rule,
            Rule::CapacityPreflight,
            "{paused}"
        );
        assert!(
            paused
                .to_string()
                .contains("Approve a renewed authorization"),
            "{paused}"
        );
        assert!(nonce > 2);
        let terms = holder.terms(&id);
        nonce = route.finish_runs(nonce, Some(&terms));

        // Two seals fit the settlement. Two more make it stale while it waits, and then need an Advance at the same nonce.
        holder.seal(&eta, false);
        holder.seal(&eta, false);
        let settle = |route: &Route<'_>, count| {
            holder.request(
                nonce,
                holder.world.cfg.vault,
                route.gaps(GapEntry::Redeem, count).0,
            )
        };
        let bridge = holder.open();
        let stale = route
            .sign(&bridge, settle(&route, 2), &[], Some(&terms))
            .unwrap();
        let kept = route.signed_before(nonce);
        let kept: Vec<_> = kept.iter().map(Vec::as_slice).collect();
        assert!(bridge
            .offer_holder_recovery(&id, &stale.raw, &kept, Some(&terms))
            .unwrap());
        holder.seal(&eta, false);
        let sent = holder.sends();
        assert!(bridge
            .offer_holder_recovery(&id, &stale.raw, &kept, Some(&terms))
            .is_ok());
        holder.seal(&eta, false);
        refused(
            bridge.offer_holder_recovery(&id, &stale.raw, &kept, Some(&terms)),
            Rule::StaleEndpoint,
            "Retry to rebuild it for the same return",
        );
        assert_eq!(holder.sends(), sent + 1);
        let (data, event, next, head) = route.gaps(GapEntry::Advance, BATCH);
        let bridge = holder.open();
        let request = holder.request(nonce, recovery, data);
        refused(
            bridge.holder_recovery_bid(&id, &request, &[], Some(&terms)),
            Rule::CapacityPreflight,
            "requires the signed packet at the reserved nonce",
        );
        let advance = route
            .sign(&bridge, request, &[&stale.raw], Some(&terms))
            .unwrap();
        assert_eq!(advance.request.max_fee_per_gas, 17u8.into());
        // An Advance, unlike a vault payout, can only be replaced by a higher bid.
        refused(
            bridge.holder_recovery_bid(
                &id,
                &settle(&route, 2),
                &[&stale.raw, &advance.raw],
                Some(&terms),
            ),
            Rule::CapacityPreflight,
            "replacement may change only fees",
        );
        route
            .receipts
            .push(holder.accept(&advance, &event.unwrap()));
        route
            .batches
            .push(holder.gaps.lock().unwrap()[..BATCH].to_vec());
        route.cursor = Some((next, head.unwrap()));
        route.index(&bridge);
        let quote = holder.open().quote_restored_holder_work(&id, &[]);
        assert!(quote.unwrap().calls > 1);

        nonce += 1;
        let request = holder.request(
            nonce,
            holder.world.cfg.vault,
            route.gaps(GapEntry::Redeem, 1).0,
        );
        let bridge = holder.open();
        let signed = route.sign(&bridge, request, &[], Some(&terms)).unwrap();
        holder.pay(&signed, &route.record);
        for bridge in [bridge, holder.open()] {
            assert_eq!(bridge.reconcile(&id).unwrap().state(), "paid");
            refused(
                bridge.offer_holder_recovery(&id, &signed.raw, &[], Some(&terms)),
                Rule::CapacityPreflight,
                "unpaid holder burn",
            );
        }
        assert_eq!(route.paid_count(), 1);
        assert_eq!(holder.owner.1.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn holder_settlement_reuses_its_exact_nonce_cap_or_waits_for_certification() {
    for failed in [false, true] {
        let holder = Holder::new(true);
        let (id, record) = holder.burned();
        let chain = &holder.world.chain;
        chain.with(|state| state.auto_mine = false);
        let mut route = Route::new(&holder, id, record);
        let nonce = route.finish_runs(1, None);
        let settlement = |nonce, count| {
            holder.request(
                nonce,
                holder.world.cfg.vault,
                route.gaps(GapEntry::Redeem, count).0,
            )
        };
        let mut terms = holder.terms(&id);
        terms.max_nonce = nonce;
        let old = route
            .sign(&holder.open(), settlement(nonce, 0), &[], Some(&terms))
            .unwrap();
        let next = if failed {
            chain.mine_uncertified_holder_failure(old.raw.clone());
            terms.max_nonce = nonce + 1;
            waits(
                route.sign(&holder.open(), settlement(nonce + 1, 0), &[], Some(&terms)),
                WalletReason::NotPending,
                "certified nonce",
            );
            nonce + 1
        } else {
            nonce
        };

        // New seals are within the admitted reserve and still fit in one settlement.
        holder.seal(&route.eta(), false);
        holder.seal(&route.eta(), false);
        let bridge = holder.open();
        let mut history = route.signed_before(next);
        if !failed {
            let retained: Vec<_> = history.iter().map(Vec::as_slice).collect();
            let sends = holder.sends();
            refused(
                bridge.offer_holder_recovery(&id, &old.raw, &retained, Some(&terms)),
                Rule::StaleEndpoint,
                "Retry to rebuild it for the same return",
            );
            assert_eq!(holder.sends(), sends);
            history.push(old.raw.clone());
        }
        let prior: &[&[u8]] = if failed { &[] } else { &[&old.raw] };
        terms.max_nonce = next - 1;
        refused(
            route.sign(&bridge, settlement(next, 2), prior, Some(&terms)),
            Rule::CapacityPreflight,
            "remaining route",
        );
        terms.max_nonce = next;
        let signed = route
            .sign(&bridge, settlement(next, 2), prior, Some(&terms))
            .unwrap();
        assert_eq!(signed.request.nonce, terms.max_nonce);
        let retained: Vec<_> = history.iter().map(Vec::as_slice).collect();
        assert!(bridge
            .offer_holder_recovery(&id, &signed.raw, &retained, Some(&terms))
            .unwrap());
        holder.pay(&signed, &route.record);
        assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
        assert_eq!(route.paid_count(), 1);
    }
}

#[test]
fn a_portable_complete_indexes_advances_and_pays_with_either_partition() {
    for (wuct, admitted, peer_cuts) in [(false, 1, &[1, 1][..]), (true, 2, &[2][..])] {
        let holder = Holder::new(wuct);
        let (id, record) = holder.burned();
        holder.world.chain.with(|state| state.auto_mine = false);
        let route = Route::new(&holder, id, record);
        let saved_cuts = route.record.extra["recovery"]["runCuts"].clone();
        assert_eq!(route.cuts.len(), admitted);
        let trust = &holder.world.root.trust;
        let peer = holder.world.evm_account("peer recovery payer");
        let recovery = holder.deployment.recovery;
        let mut from = 0;
        let mut sequence = 0;
        let mut predecessor = Vec::new();
        for &cut in peer_cuts {
            let run = route
                .session
                .run(
                    from,
                    cut,
                    trust,
                    (sequence != 0).then_some((sequence, predecessor.as_slice())),
                )
                .unwrap();
            let mut request = holder.request(sequence, recovery, run.calldata);
            request.max_fee_per_gas = FEE_CAP.into();
            request.max_priority_fee_per_gas = 1u8.into();
            predecessor = holder.accept(&sign_tx(&peer, &request).unwrap(), &run.event);
            from = run.end;
            sequence += 1;
        }
        assert_eq!(from, route.session.operation_count());

        let complete = predecessor.clone();
        let mut advances = Vec::new();
        let complete_checkpoint = Erc20RecoveryCheckpoint {
            receipt: &complete,
            gaps: &[],
        };
        holder
            .open()
            .index_erc20_recovery_progress(&id, std::slice::from_ref(&complete_checkpoint))
            .unwrap();
        let check_progress = |completed: usize, sequence: u64, covered: Option<u64>| {
            let completed = completed.to_string();
            let sequence = sequence.to_string();
            let covered = covered.map(|end| end.to_string());
            let rows = holder.store.list("nb2/payer-progress/v2/").unwrap();
            let progress: Vec<Value> = rows
                .iter()
                .map(|key| serde_json::from_str(&holder.store.get(key).unwrap().unwrap()).unwrap())
                .collect();
            assert!(
                progress
                    .iter()
                    .any(|row| row["completed"].as_str() == Some(completed.as_str())
                        && row["sequence"].as_str() == Some(sequence.as_str())
                        && row["covered"].as_str() == covered.as_deref()),
                "{progress:?}"
            );
        };
        check_progress(admitted, sequence, None);

        for _ in 0..2 * BATCH {
            holder.seal(&route.eta(), false);
        }
        let terms = holder.terms(&id);
        let offer = |bridge: &NativeBridgeV2, signed: &SignedTx| {
            let earlier = route.signed_before(signed.request.nonce);
            let earlier: Vec<_> = earlier.iter().map(Vec::as_slice).collect();
            assert!(bridge
                .offer_holder_recovery(&id, &signed.raw, &earlier, Some(&terms))
                .unwrap());
        };
        let mut cursor: Option<GapCursor> = None;
        let witnesses = holder.gaps.lock().unwrap().clone();
        for (index, gaps) in witnesses.chunks_exact(BATCH).enumerate() {
            let packet = route
                .session
                .gaps(
                    GapEntry::Advance,
                    trust,
                    &GapPredecessor {
                        seq: sequence,
                        receipt: &predecessor,
                        cursor,
                    },
                    gaps,
                    (index == 0).then(|| arr(&unhex(&route.record.start_head).unwrap())),
                )
                .unwrap();
            let bridge = holder.open();
            let request = holder.request(index as u64 + 1, recovery, packet.calldata);
            let signed = route.sign(&bridge, request, &[], Some(&terms)).unwrap();
            offer(&bridge, &signed);
            predecessor = holder.accept(&signed, &packet.event.unwrap());
            sequence += 1;
            cursor = Some(GapCursor {
                next: packet.next,
                head: packet.head.unwrap(),
            });
            advances.push((predecessor.clone(), gaps));
            let checkpoints: Vec<_> = std::iter::once(Erc20RecoveryCheckpoint {
                receipt: &complete,
                gaps: &[],
            })
            .chain(
                advances
                    .iter()
                    .map(|(receipt, gaps)| Erc20RecoveryCheckpoint { receipt, gaps }),
            )
            .collect();
            bridge
                .index_erc20_recovery_progress(&id, &checkpoints)
                .unwrap();
            check_progress(admitted + index + 1, sequence, Some(packet.next));
            let price = bridge
                .quote_restored_holder_work(&id, &checkpoints)
                .unwrap();
            assert_eq!(price.calls, 2 - index as u64);
        }

        let settlement = route
            .session
            .gaps(
                GapEntry::Redeem,
                trust,
                &GapPredecessor {
                    seq: sequence,
                    receipt: &predecessor,
                    cursor,
                },
                &[],
                None,
            )
            .unwrap();
        let bridge = holder.open();
        let request = holder.request(3, holder.world.cfg.vault, settlement.calldata);
        let signed = route.sign(&bridge, request, &[], Some(&terms)).unwrap();
        offer(&bridge, &signed);
        holder.pay(&signed, &route.record);
        let reopened = holder.open();
        assert_eq!(reopened.reconcile(&id).unwrap().state(), "paid");
        refused(
            reopened.offer_holder_recovery(&id, &signed.raw, &[], Some(&terms)),
            Rule::CapacityPreflight,
            "unpaid holder burn",
        );
        let paid = reopened.journal.ret(&hex(&id)).unwrap().unwrap();
        assert_eq!(paid.extra["recovery"]["runCuts"], saved_cuts);
        assert_eq!(route.paid_count(), 1);
    }
}

/// Certified progress made by another account overtakes this payer's signed Run. Its nonce still has to be used.
#[test]
fn a_superseded_run_can_only_be_rebid_or_replayed() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    holder.world.chain.with(|state| state.auto_mine = false);
    let mut route = Route::new(&holder, id, record);
    let bridge = holder.open();
    let request = route.run_request(1);
    let mine = route.sign(&bridge, request.clone(), &[], None).unwrap();
    let peer = holder.world.evm_account("peer");
    let event = route.run().1;
    let peer_tx = sign_tx(
        &peer,
        &TxRequest {
            nonce: 0,
            ..mine.request.clone()
        },
    )
    .unwrap();
    route.receipts.push(holder.accept(&peer_tx, &event));
    route.index(&bridge);

    // The wallet comes back much later, and its RPC no longer serves the headers in between.
    let left = holder.certified();
    let chain = &holder.world.chain;
    chain.with(|state| (0..100).for_each(|_| chain.mine(state, vec![])));
    prune_headers(chain, left + 1, holder.certified());
    let bridge = holder.open();
    let terms = holder.terms(&id);
    assert!(bridge
        .offer_holder_recovery(&id, &mine.raw, &[], Some(&terms))
        .unwrap());
    let rebid = route
        .sign(&bridge, request, &[&mine.raw], Some(&terms))
        .unwrap();
    assert!(rebid.request.max_fee_per_gas > mine.request.max_fee_per_gas);
    if route.receipts.len() < route.cuts.len() {
        refused(
            bridge.holder_recovery_bid(
                &id,
                &route.run_request(1),
                &[&mine.raw, &rebid.raw],
                Some(&terms),
            ),
            Rule::CapacityPreflight,
            "replacement may change only fees",
        );
    }
    holder.world.chain.with(|state| state.pool.clear());
    holder
        .world
        .chain
        .mine_holder_failure(rebid.raw.clone(), vec![]);
    let nonce = route.finish_runs(2, Some(&terms));
    let request = holder.request(
        nonce,
        holder.world.cfg.vault,
        route.gaps(GapEntry::Redeem, 0).0,
    );
    let signed = route
        .sign(&holder.open(), request, &[], Some(&terms))
        .unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(route.paid_count(), 1);
}

/// A replaying, truncating or lying RPC can delay the payout, and never gets a signature or a broadcast.
#[test]
fn missing_or_conflicting_evidence_waits_without_signing() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record);
    let eta = route.eta();
    holder.seal(&eta, false);
    holder.seal(&eta, false);
    let payer = SlowPayer::new(&holder.payer, || ());
    let chain = &holder.world.chain;
    let old_head = holder.certified();
    let bridge = holder.open();
    let sends = holder.sends();

    // Omit the last seal, then every seal.
    for keep in [0, 1] {
        chain.set_post(Some(Box::new(move |method, params, mut answer| {
            let seals = params[0]["topics"][0] == json!(hex0x(&topic::segment_sealed()));
            if method == "eth_getLogs" && seals {
                answer.as_array_mut().unwrap().truncate(keep);
            }
            answer
        })));
        assert!(bridge.submit_redeem(&id, &payer).is_err());
        assert!(bridge
            .holder_recovery_bid(&id, &route.run_request(1), &[], None)
            .is_err());
        waits(
            bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
            WalletReason::EvidenceMissing,
            "no SegmentSealed log of segment",
        );
    }
    // A provider without the proof, or with a proof of another state.
    chain.set_post(Some(Box::new(|method, _, answer| {
        if method == "eth_getProof" {
            return Value::Null;
        }
        answer
    })));
    waits(
        bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
        WalletReason::EvidenceMissing,
        "no account and storage proof",
    );
    chain.set_post(Some(Box::new(|method, _, mut answer| {
        if method == "eth_getProof" {
            answer["accountProof"] = json!([]);
        }
        answer
    })));
    waits(
        bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
        WalletReason::ProviderFault,
        "does not verify",
    );
    chain.set_post(None);

    // An older certified head, also after a restart.
    let saved = holder
        .store
        .get(&format!(
            "nb2/v1/{}/certified-head",
            &hex(&bridge.domain)[2..]
        ))
        .unwrap()
        .unwrap();
    let saved: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["number"], old_head.to_string());
    chain.set_post(Some(Box::new(move |method, _, answer| {
        if method == "eth_blockNumber" {
            return json!(format!("0x{old_head:x}"));
        }
        answer
    })));
    for bridge in [bridge, holder.open()] {
        waits(
            bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
            WalletReason::EvidenceMissing,
            &format!("behind the highest verified block {old_head}"),
        );
    }
    chain.set_post(None);
    chain.mine_empty();

    // The same certified chain, and a saved head it does not extend.
    let forged = World::store();
    for key in holder.store.list("").unwrap() {
        let value = holder.store.get(&key).unwrap().unwrap();
        let value = if key.ends_with("/certified-head") {
            json!({"number": old_head.to_string(), "hash": hex(&[5; 32])}).to_string()
        } else {
            value
        };
        assert!(forged.put_if(&key, None, &value).unwrap());
    }
    waits(
        holder
            .open_at(forged)
            .holder_recovery_bid(&id, &route.run_request(1), &[], None),
        WalletReason::ProviderFault,
        "does not extend the highest verified block",
    );
    assert_eq!((payer.count(), holder.sends()), (0, sends));
    assert!(holder
        .store
        .list("nb2/payer-reservations/v1/")
        .unwrap()
        .is_empty());
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "paid"
    );
}

/// Another device pays while this payer is signing. The signed packet is never offered, and the certified payment is the result.
#[test]
fn a_payment_by_another_account_stops_the_signed_payout() {
    // The payment stays in the open segment, or its segment is sealed before this payer finishes.
    for sealed in [false, true] {
        let holder = Holder::new(false);
        let (id, record) = holder.burned();
        let route = Route::new(&holder, id, record);
        let eta = route.eta();
        let calldata = holder.open().build_redeem(&id).unwrap().calldata;
        let payer = SlowPayer::new(&holder.payer, || {
            holder.paid_by_another(calldata.clone());
            if sealed {
                holder.seal(&eta, true);
            }
        });
        let bridge = holder.open();
        waits(
            bridge.submit_redeem(&id, &payer),
            WalletReason::AlreadyPaid,
            "reports the return as paid",
        );
        assert_eq!((payer.count(), holder.sends()), (1, 0));
        waits(
            holder
                .open()
                .holder_recovery_bid(&id, &route.run_request(1), &[], None),
            WalletReason::AlreadyPaid,
            if sealed {
                "sealed segment 0"
            } else {
                "open segment"
            },
        );
        assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
        assert_eq!((route.paid_count(), holder.sends()), (1, 0));
    }
}

/// The next Run of a route, accepted and indexed.
fn one_run(route: &mut Route<'_>, nonce: u64) {
    let bridge = route.holder.open();
    let event = route.run().1;
    let signed = route
        .sign(&bridge, route.run_request(nonce), &[], None)
        .unwrap();
    route.receipts.push(route.holder.accept(&signed, &event));
    route.index(&bridge);
}

#[test]
fn runs_continue_over_an_epoch_switch_and_a_complete_outlives_its_committee() {
    let holder = Holder::new(true);
    let (id, record) = holder.burned();
    let mut route = Route::new(&holder, id, record);
    assert_eq!(route.cuts.len(), 2);
    one_run(&mut route, 1);
    holder.world.next_epoch();
    one_run(&mut route, 2);
    for _ in 0..3 {
        holder.world.next_epoch();
    }
    let bridge = holder.open();
    // the receipts are read again as they were saved
    route.index(&bridge);
    let reader = EvmReader::new(holder.world.chain.clone());
    let complete = route.receipts.last_mut().unwrap();
    let saved = decode_deposit_proof(complete).unwrap();
    let current = reader
        .current_receipt(&holder.world.cfg, &mut holder.trust(), saved)
        .unwrap();
    assert!(current.witness.is_some());
    *complete = encode_deposit_proof(&current);
    let request = holder.request(3, holder.world.cfg.vault, route.gaps(GapEntry::Redeem, 0).0);
    let signed = route.sign(&bridge, request, &[], None).unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(route.paid_count(), 1);
}

#[test]
fn a_session_with_expired_seals_starts_again_on_newer_ones() {
    let holder = Holder::new(true);
    let (id, record) = holder.burned();
    let admitted = record.extra["recovery"].clone();
    let mut old = Route::new(&holder, id, record);
    one_run(&mut old, 1);
    let second = old.run_request(2);
    for _ in 0..3 {
        holder.world.next_epoch();
    }
    let bridge = holder.open();
    waits(
        bridge.holder_recovery_bid(&id, &second, &[], None),
        WalletReason::SealsExpired,
        "settle_return_seals",
    );
    let settled = bridge.settle_return_seals(&id).unwrap();
    assert_eq!(settled.eta, old.record.eta);
    assert_ne!(settled.burned, old.record.burned);
    // the burn commits to the admitted plan, and the new session has its own
    assert_eq!(settled.extra["recovery"], admitted);
    let session = &settled.extra["recoverySession"];
    assert_eq!(session["runCuts"], admitted["runCuts"]);
    // nothing to do a second time, also after a restart
    let again = holder.open().settle_return_seals(&id).unwrap();
    assert_eq!(again.burned, settled.burned);
    assert_eq!(&again.extra["recoverySession"], session);
    refused(
        bridge.holder_recovery_bid(&id, &second, &[], None),
        Rule::CapacityPreflight,
        "does not continue the authorized recovery session",
    );
    let mut route = Route::new(&holder, id, settled);
    route.signed = Mutex::new(old.signed_before(2));
    for nonce in [2, 3] {
        one_run(&mut route, nonce);
    }
    let request = holder.request(4, holder.world.cfg.vault, route.gaps(GapEntry::Redeem, 0).0);
    let bridge = holder.open();
    let signed = route.sign(&bridge, request, &[], None).unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(route.paid_count(), 1);
}

/// A Run whose certificates have expired is not signed. One signed before that can still be priced again: its nonce has to be used.
/// 15 transfers after the deposit, whose long proofs make these 16 records fill the 32 pages of one Run to within a few hundred bytes. The
/// deposit is still held by its certificate, so its 1,032-byte witness no longer fits.
fn widen(holder: &mut Holder) {
    let end = 32 * 4096 - 200;
    let owner = &holder.owner;
    let mut overhead = 0;
    for left in (1..=15).rev() {
        let held = holder.token.len();
        let siblings = if left == 15 {
            230
        } else {
            ((end - held) / left - overhead) / 32
        };
        holder.world.agg.siblings.store(siblings, Ordering::SeqCst);
        let request = transfer_request(
            &holder.token,
            owner,
            &TransferTx {
                recipient: signature_predicate(&owner.public_key()),
                mask: vec![left as u8; 32],
                data: None,
                deadline: None,
            },
        )
        .unwrap();
        let proof = certify_checked(&*holder.world.agg, &request.cd).unwrap();
        holder.token = append_transfer(&holder.token, &request.tx, &proof).unwrap();
        if left == 15 {
            overhead = holder.token.len() - held - 32 * 230;
        }
    }
    holder.world.agg.siblings.store(0, Ordering::SeqCst);
}

#[test]
fn a_return_of_a_token_with_expired_proofs_is_planned_on_the_replaced_ones() {
    // the epochs pass before the plan, or between the plan and the burn
    for before_plan in [true, false] {
        let mut holder = Holder::new(false);
        widen(&mut holder);
        let epochs = || {
            for _ in 0..3 {
                holder.world.next_epoch();
            }
        };
        if before_plan {
            epochs();
        }
        let bridge = holder.open();
        let id = holder.plan(&bridge).unwrap();
        let planned = bridge.journal.ret(&hex(&id)).unwrap().unwrap();
        assert_eq!(planned.source == hex(&holder.token), !before_plan);
        let cuts = |record: &ReturnRecord| record.extra["recovery"]["runCuts"].clone();
        assert_eq!(
            cuts(&planned),
            if before_plan {
                json!([15, 2])
            } else {
                json!([16, 1])
            }
        );
        if !before_plan {
            epochs();
        }
        let bridge = holder.open();
        bridge.burn(&id, &holder.owner).unwrap();
        let record = bridge.journal.ret(&hex(&id)).unwrap().unwrap();
        assert_eq!(cuts(&record), json!([15, 2]));
        assert_eq!(record.source == planned.source, before_plan);
        // the burn carries the proofs of the plan, so the first session needs no new one
        let settled = holder.open().settle_return_seals(&id).unwrap();
        assert_eq!(settled.burned, record.burned);
        assert!(!settled.extra.contains_key("recoverySession"));
    }
}

#[test]
fn a_new_session_on_larger_proofs_plans_its_runs_again() {
    let mut holder = Holder::new(false);
    widen(&mut holder);
    let (id, record) = holder.burned();
    let admitted = record.extra["recovery"].clone();
    let mut old = Route::new(&holder, id, record);
    assert_eq!(old.cuts, [16, 1]);
    let budget = recorded(&old.record, "totalFee");
    one_run(&mut old, 1);
    for _ in 0..3 {
        holder.world.next_epoch();
    }

    // The new bytes, the session and its cuts are one write, so a stop right after it changes nothing.
    let settled = holder.open().settle_return_seals(&id).unwrap();
    let stored = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
    assert_eq!(stored.burned, settled.burned);
    assert_eq!(stored.extra, settled.extra);
    assert_eq!(settled.extra["recovery"], admitted);
    assert_eq!(
        holder.open().recovery_session_cuts(&id).unwrap(),
        [15usize, 2]
    );
    // The plan belongs to these bytes only, whoever replaces them.
    let keys = holder.store.list("").unwrap();
    let key = keys.iter().find(|key| key.contains("/return/")).unwrap();
    let saved = holder.store.get(key).unwrap().unwrap();
    let mut other: Value = serde_json::from_str(&saved).unwrap();
    other["burned"] = json!(old.record.burned);
    let other = other.to_string();
    assert!(holder.store.put_if(key, Some(&saved), &other).unwrap());
    assert_eq!(holder.open().recovery_session_cuts(&id).unwrap(), old.cuts);
    assert!(holder.store.put_if(key, Some(&other), &saved).unwrap());
    // The finished Run of the old session does not count: the new one starts with its first Run at the next nonce.
    let mut route = Route::new(&holder, id, settled);
    route.signed = Mutex::new(old.signed_before(2));
    assert_eq!(route.cuts, [15, 2]);
    let request = route.run_request(2);
    let history = route.signed_before(2);
    let history: Vec<_> = history.iter().map(Vec::as_slice).collect();
    let bid = |terms: Option<&B1PayerRenewal>| {
        holder
            .open()
            .holder_recovery_bid(&id, &request, &history, terms)
    };
    let mut terms = holder.terms(&id);
    terms.fee_budget = 1u8.into();
    let refusal = bid(Some(&terms)).unwrap_err();
    let (needed, allowed) = refusal.fee_budget().unwrap();
    assert_eq!(allowed, 1u8.into());
    terms.fee_budget = &needed - 1u8;
    assert_eq!(
        bid(Some(&terms)).unwrap_err().fee_budget(),
        Some((needed.clone(), terms.fee_budget.clone()))
    );
    // the budget of the burn is never raised silently
    match bid(None) {
        Ok(_) => assert!(needed <= budget),
        Err(error) => assert_eq!(error.fee_budget(), Some((needed.clone(), budget))),
    }
    terms.fee_budget = needed;
    let nonce = route.finish_runs(2, Some(&terms));
    assert_eq!(nonce, 4, "three Runs instead of two");
    let request = holder.request(
        nonce,
        holder.world.cfg.vault,
        route.gaps(GapEntry::Redeem, 0).0,
    );
    let bridge = holder.open();
    let signed = route.sign(&bridge, request, &[], Some(&terms)).unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(route.paid_count(), 1);
}

#[test]
fn a_run_with_expired_seals_is_only_priced_when_it_was_signed_before() {
    for sign in [false, true] {
        let holder = Holder::new(true);
        let (id, record) = holder.burned();
        let route = Route::new(&holder, id, record);
        let run = route.run_request(1);
        let bridge = holder.open();
        let signed = sign.then(|| route.sign(&bridge, run.clone(), &[], None).unwrap());
        for _ in 0..3 {
            holder.world.next_epoch();
        }
        let history: Vec<_> = signed.iter().map(|tx| &tx.raw[..]).collect();
        let bid = holder.open().holder_recovery_bid(&id, &run, &history, None);
        if sign {
            bid.unwrap();
        } else {
            waits(bid, WalletReason::SealsExpired, "settle_return_seals");
        }
    }
}

/// The payout that would close a segment waits for the vault's next admitted seal without spending anything.
#[test]
fn an_early_closing_payout_waits_for_the_admitted_height() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let mut route = Route::new(&holder, id, record);
    let eta = route.eta();
    holder.seal(&eta, false);
    holder.fill(holder.world.cfg.k - 1);
    let until = holder.world.chain.holder_last_seal.load(Ordering::SeqCst) + SPACING;
    let payer = SlowPayer::new(&holder.payer, || ());
    let early = |error: Error| {
        assert_eq!(error.rule().unwrap().args, [until.to_string()]);
        assert!(error.retryable());
    };
    early(refused(
        holder.open().submit_redeem(&id, &payer),
        Rule::SealTooSoon,
        "then retry the same return",
    ));
    assert_eq!((payer.count(), holder.sends()), (0, 0));

    // Runs do not touch the vault and continue meanwhile.
    let nonce = route.finish_runs(1, None);
    let settle = holder.request(
        nonce,
        holder.world.cfg.vault,
        route.gaps(GapEntry::Redeem, 1).0,
    );
    let kept = route.signed_before(nonce);
    let kept: Vec<_> = kept.iter().map(Vec::as_slice).collect();
    while holder.certified() + 1 < until {
        early(refused(
            holder.open().holder_recovery_bid(&id, &settle, &kept, None),
            Rule::SealTooSoon,
            "closes a segment",
        ));
        holder.world.chain.mine_empty();
    }
    early(refused(
        holder.open().holder_recovery_bid(&id, &settle, &kept, None),
        Rule::SealTooSoon,
        "closes a segment",
    ));
    holder.world.chain.mine_empty();
    assert_eq!(holder.certified(), until);
    let signed = route.sign(&holder.open(), settle, &[], None).unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(
        (route.paid_count(), holder.owner.1.load(Ordering::SeqCst)),
        (1, 1)
    );
}

/// A signed ordinary payout outlives a fee spike and a stale history at its own nonce.
#[test]
fn an_ordinary_payout_is_replayed_rebid_or_rebuilt_at_its_nonce() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record);
    let eta = route.eta();
    let chain = &holder.world.chain;
    chain.with(|state| state.auto_mine = false);
    let set_base = |fee| {
        chain.holder_base_fee.store(fee, Ordering::SeqCst);
        chain.with(|state| {
            chain.mine(state, vec![]);
            chain.mine(state, vec![]);
        });
    };
    let saved = || {
        let record = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
        record
            .sends
            .iter()
            .map(|send| {
                decode_signed_tx(&unhex(&send.raw).unwrap())
                    .unwrap()
                    .request
            })
            .collect::<Vec<_>>()
    };

    // Fees rise above the caps during the signature. The packet is kept and not offered.
    let slow = SlowPayer::new(&holder.payer, || set_base(FEE_CAP));
    refused(
        holder.open().submit_redeem(&id, &slow),
        Rule::CapacityPreflight,
        "cannot cover current fees",
    );
    assert_eq!((slow.count(), holder.sends(), saved().len()), (1, 0, 1));
    let payer = SlowPayer::new(&holder.payer, || ());
    refused(
        holder.open().submit_redeem(&id, &payer),
        Rule::CapacityPreflight,
        "cannot cover current fees",
    );
    // Fees fall, and the same bytes go out.
    set_base(7);
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "pending"
    );
    assert_eq!((payer.count(), holder.sends()), (0, 1));
    // Fees rise above the bid and not above the cap.
    set_base(20);
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "pending"
    );
    assert_eq!((payer.count(), holder.sends()), (1, 2));
    // Two seals make the history stale. The rebuilt payout takes the same nonce.
    set_base(7);
    holder.seal(&eta, false);
    holder.seal(&eta, false);
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "pending"
    );
    let sends = saved();
    assert_eq!((sends.len(), payer.count()), (3, 2));
    assert!(sends.iter().all(|send| send.nonce == 1));
    assert_eq!(sends[0].data, sends[1].data);
    assert_ne!(sends[1].data, sends[2].data);
    assert!(sends
        .windows(2)
        .all(|pair| pair[0].max_fee_per_gas < pair[1].max_fee_per_gas));
    // The fourth packet at one nonce is over the admitted replacements.
    set_base(60);
    refused(
        holder.open().submit_redeem(&id, &payer),
        Rule::CapacityPreflight,
        "replacement count exceeds",
    );
    set_base(7);
    let last = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
    let last = unhex(&last.sends[2].raw).unwrap();
    chain.with(|state| {
        state.pool.clear();
        chain.mine(state, vec![last]);
        chain.mine(state, vec![]);
    });
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "paid"
    );
    assert_eq!((payer.count(), route.paid_count()), (2, 1));
}

#[test]
fn a_saved_settlement_of_another_burn_is_not_sent() {
    let holder = Holder::new(false);
    let to = holder.payer.address();
    let token = mint(&holder.world, &holder.open(), &holder.owner, 2);
    // returned with another journal, because this one's payer is reserved for the first return
    let elsewhere = holder.open_at(World::store());
    let other = elsewhere
        .plan_return(&token, &to, &to, None)
        .unwrap()
        .return_id;
    elsewhere.burn(&other, &holder.owner).unwrap();
    let other_burn = elsewhere.journal.ret(&hex(&other)).unwrap().unwrap();
    let (id, _) = holder.burned();
    let set_base = |fee| {
        let chain = &holder.world.chain;
        chain.holder_base_fee.store(fee, Ordering::SeqCst);
        chain.mine_empty();
        chain.mine_empty();
    };
    // fees rise during the signature, so that the packet is saved and not sent
    let slow = SlowPayer::new(&holder.payer, || set_base(FEE_CAP));
    refused(
        holder.open().submit_redeem(&id, &slow),
        Rule::CapacityPreflight,
        "cannot cover current fees",
    );
    set_base(7);
    let saved = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
    let saved = &saved.sends[0];
    let mut other = decode_signed_tx(&unhex(&saved.raw).unwrap())
        .unwrap()
        .request;
    other.data = redeem_calldata(
        &evidence_of(&unhex(other_burn.burned.as_deref().unwrap()).unwrap()),
        &unhex(other_burn.eta.as_deref().unwrap()).unwrap(),
        other_burn.a.parse().unwrap(),
        &[],
    );
    let other = sign_tx(&holder.payer, &other).unwrap();
    let swap = |text: String| {
        text.replace(&saved.raw[2..], &hex(&other.raw)[2..])
            .replace(&saved.hash[2..], &hex(&other.hash)[2..])
    };
    let entries = holder.store.dump().into_iter();
    *holder.store.map.lock().unwrap() = entries.map(|(k, v)| (swap(k), swap(v))).collect();
    refused(
        holder.open().submit_redeem(&id, &holder.payer),
        Rule::ClaimMismatch,
        "carries another burn",
    );
    assert_eq!(holder.sends(), 0);
}

#[test]
fn a_transaction_outside_this_journal_stops_the_payout() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record);
    let chain = &holder.world.chain;
    chain.with(|state| state.auto_mine = false);
    let mut other = holder.request(1, [0x77; 20], vec![]);
    other.max_fee_per_gas = FEE_CAP.into();
    let other = sign_tx(&holder.payer, &other).unwrap();
    EvmReader::new(chain.clone()).send_raw(&other.raw).unwrap();
    let bridge = holder.open();
    refused(
        bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
        Rule::CapacityPreflight,
        "outstanding nonces",
    );
    let payer = SlowPayer::new(&holder.payer, || ());
    assert!(bridge.submit_redeem(&id, &payer).is_err());
    assert_eq!(payer.count(), 0);
    chain.with(|state| {
        let raws = std::mem::take(&mut state.pool);
        chain.mine(state, raws);
    });
    // Mined and not certified yet.
    waits(
        bridge.holder_recovery_bid(&id, &route.run_request(1), &[], None),
        WalletReason::NotPending,
        "not certified yet",
    );
    chain.mine_empty();
    assert!(bridge
        .holder_recovery_bid(&id, &route.run_request(2), &[], None)
        .is_ok());
}

/// The budget of the remaining route, as the refusal of a smaller one names it.
fn route_fee(error: Error) -> BigUint {
    error.fee_budget().expect("a refused budget").0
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
    let holder = Holder::new(false);
    let (id, mut record) = holder.burned();
    let world = &holder.world;
    let bridge = holder.open();
    let relay = world.evm_account("copied relay");
    world.chain.mine_empty();
    world.chain.mine_empty();
    record.payer = None;
    record
        .extra
        .insert("executionPayer".into(), json!(hex(&relay.address())));
    let route = Route::new(&holder, id, record.clone());
    let copy = |store| {
        let device = holder.open_at(store);
        device.journal.restore_return(&record).unwrap();
        device
    };
    let first_store = World::store();
    let first = copy(first_store.clone());
    let mut terms = holder.terms(&id);
    terms.max_replacements_per_nonce = 0;
    let mut request = route.run_request(0);
    let bid = |device: &NativeBridgeV2, request: &TxRequest, terms: &B1PayerRenewal| {
        device.holder_recovery_bid(&id, request, &[], Some(terms))
    };
    let lacks =
        |device: &NativeBridgeV2, request: &TxRequest, terms: &B1PayerRenewal, message: &str| {
            refused(
                bid(device, request, terms),
                Rule::CapacityPreflight,
                message,
            )
        };
    let original = recorded(&record, "totalFee");
    assert_eq!(bridge.restored_consent(&id).unwrap(), None);
    let (name, earlier) = first.restored_consent(&id).unwrap().unwrap();
    assert_eq!(earlier, original);
    let lacking = "restored without the return's earlier attempts";
    lacks(&first, &request, &terms, lacking);
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(&original - 1u8),
    });
    lacks(&first, &request, &terms, "states less than");
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(original.clone()),
    });
    // Approve exactly the fees of the remaining route.
    terms.fee_budget = 0u8.into();
    let budget = route_fee(lacks(&first, &request, &terms, "remaining route"));
    terms.fee_budget = &budget - 1u8;
    lacks(&first, &request, &terms, "remaining route");
    terms.fee_budget = budget.clone();
    (request.max_fee_per_gas, request.max_priority_fee_per_gas) =
        bid(&first, &request, &terms).unwrap();
    let spent = &request.max_fee_per_gas * request.gas;
    // Interrupted before signing: the same request at the same nonce still fits the exact budget.
    drop(first);
    let first = holder.open_at(first_store.clone());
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
    let first = holder.open_at(first_store);
    let offer =
        |terms: &B1PayerRenewal| first.offer_holder_recovery(&id, &signed.raw, &[], Some(terms));
    let reader = EvmReader::new(world.chain.clone());
    if retained {
        let short = B1PayerRenewal {
            fee_budget: &budget - 1u8,
            ..terms.clone()
        };
        refused(offer(&short), Rule::CapacityPreflight, "remaining route");
        assert_eq!(holder.sends(), 0);
        assert!(offer(&terms).unwrap());
    } else {
        refused(
            offer(&terms),
            Rule::CapacityPreflight,
            "exact durable signed packet",
        );
        assert_eq!(holder.sends(), 0);
        bid(&first, &request, &terms).unwrap();
        reader.send_raw(&signed.raw).unwrap();
    }
    assert_eq!(holder.sends(), 1);
    // The Run fails on chain and consumes its nonce. The first journal has to count its fee.
    assert_eq!(reader.receipt(&signed.hash).unwrap().unwrap().status, "0x0");
    assert_eq!(reader.nonce(&relay.address(), "latest").unwrap(), 1);
    request.nonce = 1;
    let kept: &[&[u8]] = if retained { &[&signed.raw] } else { &[] };
    let next = |terms: &B1PayerRenewal| first.holder_recovery_bid(&id, &request, kept, Some(terms));
    let short = |terms: &B1PayerRenewal| {
        refused(next(terms), Rule::CapacityPreflight, "remaining route");
    };
    short(&terms);
    // Another authorization does not reset the budget of this copy.
    terms.max_nonce -= 1;
    short(&terms);
    terms.fee_budget = &budget + &spent - 1u8;
    short(&terms);
    terms.fee_budget += 1u8;
    next(&terms).unwrap();

    // The payer claim can survive although the return and its later attempts are gone.
    let claim_key = format!(
        "nb2/b1-payer/v1/{}/{}",
        world.cfg.chain_id,
        &hex(&holder.payer.address())[2..]
    );
    let claim = bridge.journal.store.get(&claim_key).unwrap().unwrap();
    assert!(claim.contains("#sign:"));
    let partial_store = World::store();
    assert!(partial_store.put_if(&claim_key, None, &claim).unwrap());
    let partial = copy(partial_store);
    terms.restored = None;
    lacks(&partial, &request, &terms, lacking);
    let (partial_name, _) = partial.restored_consent(&id).unwrap().unwrap();
    // A backup never replaces a return this journal holds, so local sends stay and nothing is marked.
    for (device, marked) in [(&bridge, None), (&partial, Some(partial_name))] {
        let before = device.journal.ret(&hex(&id)).unwrap();
        let error = device.journal.restore_return(&record).unwrap_err();
        assert_eq!(error.reason(), Some(WalletReason::JournalConflict));
        assert_eq!(device.journal.ret(&hex(&id)).unwrap(), before);
        let name = device.restored_consent(&id).unwrap();
        assert_eq!(name.map(|(name, _)| name), marked);
    }

    // An import stopped after either of its two writes never gains the original journal's authority, even with
    // the original claim present and after `burn` finishes the imported burn.
    struct StopAfter(Arc<dyn JournalStore>, AtomicUsize);
    impl JournalStore for StopAfter {
        fn get(&self, key: &str) -> Result<Option<String>> {
            self.0.get(key)
        }
        fn put_if(&self, key: &str, expected: Option<&str>, value: &str) -> Result<bool> {
            let written = self.0.put_if(key, expected, value)?;
            if self.1.fetch_sub(1, Ordering::SeqCst) == 1 {
                return Err(Error::Other("stopped import".into()));
            }
            Ok(written)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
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
        let reopened = holder.open_at(store);
        let held = reopened.journal.ret(&hex(&id)).unwrap();
        assert_eq!(held.is_some(), writes == 2);
        assert_eq!(reopened.burn(&id, &holder.owner).is_ok(), held.is_some());
        let message = if held.is_some() {
            lacking
        } else {
            reopened.journal.restore_return(&pending).unwrap();
            reopened.burn(&id, &holder.owner).unwrap();
            "Import the backup into a fresh wallet directory"
        };
        lacks(&reopened, &request, &terms, message);
    }
    assert_eq!(holder.owner.1.load(Ordering::SeqCst), 1);
    terms.restored = Some(RestoredConsent {
        journal: name,
        earlier_fees: Some(original),
    });
    // The name of a restored copy can survive too, without the return and the fees charged to that name.
    let name_key = format!(
        "nb2/restored/v1/{}/{}",
        &hex(&bridge.domain)[2..],
        &hex(&id)[2..]
    );
    let saved_name = first.journal.store.get(&name_key).unwrap().unwrap();
    assert_eq!(saved_name, hex(&name));
    let emptied_store = World::store();
    assert!(emptied_store.put_if(&name_key, None, &saved_name).unwrap());
    let fresh_wallet = "Import the backup into a fresh wallet directory";
    for emptied in [copy(emptied_store.clone()), holder.open_at(emptied_store)] {
        lacks(&emptied, &request, &terms, fresh_wallet);
        let error = emptied.restored_consent(&id).unwrap_err();
        assert!(error.to_string().contains(fresh_wallet), "{error}");
        assert!(emptied
            .offer_holder_recovery(&id, &signed.raw, &[], Some(&terms))
            .is_err());
    }
    assert_eq!(holder.sends(), 1);

    let second = copy(World::store());
    lacks(&second, &request, &terms, "belongs to another copy");
    let (other, _) = second.restored_consent(&id).unwrap().unwrap();
    assert_ne!(other, name);
    terms.restored = None;
    lacks(&second, &request, &terms, lacking);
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
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record.clone());
    let total = recorded(&record, "totalFee");
    let mut terms = holder.terms(&id);
    // The signed Run is lost before it is retained, then lands and fails.
    let mut run = route.run_request(1);
    (run.max_fee_per_gas, run.max_priority_fee_per_gas) = holder
        .open()
        .holder_recovery_bid(&id, &run, &[], Some(&terms))
        .unwrap();
    let lost = sign_tx(&holder.payer, &run).unwrap();
    let spent = &run.max_fee_per_gas * run.gas;
    let reader = EvmReader::new(holder.world.chain.clone());
    reader.send_raw(&lost.raw).unwrap();
    assert_eq!(reader.receipt(&lost.hash).unwrap().unwrap().status, "0x0");

    let exact = &spent + &total;
    let never = Interrupted(&holder.payer, false, AtomicUsize::new(0));
    terms.fee_budget = &exact - 1u8;
    refused(
        holder
            .open()
            .submit_redeem_with_renewal(&id, &never, &terms),
        Rule::CapacityPreflight,
        "remaining route",
    );
    assert_eq!(never.2.load(Ordering::SeqCst), 0);
    // Interruptions on either side of the signature reserve this nonce once, so each retry fits the exact budget.
    terms.fee_budget = exact.clone();
    let reservations = || {
        holder
            .store
            .list("nb2/payer-reservations/v1/")
            .unwrap()
            .len()
    };
    assert_eq!(reservations(), 1);
    for signs in [false, true, false] {
        let signer = Interrupted(&holder.payer, signs, AtomicUsize::new(0));
        let error = holder
            .open()
            .submit_redeem_with_renewal(&id, &signer, &terms)
            .unwrap_err();
        assert!(error.to_string().contains("interrupted signer"), "{error}");
        assert_eq!(signer.2.load(Ordering::SeqCst), 1);
        assert_eq!(reservations(), 2);
    }

    let sends = Arc::new(AtomicUsize::new(0));
    let offered = sends.clone();
    holder.world.chain.set_pre(Some(Box::new(move |method, _| {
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
    let signer = SlowPayer::new(&holder.payer, || ());
    let pending = |result: Result<native_bridge_sdk_ext::nb2::bridge::ReconcileResult>| {
        assert_eq!(result.unwrap().state(), "pending");
    };
    pending(
        holder
            .open()
            .submit_redeem_with_renewal(&id, &signer, &terms),
    );
    assert_eq!(sends.load(Ordering::SeqCst), 3);
    // The renewed packet is never offered under the original terms, or under a smaller budget.
    refused(
        holder.open().reconcile(&id),
        Rule::CapacityPreflight,
        "requires renewed B1 payer authorization",
    );
    terms.fee_budget = &exact - 1u8;
    refused(
        holder.open().reconcile_with_renewal(&id, &terms),
        Rule::CapacityPreflight,
        "remaining route",
    );
    assert_eq!(sends.load(Ordering::SeqCst), 3);
    terms.fee_budget = exact;
    pending(holder.open().reconcile_with_renewal(&id, &terms));
    assert_eq!(sends.load(Ordering::SeqCst), 6);
    assert_eq!(signer.count(), 1);

    // A wallet that kept only its restore name can't spend, and still reads the certified payment.
    holder.world.chain.set_pre(None);
    let record = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
    reader
        .send_raw(&unhex(&record.sends[0].raw).unwrap())
        .unwrap();
    let emptied = holder.open_at(World::store());
    let name_key = format!(
        "nb2/restored/v1/{}/{}",
        &hex(&emptied.domain)[2..],
        &hex(&id)[2..]
    );
    assert!(emptied
        .journal
        .store
        .put_if(&name_key, None, &hex(&key("lost name")))
        .unwrap());
    let mut portable = record;
    portable.sends.clear();
    portable.status = "burned".into();
    portable.first_send_block = None;
    emptied.journal.restore_return(&portable).unwrap();
    assert!(emptied.restored_consent(&id).is_err());
    assert_eq!(emptied.reconcile(&id).unwrap().state(), "paid");
    assert_eq!(emptied.restored_consent(&id).unwrap(), None);
}

/// Answer like an RPC whose simulations and unsigned vault reads all agree with an old history.
fn approve_every_redeem(chain: &Arc<FakeChain>, vault: Option<ModelState>) {
    let redeem = hex0x(&sel("redeem(bytes,bytes32,uint64,bytes)"));
    let state = hex0x(&selector::state());
    let vault = vault.map(|s| {
        let words = [
            u256_64(s.deposits).as_slice(),
            &u256_64(s.segment),
            &u256_64(s.population),
            &u256(&s.outstanding),
            &s.head,
            &s.previous_head,
        ]
        .concat();
        json!(hex0x(&words))
    });
    *chain.pre.lock().unwrap() = Some(Box::new(move |method, params| {
        let data = params[0]["data"].as_str().unwrap_or("");
        match method {
            "eth_call" if data.starts_with(&redeem) => Some(Ok(json!("0x"))),
            "eth_estimateGas" if data.starts_with(&redeem) => Some(Ok(json!("0x1d4c0"))),
            "eth_call" if data == state => vault.clone().map(Ok),
            _ => None,
        }
    }));
}

/// Only the certified state shows that the vault moved on. The overtaken history is never offered, and its nonce pays the rebuilt one.
#[test]
fn an_overtaken_ordinary_payout_is_rebuilt_at_its_nonce() {
    for overtaken in ["simulation", "signing", "replay", "view"] {
        let holder = Holder::new(false);
        let (id, record) = holder.burned();
        let route = Route::new(&holder, id, record);
        let eta = route.eta();
        let chain = &holder.world.chain;
        holder.seal(&eta, false);
        let old = chain.with(|state| state.vault.state());
        approve_every_redeem(chain, (overtaken == "view").then_some(old));
        let calm = SlowPayer::new(&holder.payer, || ());
        let slow = SlowPayer::new(&holder.payer, || {
            holder.seal(&eta, false);
            holder.seal(&eta, false);
        });
        match overtaken {
            "simulation" => {
                // The vault moves on after the certified state was read, while the packet is simulated.
                let approve = chain.pre.lock().unwrap().take().unwrap();
                let (moving, moved) = (chain.clone(), AtomicUsize::new(0));
                let redeem = hex0x(&selector::redeem());
                chain.set_pre(Some(Box::new(move |method, params| {
                    let data = params[0]["data"].as_str().unwrap_or("");
                    if data.starts_with(&redeem) && moved.fetch_add(1, Ordering::SeqCst) == 0 {
                        seal_segment(&moving, None);
                        seal_segment(&moving, None);
                    }
                    approve(method, params)
                })));
                refused(
                    holder.open().submit_redeem(&id, &calm),
                    Rule::StaleEndpoint,
                    "does not carry the certified vault history",
                );
                assert_eq!(calm.count(), 0);
                let reserved = holder.store.list("nb2/payer-reservations/v1/").unwrap();
                assert_eq!(reserved, Vec::<String>::new());
            }
            "signing" => {
                refused(
                    holder.open().submit_redeem(&id, &slow),
                    Rule::StaleEndpoint,
                    "does not carry the certified vault history",
                );
            }
            "replay" => {
                // The packet is signed and kept, and fees rise before it goes out.
                let spike = SlowPayer::new(&holder.payer, || {
                    chain.holder_base_fee.store(FEE_CAP, Ordering::SeqCst);
                    chain.mine_empty();
                    chain.mine_empty();
                });
                assert!(holder.open().submit_redeem(&id, &spike).is_err());
                chain.holder_base_fee.store(7, Ordering::SeqCst);
                holder.seal(&eta, false);
                holder.seal(&eta, false);
                assert_eq!(holder.open().reconcile(&id).unwrap().state(), "pending");
            }
            _ => {
                holder.seal(&eta, false);
                holder.seal(&eta, false);
            }
        }
        assert_eq!(holder.sends(), 0, "{overtaken}");
        assert_eq!(
            holder.open().submit_redeem(&id, &calm).unwrap().state(),
            "paid"
        );
        let record = holder.open().journal.ret(&hex(&id)).unwrap().unwrap();
        assert_eq!(
            record.sends.len(),
            if matches!(overtaken, "signing" | "replay") {
                2
            } else {
                1
            },
            "{overtaken}"
        );
        assert!(record.sends.iter().all(|send| send.nonce == "1"));
        assert_eq!(
            (calm.count(), holder.sends(), route.paid_count()),
            (1, 1, 1)
        );
    }
}

/// A used nonce does not say what its transaction did. The route waits for the certified result of its own checkpoint.
#[test]
fn a_checkpoint_without_a_certified_result_is_never_paid_for_twice() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let mut route = Route::new(&holder, id, record);
    let chain = &holder.world.chain;
    chain.with(|state| state.auto_mine = false);
    let terms = holder.terms(&id);
    let event = route.run().1;
    let mine = route
        .sign(&holder.open(), route.run_request(1), &[], None)
        .unwrap();
    chain.mine_holder_failure(mine.raw.clone(), vec![]);
    refused(
        holder
            .open()
            .holder_recovery_bid(&id, &route.run_request(2), &[], Some(&terms)),
        Rule::CapacityPreflight,
        "supply every signed packet of this return, including those at nonce 1",
    );

    // A failure counts with its receipt and its transaction, both committed in the certified block.
    let hidden = hex(&mine.hash);
    for (field, value) in [
        ("status", json!("0x1")),
        ("cumulativeGasUsed", json!("0x1")),
    ] {
        let hash = hidden.clone();
        chain.set_post(Some(Box::new(move |method, params, mut answer| {
            if method == "eth_getTransactionReceipt" && params[0] == hash {
                answer[field] = value.clone();
            }
            answer
        })));
        assert!(route
            .sign(&holder.open(), route.run_request(2), &[], Some(&terms))
            .is_err());
    }
    chain.set_post(Some(Box::new(|method, _, answer| {
        if method == "eth_getRawTransactionByBlockHashAndIndex" {
            return Value::Null;
        }
        answer
    })));
    assert!(route
        .sign(&holder.open(), route.run_request(2), &[], Some(&terms))
        .is_err());
    chain.set_post(None);
    let mine = route
        .sign(&holder.open(), route.run_request(2), &[], Some(&terms))
        .unwrap();

    // The second Run succeeds. Neither a hidden receipt nor an unindexed success allows another one.
    let hash = hex(&mine.hash);
    let receipt = holder.accept(&mine, &event);
    for hide in [true, false] {
        let hash = hash.clone();
        chain.set_post(Some(Box::new(move |method, params, answer| {
            if hide && method == "eth_getTransactionReceipt" && params[0] == hash {
                return Value::Null;
            }
            answer
        })));
        waits(
            route.sign(&holder.open(), route.run_request(3), &[], Some(&terms)),
            WalletReason::NotPending,
            "signed at nonce 2 has no certified result yet",
        );
    }
    assert_eq!(route.signed.lock().unwrap().len(), 2);
    route.receipts.push(receipt);
    route.index(&holder.open());
    let nonce = route.finish_runs(3, Some(&terms));
    let request = holder.request(
        nonce,
        holder.world.cfg.vault,
        route.gaps(GapEntry::Redeem, 0).0,
    );
    let signed = route
        .sign(&holder.open(), request, &[], Some(&terms))
        .unwrap();
    holder.pay(&signed, &route.record);
    assert_eq!(holder.open().reconcile(&id).unwrap().state(), "paid");
    assert_eq!(route.paid_count(), 1);
}

/// Serve none of the headers strictly between two heights, like an RPC that keeps only recent blocks.
fn prune_headers(chain: &FakeChain, after: u64, before: u64) {
    chain.set_post(Some(Box::new(move |method, _, answer| {
        let number = answer["number"]
            .as_str()
            .filter(|_| method.starts_with("eth_getBlockBy"))
            .and_then(|number| u64::from_str_radix(&number[2..], 16).ok());
        if number.is_some_and(|number| number > after && number < before) {
            return Value::Null;
        }
        answer
    })));
}

/// The chain has one finalized history, so a restart after a long gap needs no header in between. A short gap checks its parents.
#[test]
fn a_restart_after_a_long_gap_saves_the_verified_head() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record);
    let chain = &holder.world.chain;
    let bid = || {
        holder
            .open()
            .holder_recovery_bid(&id, &route.run_request(1), &[], None)
    };
    bid().unwrap();
    let key = format!("nb2/v1/{}/certified-head", &hex(&holder.open().domain)[2..]);
    let saved = || -> u64 {
        let raw: Value = serde_json::from_str(&holder.store.get(&key).unwrap().unwrap()).unwrap();
        raw["number"].as_str().unwrap().parse().unwrap()
    };
    let start = saved();
    chain.with(|state| (0..32).for_each(|_| chain.mine(state, vec![])));
    assert_eq!(holder.certified(), start + 32);
    prune_headers(chain, start, start + 32);
    assert!(bid().is_err());
    assert_eq!(saved(), start);
    chain.set_post(None);

    let honest = holder.store.get(&key).unwrap();
    for ahead in [0, 1, 32] {
        let number = holder.certified() - ahead;
        let other = json!({"number": number.to_string(), "hash": hex(&[5; 32])}).to_string();
        let old = holder.store.get(&key).unwrap();
        assert!(holder.store.put_if(&key, old.as_deref(), &other).unwrap());
        waits(
            bid(),
            WalletReason::ProviderFault,
            "conflicting certified execution heads",
        );
        assert_eq!(holder.store.get(&key).unwrap(), Some(other.clone()));
        assert!(holder
            .store
            .put_if(&key, Some(&other), honest.as_deref().unwrap())
            .unwrap());
    }

    chain.with(|state| (0..1_000).for_each(|_| chain.mine(state, vec![])));
    prune_headers(chain, start, holder.certified());
    bid().unwrap();
    assert_eq!(saved(), holder.certified());
}

/// Seals that only agree with themselves say nothing about the payment.
#[test]
fn a_forged_seal_cannot_report_the_return_as_paid() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let route = Route::new(&holder, id, record);
    let eta = route.eta();
    holder.seal(&eta, false);
    let chain = &holder.world.chain;
    let (domain, k) = (chain.domain(), chain.cfg.k);
    chain.set_post(Some(Box::new(move |method, params, mut answer| {
        if method == "eth_getLogs"
            && params[0]["topics"][0] == json!(hex0x(&topic::segment_sealed()))
        {
            for log in answer.as_array_mut().unwrap() {
                let data = unhex(log["data"].as_str().unwrap()).unwrap();
                let before: [u8; 32] = arr(&data[..32]);
                let mut ids: Vec<_> = (1..k).map(u256_64).chain([eta]).collect();
                ids.sort();
                let after = next_head(&domain, 0, &before, &GapTree::build(&ids).unwrap().root());
                log["data"] = json!(hex0x(&segment_sealed_data(&before, &after, &ids)));
            }
        }
        answer
    })));
    waits(
        holder
            .open()
            .holder_recovery_bid(&id, &route.run_request(1), &[], None),
        WalletReason::ProviderFault,
        "does not fold to the certified head",
    );
    chain.set_post(None);
    let payer = SlowPayer::new(&holder.payer, || ());
    assert_eq!(
        holder.open().submit_redeem(&id, &payer).unwrap().state(),
        "paid"
    );
}

/// The certified state decides whether the recipient can hold code, whatever the RPC says about it.
#[test]
fn a_native_burn_proves_that_its_recipient_has_no_code() {
    let holder = Holder::new(false);
    let chain = &holder.world.chain;
    let (contract, unused, other) = ([0x41; 20], [0x42; 20], [0x43; 20]);
    chain.with(|state| {
        state.nonces.insert(contract, 1);
        state.nonces.insert(other, 1);
        state.code.insert(contract, vec![0x60]);
    });
    chain.fund(&unused, 1u8.into());
    chain.mine_empty();
    chain.mine_empty();
    let address = hex0x(&contract);
    chain.set_post(Some(Box::new(move |method, params, answer| {
        let recipient = params[0]
            .as_str()
            .is_some_and(|a| a == address || a == hex0x(&unused));
        match method {
            "eth_getCode" if recipient => json!("0x"),
            "eth_getTransactionCount" if recipient => json!("0x1"),
            _ => answer,
        }
    })));
    let plan = |recipient: &[u8; 20]| {
        holder
            .open()
            .plan_return(&holder.token, recipient, &holder.payer.address(), None)
    };
    for recipient in [contract, unused, [0x44; 20]] {
        refused(
            plan(&recipient),
            Rule::CapacityPreflight,
            "an account without code that has already sent a transaction",
        );
    }
    assert!(plan(&other).is_ok());
    assert_eq!(holder.owner.1.load(Ordering::SeqCst), 0);
}

/// A restored copy reads a certified payment without the consent it needs to sign or broadcast.
#[test]
fn a_restored_copy_finds_a_certified_payment_without_consent() {
    let holder = Holder::new(false);
    let (id, record) = holder.burned();
    let copy = holder.open_at(World::store());
    copy.journal.restore_return(&record).unwrap();
    let payer = SlowPayer::new(&holder.payer, || ());
    refused(
        copy.submit_redeem(&id, &payer),
        Rule::CapacityPreflight,
        "restored without the return's earlier attempts",
    );
    let paid = holder.open().submit_redeem(&id, &payer).unwrap();
    assert_eq!(paid.state(), "paid");
    assert_eq!(copy.reconcile(&id).unwrap().state(), "paid");
    assert_eq!((payer.count(), holder.sends()), (1, 1));
}
