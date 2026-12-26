//! Bridge protocol 11 in the wallet: seals of the last two epochs, older deposits by the chain's block history (bft-core#1702). The
//! port of `test/nb2/fresh-seals.test.ts`, and the shared vectors of `protocol/vectors/nb2-fresh-history-v1`.
#![cfg(feature = "host")]

mod nb2_world;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use native_bridge_sdk_ext::nb2::abi::redeem_evidence;
use native_bridge_sdk_ext::nb2::block_history::HistoryRecord;
use native_bridge_sdk_ext::nb2::bridge::{NativeBridgeV2, ReconcileResult};
use native_bridge_sdk_ext::nb2::cbor::{c_arr, c_bytes, c_tag, c_uint};
use native_bridge_sdk_ext::nb2::config::{domain_of, tag, test_params, Config};
use native_bridge_sdk_ext::nb2::deposit::{
    decode_deposit_proof, decode_receipt_backing, encode_deposit_proof, verify_receipt_log,
    verify_root_mint, DepositProof,
};
use native_bridge_sdk_ext::nb2::errors::{Error, Result, Rule, WalletReason};
use native_bridge_sdk_ext::nb2::evm::{decode_signed_tx, EvmSigner, LocalKeySigner};
use native_bridge_sdk_ext::nb2::fresh::{
    certificate_count, deposit_of, plan_return_seals, replace_old_seals, seal_epochs,
};
use native_bridge_sdk_ext::nb2::journal::{hex, unhex, MemoryJournalStore, ReturnRecord};
use native_bridge_sdk_ext::nb2::recovery::{
    RecoveryAuthority, RecoveryDeployment, RecoverySession,
};
use native_bridge_sdk_ext::nb2::rpc::{EvmReader, JsonRpc, RpcError};
use native_bridge_sdk_ext::nb2::token::{
    decode_token, proofs_of, replace_proofs, signed_lineage, MintTx,
};
use native_bridge_sdk_ext::nb2::tokenops::{local_owner, Aggregator, LocalOwner, OwnerSigner};
use native_bridge_sdk_ext::nb2::trust::TrustInput;
use nb2_world::*;
use num_bigint::BigUint;
use serde_json::{json, Value};

const PATH_QUERY: &str = "unicity_getBlockHistoryProofV1";

struct Fresh {
    w: World,
    store: Arc<MemoryJournalStore>,
    payer: LocalKeySigner,
    trust: TrustInput,
    alice: LocalOwner,
    bob: LocalOwner,
    to: [u8; 20],
}

struct Paid {
    return_id: [u8; 32],
    received: BigUint,
    record: ReturnRecord,
}

impl Fresh {
    fn new() -> Self {
        let w = setup();
        Fresh {
            payer: w.evm_account("fresh payer"),
            trust: w.root.trust.clone(),
            store: World::store(),
            alice: local_owner(&key("fresh alice")),
            bob: local_owner(&key("fresh bob")),
            to: recipient("fresh recipient"),
            w,
        }
    }

    /// The wallet with the newest history it can have.
    fn open(&self) -> NativeBridgeV2 {
        self.open_as("fresh", self.store.clone())
    }

    fn open_as(&self, seed: &str, store: Arc<MemoryJournalStore>) -> NativeBridgeV2 {
        let mut options = self.w.options(seed, store);
        options.trust = self.trust.clone();
        NativeBridgeV2::open(options).unwrap()
    }

    fn epochs(&mut self, n: usize) {
        for _ in 0..n {
            self.trust = self.w.next_epoch();
        }
    }

    /// The root chain and the aggregator go to their next epoch, which the EVM imports when the caller says so.
    fn root_only(&mut self) -> Arc<Root> {
        let next = Arc::new(next_root(&self.w.chain.with(|st| st.authority.clone())));
        *self.w.agg.root.lock().unwrap() = next.clone();
        self.trust = next.trust.clone();
        next
    }

    fn deposited(&self, wallet: &NativeBridgeV2, amount: u64) -> u64 {
        let plan = wallet
            .plan_deposit(&amount.into(), &self.alice.public_key())
            .unwrap();
        wallet.submit_deposit(&plan, &self.payer).unwrap();
        plan.intent
    }

    fn minted(&self, wallet: &NativeBridgeV2, amount: u64) -> Vec<u8> {
        let intent = self.deposited(wallet, amount);
        wallet.collect_deposit_proof(intent).unwrap();
        wallet.mint(intent).unwrap()
    }

    fn planned(&self, wallet: &NativeBridgeV2, token: &[u8]) -> [u8; 32] {
        wallet
            .plan_return(token, &self.to, &self.payer.address(), None)
            .unwrap()
            .return_id
    }

    fn pay(&self, wallet: &NativeBridgeV2, return_id: [u8; 32]) -> Paid {
        let before = self.w.chain.balance_of(&self.to);
        let result = wallet.submit_redeem(&return_id, &self.payer).unwrap();
        assert!(matches!(result, ReconcileResult::Paid { .. }));
        Paid {
            return_id,
            received: self.w.chain.balance_of(&self.to) - before,
            record: wallet.journal.ret(&hex(&return_id)).unwrap().unwrap(),
        }
    }

    fn paid(&self, wallet: &NativeBridgeV2, token: &[u8], owner: &dyn OwnerSigner) -> Paid {
        let return_id = self.planned(wallet, token);
        wallet.burn(&return_id, owner).unwrap();
        self.pay(wallet, return_id)
    }

    fn renewals(&self) -> u64 {
        self.w.agg.st.lock().unwrap().renewals
    }

    fn calls(&self, method: &str) -> usize {
        self.w
            .chain
            .with(|st| st.calls.iter().filter(|m| *m == method).count())
    }
}

fn seals(token: &[u8]) -> Vec<u64> {
    seal_epochs(&decode_token(token).unwrap()).unwrap().all()
}

/// The evidence of the transaction that paid.
fn burned(record: &ReturnRecord) -> Vec<u8> {
    let raw = unhex(&record.sends.last().unwrap().raw).unwrap();
    redeem_evidence(&decode_signed_tx(&raw).unwrap().request.data).unwrap()
}

fn refused<T>(result: Result<T>) -> Error {
    match result {
        Ok(_) => panic!("must be refused"),
        Err(error) => error,
    }
}

#[test]
fn an_immediate_return_pays_with_one_aggregator_certificate_and_no_history_query() {
    let f = Fresh::new();
    let wallet = f.open();
    let paid = f.paid(&wallet, &f.minted(&wallet, 8), &f.alice);
    assert_eq!(paid.received, 8u8.into());
    let part = decode_token(&burned(&paid.record)).unwrap();
    assert_eq!(certificate_count(&part), 1);
    assert!(deposit_of(&part).unwrap().witness.is_none());
    assert_eq!(f.renewals(), 1);
    assert_eq!(f.calls(PATH_QUERY), 0);
}

#[test]
fn an_immediate_return_needs_nothing_from_an_aggregator_that_cannot_renew() {
    let f = Fresh::new();
    f.w.agg.no_renewal.store(true, Ordering::SeqCst);
    let wallet = f.open();
    let paid = f.paid(&wallet, &f.minted(&wallet, 8), &f.alice);
    assert_eq!(paid.received, 8u8.into());
    let part = decode_token(&burned(&paid.record)).unwrap();
    assert_eq!(certificate_count(&part), 2);
}

#[test]
fn a_token_kept_over_several_epochs_is_renewed_transferred_and_paid_out() {
    let mut f = Fresh::new();
    let token = f.minted(&f.open(), 9);
    f.epochs(1);
    // seals of the previous epoch still count
    assert_eq!(f.open().verify_token(&token).unwrap().token, token);
    assert_eq!(f.renewals(), 0);
    f.epochs(1);
    let wallet = f.open();
    let held = wallet.verify_token(&token).unwrap();
    assert_eq!(held.amount, 9u8.into());
    assert_eq!(seals(&held.token), [3]);
    assert_eq!(
        signed_lineage(&decode_token(&held.token).unwrap()),
        signed_lineage(&decode_token(&token).unwrap())
    );
    // the holder may still hand in the old bytes
    let sent = wallet
        .transfer(&token, &f.alice, &f.bob.public_key())
        .unwrap();
    assert_eq!(seals(&sent), [3, 3]);
    let receiver = f.open_as("fresh receiver", World::store());
    assert_eq!(
        receiver.verify_received_token(&sent).unwrap().amount,
        9u8.into()
    );
    assert_eq!(f.paid(&receiver, &sent, &f.bob).received, 9u8.into());
}

#[test]
fn a_split_of_an_old_token_gives_children_that_verify_also_when_it_is_resumed_later() {
    let mut f = Fresh::new();
    let token = f.minted(&f.open(), 9);
    f.epochs(2);
    let outputs = [
        (f.alice.public_key().to_vec(), 4u8.into()),
        (f.bob.public_key().to_vec(), 5u8.into()),
    ];
    let children = f.open().split(&token, &f.alice, &outputs, None).unwrap();
    f.epochs(2);
    let wallet = f.open();
    let again = wallet.split(&token, &f.alice, &outputs, None).unwrap();
    for (child, first) in again.iter().zip(&children) {
        assert!(seals(child).iter().all(|&epoch| epoch == 5));
        assert_eq!(
            signed_lineage(&decode_token(child).unwrap()),
            signed_lineage(&decode_token(first).unwrap())
        );
    }
    assert_eq!(f.paid(&wallet, &children[0], &f.alice).received, 4u8.into());
}

#[test]
fn a_burn_left_for_several_epochs_is_paid_out_under_the_same_redemption_id() {
    let mut f = Fresh::new();
    let wallet = f.open();
    let token = f.minted(&wallet, 7);
    let return_id = f.planned(&wallet, &token);
    let eta = wallet.burn(&return_id, &f.alice).unwrap().eta;
    f.epochs(3);
    let paid = f.pay(&f.open(), return_id);
    assert_eq!(paid.record.eta, Some(hex(&eta)));
    assert_eq!(seals(&burned(&paid.record)), [4, 4]);
}

#[test]
fn a_return_with_a_seal_of_the_previous_epoch_gets_current_ones() {
    let mut f = Fresh::new();
    let wallet = f.open();
    let token = f.minted(&wallet, 7);
    let return_id = f.planned(&wallet, &token);
    wallet.burn(&return_id, &f.alice).unwrap();
    f.epochs(1);
    let paid = f.pay(&f.open(), return_id);
    assert_eq!(seals(&burned(&paid.record)), [2, 2]);
}

#[test]
fn a_payout_waits_while_the_evm_has_not_imported_the_epoch_of_its_seals() {
    let mut f = Fresh::new();
    let token = f.minted(&f.open(), 7);
    f.epochs(1);
    let wallet = f.open();
    let return_id = f.planned(&wallet, &token);
    wallet.burn(&return_id, &f.alice).unwrap();
    f.w.chain.with(|st| st.imported_tip_epoch = Some(1));
    let sends = f.calls("eth_sendRawTransaction");
    let error = refused(wallet.submit_redeem(&return_id, &f.payer));
    assert_eq!(error.reason(), Some(WalletReason::ImportLag));
    assert!(error.retryable());
    assert_eq!(f.calls("eth_sendRawTransaction"), sends);
    f.w.chain.with(|st| st.imported_tip_epoch = None);
    f.pay(&wallet, return_id);
}

#[test]
fn a_payout_waits_for_the_import_of_its_epoch_before_it_asks_for_a_path() {
    let mut f = Fresh::new();
    let token = f.minted(&f.open(), 7);
    let next = f.root_only();
    let wallet = f.open();
    let return_id = f.planned(&wallet, &token);
    wallet.burn(&return_id, &f.alice).unwrap();
    // the registry has no record that covers the deposit's block yet
    let error = refused(wallet.submit_redeem(&return_id, &f.payer));
    assert_eq!(error.reason(), Some(WalletReason::ImportLag));
    assert!(error.retryable());
    assert_eq!(f.calls(PATH_QUERY), 0);
    f.w.chain.import_epoch(next);
    f.pay(&wallet, return_id);
}

#[test]
fn an_operation_is_found_again_with_renewed_bytes_of_its_token() {
    let mut f = Fresh::new();
    let wallet = f.open();
    let tokens: Vec<_> = (0..3).map(|_| f.minted(&wallet, 9)).collect();
    let outputs = [
        (f.alice.public_key().to_vec(), 4u8.into()),
        (f.bob.public_key().to_vec(), 5u8.into()),
    ];
    let children = wallet.split(&tokens[1], &f.alice, &outputs, None).unwrap();
    let return_id = f.planned(&wallet, &tokens[2]);
    f.epochs(2);
    let wallet = f.open();
    let renewed: Vec<_> = tokens
        .iter()
        .map(|token| wallet.verify_token(token).unwrap().token)
        .collect();
    assert_ne!(renewed, tokens);
    let again = wallet.split(&renewed[1], &f.alice, &outputs, None).unwrap();
    for (child, first) in again.iter().zip(&children) {
        assert_eq!(
            signed_lineage(&decode_token(child).unwrap()),
            signed_lineage(&decode_token(first).unwrap())
        );
    }
    assert_eq!(f.planned(&wallet, &renewed[2]), return_id);
    wallet.burn(&return_id, &f.alice).unwrap();
    let error = refused(wallet.plan_return(&tokens[2], &f.to, &f.payer.address(), None));
    assert_eq!(error.reason(), Some(WalletReason::NotPending));
    f.pay(&wallet, return_id);
}

#[test]
fn a_deposit_is_not_collected_without_the_certificate_of_its_block() {
    struct Pruned(Arc<FakeChain>, Vec<String>);
    impl JsonRpc for Pruned {
        fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
            let old = |hash: &str| self.1.iter().any(|block| block == hash);
            if method == "unicity_getSealCompanionV1" && params[0].as_str().is_some_and(old) {
                return Ok(json!({"status": "unavailable"}));
            }
            self.0.call(method, params)
        }
    }
    let mut f = Fresh::new();
    let intent = f.deposited(&f.open(), 6);
    let old =
        f.w.chain
            .with(|st| st.blocks.iter().map(|b| hex(&b.hash)).collect());
    (0..20).for_each(|_| f.w.chain.mine_empty());
    f.epochs(1);
    let mut options = f.w.options("fresh", f.store.clone());
    options.trust = f.trust.clone();
    options.rpc = Arc::new(Pruned(f.w.chain.clone(), old));
    let device = NativeBridgeV2::open(options).unwrap();
    let error = refused(device.collect_deposit_proof(intent));
    assert_eq!(error.rule().unwrap().rule, Rule::EvidencePruned);
    let record = device.journal.deposit(intent).unwrap().unwrap();
    assert_eq!((record.status.as_str(), record.reason), ("deposited", None));
    // with a node that serves it, this device and one restored from the seed build the same mint
    let (reason, _) = f.open().collect_deposit_proof(intent).unwrap();
    let restored = f.open_as("fresh", World::store());
    assert_eq!(restored.recover_deposits(1).unwrap(), [0]);
    assert_eq!(restored.collect_deposit_proof(0).unwrap().0, reason);
}

#[test]
fn a_return_is_planned_over_a_vault_seal_whose_committee_has_retired() {
    let mut f = Fresh::new();
    let wallet = f.open();
    // K = 4: the fourth payout seals a segment
    for _ in 0..4 {
        f.paid(&wallet, &f.minted(&wallet, 2), &f.alice);
    }
    f.epochs(3);
    let wallet = f.open();
    let return_id = f.planned(&wallet, &f.minted(&wallet, 3));
    let record = wallet.journal.ret(&hex(&return_id)).unwrap().unwrap();
    assert_eq!(record.a, "1");
    let anchor = decode_deposit_proof(&unhex(&record.seal_receipt.unwrap()).unwrap()).unwrap();
    assert!(anchor.witness.is_some());
    wallet.burn(&return_id, &f.alice).unwrap();
    assert_eq!(f.pay(&wallet, return_id).received, 3u8.into());
}

#[test]
fn a_deposit_collected_late_is_minted_by_path_and_the_seed_rebuilds_the_same_mint() {
    let mut f = Fresh::new();
    let intent = f.deposited(&f.open(), 6);
    f.epochs(2);
    let wallet = f.open();
    let (reason, _) = wallet.collect_deposit_proof(intent).unwrap();
    let token = decode_token(&wallet.mint(intent).unwrap()).unwrap();
    let deposit = deposit_of(&token).unwrap();
    assert!(deposit.witness.is_some() && !deposit.uc.is_empty());
    f.epochs(1);
    let restored = f.open_as("fresh", World::store());
    assert_eq!(restored.recover_deposits(1).unwrap(), [0]);
    assert_eq!(restored.collect_deposit_proof(0).unwrap().0, reason);
    assert_eq!(
        signed_lineage(&decode_token(&restored.mint(0).unwrap()).unwrap()),
        signed_lineage(&token)
    );
}

#[test]
fn a_path_the_node_cannot_give_yet_is_retried_one_it_can_never_give_needs_another_node() {
    let mut f = Fresh::new();
    let intent = f.deposited(&f.open(), 6);
    f.epochs(2);
    let wallet = f.open();
    f.w.chain.with(|st| st.history_not_ready = 1);
    let error = refused(wallet.collect_deposit_proof(intent));
    assert_eq!(error.reason(), Some(WalletReason::HistoryPending));
    assert!(error.retryable());
    f.w.chain.with(|st| st.missing_blocks = true);
    let error = refused(wallet.collect_deposit_proof(intent));
    assert_eq!(error.rule().unwrap().rule, Rule::EvidencePruned);
    f.w.chain.with(|st| st.missing_blocks = false);
    wallet.collect_deposit_proof(intent).unwrap();
}

#[test]
fn a_deposit_whose_path_cannot_be_had_is_paid_with_its_certificate_while_that_counts() {
    let mut f = Fresh::new();
    let token = f.minted(&f.open(), 7);
    f.epochs(1);
    f.w.chain.with(|st| st.missing_blocks = true);
    let paid = f.paid(&f.open(), &token, &f.alice);
    assert_eq!(paid.received, 7u8.into());
    assert_eq!(seals(&burned(&paid.record)), [2, 2, 1]);
}

/// A deposit of epoch 1 minted in epoch 3, so that its token holds a block history witness. With the intent.
fn minted_by_path(f: &mut Fresh) -> (u64, Vec<u8>, DepositProof) {
    let intent = f.deposited(&f.open(), 6);
    f.epochs(2);
    let wallet = f.open();
    wallet.collect_deposit_proof(intent).unwrap();
    let token = wallet.mint(intent).unwrap();
    let proof = deposit_of(&decode_token(&token).unwrap()).unwrap();
    (intent, token, proof)
}

#[test]
fn a_path_under_a_record_of_an_epoch_the_wallet_does_not_know_is_refused_for_good() {
    let mut f = Fresh::new();
    let behind = f.trust.clone();
    let (_, token, proof) = minted_by_path(&mut f);
    let refreshed = f.trust.clone();
    let mut options = f.w.options("fresh receiver", World::store());
    options.trust = behind;
    options.refresh_trust = Some(Box::new(move |_| Ok(refreshed.clone())));
    let receiver = NativeBridgeV2::open(options).unwrap();
    let held = receiver.verify_received_token(&token).unwrap();
    assert_eq!(held.amount, 6u8.into());
    for epoch in [4u64, 200] {
        let siblings = &proof.witness.as_ref().unwrap()[8..];
        let witness = [&epoch.to_be_bytes()[..], siblings].concat();
        let other = replace_proofs(&decode_token(&token).unwrap(), |_, _| None, Some(&witness));
        let error = refused(f.open().verify_received_token(&other));
        assert_eq!(error.rule().unwrap().rule, Rule::BlockHistory);
        assert!(!error.retryable());
    }
}

#[test]
fn proven_registry_records_are_kept_by_chain_as_well_as_by_epoch() {
    let mut f = Fresh::new();
    let (.., proof) = minted_by_path(&mut f);
    let trust = f.w.chain.with(|st| st.verifier_trust.clone());
    let cfg = f.w.cfg.clone();
    verify_receipt_log(&cfg, &trust, &proof).unwrap();
    let partition = cfg.evm_partition + 1;
    for other in [
        Config {
            evm_partition: partition,
            ..cfg.clone()
        },
        Config {
            evm_shard: vec![0x40],
            ..cfg.clone()
        },
        Config {
            execution_genesis: key("another genesis"),
            ..cfg.clone()
        },
    ] {
        let error = refused(verify_receipt_log(&other, &trust, &proof));
        assert_eq!(error.rule().unwrap().rule, Rule::BlockHistory);
    }
    let other = Config {
        evm_partition: partition,
        ..cfg
    };
    refused(EvmReader::new(f.w.chain.clone()).prove_history_record(&other, &mut trust.clone(), 2));
}

#[test]
fn a_receipt_by_path_needs_the_trust_base_of_its_configuration() {
    let mut f = Fresh::new();
    let (.., proof) = minted_by_path(&mut f);
    let cfg = &f.w.cfg;
    let record =
        f.w.chain
            .with(|st| *st.verifier_trust.block_history(cfg, 2).unwrap());
    let mut other = make_root(5).trust;
    let seal_epoch = other.tip_epoch();
    other.record_block_history(
        cfg,
        2,
        HistoryRecord {
            seal_epoch,
            ..record
        },
    );
    let error = refused(verify_receipt_log(cfg, &other, &proof));
    assert_eq!(error.reason(), Some(WalletReason::TrustInput));
}

#[test]
fn a_mint_whose_signed_reason_holds_a_receipt_by_path_is_refused() {
    let mut f = Fresh::new();
    let (intent, token, proof) = minted_by_path(&mut f);
    let (reason, n) = f.open().collect_deposit_proof(intent).unwrap();
    let backing = decode_receipt_backing(&reason).unwrap();
    let token = decode_token(&token).unwrap();
    let mint = &token.levels().next().unwrap().mint;
    let trust = f.w.chain.with(|st| st.verifier_trust.clone());
    let verify = |justification: Vec<u8>, allocation: &[u8]| {
        let mint = MintTx {
            justification: Some(justification),
            ..mint.clone()
        };
        verify_root_mint(
            &f.w.cfg,
            &domain_of(&f.w.pins.gamma),
            &trust,
            &mint,
            allocation,
        )
    };
    verify(reason, proof.witness.as_ref().unwrap()).unwrap();
    // the vault takes this container only for a seal receipt
    let by_path = c_tag(
        tag::RECEIPT_BACKING,
        &c_arr(&[
            &c_uint(1),
            &c_bytes(&backing.d),
            &c_uint(n),
            &c_bytes(&backing.r),
            &encode_deposit_proof(&proof),
        ]),
    );
    let error = refused(verify(by_path, &[]));
    assert_eq!(error.rule().unwrap().rule, Rule::Version);
}

#[test]
fn a_recovery_session_takes_newer_seals_of_its_own_lineage_only() {
    let f = Fresh::new();
    let wallet = f.open();
    let [own, other] =
        [3, 4].map(|n| burned(&f.paid(&wallet, &f.minted(&wallet, n), &f.alice).record));
    let resume = |current: &[u8]| {
        RecoverySession::resume(
            &f.w.pins.gamma,
            &own,
            current,
            RecoveryAuthority::new(f.trust.clone(), |_| Ok(())),
            &test_params(),
            RecoveryDeployment {
                salt: key("salt"),
                recovery: f.to,
                runtime_hash: key("runtime"),
                pins: key("pins"),
                vault_runtime_hash: None,
            },
        )
    };
    resume(&own).unwrap();
    assert_eq!(
        refused(resume(&other)).reason(),
        Some(WalletReason::BadInput)
    );
}

#[test]
fn a_packet_with_a_seal_the_vault_no_longer_takes_is_refused_before_it_is_sent() {
    let mut f = Fresh::new();
    f.epochs(2);
    let reader = EvmReader::new(f.w.chain.clone());
    let check = |oldest| reader.check_return_import(&f.w.cfg, 3, Some(oldest), None);
    check(2).unwrap();
    assert_eq!(refused(check(1)).reason(), Some(WalletReason::SealsExpired));
}

#[test]
fn a_lying_history_answer_is_refused_by_the_certified_record() {
    struct Lying(Arc<FakeChain>);
    impl JsonRpc for Lying {
        fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
            let mut answer = self.0.call(method, params)?;
            if method == PATH_QUERY {
                answer["siblings"][3] = json!(hex(&[0x11; 32]));
            }
            Ok(answer)
        }
    }
    let mut f = Fresh::new();
    f.deposited(&f.open(), 6);
    f.epochs(2);
    let block = |n: usize| f.w.chain.with(|st| st.blocks[n].hash);
    let ask = |rpc: Arc<dyn JsonRpc>, hash: [u8; 32]| {
        EvmReader::new(rpc).history_witness(&f.w.cfg, &mut f.trust.clone(), 2, &hash)
    };
    let lying = refused(ask(Arc::new(Lying(f.w.chain.clone())), block(2)));
    assert_eq!(lying.reason(), Some(WalletReason::ProviderFault));
    assert_eq!(ask(f.w.chain.clone(), block(2)).unwrap().len(), 1032);
    let other = refused(ask(f.w.chain.clone(), block(3)));
    assert_eq!(other.reason(), Some(WalletReason::ProviderFault));
}

#[test]
fn a_certified_payment_and_a_seal_receipt_stay_provable_after_their_committees_retired() {
    let mut f = Fresh::new();
    let wallet = f.open();
    // K = 4: the fourth payout seals a segment
    let last = (0..4)
        .map(|_| f.paid(&wallet, &f.minted(&wallet, 2), &f.alice))
        .last()
        .unwrap();
    f.epochs(2);
    let wallet = f.open();
    let (_, seal) = wallet.newest_seal_receipt().unwrap().unwrap();
    let proof = decode_deposit_proof(&seal).unwrap();
    assert!(proof.witness.is_some());
    assert_eq!(encode_deposit_proof(&proof), seal);
    assert!(matches!(
        wallet.reconcile(&last.return_id).unwrap(),
        ReconcileResult::Paid { .. }
    ));
    assert_eq!(
        f.paid(&wallet, &f.minted(&wallet, 3), &f.alice).received,
        3u8.into()
    );
}

fn corpus(name: &str) -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/nb2-fresh-history-v1/"
    );
    serde_json::from_slice(&std::fs::read(format!("{path}{name}")).unwrap()).unwrap()
}

#[test]
fn the_return_plan_and_the_replaced_seals_follow_the_shared_cases() {
    /// Gives every proof back as it is.
    struct Same(AtomicBool);
    impl Aggregator for Same {
        fn certify(&self, _: &[u8]) -> Result<Vec<u8>> {
            unreachable!()
        }
        fn renew(&self, proofs: &[Vec<u8>], _: &TrustInput) -> Result<Vec<Vec<u8>>> {
            self.0.store(true, Ordering::SeqCst);
            Ok(proofs.to_vec())
        }
    }
    let mut trust = make_root(4).trust;
    let file = corpus("wallet.json");
    let cases = file["returns"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let numbers = |v: &Value| -> Vec<u64> { serde_json::from_value(v.clone()).unwrap() };
    for case in cases {
        let evidence =
            native_bridge_sdk_ext::nb2::util::from_hex(case["evidence"].as_str().unwrap()).unwrap();
        let epochs = numbers(&case["sealEpochs"]);
        assert_eq!(seals(&evidence), epochs, "{}", case["id"]);
        for outcome in case["outcomes"].as_array().unwrap() {
            let tip = outcome["tip"].as_u64().unwrap();
            let plan = plan_return_seals(tip, &epochs);
            assert_eq!(json!(plan.wait), outcome["wait"]);
            assert_eq!(json!(plan.replace), outcome["replace"]);
            // a token handed over at this tip gets new proofs for its old seals
            let token = decode_token(&evidence).unwrap();
            let deposit = proofs_of(&token).count() as u64;
            let (aggregator, mut by_path) = (Same(AtomicBool::new(false)), false);
            replace_old_seals(
                &aggregator,
                &mut trust,
                &token,
                tip.saturating_sub(1),
                |_, _| {
                    by_path = true;
                    Ok(None)
                },
            )
            .unwrap();
            let stale = numbers(&outcome["stale"]);
            assert_eq!(
                aggregator.0.into_inner(),
                stale.iter().any(|&i| i < deposit)
            );
            assert_eq!(by_path, stale.contains(&deposit));
        }
    }
}
