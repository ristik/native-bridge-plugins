//! The offline simulator of the NB2 tests, a port of the TypeScript `test/nb2/world.ts`: a trust-base history, a fake aggregator
//! (one RSMT leaf and one certificate per request) and a fake EVM gateway that executes deposits and redemptions against the
//! vault model, certifies every block (the UC of block N in the companion of N+1), and answers the section 12.7 methods with
//! the gateway's limits. The token verifier inside the vault is the plug-in's own `verify_return`.
//!
//! A whole world (chain, aggregator, journal) has a JSON snapshot that the TypeScript world reads and writes too, so a journal
//! written by one plug-in is continued by the other against the same chain (`nb2_journal_interop.rs`).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use native_bridge_sdk_ext::nb2::abi::{revert_data, selector, ErrArg};
use native_bridge_sdk_ext::nb2::block_history::{
    history_record_slots, HistoryRecord, HISTORY_DEPTH, SEAL_REGISTRY,
};
use native_bridge_sdk_ext::nb2::bridge::{derive_bridge_key, BridgeOptions, DeploymentPins};
use native_bridge_sdk_ext::nb2::cbor::{c_arr, c_arr_v, c_bytes, c_tag, c_uint, scan_native};
use native_bridge_sdk_ext::nb2::config::{
    asset_uct, derive_coin, derive_type, domain_of, encode_config, production_params, test_params,
    Build, Config,
};
use native_bridge_sdk_ext::nb2::crypto::{he, hu};
use native_bridge_sdk_ext::nb2::deposit::{deposited_data, topic};
use native_bridge_sdk_ext::nb2::errors::{Error, Result};
use native_bridge_sdk_ext::nb2::evm::{decode_signed_tx, EvmSigner, LocalKeySigner};
use native_bridge_sdk_ext::nb2::gas::{GasModel, MeasuredGasModel, RedeemShape};
use native_bridge_sdk_ext::nb2::header::{
    empty_trie_root, empty_uncle_hash, encode_header, Header,
};
use native_bridge_sdk_ext::nb2::journal::{
    Journal, JournalStore, MemoryJournalStore, ReturnRecord,
};
use native_bridge_sdk_ext::nb2::mpt::build_trie;
use native_bridge_sdk_ext::nb2::rlp::{
    rlp_bytes, rlp_index_key, rlp_list, rlp_u64_enc, rlp_uint_enc,
};
use native_bridge_sdk_ext::nb2::rpc::{JsonRpc, RpcError, HISTORY_NOT_READY_CODE};
use native_bridge_sdk_ext::nb2::segment::segment_sealed_data;
use native_bridge_sdk_ext::nb2::token::{decode_proof, encode_certification, leaf_value};
use native_bridge_sdk_ext::nb2::tokenops::Aggregator;
use native_bridge_sdk_ext::nb2::trust::TrustInput;
use native_bridge_sdk_ext::nb2::util::{arr, be_int, from_hex, hex0x, to_u64, u256, u256_64};
use native_bridge_sdk_ext::nb2::vaultmodel::{
    tag_words, RecipientBehaviour, VaultEvent, VaultModel, VerifierAnswer,
};
use native_bridge_sdk_ext::nb2::verify::{verdict_abi, verify_return};
use num_bigint::BigUint;
use serde_json::{json, Map, Value};
use unicity_token::api::bft::{
    InputRecord, ShardId, ShardTreeCertificate, TrustBaseEntry, TrustBaseHistory, TrustBaseMember,
    UnicityCertificate, UnicitySeal, UnicityTreeCertificate,
};
use unicity_token::api::{CertificationData, NetworkId, StateId};
use unicity_token::cbor::Decoder;
use unicity_token::crypto::signer::{Secp256k1Signer, Signer};

pub const NETWORK: u16 = 3;
pub const CHAIN_ID: u64 = 31337;
pub const EVM_PARTITION: u32 = 8;
pub const AGG_PARTITION: u32 = 7;
pub const VAULT: [u8; 20] = [0xaa; 20];
pub const VERIFIER: [u8; 20] = [0xbb; 20];
pub const SNAPSHOT_FORMAT: &str = "unicity-nb2-offline-world";

/// Write a fabricated return row. The SDK has no public writer for one.
pub fn put_return(journal: &Journal, record: &ReturnRecord) {
    let key = format!("{}return/{}", journal.prefix, &record.return_id[2..]);
    let held = journal.store.get(&key).unwrap();
    let next = serde_json::to_string(record).unwrap();
    assert!(journal.store.put_if(&key, held.as_deref(), &next).unwrap());
}

pub fn sha(b: &[u8]) -> [u8; 32] {
    hu(&[b])
}

pub fn key(seed: &str) -> [u8; 32] {
    sha(format!("key {seed}").as_bytes())
}

pub fn addr_of(seed: &str) -> [u8; 20] {
    arr(&he(&[&key(seed)])[12..])
}

fn h(b: &[u8]) -> String {
    hex0x(b)
}

fn q(v: impl Into<BigUint>) -> String {
    format!("0x{}", v.into().to_str_radix(16))
}

fn unh(v: &Value) -> Vec<u8> {
    from_hex(&v.as_str().expect("a hex string")[2..]).expect("hex")
}

fn qn(v: &Value) -> u64 {
    let s = v.as_str().expect("a quantity");
    u64::from_str_radix(&s[2..], 16).expect("a quantity")
}

// ---- trust base -------------------------------------------------------------------------------------

pub struct Root {
    pub signers: Vec<(String, Secp256k1Signer)>,
    pub bundle: Vec<u8>,
    pub pin: [u8; 32],
    pub trust: TrustInput,
}

fn signers_of(n: usize) -> Vec<(String, Secp256k1Signer)> {
    (0..n)
        .map(|i| {
            (
                format!("root-{i:02}"),
                Secp256k1Signer::from_bytes(&key(&format!("root {i}"))).unwrap(),
            )
        })
        .collect()
}

pub fn make_root(n: usize) -> Root {
    let signers = signers_of(n);
    let members: Vec<TrustBaseMember> = signers
        .iter()
        .map(|(id, s)| TrustBaseMember::new(id.clone(), s.public_key(), 1))
        .collect();
    let entry = TrustBaseEntry::new(
        NetworkId::new(NETWORK).unwrap(),
        1,
        1,
        members,
        TrustBaseEntry::threshold_for(n as u64).unwrap(),
        None,
        None,
        [0; 32],
    );
    let pin = entry.entry_id();
    let bundle = TrustBaseHistory::from_trusted_chain(vec![entry])
        .unwrap()
        .to_bundle();
    let trust = TrustInput::from_bundle(&bundle, &pin).unwrap();
    Root {
        signers,
        bundle,
        pin,
        trust,
    }
}

/// The root of a snapshot: its bundle and pin, the deterministic signer keys.
pub fn root_of(bundle: &[u8], pin: [u8; 32], n: usize) -> Root {
    Root {
        signers: signers_of(n),
        bundle: bundle.to_vec(),
        pin,
        trust: TrustInput::from_bundle(bundle, &pin).unwrap(),
    }
}

/// The next epoch of `root`: a new committee, witnessed by every member of the current one.
pub fn next_root(root: &Root) -> Root {
    let mut entries = root.trust.history().entries().to_vec();
    let tip = entries.last().unwrap();
    let signers: Vec<_> = (0..4)
        .map(|i| {
            let seed = format!("root {} {i}", tip.epoch + 1);
            (
                format!("root-{}-{i:02}", tip.epoch + 1),
                Secp256k1Signer::from_bytes(&key(&seed)).unwrap(),
            )
        })
        .collect();
    let mut next = TrustBaseEntry::new(
        NetworkId::new(NETWORK).unwrap(),
        tip.epoch + 1,
        ROUND.load(Ordering::SeqCst) + 1,
        signers
            .iter()
            .map(|(id, s)| TrustBaseMember::new(id.clone(), s.public_key(), 1))
            .collect(),
        TrustBaseEntry::threshold_for(4).unwrap(),
        None,
        None,
        tip.entry_id(),
    );
    for (id, signer) in &root.signers {
        next.sign(id, signer);
    }
    entries.push(next);
    let bundle = TrustBaseHistory::from_trusted_chain(entries)
        .unwrap()
        .to_bundle();
    Root {
        signers,
        trust: TrustInput::from_bundle(&bundle, &root.pin).unwrap(),
        bundle,
        pin: root.pin,
    }
}

static ROUND: AtomicU64 = AtomicU64::new(1000);

/// A certificate of the root's newest epoch.
pub fn make_uc(
    root: &Root,
    partition: u32,
    state_hash: &[u8],
    block_hash: &[u8],
    timestamp: u64,
) -> Vec<u8> {
    make_uc_with_technical_record(
        root,
        partition,
        state_hash,
        block_hash,
        timestamp,
        b"technical record",
    )
}

pub fn make_uc_with_technical_record(
    root: &Root,
    partition: u32,
    state_hash: &[u8],
    block_hash: &[u8],
    timestamp: u64,
    technical_record: &[u8],
) -> Vec<u8> {
    let round = ROUND.fetch_add(1, Ordering::SeqCst) + 1;
    let ir = InputRecord {
        round_number: round,
        epoch: 1,
        previous_hash: None,
        hash: Some(state_hash.to_vec()),
        summary_value: Some(vec![]),
        timestamp,
        block_hash: Some(block_hash.to_vec()),
        sum_of_earned_fees: 0,
        executed_transactions_hash: None,
    };
    let mut uc = UnicityCertificate {
        input_record: ir,
        technical_record_hash: Some(sha(technical_record).to_vec()),
        shard_configuration_hash: sha(format!("shard configuration {partition}").as_bytes())
            .to_vec(),
        shard_tree_certificate: ShardTreeCertificate {
            shard: ShardId::decode(&[0x80]).unwrap(),
            sibling_hash_list: vec![],
            empty_as_null: false,
        },
        unicity_tree_certificate: UnicityTreeCertificate {
            partition_identifier: partition,
            steps: vec![],
            empty_as_null: false,
        },
        unicity_seal: UnicitySeal {
            network_id: NetworkId::new(NETWORK).unwrap(),
            root_chain_round_number: round,
            epoch: root.trust.tip_epoch(),
            timestamp,
            previous_hash: None,
            hash: vec![],
            signatures: vec![],
        },
    };
    uc.unicity_seal.hash = uc.computed_seal_hash().unwrap().data().to_vec();
    let digest = uc.unicity_seal.calculate_hash();
    uc.unicity_seal.signatures = root
        .signers
        .iter()
        .map(|(id, s)| (id.clone(), s.sign(&digest).encode().to_vec()))
        .collect();
    uc.to_cbor()
}

// ---- deployment ---------------------------------------------------------------------------------------

pub fn make_config(root: &Root, k: u64, b: u64) -> Config {
    let execution_genesis = sha(b"execution genesis");
    Config {
        erc20: None,
        network: NETWORK,
        root_genesis: root.pin,
        execution_genesis,
        chain_id: CHAIN_ID,
        evm_partition: EVM_PARTITION,
        evm_shard: vec![0x80],
        aggregator_partition: AGG_PARTITION,
        vault: VAULT,
        asset: asset_uct(),
        ty: derive_type(NETWORK, &root.pin, &execution_genesis, CHAIN_ID),
        aid: derive_coin(NETWORK, &root.pin, &execution_genesis, CHAIN_ID),
        semantic_profile_hash: sha(b"profile"),
        verifier: VERIFIER,
        verifier_code_hash: sha(b"verifier code"),
        k,
        b,
        qmax: (BigUint::from(1u8) << 120) - 1u8,
    }
}

// ---- aggregator -----------------------------------------------------------------------------------------

#[derive(Default)]
pub struct AggState {
    pub certified: BTreeMap<[u8; 32], Vec<u8>>,
    pub renewals: u64,
    leaves: BTreeMap<[u8; 32], [u8; 32]>,
    paths: BTreeMap<[u8; 32], usize>,
    pub time: u64,
    pub calls: u64,
}

pub struct FakeAggregator {
    pub root: Mutex<Arc<Root>>,
    /// The client can't ask for newer proofs.
    pub no_renewal: AtomicBool,
    /// How many siblings the path of a new proof has. Its renewed proofs keep them.
    pub siblings: AtomicUsize,
    pub st: Mutex<AggState>,
    /// The aggregator is unreachable.
    pub down: AtomicBool,
    /// Certify this many more requests, then fail (None: never).
    pub fail_after: Mutex<Option<u64>>,
}

impl FakeAggregator {
    pub fn new(root: Arc<Root>) -> Self {
        FakeAggregator {
            root: Mutex::new(root),
            no_renewal: AtomicBool::new(false),
            siblings: AtomicUsize::new(0),
            st: Mutex::new(AggState {
                time: 1_700_000_000,
                ..Default::default()
            }),
            down: AtomicBool::new(false),
            fail_after: Mutex::new(None),
        }
    }
}

/// The hash of the subtree over these leaves, and the path of `of` in it: bitmap and siblings from the root down.
fn radix_tree(
    leaves: &[([u8; 32], [u8; 32])],
    of: Option<&[u8; 32]>,
    path: &mut (Vec<u8>, Vec<Vec<u8>>),
) -> [u8; 32] {
    if let [(key, value)] = leaves {
        return hu(&[&[0x00], key, value]);
    }
    let bit = |key: &[u8; 32], at: usize| key[at / 8] >> (7 - at % 8) & 1;
    let (first, last) = (&leaves[0].0, &leaves[leaves.len() - 1].0);
    let depth = (0..256)
        .find(|&at| bit(first, at) != bit(last, at))
        .expect("distinct keys");
    let (left, right) = leaves.split_at(leaves.partition_point(|(key, _)| bit(key, depth) == 0));
    let mut region = [0u8; 32];
    for at in (0..depth).filter(|&at| bit(first, at) == 1) {
        region[at / 8] |= 0x80 >> (at % 8);
    }
    let sides = match of {
        Some(key) => {
            let own = usize::from(bit(key, depth));
            let sibling = radix_tree([left, right][1 - own], None, path);
            path.0[depth / 8] |= 0x80 >> (depth % 8);
            path.1.push(sibling.to_vec());
            let mut sides = [sibling; 2];
            sides[own] = radix_tree([left, right][own], of, path);
            sides
        }
        None => [left, right].map(|side| radix_tree(side, None, path)),
    };
    hu(&[&[0x01, depth as u8], &region, &sides[0], &sides[1]])
}

/// These leaves in key order, each with one neighbour for every sibling its path has to have.
fn with_neighbours(st: &AggState, leaves: &[([u8; 32], [u8; 32])]) -> Vec<([u8; 32], [u8; 32])> {
    let mut all: BTreeMap<_, _> = leaves.iter().copied().collect();
    for (key, value) in leaves {
        for at in 0..st.paths.get(key).copied().unwrap_or(0) {
            let mut neighbour = *key;
            neighbour[at / 8] ^= 0x80 >> (at % 8);
            all.insert(neighbour, *value);
        }
    }
    all.into_iter().collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

impl Aggregator for FakeAggregator {
    fn lookup_certified_spend(&self, sid: &[u8; 32]) -> Option<Vec<u8>> {
        self.st.lock().unwrap().certified.get(sid).cloned()
    }

    /// Every asked proof again, from one tree and under one certificate of the current epoch.
    fn renew(&self, proofs: &[Vec<u8>], _trust: &TrustInput) -> Result<Vec<Vec<u8>>> {
        if self.no_renewal.load(Ordering::SeqCst) {
            return Err(Error::Other("this client cannot renew".into()));
        }
        let mut st = self.st.lock().unwrap();
        st.renewals += 1;
        let mut asked = vec![];
        for raw in proofs {
            let proof = decode_proof(&scan_native(raw)?, raw)?;
            let request = encode_certification(&proof.cd);
            let cd = CertificationData::from_cbor(Decoder::new(&request))
                .map_err(|e| Error::Other(format!("{e:?}")))?;
            let sid = *StateId::derive(cd.lock_script(), cd.source_state_hash()).bytes();
            st.leaves
                .insert(sid, leaf_value(cd.transaction_hash().data(), proof.t));
            asked.push((sid, request, proof.t));
        }
        st.time += 1;
        let leaves: Vec<_> = st.leaves.iter().map(|(k, v)| (*k, *v)).collect();
        let leaves = with_neighbours(&st, &leaves);
        let root = radix_tree(&leaves, None, &mut (vec![], vec![]));
        let uc = make_uc(
            &self.root.lock().unwrap().clone(),
            AGG_PARTITION,
            &root,
            &sha(&[b"aggregator block".as_slice(), &root].concat()),
            st.time + 1,
        );
        Ok(asked
            .into_iter()
            .map(|(sid, request, t)| {
                let mut path = (vec![0u8; 32], Vec::<Vec<u8>>::new());
                assert_eq!(radix_tree(&leaves, Some(&sid), &mut path), root);
                let path = [path.0, path.1.concat()].concat();
                c_tag(
                    39033,
                    &c_arr(&[&c_uint(1), &request, &c_uint(t), &c_bytes(&path), &uc]),
                )
            })
            .collect())
    }

    fn certify(&self, request: &[u8]) -> Result<Vec<u8>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::Other("aggregator unreachable".into()));
        }
        {
            let mut f = self.fail_after.lock().unwrap();
            match *f {
                Some(0) => return Err(Error::Other("aggregator unreachable".into())),
                Some(n) => *f = Some(n - 1),
                None => {}
            }
        }
        let mut st = self.st.lock().unwrap();
        st.calls += 1;
        let cd = CertificationData::from_cbor(Decoder::new(request))
            .map_err(|e| Error::Other(format!("{e:?}")))?;
        let sid = *StateId::derive(cd.lock_script(), cd.source_state_hash()).bytes();
        if let Some(prior) = st.certified.get(&sid) {
            // single spend: the same request gets its proof again, another transaction from the same state is refused
            if contains(prior, request) {
                return Ok(prior.clone());
            }
            return Err(Error::Other(
                "fake aggregator: state already spent by another transaction".into(),
            ));
        }
        st.time += 1;
        let t = st.time;
        st.paths.insert(sid, self.siblings.load(Ordering::SeqCst));
        let leaves = with_neighbours(&st, &[(sid, leaf_value(cd.transaction_hash().data(), t))]);
        let mut path = (vec![0u8; 32], Vec::<Vec<u8>>::new());
        let root = radix_tree(&leaves, Some(&sid), &mut path);
        let path = [path.0, path.1.concat()].concat();
        let uc = make_uc(
            &self.root.lock().unwrap().clone(),
            AGG_PARTITION,
            &root,
            &sha(&[b"aggregator block".as_slice(), &root].concat()),
            t + 1,
        );
        let proof = c_tag(
            39033,
            &c_arr(&[&c_uint(1), request, &c_uint(t), &c_bytes(&path), &uc]),
        );
        st.certified.insert(sid, proof.clone());
        Ok(proof)
    }
}

// ---- the seal registry's block history ------------------------------------------------------------------

/// The root over these block hashes, and the path of one of them.
fn history_tree(leaves: &[[u8; 32]], index: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let (mut level, mut at, mut empty) = (leaves.to_vec(), index, [0u8; 32]);
    let mut siblings = vec![];
    for _ in 0..HISTORY_DEPTH {
        siblings.push(level.get(at ^ 1).copied().unwrap_or(empty));
        level = level
            .chunks(2)
            .map(|pair| he(&[&pair[0], pair.get(1).unwrap_or(&empty)]))
            .collect();
        empty = he(&[&empty, &empty]);
        at >>= 1;
    }
    (level[0], siblings)
}

// ---- the EVM gateway --------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Log {
    pub address: Vec<u8>,
    pub topics: Vec<Vec<u8>>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Rcpt {
    pub status: u8,
    pub logs: Vec<Log>,
    pub tx: [u8; 32],
    pub from: [u8; 20],
    pub revert: Option<Vec<u8>>,
    pub gas: u64,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub header: Header,
    pub hash: [u8; 32],
    pub uc: Option<Vec<u8>>,
    pub receipts: Vec<Rcpt>,
}

#[derive(Default)]
pub struct Faults {
    /// The next N sends are included but answered with HTTP 503 (partial broadcast, #1121).
    pub ambiguous_sends: u32,
    /// SegmentSealed logs of these segments are not served by eth_getLogs.
    pub hide_segments: BTreeSet<u64>,
    /// Hide every SegmentSealed log (a provider that withholds seals).
    pub hide_all_seals: bool,
    /// Recipient behaviour by address.
    pub recipients: HashMap<[u8; 20], RecipientBehaviour>,
    /// Deposited events carry this domain instead of the vault's (a provider or vault of another deployment).
    pub deposit_domain: Option<[u8; 32]>,
}

pub struct ChainState {
    pub blocks: Vec<Block>,
    pub vault: VaultModel,
    pub balances: HashMap<[u8; 20], BigUint>,
    pub nonces: HashMap<[u8; 20], u64>,
    pub code: HashMap<[u8; 20], Vec<u8>>,
    pub faults: Faults,
    pub auto_mine: bool,
    pub pool: Vec<Vec<u8>>,
    pub calls: Vec<String>,
    /// The committee that seals the blocks.
    pub authority: Arc<Root>,
    /// The registry's records by epoch, and what the vault's verifier trusts.
    pub records: BTreeMap<u64, HistoryRecord>,
    pub verifier_trust: TrustInput,
    /// What the finalized state answers. By default the epoch that seals the blocks.
    pub imported_tip_epoch: Option<u64>,
    /// The node still computes its history: answer "not ready" this many times.
    pub history_not_ready: u32,
    /// The node started from a checkpoint and has no older block.
    pub missing_blocks: bool,
}

type PreHook =
    Box<dyn Fn(&str, &Value) -> Option<core::result::Result<Value, RpcError>> + Send + Sync>;
type PostHook = Box<dyn Fn(&str, &Value, Value) -> Value + Send + Sync>;

/// The state a holder fixture proves at one block: the vault and every account with a nonce or a balance.
#[derive(Clone, Default)]
pub struct HolderState {
    pub segment: u64,
    pub population: u64,
    pub last_seal: u64,
    pub head: [u8; 32],
    pub ids: Vec<[u8; 32]>,
    pub accounts: BTreeMap<[u8; 20], (u64, BigUint)>,
    pub codes: BTreeMap<[u8; 20], Vec<u8>>,
    pub records: BTreeMap<u64, HistoryRecord>,
}

pub struct FakeChain {
    pub root: Arc<Root>,
    pub gamma: Vec<u8>,
    pub cfg: Config,
    pub vault_code: Vec<u8>,
    pub st: Mutex<ChainState>,
    /// Answer a call instead of the chain (a lagging or lying backend).
    pub pre: Mutex<Option<PreHook>>,
    /// Rewrite an answer of the chain.
    pub post: Mutex<Option<PostHook>>,
    pub holder_proofs: AtomicBool,
    holder_segments: Mutex<HashMap<[u8; 32], HolderState>>,
    holder_bodies: Mutex<HashMap<[u8; 32], Vec<Vec<u8>>>>,
    pub holder_last_seal: AtomicU64,
    pub holder_base_fee: AtomicU64,
}

fn err(status: u16, code: i64, message: &str) -> RpcError {
    RpcError {
        status,
        code,
        message: message.into(),
        data: None,
    }
}

impl FakeChain {
    pub fn create(root: Arc<Root>, cfg: Config) -> Arc<FakeChain> {
        let gamma = encode_config(&cfg);
        let vault = VaultModel::with_config(&gamma, cfg.clone());
        let vault_code = b"fake vault runtime".to_vec();
        let mut code = HashMap::new();
        code.insert(VAULT, vault_code.clone());
        let c = FakeChain {
            root: root.clone(),
            gamma,
            cfg,
            vault_code,
            st: Mutex::new(ChainState {
                blocks: vec![],
                vault,
                balances: HashMap::new(),
                nonces: HashMap::new(),
                code,
                faults: Faults::default(),
                auto_mine: true,
                pool: vec![],
                calls: vec![],
                verifier_trust: root.trust.clone(),
                authority: root,
                records: BTreeMap::new(),
                imported_tip_epoch: None,
                history_not_ready: 0,
                missing_blocks: false,
            }),
            pre: Mutex::new(None),
            post: Mutex::new(None),
            holder_proofs: AtomicBool::new(false),
            holder_segments: Mutex::new(HashMap::new()),
            holder_bodies: Mutex::new(HashMap::new()),
            holder_last_seal: AtomicU64::new(0),
            holder_base_fee: AtomicU64::new(7),
        };
        {
            let mut st = c.st.lock().unwrap();
            c.mine(&mut st, vec![]); // genesis
            c.mine(&mut st, vec![]); // the deployment block
        }
        Arc::new(c)
    }

    pub fn domain(&self) -> [u8; 32] {
        domain_of(&self.gamma)
    }

    pub fn fund(&self, a: &[u8; 20], wei: BigUint) {
        let mut st = self.st.lock().unwrap();
        *st.balances.entry(*a).or_default() += wei;
    }

    pub fn set_balance(&self, a: &[u8; 20], wei: BigUint) {
        self.st.lock().unwrap().balances.insert(*a, wei);
    }

    pub fn balance_of(&self, a: &[u8; 20]) -> BigUint {
        self.st
            .lock()
            .unwrap()
            .balances
            .get(a)
            .cloned()
            .unwrap_or_default()
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut ChainState) -> T) -> T {
        f(&mut self.st.lock().unwrap())
    }

    pub fn set_pre(&self, f: Option<PreHook>) {
        *self.pre.lock().unwrap() = f;
    }

    pub fn set_post(&self, f: Option<PostHook>) {
        *self.post.lock().unwrap() = f;
    }

    /// Mine one block with the given signed transactions, and certify the previous block (its UC goes in this block's companion).
    pub fn mine(&self, st: &mut ChainState, raws: Vec<Vec<u8>>) {
        let receipts: Vec<Rcpt> = raws.iter().map(|r| self.execute(st, r)).collect();
        self.mine_receipts(st, &raws, receipts);
    }

    pub fn mine_external_logs(&self, sender: [u8; 20], tx: [u8; 32], logs: Vec<Log>) -> u64 {
        self.with(|st| {
            let n = st.blocks.len() as u64;
            self.mine_receipts(
                st,
                &[],
                vec![Rcpt {
                    status: 1,
                    logs,
                    tx,
                    from: sender,
                    revert: None,
                    gas: 150_000,
                }],
            );
            self.mine(st, vec![]);
            n
        })
    }

    /// Mine an exact signed packet for the recovery contracts simulated by the holder fixture.
    pub fn mine_holder_recovery(&self, raw: Vec<u8>, logs: Vec<Log>) {
        self.with(|st| {
            let mut receipt = self.execute(st, &raw);
            assert_eq!(
                receipt.status, 0,
                "the world delegates recovery calls to the fixture"
            );
            receipt.status = 1;
            receipt.revert = None;
            receipt.logs = logs;
            self.mine_receipts(st, &[raw], vec![receipt]);
            self.mine(st, vec![]);
        });
    }

    pub fn mine_holder_failure(&self, raw: Vec<u8>, reason: Vec<u8>) {
        self.mine_holder_failure_receipt(raw, reason, true);
    }

    pub fn mine_uncertified_holder_failure(&self, raw: Vec<u8>) {
        self.mine_holder_failure_receipt(raw, vec![], false);
    }

    fn mine_holder_failure_receipt(&self, raw: Vec<u8>, reason: Vec<u8>, certify: bool) {
        self.with(|st| {
            let mut receipt = self.execute(st, &raw);
            assert_eq!(receipt.status, 0);
            receipt.revert = Some(reason);
            self.mine_receipts(st, &[raw], vec![receipt]);
            if certify {
                self.mine(st, vec![]);
            }
        });
    }

    fn holder_technical_record() -> Vec<u8> {
        c_arr(&[
            &c_uint(1),
            &c_uint(1),
            b"\x61a",
            &c_bytes(&[1]),
            &c_bytes(&[1]),
        ])
    }

    fn holder_root_input(parent: &Block) -> Vec<u8> {
        let uc = native_bridge_sdk_ext::nb2::trust::decode_uc(parent.uc.as_ref().unwrap()).unwrap();
        let seal = uc.unicity_seal;
        let origin = c_arr(&[
            &c_uint(u64::from(seal.network_id.id())),
            &c_uint(seal.root_chain_round_number),
            &c_uint(seal.epoch),
            &c_uint(seal.timestamp),
            &c_bytes(&seal.hash),
            &c_arr(&[]),
            &c_bytes(uc.technical_record_hash.as_deref().unwrap()),
            &c_bytes(&uc.shard_configuration_hash),
        ]);
        let mut input = vec![c_uint(0); 13];
        input[0] = c_uint(2);
        input[7] = c_bytes(&parent.hash);
        input[8] = origin;
        c_arr_v(&input)
    }

    /// The state root of `state`, and the proof of `address` with its storage `slots`.
    pub fn holder_state(
        &self,
        state: &HolderState,
        address: &[u8; 20],
        slots: &[u64],
    ) -> ([u8; 32], Value) {
        let slots: Vec<_> = slots.iter().map(|&slot| u256_64(slot)).collect();
        self.state_proof(state, address, &slots)
    }

    fn state_proof(
        &self,
        state: &HolderState,
        address: &[u8; 20],
        slots: &[[u8; 32]],
    ) -> ([u8; 32], Value) {
        let packed = (BigUint::from(state.segment) << 152usize)
            + (BigUint::from(state.population) << 144usize)
            + 1u8;
        let word = |value: &[u8; 32]| rlp_uint_enc(&BigUint::from_bytes_be(value));
        let mut entries = vec![
            (he(&[&[0; 32]]).to_vec(), rlp_uint_enc(&packed)),
            (
                he(&[&u256_64(1 + state.segment % 2)]).to_vec(),
                word(&state.head),
            ),
        ];
        if state.last_seal != 0 {
            entries.push((he(&[&u256_64(5)]).to_vec(), rlp_u64_enc(state.last_seal)));
        }
        let first = 16 + state.segment % 2 * self.cfg.k;
        for (index, id) in state.ids.iter().enumerate() {
            entries.push((he(&[&u256_64(first + index as u64)]).to_vec(), word(id)));
        }
        let (storage_root, _) = build_trie(&entries, None);
        let mut records = vec![];
        for (&epoch, record) in &state.records {
            let [root, count] = history_record_slots(epoch);
            records.push((he(&[&root]).to_vec(), word(&record.root)));
            records.push((he(&[&count]).to_vec(), rlp_u64_enc(record.count)));
        }
        let storage = if *address == SEAL_REGISTRY {
            &records
        } else {
            &entries
        };
        let slots: Vec<_> = slots
            .iter()
            .map(|slot| {
                let (_, proof) = build_trie(storage, Some(&he(&[slot])));
                json!({"key": q(BigUint::from_bytes_be(slot)), "proof": proof.iter().map(|p| h(p)).collect::<Vec<_>>() })
            })
            .collect();
        let account = |nonce: u64, balance: &BigUint, storage: &[u8; 32], code: &[u8; 32]| {
            rlp_list(&[
                rlp_u64_enc(nonce),
                rlp_uint_enc(balance),
                rlp_bytes(storage),
                rlp_bytes(code),
            ])
        };
        let mut accounts: Vec<_> = state
            .accounts
            .iter()
            .map(|(address, (nonce, balance))| {
                (
                    he(&[address]).to_vec(),
                    account(
                        *nonce,
                        balance,
                        &empty_trie_root(),
                        &he(&[state.codes.get(address).map_or(&[][..], |code| code)]),
                    ),
                )
            })
            .collect();
        accounts.push((
            he(&[&self.cfg.vault]).to_vec(),
            account(
                0,
                &BigUint::default(),
                &storage_root,
                &he(&[&self.vault_code]),
            ),
        ));
        if !records.is_empty() {
            accounts.push((
                he(&[&SEAL_REGISTRY]).to_vec(),
                account(
                    1,
                    &BigUint::default(),
                    &build_trie(&records, None).0,
                    &he(&[&state.codes[&SEAL_REGISTRY]]),
                ),
            ));
        }
        let (state_root, proof) = build_trie(&accounts, Some(&he(&[address])));
        (
            state_root,
            json!({"accountProof": proof.iter().map(|p| h(p)).collect::<Vec<_>>(),
            "storageProof": slots}),
        )
    }

    fn holder_snapshot(&self, st: &ChainState) -> HolderState {
        let vault = st.vault.state();
        let mut accounts = BTreeMap::<[u8; 20], (u64, BigUint)>::new();
        for (address, nonce) in &st.nonces {
            accounts.entry(*address).or_default().0 = *nonce;
        }
        for (address, balance) in &st.balances {
            accounts.entry(*address).or_default().1 = balance.clone();
        }
        HolderState {
            segment: vault.segment,
            population: vault.population,
            last_seal: self.holder_last_seal.load(Ordering::SeqCst),
            head: vault.head,
            ids: st.vault.live_ids().0,
            codes: st.code.clone().into_iter().collect(),
            records: st.records.clone(),
            accounts,
        }
    }

    fn mine_receipts(&self, st: &mut ChainState, raws: &[Vec<u8>], receipts: Vec<Rcpt>) {
        let n = st.blocks.len() as u64;
        let mut cum = 0u64;
        let enc: Vec<(Vec<u8>, Vec<u8>)> = receipts
            .iter()
            .enumerate()
            .map(|(i, r)| {
                cum += r.gas;
                let logs = rlp_list(
                    &r.logs
                        .iter()
                        .map(|l| {
                            rlp_list(&[
                                rlp_bytes(&l.address),
                                rlp_list(
                                    &l.topics.iter().map(|t| rlp_bytes(t)).collect::<Vec<_>>(),
                                ),
                                rlp_bytes(&l.data),
                            ])
                        })
                        .collect::<Vec<_>>(),
                );
                (
                    rlp_index_key(i as u64),
                    [
                        vec![2u8],
                        rlp_list(&[
                            rlp_u64_enc(r.status as u64),
                            rlp_u64_enc(cum),
                            rlp_bytes(&[0u8; 256]),
                            logs,
                        ]),
                    ]
                    .concat(),
                )
            })
            .collect();
        let (root, _) = build_trie(&enc, None);
        let mut state_pre = b"state".to_vec();
        state_pre.extend_from_slice(&u256_64(n));
        let mut txs_pre = b"txs".to_vec();
        for r in raws {
            state_pre.extend_from_slice(r);
            txs_pre.extend_from_slice(r);
        }
        let proves_state = self.holder_proofs.load(Ordering::SeqCst) || !st.records.is_empty();
        let holder = proves_state.then(|| self.holder_snapshot(st));
        let mut header = Header {
            parent_hash: if n == 0 {
                vec![0; 32]
            } else {
                st.blocks[n as usize - 1].hash.to_vec()
            },
            ommers_hash: empty_uncle_hash().to_vec(),
            beneficiary: vec![0; 20],
            state_root: if let Some(state) = &holder {
                self.holder_state(state, &self.cfg.vault, &[]).0
            } else {
                sha(&state_pre)
            }
            .to_vec(),
            transactions_root: if holder.is_some() {
                let entries: Vec<_> = raws
                    .iter()
                    .enumerate()
                    .map(|(i, raw)| (rlp_index_key(i as u64), raw.clone()))
                    .collect();
                build_trie(&entries, None).0.to_vec()
            } else {
                sha(&txs_pre).to_vec()
            },
            receipts_root: root.to_vec(),
            logs_bloom: vec![0; 256],
            difficulty: BigUint::default(),
            number: BigUint::from(n),
            gas_limit: 30_000_000,
            gas_used: cum,
            timestamp: 1_700_000_000 + n,
            extra_data: vec![],
            mix_hash: vec![0; 32],
            nonce: vec![0; 8],
            base_fee_per_gas: self.holder_base_fee.load(Ordering::SeqCst).into(),
            withdrawals_root: empty_trie_root().to_vec(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            parent_beacon_block_root: vec![0; 32],
        };
        if n > 0 {
            let ts = header.timestamp;
            let parent = &st.blocks[n as usize - 1];
            let technical = if proves_state {
                Self::holder_technical_record()
            } else {
                b"technical record".to_vec()
            };
            let uc = make_uc_with_technical_record(
                &st.authority,
                EVM_PARTITION,
                &parent.header.state_root,
                &parent.hash,
                ts,
                &technical,
            );
            st.blocks[n as usize - 1].uc = Some(uc);
            if proves_state {
                header.extra_data =
                    sha(&Self::holder_root_input(&st.blocks[n as usize - 1])).to_vec();
            }
        }
        let hash = he(&[&encode_header(&header)]);
        if let Some(state) = holder {
            self.holder_segments.lock().unwrap().insert(hash, state);
            self.holder_bodies
                .lock()
                .unwrap()
                .insert(hash, raws.to_vec());
        }
        st.blocks.push(Block {
            header,
            hash,
            uc: None,
            receipts,
        });
    }

    /// The verifier inside the vault: the plug-in's own relation (the Solidity verifier is NB2-05's).
    fn verifier_answer(&self, trust: &TrustInput, evidence: &[u8]) -> VerifierAnswer {
        let params = if self.holder_proofs.load(Ordering::SeqCst) {
            production_params()
        } else {
            test_params()
        };
        match verify_return(&self.gamma, evidence, trust, &params) {
            Ok(v) => VerifierAnswer::Ret(verdict_abi(&v)),
            Err(Error::Rule(e)) => VerifierAnswer::Revert(revert_data(e.rule, &[])),
            Err(e) => panic!("fake chain verifier: {e}"),
        }
    }

    /// Run a call against a vault (the real one, or a copy for a simulation); events and the payout as effects.
    fn run(
        &self,
        v: &mut VaultModel,
        faults: &Faults,
        trust: &TrustInput,
        to: &[u8],
        value: &BigUint,
        data: &[u8],
    ) -> core::result::Result<Vec<VaultEvent>, Vec<u8>> {
        if to != VAULT {
            if self.holder_proofs.load(Ordering::SeqCst) {
                return Err(vec![]);
            }
            return Ok(vec![]);
        }
        let before = v.events.len();
        let word = |i: usize| data.get(4 + 32 * i..36 + 32 * i).unwrap_or(&[]).to_vec();
        let dynamic = |i: usize| -> Vec<u8> {
            let off = to_u64(&be_int(&word(i))).unwrap() as usize;
            let len = to_u64(&be_int(&data[4 + off..36 + off])).unwrap() as usize;
            data[36 + off..36 + off + len].to_vec()
        };
        let sel = &data[..4.min(data.len())];
        let r = if sel == selector::deposit() {
            v.deposit(value, &dynamic(0), &word(1))
        } else if sel == selector::redeem() {
            let ver = self.verifier_answer(trust, &dynamic(0));
            let rcpt = match &ver {
                VerifierAnswer::Ret(r) => faults
                    .recipients
                    .get(&arr::<20>(&r[140..160]))
                    .copied()
                    .unwrap_or(RecipientBehaviour::Accepts),
                VerifierAnswer::Revert(_) => RecipientBehaviour::Accepts,
            };
            v.redeem(
                &arr(&word(1)),
                to_u64(&be_int(&word(2))).unwrap(),
                &dynamic(3),
                &ver,
                rcpt,
            )
            .map(|_| ())
        } else {
            return Err(vec![]);
        };
        match r {
            Ok(()) => Ok(v.events[before..].to_vec()),
            Err(Error::Rule(e)) => {
                let vals: Vec<ErrArg> = e
                    .args
                    .iter()
                    .map(|a| {
                        if let Some(x) = a.strip_prefix("0x") {
                            ErrArg::Word(from_hex(x).unwrap())
                        } else {
                            ErrArg::Int(a.parse().unwrap())
                        }
                    })
                    .collect();
                Err(revert_data(e.rule, &vals))
            }
            Err(e) => panic!("fake chain vault: {e}"),
        }
    }

    fn execute(&self, st: &mut ChainState, raw: &[u8]) -> Rcpt {
        let d = decode_signed_tx(raw).unwrap();
        let t = &d.request;
        let nonce = st.nonces.get(&d.from).copied().unwrap_or(0);
        assert_eq!(t.nonce, nonce, "fake chain: nonce");
        st.nonces.insert(d.from, nonce + 1);
        let fee = BigUint::from(t.gas) * 7u8;
        let bal = st.balances.get(&d.from).cloned().unwrap_or_default();
        assert!(bal >= &fee + &t.value, "fake chain: insufficient funds");
        st.balances.insert(d.from, bal - &fee);
        let mut vault = st.vault.clone();
        let r = self.run(
            &mut vault,
            &st.faults,
            &st.verifier_trust,
            &t.to,
            &t.value,
            &t.data,
        );
        match r {
            Err(revert) => Rcpt {
                status: 0,
                logs: vec![],
                tx: d.hash,
                from: d.from,
                revert: Some(revert),
                gas: t.gas,
            },
            Ok(events) => {
                st.vault = vault;
                let b = st.balances.get(&d.from).cloned().unwrap_or_default();
                st.balances.insert(d.from, b - &t.value);
                let mut logs = vec![];
                for e in events {
                    match e {
                        VaultEvent::Deposited {
                            n,
                            amount,
                            rho,
                            first_owner,
                        } => logs.push(Log {
                            address: VAULT.to_vec(),
                            topics: vec![topic::deposited().to_vec(), u256_64(n).to_vec()],
                            data: deposited_data(
                                &st.faults.deposit_domain.unwrap_or(self.domain()),
                                &amount,
                                &rho,
                                &first_owner,
                            ),
                        }),
                        VaultEvent::Paid {
                            eta,
                            recipient,
                            amount,
                        } => {
                            let mut w = [0u8; 32];
                            w[12..].copy_from_slice(&recipient);
                            logs.push(Log {
                                address: VAULT.to_vec(),
                                topics: vec![topic::paid().to_vec(), eta.to_vec(), w.to_vec()],
                                data: u256(&amount).to_vec(),
                            });
                            *st.balances.entry(recipient).or_default() += amount;
                        }
                        VaultEvent::SegmentSealed {
                            segment,
                            before,
                            after,
                            ids,
                        } => logs.push(Log {
                            address: VAULT.to_vec(),
                            topics: vec![
                                topic::segment_sealed().to_vec(),
                                u256_64(segment).to_vec(),
                            ],
                            data: segment_sealed_data(&before, &after, &ids),
                        }),
                    }
                }
                Rcpt {
                    status: 1,
                    logs,
                    tx: d.hash,
                    from: d.from,
                    revert: None,
                    gas: 150_000,
                }
            }
        }
    }

    // ---- JSON-RPC ----

    pub fn header_json(b: &Block) -> Value {
        let x = &b.header;
        json!({
            "hash": h(&b.hash), "parentHash": h(&x.parent_hash), "sha3Uncles": h(&x.ommers_hash), "miner": h(&x.beneficiary), "stateRoot": h(&x.state_root),
            "transactionsRoot": h(&x.transactions_root), "receiptsRoot": h(&x.receipts_root), "logsBloom": h(&x.logs_bloom), "difficulty": q(x.difficulty.clone()),
            "number": q(x.number.clone()), "gasLimit": q(x.gas_limit), "gasUsed": q(x.gas_used), "timestamp": q(x.timestamp), "extraData": h(&x.extra_data),
            "mixHash": h(&x.mix_hash), "nonce": h(&x.nonce), "baseFeePerGas": q(x.base_fee_per_gas.clone()), "withdrawalsRoot": h(&x.withdrawals_root),
            "blobGasUsed": q(x.blob_gas_used), "excessBlobGas": q(x.excess_blob_gas), "parentBeaconBlockRoot": h(&x.parent_beacon_block_root),
        })
    }

    fn receipt_json(b: &Block, i: usize) -> Value {
        let r = &b.receipts[i];
        let cum: u64 = b.receipts[..=i].iter().map(|x| x.gas).sum();
        let log_base: usize = b.receipts[..i].iter().map(|x| x.logs.len()).sum();
        let n = b.header.number_u64();
        json!({
            "type": "0x2", "status": q(r.status), "cumulativeGasUsed": q(cum), "logsBloom": h(&[0u8; 256]), "blockHash": h(&b.hash), "blockNumber": q(n),
            "transactionIndex": q(i as u64), "transactionHash": h(&r.tx), "gasUsed": q(r.gas),
            "logs": r.logs.iter().enumerate().map(|(k, l)| json!({
                "address": h(&l.address), "topics": l.topics.iter().map(|t| h(t)).collect::<Vec<_>>(), "data": h(&l.data), "logIndex": q((log_base + k) as u64),
                "blockNumber": q(n), "blockHash": h(&b.hash), "transactionHash": h(&r.tx),
            })).collect::<Vec<_>>(),
        })
    }

    fn find_tx(st: &ChainState, hash: &str) -> Option<(usize, usize)> {
        for (bi, b) in st.blocks.iter().enumerate() {
            if let Some(i) = b.receipts.iter().position(|r| h(&r.tx) == hash) {
                return Some((bi, i));
            }
        }
        None
    }

    fn dispatch(
        &self,
        st: &mut ChainState,
        method: &str,
        p: &Value,
    ) -> core::result::Result<Value, RpcError> {
        let top = st.blocks.last().unwrap();
        match method {
            "eth_chainId" => Ok(json!(q(CHAIN_ID))),
            "eth_blockNumber" => Ok(json!(q(top.header.number_u64()))),
            "eth_maxPriorityFeePerGas" => Ok(json!(q(1u8))),
            "eth_getBlockByNumber" => {
                let b = if p[0] == "latest" || p[0] == "finalized" {
                    Some(top)
                } else {
                    st.blocks.get(qn(&p[0]) as usize)
                };
                let mut out = b.map_or(Value::Null, Self::header_json);
                if p[0] == "0x0" {
                    out["hash"] = json!(h(&self.cfg.execution_genesis));
                }
                Ok(out)
            }
            "eth_getBlockByHash" => {
                if p.as_array().map(|a| a.len()) != Some(2) || p[1] != json!(false) {
                    return Err(err(400, 0, "eth_getBlockByHash takes [hash, false]"));
                }
                let mut out = st
                    .blocks
                    .iter()
                    .find(|x| json!(h(&x.hash)) == p[0])
                    .map_or(Value::Null, Self::header_json);
                if let Some(raws) = self.holder_bodies.lock().unwrap().get(&arr(&unh(&p[0]))) {
                    out["transactions"] = raws.iter().map(|raw| h(&he(&[raw]))).collect();
                }
                Ok(out)
            }
            "eth_getRawTransactionByBlockHashAndIndex" => Ok(self
                .holder_bodies
                .lock()
                .unwrap()
                .get(&arr(&unh(&p[0])))
                .and_then(|raws| raws.get(qn(&p[1]) as usize))
                .map_or(Value::Null, |raw| json!(h(raw)))),
            "eth_getTransactionReceipt" => Ok(Self::find_tx(st, p[0].as_str().unwrap())
                .map_or(Value::Null, |(b, i)| Self::receipt_json(&st.blocks[b], i))),
            "eth_getBlockReceipts" => Ok(st
                .blocks
                .iter()
                .find(|x| json!(h(&x.hash)) == p[0])
                .map_or(Value::Null, |b| {
                    json!((0..b.receipts.len())
                        .map(|i| Self::receipt_json(b, i))
                        .collect::<Vec<_>>())
                })),
            "unicity_getSealCompanionV1" => {
                let i = st.blocks.iter().position(|x| json!(h(&x.hash)) == p[0]);
                match i {
                    None | Some(0) => Ok(json!({"status": "unknown"})),
                    Some(i) => {
                        let parent = &st.blocks[i - 1];
                        let uc = native_bridge_sdk_ext::nb2::trust::decode_uc(
                            parent.uc.as_ref().unwrap(),
                        )
                        .unwrap();
                        let holder = Self::holder_technical_record();
                        let proves_state = uc.technical_record_hash == Some(sha(&holder).to_vec());
                        let technical = if proves_state {
                            holder
                        } else {
                            b"technical record".to_vec()
                        };
                        let mut reply = json!({"status": "found", "companion": {"witnesses": [h(parent.uc.as_ref().unwrap()), h(&technical)]}});
                        if proves_state {
                            reply["companion"]["rootInput"] =
                                json!(h(&Self::holder_root_input(parent)));
                        }
                        Ok(reply)
                    }
                }
            }
            "eth_getProof" if p[0] == json!(h(&SEAL_REGISTRY)) => {
                let states = self.holder_segments.lock().unwrap();
                let Some(state) = states.get(&arr::<32>(&unh(&p[2]["blockHash"]))) else {
                    return Err(err(200, -32000, "missing trie node"));
                };
                let slots: Vec<[u8; 32]> = p[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|slot| {
                        let slot = &slot.as_str().unwrap()[2..];
                        u256(&BigUint::parse_bytes(slot.as_bytes(), 16).unwrap())
                    })
                    .collect();
                Ok(self.state_proof(state, &SEAL_REGISTRY, &slots).1)
            }
            "unicity_getBlockHistoryProofV1" => {
                if st.history_not_ready > 0 {
                    st.history_not_ready -= 1;
                    return Err(err(200, HISTORY_NOT_READY_CODE, "not ready yet"));
                }
                if st.missing_blocks {
                    return Err(err(200, -32603, "the node does not have every block"));
                }
                let number = qn(&p[0]);
                let Some((epoch, record)) = st.records.iter().find(|(_, r)| r.count > number)
                else {
                    return Err(err(200, -32603, "the block is not covered yet"));
                };
                let leaves: Vec<_> = st.blocks[..record.count as usize]
                    .iter()
                    .map(|b| b.hash)
                    .collect();
                let (root, siblings) = history_tree(&leaves, number as usize);
                Ok(json!({
                    "epoch": epoch, "count": record.count, "root": h(&root), "blockHash": h(&leaves[number as usize]),
                    "siblings": siblings.iter().map(|s| h(s)).collect::<Vec<_>>(),
                }))
            }
            "eth_getProof" if self.holder_proofs.load(Ordering::SeqCst) => {
                let slots: Vec<_> = p[1].as_array().unwrap().iter().map(qn).collect();
                let address = arr(&unh(&p[0]));
                let hash: [u8; 32] = arr(&unh(&p[2]["blockHash"]));
                let states = self.holder_segments.lock().unwrap();
                let Some(state) = states.get(&hash) else {
                    return Err(err(200, -32000, "missing trie node"));
                };
                // These are the only shapes a public gateway has to admit.
                let first = 16 + state.segment % 2 * self.cfg.k;
                let live: Vec<_> = (first..first + state.population).collect();
                let admitted = if address == self.cfg.vault {
                    slots == [0, 1, 2, 5] || (!slots.is_empty() && slots == live)
                } else {
                    slots.is_empty()
                };
                if !admitted || p[2]["requireCanonical"] != true {
                    return Err(err(400, 0, "unsupported state proof"));
                }
                Ok(self.holder_state(state, &address, &slots).1)
            }
            "eth_getLogs" => {
                let f = &p[0];
                if !f["address"].is_string()
                    || !f["fromBlock"].is_string()
                    || !f["toBlock"].is_string()
                {
                    return Err(err(400, 0, "one address and a numeric window"));
                }
                let lo = qn(&f["fromBlock"]);
                let hi = qn(&f["toBlock"]);
                if hi - lo + 1 > 10_000 {
                    return Err(err(400, 0, "window over 10000 blocks"));
                }
                let mut out = vec![];
                let topics = f["topics"].as_array().cloned().unwrap_or_default();
                for b in st
                    .blocks
                    .iter()
                    .skip(lo as usize)
                    .take((hi - lo + 1) as usize)
                {
                    for (i, r) in b.receipts.iter().enumerate() {
                        if r.status != 1 {
                            continue;
                        }
                        let rj = Self::receipt_json(b, i);
                        for l in rj["logs"].as_array().unwrap() {
                            if l["address"] != f["address"] {
                                continue;
                            }
                            let ok = topics.iter().enumerate().all(|(k, t)| {
                                t.is_null()
                                    || if let Some(a) = t.as_array() {
                                        a.contains(&l["topics"][k])
                                    } else {
                                        l["topics"][k] == *t
                                    }
                            });
                            if !ok {
                                continue;
                            }
                            if l["topics"][0] == json!(h(&topic::segment_sealed()))
                                && (st.faults.hide_all_seals
                                    || st
                                        .faults
                                        .hide_segments
                                        .contains(&to_u64(&be_int(&unh(&l["topics"][1]))).unwrap()))
                            {
                                continue;
                            }
                            out.push(l.clone());
                        }
                    }
                }
                Ok(json!(out))
            }
            "eth_call" | "eth_estimateGas" => {
                let t = &p[0];
                let to = unh(&t["to"]);
                let data = unh(&t["data"]);
                if method == "eth_call" && to == VAULT {
                    if data == selector::config() {
                        let g = &self.gamma;
                        let pad = vec![0u8; (32 - g.len() % 32) % 32];
                        return Ok(json!(h(&[
                            u256_64(32).as_slice(),
                            &u256_64(g.len() as u64),
                            g,
                            &pad
                        ]
                        .concat())));
                    }
                    if data == selector::state() {
                        let s = st.vault.state();
                        return Ok(json!(h(&[
                            u256_64(s.deposits).as_slice(),
                            &u256_64(s.segment),
                            &u256_64(s.population),
                            &u256(&s.outstanding),
                            &s.head,
                            &s.previous_head
                        ]
                        .concat())));
                    }
                }
                let value = t
                    .get("value")
                    .and_then(|v| v.as_str())
                    .map_or(BigUint::default(), |v| {
                        BigUint::parse_bytes(&v.as_bytes()[2..], 16).unwrap()
                    });
                let mut copy = st.vault.clone();
                match self.run(
                    &mut copy,
                    &st.faults,
                    &st.verifier_trust,
                    &to,
                    &value,
                    &data,
                ) {
                    Err(revert) => Err(RpcError {
                        status: 200,
                        code: 3,
                        message: format!("execution reverted: {}", h(&revert)),
                        data: Some(json!(h(&revert))),
                    }),
                    Ok(_) => Ok(if method == "eth_estimateGas" {
                        json!(q(120_000u64))
                    } else {
                        json!("0x")
                    }),
                }
            }
            "eth_getStorageAt" => Ok(json!(h(&u256_64(
                st.imported_tip_epoch
                    .unwrap_or(st.authority.trust.tip_epoch())
            )))),
            "eth_getCode" => Ok(json!(h(st
                .code
                .get(&arr::<20>(&unh(&p[0])))
                .map_or(&[][..], |c| c.as_slice())))),
            "eth_getBalance" => Ok(json!(q(st
                .balances
                .get(&arr::<20>(&unh(&p[0])))
                .cloned()
                .unwrap_or_default()))),
            "eth_getTransactionCount" => {
                let a: [u8; 20] = arr(&unh(&p[0]));
                let mut n = st.nonces.get(&a).copied().unwrap_or(0);
                if p[1] == "pending" {
                    n += st
                        .pool
                        .iter()
                        .filter(|raw| decode_signed_tx(raw).unwrap().from == a)
                        .count() as u64;
                }
                Ok(json!(q(n)))
            }
            "eth_sendRawTransaction" => {
                let raw = unh(&p[0]);
                if Self::find_tx(st, &h(&he(&[&raw]))).is_some() || st.pool.contains(&raw) {
                    return Err(err(200, -32000, "already known"));
                }
                let tx = decode_signed_tx(&raw).unwrap();
                st.pool.retain(|old| {
                    let old = decode_signed_tx(old).unwrap();
                    old.from != tx.from || old.request.nonce != tx.request.nonce
                });
                st.pool.push(raw.clone());
                if st.auto_mine {
                    self.flush_locked(st);
                }
                if st.faults.ambiguous_sends > 0 {
                    st.faults.ambiguous_sends -= 1;
                    return Err(err(503, 0, "broadcast may be partial"));
                }
                Ok(json!(h(&he(&[&raw]))))
            }
            _ => Err(err(200, -32601, &format!("fake chain: no method {method}"))),
        }
    }

    /// Import the next root epoch: its committee seals the coming blocks, and the registry records the history up to here.
    pub fn import_epoch(&self, next: Arc<Root>) {
        self.with(|st| {
            let epoch = next.trust.tip_epoch();
            let leaves: Vec<_> = st.blocks.iter().map(|b| b.hash).collect();
            st.records.insert(
                epoch,
                HistoryRecord {
                    root: history_tree(&leaves, 0).0,
                    count: leaves.len() as u64,
                    seal_epoch: epoch,
                },
            );
            st.code.entry(SEAL_REGISTRY).or_insert_with(registry_code);
            st.verifier_trust = next.trust.clone();
            for (&at, &record) in &st.records {
                let record = HistoryRecord {
                    seal_epoch: epoch,
                    ..record
                };
                st.verifier_trust
                    .record_block_history(&self.cfg, at, record);
            }
            st.authority = next;
            self.mine(st, vec![]);
            self.mine(st, vec![]);
        });
    }

    fn flush_locked(&self, st: &mut ChainState) {
        let raws = std::mem::take(&mut st.pool);
        self.mine(st, raws);
        self.mine(st, vec![]);
    }

    /// Mine the pool, then one empty block so the transactions' block is certified.
    pub fn flush(&self) {
        let mut st = self.st.lock().unwrap();
        self.flush_locked(&mut st);
    }

    pub fn mine_empty(&self) {
        let mut st = self.st.lock().unwrap();
        self.mine(&mut st, vec![]);
    }

    pub fn drop_pool(&self) {
        self.st.lock().unwrap().pool.clear();
    }

    /// The real chain, without the hooks.
    pub fn real(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
        let mut st = self.st.lock().unwrap();
        st.calls.push(method.into());
        self.dispatch(&mut st, method, &params)
    }
}

impl JsonRpc for FakeChain {
    fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
        if let Some(pre) = self.pre.lock().unwrap().as_ref() {
            if let Some(r) = pre(method, &params) {
                return r;
            }
        }
        let r = self.real(method, params.clone())?;
        Ok(match self.post.lock().unwrap().as_ref() {
            Some(post) => post(method, &params, r),
            None => r,
        })
    }
}

// ---- a whole simulated deployment --------------------------------------------------------------------

/// bft-core's registry runtime. The simulator only needs its hash: it answers the registry's state itself.
pub fn registry_code() -> Vec<u8> {
    from_hex(include_str!("../../../../tests/fixtures/seal-registry.runtime.hex").trim()).unwrap()
}

pub struct World {
    pub root: Arc<Root>,
    pub cfg: Config,
    pub chain: Arc<FakeChain>,
    pub agg: Arc<FakeAggregator>,
    pub pins: DeploymentPins,
}

pub fn pins_of(chain: &FakeChain) -> DeploymentPins {
    DeploymentPins {
        erc20: None,
        gamma: chain.gamma.clone(),
        build: Build::Test,
        vault_runtime_code_hash: he(&[&chain.vault_code]),
        seal_spacing_blocks: Some(0),
        max_encoded_tx_bytes: 524_288,
        user_gas_limit: 60_000_000,
        gas_reserve: 500_000,
        return_reserve_segments: 64,
        deployment_block: 1,
        state_read_only: false,
        max_jump: None,
        native_gas_schedule: None,
    }
}

pub fn setup() -> World {
    let root = Arc::new(make_root(4));
    let cfg = make_config(&root, 4, 2);
    let chain = FakeChain::create(root.clone(), cfg.clone());
    let agg = Arc::new(FakeAggregator::new(root.clone()));
    let pins = pins_of(&chain);
    World {
        root,
        cfg,
        chain,
        agg,
        pins,
    }
}

/// The bound without its build check (`world.ts` WORLD_GAS).
pub struct WorldGas;

impl GasModel for WorldGas {
    fn name(&self) -> &str {
        MeasuredGasModel.name()
    }
    fn redeem_gas_limit(&self, s: &RedeemShape<'_>) -> Option<u64> {
        MeasuredGasModel.redeem_gas_limit(s)
    }
    fn deposit_gas_limit(&self) -> u64 {
        MeasuredGasModel.deposit_gas_limit()
    }
}

impl World {
    pub fn options(&self, seed: &str, store: Arc<dyn JournalStore>) -> BridgeOptions {
        let mut o = BridgeOptions::new(
            self.pins.clone(),
            self.chain.with(|st| st.authority.trust.clone()),
            self.chain.clone(),
            self.agg.clone(),
            store,
            &derive_bridge_key(&key(seed))[..],
        );
        o.unsafe_test_trust = true;
        o.backup = Some(Box::new(|_| Ok(())));
        o.receipt_timeout_ms = Some(0);
        o.poll_ms = Some(0);
        o.sleep = Some(Box::new(|_| {}));
        // the world's verifier is a stand-in, not the calibrated build: its tests supply the bound as a wallet supplies its own model
        o.gas = Some(Box::new(WorldGas));
        o
    }

    /// The root chain moves one epoch on: a new committee, known to the aggregator and imported by the EVM. The wallet still needs the
    /// returned history.
    pub fn next_epoch(&self) -> TrustInput {
        let held = self.chain.with(|st| st.authority.clone());
        let next = Arc::new(next_root(&held));
        *self.agg.root.lock().unwrap() = next.clone();
        self.chain.import_epoch(next.clone());
        next.trust.clone()
    }

    pub fn store() -> Arc<MemoryJournalStore> {
        Arc::new(MemoryJournalStore::new())
    }

    pub fn evm_account(&self, seed: &str) -> LocalKeySigner {
        let s = LocalKeySigner::new(&key(&format!("evm {seed}")));
        self.chain.fund(&s.address(), BigUint::from(10u8).pow(24));
        s
    }

    // ---- snapshot: the chain, the aggregator and a journal, as JSON shared with the TypeScript world ----

    pub fn snapshot(&self, journal: &MemoryJournalStore) -> Value {
        let st = self.chain.st.lock().unwrap();
        let blocks: Vec<Value> = st
            .blocks
            .iter()
            .map(|b| {
                json!({
                    "header": FakeChain::header_json(b),
                    "uc": b.uc.as_ref().map(|u| h(u)),
                    "receipts": b.receipts.iter().map(|r| json!({
                        "status": r.status.to_string(), "tx": h(&r.tx), "from": h(&r.from), "revert": r.revert.as_ref().map(|x| h(x)), "gas": r.gas.to_string(),
                        "logs": r.logs.iter().map(|l| json!({"address": h(&l.address), "topics": l.topics.iter().map(|t| h(t)).collect::<Vec<_>>(), "data": h(&l.data)})).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let map = |m: &HashMap<[u8; 20], String>| -> Value {
            Value::Object(
                m.iter()
                    .map(|(k, v)| (h(k), json!(v)))
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .collect(),
            )
        };
        let v = &st.vault;
        let (_, ids) = v.buffers();
        let agg = self.agg.st.lock().unwrap();
        json!({
            "format": SNAPSHOT_FORMAT, "version": 1, "signers": self.root.signers.len(), "bundle": h(&self.root.bundle), "pin": h(&self.root.pin),
            "round": ROUND.load(Ordering::SeqCst).to_string(), "gamma": h(&self.chain.gamma), "blocks": blocks,
            "balances": map(&st.balances.iter().map(|(k, v)| (*k, v.to_string())).collect()),
            "nonces": map(&st.nonces.iter().map(|(k, v)| (*k, v.to_string())).collect()),
            "code": map(&st.code.iter().map(|(k, v)| (*k, h(v))).collect()),
            "vault": {
                "deposits": v.n().to_string(), "segment": v.c().to_string(), "population": v.m().to_string(), "outstanding": v.q().to_string(),
                "head": h(&v.head), "prev": h(&v.prev),
                "tagWords": v.tag_words().iter().map(|ws| ws.iter().map(|w| h(&u256(w))).collect::<Vec<_>>()).collect::<Vec<_>>(),
                "ids": ids.iter().map(|b| b.iter().map(|x| h(x)).collect::<Vec<_>>()).collect::<Vec<_>>(),
            },
            "aggregator": {"time": agg.time.to_string(), "certified": agg.certified.iter().map(|(k, v)| (h(k), json!(h(v)))).collect::<Map<_, _>>()},
            "pool": st.pool.iter().map(|r| h(r)).collect::<Vec<_>>(),
            "journal": journal.dump(),
        })
    }

    /// A world and its journal from a snapshot (either plug-in's).
    pub fn restore(s: &Value) -> (World, Arc<MemoryJournalStore>) {
        assert_eq!(s["format"], SNAPSHOT_FORMAT);
        assert_eq!(s["version"], 1);
        let root = Arc::new(root_of(
            &unh(&s["bundle"]),
            arr(&unh(&s["pin"])),
            s["signers"].as_u64().unwrap() as usize,
        ));
        let round: u64 = s["round"].as_str().unwrap().parse().unwrap();
        ROUND.fetch_max(round, Ordering::SeqCst);
        let gamma = unh(&s["gamma"]);
        let cfg =
            native_bridge_sdk_ext::nb2::config::decode_config(&gamma, &test_params()).unwrap();
        let chain = FakeChain::create(root.clone(), cfg.clone());
        {
            let mut st = chain.st.lock().unwrap();
            st.blocks = s["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| {
                    let header =
                        native_bridge_sdk_ext::nb2::rpc::header_of_json(&b["header"]).unwrap();
                    let hash = he(&[&encode_header(&header)]);
                    assert_eq!(json!(h(&hash)), b["header"]["hash"]);
                    Block {
                        header,
                        hash,
                        uc: b["uc"].as_str().map(|_| unh(&b["uc"])),
                        receipts: b["receipts"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|r| Rcpt {
                                status: r["status"].as_str().unwrap().parse().unwrap(),
                                tx: arr(&unh(&r["tx"])),
                                from: arr(&unh(&r["from"])),
                                revert: r["revert"].as_str().map(|_| unh(&r["revert"])),
                                gas: r["gas"].as_str().unwrap().parse().unwrap(),
                                logs: r["logs"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .map(|l| Log {
                                        address: unh(&l["address"]),
                                        topics: l["topics"]
                                            .as_array()
                                            .unwrap()
                                            .iter()
                                            .map(unh)
                                            .collect(),
                                        data: unh(&l["data"]),
                                    })
                                    .collect(),
                            })
                            .collect(),
                    }
                })
                .collect();
            st.balances = s["balances"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| {
                    (
                        arr(&from_hex(&k[2..]).unwrap()),
                        v.as_str().unwrap().parse().unwrap(),
                    )
                })
                .collect();
            st.nonces = s["nonces"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| {
                    (
                        arr(&from_hex(&k[2..]).unwrap()),
                        v.as_str().unwrap().parse().unwrap(),
                    )
                })
                .collect();
            st.pool = s["pool"]
                .as_array()
                .map_or(vec![], |p| p.iter().map(unh).collect());
            st.code = s["code"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (arr(&from_hex(&k[2..]).unwrap()), unh(v)))
                .collect();
            let v = &s["vault"];
            let k = cfg.k as usize;
            let lb = 63 - cfg.b.leading_zeros() as usize;
            let per = 256 / lb;
            let words = v["tagWords"].as_array().unwrap();
            assert_eq!(words[0].as_array().unwrap().len(), tag_words(cfg.k, cfg.b));
            let tags: Vec<Vec<u8>> = words
                .iter()
                .map(|ws| {
                    let ws: Vec<BigUint> = ws
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|w| be_int(&unh(w)))
                        .collect();
                    (0..k)
                        .map(|i| {
                            to_u64(
                                &((&ws[i / per] >> (lb * (i % per)))
                                    & BigUint::from((1u64 << lb) - 1)),
                            )
                            .unwrap() as u8
                        })
                        .collect()
                })
                .collect();
            let ids: Vec<Vec<[u8; 32]>> = v["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| b.as_array().unwrap().iter().map(|x| arr(&unh(x))).collect())
                .collect();
            let num = |f: &str| -> u64 { v[f].as_str().unwrap().parse().unwrap() };
            st.vault.load(
                num("deposits"),
                num("segment"),
                num("population"),
                v["outstanding"].as_str().unwrap().parse().unwrap(),
                arr(&unh(&v["head"])),
                arr(&unh(&v["prev"])),
                [tags[0].clone(), tags[1].clone()],
                [ids[0].clone(), ids[1].clone()],
            );
        }
        let agg = Arc::new(FakeAggregator::new(root.clone()));
        {
            let mut a = agg.st.lock().unwrap();
            a.time = s["aggregator"]["time"].as_str().unwrap().parse().unwrap();
            a.certified = s["aggregator"]["certified"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (arr(&from_hex(&k[2..]).unwrap()), unh(v)))
                .collect();
        }
        let journal = Arc::new(MemoryJournalStore::from_map(
            s["journal"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                .collect(),
        ));
        let pins = pins_of(&chain);
        (
            World {
                root,
                cfg,
                chain,
                agg,
                pins,
            },
            journal,
        )
    }
}

/// A recipient address from a seed (the TypeScript `HE(key(s)).slice(12)`).
pub fn recipient(seed: &str) -> [u8; 20] {
    addr_of(seed)
}
