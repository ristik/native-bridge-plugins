//! Wallet evidence from the ordinary execution RPC behind the deployment's public gateway (section 12.7, NB2-06 #1102;
//! `rpc.ts`): one URL, JSON-RPC 2.0 POST, one request per call. The paired RPC selects the canonical child for Mint and receive.
//! Receipt, quorum and lineage checks independently authenticate the evidence.
//!
//! Gateway rules honoured here: `eth_getLogs` names one address and an explicit window of at most 10,000 blocks (a result-count
//! error or the 8 MiB answer cap, HTTP 413, halves the window); reads retry 429 and a busy 503. On
//! `eth_sendRawTransaction`, a saved transaction can retry a pre-relay 429 after waiting and checking its receipt. A 503 is ambiguous
//! (the transaction may still land, #1121), so the caller polls for the receipt of the locally computed hash.
//!
//! This crate has no network capability: the wallet supplies the HTTP transport ([`HttpPost`]) or a whole [`JsonRpc`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{json, Value};

use super::abi::{
    decode_bytes_return, decode_state_return, selector, DecodedError, ErrArg, RawLog, VaultState,
};
use super::block_history::{
    encode_history_witness, history_record_slots, imported_tip_slot, HistoryRecord, HistoryWitness,
    HISTORY_DEPTH, SEAL_REGISTRY, SEAL_REGISTRY_CODE_HASH,
};
use super::config::Config;
use super::crypto::he;
use super::deposit::{encode_deposit_proof, topic, verify_block_in_history, DepositProof};
use super::errors::{fail_d, refuse, Error, Result, Rule, WalletError, WalletReason};
use super::header::{bind_header, decode_header, encode_header, historical_header, Header};
use super::mpt::{build_trie, mpt_lookup};
use super::rlp::{rlp_bytes, rlp_decode, rlp_index_key, rlp_list, rlp_u64, rlp_uint, rlp_uint_enc};
use super::rules::check_companion;
use super::trust::{seal_expired, verify_evm_uc, TrustInput};
use super::util::{from_hex, hex0x, to_hex, to_u64};

/// A header and hash authenticated by the execution certificate, from the wallet's trust pin.
#[derive(Debug, Clone)]
pub struct CertifiedBlock {
    pub header: Header,
    pub hash: [u8; 32],
    /// The epoch of the seal that certifies it.
    pub seal_epoch: u64,
}

/// Vault storage proven at one certified block.
#[derive(Debug, Clone)]
pub struct CertifiedVault {
    pub segment: u64,
    pub population: u64,
    pub head: [u8; 32],
    pub last_seal: Option<u64>,
}

/// An account proven at one certified block. One that does not exist has no code hash.
pub struct CertifiedAccount {
    pub nonce: u64,
    pub balance: BigUint,
    pub code_hash: Option<Vec<u8>>,
}

struct AccountProof {
    nonce: u64,
    balance: BigUint,
    code_hash: Option<Vec<u8>>,
    words: Vec<BigUint>,
}

pub const LOG_BLOCK_RANGE: u64 = 10_000;

/// The node's answer to a block history query while it still computes what it needs after a start: ask again.
pub const HISTORY_NOT_READY_CODE: i64 = -32002;

/// Gives the block history witness of a block.
type WitnessOf<'a> = dyn FnMut(u64, &[u8; 32]) -> Result<Vec<u8>> + 'a;

/// A JSON-RPC error object (`code != 0`), a gateway refusal (an HTTP status and its error text, `code == 0`), or a transport
/// failure (`status == 0`, `code == 0`).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub status: u16,
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl core::fmt::Display for RpcError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.code != 0 {
            write!(f, "rpc error {}: {}", self.code, self.message)
        } else {
            write!(f, "gateway HTTP {}: {}", self.status, self.message)
        }
    }
}

impl From<RpcError> for Error {
    fn from(e: RpcError) -> Self {
        Error::Other(e.to_string())
    }
}

/// A JSON-RPC transport: one method call.
pub trait JsonRpc: Send + Sync {
    fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError>;

    /// Also return the gateway's Retry-After delay in milliseconds, when the transport supplies it.
    fn call_with_retry_after(
        &self,
        method: &str,
        params: Value,
    ) -> core::result::Result<Value, (RpcError, Option<u64>)> {
        self.call(method, params).map_err(|error| (error, None))
    }
}

/// An HTTP POST of a JSON body: the response status and text, or a transport failure.
pub trait HttpPost: Send + Sync {
    fn post(
        &self,
        url: &str,
        body: &str,
        timeout_ms: u64,
    ) -> core::result::Result<(u16, String), String>;

    /// Like `post`, with the Retry-After header converted from seconds or an HTTP date to milliseconds.
    fn post_with_retry_after(
        &self,
        url: &str,
        body: &str,
        timeout_ms: u64,
    ) -> core::result::Result<(u16, String, Option<u64>), String> {
        self.post(url, body, timeout_ms)
            .map(|(status, text)| (status, text, None))
    }
}

/// The gateway client over a wallet-supplied HTTP transport.
pub struct HttpJsonRpc<P: HttpPost> {
    url: String,
    http: P,
    id: AtomicU64,
    /// Retries of a 429 or busy 503 (not of a send); default 10.
    pub retries: u32,
    pub timeout_ms: u64,
    pub sleep: Box<dyn Fn(u64) + Send + Sync>,
}

impl<P: HttpPost> HttpJsonRpc<P> {
    pub fn new(url: &str, http: P) -> Self {
        HttpJsonRpc {
            url: url.into(),
            http,
            id: AtomicU64::new(0),
            retries: 10,
            timeout_ms: 45_000,
            sleep: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
        }
    }

    fn once(
        &self,
        method: &str,
        params: &Value,
    ) -> core::result::Result<Value, (RpcError, Option<u64>)> {
        let id = self.id.fetch_add(1, Ordering::Relaxed) + 1;
        let body =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        let (status, text, retry_after) = self
            .http
            .post_with_retry_after(&self.url, &body, self.timeout_ms)
            .map_err(|e| {
                (
                    RpcError {
                        status: 0,
                        code: 0,
                        message: e,
                        data: None,
                    },
                    None,
                )
            })?;
        if status != 200 {
            let mut msg: String = text.chars().take(200).collect();
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                    msg = e.into();
                }
            }
            return Err((
                RpcError {
                    status,
                    code: 0,
                    message: msg,
                    data: None,
                },
                retry_after,
            ));
        }
        let env: Value = serde_json::from_str(&text).map_err(|e| {
            (
                RpcError {
                    status: 200,
                    code: 0,
                    message: format!("not JSON: {e}"),
                    data: None,
                },
                None,
            )
        })?;
        if let Some(e) = env.get("error").filter(|e| !e.is_null()) {
            return Err((
                RpcError {
                    status: 200,
                    code: e.get("code").and_then(|c| c.as_i64()).unwrap_or(-1),
                    message: e
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("")
                        .into(),
                    data: e.get("data").cloned(),
                },
                None,
            ));
        }
        if method == "eth_getTransactionReceipt" && env.get("result").is_none() {
            return Err((
                RpcError {
                    status: 200,
                    code: 0,
                    message: "missing JSON-RPC result for receipt lookup".into(),
                    data: None,
                },
                None,
            ));
        }
        Ok(env.get("result").cloned().unwrap_or(Value::Null))
    }
}

impl<P: HttpPost> JsonRpc for HttpJsonRpc<P> {
    fn call(&self, method: &str, params: Value) -> core::result::Result<Value, RpcError> {
        self.call_with_retry_after(method, params)
            .map_err(|(error, _)| error)
    }

    fn call_with_retry_after(
        &self,
        method: &str,
        params: Value,
    ) -> core::result::Result<Value, (RpcError, Option<u64>)> {
        let mut attempt = 0u32;
        loop {
            match self.once(method, &params) {
                Ok(v) => return Ok(v),
                Err((e, retry_after)) => {
                    let retryable =
                        matches!(e.status, 429 | 503) && method != "eth_sendRawTransaction";
                    if !retryable || attempt >= self.retries {
                        return Err((e, retry_after));
                    }
                    (self.sleep)((attempt as u64 + 1) * 500);
                    attempt += 1;
                }
            }
        }
    }
}

// ---- typed reads --------------------------------------------------------------------------------

pub fn qty(v: u64) -> String {
    format!("0x{v:x}")
}

pub fn bytes_of(s: &Value, what: &str) -> Result<Vec<u8>> {
    match s
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(from_hex)
    {
        Some(b) => Ok(b),
        None => refuse(WalletReason::ProviderFault, format!("{what} is not hex")),
    }
}

pub fn qty_of(s: &Value, what: &str) -> Result<BigUint> {
    let ok = s
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()));
    match ok.and_then(|h| BigUint::parse_bytes(h.as_bytes(), 16)) {
        Some(v) => Ok(v),
        None => refuse(
            WalletReason::ProviderFault,
            format!("{what} is not a quantity"),
        ),
    }
}

pub fn qty64(s: &Value, what: &str) -> Result<u64> {
    match to_u64(&qty_of(s, what)?) {
        Some(v) => Ok(v),
        None => refuse(
            WalletReason::ProviderFault,
            format!("{what} exceeds 64 bits"),
        ),
    }
}

fn fixed_of(s: &Value, n: usize, what: &str) -> Result<Vec<u8>> {
    let b = bytes_of(s, what)?;
    if b.len() != n {
        return refuse(
            WalletReason::ProviderFault,
            format!("{what} is not {n} bytes"),
        );
    }
    Ok(b)
}

/// The header fields of an `eth_getBlockBy*` answer, as the 20-field Cancun header.
pub fn header_of_json(j: &Value) -> Result<Header> {
    Ok(Header {
        parent_hash: fixed_of(&j["parentHash"], 32, "parentHash")?,
        ommers_hash: fixed_of(&j["sha3Uncles"], 32, "sha3Uncles")?,
        beneficiary: fixed_of(&j["miner"], 20, "miner")?,
        state_root: fixed_of(&j["stateRoot"], 32, "stateRoot")?,
        transactions_root: fixed_of(&j["transactionsRoot"], 32, "transactionsRoot")?,
        receipts_root: fixed_of(&j["receiptsRoot"], 32, "receiptsRoot")?,
        logs_bloom: fixed_of(&j["logsBloom"], 256, "logsBloom")?,
        difficulty: qty_of(&j["difficulty"], "difficulty")?,
        number: qty_of(&j["number"], "number")?,
        gas_limit: qty64(&j["gasLimit"], "gasLimit")?,
        gas_used: qty64(&j["gasUsed"], "gasUsed")?,
        timestamp: qty64(&j["timestamp"], "timestamp")?,
        extra_data: bytes_of(&j["extraData"], "extraData")?,
        mix_hash: fixed_of(&j["mixHash"], 32, "mixHash")?,
        nonce: fixed_of(&j["nonce"], 8, "nonce")?,
        base_fee_per_gas: qty_of(&j["baseFeePerGas"], "baseFeePerGas")?,
        withdrawals_root: fixed_of(&j["withdrawalsRoot"], 32, "withdrawalsRoot")?,
        blob_gas_used: qty64(&j["blobGasUsed"], "blobGasUsed")?,
        excess_blob_gas: qty64(&j["excessBlobGas"], "excessBlobGas")?,
        parent_beacon_block_root: fixed_of(
            &j["parentBeaconBlockRoot"],
            32,
            "parentBeaconBlockRoot",
        )?,
    })
}

/// A log of a receipt answer.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptLogJson {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    #[serde(default)]
    pub log_index: Option<String>,
}

/// An `eth_getTransactionReceipt` answer.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptJson {
    #[serde(default, rename = "type")]
    pub ty: Option<String>,
    pub status: String,
    pub cumulative_gas_used: String,
    pub logs_bloom: String,
    pub logs: Vec<ReceiptLogJson>,
    pub block_hash: String,
    pub block_number: String,
    pub transaction_index: String,
    pub transaction_hash: String,
}

impl ReceiptJson {
    pub fn parse(v: Value) -> Result<Self> {
        serde_json::from_value(v).map_err(|e| {
            super::errors::wallet_err(WalletReason::ProviderFault, format!("not a receipt: {e}"))
        })
    }

    /// status == 1.
    pub fn success(&self) -> bool {
        qty_of(&json!(self.status), "status").is_ok_and(|s| s == BigUint::from(1u8))
    }
}

/// The consensus encoding of a receipt: a legacy RLP list, or type || RLP(...) for types 1..3.
pub fn encode_receipt_json(r: &ReceiptJson) -> Result<Vec<u8>> {
    let mut logs = Vec::new();
    for l in &r.logs {
        let mut topics = Vec::new();
        for t in &l.topics {
            topics.push(rlp_bytes(&fixed_of(&json!(t), 32, "topic")?));
        }
        logs.push(rlp_list(&[
            rlp_bytes(&fixed_of(&json!(l.address), 20, "log address")?),
            rlp_list(&topics),
            rlp_bytes(&bytes_of(&json!(l.data), "log data")?),
        ]));
    }
    let body = rlp_list(&[
        rlp_uint_enc(&qty_of(&json!(r.status), "status")?),
        rlp_uint_enc(&qty_of(&json!(r.cumulative_gas_used), "cumulativeGasUsed")?),
        rlp_bytes(&fixed_of(&json!(r.logs_bloom), 256, "logsBloom")?),
        rlp_list(&logs),
    ]);
    let ty = match &r.ty {
        None => 0u64,
        Some(t) => qty64(&json!(t), "type")?,
    };
    Ok(if ty == 0 {
        body
    } else {
        super::util::cat(&[&[ty as u8], &body])
    })
}

pub fn raw_log_of(l: &Value) -> Result<RawLog> {
    let topics = match l["topics"].as_array() {
        Some(t) => t
            .iter()
            .map(|t| fixed_of(t, 32, "topic"))
            .collect::<Result<Vec<_>>>()?,
        None => return refuse(WalletReason::ProviderFault, "log topics"),
    };
    Ok(RawLog {
        address: fixed_of(&l["address"], 20, "address")?,
        topics,
        data: bytes_of(&l["data"], "data")?,
        block_number: qty64(&l["blockNumber"], "blockNumber")?,
        block_hash: fixed_of(&l["blockHash"], 32, "blockHash")?,
        transaction_hash: fixed_of(&l["transactionHash"], 32, "transactionHash")?,
        log_index: qty64(&l["logIndex"], "logIndex")?,
        removed: l["removed"] == json!(true),
    })
}

/// A built receipt proof and the facts it was built from.
#[derive(Debug, Clone)]
pub struct ReceiptProof {
    pub proof: DepositProof,
    pub encoded: Vec<u8>,
    pub block_number: u64,
    pub block_hash: Vec<u8>,
    pub log: RawLog,
    pub receipt_log_index: usize,
}

/// The outcome of `eth_estimateGas`: the gas, or the revert (its data when the RPC carried it) and message.
#[derive(Debug, Clone, PartialEq)]
pub enum Estimate {
    Gas(u64),
    Revert {
        data: Option<Vec<u8>>,
        message: String,
    },
}

/// An `eth_sendRawTransaction` failure.
#[derive(Debug, Clone, PartialEq)]
pub enum SendError {
    /// HTTP 503 ("broadcast may be partial"): the transaction may still be included; poll its receipt before any resubmission.
    Ambiguous {
        tx_hash: [u8; 32],
        detail: String,
    },
    Failed(Error),
}

/// The typed RPC reads the wallet uses.
pub struct EvmReader<R: JsonRpc + ?Sized> {
    pub rpc: std::sync::Arc<R>,
}

fn call<R: JsonRpc + ?Sized>(rpc: &R, method: &str, params: Value) -> Result<Value> {
    rpc.call(method, params).map_err(Error::from)
}

enum MintWitness<'a> {
    Fetch,
    Embedded(&'a [u8]),
}

/// The fresh B1 RootInputV2 limit (ureth execution/src/wire.rs).
const MAX_ROOT_INPUT_BYTES: usize = 32 * 1024;

fn check_mint_witness(child: &Header, root_input: &Value, witness: &[u8]) -> Result<()> {
    use super::cbor::{array, is_bytes, is_uint, scan_native};
    if root_input.is_null() || root_input == "0x" {
        return refuse(
            WalletReason::CompanionUnknown,
            "the canonical child has no committed root input available",
        );
    }
    if !root_input
        .as_str()
        .is_some_and(|s| s.len() <= 2 + MAX_ROOT_INPUT_BYTES * 2)
    {
        return refuse(
            WalletReason::CompanionProvider,
            "invalid child root input size",
        );
    }
    let raw = bytes_of(root_input, "child root input")?;
    if super::crypto::hu(&[&raw]).as_slice() != child.extra_data {
        return refuse(
            WalletReason::CompanionProvider,
            "root input does not open the child header commitment",
        );
    }
    let item = scan_native(&raw)?;
    let fields = array(&item, 13)?;
    let origin = array(&fields[8], 8)?;
    let uc = super::trust::decode_uc(witness)?;
    let seal = &uc.unicity_seal;
    let position = [
        u64::from(seal.network_id.id()),
        seal.root_chain_round_number,
        seal.epoch,
        seal.timestamp,
    ];
    let hashes = [
        (4, Some(seal.hash.as_slice())),
        (6, uc.technical_record_hash.as_deref()),
        (7, Some(uc.shard_configuration_hash.as_slice())),
    ];
    if !is_uint(&fields[0])
        || fields[0].arg != 2
        || !is_bytes(&fields[7])
        || fields[7].data != child.parent_hash
        || origin
            .iter()
            .zip(position)
            .any(|(field, value)| !is_uint(field) || field.arg != value)
        || hashes
            .into_iter()
            .any(|(i, hash)| !is_bytes(&origin[i]) || Some(origin[i].data) != hash)
    {
        return refuse(
            WalletReason::CompanionProvider,
            "certificate is not the origin committed by the canonical child",
        );
    }
    Ok(())
}

impl<R: JsonRpc + ?Sized> EvmReader<R> {
    pub fn new(rpc: std::sync::Arc<R>) -> Self {
        EvmReader { rpc }
    }

    pub fn block_number(&self) -> Result<u64> {
        qty64(
            &call(&*self.rpc, "eth_blockNumber", json!([]))?,
            "eth_blockNumber",
        )
    }

    pub fn chain_id(&self) -> Result<u64> {
        qty64(&call(&*self.rpc, "eth_chainId", json!([]))?, "eth_chainId")
    }

    pub fn receipt(&self, tx_hash: &[u8]) -> Result<Option<ReceiptJson>> {
        let v = self.receipt_reply(tx_hash)?;
        if v.is_null() {
            return Ok(None);
        }
        Ok(Some(ReceiptJson::parse(v)?))
    }

    fn receipt_reply(&self, tx_hash: &[u8]) -> core::result::Result<Value, RpcError> {
        self.rpc
            .call("eth_getTransactionReceipt", json!([hex0x(tx_hash)]))
    }

    /// The header of a block by hash, as its exact RLP, which must hash to the requested hash.
    pub fn header_by_hash(&self, hash: &[u8]) -> Result<(Header, Vec<u8>)> {
        let j = call(
            &*self.rpc,
            "eth_getBlockByHash",
            json!([hex0x(hash), false]),
        )?;
        if j.is_null() {
            return fail_d(
                Rule::EvidencePruned,
                format!("block 0x{} is not held by this node", to_hex(hash)),
            );
        }
        let header = header_of_json(&j)?;
        let raw = encode_header(&header);
        if he(&[&raw]) != hash {
            return refuse(
                WalletReason::ProviderFault,
                format!(
                    "the header served for 0x{} does not re-encode to its hash",
                    to_hex(hash)
                ),
            );
        }
        Ok((header, raw))
    }

    /// The header of a block by number and its hash (the hash of its exact re-encoding); None when the node does not hold it.
    pub fn header_by_number(&self, n: u64) -> Result<Option<(Header, [u8; 32])>> {
        let j = call(&*self.rpc, "eth_getBlockByNumber", json!([qty(n), false]))?;
        if j.is_null() {
            return Ok(None);
        }
        let header = header_of_json(&j)?;
        let hash = he(&[&encode_header(&header)]);
        Ok(Some((header, hash)))
    }

    pub fn is_finalized_block(&self, number: u64, hash: &[u8; 32]) -> Result<bool> {
        let block = call(
            &*self.rpc,
            "eth_getBlockByNumber",
            json!(["finalized", false]),
        )?;
        if block.is_null() || qty64(&block["number"], "finalized block number")? < number {
            return Ok(false);
        }
        Ok(self
            .header_by_number(number)?
            .is_some_and(|(header, canonical)| header.number_u64() == number && canonical == *hash))
    }

    pub(super) fn certified_execution_at(
        &self,
        cfg: &Config,
        trust: &TrustInput,
        height: u64,
    ) -> Result<CertifiedBlock> {
        let (header, hash) = self
            .header_by_number(height)?
            .filter(|(h, _)| h.number_u64() == height)
            .ok_or_else(|| {
                super::errors::wallet_err(
                    WalletReason::ProviderFault,
                    "invalid certified execution header",
                )
            })?;
        let certificate = self.certificate_of_mode(&header, &hash, true, None)?;
        let uc = verify_evm_uc(trust, &certificate, cfg)?;
        bind_header(
            &encode_header(&header),
            uc.input_record.block_hash.as_deref(),
            uc.input_record.hash.as_deref(),
        )?;
        Ok(CertifiedBlock {
            header,
            hash,
            seal_epoch: uc.unicity_seal.epoch,
        })
    }

    /// The newest block whose certificate this reader serves.
    pub fn certified_execution_head(
        &self,
        cfg: &Config,
        trust: &TrustInput,
    ) -> Result<CertifiedBlock> {
        let height = self.block_number()?.checked_sub(1).ok_or_else(|| {
            super::errors::wallet_err(
                WalletReason::EvidenceMissing,
                "no certified execution block",
            )
        })?;
        self.certified_execution_at(cfg, trust, height)
    }

    /// The path of a canonical block in the registry's block history, under the earliest record that covers it. The node needs every
    /// block back to the genesis: one that started from a checkpoint can never answer (`EvidencePruned`), one that has just started
    /// can't yet (`HistoryPending`). The caller checks the path against a proven record.
    pub fn block_history_path(&self, number: u64) -> Result<HistoryWitness> {
        let answer = match self
            .rpc
            .call("unicity_getBlockHistoryProofV1", json!([qty(number)]))
        {
            Ok(answer) => answer,
            Err(e) if e.code == 0 => return Err(e.into()),
            Err(e) if e.code == HISTORY_NOT_READY_CODE => {
                return refuse(
                    WalletReason::HistoryPending,
                    "the node is still computing its block history. Ask again shortly",
                )
            }
            Err(e) => return fail_d(
                Rule::EvidencePruned,
                format!("this node can't prove the place of block {number} in the block history ({}). Use a node or archive with every block since the genesis", e.message),
            ),
        };
        let epoch = answer["epoch"].as_u64().filter(|&epoch| epoch != 0);
        let siblings = answer["siblings"]
            .as_array()
            .filter(|siblings| siblings.len() == HISTORY_DEPTH);
        let (Some(epoch), Some(siblings)) = (epoch, siblings) else {
            return refuse(WalletReason::ProviderFault, "invalid block history answer");
        };
        Ok(HistoryWitness {
            epoch,
            siblings: siblings
                .iter()
                .map(|s| Ok(super::util::arr(&fixed_of(s, 32, "block history sibling")?)))
                .collect::<Result<_>>()?,
        })
    }

    /// Prove the registry's record of an epoch under a certificate that counts, and keep it on `trust`.
    pub fn prove_history_record(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        epoch: u64,
    ) -> Result<()> {
        if trust.block_history(cfg, epoch).is_some() {
            return Ok(());
        }
        let head = self.certified_execution_head(cfg, trust)?;
        let record = self.history_record_at(&head, epoch, &SEAL_REGISTRY_CODE_HASH)?;
        trust.record_block_history(cfg, epoch, record);
        Ok(())
    }

    /// The registry's record of an epoch in the state of a certified block.
    pub fn history_record_at(
        &self,
        head: &CertifiedBlock,
        epoch: u64,
        registry_code: &[u8; 32],
    ) -> Result<HistoryRecord> {
        let proof = self.proof_at_keys(head, &SEAL_REGISTRY, &history_record_slots(epoch), None)?;
        if proof.code_hash.as_ref().map(|hash| &hash[..]) != Some(&registry_code[..]) {
            return refuse(
                WalletReason::BadDeployment,
                "the seal registry has other code than the pinned one",
            );
        }
        let Some(count) = to_u64(&proof.words[1]).filter(|&count| count < 1 << HISTORY_DEPTH)
        else {
            return refuse(
                WalletReason::ProviderFault,
                "the block history record is invalid",
            );
        };
        if count == 0 {
            return refuse(
                WalletReason::ImportLag,
                format!("the chain has no block history record of epoch {epoch} yet"),
            );
        }
        Ok(HistoryRecord {
            root: super::util::u256(&proof.words[0]),
            count,
            seal_epoch: head.seal_epoch,
        })
    }

    /// The witness of a block's place in the history, checked against a proven record.
    pub fn history_witness(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        number: u64,
        hash: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let path = self.block_history_path(number)?;
        self.prove_history_record(cfg, trust, path.epoch)?;
        let witness = encode_history_witness(&path);
        if verify_block_in_history(trust, cfg, &witness, number, hash).is_err() {
            return refuse(
                WalletReason::ProviderFault,
                format!("the served path does not place block {number} in the block history"),
            );
        }
        Ok(witness)
    }

    /// The same receipt with an authority that counts: its certificate, or the block history once that is too old.
    pub fn current_receipt(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        mut proof: DepositProof,
    ) -> Result<DepositProof> {
        if proof.witness.is_none() && seal_expired(trust, &proof.uc) {
            let number = decode_header(&proof.header)?.number_u64();
            proof.witness =
                Some(self.history_witness(cfg, trust, number, &he(&[&proof.header]))?);
        }
        Ok(proof)
    }

    /// Read a receipt that may have lost its certificate: by path where that is no longer served or too old. A deposit is read by
    /// `receipt_proof`, because its mint reason needs the certificate.
    pub(crate) fn current_receipt_proof(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        query: &ReceiptQuery<'_>,
    ) -> Result<ReceiptProof> {
        let pruned = |e: &Error| e.rule().is_some_and(|r| r.rule == Rule::EvidencePruned);
        let mut found = match self.receipt_proof_mode(query, None) {
            Err(e) if pruned(&e) => {
                let mut witness_of =
                    |number: u64, hash: &[u8; 32]| self.history_witness(cfg, trust, number, hash);
                self.receipt_proof_mode(query, Some(&mut witness_of))
                    .map_err(|by_path| if pruned(&by_path) { e } else { by_path })?
            }
            found => found?,
        };
        found.proof = self.current_receipt(cfg, trust, found.proof)?;
        found.encoded = encode_deposit_proof(&found.proof);
        Ok(found)
    }

    /// Authenticate a header by its certificate, or by the block history once that is too old or no longer served.
    fn authenticate_header(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        header: &Header,
        raw: &[u8],
    ) -> Result<()> {
        let hash = he(&[raw]);
        let certificate = match self.certificate_of_mode(header, &hash, true, None) {
            Err(e) if e.rule().is_some_and(|r| r.rule == Rule::EvidencePruned) => Vec::new(),
            certificate => certificate?,
        };
        if seal_expired(trust, &certificate) {
            let number = historical_header(raw)?.number_u64();
            self.history_witness(cfg, trust, number, &hash)?;
            return Ok(());
        }
        let uc = verify_evm_uc(trust, &certificate, cfg)?;
        bind_header(
            raw,
            uc.input_record.block_hash.as_deref(),
            uc.input_record.hash.as_deref(),
        )?;
        Ok(())
    }

    /// Open an account and its storage slots at a certified block.
    fn proof_at(
        &self,
        block: &CertifiedBlock,
        address: &[u8; 20],
        slots: &[u64],
    ) -> Result<AccountProof> {
        let keys: Vec<_> = slots
            .iter()
            .map(|slot| super::util::u256_64(*slot))
            .collect();
        self.proof_at_keys(block, address, &keys, None)
    }

    fn proof_at_keys(
        &self,
        block: &CertifiedBlock,
        address: &[u8; 20],
        slots: &[[u8; 32]],
        issuer_children: Option<&[[u8; 20]]>,
    ) -> Result<AccountProof> {
        let invalid = || {
            super::errors::wallet_err(
                WalletReason::ProviderFault,
                "certified state proof does not verify",
            )
        };
        let keys: Vec<_> = slots.iter().map(|slot| hex0x(slot)).collect();
        let mut params = vec![
            json!(hex0x(address)),
            json!(keys),
            json!({"blockHash": hex0x(&block.hash), "requireCanonical": true}),
        ];
        if let Some(children) = issuer_children {
            params.push(json!(children
                .iter()
                .map(|child| hex0x(child))
                .collect::<Vec<_>>()));
        }
        let proof = call(&*self.rpc, "eth_getProof", json!(params))?;
        if proof.is_null() {
            return refuse(
                WalletReason::EvidenceMissing,
                "no account and storage proof for the certified state",
            );
        }
        let nodes = |value: &Value| -> Result<Vec<Vec<u8>>> {
            let rows = value
                .as_array()
                .filter(|v| v.len() <= 65)
                .ok_or_else(invalid)?;
            rows.iter()
                .map(|row| {
                    let raw = row
                        .as_str()
                        .filter(|v| v.len() <= 2050)
                        .ok_or_else(invalid)?;
                    if raw.is_empty() {
                        return Err(invalid());
                    }
                    bytes_of(row, "state proof node")
                })
                .collect()
        };
        let leaf = mpt_lookup(
            &block.header.state_root,
            &he(&[address]),
            &nodes(&proof["accountProof"])?,
        )
        .map_err(|_| invalid())?;
        let Some(leaf) = leaf else {
            return if slots.is_empty() {
                Ok(AccountProof {
                    nonce: 0,
                    balance: BigUint::default(),
                    code_hash: None,
                    words: Vec::new(),
                })
            } else {
                Err(invalid())
            };
        };
        let account = rlp_decode(&leaf).map_err(|_| invalid())?;
        if !account.list
            || account.kids.len() != 4
            || account.kids[2..]
                .iter()
                .any(|hash| hash.list || hash.str.len() != 32)
        {
            return Err(invalid());
        }
        let rows = proof["storageProof"]
            .as_array()
            .filter(|v| v.len() == slots.len())
            .ok_or_else(invalid)?;
        let words = slots
            .iter()
            .map(|slot| {
                let expected = BigUint::from_bytes_be(slot);
                let mut matches = rows.iter().filter(|row| {
                    qty_of(&row["key"], "storage key").ok().as_ref() == Some(&expected)
                });
                let row = matches.next().ok_or_else(invalid)?;
                if matches.next().is_some() {
                    return Err(invalid());
                }
                let value = mpt_lookup(account.kids[2].str, &he(&[slot]), &nodes(&row["proof"])?)
                    .map_err(|_| invalid())?;
                value.map_or(Ok(BigUint::default()), |value| {
                    rlp_uint(&rlp_decode(&value).map_err(|_| invalid())?, 32).ok_or_else(invalid)
                })
            })
            .collect::<Result<_>>()?;
        Ok(AccountProof {
            nonce: rlp_u64(&account.kids[0]).ok_or_else(invalid)?,
            balance: rlp_uint(&account.kids[1], 32).ok_or_else(invalid)?,
            code_hash: Some(account.kids[3].str.to_vec()),
            words,
        })
    }

    /// An account's nonce, balance and code hash at a certified block.
    pub fn account_at(
        &self,
        block: &CertifiedBlock,
        address: &[u8; 20],
    ) -> Result<CertifiedAccount> {
        let AccountProof {
            nonce,
            balance,
            code_hash,
            ..
        } = self.proof_at(block, address, &[])?;
        Ok(CertifiedAccount {
            nonce,
            balance,
            code_hash,
        })
    }

    /// Authenticate the pinned account and its storage under one certified state root.
    pub fn storage_at(
        &self,
        block: &CertifiedBlock,
        address: &[u8; 20],
        runtime: &[u8; 32],
        slots: &[[u8; 32]],
        issuer_children: &[[u8; 20]],
    ) -> Result<Vec<BigUint>> {
        let proof = self.proof_at_keys(block, address, slots, Some(issuer_children))?;
        if proof.code_hash.as_deref() != Some(runtime.as_slice()) {
            return refuse(
                WalletReason::BadDeployment,
                "certified account runtime differs from its network pin",
            );
        }
        Ok(proof.words)
    }

    /// Open certified vault storage, including the last seal height required by the deployment's seal spacing.
    pub fn vault_at(
        &self,
        cfg: &Config,
        block: &CertifiedBlock,
        runtime: &[u8; 32],
        spacing: u64,
    ) -> Result<CertifiedVault> {
        let invalid = |what: &str| {
            super::errors::wallet_err(
                WalletReason::ProviderFault,
                format!("vault state proof does not verify: {what}"),
            )
        };
        // Both vault variants share this layout. Slot 0 packs the 48-bit segment at bit 152;
        // slots 1 and 2 hold the alternating heads.
        let proof = self.proof_at(block, &cfg.vault, &[0, 1, 2, 5])?;
        if proof.code_hash.as_deref() != Some(runtime) {
            return Err(invalid("vault account does not match the pinned runtime"));
        }
        let population = to_u64(&((&proof.words[0] >> 144usize) & BigUint::from(255u8)))
            .filter(|&m| m < cfg.k)
            .ok_or_else(|| invalid("invalid segment population"))?;
        let segment = to_u64(&((&proof.words[0] >> 152usize) & BigUint::from((1u64 << 48) - 1)))
            .ok_or_else(|| invalid("invalid segment"))?;
        let head = &proof.words[1 + (segment % 2) as usize];
        if *head == BigUint::default() {
            return Err(invalid("active vault head is absent"));
        }
        let height = to_u64(&proof.words[3])
            .filter(|height| {
                // The vault writes slot 5 at every seal when spacing is enabled, and never otherwise.
                *height <= block.header.number_u64()
                    && (*height == 0 || (segment != 0 && spacing != 0))
                    && (spacing == 0 || segment == 0 || *height != 0)
            })
            .ok_or_else(|| invalid("last seal height differs from the deployment spacing"))?;
        Ok(CertifiedVault {
            segment,
            population,
            head: super::util::u256(head),
            last_seal: (height != 0).then_some(height),
        })
    }

    /// The identifiers paid into the open segment at a certified block.
    pub fn vault_ids_at(
        &self,
        cfg: &Config,
        block: &CertifiedBlock,
        at: &CertifiedVault,
    ) -> Result<Vec<[u8; 32]>> {
        if at.population == 0 {
            return Ok(Vec::new());
        }
        let first = 16 + at.segment % 2 * cfg.k;
        let slots: Vec<_> = (first..first + at.population).collect();
        let proof = self.proof_at(block, &cfg.vault, &slots)?;
        Ok(proof.words.iter().map(super::util::u256).collect())
    }

    /// The certificate of block N: witness 0 of the companion of its child N+1 (section 12.7). Not yet served while the child
    /// does not exist (`CompanionUnknown`, retry after a round); `EvidencePruned` below the node's horizon.
    pub fn certificate_of(&self, header: &Header, hash: &[u8]) -> Result<Vec<u8>> {
        self.certificate_of_mode(header, hash, false, None)
    }

    fn certificate_of_mode(
        &self,
        header: &Header,
        hash: &[u8],
        bind_technical_record: bool,
        mint_witness: Option<MintWitness<'_>>,
    ) -> Result<Vec<u8>> {
        let n = header.number_u64();
        let child = call(
            &*self.rpc,
            "eth_getBlockByNumber",
            json!([
                qty(n.checked_add(1).ok_or_else(|| super::errors::wallet_err(
                    WalletReason::ProviderFault,
                    "a block number at the u64 bound"
                ))?),
                false
            ]),
        )?;
        if child.is_null() {
            return refuse(WalletReason::CompanionUnknown, format!("block {n} has no child yet: its certificate is not served; retry after a round"));
        }
        let child_header = header_of_json(&child)?;
        if child_header.number_u64().checked_sub(1) != Some(n) || child_header.parent_hash != hash {
            return refuse(
                WalletReason::CompanionUnknown,
                format!("block {n} is not on this node's canonical chain"),
            );
        }
        let child_hash = he(&[&encode_header(&child_header)]);
        let l = call(
            &*self.rpc,
            "unicity_getSealCompanionV1",
            json!([hex0x(&child_hash)]),
        )?;
        let empty = Vec::new();
        let witnesses = l["companion"]["witnesses"]
            .as_array()
            .or_else(|| l["witnesses"].as_array())
            .unwrap_or(&empty);
        if mint_witness.is_some() && l["status"] == "found" && witnesses.is_empty() {
            return refuse(
                WalletReason::CompanionUnknown,
                "the canonical child has no committed witness available",
            );
        }
        check_companion(l["status"].as_str().unwrap_or(""), witnesses.len())?;
        let uc = bytes_of(&witnesses[0], "companion witness 0")?;
        if let Some(witness) = mint_witness {
            let raw = match witness {
                MintWitness::Fetch => &uc,
                MintWitness::Embedded(raw) => raw,
            };
            check_mint_witness(&child_header, &l["companion"]["rootInput"], raw)?;
        }
        if bind_technical_record {
            use super::cbor::{array, is_bytes, is_uint, scan_native, MAJ_TEXT};
            let record = bytes_of(&witnesses[1], "companion witness 1")?;
            if record.len() > 4096 {
                return refuse(
                    WalletReason::CompanionProvider,
                    "technical record is oversized",
                );
            }
            let item = scan_native(&record)?;
            let fields = array(&item, 5)?;
            let digest = super::trust::decode_uc(&uc)?.technical_record_hash;
            if !is_uint(&fields[0])
                || fields[0].arg == 0
                || !is_uint(&fields[1])
                || fields[2].major != MAJ_TEXT
                || fields[2].arg == 0
                || !is_bytes(&fields[3])
                || fields[3].arg == 0
                || !is_bytes(&fields[4])
                || fields[4].arg == 0
                || digest.as_deref() != Some(&super::crypto::hu(&[&record]))
            {
                return refuse(
                    WalletReason::CompanionProvider,
                    "technical record does not open the certificate commitment",
                );
            }
        }
        Ok(uc)
    }

    /// The root-to-leaf receipt-trie path of RLP(txIndex), from the block's receipts, whose trie must hash to the header's root.
    pub fn receipt_path(
        &self,
        header: &Header,
        hash: &[u8],
        tx_index: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let n = header.number_u64();
        let receipts = match self.rpc.call("eth_getBlockReceipts", json!([hex0x(hash)])) {
            Ok(v) => v,
            // an answer over the gateway's 8 MiB cap is not served by this gateway: use another provider for this block
            Err(e) if e.status == 413 => return refuse(WalletReason::ProviderFault, format!("the receipts of block {n} exceed this gateway's answer cap: use another provider")),
            Err(e) => return Err(e.into()),
        };
        if receipts.is_null() {
            return fail_d(
                Rule::EvidencePruned,
                format!("the receipts of block {n} are not served"),
            );
        }
        let Some(list) = receipts.as_array() else {
            return refuse(
                WalletReason::ProviderFault,
                "eth_getBlockReceipts is not a list",
            );
        };
        if tx_index >= list.len() as u64 {
            return refuse(
                WalletReason::ProviderFault,
                format!("block {n} has {} receipts, no index {tx_index}", list.len()),
            );
        }
        let mut entries = Vec::with_capacity(list.len());
        for (i, r) in list.iter().enumerate() {
            entries.push((
                rlp_index_key(i as u64),
                encode_receipt_json(&ReceiptJson::parse(r.clone())?)?,
            ));
        }
        let (root, path) = build_trie(&entries, Some(&rlp_index_key(tx_index)));
        if root.as_slice() != header.receipts_root.as_slice() {
            return refuse(
                WalletReason::ProviderFault,
                format!("the receipts served for block {n} do not hash to its receiptsRoot"),
            );
        }
        Ok(path)
    }

    /// Verify that `tx_hash` failed: its receipt and the transaction itself are in the same certified block.
    pub(super) fn verify_failed_receipt(
        &self,
        cfg: &Config,
        trust: &mut TrustInput,
        tx_hash: &[u8; 32],
        receipt: &ReceiptJson,
    ) -> Result<()> {
        let invalid = |what: &str| super::errors::wallet_err(WalletReason::ProviderFault, what);
        if qty64(&json!(receipt.status), "status")? != 0 {
            return Err(invalid("expected a failed receipt"));
        }
        let hash = fixed_of(&json!(receipt.block_hash), 32, "blockHash")?;
        let (header, raw) = self.header_by_hash(&hash)?;
        self.authenticate_header(cfg, trust, &header, &raw)?;
        let index = qty64(&json!(receipt.transaction_index), "transactionIndex")?;
        let key = rlp_index_key(index);
        let path = self.receipt_path(&header, &hash, index)?;
        let leaf = mpt_lookup(&header.receipts_root, &key, &path)
            .map_err(|_| invalid("invalid receipt path"))?;
        if leaf != Some(encode_receipt_json(receipt)?) {
            return Err(invalid(
                "the failed receipt is not committed in the certified block",
            ));
        }
        self.transaction_in(&header, &hash, index, tx_hash)?;
        Ok(())
    }

    /// Read the exact signed transaction at an independently certified block and receipt index.
    pub fn transaction_at(&self, hash: &[u8], index: u64, tx_hash: &[u8; 32]) -> Result<Vec<u8>> {
        let (header, _) = self.header_by_hash(hash)?;
        self.transaction_in(&header, hash, index, tx_hash)
    }

    fn transaction_in(
        &self,
        header: &Header,
        hash: &[u8],
        index: u64,
        tx_hash: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let invalid = |what: &str| super::errors::wallet_err(WalletReason::ProviderFault, what);
        // A receipt does not name its transaction, so the whole block body has to hash to the certified root.
        let body = call(
            &*self.rpc,
            "eth_getBlockByHash",
            json!([hex0x(hash), false]),
        )?;
        let Some(transactions) = body["transactions"].as_array() else {
            return fail_d(
                Rule::EvidencePruned,
                "the certified block body is unavailable",
            );
        };
        if transactions.len() as u64 > header.gas_limit / 21_000 + 16
            || index >= transactions.len() as u64
        {
            return Err(invalid("the block body has too many transactions"));
        }
        let mut entries = Vec::with_capacity(transactions.len());
        for at in 0..transactions.len() as u64 {
            let wire = call(
                &*self.rpc,
                "eth_getRawTransactionByBlockHashAndIndex",
                json!([hex0x(hash), qty(at)]),
            )?;
            if wire.is_null() || wire == "0x" {
                return fail_d(
                    Rule::EvidencePruned,
                    "an exact transaction in the certified block is unavailable",
                );
            }
            entries.push((rlp_index_key(at), bytes_of(&wire, "raw transaction")?));
        }
        let (root, _) = build_trie(&entries, None);
        let (_, raw) = entries.swap_remove(index as usize);
        if root.as_slice() != header.transactions_root.as_slice() || he(&[&raw]) != *tx_hash {
            return Err(invalid(
                "the transaction is not committed in the certified block",
            ));
        }
        Ok(raw)
    }

    /// The DepositProof container for the first log of `tx_hash` emitted by `emitter` with `topic0`.
    pub fn receipt_proof(
        &self,
        tx_hash: &[u8],
        emitter: &[u8],
        topic0: &[u8],
    ) -> Result<ReceiptProof> {
        let query = ReceiptQuery::first(tx_hash, emitter, topic0, ReceiptWitness::Default);
        self.receipt_proof_mode(&query, None)
    }

    pub fn check_mint_receipt(&self, proof: &DepositProof) -> Result<()> {
        self.certificate_of_mode(
            &super::header::decode_header(&proof.header)?,
            &he(&[&proof.header]),
            false,
            Some(MintWitness::Embedded(&proof.uc)),
        )?;
        Ok(())
    }

    /// The paired profile selects the parent's UC from the canonical child's committed origin.
    pub fn mint_receipt_proof(
        &self,
        tx_hash: &[u8],
        vault: &[u8],
        bound: bool,
    ) -> Result<ReceiptProof> {
        let deposited = topic::deposited();
        let query = ReceiptQuery::first(tx_hash, vault, &deposited, ReceiptWitness::mint(bound));
        self.receipt_proof_mode(&query, None)
    }

    /// Rebuild a recovery proof with the child companion's committed technical record.
    pub fn recovery_receipt_proof(
        &self,
        tx_hash: &[u8],
        emitter: &[u8],
        event: &super::recovery::RecoveryEvent,
    ) -> Result<ReceiptProof> {
        self.receipt_proof_mode(&ReceiptQuery::recovery(tx_hash, emitter, event), None)
    }

    /// Without `witness_of` the proof carries the certificate of the receipt's block, with it only the block history witness.
    pub(crate) fn receipt_proof_mode(
        &self,
        query: &ReceiptQuery<'_>,
        witness_of: Option<&mut WitnessOf<'_>>,
    ) -> Result<ReceiptProof> {
        let ReceiptQuery {
            tx: tx_hash,
            emitter,
            topic0,
            expected,
            witness,
        } = *query;
        let Some(r) = self.receipt(tx_hash)? else {
            return refuse(
                WalletReason::EvidenceMissing,
                format!(
                    "transaction 0x{} has no receipt on this node (pending, unknown or pruned)",
                    to_hex(tx_hash)
                ),
            );
        };
        if !r.success() {
            return refuse(
                WalletReason::Reverted,
                format!(
                    "transaction 0x{} failed: its logs never count",
                    to_hex(tx_hash)
                ),
            );
        }
        let idx = receipt_log_index(&r.logs, emitter, topic0, expected)?;
        let Some(idx) = idx else {
            return refuse(
                WalletReason::EvidenceMissing,
                format!(
                    "transaction 0x{} emitted no such log from 0x{}",
                    to_hex(tx_hash),
                    to_hex(emitter)
                ),
            );
        };
        let block_hash = fixed_of(&json!(r.block_hash), 32, "blockHash")?;
        let (header, raw) = self.header_by_hash(&block_hash)?;
        let (uc, by_path) = match witness_of {
            Some(witness_of) => {
                let hash = super::util::arr(&block_hash);
                (Vec::new(), Some(witness_of(header.number_u64(), &hash)?))
            }
            None => {
                let uc = self.certificate_of_mode(
                    &header,
                    &block_hash,
                    matches!(witness, ReceiptWitness::Recovery),
                    matches!(witness, ReceiptWitness::Mint).then_some(MintWitness::Fetch),
                )?;
                (uc, None)
            }
        };
        let tx_index = qty64(&json!(r.transaction_index), "transactionIndex")?;
        let nodes = self.receipt_path(&header, &block_hash, tx_index)?;
        let proof = DepositProof {
            uc,
            witness: by_path,
            header: raw,
            tx_index,
            log_index: idx as u64,
            nodes,
        };
        let l = &r.logs[idx];
        let log = RawLog {
            address: emitter.to_vec(),
            topics: l
                .topics
                .iter()
                .map(|x| fixed_of(&json!(x), 32, "topic"))
                .collect::<Result<Vec<_>>>()?,
            data: bytes_of(&json!(l.data), "data")?,
            block_number: header.number_u64(),
            block_hash: block_hash.clone(),
            transaction_hash: tx_hash.to_vec(),
            log_index: match &l.log_index {
                None => idx as u64,
                Some(x) => qty64(&json!(x), "logIndex")?,
            },
            removed: false,
        };
        Ok(ReceiptProof {
            encoded: encode_deposit_proof(&proof),
            block_number: header.number_u64(),
            proof,
            block_hash,
            log,
            receipt_log_index: idx,
        })
    }

    /// `eth_getLogs` of `address` and `topics` over [from, to], in gateway windows, in order; a result-count error halves the window.
    pub fn logs(&self, address: &[u8], topics: &Value, from: u64, to: u64) -> Result<Vec<RawLog>> {
        let mut out = Vec::new();
        let mut lo = from;
        while lo <= to {
            let mut hi = if lo.saturating_add(LOG_BLOCK_RANGE - 1) < to {
                lo.saturating_add(LOG_BLOCK_RANGE - 1)
            } else {
                to
            };
            loop {
                let params = json!([{"address": hex0x(address), "topics": topics, "fromBlock": qty(lo), "toBlock": qty(hi)}]);
                match self.rpc.call("eth_getLogs", params) {
                    Ok(page) => {
                        let Some(page) = page.as_array() else {
                            return refuse(
                                WalletReason::ProviderFault,
                                "eth_getLogs is not a list",
                            );
                        };
                        for l in page {
                            if l["removed"] != json!(true) {
                                out.push(raw_log_of(l)?);
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        // the node's result-count error, or the gateway's 8 MiB answer cap (HTTP 413): ask for less
                        let m = e.message.to_lowercase();
                        if (e.status == 413
                            || m.contains("max results")
                            || m.contains("too many")
                            || m.contains("exceed"))
                            && hi > lo
                        {
                            hi = lo + (hi - lo) / 2;
                            continue;
                        }
                        return Err(e.into());
                    }
                }
            }
            match hi.checked_add(1) {
                Some(x) => lo = x,
                None => break,
            }
        }
        Ok(out)
    }

    /// The newest SegmentSealed log of the vault at or after `from`, paging backwards from the head; None when it never sealed.
    pub fn newest_seal(&self, vault: &[u8], from: u64) -> Result<Option<RawLog>> {
        let top = self.block_number()?;
        let mut hi = top;
        while hi >= from {
            let lo = if hi >= from.saturating_add(LOG_BLOCK_RANGE) {
                hi - LOG_BLOCK_RANGE + 1
            } else {
                from
            };
            let mut page = self.logs(vault, &json!([hex0x(&topic::segment_sealed())]), lo, hi)?;
            if let Some(l) = page.pop() {
                return Ok(Some(l));
            }
            if lo == from || lo == 0 {
                break;
            }
            hi = lo - 1;
        }
        Ok(None)
    }

    /// The SegmentSealed logs of segments [start, end) in order, paging forwards from `from` (a block at or before segment
    /// `start`'s seal).
    pub fn segment_logs(
        &self,
        vault: &[u8],
        from: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<RawLog>> {
        if end <= start {
            return Ok(Vec::new());
        }
        let top = self.block_number()?;
        let mut want: BTreeMap<u64, RawLog> = BTreeMap::new();
        let mut lo = from;
        while lo <= top && (want.len() as u64) < end - start {
            let hi = if lo.saturating_add(LOG_BLOCK_RANGE - 1) < top {
                lo.saturating_add(LOG_BLOCK_RANGE - 1)
            } else {
                top
            };
            for l in self.logs(vault, &json!([hex0x(&topic::segment_sealed())]), lo, hi)? {
                if l.topics.len() != 2 {
                    continue;
                }
                let j = super::util::be_int(&l.topics[1]);
                // a second log for one index is a provider fault: the chain link check refuses whichever is wrong
                if let Some(j) = to_u64(&j) {
                    if j >= start && j < end {
                        want.entry(j).or_insert(l);
                    }
                }
            }
            match lo.checked_add(LOG_BLOCK_RANGE) {
                Some(x) => lo = x,
                None => break,
            }
        }
        let mut out = Vec::new();
        for j in start..end {
            // a missing log is missing evidence, never absence
            match want.remove(&j) {
                Some(l) => out.push(l),
                None => {
                    return refuse(
                        WalletReason::EvidenceMissing,
                        format!("no SegmentSealed log of segment {j} was served"),
                    )
                }
            }
        }
        Ok(out)
    }

    /// `Paid(eta)` logs of the vault from block `from`.
    pub fn paid(&self, vault: &[u8], eta: &[u8], from: u64) -> Result<Vec<RawLog>> {
        let top = self.block_number()?;
        if top < from {
            return Ok(Vec::new());
        }
        self.logs(
            vault,
            &json!([hex0x(&topic::paid()), hex0x(eta)]),
            from,
            top,
        )
    }

    pub fn call(&self, to: &[u8], data: &[u8], from: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut tx = json!({"to": hex0x(to), "data": hex0x(data)});
        if let Some(f) = from {
            tx["from"] = json!(hex0x(f));
        }
        bytes_of(
            &call(&*self.rpc, "eth_call", json!([tx, "latest"]))?,
            "eth_call",
        )
    }

    pub(crate) fn call_reverts_with(
        &self,
        to: &[u8],
        data: &[u8],
        gas: u64,
        marker: &[u8],
    ) -> bool {
        let tx = json!({"to": hex0x(to), "data": hex0x(data), "gas": qty(gas)});
        self.rpc
            .call("eth_call", json!([tx, "latest"]))
            .is_err_and(|error| {
                error.code != 0 && revert_data_of(&error).as_deref() == Some(marker)
            })
    }

    /// The epoch the seal registry has imported at the finalized block, and that block's `eth_call` tag.
    pub fn finalized_imported_tip(&self, cfg: &Config) -> Result<(u64, Value)> {
        let genesis = call(&*self.rpc, "eth_getBlockByNumber", json!(["0x0", false]))?;
        if self.chain_id()? != cfg.chain_id
            || bytes_of(&genesis["hash"], "genesis hash")? != cfg.execution_genesis
        {
            return refuse(
                WalletReason::TrustInput,
                "return RPC does not serve the pinned execution genesis",
            );
        }
        let finalized = call(
            &*self.rpc,
            "eth_getBlockByNumber",
            json!(["finalized", false]),
        )?;
        if finalized.is_null() || bytes_of(&finalized["hash"], "finalized hash")?.len() != 32 {
            return refuse(
                WalletReason::ImportLag,
                "waiting for a finalized execution block",
            );
        }
        let at = json!({"blockHash": finalized["hash"], "requireCanonical": true});
        let tip = call(
            &*self.rpc,
            "eth_getStorageAt",
            json!([hex0x(&SEAL_REGISTRY), hex0x(&imported_tip_slot()), at]),
        )?;
        let tip = bytes_of(&tip, "B1 imported tip epoch")?;
        let Some(tip) = (tip.len() == 32)
            .then(|| super::util::word_u64(&tip))
            .flatten()
        else {
            return refuse(WalletReason::ImportLag, "no finalized B1 import yet");
        };
        Ok((tip, at))
    }

    /// Check imported authority and simulate the exact return against the same finalized state. `epoch` is the newest seal the packet
    /// is judged by and `oldest` the oldest one, when it has certificates at all.
    pub fn check_return_import(
        &self,
        cfg: &Config,
        epoch: u64,
        oldest: Option<u64>,
        tx: Option<&super::evm::DecodedTx>,
    ) -> Result<()> {
        let (tip, at) = self.finalized_imported_tip(cfg)?;
        if tip < epoch {
            return refuse(
                WalletReason::ImportLag,
                format!("waiting for finalized B1 import of epoch {epoch}"),
            );
        }
        if let Some(oldest) = oldest.filter(|&oldest| oldest < tip.saturating_sub(1)) {
            return refuse(
                WalletReason::SealsExpired,
                format!("a seal of epoch {oldest} no longer counts at the imported epoch {tip}. Replace the proofs and build the packet again"),
            );
        }
        let Some(tx) = tx else {
            return Ok(());
        };
        let req = &tx.request;
        if let Err(error) = self.rpc.call(
            "eth_call",
            json!([{
                "from": hex0x(&tx.from), "to": hex0x(&req.to), "data": hex0x(&req.data),
                "gas": qty(req.gas), "value": format!("0x{:x}", req.value),
            }, at]),
        ) {
            let rule = revert_data_of(&error).and_then(|raw| super::abi::decode_revert(&raw));
            match rule {
                Some(decoded) if decoded.rule == Rule::StaleEndpoint => {
                    return fail_d(
                        Rule::StaleEndpoint,
                        "payout history expired at the finalized head",
                    )
                }
                Some(decoded) if decoded.rule == Rule::AlreadyPaid => {
                    return refuse(
                        WalletReason::AlreadyPaid,
                        "the vault reports the return as paid at the finalized head. Reconcile its Paid receipt",
                    )
                }
                Some(DecodedError { rule: Rule::SealTooSoon, args, .. }) => {
                    if let Some(ErrArg::Int(until)) = args.first() {
                        return Err(super::errors::seal_too_soon(until));
                    }
                }
                _ => (),
            }
            return Err(error.into());
        }
        Ok(())
    }

    pub fn vault_state(&self, vault: &[u8]) -> Result<VaultState> {
        match decode_state_return(&self.call(vault, &selector::state(), None)?) {
            Some(s) => Ok(s),
            None => Err(Error::Other(
                "nb2: state() returned other than 192 bytes".into(),
            )),
        }
    }

    pub fn vault_config(&self, vault: &[u8]) -> Result<Vec<u8>> {
        match decode_bytes_return(&self.call(vault, &selector::config(), None)?) {
            Some(b) => Ok(b),
            None => Err(Error::Other("nb2: not an ABI bytes return".into())),
        }
    }

    pub fn code(&self, address: &[u8]) -> Result<Vec<u8>> {
        bytes_of(
            &call(&*self.rpc, "eth_getCode", json!([hex0x(address), "latest"]))?,
            "eth_getCode",
        )
    }

    pub fn balance(&self, address: &[u8]) -> Result<BigUint> {
        self.balance_at(address, "latest")
    }

    pub fn balance_at(&self, address: &[u8], tag: &str) -> Result<BigUint> {
        qty_of(
            &call(&*self.rpc, "eth_getBalance", json!([hex0x(address), tag]))?,
            "eth_getBalance",
        )
    }

    /// The account nonce: "pending" counts the pool (for signing), "latest" only mined transactions (for deciding a send is dead).
    pub fn nonce(&self, address: &[u8], tag: &str) -> Result<u64> {
        qty64(
            &call(
                &*self.rpc,
                "eth_getTransactionCount",
                json!([hex0x(address), tag]),
            )?,
            "eth_getTransactionCount",
        )
    }

    /// The base fee of the latest block and a priority fee.
    pub fn fees(&self) -> Result<(BigUint, BigUint)> {
        let latest = call(&*self.rpc, "eth_getBlockByNumber", json!(["latest", false]))?;
        let base_fee = qty_of(&latest["baseFeePerGas"], "baseFeePerGas")?;
        let mut priority = BigUint::from(1_000_000_000u64);
        // optional on the gateway
        if let Ok(v) = self.rpc.call("eth_maxPriorityFeePerGas", json!([])) {
            if let Ok(p) = qty_of(&v, "eth_maxPriorityFeePerGas") {
                priority = p;
            }
        }
        Ok((base_fee, priority))
    }

    /// `eth_estimateGas`; a revert is returned as its data (for classification), never as success.
    pub fn estimate_gas(
        &self,
        from: &[u8],
        to: &[u8],
        data: &[u8],
        value: impl core::fmt::LowerHex,
    ) -> Result<Estimate> {
        let params = json!([{"from": hex0x(from), "to": hex0x(to), "data": hex0x(data), "value": format!("0x{value:x}")}]);
        match self.rpc.call("eth_estimateGas", params) {
            Ok(g) => Ok(Estimate::Gas(qty64(&g, "eth_estimateGas")?)),
            Err(e) if e.code != 0 => Ok(Estimate::Revert {
                data: revert_data_of(&e),
                message: e.message,
            }),
            Err(e) => Err(e.into()),
        }
    }

    /// Offer a signed raw transaction once. HTTP 429 returns `Unconfirmed` with the hash to reconcile.
    pub fn send_raw(&self, raw: &[u8]) -> core::result::Result<[u8; 32], SendError> {
        let hash = he(&[raw]);
        let reply = self.rpc.call("eth_sendRawTransaction", json!([hex0x(raw)]));
        Self::send_result(hash, reply)
    }

    /// Retry an already journaled send after an explicit pre-relay refusal only.
    pub(crate) fn send_saved_raw(&self, raw: &[u8], sleep: impl Fn(u64)) -> Result<bool> {
        let hash = he(&[raw]);
        let params = json!([hex0x(raw)]);
        let mut remaining_wait_ms = 5_000;
        for backoff in [500, 1_000] {
            let reply = self
                .rpc
                .call_with_retry_after("eth_sendRawTransaction", params.clone());
            match reply {
                Err((error, retry_after)) if error.status == 429 && error.code == 0 => {
                    let delay = retry_after.unwrap_or(backoff);
                    if delay > remaining_wait_ms {
                        return Ok(false);
                    }
                    remaining_wait_ms -= delay;
                    sleep(delay);
                    let receipt = match self.receipt_reply(&hash) {
                        // Only an explicit miss permits re-offering the saved bytes.
                        Ok(Value::Null) => continue,
                        Ok(value) => ReceiptJson::parse(value)?,
                        Err(error) if error.status == 429 && error.code == 0 => return Ok(false),
                        Err(error) => return Err(error.into()),
                    };
                    if !receipt.transaction_hash.eq_ignore_ascii_case(&hex0x(&hash)) {
                        return refuse(
                            WalletReason::ProviderFault,
                            "receipt names another transaction",
                        );
                    }
                    return Ok(true);
                }
                reply => return Self::saved_send_result(hash, reply.map_err(|(error, _)| error)),
            }
        }
        Self::saved_send_result(hash, self.rpc.call("eth_sendRawTransaction", params))
    }

    fn saved_send_result(
        hash: [u8; 32],
        reply: core::result::Result<Value, RpcError>,
    ) -> Result<bool> {
        match Self::send_result(hash, reply) {
            Ok(_) | Err(SendError::Ambiguous { .. }) => Ok(true),
            Err(SendError::Failed(error)) if error.reason() == Some(WalletReason::Unconfirmed) => {
                Ok(false)
            }
            Err(SendError::Failed(error)) => Err(error),
        }
    }

    fn send_result(
        hash: [u8; 32],
        reply: core::result::Result<Value, RpcError>,
    ) -> core::result::Result<[u8; 32], SendError> {
        match reply {
            Ok(_) => Ok(hash),
            Err(e) if e.status == 429 && e.code == 0 => Err(SendError::Failed(Error::Wallet(
                WalletError {
                    reason: WalletReason::Unconfirmed,
                    detail: Some(format!(
                        "gateway HTTP 429: check the receipt for {} and retry later with the same signed bytes",
                        hex0x(&hash)
                    )),
                },
            ))),
            Err(e) if e.status == 503 => Err(SendError::Ambiguous {
                tx_hash: hash,
                detail: e.message,
            }),
            Err(e) => {
                let m = e.message.to_lowercase();
                if m.contains("already known") || m.contains("nonce too low") {
                    Ok(hash)
                } else {
                    Err(SendError::Failed(e.into()))
                }
            }
        }
    }
}

/// The revert data an RPC error carries (`data` of the error object is not kept by every client; the message may embed it).
pub fn revert_data_of(e: &RpcError) -> Option<Vec<u8>> {
    if let Some(d) = e
        .data
        .as_ref()
        .and_then(|d| d.as_str())
        .and_then(|d| d.strip_prefix("0x"))
    {
        return from_hex(d);
    }
    // the first 0x followed by at least 8 hex digits; byte-wise, so any message text is safe
    let b = e.message.as_bytes();
    let mut i = 0;
    while i + 2 <= b.len() {
        if &b[i..i + 2] == b"0x" {
            let run = b[i + 2..]
                .iter()
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            if run >= 8 {
                // an odd-length run is not hex: None, as the TypeScript fromHex
                return core::str::from_utf8(&b[i + 2..i + 2 + run])
                    .ok()
                    .and_then(from_hex);
            }
        }
        i += 1;
    }
    None
}

/// One receipt log to read, and which certificate witness its proof needs.
pub(crate) struct ReceiptQuery<'a> {
    pub tx: &'a [u8],
    pub emitter: &'a [u8],
    pub topic0: &'a [u8],
    pub expected: Option<ReceiptLogMatch<'a>>,
    pub witness: ReceiptWitness,
}

#[derive(Clone, Copy)]
pub(crate) enum ReceiptWitness {
    Default,
    Mint,
    Recovery,
}

impl ReceiptWitness {
    pub fn mint(bound: bool) -> Self {
        if bound {
            Self::Mint
        } else {
            Self::Default
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiptLogMatch<'a> {
    pub topics: &'a [[u8; 32]],
    pub data: Option<&'a [u8]>,
}

impl<'a> ReceiptQuery<'a> {
    /// The log with exactly these topics, and with this data when given.
    pub fn exact(
        tx: &'a [u8],
        emitter: &'a [u8],
        topics: &'a [[u8; 32]],
        data: Option<&'a [u8]>,
        witness: ReceiptWitness,
    ) -> Self {
        Self {
            tx,
            emitter,
            topic0: &topics[0],
            expected: Some(ReceiptLogMatch { topics, data }),
            witness,
        }
    }

    /// The recovery event, proven with the child companion's committed technical record.
    pub fn recovery(
        tx: &'a [u8],
        emitter: &'a [u8],
        event: &'a super::recovery::RecoveryEvent,
    ) -> Self {
        Self::exact(
            tx,
            emitter,
            &event.topics,
            Some(&event.data),
            ReceiptWitness::Recovery,
        )
    }

    /// The first log of this event.
    pub fn first(
        tx: &'a [u8],
        emitter: &'a [u8],
        topic0: &'a [u8],
        witness: ReceiptWitness,
    ) -> Self {
        Self {
            tx,
            emitter,
            topic0,
            expected: None,
            witness,
        }
    }
}

fn receipt_log_index(
    logs: &[ReceiptLogJson],
    emitter: &[u8],
    topic0: &[u8],
    expected: Option<ReceiptLogMatch<'_>>,
) -> Result<Option<usize>> {
    for (i, log) in logs.iter().enumerate() {
        if bytes_of(&json!(log.address), "address")? != emitter
            || log.topics.is_empty()
            || bytes_of(&json!(log.topics[0]), "topic")? != topic0
        {
            continue;
        }
        if let Some(expected) = &expected {
            if log.topics.len() != expected.topics.len() {
                continue;
            }
            let topics = log
                .topics
                .iter()
                .map(|topic| fixed_of(&json!(topic), 32, "topic"))
                .collect::<Result<Vec<_>>>()?;
            if !topics
                .iter()
                .map(Vec::as_slice)
                .eq(expected.topics.iter().map(|t| t.as_slice()))
            {
                continue;
            }
            if let Some(data) = expected.data {
                if bytes_of(&json!(log.data), "log data")? != data {
                    continue;
                }
            }
        }
        return Ok(Some(i));
    }
    Ok(None)
}

#[cfg(test)]
mod saved_send_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct Gateway(Mutex<VecDeque<(u16, &'static str, Option<u64>)>>);

    impl HttpPost for Gateway {
        fn post(&self, _: &str, _: &str, _: u64) -> core::result::Result<(u16, String), String> {
            panic!("the header-aware HTTP adapter must supply the response")
        }

        fn post_with_retry_after(
            &self,
            _: &str,
            _: &str,
            _: u64,
        ) -> core::result::Result<(u16, String, Option<u64>), String> {
            let (status, body, retry_after) = self.0.lock().unwrap().pop_front().unwrap();
            Ok((status, body.into(), retry_after))
        }
    }

    #[test]
    fn malformed_receipt_is_not_an_explicit_miss_for_a_saved_send() {
        let gateway = Gateway(Mutex::new(VecDeque::from([
            (429, "rate limit", None),
            (200, r#"{"jsonrpc":"2.0"}"#, None),
        ])));
        let reader = EvmReader::new(Arc::new(HttpJsonRpc::new("http://unused", gateway)));
        let error = reader.send_saved_raw(&[1], |_| {}).unwrap_err();
        assert!(error.to_string().contains("missing JSON-RPC result"));
    }

    #[test]
    fn saved_send_waits_for_retry_after_and_stops_on_ambiguity() {
        let gateway = Gateway(Mutex::new(VecDeque::from([
            (429, "rate limit", Some(1_750)),
            (200, r#"{"result":null}"#, None),
            (503, "partial broadcast", None),
        ])));
        let rpc = Arc::new(HttpJsonRpc::new("http://unused", gateway));
        let reader = EvmReader::new(rpc.clone());
        let waits = Mutex::new(Vec::new());
        assert!(reader
            .send_saved_raw(&[1], |ms| waits.lock().unwrap().push(ms))
            .unwrap());
        assert_eq!(*waits.lock().unwrap(), vec![1_750]);
        assert!(rpc.http.0.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod recovery_receipt_tests {
    use super::super::recovery::{EventKind, RecoveryEvent};
    use super::*;

    #[test]
    fn mint_witness_must_open_the_childs_committed_origin() {
        use super::super::cbor::{c_arr, c_arr_v, c_bytes, c_uint};
        use super::super::crypto::hu;
        use super::super::deposit::decode_receipt_backing;
        use super::super::header::decode_header;
        use super::super::token::decode_token;
        use super::super::trust::decode_uc;

        let evidence = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/vectors/nb2-fresh-history-v1/transcripts/root/evidence.bin"
        ));
        let token = decode_token(evidence).unwrap();
        let proof = decode_receipt_backing(token.mint.justification.as_deref().unwrap())
            .unwrap()
            .proof;
        let mut uc = decode_uc(&proof.uc).unwrap();
        let mut child = decode_header(&proof.header).unwrap();
        child.parent_hash = he(&[&proof.header]).to_vec();
        let seal = &uc.unicity_seal;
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
        let mut root_input = vec![c_uint(0); 13];
        root_input[0] = c_uint(2);
        root_input[7] = c_bytes(&child.parent_hash);
        root_input[8] = origin;
        let raw = c_arr_v(&root_input);
        child.extra_data = hu(&[&raw]).to_vec();
        let committed = json!(hex0x(&raw));
        check_mint_witness(&child, &committed, &proof.uc).unwrap();
        uc.unicity_seal.root_chain_round_number += 50;
        assert_eq!(
            check_mint_witness(&child, &committed, &uc.to_cbor())
                .unwrap_err()
                .reason(),
            Some(WalletReason::CompanionProvider)
        );
        assert_eq!(
            check_mint_witness(&child, &Value::Null, &proof.uc)
                .unwrap_err()
                .reason(),
            Some(WalletReason::CompanionUnknown)
        );
        child.extra_data[0] ^= 1;
        assert_eq!(
            check_mint_witness(&child, &committed, &proof.uc)
                .unwrap_err()
                .reason(),
            Some(WalletReason::CompanionProvider)
        );
    }

    #[test]
    fn recovery_selects_the_receipt_local_index_of_the_exact_event() {
        let emitter = [1u8; 20];
        let event = RecoveryEvent {
            kind: EventKind::Progress,
            topics: [[2; 32], [3; 32]],
            data: vec![4],
        };
        let log = |data, log_index| ReceiptLogJson {
            address: hex0x(&emitter),
            topics: event.topics.iter().map(|topic| hex0x(topic)).collect(),
            data: hex0x(&[data]),
            log_index: Some(qty(log_index)),
        };
        let logs = [log(5, 23), log(4, 24)];
        assert_eq!(
            receipt_log_index(
                &logs,
                &emitter,
                &event.topics[0],
                Some(ReceiptLogMatch {
                    topics: &event.topics,
                    data: Some(&event.data)
                })
            )
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            receipt_log_index(&logs, &emitter, &event.topics[0], None).unwrap(),
            Some(0)
        );
    }

    #[test]
    fn erc20_selects_the_second_activation_and_deposit_in_a_batch() {
        use crate::nb2::{abi::address_word, util::u256_64};

        let factory = [1; 20];
        let token_a = address_word(&[2; 20]);
        let token_b = address_word(&[3; 20]);
        let vault_a = [4; 20];
        let vault_b = [5; 20];
        let activation = topic::erc20_activated();
        let deposit = topic::erc20_deposited();
        let log = |address: &[u8], topics: &[[u8; 32]], data: &[u8]| ReceiptLogJson {
            address: hex0x(address),
            topics: topics.iter().map(|topic| hex0x(topic)).collect(),
            data: hex0x(data),
            log_index: None,
        };
        let activation_a = [
            activation,
            token_a,
            address_word(&vault_a),
            address_word(&[6; 20]),
        ];
        let activation_b = [
            activation,
            token_b,
            address_word(&vault_b),
            address_word(&[7; 20]),
        ];
        let a_data = [8; 96];
        let b_data = [9; 96];
        let activations = [
            log(&factory, &activation_a, &a_data),
            log(&factory, &activation_b, &b_data),
        ];
        assert_eq!(
            receipt_log_index(
                &activations,
                &factory,
                &activation,
                Some(ReceiptLogMatch {
                    topics: &activation_b,
                    data: Some(&b_data)
                })
            )
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            receipt_log_index(
                &activations,
                &factory,
                &activation,
                Some(ReceiptLogMatch {
                    topics: &activation_b,
                    data: Some(&a_data)
                })
            )
            .unwrap(),
            None
        );

        let deposit_a = [deposit, u256_64(1), token_b];
        let deposit_b = [deposit, u256_64(2), token_b];
        let deposits = [
            log(&vault_b, &deposit_a, &[]),
            log(&vault_b, &deposit_b, &[]),
        ];
        assert_eq!(
            receipt_log_index(
                &deposits,
                &vault_b,
                &deposit,
                Some(ReceiptLogMatch {
                    topics: &deposit_b,
                    data: None
                })
            )
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            receipt_log_index(
                &deposits,
                &vault_b,
                &deposit,
                Some(ReceiptLogMatch {
                    topics: &[deposit, u256_64(2), token_a],
                    data: None
                })
            )
            .unwrap(),
            None
        );
    }
}
