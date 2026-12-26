//! Cold admission using complete signed envelopes and a deployment-pinned execution bound.
use alloc::vec;
use alloc::vec::Vec;

use num_bigint::BigUint;

use super::block_history::HISTORY_WITNESS_BYTES;
#[cfg(feature = "host")]
use super::cbor::{array, scan_native, tag_content};
use super::config::{decode_config, domain_of, Config, Params, MAX_SEGMENT};
#[cfg(feature = "host")]
use super::deposit::{decode_receipt_backing, encode_deposit_proof};
use super::errors::{fail_d, Result, Rule};
use super::recovery::RecoveryDeployment;
use super::rlp::{rlp_bytes, rlp_list, rlp_u64_enc, rlp_uint_enc};
use super::rules::{burn_index, verify_seal_receipt};
use super::segment::gap_proof_len;
use super::token::{decode_token, Token, MAX_MINT_PROOF, MAX_TRANSFER_PAIR};
#[cfg(feature = "host")]
use super::token::{MAX_ALLOCATION, MAX_CHILD_MINT};
use super::trust::TrustInput;
use super::verify::verify_held;

const TX_BYTES: usize = 524_288;
const CALLDATA_BYTES: usize = 393_216;
const RECEIPT_BYTES: usize = 65_536;
#[cfg(feature = "host")]
pub(crate) const B1_RECEIPT_BYTES: usize = 26_489;
#[cfg(feature = "host")]
pub(crate) const MAX_QUALIFIED_TRANSFERS: usize = 600;
#[cfg(feature = "host")]
pub(crate) const MAX_QUALIFIED_SPLITS: usize = 20;
#[cfg(feature = "host")]
pub(crate) const MAX_QUALIFIED_OPERATIONS: usize = 604;
pub(crate) const ISSUER_TRANSFER_SPAN: usize = MAX_TRANSFER_PAIR + 4;
#[cfg(feature = "host")]
pub(crate) const ISSUER_CHILD_SPAN: usize = MAX_ALLOCATION + MAX_CHILD_MINT + MAX_MINT_PROOF + 20;
const SPARSE: usize = 8_224;
const SEAL_RESERVE: u64 = 500_000;
const GAS_LIMIT: u64 = 24_000_000;
/// Legacy standalone wallet cap. Qualified releases use the measured rows.
pub const ERC20_RESUME_OPERATIONS: usize = 8;
pub const MAX_RUN_OPERATIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryEntry {
    Run,
    AdvanceGaps,
    RedeemRecovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryShape {
    pub entry: RecoveryEntry,
    pub calldata_bytes: usize,
    pub operations: usize,
    pub pages: usize,
    pub gaps: usize,
    pub receipt_bytes: usize,
    pub opening_bytes: usize,
}

/// A bound from the authenticated release, including execution, forwarding and memory.
pub trait RecoveryCalibration {
    fn pins(&self) -> [u8; 32];
    fn runtime_hash(&self) -> [u8; 32];
    fn vault_runtime_hash(&self) -> Option<[u8; 32]> {
        None
    }
    fn ranges(&self) -> &[RecoveryCalibrationRange];
    fn row_limits(&self, _index: usize) -> Option<(u64, usize)> {
        None
    }
}

/// A qualified envelope for the same entry, operation count and gap count.
/// Covers the inclusive receipt interval and all smaller calldata, page and opening sizes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCalibrationRange {
    pub min_receipt_bytes: usize,
    pub max: RecoveryShape,
    pub execution: u64,
}

/// Effective minima over authenticated deployment, node/relay, chain and payer. Empty access lists, zero value.
#[derive(Clone)]
pub struct RecoveryLimits {
    pub signed_bytes: usize,
    pub calldata_bytes: usize,
    pub gas: u64,
    pub chain_id: u64,
    pub max_nonce: u64,
    pub max_fee_per_gas: BigUint,
    pub max_priority_fee_per_gas: BigUint,
    pub max_transaction_fee: Option<BigUint>,
    pub balance: BigUint,
    pub fee_budget: BigUint,
}

pub struct RecoveryQuote {
    pub shape: RecoveryShape,
    pub gas: u64,
    pub signed_bytes: usize,
    pub fee: BigUint,
}

#[derive(Clone, Copy)]
struct QuoteLimits<'a> {
    payer: &'a RecoveryLimits,
    worst_case_envelope: bool,
}

impl<'a> QuoteLimits<'a> {
    fn declared(payer: &'a RecoveryLimits) -> Self {
        Self {
            payer,
            worst_case_envelope: false,
        }
    }

    #[cfg(feature = "host")]
    fn portable(payer: &'a RecoveryLimits) -> Self {
        Self {
            payer,
            worst_case_envelope: true,
        }
    }
}

pub fn quote_recovery(
    shape: RecoveryShape,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
) -> Option<RecoveryQuote> {
    quote_range(
        shape,
        shape.receipt_bytes,
        calibration,
        QuoteLimits::declared(limits),
    )
}

pub fn quote_erc20_recovery(
    shape: RecoveryShape,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
) -> Option<RecoveryQuote> {
    if shape.entry == RecoveryEntry::Run
        && shape.receipt_bytes > 0
        && shape.operations > ERC20_RESUME_OPERATIONS
    {
        return None;
    }
    quote_recovery(shape, calibration, limits)
}

fn quote_range(
    shape: RecoveryShape,
    min_receipt_bytes: usize,
    calibration: &dyn RecoveryCalibration,
    limits: QuoteLimits<'_>,
) -> Option<RecoveryQuote> {
    let n = shape.calldata_bytes;
    if !(68..=CALLDATA_BYTES.min(limits.payer.calldata_bytes)).contains(&n)
        || shape.operations > MAX_RUN_OPERATIONS
        || shape.pages > 32
        || shape.gaps > 1024
        || shape.receipt_bytes > RECEIPT_BYTES
    {
        return None;
    }
    let reserve = if shape.entry == RecoveryEntry::RedeemRecovered {
        SEAL_RESERVE
    } else {
        0
    };
    calibration
        .ranges()
        .iter()
        .enumerate()
        .filter_map(|(index, range)| {
            let max = range.max;
            if max.entry != shape.entry
                || max.operations != shape.operations
                || max.gaps != shape.gaps
                || range.min_receipt_bytes > min_receipt_bytes
                || max.receipt_bytes < shape.receipt_bytes
                || max.calldata_bytes < n
                || max.pages < shape.pages
                || max.opening_bytes < shape.opening_bytes
                || range.execution == 0
            {
                return None;
            }
            let gas = (21_000 + 16 * n as u64 + reserve)
                .checked_add(range.execution.checked_mul(6)?.div_ceil(5))?;
            let (signed_bytes, fee) = quote_call(n, gas, limits)?;
            if calibration
                .row_limits(index)
                .is_some_and(|(gas_cap, bytes_cap)| gas > gas_cap || signed_bytes > bytes_cap)
            {
                return None;
            }
            Some(RecoveryQuote {
                shape,
                gas,
                signed_bytes,
                fee,
            })
        })
        .min_by_key(|quote| quote.gas)
}

#[cfg(feature = "host")]
pub(crate) fn check_issuer_gap_ranges(
    k: u64,
    batch: usize,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
) -> bool {
    let limits = QuoteLimits::portable(limits);
    let width = gap_proof_len(k);
    (1..=batch).all(|gaps| {
        quote_range(
            gap_shape(RecoveryEntry::AdvanceGaps, gaps, width, B1_RECEIPT_BYTES),
            1,
            calibration,
            limits,
        )
        .is_some()
    }) && quote_settlement_suffixes(batch, width, calibration, limits, B1_RECEIPT_BYTES).is_some()
}

/// Bound a zero-value Type 2 call with an empty access list and full-width signature.
pub fn quote_erc20_call(n: usize, gas: u64, limits: &RecoveryLimits) -> Option<(usize, BigUint)> {
    quote_call(n, gas, QuoteLimits::declared(limits))
}

#[cfg(feature = "host")]
pub(crate) fn quote_b1_call(
    n: usize,
    gas: u64,
    limits: &RecoveryLimits,
) -> Option<(usize, BigUint)> {
    quote_call(n, gas, QuoteLimits::portable(limits))
}

fn quote_call(n: usize, gas: u64, quote: QuoteLimits<'_>) -> Option<(usize, BigUint)> {
    let limits = quote.payer;
    if !(68..=CALLDATA_BYTES.min(limits.calldata_bytes)).contains(&n)
        || gas == 0
        || gas > GAS_LIMIT.min(limits.gas)
        || limits.chain_id == 0
        || limits.max_fee_per_gas.bits() == 0
        || limits.max_fee_per_gas.bits() > 256
        || limits.max_priority_fee_per_gas > limits.max_fee_per_gas
    {
        return None;
    }
    let (nonce, tip, fee) = if quote.worst_case_envelope {
        (
            rlp_u64_enc(u64::MAX),
            rlp_bytes(&[0xff; 32]),
            rlp_bytes(&[0xff; 32]),
        )
    } else {
        (
            rlp_u64_enc(limits.max_nonce),
            rlp_uint_enc(&limits.max_priority_fee_per_gas),
            rlp_uint_enc(&limits.max_fee_per_gas),
        )
    };
    let signed_bytes = 1 + rlp_list(&[
        rlp_u64_enc(limits.chain_id),
        nonce,
        tip,
        fee,
        rlp_u64_enc(gas),
        rlp_bytes(&[0; 20]),
        rlp_u64_enc(0),
        rlp_bytes(&vec![0; n]),
        rlp_list(&[]),
        rlp_u64_enc(1),
        rlp_bytes(&[0; 32]),
        rlp_bytes(&[0; 32]),
    ])
    .len();
    if signed_bytes > TX_BYTES.min(limits.signed_bytes) {
        return None;
    }
    let fee = &limits.max_fee_per_gas * gas;
    if limits
        .max_transaction_fee
        .as_ref()
        .is_some_and(|cap| fee > *cap)
    {
        return None;
    }
    Some((signed_bytes, fee))
}

#[derive(Clone, Copy)]
struct Span {
    pub start: usize,
    pub end: usize,
    claims: usize,
    /// How large the record can become when its proof is replaced and the deposit gets its block history witness.
    widest: usize,
}

/// The records of a lineage with the largest possible burn after them, or of a burn that is already `signed`.
fn prospective_run_spans(
    held: &[u8],
    token: &Token,
    additional: &[usize],
    signed: bool,
) -> (Vec<Span>, usize) {
    let mut spans = Vec::new();
    let mut pos = 14;
    let skip = |pos: &mut usize| {
        let len = u32::from_be_bytes(held[*pos..*pos + 4].try_into().unwrap()) as usize;
        *pos += 4 + len;
        len
    };
    for (index, level) in token.levels().enumerate() {
        let start = pos;
        let allocation = skip(&mut pos);
        let mint = skip(&mut pos);
        skip(&mut pos);
        pos += 8;
        let (claims, allocation) = if index == 0 {
            (2, HISTORY_WITNESS_BYTES)
        } else {
            (1, allocation)
        };
        spans.push(Span {
            start,
            end: pos,
            claims,
            widest: 20 + allocation + mint + MAX_MINT_PROOF,
        });
        for _ in &level.transfers {
            let start = pos;
            skip(&mut pos);
            spans.push(Span {
                start,
                end: pos,
                claims: 1,
                widest: ISSUER_TRANSFER_SPAN,
            });
        }
    }
    let burn = (!signed).then_some(ISSUER_TRANSFER_SPAN);
    for width in additional.iter().copied().chain(burn) {
        spans.push(Span {
            start: pos,
            end: pos + width,
            claims: 1,
            widest: width,
        });
        pos += width;
    }
    (spans, pos)
}

/// Before the burn: every record has to fit into a Run of its own at its largest size and worst page offset.
fn check_widest_records(
    spans: &[Span],
    calibration: &dyn RecoveryCalibration,
    limits: QuoteLimits<'_>,
    receipt_bytes: usize,
    batches: RunBatchPolicy,
) -> Result<()> {
    let total = spans.iter().map(|span| span.widest).sum::<usize>() + 14 + 4095;
    let mut grown = spans.to_vec();
    for (index, span) in spans.iter().enumerate() {
        let start = if index == 0 { 14 } else { 4095 };
        grown[index] = Span {
            start,
            end: start + span.widest,
            ..*span
        };
        if quote_run_cut(
            &grown,
            total.div_ceil(4096) * 4096,
            index..index + 1,
            calibration,
            limits,
            receipt_bytes,
            batches,
        )
        .is_none()
        {
            return fail_d(
                Rule::CapacityPreflight,
                "a record of this lineage could outgrow a Run of its own once its proof is replaced",
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunBatchPolicy {
    Native,
    IssuerSingle,
    #[cfg(feature = "host")]
    IssuerMeasured,
}

fn quote_run_cut(
    spans: &[Span],
    n: usize,
    cut: core::ops::Range<usize>,
    calibration: &dyn RecoveryCalibration,
    limits: QuoteLimits<'_>,
    receipt_bytes: usize,
    batches: RunBatchPolicy,
) -> Option<RecoveryQuote> {
    let (from, end) = (cut.start, cut.end);
    let legacy_issuer = batches == RunBatchPolicy::IssuerSingle;
    if legacy_issuer && from != 0 && end - from > ERC20_RESUME_OPERATIONS {
        return None;
    }
    let native = batches == RunBatchPolicy::Native;
    let mut prior_claims = if native {
        spans[..from].iter().map(|op| op.claims).sum::<usize>()
    } else {
        0
    };
    let mut opening = 0;
    for (prior, op) in spans.iter().enumerate().take(end).skip(from) {
        if native {
            // Sibling subtrees are disjoint, and each non-default sibling needs a prior leaf.
            opening += 32 + 32 * prior.min(256);
            for _ in 0..op.claims {
                // A present opening carries the old leaf, leaving one fewer leaf for siblings.
                opening += 34 + 32 * prior_claims.min(257);
                prior_claims += 1;
            }
        } else if legacy_issuer || end == from + 1 {
            opening += SPARSE + op.claims * (34 + SPARSE);
        } else {
            let sid = 32 + 32 * prior.min(256);
            let claim = 32 + 32 * (prior + 2).min(256);
            opening += sid + op.claims * (34 + claim);
        }
    }
    let shape = run_shape(
        spans,
        from,
        end,
        n,
        if from == 0 { 0 } else { receipt_bytes },
        opening,
    )?;
    quote_range(shape, usize::from(from != 0), calibration, limits)
}

fn quote_settlement_suffixes(
    batch: usize,
    width: usize,
    calibration: &dyn RecoveryCalibration,
    limits: QuoteLimits<'_>,
    receipt_bytes: usize,
) -> Option<RecoveryQuote> {
    let mut best: Option<RecoveryQuote> = None;
    for count in 0..batch {
        let quote = quote_range(
            gap_shape(RecoveryEntry::RedeemRecovered, count, width, receipt_bytes),
            1,
            calibration,
            limits,
        )?;
        if best
            .as_ref()
            .map_or(true, |previous| quote.fee > previous.fee)
        {
            best = Some(quote);
        }
    }
    best
}

#[cfg(feature = "host")]
pub(crate) struct AdmittedRecoveryGas {
    pub run: Vec<u64>,
    pub advance: u64,
    pub settle: u64,
}

#[cfg(feature = "host")]
pub(crate) struct RecoverySuffix<'a> {
    pub cuts: &'a [usize],
    pub completed_runs: usize,
    pub batch: usize,
    pub advances: u64,
    pub b1: bool,
    pub erc20: bool,
    /// The lineage already ends with its burn: the cuts belong to a later session on it.
    pub signed: bool,
}

/// Reconstruct the exact admission quote for a saved schedule without choosing different cut sizes.
#[cfg(feature = "host")]
pub(crate) fn admitted_recovery_gas(
    held: &[u8],
    suffix: RecoverySuffix<'_>,
    k: u64,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
) -> Result<AdmittedRecoveryGas> {
    // Reprice committed cuts with the declared payer terms, including ones signed by older wallets.
    let limits = QuoteLimits::declared(limits);
    let RecoverySuffix {
        cuts,
        completed_runs,
        batch,
        advances,
        b1,
        erc20,
        signed,
    } = suffix;
    let receipt_bytes = if b1 { B1_RECEIPT_BYTES } else { RECEIPT_BYTES };
    let token = decode_token(held)?;
    let (spans, n) = prospective_run_spans(held, &token, &[], signed);
    let mut from = 0;
    let mut run = Vec::new();
    for (index, &count) in cuts.iter().enumerate() {
        let end = from + count;
        if !(1..=16).contains(&count) || end > spans.len() {
            return fail_d(Rule::CapacityPreflight, "invalid admitted Run schedule");
        }
        if index >= completed_runs {
            let Some(quote) = quote_run_cut(
                &spans,
                n,
                from..end,
                calibration,
                limits,
                receipt_bytes,
                match (erc20, b1) {
                    (false, _) => RunBatchPolicy::Native,
                    (true, false) => RunBatchPolicy::IssuerSingle,
                    (true, true) => RunBatchPolicy::IssuerMeasured,
                },
            ) else {
                return fail_d(
                    Rule::CapacityPreflight,
                    "admitted Run cut is outside the release limits",
                );
            };
            run.push(quote.gas);
        }
        from = end;
    }
    if from != spans.len() || !(1..=1024).contains(&batch) {
        return fail_d(
            Rule::CapacityPreflight,
            "invalid admitted recovery schedule",
        );
    }
    let width = gap_proof_len(k);
    let advance = if advances == 0 {
        0
    } else {
        let mut gas = 0;
        for count in (if b1 { 1 } else { batch })..=batch {
            let Some(quote) = quote_range(
                gap_shape(RecoveryEntry::AdvanceGaps, count, width, receipt_bytes),
                1,
                calibration,
                limits,
            ) else {
                return fail_d(
                    Rule::CapacityPreflight,
                    "admitted gap batch is outside the release limits",
                );
            };
            gas = gas.max(quote.gas);
        }
        gas
    };
    let Some(settle) = quote_settlement_suffixes(batch, width, calibration, limits, receipt_bytes)
    else {
        return fail_d(
            Rule::CapacityPreflight,
            "admitted settlement suffix is outside the release limits",
        );
    };
    Ok(AdmittedRecoveryGas {
        run,
        advance,
        settle: settle.gas,
    })
}

/// Plan the Runs of a session again for the signed burn it carries, with the scheduler, calibration and transaction limits of the
/// return's plan. The release's bound on the number of Runs is for new burns. This one has to finish, whatever number it takes.
#[cfg(feature = "host")]
pub(crate) fn plan_session_runs(
    burned: &[u8],
    b1: bool,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
    batches: RunBatchPolicy,
) -> Result<Vec<usize>> {
    let (limits, receipt_bytes, batches) = match (b1, batches) {
        (true, batches) => (QuoteLimits::portable(limits), B1_RECEIPT_BYTES, batches),
        (false, RunBatchPolicy::Native) => (
            QuoteLimits::declared(limits),
            RECEIPT_BYTES,
            RunBatchPolicy::Native,
        ),
        (false, _) => (
            QuoteLimits::declared(limits),
            RECEIPT_BYTES,
            RunBatchPolicy::IssuerSingle,
        ),
    };
    let (spans, n) = prospective_run_spans(burned, &decode_token(burned)?, &[], true);
    let quoted = |from, end| {
        quote_run_cut(
            &spans,
            n,
            from..end,
            calibration,
            limits,
            receipt_bytes,
            batches,
        )
    };
    let run = if b1 {
        quote_b1_run_schedule(spans.len(), quoted, batches)?
    } else {
        schedule_recovery_runs(spans.len(), quoted)?
    };
    Ok(run.iter().map(|quote| quote.shape.operations).collect())
}

/// The whole recovered route of a qualified return, with every call at its admitted gas limit.
#[cfg(feature = "host")]
pub(crate) struct QualifiedRoute {
    pub run: Vec<RecoveryQuote>,
    pub advance: RecoveryQuote,
    pub settle: RecoveryQuote,
}

#[cfg(feature = "host")]
pub(crate) fn qualified_lineage_counts(token: &Token) -> (usize, usize, usize) {
    let splits = token.ancestors.len();
    let recorded: usize = token.levels().map(|level| level.transfers.len()).sum();
    let transfers = recorded.saturating_sub(splits);
    (transfers, splits, transfers + 2 * splits + 2)
}

/// Refuse a held token outside the qualified lineage and receipt class. Returns its operation count after the burn.
#[cfg(feature = "host")]
pub(crate) fn check_qualified_lineage(token: &Token, erc20: bool) -> Result<usize> {
    let (transfers, splits, operations) = qualified_lineage_counts(token);
    if token
        .ancestors
        .iter()
        .any(|ancestor| ancestor.transfers.is_empty())
        || transfers > MAX_QUALIFIED_TRANSFERS
        || splits > MAX_QUALIFIED_SPLITS
        || operations > MAX_QUALIFIED_OPERATIONS
    {
        if erc20 {
            return fail_d(Rule::CapacityPreflight, alloc::format!("issuer lineage exceeds the recovery class ({transfers} transfers, {splits} splits, {operations} operations)"));
        }
        return fail_d(
            Rule::CapacityPreflight,
            "lineage exceeds the qualified asset class",
        );
    }
    let root = token.ancestors.first().unwrap_or(&token.part);
    let Some(reason) = root
        .mint
        .justification
        .as_deref()
        .filter(|reason| reason.len() <= 26_571)
    else {
        return fail_d(
            Rule::CapacityPreflight,
            "root receipt reason exceeds the qualified class",
        );
    };
    let proof = decode_receipt_backing(reason)?.proof;
    if encode_deposit_proof(&proof).len() > B1_RECEIPT_BYTES
        || proof.header.len() > 637
        || proof.uc.len() > 16_384
        || proof.nodes.is_empty()
        || proof.nodes.len() > 11
        || proof.nodes.last().is_some_and(|node| node.len() > 4096)
        || proof
            .nodes
            .iter()
            .take(proof.nodes.len() - 1)
            .any(|node| node.len() > 532)
    {
        return fail_d(
            Rule::CapacityPreflight,
            "receipt proof exceeds the qualified class",
        );
    }
    check_issuer_authority_width(&proof.uc)?;
    for level in token.levels() {
        for proof in core::iter::once(&level.mint_proof).chain(&level.proofs) {
            check_issuer_authority_width(&proof.uc)?;
        }
    }
    Ok(operations)
}

#[cfg(feature = "host")]
fn check_issuer_authority_width(raw: &[u8]) -> Result<()> {
    let node = scan_native(raw)?;
    let uc = array(tag_content(&node, 39001)?, 7)?;
    let shard = array(tag_content(&uc[4], 39003)?, 3)?;
    let tree = array(tag_content(&uc[5], 39004)?, 3)?;
    let seal = array(tag_content(&uc[6], 39005)?, 8)?;
    let sigs = &seal[7].kids;
    if raw.len() > super::trust::MAX_B1_UC_BYTES
        || shard[2].kids.len() > 256
        || tree[2].kids.len() > 32
        || sigs.len() > 32
    {
        return fail_d(
            Rule::CapacityPreflight,
            "certificate path or quorum exceeds the qualified class",
        );
    }
    if sigs
        .chunks(2)
        .any(|pair| pair.len() != 2 || pair[0].arg > 128 || pair[1].arg != 65)
    {
        return fail_d(
            Rule::CapacityPreflight,
            "certificate signer width exceeds the qualified class",
        );
    }
    Ok(())
}

#[cfg(feature = "host")]
pub(crate) fn check_circulation_run_widths(
    held: &[u8],
    token: &Token,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
    max_runs: usize,
    batches: RunBatchPolicy,
    additional: &[usize],
) -> Result<usize> {
    let limits = QuoteLimits::portable(limits);
    let (spans, n) = prospective_run_spans(held, token, additional, false);
    let maximum = if batches == RunBatchPolicy::IssuerSingle {
        MAX_QUALIFIED_OPERATIONS.min(max_runs)
    } else {
        MAX_QUALIFIED_OPERATIONS
    };
    if spans.len() > maximum {
        return fail_d(
            Rule::CapacityPreflight,
            alloc::format!(
                "{} recovery operations would exceed the limit of {maximum}",
                spans.len()
            ),
        );
    }
    let quote = |spans: &[Span], n, from, end, batches| {
        quote_run_cut(
            spans,
            n,
            from..end,
            calibration,
            limits,
            B1_RECEIPT_BYTES,
            batches,
        )
    };
    if let Some(&width) = additional.iter().max() {
        let last = spans.len() - 1;
        let mut future = spans.clone();
        future[last] = Span {
            start: 4095,
            end: 4095 + width.max(ISSUER_TRANSFER_SPAN),
            claims: 1,
            widest: width,
        };
        if quote(&future, n.div_ceil(4096) * 4096, last, last + 1, batches).is_none() {
            return fail_d(
                Rule::CapacityPreflight,
                "a future recovery operation could exceed the measured Run width",
            );
        }
    }
    let runs = quote_b1_run_schedule(
        spans.len(),
        |from, end| quote(&spans, n, from, end, batches),
        batches,
    )?
    .len();
    if runs > max_runs {
        return fail_d(
            Rule::CapacityPreflight,
            "no complete Run schedule within the release limit",
        );
    }
    Ok(runs)
}

/// Price a return whose burn is not signed yet. A constrained cut can change page alignment at its successor, so
/// the schedule with the fewest calls is chosen over all cuts.
#[cfg(feature = "host")]
pub(crate) fn quote_qualified_recovery(
    held: &[u8],
    token: &Token,
    k: u64,
    batch: usize,
    calibration: &dyn RecoveryCalibration,
    limits: &RecoveryLimits,
    batches: RunBatchPolicy,
) -> Result<QualifiedRoute> {
    let limits = QuoteLimits::portable(limits);
    let (spans, n) = prospective_run_spans(held, token, &[], false);
    let quoted = |from, end| {
        quote_run_cut(
            &spans,
            n,
            from..end,
            calibration,
            limits,
            B1_RECEIPT_BYTES,
            batches,
        )
    };
    let run = quote_b1_run_schedule(spans.len(), quoted, batches)?;
    check_widest_records(&spans, calibration, limits, B1_RECEIPT_BYTES, batches)?;
    let width = gap_proof_len(k);
    let mut advance: Option<RecoveryQuote> = None;
    for gaps in 1..=batch {
        let Some(quote) = quote_range(
            gap_shape(RecoveryEntry::AdvanceGaps, gaps, width, B1_RECEIPT_BYTES),
            1,
            calibration,
            limits,
        ) else {
            return fail_d(
                Rule::CapacityPreflight,
                "unqualified full or short Advance or settlement suffix",
            );
        };
        if advance
            .as_ref()
            .map_or(true, |highest| quote.fee > highest.fee)
        {
            advance = Some(quote);
        }
    }
    let settle = quote_settlement_suffixes(batch, width, calibration, limits, B1_RECEIPT_BYTES);
    let (Some(advance), Some(settle)) = (advance, settle) else {
        return fail_d(
            Rule::CapacityPreflight,
            "unqualified full or short Advance or settlement suffix",
        );
    };
    Ok(QualifiedRoute {
        run,
        advance,
        settle,
    })
}

fn schedule_recovery_runs(
    count: usize,
    quoted: impl Fn(usize, usize) -> Option<RecoveryQuote>,
) -> Result<Vec<RecoveryQuote>> {
    if (0..count).any(|i| quoted(i, i + 1).is_none()) {
        return fail_d(Rule::CapacityPreflight, "indivisible run operation");
    }
    let mut run = Vec::new();
    let mut from = 0;
    while from < count {
        let (end, quote) = ((from + 1)..=(from + MAX_RUN_OPERATIONS).min(count))
            .rev()
            .find_map(|end| quoted(from, end).map(|quote| (end, quote)))
            .expect("every operation fits alone");
        run.push(quote);
        from = end;
    }
    Ok(run)
}

#[cfg(feature = "host")]
fn quote_b1_run_schedule(
    count: usize,
    quoted: impl Fn(usize, usize) -> Option<RecoveryQuote>,
    batches: RunBatchPolicy,
) -> Result<Vec<RecoveryQuote>> {
    let mut best: Vec<Option<(usize, RecoveryQuote)>> = (0..count).map(|_| None).collect();
    let mut single_gas = vec![0; count + 1];
    for from in (0..count).rev() {
        let Some(single) = quoted(from, from + 1) else {
            return fail_d(Rule::CapacityPreflight, "indivisible Run operation");
        };
        single_gas[from] = single.gas + single_gas[from + 1];
        let mut single = Some(single);
        let last = if batches == RunBatchPolicy::IssuerSingle {
            from + 1
        } else {
            count.min(from + MAX_RUN_OPERATIONS)
        };
        for end in (from + 1..=last).rev() {
            let successor = if end == count {
                0
            } else {
                match &best[end] {
                    Some((calls, _)) => *calls,
                    None => continue,
                }
            };
            if best[from]
                .as_ref()
                .is_some_and(|(calls, _)| *calls <= successor + 1)
            {
                continue;
            }
            let quote = if end == from + 1 {
                single.take()
            } else {
                quoted(from, end)
            };
            if let Some(quote) = quote {
                // An issuer batch must save calls without raising the previous single-Run reserve.
                if batches == RunBatchPolicy::IssuerMeasured
                    && quote.gas > single_gas[from] - single_gas[end]
                {
                    continue;
                }
                best[from] = Some((successor + 1, quote));
            }
        }
    }
    let mut run = Vec::new();
    let mut cursor = 0;
    while let Some(Some((_, quote))) = best.get_mut(cursor).map(Option::take) {
        cursor += quote.shape.operations;
        run.push(quote);
    }
    if cursor != count || run.is_empty() {
        return fail_d(
            Rule::CapacityPreflight,
            "no complete Run schedule within the admitted limits",
        );
    }
    Ok(run)
}

pub(crate) fn check_recovery_calibration(
    cfg: &Config,
    deployment: &RecoveryDeployment,
    calibration: &dyn RecoveryCalibration,
    chain_id: u64,
) -> Result<()> {
    if !deployment.matches_config(cfg)
        || deployment.pins != calibration.pins()
        || deployment.runtime_hash != calibration.runtime_hash()
        || deployment.vault_runtime_hash.is_none()
        || deployment.vault_runtime_hash != calibration.vault_runtime_hash()
        || cfg.chain_id != chain_id
    {
        return fail_d(Rule::CapacityPreflight, "unqualified recovery deployment");
    }
    Ok(())
}

fn calldata_size(payload: usize) -> usize {
    68 + payload.div_ceil(32) * 32
}

fn run_shape(
    spans: &[Span],
    from: usize,
    end: usize,
    n: usize,
    receipt_bytes: usize,
    opening_bytes: usize,
) -> Option<RecoveryShape> {
    if end <= from || end - from > 16 {
        return None;
    }
    let first = if from == 0 {
        0
    } else {
        spans[from].start / 4096
    };
    let last = (spans[end - 1].end - 1) / 4096;
    let pages = last - first + 1;
    if pages > 32 {
        return None;
    }
    let depth = n.div_ceil(4096).next_power_of_two().trailing_zeros() as usize;
    let page_bytes = ((last + 1) * 4096).min(n) - first * 4096 + pages * (8 + 32 * depth);
    let prefix = if from == 0 {
        0
    } else {
        290 + 4 + receipt_bytes
    };
    Some(RecoveryShape {
        entry: RecoveryEntry::Run,
        operations: end - from,
        pages,
        gaps: 0,
        receipt_bytes,
        opening_bytes,
        calldata_bytes: calldata_size(
            42 + 1 + prefix + 1 + page_bytes + 1 + end - from + opening_bytes,
        ),
    })
}

fn gap_shape(
    entry: RecoveryEntry,
    gaps: usize,
    width: usize,
    receipt_bytes: usize,
) -> RecoveryShape {
    RecoveryShape {
        entry,
        operations: 0,
        pages: 0,
        gaps,
        receipt_bytes,
        opening_bytes: 0,
        calldata_bytes: calldata_size(
            42 + 1 + 4 + receipt_bytes + 2 + if gaps == 0 { 0 } else { 32 } + gaps * width,
        ),
    }
}

#[derive(Clone)]
pub struct RecoveryBacklog {
    pub signed_start: u64,
    pub observed: u64,
    pub during_progress: u64,
    /// Sustained peak count over elapsed_ms, for telemetry.
    pub peak_seals: u64,
    pub elapsed_ms: u64,
    pub receipt_p99_ms: u64,
    /// Qualified maximum arrivals, including bursts, before the next usable advance proof.
    pub advance_peak_seals: u64,
    /// Qualified time from sealing the final endpoint, including proof retrieval, through settlement inclusion.
    pub final_inclusion_ms: u64,
    /// Qualified maximum arrivals, including bursts, in any final_inclusion_ms window.
    pub final_peak_seals: u64,
    /// Service horizon for the holder, progress, Advance and final windows.
    pub qualified_for_ms: u64,
    pub holder_window_ms: u64,
    pub holder_window_seals: u64,
    pub progress_window_ms: u64,
}

/// Price the initial backlog or only the remaining work from an authenticated checkpoint.
pub fn recovery_catch_up_calls(
    batch: usize,
    backlog: &RecoveryBacklog,
    remaining: Option<(u64, u64, u64)>,
) -> Result<u64> {
    let b = backlog.advance_peak_seals;
    if !(1..=1024).contains(&batch) || batch as u64 <= b {
        return fail_d(
            Rule::CapacityPreflight,
            "insufficient certified catch-up rate",
        );
    }
    if backlog.holder_window_seals > 64
        || backlog.receipt_p99_ms == 0
        || backlog.final_inclusion_ms == 0
        || backlog.final_peak_seals > 1
    {
        return fail_d(
            Rule::CapacityPreflight,
            "unqualified holder or final window",
        );
    }
    let (start, target, elapsed) = match remaining {
        Some((covered, observed, progress_end)) => (
            covered,
            u128::from(covered.max(observed).max(progress_end)),
            0,
        ),
        None => (
            backlog.signed_start,
            u128::from(backlog.observed.max(backlog.signed_start))
                + u128::from(backlog.during_progress)
                + 64,
            u128::from(backlog.holder_window_ms) + u128::from(backlog.progress_window_ms),
        ),
    };
    if target > u128::from(MAX_SEGMENT) {
        return fail_d(Rule::CapacityPreflight, "unqualified backlog");
    }
    let calls = (target as u64 - start).div_ceil(batch as u64 - b);
    if target + u128::from(calls) * u128::from(b) + u128::from(backlog.final_peak_seals)
        > u128::from(MAX_SEGMENT)
        || elapsed
            + u128::from(calls) * u128::from(backlog.receipt_p99_ms)
            + u128::from(backlog.final_inclusion_ms)
            > u128::from(backlog.qualified_for_ms)
    {
        return fail_d(Rule::CapacityPreflight, "unqualified catch-up horizon");
    }
    Ok(calls)
}
pub struct RecoveryAdmission {
    pub run: Vec<RecoveryQuote>,
    pub advance: RecoveryQuote,
    pub advance_calls: u64,
    pub settlement_max_gaps: usize,
    pub settle: RecoveryQuote,
    pub total_fee: BigUint,
    pub prior_attempts: u64,
}

/// Qualified upper time bounds, in milliseconds, through inclusion and usable proof.
#[derive(Clone)]
pub struct Erc20SigningBounds {
    pub fee_window_ms: u64,
    /// Includes burn and Run certification, covered restores and any delay before fallback.
    pub progress_window_ms: u64,
    /// Maximum sequential Run certificates covered by the progress and arrival bounds.
    pub max_run_calls: usize,
    /// Worst time to a usable advance proof, over which advance_peak_seals is bounded.
    pub advance_window_ms: u64,
}

pub struct Erc20OrdinaryBound {
    pub gas: u64,
    pub calldata_bytes: usize,
    pub attempts_before_fallback: u64,
    pub inclusion_ms: u64,
}

pub fn erc20_signing_reserve(
    recovery_fee: BigUint,
    run_calls: usize,
    calls: u64,
    backlog: &RecoveryBacklog,
    limits: &RecoveryLimits,
    bounds: &Erc20SigningBounds,
    ordinary: Option<&Erc20OrdinaryBound>,
) -> Result<(BigUint, u64)> {
    if limits.max_fee_per_gas.bits() == 0
        || limits.max_fee_per_gas.bits() > 256
        || limits.max_priority_fee_per_gas > limits.max_fee_per_gas
    {
        return fail_d(Rule::CapacityPreflight, "invalid ERC20 fee limits");
    }
    if bounds.fee_window_ms == 0
        || bounds.progress_window_ms == 0
        || bounds.advance_window_ms < backlog.receipt_p99_ms
        || bounds.advance_window_ms == 0
    {
        return fail_d(
            Rule::CapacityPreflight,
            "unqualified ERC20 fee or inclusion windows",
        );
    }
    if bounds.max_run_calls == 0 || run_calls > bounds.max_run_calls {
        return fail_d(
            Rule::CapacityPreflight,
            "Run schedule exceeds the qualified progress window",
        );
    }
    let continuation_ms = u128::from(calls) * u128::from(bounds.advance_window_ms)
        + u128::from(backlog.final_inclusion_ms);
    let duration_ms = continuation_ms
        .saturating_add(u128::from(backlog.holder_window_ms))
        .saturating_add(u128::from(bounds.progress_window_ms));
    if duration_ms > u128::from(backlog.qualified_for_ms)
        || duration_ms > u128::from(bounds.fee_window_ms)
    {
        return fail_d(Rule::CapacityPreflight, "unqualified ERC20 signing horizon");
    }
    let (total_fee, prior_attempts) = if let Some(ordinary) = ordinary {
        let attempts = ordinary.attempts_before_fallback;
        if attempts == 0
            || ordinary.inclusion_ms == 0
            || u128::from(attempts) * u128::from(ordinary.inclusion_ms)
                > u128::from(bounds.progress_window_ms)
        {
            return fail_d(Rule::CapacityPreflight, "unqualified ordinary retry window");
        }
        let Some((_, fee)) = quote_erc20_call(ordinary.calldata_bytes, ordinary.gas, limits) else {
            return fail_d(
                Rule::CapacityPreflight,
                "ordinary call is outside the ERC20 admission limits",
            );
        };
        let retries = &fee * attempts;
        (recovery_fee.max(fee) + retries, attempts)
    } else {
        (recovery_fee, 0)
    };
    if total_fee > limits.fee_budget {
        return fail_d(
            Rule::CapacityPreflight,
            "insufficient authorized fee budget",
        );
    }
    if total_fee > limits.balance {
        return fail_d(Rule::CapacityPreflight, "insufficient free payer balance");
    }
    Ok((total_fee, prior_attempts))
}

pub struct AdmissionContext<'a> {
    pub gamma: &'a [u8],
    pub trust: &'a TrustInput,
    pub params: &'a Params,
    pub deployment: &'a RecoveryDeployment,
    pub calibration: &'a dyn RecoveryCalibration,
    pub limits: &'a RecoveryLimits,
}

/// Price the hypothetical terminal pair at its decoder cap and worst future predecessor and map openings.
pub fn preflight_recovery(
    ctx: &AdmissionContext<'_>,
    held: &[u8],
    backlog: &RecoveryBacklog,
    starting_seal: Option<&[u8]>,
) -> Result<RecoveryAdmission> {
    preflight_recovery_with_signing_bounds(ctx, held, backlog, starting_seal, None, None)
}

pub fn preflight_recovery_with_signing_bounds(
    ctx: &AdmissionContext<'_>,
    held: &[u8],
    backlog: &RecoveryBacklog,
    starting_seal: Option<&[u8]>,
    bounds: Option<&Erc20SigningBounds>,
    ordinary: Option<&Erc20OrdinaryBound>,
) -> Result<RecoveryAdmission> {
    let cfg = decode_config(ctx.gamma, ctx.params)?;
    let erc20 = cfg.erc20.is_some();
    check_recovery_calibration(&cfg, ctx.deployment, ctx.calibration, ctx.limits.chain_id)?;
    let domain = domain_of(ctx.gamma);
    let token = decode_token(held)?;
    verify_held(&cfg, &domain, ctx.trust, &token)?;
    let seal = starting_seal
        .map(|r| verify_seal_receipt(&cfg, &domain, ctx.trust, r))
        .transpose()?;
    if burn_index(&cfg, &domain, seal.as_ref()).0 != backlog.signed_start {
        return fail_d(Rule::CapacityPreflight, "unauthenticated signed start");
    }
    let (spans, n) = prospective_run_spans(held, &token, &[], false);
    let limits = QuoteLimits::declared(ctx.limits);
    let batches = if erc20 {
        RunBatchPolicy::IssuerSingle
    } else {
        RunBatchPolicy::Native
    };
    let run = schedule_recovery_runs(spans.len(), |from, end| {
        quote_run_cut(
            &spans,
            n,
            from..end,
            ctx.calibration,
            limits,
            RECEIPT_BYTES,
            batches,
        )
    })?;
    check_widest_records(&spans, ctx.calibration, limits, RECEIPT_BYTES, batches)?;
    let Some(last) = backlog
        .observed
        .max(backlog.signed_start)
        .checked_add(backlog.during_progress)
        .and_then(|x| x.checked_add(64))
    else {
        return fail_d(Rule::CapacityPreflight, "unqualified backlog");
    };
    if last > MAX_SEGMENT {
        return fail_d(Rule::CapacityPreflight, "unqualified backlog");
    }
    let need = last - backlog.signed_start;
    let width = gap_proof_len(cfg.k);
    let gap = |count| {
        quote_range(
            gap_shape(RecoveryEntry::AdvanceGaps, count, width, RECEIPT_BYTES),
            1,
            ctx.calibration,
            QuoteLimits::declared(ctx.limits),
        )
    };
    if gap(1).is_none() {
        return fail_d(Rule::CapacityPreflight, "indivisible gap operation");
    }
    let Some((q, advance)) = (1..=need.min(1024) as usize)
        .rev()
        .find_map(|q| gap(q).map(|quote| (q, quote)))
    else {
        return fail_d(
            Rule::CapacityPreflight,
            "insufficient certified catch-up rate",
        );
    };
    let advance_calls = recovery_catch_up_calls(q, backlog, None)?;
    // Every suffix smaller than the advance batch may be needed at settlement.
    let Some(settle) = quote_settlement_suffixes(
        q,
        width,
        ctx.calibration,
        QuoteLimits::declared(ctx.limits),
        RECEIPT_BYTES,
    ) else {
        return fail_d(Rule::CapacityPreflight, "unqualified settlement suffix");
    };
    let mut total_fee = &settle.fee + &advance.fee * advance_calls;
    for quote in &run {
        total_fee += &quote.fee;
    }
    let (total_fee, prior_attempts) = if erc20 {
        let Some(bounds) = bounds else {
            return fail_d(
                Rule::CapacityPreflight,
                "unqualified ERC20 fee or inclusion windows",
            );
        };
        erc20_signing_reserve(
            total_fee,
            run.len(),
            advance_calls,
            backlog,
            ctx.limits,
            bounds,
            ordinary,
        )?
    } else {
        (total_fee, 0)
    };
    if total_fee > ctx.limits.fee_budget || total_fee > ctx.limits.balance {
        return fail_d(Rule::CapacityPreflight, "insufficient recovery fee budget");
    }
    Ok(RecoveryAdmission {
        run,
        advance,
        advance_calls,
        settlement_max_gaps: q - 1,
        settle,
        total_fee,
        prior_attempts,
    })
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;

    struct Rows(Vec<RecoveryCalibrationRange>);
    impl RecoveryCalibration for Rows {
        fn pins(&self) -> [u8; 32] {
            [0; 32]
        }
        fn runtime_hash(&self) -> [u8; 32] {
            [0; 32]
        }
        fn ranges(&self) -> &[RecoveryCalibrationRange] {
            &self.0
        }
    }

    /// The first record fits into 12 pages with the longest proof, and into 13 with the block history witness too. A later record needs 12.
    #[test]
    fn a_return_is_only_priced_when_each_record_fits_alone_at_its_largest_size() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../protocol/vectors/nb2-fresh-history-v1/transcripts/shared-claim/evidence.bin",
        );
        let mut token = decode_token(&std::fs::read(path).unwrap()).unwrap();
        token.part.transfers.truncate(1);
        token.part.transfers_raw.truncate(1);
        token.part.proofs.truncate(1);
        assert!(token.ancestors.is_empty());
        token.part.allocation.clear();
        // only the length of the record counts here
        token.part.mint_raw = vec![0; 12 * 4096 - 34 - MAX_MINT_PROOF - 500];
        let held = super::super::token::encode_token(&token);
        let limits = RecoveryLimits {
            gas: GAS_LIMIT,
            calldata_bytes: CALLDATA_BYTES,
            signed_bytes: TX_BYTES,
            chain_id: 3,
            max_nonce: 255,
            max_fee_per_gas: 10u8.into(),
            max_priority_fee_per_gas: 1u8.into(),
            max_transaction_fee: None,
            balance: 0u8.into(),
            fee_budget: 0u8.into(),
        };
        let quote = |first: usize, later: usize| {
            let row =
                |entry, operations, gaps, pages, receipt_bytes: usize| RecoveryCalibrationRange {
                    min_receipt_bytes: receipt_bytes.min(1),
                    max: RecoveryShape {
                        entry,
                        operations,
                        gaps,
                        pages,
                        receipt_bytes,
                        calldata_bytes: CALLDATA_BYTES,
                        opening_bytes: CALLDATA_BYTES,
                    },
                    execution: 1_000_000,
                };
            let rows = Rows(vec![
                row(RecoveryEntry::Run, 1, 0, first, 0),
                row(RecoveryEntry::Run, 1, 0, later, B1_RECEIPT_BYTES),
                row(RecoveryEntry::AdvanceGaps, 0, 1, 0, B1_RECEIPT_BYTES),
                row(RecoveryEntry::RedeemRecovered, 0, 0, 0, B1_RECEIPT_BYTES),
            ]);
            quote_qualified_recovery(&held, &token, 64, 1, &rows, &limits, RunBatchPolicy::Native)
                .map(|route| route.run.len())
        };
        assert_eq!(quote(13, 12).unwrap(), 3);
        for (first, later) in [(12, 12), (13, 11)] {
            let error = quote(first, later).err().unwrap().to_string();
            assert!(error.contains("outgrow a Run of its own"), "{error}");
        }
    }

    #[test]
    fn native_quotes_fit_shared_lineage_opening_widths() {
        use super::super::token::encode_token;

        struct Calibration(RecoveryCalibrationRange);
        impl RecoveryCalibration for Calibration {
            fn pins(&self) -> [u8; 32] {
                [0; 32]
            }
            fn runtime_hash(&self) -> [u8; 32] {
                [0; 32]
            }
            fn ranges(&self) -> &[RecoveryCalibrationRange] {
                core::slice::from_ref(&self.0)
            }
        }

        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/nb2-native-return-widths.json"
        ))
        .unwrap();
        let limit = RecoveryLimits {
            gas: GAS_LIMIT,
            calldata_bytes: CALLDATA_BYTES,
            signed_bytes: TX_BYTES,
            chain_id: 3,
            max_nonce: 255,
            max_fee_per_gas: 10u8.into(),
            max_priority_fee_per_gas: 1u8.into(),
            max_transaction_fee: None,
            balance: 0u8.into(),
            fee_budget: 0u8.into(),
        };
        let limits = QuoteLimits::portable(&limit);
        for case in vectors["runs"].as_array().unwrap() {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../protocol/vectors/nb2-fresh-history-v1/transcripts")
                .join(case["transcript"].as_str().unwrap())
                .join("evidence.bin");
            let mut token = decode_token(&std::fs::read(path).unwrap()).unwrap();
            token.part.transfers.pop().unwrap();
            token.part.transfers_raw.pop().unwrap();
            token.part.proofs.pop().unwrap();
            let held = encode_token(&token);
            let (spans, width) = prospective_run_spans(&held, &token, &[], false);
            for cut in case["cuts"].as_array().unwrap() {
                let number = |name| cut[name].as_u64().unwrap() as usize;
                let from = number("fromOp");
                let count = number("count");
                let openings = number("quotedOpenings");
                let range = RecoveryCalibrationRange {
                    min_receipt_bytes: usize::from(from != 0),
                    max: RecoveryShape {
                        entry: RecoveryEntry::Run,
                        calldata_bytes: CALLDATA_BYTES,
                        operations: count,
                        pages: 32,
                        gaps: 0,
                        receipt_bytes: RECEIPT_BYTES,
                        opening_bytes: openings,
                    },
                    execution: 1_000_000,
                };
                let quote = |range| {
                    quote_run_cut(
                        &spans,
                        width,
                        from..from + count,
                        &Calibration(range),
                        limits,
                        RECEIPT_BYTES,
                        RunBatchPolicy::Native,
                    )
                };
                assert_eq!(
                    quote(range).unwrap().shape.opening_bytes,
                    openings,
                    "{case}"
                );
                let mut narrow = range;
                narrow.max.opening_bytes -= 1;
                assert!(quote(narrow).is_none());
            }
        }
    }

    #[test]
    fn calibrated_issuer_resume_reserves_full_signed_width() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/erc20-admission/batch-signed-bytes.json"
        )))
        .unwrap();
        let payer = &fixture["payer"];
        let decimal = |name| payer[name].as_str().unwrap().parse::<u64>().unwrap();
        let cap = payer["signedBytes"].as_u64().unwrap() as usize;
        let mut limits = RecoveryLimits {
            gas: GAS_LIMIT,
            calldata_bytes: CALLDATA_BYTES,
            signed_bytes: cap,
            chain_id: decimal("chainId"),
            max_nonce: decimal("maxNonce"),
            max_fee_per_gas: decimal("maxFeePerGas").into(),
            max_priority_fee_per_gas: decimal("maxPriorityFeePerGas").into(),
            max_transaction_fee: None,
            balance: 0u8.into(),
            fee_budget: 0u8.into(),
        };
        struct Calibration(RecoveryCalibrationRange, u64, usize);
        impl RecoveryCalibration for Calibration {
            fn pins(&self) -> [u8; 32] {
                [0; 32]
            }
            fn runtime_hash(&self) -> [u8; 32] {
                [0; 32]
            }
            fn ranges(&self) -> &[RecoveryCalibrationRange] {
                core::slice::from_ref(&self.0)
            }
            fn row_limits(&self, _: usize) -> Option<(u64, usize)> {
                Some((self.1, self.2))
            }
        }
        let shape = |value: &serde_json::Value| {
            let number = |name| value[name].as_u64().unwrap() as usize;
            RecoveryShape {
                entry: RecoveryEntry::Run,
                operations: number("operations"),
                pages: number("pages"),
                calldata_bytes: number("calldataBytes"),
                receipt_bytes: number("receiptBytes"),
                opening_bytes: number("openingBytes"),
                gaps: number("gaps"),
            }
        };
        for resume in fixture["resumes"].as_array().unwrap() {
            let row = &resume["row"];
            let calibration = Calibration(
                RecoveryCalibrationRange {
                    min_receipt_bytes: row["minReceiptBytes"].as_u64().unwrap() as usize,
                    max: shape(&row["max"]),
                    execution: row["execution"].as_str().unwrap().parse().unwrap(),
                },
                row["maxGas"].as_str().unwrap().parse().unwrap(),
                row["maxSignedBytes"].as_u64().unwrap() as usize,
            );
            let packet = shape(&resume["shape"]);
            let width = resume["portableBytes"].as_u64().unwrap() as usize;
            let gas = resume["gas"].as_str().unwrap().parse::<u64>().unwrap();
            let quote = |caps: &RecoveryLimits, portable| {
                quote_range(
                    packet,
                    1,
                    &calibration,
                    QuoteLimits {
                        payer: caps,
                        worst_case_envelope: portable,
                    },
                )
            };
            limits.signed_bytes = width;
            let exact = quote(&limits, true).unwrap();
            assert_eq!(exact.signed_bytes, width);
            assert_eq!(exact.gas, gas);
            assert_eq!(exact.fee, &limits.max_fee_per_gas * gas);
            limits.signed_bytes = width - 1;
            assert!(quote(&limits, true).is_none());
            limits.signed_bytes = cap;
            if let Some(declared) = resume["declaredBytes"].as_u64() {
                assert!(quote(&limits, true).is_none());
                let previously_admitted = quote(&limits, false).unwrap();
                assert_eq!(previously_admitted.signed_bytes, declared as usize);
                assert_eq!(previously_admitted.fee, exact.fee);
            } else {
                assert!(quote(&limits, true).is_some());
            }
        }
    }

    #[test]
    fn issuer_batch_schedule_uses_the_shared_fee_and_compatibility_cases() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/erc20-admission/batch-schedule.json"
        )))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let operations = case["operations"].as_u64().unwrap() as usize;
            let quoted = |from: usize, end: usize| {
                let count = end - from;
                if from == 0 && count > 1 && case["startRequiresSingle"].as_bool() == Some(true) {
                    return None;
                }
                let gas = case["batchGas"][count.to_string()].as_u64()?;
                Some(RecoveryQuote {
                    shape: RecoveryShape {
                        entry: RecoveryEntry::Run,
                        operations: count,
                        calldata_bytes: 68,
                        pages: 1,
                        gaps: 0,
                        receipt_bytes: usize::from(from != 0),
                        opening_bytes: 0,
                    },
                    gas,
                    signed_bytes: 100,
                    fee: gas.into(),
                })
            };
            for (policy, expected) in [
                (RunBatchPolicy::IssuerSingle, "legacyCuts"),
                (RunBatchPolicy::IssuerMeasured, "measuredCuts"),
            ] {
                let actual = quote_b1_run_schedule(operations, quoted, policy).unwrap();
                let cuts = actual
                    .iter()
                    .map(|q| q.shape.operations)
                    .collect::<Vec<_>>();
                assert_eq!(serde_json::json!(cuts), case[expected]);
            }
        }
    }
}
