//! The SDK's aggregator client behind the plug-in's [`Aggregator`] seam (`aggregator.ts`): submit, then wait for the certified
//! proof of exactly this request. The transport is the SDK's caller-supplied [`AggregatorClient`] (its `http` feature, or the
//! wallet's own); the verifier never uses this module.
//!
//! Resubmitting the same signed request must be harmless, as in the TypeScript adapter, which accepts the aggregator's
//! "already submitted" and "state ID queued" answers. The SDK's plain `submit_certification_request` reports both as errors,
//! so a failed submission is followed by the same wait for the proof: a proof certifying exactly this request is accepted, a
//! proof of other data is refused, and the submission error is reported only when a read says no proof exists (a wait that
//! merely times out is `Unconfirmed`, as for an accepted submission). A read of the proof that
//! fails with anything but "not yet" (classified by the wallet's `not_yet`, the SDK error types being transport-specific) is
//! passed through, never turned into a timeout.

use std::time::{Duration, Instant};

use unicity_token::api::{CertificationData, StateId};
use unicity_token::cbor::Decoder;
use unicity_token::client::{
    rpc_code, AggregatorClient, BatchAggregatorClient, BatchFailure, BatchProof, BatchRequest,
    RequestOptions, StateRoot, MAX_BATCH_STATE_IDS,
};

use super::cbor::scan_native;
use super::errors::{refuse, Error, Result, WalletReason};
use super::token::{decode_proof, encode_certification};
use super::tokenops::Aggregator;
use super::trust::TrustInput;

/// Which proof-read errors mean "not certified yet, keep waiting". For the SDK's `HttpAggregatorClient` that is
/// `|e| matches!(e, HttpError::Timeout | HttpError::ServerBusy | HttpError::OverloadTimeout { .. })`; `StateExpired`,
/// `StateUnknown`, authentication, configuration and transport errors are not.
pub type NotYet<E> = Box<dyn Fn(&E) -> bool + Send + Sync>;

/// Which errors mean that the aggregator could not be reached. For the SDK's `HttpAggregatorClient` that is
/// `|e| matches!(e, HttpError::Transport(_)) || matches!(e, HttpError::Http { status, .. } if !matches!(status, 401 | 403))`.
pub type Unreachable<E> = Box<dyn Fn(&E) -> bool + Send + Sync>;

/// Reads the proofs of these states from one certified view.
type ReadBatch<C> = fn(&C, &[StateId], Duration) -> Result<Vec<Vec<u8>>>;

/// The SDK client as an [`Aggregator`].
pub struct SdkAggregator<C: AggregatorClient> {
    pub client: C,
    pub not_yet: NotYet<C::Error>,
    pub unreachable: Unreachable<C::Error>,
    pub poll: Duration,
    pub timeout: Duration,
    pub sleep: Box<dyn Fn(Duration) + Send + Sync>,
    batch: Option<ReadBatch<C>>,
}

impl<C: AggregatorClient> SdkAggregator<C> {
    pub fn new(client: C, not_yet: NotYet<C::Error>, unreachable: Unreachable<C::Error>) -> Self {
        SdkAggregator {
            client,
            not_yet,
            unreachable,
            poll: Duration::from_millis(2_000),
            timeout: Duration::from_millis(120_000),
            sleep: Box::new(std::thread::sleep),
            batch: None,
        }
    }
}

impl<C: BatchAggregatorClient> SdkAggregator<C> {
    /// Renew the proofs of a token in one request, so that they share a certificate. The vault checks and charges each certificate
    /// once. Without this every proof is read by itself. The client must serve every state of the token.
    pub fn with_batch_proofs(mut self) -> Self {
        self.batch = Some(read_batch);
        self
    }
}

/// Whether a failed batch read can succeed when it is repeated: no answer in time, a refused connection, a busy or failing server.
fn worth_repeating(e: &BatchFailure) -> bool {
    match e {
        BatchFailure::Timeout | BatchFailure::Transport(_) => true,
        BatchFailure::Http { status } => !matches!(status, 401 | 403),
        BatchFailure::Rpc {
            code, retryable, ..
        } => *code == rpc_code::CONCURRENCY_LIMIT || *retryable == Some(true),
        _ => false,
    }
}

fn not_renewed(again: bool, e: &dyn core::fmt::Display) -> Error {
    let what = format!("the aggregator did not prove the token's transactions again ({e})");
    if again {
        let what = format!("{what}. Try again shortly");
        return super::errors::wallet_err(WalletReason::AggregatorUnavailable, what);
    }
    super::errors::wallet_err(WalletReason::EvidenceMissing, what)
}

/// The proofs of these states under one certificate: the latest one, and the rest of a long list by the same root.
fn read_batch<C: BatchAggregatorClient>(
    client: &C,
    states: &[StateId],
    timeout: Duration,
) -> Result<Vec<Vec<u8>>> {
    let options = RequestOptions {
        timeout_ms: timeout.as_millis() as u64,
    };
    let mut state_root = StateRoot::Latest;
    let mut out = Vec::with_capacity(states.len());
    for state_ids in states.chunks(MAX_BATCH_STATE_IDS) {
        let request = BatchRequest {
            state_ids,
            state_root,
        };
        let batch = client
            .get_inclusion_proofs(&request, &options)
            .map_err(|e| not_renewed(worth_repeating(&e), &e))?;
        for BatchProof { proof, .. } in &batch.proofs {
            out.push(proof.to_cbor());
            if let (StateRoot::Latest, Some(Ok(root))) = (
                state_root,
                proof
                    .unicity_certificate
                    .input_record
                    .hash
                    .as_deref()
                    .map(<[u8; 32]>::try_from),
            ) {
                state_root = StateRoot::Exact(root);
            }
        }
    }
    Ok(out)
}

impl<C: AggregatorClient> Aggregator for SdkAggregator<C>
where
    C::Error: core::fmt::Debug,
{
    fn certify(&self, request: &[u8]) -> Result<Vec<u8>> {
        let cd = CertificationData::from_cbor(Decoder::new(request))
            .map_err(|e| Error::Other(format!("nb2: not a certification request: {e:?}")))?;
        // an already submitted or queued request is not a failure: wait for its proof either way
        let submitted = self.client.submit_certification_request(&cd).err();
        let refused = |e: &C::Error| {
            refuse(
                WalletReason::Reverted,
                format!("the aggregator refused the request: {e:?}"),
            )
        };
        let sid = StateId::derive(cd.lock_script(), cd.source_state_hash());
        let deadline = Instant::now() + self.timeout;
        loop {
            match self.client.get_inclusion_proof(&sid) {
                Ok(p) => {
                    if p.certification_data.to_cbor() != request {
                        return refuse(
                            WalletReason::ProviderFault,
                            "the aggregator certified another request for this state",
                        );
                    }
                    return Ok(p.to_cbor());
                }
                Err(e) if (self.not_yet)(&e) => {
                    if Instant::now() > deadline {
                        // still not certified: the outcome is unknown, whatever the submission said (a duplicate may
                        // still land); only a read that says no proof exists is a refusal
                        return refuse(
                            WalletReason::Unconfirmed,
                            "no inclusion proof yet: call again with the same request",
                        );
                    }
                    (self.sleep)(self.poll);
                }
                // no proof of this request exists: the submission's own error, else the read's
                Err(e) => {
                    if let Some(s) = &submitted {
                        return refused(s);
                    }
                    return Err(Error::Other(format!(
                        "nb2: the aggregator's proof read failed: {e:?}"
                    )));
                }
            }
        }
    }

    fn renew(&self, proofs: &[Vec<u8>], _trust: &TrustInput) -> Result<Vec<Vec<u8>>> {
        let states = proofs
            .iter()
            .map(|raw| {
                let held = decode_proof(&scan_native(raw)?, raw)?;
                let cd =
                    CertificationData::from_cbor(Decoder::new(&encode_certification(&held.cd)))
                        .map_err(|e| {
                            Error::Other(format!("nb2: not a certified transaction: {e:?}"))
                        })?;
                Ok(StateId::derive(cd.lock_script(), cd.source_state_hash()))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(read) = &self.batch {
            return read(&self.client, &states, self.timeout);
        }
        states
            .iter()
            .map(|sid| match self.client.get_inclusion_proof(sid) {
                Ok(proof) => Ok(proof.to_cbor()),
                Err(e) => Err(not_renewed(
                    (self.not_yet)(&e) || (self.unreachable)(&e),
                    &format_args!("{e:?}"),
                )),
            })
            .collect()
    }

    fn lookup_certified_spend(&self, sid: &[u8; 32]) -> Option<Vec<u8>> {
        let encoded = unicity_token::cbor::encode_byte_string(sid);
        let sid = StateId::from_cbor(Decoder::new(&encoded)).ok()?;
        self.client
            .get_inclusion_proof(&sid)
            .ok()
            .map(|proof| proof.to_cbor())
    }
}
