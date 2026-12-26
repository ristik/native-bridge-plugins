//! The shared vectors of bridge protocol 11, `protocol/vectors/nb2-fresh-history-v1`, each case with the wallet's trust base of its tip.
//! The port of `test/nb2/fresh-vectors.test.ts`.
#![cfg(feature = "host")]

use native_bridge_sdk_ext::nb2::block_history::HistoryRecord;
use native_bridge_sdk_ext::nb2::config::{decode_config, domain_of, production_params, Config};
use native_bridge_sdk_ext::nb2::crypto::he;
use native_bridge_sdk_ext::nb2::errors::{Error, Result};
use native_bridge_sdk_ext::nb2::header::{bind_header, decode_header};
use native_bridge_sdk_ext::nb2::recovery::{
    RecoveryAuthority, RecoveryDeployment, RecoverySession,
};
use native_bridge_sdk_ext::nb2::rpc::{CertifiedBlock, EvmReader, JsonRpc, RpcError};
use native_bridge_sdk_ext::nb2::token::{decode_token, proofs_of, signed_lineage};
use native_bridge_sdk_ext::nb2::trust::{decode_uc, verify_evm_uc, TrustInput};
use native_bridge_sdk_ext::nb2::util::{arr, from_hex, u256};
use native_bridge_sdk_ext::nb2::verify::{verdict_abi, verify_held, verify_return};
use serde_json::{json, Value};

fn load(name: &str) -> Value {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/nb2-fresh-history-v1/"
    );
    serde_json::from_slice(&std::fs::read(format!("{dir}{name}")).unwrap()).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    from_hex(text(v)).unwrap()
}

fn rows(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}

fn named<'a>(of: &'a Value, id: &Value) -> &'a Value {
    rows(of).iter().find(|row| row["id"] == *id).unwrap()
}

/// The wallet's histories by tip.
struct Trust(Value);

impl Trust {
    fn new() -> Self {
        Trust(load("trust-bases.json"))
    }

    /// The history at a tip, with the records its registry has by then.
    fn at(&self, tip: u64, history: Option<(&Config, &Value)>) -> TrustInput {
        let bundle = rows(&self.0["bundles"])
            .iter()
            .find(|row| row["tip"] == tip)
            .unwrap();
        let mut trust =
            TrustInput::from_bundle(&hex(&bundle["bundle"]), &arr(&hex(&self.0["genesis"])))
                .unwrap();
        assert_eq!(trust.tip_epoch(), tip);
        for (cfg, record) in history
            .into_iter()
            .flat_map(|(cfg, history)| rows(&history["records"]).iter().map(move |r| (cfg, r)))
        {
            let epoch = record["epoch"].as_u64().unwrap();
            if epoch <= tip {
                trust.record_block_history(
                    cfg,
                    epoch,
                    HistoryRecord {
                        root: arr(&hex(&record["root"])),
                        count: record["count"].as_u64().unwrap(),
                        seal_epoch: tip,
                    },
                );
            }
        }
        trust
    }
}

fn name_of(e: &Error) -> String {
    match e.rule() {
        Some(rule) if rule.rule.name() != "NoEntryForEpoch" => rule.innermost().name().to_string(),
        _ => e.name(),
    }
}

/// Whether the wallet refuses for the vectors' reason.
fn refused<T>(attempt: Result<T>, case: &Value) {
    let rules: &[&str] = match text(&case["reason"]) {
        "stale epoch" => &["StaleSeal"],
        "future epoch" => &["NoEntryForEpoch"],
        "evidence version" => &["EvidenceShape"],
        "not in history" => &["BlockHistory"],
        "header" => &["DepositHeader"],
        "receipt status" => &["ReceiptStatus"],
        "emitter" => &["LogEmitter"],
        "receipt path" => &["ReceiptPath"],
        "size" => &["InputTooLarge", "RootAllocation", "ProviderFault"],
        "shape" => &["Shape"],
        "runtime code" => &["BadDeployment"],
        "state proof" => &["ProviderFault"],
        other => panic!("unknown reason {other}"),
    };
    let Err(e) = attempt else {
        panic!("{} is accepted", case["id"])
    };
    assert!(
        rules.contains(&name_of(&e).as_str()),
        "{}: {} is refused as {}",
        case["id"],
        case["reason"],
        name_of(&e)
    );
}

#[test]
fn lineages() {
    let (file, trust) = (load("lineage.json"), Trust::new());
    assert_eq!(rows(&file["cases"]).len(), 47);
    for case in rows(&file["cases"]) {
        let gamma = hex(&named(&file["contexts"], &case["context"])["gamma"]);
        let cfg = decode_config(&gamma, &production_params()).unwrap();
        let trust = trust.at(
            case["tip"].as_u64().unwrap(),
            Some((&cfg, named(&file["histories"], &case["history"]))),
        );
        let verdict = verify_return(
            &gamma,
            &hex(&case["evidence"]),
            &trust,
            &production_params(),
        );
        if case["reason"].is_null() {
            let verdict = verdict.unwrap_or_else(|e| panic!("{}: {e:?}", case["id"]));
            assert_eq!(
                verdict_abi(&verdict),
                hex(&case["verdict"]),
                "{}",
                case["id"]
            );
        } else {
            refused(verdict, case);
        }
    }
}

/// The operation count of a Run and the predecessor receipt it carries.
fn parts_of(calldata: &[u8]) -> (usize, Option<&[u8]>) {
    let raw = &calldata[68..];
    let u64_at = |at: usize| u64::from_be_bytes(arr(&raw[at..at + 8])) as usize;
    let n = u64_at(2);
    let depth = n.div_ceil(4096).next_power_of_two().trailing_zeros() as usize;
    let receipt = (raw[42] != 0).then(|| {
        let length = u32::from_be_bytes(arr(&raw[333..337])) as usize;
        &raw[337..337 + length]
    });
    let pages = receipt.map_or(43, |receipt| 337 + receipt.len());
    let mut at = pages + 1;
    for _ in 0..raw[pages] {
        at += 8 + (n - u64_at(at) * 4096).min(4096) + 32 * depth;
    }
    (raw[at] as usize, receipt)
}

#[test]
fn recovery_sessions() {
    let (file, trust) = (load("recovery.json"), Trust::new());
    assert_eq!(rows(&file["sessions"]).len(), 7);
    for case in rows(&file["sessions"]) {
        let context = named(&file["contexts"], &case["context"]);
        let cfg = decode_config(&hex(&context["gamma"]), &production_params()).unwrap();
        let history = Some((&cfg, named(&file["histories"], &case["history"])));
        let steps = rows(&case["steps"]);
        let first = trust.at(steps[0]["tip"].as_u64().unwrap(), history);
        let session = RecoverySession::create(
            &hex(&context["gamma"]),
            &hex(&case["evidence"]),
            RecoveryAuthority::new(first, |_| Ok(())),
            &production_params(),
            RecoveryDeployment {
                salt: arr(&hex(&context["generationSalt"])),
                recovery: arr(&hex(&context["recovery"])),
                runtime_hash: arr(&hex(&context["recoveryRuntimeHash"])),
                pins: arr(&hex(&context["pins"])),
                vault_runtime_hash: None,
            },
        )
        .unwrap();
        let (mut from, mut seq) = (0, 0);
        for step in steps {
            let what = format!("{} from {from}", case["id"]);
            let tip = step["tip"].as_u64().unwrap();
            let calldata = hex(&step["calldata"]);
            let (count, receipt) = parts_of(&calldata);
            let packet = session.run(
                from,
                count,
                &trust.at(tip, history),
                receipt.map(|receipt| (seq, receipt)),
            );
            if !step["reason"].is_null() {
                // the wallet refuses the old receipt, or builds a packet whose oldest seal tells it that the chain at this tip
                // won't take it
                assert_eq!(step["reason"], "stale epoch");
                assert!(match packet {
                    Ok(packet) => packet.oldest_signer_epoch.unwrap() + 1 < tip,
                    Err(e) => name_of(&e) == "StaleSeal",
                });
                continue;
            }
            let packet = packet.unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(packet.calldata, calldata, "{what}");
            assert_eq!(packet.event.topics.concat(), hex(&step["topics"]), "{what}");
            assert_eq!(packet.event.data, hex(&step["data"]), "{what}");
            let state = step["newState"].as_str().unwrap_or("");
            assert_eq!(packet.state.unwrap_or_default(), from_hex(state).unwrap());
            from = packet.end;
            seq += 1;
        }
    }
}

/// Serves one state proof.
struct StateProof(Value);

impl JsonRpc for StateProof {
    fn call(&self, method: &str, _: Value) -> core::result::Result<Value, RpcError> {
        assert_eq!(method, "eth_getProof");
        let nodes = |path: &Value| -> Vec<String> {
            rows(path)
                .iter()
                .map(|n| format!("0x{}", text(n)))
                .collect()
        };
        let slots: Vec<_> = rows(&self.0["storageProof"])
            .iter()
            .map(|row| json!({"key": format!("0x{}", text(&row["slot"])), "proof": nodes(&row["proof"])}))
            .collect();
        Ok(json!({"accountProof": nodes(&self.0["accountProof"]), "storageProof": slots}))
    }
}

/// The registry's record as the wallet proves it: the certificate, the header it names, and the state under that header.
fn record_of(
    cfg: &Config,
    trust: &TrustInput,
    case: &Value,
    code: &[u8; 32],
) -> Result<HistoryRecord> {
    let raw = hex(&case["header"]);
    let uc = verify_evm_uc(trust, &hex(&case["certificate"]), cfg)?;
    bind_header(
        &raw,
        uc.input_record.block_hash.as_deref(),
        uc.input_record.hash.as_deref(),
    )?;
    let head = CertifiedBlock {
        header: decode_header(&raw)?,
        hash: he(&[&raw]),
        seal_epoch: uc.unicity_seal.epoch,
    };
    let reader = EvmReader::new(std::sync::Arc::new(StateProof(case.clone())));
    reader.history_record_at(&head, case["epoch"].as_u64().unwrap(), code)
}

#[test]
fn registry_records_and_received_tokens() {
    let (file, trust) = (load("wallet.json"), Trust::new());
    let gamma = hex(&file["contexts"][0]["gamma"]);
    let cfg = decode_config(&gamma, &production_params()).unwrap();
    let code = arr(&hex(&file["registryRuntimeHash"]));
    assert_eq!(rows(&file["stateProofs"]).len(), 13);
    assert_eq!(rows(&file["receives"]).len(), 18);
    for case in rows(&file["stateProofs"]) {
        let tip = case["tip"].as_u64().unwrap();
        let record = record_of(&cfg, &trust.at(tip, None), case, &code);
        if case["reason"].is_null() {
            let record = record.unwrap_or_else(|e| panic!("{}: {e:?}", case["id"]));
            assert_eq!(record.root.to_vec(), hex(&case["root"]));
            assert_eq!(record.count, case["count"].as_u64().unwrap());
        } else {
            refused(record, case);
        }
    }
    for case in rows(&file["receives"]) {
        let tip = case["tip"].as_u64().unwrap();
        let mut held = trust.at(case["advanceTo"].as_u64().unwrap_or(tip), None);
        if !case["stateProof"].is_null() {
            let proof = named(&file["stateProofs"], &case["stateProof"]);
            let mut proven = trust.at(tip, None);
            let record = record_of(&cfg, &proven, proof, &code).unwrap();
            proven.record_block_history(&cfg, proof["epoch"].as_u64().unwrap(), record);
            held.adopt_block_history(&proven);
        }
        let token = decode_token(&hex(&case["evidence"]))
            .and_then(|token| verify_held(&cfg, &domain_of(&gamma), &held, &token));
        if case["reason"].is_null() {
            let held = token.unwrap_or_else(|e| panic!("{}: {e:?}", case["id"]));
            let holding = [
                held.owner.params.as_slice(),
                &held.state,
                &held.token_id,
                &u256(&held.amount),
            ]
            .concat();
            assert_eq!(holding, hex(&case["holding"]), "{}", case["id"]);
        } else {
            refused(token, case);
        }
    }
}

#[test]
fn replaced_proofs() {
    let (file, trust) = (load("wallet.json"), Trust::new());
    let gamma = hex(&file["contexts"][0]["gamma"]);
    let cfg = decode_config(&gamma, &production_params()).unwrap();
    assert_eq!(rows(&file["replacements"]).len(), 3);
    for case in rows(&file["replacements"]) {
        let after = hex(&case["after"]);
        let [old, new] = [&hex(&case["before"]), &after].map(|raw| decode_token(raw).unwrap());
        assert_eq!(signed_lineage(&new), signed_lineage(&old));
        let seals: std::collections::BTreeSet<_> = proofs_of(&new)
            .map(|p| decode_uc(&p.uc).unwrap().unicity_seal.hash)
            .collect();
        assert_eq!(seals.len() as u64, case["seals"].as_u64().unwrap());
        let trust = trust.at(
            case["tip"].as_u64().unwrap(),
            Some((&cfg, named(&file["histories"], &case["history"]))),
        );
        let verdict = verify_return(&gamma, &after, &trust, &production_params()).unwrap();
        assert_eq!(
            verdict_abi(&verdict),
            hex(&case["verdict"]),
            "{}",
            case["id"]
        );
    }
}
