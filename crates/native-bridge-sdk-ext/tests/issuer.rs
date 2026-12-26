#![cfg(feature = "host")]

use native_bridge_sdk_ext::nb2::config::{decode_config, domain_of, production_params};
use native_bridge_sdk_ext::nb2::issuer::{
    derive_issuer_admission, IssuerAdmissionPolicy, IssuerIdentity, IssuerMeasurement,
    IssuerNetwork,
};
use native_bridge_sdk_ext::nb2::issuer_template::{
    issuer_initcode, verify_issuer_creation, verify_issuer_initcode, IssuerTemplate,
};
use native_bridge_sdk_ext::nb2::journal::{hex, unhex};
use native_bridge_sdk_ext::nb2::recovery_cost::{quote_erc20_call, RecoveryLimits};
use native_bridge_sdk_ext::nb2::rlp::{rlp_bytes, rlp_decode, rlp_list, rlp_u64_enc};
use num_bigint::BigUint;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../protocol/issuer/test-cases.json")).unwrap()
}

fn data(value: &Value) -> Vec<u8> {
    unhex(value.as_str().unwrap()).unwrap()
}

fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    data(value).try_into().unwrap()
}

fn decimal(value: &Value) -> u64 {
    value.as_str().unwrap().parse().unwrap()
}

#[test]
fn issuer_creation_checks_templates_and_altered_inputs() {
    let v = vectors();
    let artifacts: Value =
        serde_json::from_str(include_str!("../../../protocol/issuer/templates-v1.json")).unwrap();
    let chain = decimal(&v["chainId"]);
    for vector in v["creation"].as_array().unwrap() {
        let raw = data(&vector["raw"]);
        let token = fixed(&vector["token"]);
        let runtime = fixed(&vector["runtime"]);
        let (template, args) = verify_issuer_creation(&raw, chain, &token, &runtime).unwrap();
        let capped = template == IssuerTemplate::CappedMintToken;
        let name = vector["template"].as_str().unwrap();
        assert_eq!(
            name,
            if capped {
                "CappedMintToken"
            } else {
                "FixedSupplyToken"
            }
        );
        let expected = &vector["args"];
        assert_eq!(args.name, data(&expected["name"]));
        assert_eq!(args.symbol, b"SAME");
        assert_eq!(args.holder, fixed::<20>(&expected["holder"]));
        assert_eq!(
            args.initial_supply,
            expected["initialSupply"]
                .as_str()
                .unwrap()
                .parse::<BigUint>()
                .unwrap()
        );
        if capped {
            assert_eq!(
                args.mint,
                Some((
                    expected["cap"].as_str().unwrap().parse().unwrap(),
                    fixed(&expected["minter"])
                ))
            );
        } else {
            assert_eq!(args.mint, None);
        }
        let decoded = rlp_decode(&raw[1..]).unwrap();
        let input = decoded.kids[7].str;
        let prefix = data(&artifacts["templates"][name]["initcode"]);
        assert_eq!(issuer_initcode(template, &prefix, &args).unwrap(), input);
        for (c, a, r, message) in [
            (chain + 1, token, runtime, "another chain"),
            (chain, [0; 20], runtime, "different token address"),
            (chain, token, [0; 32], "published template"),
        ] {
            let error = verify_issuer_creation(&raw, c, &a, &r).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
        }
        assert!(verify_issuer_creation(&raw[..raw.len() - 1], chain, &token, &runtime).is_err());
        let fields: Vec<_> = decoded.kids.iter().map(|item| item.raw.to_vec()).collect();
        for (index, replacement) in [(5, rlp_bytes(&token)), (6, rlp_u64_enc(1))] {
            let mut fields = fields.clone();
            fields[index] = replacement;
            let tx = [&[2], &rlp_list(&fields)[..]].concat();
            let error = verify_issuer_creation(&tx, chain, &token, &runtime).unwrap_err();
            assert!(error.to_string().contains("direct CREATE"));
        }
        for (index, byte) in [
            (0, input[0] ^ 1),
            (prefix.len() + 31, 1),
            (prefix.len() + 64, 1),
            (prefix.len() + 31 + if capped { 192 } else { 128 }, 65),
            (input.len() - 1, 1),
        ] {
            let mut invalid = input.to_vec();
            invalid[index] = byte;
            assert!(verify_issuer_initcode(&invalid, &runtime).is_err());
        }
        assert!(verify_issuer_initcode(&[input, &[0]].concat(), &runtime).is_err());
        let mut invalid = args;
        invalid.holder = [0; 20];
        assert!(issuer_initcode(template, &prefix, &invalid).is_err());
    }
}

#[test]
fn issuer_admission_matches_the_shared_binding_and_refuses_missing_rows() {
    let v = vectors();
    let a = &v["admission"];
    let n = &a["network"];
    let gamma = data(&a["gamma"]);
    let config = decode_config(&gamma, &production_params()).unwrap();
    let vector = &v["creation"][0];
    let runtime = fixed(&vector["runtime"]);
    let (template, constructor) = verify_issuer_creation(
        &data(&vector["raw"]),
        config.chain_id,
        &config.erc20.as_ref().unwrap().token,
        &runtime,
    )
    .unwrap();
    let mut identity = IssuerIdentity {
        config,
        domain: domain_of(&gamma),
        gamma,
        template,
        constructor,
        token_runtime: runtime,
        vault_runtime: fixed(&a["vaultRuntime"]),
        recovery_runtime: fixed(&a["recoveryRuntime"]),
        recovery: fixed(&a["recovery"]),
        activation_tx: [0; 32],
        creation_tx: [0; 32],
        activation_block: 1,
    };
    assert_eq!(identity.display_name(), Some("Same ticker"));
    assert_eq!(identity.display_symbol(), Some("SAME"));
    assert_eq!(identity.decimals(), 18);
    let mut policy = IssuerAdmissionPolicy {
        network: IssuerNetwork {
            chain_id: decimal(&n["chainId"]),
            execution_genesis: fixed(&n["executionGenesis"]),
            root_genesis: fixed(&n["rootGenesis"]),
            semantic_profile_hash: fixed(&n["semanticProfileHash"]),
            receipt_rule: fixed(&n["receiptRule"]),
            factory: fixed(&n["factory"]),
            factory_runtime_hash: fixed(&n["factoryRuntimeHash"]),
            factory_block: decimal(&n["factoryBlock"]),
            vault_initcode_hash: fixed(&n["vaultInitcodeHash"]),
            recovery_initcode_hash: fixed(&n["recoveryInitcodeHash"]),
        },
        ingress: a["ingress"].clone(),
        emitter_digest: fixed(&a["emitterDigest"]),
        seal_spacing_blocks: a["sealSpacingBlocks"].as_u64().unwrap(),
        generation_profile: data(&a["generationProfile"]),
        planner: a["walletRevision"].as_str().unwrap().into(),
        capped_mint: None,
        fixed_supply: Some(IssuerMeasurement {
            bounds: a["measured"]["bounds"].clone(),
            ranges: a["measured"]["ranges"].as_array().unwrap().clone(),
            ordinary_ranges: Vec::new(),
            payout_logs: a["measured"]["payoutLogs"].clone(),
        }),
    };
    let admitted = derive_issuer_admission(&identity, &policy).unwrap();
    assert_eq!(hex(&admitted.binding), a["expectedBinding"]);
    let mut ordinary = policy.clone();
    let measured = ordinary.fixed_supply.as_mut().unwrap();
    measured.bounds["ordinaryAttempts"] = 1.into();
    assert!(derive_issuer_admission(&identity, &ordinary).is_err());
    ordinary.fixed_supply.as_mut().unwrap().ordinary_ranges = vec![serde_json::json!({
        "maxOperations": 2, "maxGaps": "0", "maxEvidenceBytes": 56000,
        "maxGas": "7000000", "execution": "4000000", "maxSignedBytes": 56400
    })];
    let enabled = derive_issuer_admission(&identity, &ordinary).unwrap();
    assert_ne!(enabled.binding, admitted.binding);
    let boundary = &v["calldataBoundary"];
    let network = boundary["network"].as_u64().unwrap() as usize;
    let gas = boundary["gas"].as_u64().unwrap();
    policy.ingress["calldataBytes"] = boundary["network"].clone();
    let limited = derive_issuer_admission(&identity, &policy)
        .unwrap()
        .return_policy(RecoveryLimits {
            chain_id: identity.config.chain_id,
            calldata_bytes: boundary["payer"].as_u64().unwrap() as usize,
            signed_bytes: 524_288,
            gas: 24_000_000,
            max_nonce: 100,
            max_fee_per_gas: 10u8.into(),
            max_priority_fee_per_gas: 1u8.into(),
            max_transaction_fee: None,
            balance: 0u8.into(),
            fee_budget: 0u8.into(),
        })
        .limits;
    assert_eq!(limited.calldata_bytes, network);
    assert!(quote_erc20_call(network, gas, &limited).is_some());
    assert!(quote_erc20_call(network + 1, gas, &limited).is_none());

    identity.template = IssuerTemplate::CappedMintToken;
    assert!(derive_issuer_admission(&identity, &policy)
        .err()
        .unwrap()
        .to_string()
        .contains("no measured limits"));
    identity.template = template;
    policy.fixed_supply.as_mut().unwrap().ranges.remove(1);
    assert!(derive_issuer_admission(&identity, &policy)
        .err()
        .unwrap()
        .to_string()
        .contains("do not cover the required recovery calls"));
}
