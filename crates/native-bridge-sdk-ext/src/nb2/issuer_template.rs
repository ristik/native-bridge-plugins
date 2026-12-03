//! Canonical direct deployment of the pinned ERC20 issuer templates.

use alloc::vec;
use alloc::vec::Vec;
use num_bigint::BigUint;

use super::crypto::{he, recover};
use super::errors::{refuse, Result, WalletReason};
use super::evm::address_of;
use super::rlp::{rlp_bytes, rlp_decode, rlp_list, rlp_u64_enc, rlp_uint, rlp_uint_enc};
use super::util::{arr, be_int, cat, to_u64};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerTemplate {
    FixedSupplyToken,
    CappedMintToken,
}

impl IssuerTemplate {
    // Reproducible protocol/issuer/templates-v1.json build.
    fn artifact(self) -> (usize, &'static str, &'static str) {
        match self {
            Self::FixedSupplyToken => (
                2653,
                "485960ff4300ba263eb8b6f166c2934f4184f048900c9c92acdf0855b2788871",
                "bde0b07f1d23914f145ade09d89897e06bcb7ab8dff09dc1c5a26c2c120fb30f",
            ),
            Self::CappedMintToken => (
                3079,
                "cb0451f7e781a414269837cdcc2d0739b27b88f5c9f47c375ad123bc20f892bb",
                "297286484a1a3b923742962436e336649b2437f00657ff51a5422479be67695f",
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuerConstructor {
    pub name: Vec<u8>,
    pub symbol: Vec<u8>,
    pub holder: [u8; 20],
    pub initial_supply: BigUint,
    pub mint: Option<(BigUint, [u8; 20])>,
}

pub fn supported_runtime(hash: &[u8; 32]) -> bool {
    let digest = super::util::hex0x(hash);
    [
        IssuerTemplate::FixedSupplyToken,
        IssuerTemplate::CappedMintToken,
    ]
    .into_iter()
    .any(|template| digest[2..] == *template.artifact().2)
}

fn bad<T>(detail: &str) -> Result<T> {
    refuse(
        WalletReason::BadDeployment,
        alloc::format!("issuer token: {detail}"),
    )
}

fn abi_word(bytes: &[u8]) -> [u8; 32] {
    let mut word = [0; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    word
}

fn abi_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = abi_word(&(bytes.len() as u64).to_be_bytes()).to_vec();
    value.extend_from_slice(bytes);
    value.resize((value.len() + 31) & !31, 0);
    value
}

pub fn issuer_initcode(
    template: IssuerTemplate,
    prefix: &[u8],
    args: &IssuerConstructor,
) -> Result<Vec<u8>> {
    let (length, initcode, _) = template.artifact();
    if prefix.len() != length || super::util::hex0x(&he(&[prefix]))[2..] != *initcode {
        return bad("the creation bytecode is outside the published templates");
    }
    if args.holder == [0; 20]
        || args.name.is_empty()
        || args.name.len() > 64
        || args.symbol.is_empty()
        || args.symbol.len() > 16
        || args.initial_supply.bits() > 256
        || (template == IssuerTemplate::CappedMintToken) != args.mint.is_some()
        || args.mint.as_ref().is_some_and(|(cap, minter)| {
            cap.bits() > 256 || args.initial_supply > *cap || *minter == [0; 20]
        })
    {
        return bad("the constructor arguments are outside the template limits");
    }
    let name = abi_string(&args.name);
    let head: u64 = if args.mint.is_some() { 192 } else { 128 };
    let mut data = cat(&[
        prefix,
        &abi_word(&head.to_be_bytes()),
        &abi_word(&(head + name.len() as u64).to_be_bytes()),
        &abi_word(&args.holder),
        &abi_word(&args.initial_supply.to_bytes_be()),
    ]);
    if let Some((cap, minter)) = &args.mint {
        data.extend_from_slice(&abi_word(&cap.to_bytes_be()));
        data.extend_from_slice(&abi_word(minter));
    }
    data.extend_from_slice(&name);
    data.extend_from_slice(&abi_string(&args.symbol));
    Ok(data)
}

pub fn verify_issuer_initcode(
    input: &[u8],
    runtime_hash: &[u8; 32],
) -> Result<(IssuerTemplate, IssuerConstructor)> {
    let digest = super::util::hex0x(runtime_hash);
    let Some(template) = [
        IssuerTemplate::FixedSupplyToken,
        IssuerTemplate::CappedMintToken,
    ]
    .into_iter()
    .find(|template| {
        let (length, initcode, runtime) = template.artifact();
        digest[2..] == *runtime
            && input
                .get(..length)
                .is_some_and(|prefix| super::util::hex0x(&he(&[prefix]))[2..] == *initcode)
    }) else {
        return bad("runtime and creation bytecode do not match a published template");
    };
    let (prefix, data) = input.split_at(template.artifact().0);
    let invalid = || {
        super::errors::wallet_err(
            WalletReason::BadDeployment,
            "issuer token: truncated or invalid constructor arguments",
        )
    };
    let word = |at: usize| data.get(at..at + 32).ok_or_else(invalid);
    let text = |at: usize, limit: u64| -> Result<Vec<u8>> {
        let n = to_u64(&be_int(word(at)?))
            .filter(|n| *n > 0 && *n <= limit)
            .ok_or_else(invalid)? as usize;
        Ok(data.get(at + 32..at + 32 + n).ok_or_else(invalid)?.to_vec())
    };
    let capped = template == IssuerTemplate::CappedMintToken;
    let head = if capped { 192 } else { 128 };
    let name = text(head, 64)?;
    let symbol = text(head + 32 + ((name.len() + 31) & !31), 16)?;
    let args = IssuerConstructor {
        name,
        symbol,
        holder: arr(&word(64)?[12..]),
        initial_supply: be_int(word(96)?),
        mint: if capped {
            Some((be_int(word(128)?), arr(&word(160)?[12..])))
        } else {
            None
        },
    };
    if issuer_initcode(template, prefix, &args)? != input {
        return bad("the creation transaction has noncanonical constructor arguments");
    }
    Ok((template, args))
}

/// Authenticate the receipt and transaction against the same certified block before calling this parser.
pub fn verify_issuer_creation(
    raw: &[u8],
    chain: u64,
    address: &[u8; 20],
    runtime: &[u8; 32],
) -> Result<(IssuerTemplate, IssuerConstructor)> {
    let (body, ty, to, sig) = match raw.first() {
        Some(0xc0..=0xff) => (raw, 0, 3, 6),
        Some(1) => (&raw[1..], 1, 4, 8),
        Some(2) => (&raw[1..], 2, 5, 9),
        _ => return bad("unsupported creation transaction type"),
    };
    let invalid = || {
        super::errors::wallet_err(
            WalletReason::BadDeployment,
            "issuer token: malformed creation transaction",
        )
    };
    if raw.len() > 16_384 {
        return bad("creation transaction is too large");
    }
    let root = rlp_decode(body).map_err(|_| invalid())?;
    let k = root.kids;
    if !root.list || k.len() != sig + 3 {
        return Err(invalid());
    }
    let integer = |i| rlp_uint(&k[i], 32).ok_or_else(invalid);
    if k[to].list || !k[to].str.is_empty() || integer(to + 1)?.bits() != 0 || k[to + 2].list {
        return bad("expected a direct CREATE transaction with zero value");
    }
    let v = integer(sig)?;
    let (chain_id, parity) = if ty == 0 {
        if v < BigUint::from(35u8) {
            return bad("creation transaction is for another chain");
        }
        let adjusted = v - 35u8;
        (to_u64(&(&adjusted >> 1usize)), u8::from(adjusted.bit(0)))
    } else {
        let Some(parity @ 0..=1) = to_u64(&v) else {
            return bad("invalid creation transaction signature");
        };
        (to_u64(&integer(0)?), parity as u8)
    };
    if chain == 0 || chain_id != Some(chain) {
        return bad("creation transaction is for another chain");
    }
    let mut unsigned: Vec<_> = k[..sig].iter().map(|item| item.raw.to_vec()).collect();
    let hash = if ty == 0 {
        unsigned.extend(vec![rlp_u64_enc(chain), rlp_u64_enc(0), rlp_u64_enc(0)]);
        he(&[&rlp_list(&unsigned)])
    } else {
        he(&[&[ty], &rlp_list(&unsigned)])
    };
    let rs = cat(&[
        &abi_word(&integer(sig + 1)?.to_bytes_be()),
        &abi_word(&integer(sig + 2)?.to_bytes_be()),
    ]);
    let Some(key) = recover(&hash, &rs, parity) else {
        return bad("invalid creation transaction signature");
    };
    let nonce = to_u64(&integer(usize::from(ty != 0))?).ok_or_else(invalid)?;
    let derived = he(&[&rlp_list(&[
        rlp_bytes(&address_of(&key)),
        rlp_uint_enc(&BigUint::from(nonce)),
    ])]);
    if &derived[12..] != address {
        return bad("the creation transaction derives a different token address");
    }
    verify_issuer_initcode(k[to + 2].str, runtime)
}
