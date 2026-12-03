import { secp256k1 } from '@noble/curves/secp256k1.js';

import { concat, eq, toHex } from '../bytes.js';
import { addressWord } from './abi.js';
import { beInt, u256 } from './cbor.js';
import { HE } from './crypto.js';
import { refuse } from './errors.js';
import { addressOf } from './evm.js';
import { rlpBytes, rlpDecode, rlpList, rlpUint, rlpUintEnc, type RlpItem } from './rlp.js';

/** Hashes from the reproducible `protocol/issuer/templates-v1.json` build. */
export const ISSUER_TEMPLATES = Object.freeze({
  FixedSupplyToken: Object.freeze({
    initcodeBytes: 2653,
    initcodeHash: '485960ff4300ba263eb8b6f166c2934f4184f048900c9c92acdf0855b2788871',
    runtimeHash: 'bde0b07f1d23914f145ade09d89897e06bcb7ab8dff09dc1c5a26c2c120fb30f',
  }),
  CappedMintToken: Object.freeze({
    initcodeBytes: 3079,
    initcodeHash: 'cb0451f7e781a414269837cdcc2d0739b27b88f5c9f47c375ad123bc20f892bb',
    runtimeHash: '297286484a1a3b923742962436e336649b2437f00657ff51a5422479be67695f',
  }),
});

export type IssuerTemplate = keyof typeof ISSUER_TEMPLATES;
export interface IssuerConstructor {
  name: Uint8Array;
  symbol: Uint8Array;
  holder: Uint8Array;
  initialSupply: bigint;
  mint?: { cap: bigint; minter: Uint8Array };
}

function bad(detail: string): never {
  return refuse('BadDeployment', `issuer token: ${detail}`);
}

function nonzeroAddress(address: Uint8Array): boolean {
  return address.length === 20 && address.some(x => x !== 0);
}

export function issuerInitcode(template: IssuerTemplate, prefix: Uint8Array, args: IssuerConstructor): Uint8Array {
  const pinned = ISSUER_TEMPLATES[template];
  if (!pinned || prefix.length !== pinned.initcodeBytes || toHex(HE(prefix)) !== pinned.initcodeHash) {
    return bad('the creation bytecode is outside the published templates');
  }
  const uint = (value: bigint) => value >= 0n && value < 1n << 256n;
  if (!nonzeroAddress(args.holder) || !uint(args.initialSupply) || args.name.length === 0 || args.name.length > 64 ||
      args.symbol.length === 0 || args.symbol.length > 16 || (template === 'CappedMintToken') !== Boolean(args.mint) ||
      (args.mint && (!uint(args.mint.cap) || args.initialSupply > args.mint.cap || !nonzeroAddress(args.mint.minter)))) {
    return bad('the constructor arguments are outside the template limits');
  }
  const string = (bytes: Uint8Array) => concat(u256(BigInt(bytes.length)), bytes, new Uint8Array((32 - bytes.length % 32) % 32));
  const name = string(args.name);
  const head = args.mint ? 192 : 128;
  return concat(prefix, u256(BigInt(head)), u256(BigInt(head + name.length)), addressWord(args.holder),
    u256(args.initialSupply), ...(args.mint ? [u256(args.mint.cap), addressWord(args.mint.minter)] : []), name, string(args.symbol));
}

export function verifyIssuerInitcode(input: Uint8Array, runtimeHash: Uint8Array): { template: IssuerTemplate; args: IssuerConstructor } {
  const match = (Object.keys(ISSUER_TEMPLATES) as IssuerTemplate[]).find(name => {
    const pinned = ISSUER_TEMPLATES[name];
    return toHex(runtimeHash) === pinned.runtimeHash && toHex(HE(input.subarray(0, pinned.initcodeBytes))) === pinned.initcodeHash;
  });
  if (!match) return bad('runtime and creation bytecode do not match a published template');
  const prefix = input.subarray(0, ISSUER_TEMPLATES[match].initcodeBytes);
  const data = input.subarray(prefix.length);
  const head = match === 'CappedMintToken' ? 192 : 128;
  const word = (offset: number) => {
    if (offset > data.length - 32) return bad('truncated constructor arguments');
    return data.subarray(offset, offset + 32);
  };
  const text = (offset: number, limit: bigint) => {
    const n = beInt(word(offset));
    if (n === 0n || n > limit || offset + 32 + Number(n) > data.length) return bad('invalid constructor string length');
    return data.subarray(offset + 32, offset + 32 + Number(n));
  };
  const name = text(head, 64n);
  const args = { name, symbol: text(head + 32 + Math.ceil(name.length / 32) * 32, 16n),
    holder: word(64).subarray(12), initialSupply: beInt(word(96)),
    ...(match === 'CappedMintToken' ? { mint: { cap: beInt(word(128)), minter: word(160).subarray(12) } } : {}) };
  // Re-encoding checks offsets, unused address bits, zero padding and the end of the tuple.
  if (!eq(input, issuerInitcode(match, prefix, args))) return bad('the creation transaction has noncanonical constructor arguments');
  return { template: match, args };
}

/** The creation transaction must have been authenticated against the certified transactions root first. */
export function verifyIssuerCreation(raw: Uint8Array, chain: bigint, address: Uint8Array, runtimeHash: Uint8Array) {
  const type = raw[0] >= 0xc0 ? 0 : raw[0];
  if (type !== 0 && type !== 1 && type !== 2) return bad('unsupported creation transaction type');
  // The issuer deployments have small initcode. Bound parsing independently of provider limits.
  if (raw.length > 16_384) return bad('creation transaction is too large');
  let decoded: RlpItem;
  try { decoded = rlpDecode(type ? raw.subarray(1) : raw); }
  catch { return bad('malformed creation transaction'); }
  const {list, kids} = decoded;
  const sig = [6, 8, 9][type];
  if (!list || kids.length !== sig + 3) return bad('malformed creation transaction');
  const integer = (i: number, width = 32): bigint => rlpUint(kids[i], width) ?? bad('noncanonical creation transaction integer');
  const to = [3, 4, 5][type];
  if (kids[to].list || kids[to].str.length || integer(to + 1) !== 0n || kids[to + 2].list) {
    return bad('expected a direct CREATE transaction with zero value');
  }
  const v = integer(sig);
  const chainId = type ? integer(0, 8) : v >= 35n ? (v - 35n) / 2n : -1n;
  const parity = type ? v : (v - 35n) % 2n;
  if (chainId !== chain || chain <= 0n || (parity !== 0n && parity !== 1n)) return bad('creation transaction is for another chain');
  const unsigned = kids.slice(0, sig).map(k => k.raw);
  const hash = type ? HE(Uint8Array.of(type), rlpList(unsigned)) :
    HE(rlpList([...unsigned, rlpUintEnc(chain), rlpUintEnc(0), rlpUintEnc(0)]));
  const signature = concat(Uint8Array.of(Number(parity)), u256(integer(sig + 1)), u256(integer(sig + 2)));
  let sender: Uint8Array;
  try { sender = addressOf(secp256k1.Signature.fromBytes(signature, 'recovered').recoverPublicKey(hash).toBytes(true)); }
  catch { return bad('invalid creation transaction signature'); }
  const nonce = integer(type ? 1 : 0, 8);
  if (!eq(HE(rlpList([rlpBytes(sender), rlpUintEnc(nonce)])).subarray(12), address)) {
    return bad('the creation transaction derives a different token address');
  }
  return verifyIssuerInitcode(kids[to + 2].str, runtimeHash);
}

/** These strings come from the authenticated creation transaction, never from an RPC display label. */
export function issuerDisplay(args: IssuerConstructor): { name?: string; symbol?: string; decimals: 18 } {
  const name = args.name.every(n => n >= 0x20 && n <= 0x7e) && args.name.some(n => n !== 0x20)
    ? new TextDecoder().decode(args.name) : undefined;
  const symbol = args.symbol.every(n => n >= 0x21 && n <= 0x7e) ? new TextDecoder().decode(args.symbol) : undefined;
  return { name, symbol, decimals: 18 };
}
