/**
 * The reference command-line wallet of native bridge v2 (bft-core#1107): one command per bridge step, on the TypeScript plug-in, through a
 * deployment's public gateway only. docs/nb2-wallet-guide.md walks through it. A test wallet: its secret is unencrypted on disk.
 *
 *   npx tsx wallet/nb2-wallet.ts [--wallet DIR] COMMAND ...      (DIR defaults to ./nb2-wallet)
 *
 *   init --release FILE --rpc URL --release-sha256 HEX [--aggregator URL] [--trust-bundle FILE] [--trust-pin FILE] [--key-env NAME]
 *                              a new wallet for the deployment in FILE (nb2-release.json); the installation check; prints the EVM address to fund
 *   issuer-deploy | issuer-activate | issuer-export   publish one of the pinned ERC20 templates
 *   issuer-import | issuer-inspect                    verify an ERC20 by network and token address
 *   address                    the EVM address, its balance, and the wallet's Unicity owner key
 *   pin-release --release-sha256 HEX   add the published digest to an older native wallet
 *   deposit NAME AMOUNT        plan a deposit of AMOUNT UCT (the secret and its backup first), then send it to the vault; again with
 *                              NAME (AMOUNT optional) it reconciles the planned deposit and never sends a second one
 *   mint NAME                  wait for the deposit block's certificate, build the receipt proof and mint the token NAME
 *   transfer NAME NEW [--to-key KEY]   an ordinary Unicity transfer (to the wallet's next own key, or to another wallet's key)
 *   split NAME NEW=AMOUNT NEW=AMOUNT ...   split NAME into whole parts
 *   plan-return NAME [--recipient ADDR]    the capacity preflight of returning NAME to ADDR (default: the wallet's address); burns nothing
 *   burn NAME [--recipient ADDR]           preflight again on fresh state, then burn NAME for ADDR (irreversible)
 *   redeem NAME                build the witness from the chain, send the redeem transaction, wait for the payment
 *   tokens [--all]             the tokens the wallet holds (--all: also the spent ones)
 *   status                     where every deposit, transfer and return stands, and what to run next
 *
 * Reopening verifies the saved deployment evidence. The lock admits one process per wallet.
 */
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { keccak_256 } from '@noble/hashes/sha3.js';

import { abiEncode, addressWord, discoverIssuer, inspectIssuerCreation,
  issuerInitcode, LocalKeySigner, Nb2Error, PayerCertificationPendingError, RETURN_MARKET_FEES, signTx, WalletError,
  type IssuerTemplate, type EvmReader, type IssuerAdmissionPolicy } from '../packages/native-bridge-plugin/src/nb2/index.js';
import { concat, eq } from '../packages/native-bridge-plugin/src/bytes.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { rlpBytes, rlpList, rlpUintEnc } from '../packages/native-bridge-plugin/src/nb2/rlp.js';
import {
  RegistryLagExpired, Wallet, burn, connectionOf, hx, mint, parseAmount, planDeposit, planReturn, receive, redeem, resumePayout, sendDeposit, split, status, transfer, uct, unhex,
  type WalletConfig,
} from './core.js';
import { archiveRequired, circulationHeadroomText, paymentVanished, publishReturnBackup, reconcileReturn, readPayerPolicy, restoredFeeConsent, restoreReturn, returnHeadroom, routeRequired, type PayerPolicy } from './recovery.js';
import type { ReturnRecord } from '../packages/native-bridge-plugin/src/nb2/journal.js';
import { verifyTable, verifyVault } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { nativeAddresses } from './deployment.js';
import { checkedIssuerFees, DEFAULT_ISSUER_FEE_CAPS, issuerActivationCode, issuerReader, localIssuerRelease, type IssuerFeeCaps } from './issuer.js';

const formatUct = (wei: bigint | string): string => `${uct(wei)} UCT`;
function assetDisplay(w: Wallet): (amount: bigint | string) => string {
  const e = w.bridge.cfg.erc20;
  if (!e) return formatUct;
  const { symbol, decimals } = w.bridge.issuerMetadata() ?? {};
  const token = `${hx(e.token)} on chain ${w.bridge.cfg.chainId} (genesis ${hx(w.bridge.cfg.executionGenesis)})`;
  return (amount) => {
    const n = BigInt(amount);
    if (decimals === undefined || !symbol) return `${n} base units of ${token}`;
    const scale = 10n ** BigInt(decimals);
    const frac = String(n % scale).padStart(decimals, '0').replace(/0+$/, '');
    return `${n / scale}${frac ? '.' + frac : ''} ${symbol} (${n} base units, ${token})`;
  };
}
function baseUnits(s: string): bigint {
  if (!/^\d+$/.test(s) || BigInt(s) === 0n) throw new Error('use a positive integer in ERC20 base units');
  return BigInt(s);
}
const say = (s: string): void => console.log(s);
const retrying = (what: string) => (reason: string): void => say(`  ${what}: ${reason}, retrying`);

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const v = args[i + 1];
  if (v === undefined || v.startsWith('--')) throw new Error(`${name} needs a value`);
  args.splice(i, 2);
  return v;
}

function flag(args: string[], name: string): boolean {
  const i = args.indexOf(name);
  if (i >= 0) args.splice(i, 1);
  return i >= 0;
}

function need(args: string[], n: number, usage: string): void {
  if (args.length < n) throw new Error(`usage: ${usage}`);
}

/** An EVM address: 20 bytes of hex; a mixed-case one must carry its EIP-55 checksum. */
function address(s: string): Uint8Array {
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new Error(`not an EVM address: ${s}`);
  const body = s.slice(2);
  if (body !== body.toLowerCase() && body !== body.toUpperCase()) {
    const h = Buffer.from(keccak_256(new TextEncoder().encode(body.toLowerCase()))).toString('hex');
    const sum = [...body.toLowerCase()].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
    if (sum !== body) throw new Error(`${s} fails its EIP-55 checksum: check the address`);
  }
  return unhex(s);
}

function checksumAddress(addr: Uint8Array): string {
  const body = hx(addr).slice(2);
  const digest = Buffer.from(keccak_256(new TextEncoder().encode(body))).toString('hex');
  return '0x' + [...body].map((c, i) => parseInt(digest[i], 16) >= 8 ? c.toUpperCase() : c).join('');
}

async function issuerSend(evm: EvmReader, policy: IssuerAdmissionPolicy, signer: LocalKeySigner, to: Uint8Array, data: Uint8Array, caps: IssuerFeeCaps) {
  const [nonce, fees, estimate] = await Promise.all([evm.nonce(signer.address), evm.fees(),
    evm.estimateGas({from: signer.address, to, data, value: 0n})]);
  if (!('gas' in estimate)) throw new Error(`issuer transaction simulation refused: ${estimate.message}`);
  const gas = (estimate.gas * 6n + 4n) / 5n;
  if (gas > BigInt(policy.ingress.gas) || data.length > policy.ingress.calldataBytes) throw new Error('issuer call exceeds the network ingress limits');
  const { maxFeePerGas, maxPriorityFeePerGas, totalFee } = checkedIssuerFees(gas, fees.baseFee, fees.priority, caps);
  say(`Signing issuer transaction with gas limit ${gas}, fee ${maxFeePerGas} wei/gas, tip ${maxPriorityFeePerGas} wei/gas and maximum total ${totalFee} wei.`);
  const signed = await signTx(signer, {chainId: policy.network.chainId, nonce, gas, to, data, value: 0n, maxPriorityFeePerGas, maxFeePerGas});
  if (signed.raw.length > Math.min(policy.ingress.signedBytes, policy.ingress.peerSignedBytes, policy.ingress.frameBytes)) {
    throw new Error('signed issuer call exceeds the network ingress limits');
  }
  say(`transaction ${hx(signed.hash)}`);
  if (!eq(await evm.sendRaw(signed.raw), signed.hash)) throw new Error('RPC returned another transaction hash');
  return { ...signed, nonce };
}

async function waitForIssuerFinality(evm: EvmReader, hash: Uint8Array, next: string): Promise<void> {
  const until = Date.now() + 60_000;
  while (Date.now() < until) {
    const receipt = await evm.receipt(hash);
    if (receipt && await evm.isFinalizedBlock(BigInt(receipt.blockNumber), unhex(receipt.blockHash))) {
      if (BigInt(receipt.status) !== 1n) throw new Error(`issuer transaction ${hx(hash)} reverted`);
      return;
    }
    await delay(2_000);
  }
  throw new Error(`transaction ${hx(hash)} is still waiting for finality. Keep the printed values and run ${next} once it finalizes`);
}

async function issuerCommand(cmd: string, dir: string, args: string[]) {
  const required = (flag: string) => option(args, flag) ?? (() => { throw new Error(`${cmd} needs ${flag}`); })();
  const profile = {path: resolve(required('--network')), sha256: required('--network-sha256')};
  const rpc = required('--rpc');
  const aggregator = option(args, '--aggregator');
  const env = await issuerReader(profile, rpc, aggregator);
  const hints = { creationTx: txLocator(option(args, '--creation-tx')), activationTx: txLocator(option(args, '--activation-tx')) };
  const signer = () => {
    const name = option(args, '--signer-env') ?? 'ISSUER_KEY';
    const value = process.env[name];
    if (!value || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(value)) throw new Error(`${name} must hold the issuer’s 32-byte EVM key in hex`);
    return new LocalKeySigner(unhex(value));
  };
  const feeCap = (name: string, defaultValue: bigint) => {
    const value = option(args, name);
    return value === undefined ? defaultValue : issuerUnits(value);
  };
  const feeCaps = () => ({
    maxFeePerGas: feeCap('--max-fee-per-gas', DEFAULT_ISSUER_FEE_CAPS.maxFeePerGas),
    maxPriorityFeePerGas: feeCap('--max-priority-fee-per-gas', DEFAULT_ISSUER_FEE_CAPS.maxPriorityFeePerGas),
    maxTotalFee: feeCap('--max-total-fee', DEFAULT_ISSUER_FEE_CAPS.maxTotalFee),
  });
  const checkArgs = () => {
    if (args.length) throw new Error(`${cmd} does not accept ${args[0]}`);
  };
  if (cmd === 'issuer-deploy') {
    const template = required('--template') as IssuerTemplate;
    const templates = JSON.parse(readFileSync(new URL('../protocol/issuer/templates-v1.json', import.meta.url), 'utf8')).templates;
    if (!Object.hasOwn(templates, template)) throw new Error('unknown issuer template');
    const name = new TextEncoder().encode(required('--name'));
    const symbol = new TextEncoder().encode(required('--symbol'));
    const holder = address(required('--holder'));
    const initialSupply = issuerUnits(required('--supply'));
    const mint = template === 'CappedMintToken' ? {cap: issuerUnits(required('--cap')), minter: address(required('--minter'))} : undefined;
    const input = issuerInitcode(template, unhex(templates[template].initcode), {name, symbol, holder, initialSupply, mint});
    const payer = signer();
    const caps = feeCaps();
    checkArgs();
    const signed = await issuerSend(env.evm, env.policy, payer, new Uint8Array(), input, caps);
    const deployed = HE(rlpList([rlpBytes(payer.address), rlpUintEnc(signed.nonce)])).subarray(12);
    say(`For issuer-activate, use --token ${checksumAddress(deployed)} --creation-tx ${hx(signed.hash)}.`);
    await waitForIssuerFinality(env.evm, signed.hash, 'issuer-activate');
    return;
  }
  const token = address(required('--token'));
  const n = env.policy.network;
  if (cmd === 'issuer-activate') {
    const payer = signer();
    const caps = feeCaps();
    checkArgs();
    const located = await env.certified((reader, trust) => inspectIssuerCreation(reader, trust, n, token, hints.creationTx));
    await verifyTable(env.evm, located.head, nativeAddresses(profile.path), n.factory);
    const [vaultCode, recoveryCode] = await issuerActivationCode(profile, n, env.evm, located.head.hash);
    const data = concat(HE(new TextEncoder().encode('activate(address,bytes,bytes)')).subarray(0, 4),
      abiEncode([{ word: concat(new Uint8Array(12), token) }, {bytes: vaultCode}, {bytes: recoveryCode}]));
    const signed = await issuerSend(env.evm, env.policy, payer, n.factory, data, caps);
    say(`Predicted vault ${checksumAddress(located.vault)}, recovery ${checksumAddress(located.recovery)}.`);
    await waitForIssuerFinality(env.evm, signed.hash, 'issuer-export');
    return;
  }
  checkArgs();
  const tokenInfo = await env.certified(async (reader, trust) => {
    const identity = await discoverIssuer(reader, trust, n, token, hints);
    const head = await reader.certifiedExecutionHead(identity.cfg, trust);
    await verifyTable(reader, head, nativeAddresses(profile.path), n.factory);
    await verifyVault(reader, head, identity.vault, identity.gamma, identity.vaultRuntime);
    return identity;
  });
  const details = { chainId: n.chainId.toString(), genesis: hx(n.executionGenesis), token: checksumAddress(token), vault: checksumAddress(tokenInfo.vault),
    recovery: checksumAddress(tokenInfo.recovery), domain: hx(tokenInfo.domain), template: tokenInfo.template,
    name: tokenInfo.name ?? null, symbol: tokenInfo.symbol ?? null, decimals: tokenInfo.decimals, initialSupply: tokenInfo.args.initialSupply.toString(), liabilityCap: tokenInfo.cfg.Qmax.toString(),
    ...(tokenInfo.args.mint ? { cap: tokenInfo.args.mint.cap.toString(), minter: checksumAddress(tokenInfo.args.mint.minter) } : {}),
    creationTx: hx(tokenInfo.creationTx), activationTx: hx(tokenInfo.activationTx) };
  if (cmd !== 'issuer-import') {
    say(JSON.stringify(details, null, 2));
    return;
  }
  localIssuerRelease(tokenInfo, env.policy, profile);
  const release = {schema: 'unicity-nb2-issuer-wallet-v1', issuerProfileSha256: profile.sha256,
    token: hx(tokenInfo.token), creationTx: hx(tokenInfo.creationTx), activationTx: hx(tokenInfo.activationTx)};
  mkdirSync(dir, {recursive: true, mode: 0o700});
  const file = resolve(join(dir, 'issuer-deployment.json'));
  const bytes = JSON.stringify(release, null, 2) + '\n';
  try { writeFileSync(file, bytes, {flag: 'wx', mode: 0o600}); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST' || readFileSync(file, 'utf8') !== bytes) throw error; }
  const cfg: WalletConfig = { ...connectionOf({release: file, rpc, trustBundle: env.trustBundle, trustPin: env.trustPin, aggregator}), issuerProfile: profile };
  using wallet = await Wallet.create(dir, cfg, () => Uint8Array.from(randomBytes(32)));
  say(JSON.stringify({...details, payer: checksumAddress(wallet.signer.address)}, null, 2));
}

function txLocator(value?: string): Uint8Array | undefined {
  if (value === undefined) return;
  if (!/^0x[0-9a-fA-F]{64}$/.test(value)) throw new Error('an issuer transaction locator is a 32-byte hash');
  return unhex(value);
}

function issuerUnits(value: string) {
  if (!/^(0|[1-9][0-9]{0,77})$/.test(value)) throw new Error('issuer supplies and caps are uint256 base units');
  return BigInt(value);
}

async function init(dir: string, args: string[]): Promise<void> {
  const release = option(args, '--release');
  const rpc = option(args, '--rpc');
  if (!release || !rpc) throw new Error('usage: init --release FILE --rpc URL --release-sha256 HEX [--aggregator URL] [--trust-bundle FILE] [--trust-pin FILE] [--key-env NAME]');
  const keyEnv = option(args, '--key-env');
  const cfg: WalletConfig = { ...connectionOf({ release, rpc, releaseSha256: option(args, '--release-sha256'),
    aggregator: option(args, '--aggregator'), trustBundle: option(args, '--trust-bundle'), trustPin: option(args, '--trust-pin') }), ...(keyEnv ? { keyEnv } : {}) };
  // Check the certified deployment before saving the wallet.
  using w = await Wallet.create(dir, cfg, () => Uint8Array.from(randomBytes(32)));
  say(`wallet ${resolve(dir)} for the ${w.pins.build} vault ${hx(w.bridge.cfg.vault)} on chain ${w.bridge.cfg.chainId}`);
  say(`verified the genesis bridge table, vault runtime and configuration`);
  const e = w.bridge.cfg.erc20;
  say(e ? `fund ${hx(w.signer.address)} with ${hx(e.token)} for deposits and UCT for gas`
    : `fund this EVM address with UCT for deposits and gas: ${hx(w.signer.address)}`);
}

const PAYER_CERTIFICATION_WAIT_MS = 120_000;
const PAYOUT_POLL_MS = 2_000;

async function continueReturn(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, ordinary: boolean, cold = false): Promise<void> {
  const formatAmount = assetDisplay(w);
  const consent = restoredFeeConsent(policy);
  if (consent) say(consent);
  const settlementLimit = 1 + (w.pins.b1Admission?.envelope?.bounds?.settlementRetries ?? 0);
  let failedSettlements = 0;
  let waitingFor: string | undefined;
  let payerDeadline: number | undefined;
  for (;;) {
    let result: Awaited<ReturnType<typeof resumePayout>>;
    try {
      result = await resumePayout(w, rec, policy, ordinary, cold);
    } catch (error) {
      if (!(error instanceof PayerCertificationPendingError)) throw error;
      const now = performance.now();
      if (payerDeadline === undefined) {
        payerDeadline = now + PAYER_CERTIFICATION_WAIT_MS;
        say("waiting for the payer's newer transaction to be certified");
      }
      if (now >= payerDeadline) {
        throw new Error("The payer's newer transaction still awaits certification after two minutes. The burn is still valid. Repeat the command to continue recovery.", { cause: error });
      }
      await delay(Math.min(PAYOUT_POLL_MS, payerDeadline - now));
      continue;
    }
    payerDeadline = undefined;
    if (result.state === 'paid') {
      say(`paid ${formatAmount(rec.amount)} to ${rec.recipient} in block ${result.blockNumber}, tx ${hx(result.txHash)}`);
      return;
    }
    if (result.state === 'needs-archive') archiveRequired(result.txHash, result.missing);
    if (result.state === 'vanished') paymentVanished(result.txHash);
    if (result.state === 'route-blocked') routeRequired(result);
    if (result.state === 'not-paid') {
      if (result.lastFailure?.action === 'rebuild-history') {
        throw new Error(`Ordinary payout ${hx(result.lastFailure.txHash)} became stale and reverted. The burn is still valid. `
          + (ordinary ? 'Run the command again without --ordinary to continue through recovery.' : 'Run this command again to continue through recovery.'));
      }
      throw new Error('no certified payment is available');
    }
    if (result.state === 'checkpoint') {
      say(`certified recovery checkpoint ${hx(result.txHash)}`);
      waitingFor = undefined;
      continue;
    }
    if (result.state === 'retry') {
      if (result.packet === 'settle' && ++failedSettlements >= settlementLimit) {
        throw new Error(`Reached the ${settlementLimit}-attempt settlement limit for this command (last transaction ${hx(result.txHash)}). The burn is still valid. Repeat the command to continue recovery.`);
      }
      say(`certified failed transaction ${hx(result.txHash)}; replanning the return`);
      waitingFor = undefined;
      continue;
    }
    const hash = hx(result.txHash);
    if (hash !== waitingFor) {
      say(`waiting for certification of ${hash}`);
      waitingFor = hash;
    }
    await delay(PAYOUT_POLL_MS);
  }
}

async function relay(dir: string, args: string[], policy: PayerPolicy, ordinary: boolean, cold: boolean, retryReceiptLimit = false): Promise<void> {
  const release = option(args, '--release');
  const rpc = option(args, '--rpc');
  const payerEnv = option(args, '--payer-env');
  const key = payerEnv && process.env[payerEnv];
  if (!release || !rpc || !key) throw new Error('resume requires --release FILE --rpc URL --payer-env NAME with the relayer payer key');
  const network = option(args, '--network');
  const networkSha256 = option(args, '--network-sha256');
  if ((network === undefined) !== (networkSha256 === undefined)) throw new Error('use --network and --network-sha256 together');
  const profile = network && networkSha256 ? {path: resolve(network), sha256: networkSha256} : undefined;
  const conn = connectionOf({ release, rpc, releaseSha256: option(args, '--release-sha256'),
    trustBundle: option(args, '--trust-bundle') ?? (profile && resolve(profile.path, '../trust-base.bundle.cbor')),
    trustPin: option(args, '--trust-pin') ?? (profile && resolve(profile.path, '../trust-base.genesis.entryid')),
    issuerProfile: profile, aggregator: option(args, '--aggregator') });
  need(args, 1, 'resume BACKUP --release FILE --rpc URL --payer-env NAME --return-policy FILE [--release-sha256 HEX]');
  using w = await new Wallet(dir, unhex(key), conn).open({ allowReturnsOnly: true });
  w.retryReceiptLimit = retryReceiptLimit;
  const rec = await restoreReturn(w, resolve(args[0]), policy);
  await continueReturn(w, rec, policy, ordinary, cold);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const dir = option(args, '--wallet') ?? 'nb2-wallet';
  const [cmd, ...rest] = args;
  if (cmd === 'init') return init(dir, rest);
  if (cmd === 'pin-release') {
    const digest = option(rest, '--release-sha256');
    if (!digest || rest.length) throw new Error('usage: pin-release --release-sha256 HEX');
    Wallet.pinRelease(dir, digest);
    return say('Pinned the native release. New deposits still require the certified bridge check.');
  }
  if (['issuer-deploy', 'issuer-activate', 'issuer-export', 'issuer-import', 'issuer-inspect'].includes(cmd)) {
    return issuerCommand(cmd, dir, rest);
  }
  const recipientOpt = option(rest, '--recipient');
  const minCreditOpt = option(rest, '--min-credit');
  const toKeyOpt = option(rest, '--to-key');
  const policyPath = option(rest, '--return-policy');
  const policy = policyPath ? readPayerPolicy(policyPath) : undefined;
  const backup = option(rest, '--backup');
  const ordinary = flag(rest, '--ordinary');
  const cold = flag(rest, '--recover');
  const retryReceiptLimit = flag(rest, '--retry-receipt-limit');
  if (ordinary && cold) throw new Error('choose one return route');
  if (cmd === 'resume') {
    if (!policy) throw new Error('resume requires --return-policy FILE');
    return relay(dir, rest, policy, ordinary, cold, retryReceiptLimit);
  }
  const all = flag(rest, '--all');
  const recoverProof = flag(rest, '--recover-proof');
  if (recoverProof && cmd !== 'mint' && cmd !== 'transfer') throw new Error('--recover-proof requires mint or transfer');
  const allowUnreturnable = flag(rest, '--allow-unreturnable');
  const circulation = cmd === 'receive' || cmd === 'transfer' || cmd === 'split';
  if (allowUnreturnable && !circulation) throw new Error('--allow-unreturnable requires receive, transfer or split');
  const acceptCirculation = async <T>(operation: () => Promise<T>): Promise<T> => {
    try { return await operation(); }
    catch (error) {
      if (!allowUnreturnable && error instanceof Nb2Error && error.rule === 'CapacityPreflight') {
        throw new Error(`${error.detail ?? error.message}. To continue on Unicity, explicitly rerun with --allow-unreturnable.`);
      }
      throw error;
    }
  };
  const recipient = recipientOpt ? address(recipientOpt) : undefined;
  // Deposits need the certified installation and a live endpoint check. A missing table proof must not strand a return.
  const allowReturnsOnly = ['deposit', 'mint', 'plan-return', 'burn', 'backup-return', 'redeem'].includes(cmd);
  using w = await Wallet.load(dir).open({ allowReturnsOnly });
  w.retryReceiptLimit = retryReceiptLimit;
  const erc20 = w.bridge.cfg.erc20;
  if (minCreditOpt !== undefined && (!erc20 || cmd !== 'deposit')) throw new Error('--min-credit requires an ERC20 deposit');
  const parseAssetAmount = erc20 ? baseUnits : parseAmount;
  const formatAmount = assetDisplay(w);
  switch (cmd) {
    case 'address': {
      say(`EVM address ${hx(w.signer.address)}: ${formatUct(await w.bridge.evm.balance(w.signer.address))}`);
      say(`Unicity owner key ${hx(w.ownerPub(0))}`);
      return;
    }
    case 'deposit': {
      need(rest, 1, 'deposit NAME AMOUNT');
      const [name, amount] = rest;
      if (!w.has(name)) {
        need(rest, 2, 'deposit NAME AMOUNT');
        if (erc20) {
          if (minCreditOpt === undefined) throw new Error('ERC20 deposit requires --min-credit in base units');
        }
        const minimum = minCreditOpt === undefined ? undefined : baseUnits(minCreditOpt);
        const plan = await planDeposit(w, name, parseAssetAmount(amount), minimum);
        say(`planned deposit intent ${plan.intent} as ${name}, requested ${formatAmount(plan.amount)}${minimum === undefined ? '' : `, minimum credit ${formatAmount(minimum)}`}`);
      } else {
        // a deposit already planned under NAME is only reconciled (submitDeposit never sends it twice), and only for its own amount
        const e = w.entry(name);
        if (e.intent === undefined) throw new Error(`the wallet already has a token named ${name}`);
        const requested = BigInt(e.requested ?? e.amount);
        if (amount !== undefined && parseAssetAmount(amount) !== requested) throw new Error(`${name} requested ${formatAmount(requested)}`);
        if (minCreditOpt !== undefined && e.minCredit !== String(baseUnits(minCreditOpt))) throw new Error('minimum credit differs from the saved intent');
      }
      const r = await sendDeposit(w, name);
      say(`deposit ${r.depositNumber} in block ${r.blockNumber} (tx ${hx(r.txHash)})`);
      if (erc20) say(`observed lock credit ${formatAmount(w.entry(name).amount)}. Mint verifies the certified receipt.`);
      say(`next: mint ${name}`);
      return;
    }
    case 'mint': {
      need(rest, 1, 'mint NAME [--recover-proof]');
      const m = await mint(w, rest[0], retrying('the deposit proof'), recoverProof);
      say(`minted ${rest[0]}: ${formatAmount(m.amount)} from deposit ${m.depositNumber}, token ${hx(m.tokenId).slice(0, 18)}.., J ${m.reasonBytes} bytes`);
      return;
    }
    case 'receive': {
      const owner = Number(option(rest, '--owner') ?? '0');
      if (!Number.isSafeInteger(owner) || owner < 0) throw new Error('owner index must be a nonnegative integer');
      need(rest, 2, 'receive NAME TOKEN_FILE [--owner INDEX]');
      say(await acceptCirculation(() => receive(w, rest[0], Uint8Array.from(readFileSync(rest[1])), owner, allowUnreturnable)));
      return;
    }
    case 'transfer': {
      need(rest, 2, 'transfer NAME NEW [--to-key KEY] [--recover-proof]');
      const own = (w.entry(rest[0]).owner + 1) % 4;
      const token = await acceptCirculation(() => transfer(w, rest[0], rest[1], own, toKeyOpt ? unhex(toKeyOpt) : undefined, recoverProof, allowUnreturnable));
      say(await returnHeadroom(w, token));
      if (toKeyOpt) say(`transferred ${rest[0]} to ${toKeyOpt}: hand ${resolve(w.dir, 'tokens', w.entry(rest[1]).file)} to its owner`);
      else say(`transferred ${rest[0]} as ${rest[1]} to the wallet's owner key ${own}`);
      return;
    }
    case 'split': {
      need(rest, 3, 'split NAME NEW=AMOUNT NEW=AMOUNT ...');
      const parts = rest.slice(1).map((s) => {
        const [label, amount] = s.split('=');
        if (!label || !amount) throw new Error(`a part is NEW=AMOUNT: ${s}`);
        return { label, amount: parseAssetAmount(amount) };
      });
      const children = await acceptCirculation(() => split(w, rest[0], w.entry(rest[0]).owner, parts, allowUnreturnable));
      say(`split ${rest[0]} into ${parts.map((p) => `${p.label} (${formatAmount(p.amount)})`).join(' + ')}`);
      if (erc20 || w.pins.b1Admission?.circulation) children.forEach((token, index) => say(`${parts[index].label} ${circulationHeadroomText(w, token)}`));
      return;
    }
    case 'plan-return': {
      need(rest, 1, 'plan-return NAME [--recipient ADDR]');
      const p = await planReturn(w, rest[0], recipient, retrying('the seal receipt'), policy);
      say(`the preflight passes: ${rest[0]} (${formatAmount(p.amount)}) to ${hx(p.recipient)} at index a = ${p.a}, vault at segment ${p.cObs}`);
      if (p.record.recovery) {
        const q = p.record.recovery;
        say(`  recovery reserves ${q.calls} calls and at most ${q.totalFee} wei through settlement`);
        if (p.price) {
          say(`  at current fees the same calls cost about ${p.price.estimatedFee} wei, with a base fee of ${p.price.baseFeePerGas} wei/gas at certified block ${q.admission!.block}`);
          say(`  priced at segment ${q.observed} with room for ${p.price.reserveSegments} more seals and ${p.price.settlementRetries} settlement retries`);
        } else {
          say(`  funded at segment ${q.observed} with certified receipt p99 ${q.receiptP99Ms} ms, final settlement allowance ${q.finalInclusionMs} ms and qualified horizon ${q.qualifiedForMs} ms`);
        }
      } else {
        say(`  ordinary gas limit ${p.gasLimit} of ${w.pins.userGasLimit}; room for ${p.pMax} historical proofs, ${p.marginSegments} beyond the reserve`);
      }
      say(`  ${p.price?.marketFeeDisclosure ?? RETURN_MARKET_FEES}`);
      for (const x of p.warnings) say(`  warning: ${x}`);
      say(`nothing is burned. Run burn ${rest[0]} to return it: the preflight runs again on fresh state first`);
      return;
    }
    case 'burn': {
      need(rest, 1, 'burn NAME [--recipient ADDR]');
      if (erc20) say('The signed burn fixes this recipient. Keep the private backup to resume that return.');
      if (!w.pins.b1Admission) say(RETURN_MARKET_FEES);
      const b = await burn(w, rest[0], recipient, retrying('the burn'), policy, backup && resolve(backup), (price) => {
        say(`Before signing, keep ${price.totalFee} wei in reserve for up to ${price.calls} transactions. At current fees they cost about ${price.estimatedFee} wei.`);
        say(`The bid cap is ${price.maxFeePerGas} wei/gas. The current base fee is ${price.baseFeePerGas} wei/gas.`);
        say(price.marketFeeDisclosure);
      });
      if (b.plan === null) say(`${rest[0]} was already burned: resumed`);
      else say(`the preflight passes again at index a = ${b.plan.a}`);
      const rec = await w.returnRecord(rest[0]);
      say(`burned ${rest[0]} for ${rec.recipient}: ${formatAmount(rec.amount)}, redemption ID ${hx(b.eta).slice(0, 18)}.., ${b.evidenceBytes} evidence bytes`);
      say(`next: redeem ${rest[0]}`);
      return;
    }
    case 'backup-return': {
      need(rest, 2, 'backup-return NAME FILE');
      await publishReturnBackup(w, await w.returnRecord(rest[0]), resolve(rest[1]));
      say('private return backup saved');
      return;
    }
    case 'redeem': {
      need(rest, 1, 'redeem NAME [--retry-receipt-limit]');
      const ret = await w.returnRecord(rest[0]);
      if (cold || ret.recovery || w.release.recovery !== undefined || policy) {
        if (policy) await continueReturn(w, ret, policy, ordinary, cold);
        else {
          const { result } = await reconcileReturn(w, ret, undefined, undefined, false);
          if (result.state === 'needs-archive') archiveRequired(result.txHash, result.missing);
          if (result.state === 'vanished') paymentVanished(result.txHash);
          if (result.state === 'route-blocked') routeRequired(result);
          if (result.state !== 'paid') throw new Error('redeem requires --return-policy FILE');
          say(`paid ${formatAmount(ret.amount)} to ${ret.recipient} in block ${result.blockNumber}, tx ${hx(result.txHash)}`);
        }
        if ((await w.returnRecord(rest[0])).status === 'paid') w.update(rest[0], { note: 'paid' });
        return;
      }
      const r = await redeem(w, rest[0], 60, 3_000, (why) => say(`  ${why}; waiting`));
      const rec = await w.returnRecord(rest[0]);
      if (r.state === 'paid') say(`paid ${formatAmount(rec.amount)} to ${rec.recipient} in block ${r.blockNumber} (tx ${hx(r.txHash)}); ${rec.sends.length} redeem transaction${rec.sends.length === 1 ? '' : 's'} sent`);
      else if (r.state === 'needs-archive') archiveRequired(r.txHash, r.missing);
      else if (r.state === 'vanished') paymentVanished(r.txHash);
      else if (r.state === 'route-blocked') routeRequired(r);
      else if (r.state === 'pending') throw new Error(`Payout transaction ${hx(r.txHash)} awaits certification. Run redeem ${rest[0]} again to reconcile.`);
      else throw new Error(`${rest[0]} is not paid${r.lastFailure ? `: ${r.lastFailure.action}, ${r.lastFailure.error?.rule ?? 'no revert data'}` : ''}. The burn is intact; see status`);
      return;
    }
    case 'tokens': {
      // the tokens the wallet holds; --all also lists the spent ones (split, transferred, sent, burned) and deposits not minted yet
      for (const l of w.labels()) {
        const e = w.entry(l);
        const token = w.token(l);
        const minted = token.length > 0;
        if (!all && (e.spent || !minted)) continue;
        say(`${l}: ${formatAmount(e.amount)}${e.spent ? ` (spent: ${e.spent})` : !minted ? ' (deposit, not minted)' : ''}`);
        if ((erc20 || w.pins.b1Admission?.circulation) && minted && !e.spent) say(`  ${circulationHeadroomText(w, token)}`);
      }
      return;
    }
    case 'status': {
      for (const line of await status(w)) say(line);
      return;
    }
    default:
      throw new Error(`unknown command ${cmd ?? '(none)'}: init, address, deposit, mint, receive, transfer, split, plan-return, burn, backup-return, resume, redeem, tokens, status`);
  }
}

main().catch((e) => {
  if (e instanceof RegistryLagExpired) {
    console.error(`not paid yet: ${e.message}`);
    process.exit(1);
  }
  const payerFunds = e instanceof Nb2Error && e.rule === 'CapacityPreflight' &&
    (e.detail?.startsWith('insufficient payer balance') || e.detail === 'insufficient free payer balance');
  const message = e instanceof Nb2Error ? `refused: ${e.rule}: ${e.message}` : e instanceof WalletError ? `refused: ${e.reason}: ${e.message}` : `error: ${(e as Error).message ?? e}`;
  console.error(message + (payerFunds ? ' If you just funded the payer, wait for the next certified block and repeat the command.' : ''));
  process.exit(1);
});
