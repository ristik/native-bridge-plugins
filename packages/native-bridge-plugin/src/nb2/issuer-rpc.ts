/** Discover an issuer's bridge using the gateway reader and the local network pin. */
import { concat, eq, toHex } from '../bytes.js';
import { addressWord, decodeBytesReturn } from './abi.js';
import { ascii, beInt, u256 } from './cbor.js';
import { configIdentities, decodeConfig, domainOf, PRODUCTION_PARAMS } from './config.js';
import { HE } from './crypto.js';
import { TOPIC, verifyReceiptLog } from './deposit.js';
import { erc20Create2 } from './erc20.js';
import { refuse } from './errors.js';
import { ISSUER_TEMPLATES, issuerDisplay, verifyIssuerCreation } from './issuer-template.js';
import { RECEIPT_RULE_V2, type IssuerIdentity, type IssuerLocators, type IssuerNetwork } from './issuer.js';
import type { EvmReader } from './rpc.js';
import { bindTrust, requireWalletEvm, type TrustInput } from './trust.js';

const hex = (b: Uint8Array) => '0x' + toHex(b);
const selector = (s: string) => HE(ascii(s)).subarray(0, 4);
const transfer = HE(ascii('Transfer(address,address,uint256)'));
const zero = new Uint8Array(32);
const roleSlot = (address: Uint8Array) => beInt(HE(addressWord(address), zero));

async function locate(evm: EvmReader, emitter: Uint8Array, topics: string[], from: bigint, certifiedHeight: bigint) {
  // Include the execution tip so a transaction in its block can be found before its certifying child arrives.
  // The log search gives only a locator. The receipt and state proofs below establish the facts.
  const through = certifiedHeight + 1n;
  for (let start = from; start <= through; start += 10_000n) {
    const end = start + 9_999n < through ? start + 9_999n : through;
    const hits = await evm.logs(emitter, topics, start, end);
    if (hits.length) return hits[0].transactionHash;
  }
  return refuse('EvidenceMissing', 'issuer token: certified history unavailable; supply the original transaction hashes and an archive reader');
}

export async function inspectIssuerCreation(evm: EvmReader, trust: TrustInput, network: IssuerNetwork, token: Uint8Array,
  creationHint?: Uint8Array) {
  network = structuredClone(network);
  token = token.slice();
  creationHint = creationHint?.slice();
  const reject = (reason: string): never => refuse('BadDeployment', `issuer token: ${reason}`);
  if (network.receiptRule !== RECEIPT_RULE_V2 || network.factoryBlock < 0n || token.length !== 20 || token.every(n => n === 0)) {
    return reject('the network does not pin receipt rule v2 or the token address is invalid');
  }
  const chain = await evm.chainId();
  const genesis = await evm.headerByNumber(0n);
  if (chain !== network.chainId || !genesis || !eq(genesis.hash, network.executionGenesis)) return reject('RPC serves another network');
  const tokenWord = addressWord(token);
  const vault = erc20Create2(network.factory, tokenWord, network.vaultInitcodeHash);
  const recovery = erc20Create2(network.factory, HE(tokenWord), network.recoveryInitcodeHash);
  const gamma = decodeBytesReturn(await evm.call(network.factory, concat(selector('config(address)'), tokenWord)));
  const cfg = decodeConfig(gamma, PRODUCTION_PARAMS);
  requireWalletEvm(cfg);
  if (!cfg.erc20 || cfg.chainId !== chain || !eq(cfg.executionGenesis, network.executionGenesis) ||
      !eq(cfg.rootGenesis, network.rootGenesis) || !eq(cfg.erc20.token, token) || !eq(cfg.vault, vault) ||
      !eq(cfg.semanticProfileHash, network.semanticProfileHash)) return reject('the factory returned a different bridge configuration');
  const identities = configIdentities(cfg);
  if (!eq(cfg.asset, identities.asset) || !eq(cfg.ty, identities.ty) || !eq(cfg.aid, identities.aid)) {
    return reject('the bridge asset identifiers do not bind this token');
  }
  bindTrust(trust, cfg);
  const head = await evm.certifiedExecutionHead(cfg, trust);
  const creationTx = creationHint ?? await locate(evm, token, [hex(transfer), hex(zero)], 0n, head.header.number);
  const created = await evm.readCurrentReceipt(cfg, trust,
    (witnessOf) => evm.receiptProof(creationTx, token, transfer, false, undefined, [], undefined, true, undefined, witnessOf));
  const minted = await verifyReceiptLog(cfg, trust, created.proof, token);
  const creationBlockHash = HE(created.proof.header);
  if (minted.header.number > head.header.number) {
    return refuse('Unconfirmed', `issuer token: the authenticated head has not reached creation block ${minted.header.number}`);
  }
  if (!await evm.isFinalizedBlock(minted.header.number, creationBlockHash)) {
    return refuse('Unconfirmed', 'issuer token: the certified creation is not finalized');
  }
  const [tokenAccount, , verifier] = await Promise.all([
    evm.accountAt(head, token), evm.storageAt(head, network.factory, network.factoryRuntimeHash, []), evm.accountAt(head, cfg.verifier),
  ]);
  const tokenRuntime = tokenAccount.codeHash;
  if (!tokenRuntime || !Object.values(ISSUER_TEMPLATES).some(t => t.runtimeHash === toHex(tokenRuntime))) {
    return reject('runtime is outside the published templates');
  }
  if (!verifier.codeHash || !eq(verifier.codeHash, cfg.verifierCodeHash)) return reject('certified verifier runtime differs from the factory configuration');
  const raw = await evm.transactionAt(creationBlockHash, created.proof.txIndex, creationTx);
  const {template, args} = verifyIssuerCreation(raw, chain, token, tokenRuntime);
  const mintTopics = [transfer, zero, addressWord(args.holder)];
  if (minted.topics.length !== mintTopics.length || minted.topics.some((t, i) => !eq(t, mintTopics[i])) ||
      !eq(minted.data, u256(args.initialSupply))) return reject('certified initial mint differs from the template constructor');
  return { cfg, gamma, template, args, token, tokenRuntime, vault, recovery, creationTx, head,
    creationBlock: minted.header.number, creationIndex: created.proof.txIndex };
}

export async function discoverIssuer(evm: EvmReader, trust: TrustInput, network: IssuerNetwork, token: Uint8Array,
  hints: IssuerLocators = {}): Promise<IssuerIdentity> {
  network = structuredClone(network);
  hints = structuredClone(hints);
  const reject = (reason: string): never => refuse('BadDeployment', `issuer token: ${reason}`);
  const { cfg, gamma, tokenRuntime, template, args, vault, recovery, creationTx, creationBlock, creationIndex, head } =
    await inspectIssuerCreation(evm, trust, network, token, hints.creationTx);
  token = cfg.erc20!.token;
  const topics = [TOPIC.ERC20Activated, addressWord(token), addressWord(vault), addressWord(recovery)];
  const activationTx = hints.activationTx ?? await locate(evm, network.factory, topics.map(hex), network.factoryBlock, head.header.number);
  const activation = await evm.readCurrentReceipt(cfg, trust,
    (witnessOf) => evm.receiptProof(activationTx, network.factory, topics[0], false, {topics}, [], undefined, true, undefined, witnessOf));
  const activated = await verifyReceiptLog(cfg, trust, activation.proof, network.factory);
  const activationBlockHash = HE(activation.proof.header);
  if (activated.header.number > head.header.number) {
    return refuse('Unconfirmed', `issuer token: the authenticated head has not reached activation block ${activated.header.number}`);
  }
  if (!await evm.isFinalizedBlock(activated.header.number, activationBlockHash)) {
    return refuse('Unconfirmed', 'issuer token: the certified activation is not finalized');
  }
  const [roles, vaultAccount, recoveryAccount] = await Promise.all([
    evm.storageAt(head, network.factory, network.factoryRuntimeHash, [roleSlot(vault), roleSlot(recovery)], [vault, recovery]),
    evm.accountAt(head, vault), evm.accountAt(head, recovery),
  ]);
  const vaultRuntime = vaultAccount.codeHash;
  const recoveryRuntime = recoveryAccount.codeHash;
  if (!vaultRuntime || !recoveryRuntime || roles[0] !== 3n || roles[1] !== 4n) {
    return reject('the predicted bridge pair is not registered at the pinned factory');
  }

  const domain = domainOf(gamma);
  if (activated.header.number < network.factoryBlock || activated.topics.length !== topics.length ||
      activated.topics.some((t, i) => !eq(t, topics[i])) || !eq(activated.data, concat(domain, vaultRuntime, recoveryRuntime))) {
    return reject('certified factory activation differs from the predicted pair or domain');
  }
  await evm.transactionAt(activationBlockHash, activation.proof.txIndex, activationTx);

  if (creationBlock > activated.header.number ||
      (creationBlock === activated.header.number && creationIndex >= activation.proof.txIndex)) {
    return reject('the token was not created before its activation');
  }
  return { cfg, gamma, domain, template, args, ...issuerDisplay(args), token, tokenRuntime, vault, vaultRuntime,
    recovery, recoveryRuntime, creationTx, activationTx, activationBlock: activated.header.number };
}
