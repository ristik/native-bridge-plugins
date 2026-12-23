/** The receipt-rule-v2 genesis table is immutable. Only the account path is available on the public gateway. */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { eq, fromHex, toHex } from '../packages/native-bridge-plugin/src/bytes.js';
import { beInt, u256 } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import { buildParams, decodeConfig, domainOf } from '../packages/native-bridge-plugin/src/nb2/config.js';
import { HE } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { refuse } from '../packages/native-bridge-plugin/src/nb2/errors.js';
import { buildTrie } from '../packages/native-bridge-plugin/src/nb2/mpt.js';
import { rlpBytes, rlpList, rlpUintEnc } from '../packages/native-bridge-plugin/src/nb2/rlp.js';
import { isReadRpcMethod, type EvmReader, type JsonRpc } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { requireWalletEvm, type TrustInput } from '../packages/native-bridge-plugin/src/nb2/trust.js';
import type { DeploymentPins } from '../packages/native-bridge-plugin/src/nb2/bridge.js';

const TABLE = fromHex('ff000000000000000000000000000000000000e1')!;
const INVALID = HE(Uint8Array.of(0xfe));
type Head = Awaited<ReturnType<EvmReader['certifiedExecutionHead']>>;

function address(raw: unknown): Uint8Array {
  if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(raw)) return refuse('BadDeployment', 'missing or malformed bridge address');
  return fromHex(raw.slice(2))!;
}

export interface NativeAddresses { vault: string; recovery: string }

/** The issuer profile has only the factory. The two native address hints come from the public file beside it. */
export function nativeAddresses(profilePath: string): NativeAddresses {
  const file = JSON.parse(readFileSync(join(dirname(profilePath), 'nb2-release.json'), 'utf8'));
  return { vault: file.pins?.vaultAddress, recovery: file.recovery?.address };
}

export async function verifyTable(evm: EvmReader, head: Head, native: NativeAddresses, factory: Uint8Array): Promise<void> {
  const entries = [
    { role: 1n, addr: address(native.vault) }, { role: 2n, addr: address(native.recovery) }, { role: 5n, addr: factory },
  ].sort((a, b) => Buffer.compare(a.addr, b.addr));
  const words = [3n];
  for (const [i, { role, addr }] of entries.entries()) {
    if (addr.length !== 20 || beInt(addr) === 0n || eq(addr, TABLE) || (i > 0 && eq(addr, entries[i - 1].addr))) {
      refuse('BadDeployment', 'invalid or duplicate bridge emitter');
    }
    words.push((role << 160n) | beInt(addr));
  }
  const { root } = buildTrie(words.map((word, i) => [HE(u256(i)), rlpUintEnc(word)]), null);
  const { codeHash, storageRoot } = await evm.accountAt(head, TABLE);
  if (!codeHash || !eq(codeHash, INVALID) || !storageRoot || !eq(storageRoot, root)) {
    refuse('BadDeployment', 'missing or mismatched certified genesis bridge table');
  }
}

export async function verifyDeployment(evm: EvmReader, trust: TrustInput, pins: DeploymentPins, release: Record<string, unknown>, native?: NativeAddresses) {
  const cfg = decodeConfig(pins.gamma, buildParams(pins.build));
  requireWalletEvm(cfg);
  let factory: Uint8Array;
  if (cfg.erc20) {
    // The factory registers the ERC20 children. Discovery checks their roles and activation.
    if (!native || !pins.erc20) return refuse('BadDeployment', 'missing native bridge addresses for the issuer');
    factory = pins.erc20.factory;
  } else {
    const deployment = release.deployment as { deployer?: string; erc20?: { factory: string }; contracts?: { recovery?: { address: string } } } | undefined;
    const vault = (release.pins as { vaultAddress?: string }).vaultAddress ?? '0x' + toHex(cfg.vault);
    if (!eq(address(vault), cfg.vault)) refuse('BadDeployment', 'vault address differs from the configuration');
    const deployed = deployment?.contracts?.recovery?.address;
    const recovery = (release.recovery as { address: string } | undefined)?.address ?? deployed;
    if (!recovery || (deployed && !eq(address(recovery), address(deployed)))) {
      return refuse('BadDeployment', 'missing or inconsistent recovery address');
    }
    native = { vault, recovery };
    // Native-only releases omit the factory graph. bridge_receipts.py assigns CREATE nonce 7 to the factory.
    factory = deployment?.erc20 ? address(deployment.erc20.factory)
      : HE(rlpList([rlpBytes(address(deployment?.deployer)), rlpUintEnc(7)])).slice(12);
  }
  const head = await evm.certifiedExecutionHead(cfg, trust);
  await verifyTable(evm, head, native, factory);
  await verifyVault(evm, head, cfg.vault, pins.gamma, pins.vaultRuntimeCodeHash);
}

export async function verifyVault(evm: EvmReader, head: Head, vault: Uint8Array, gamma: Uint8Array, runtimeHash: Uint8Array) {
  const { codeHash } = await evm.accountAt(head, vault);
  if (!codeHash || !eq(codeHash, runtimeHash)) refuse('BadDeployment', 'certified vault runtime differs from the release');
  const code = await evm.code(vault);
  if (!eq(HE(code), codeHash) || !Buffer.from(code).includes(Buffer.from(domainOf(gamma)))) {
    refuse('BadDeployment', 'vault code does not match the certified account and configuration');
  }
}

export interface DeploymentEvidence { native?: NativeAddresses; reads: Record<string, unknown> }

/**
 * Save the evidence so reopening verifies the same certificates and account paths offline, including issuer discovery.
 * No trusted success flag. Only the installation reads use this snapshot. All subsequent operations use the live transport.
 */
export class Installation implements JsonRpc {
  private snapshot?: DeploymentEvidence;
  private readonly replay: boolean;

  public constructor(private readonly live: JsonRpc, saved?: DeploymentEvidence) {
    this.snapshot = saved ?? { reads: {} };
    this.replay = saved !== undefined;
  }

  public async call<T>(method: string, params: unknown[]): Promise<T> {
    if (!this.snapshot) return this.live.call<T>(method, params);
    if (!isReadRpcMethod(method)) return refuse('BadDeployment', 'unexpected write during bridge verification');
    const key = JSON.stringify([method, params]);
    const { reads } = this.snapshot;
    if (!Object.hasOwn(reads, key)) {
      if (this.replay) return refuse('BadDeployment', 'incomplete saved bridge evidence');
      reads[key] = await this.live.call(method, params);
    }
    return structuredClone(reads[key]) as T;
  }

  public finish(native?: NativeAddresses): DeploymentEvidence | undefined {
    const snapshot = this.snapshot;
    this.snapshot = undefined;
    return this.replay ? undefined : { native, reads: snapshot!.reads };
  }
}
