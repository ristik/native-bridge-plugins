/**
 * The reference wallet's core (bft-core#1107): one wallet directory on disk, opened on the TypeScript plug-in (`NativeBridgeV2`), and one
 * function per bridge step. The command-line wallet (nb2-wallet.ts) is a thin shell over it, and the bft-core testnet lane
 * (deploy/testnet/bridge/nb2/driver.ts) drives the same functions, so the flow the guide shows is the flow the lane tests.
 *
 * A wallet directory holds:
 *   config.json          where the deployment's files and endpoints are (written by `init`, once the installation check passed)
 *   secret.hex           the wallet secret (32 bytes, unencrypted: a test wallet), unless the config names an environment variable
 *   journal.json         the plug-in's journal (docs/nb2-journal.md); one JSON file
 *   backup-<D>.json      the seed backup's issuance high-water mark for redemption domain D
 *   tokens.json          the wallet's names for its tokens; the token bytes in tokens/<name>.cbor
 *   tokens/<name>.pending.json   a transfer between its request and its saved result (the one step the plug-in does not journal)
 *   bridge-evidence-<id>.json   public installation proofs scoped to the trust pin and exact release or issuer locator
 *   trust-history.cbor   the trust-base history, the shipped bundle extended by refreshes
 *   lock                 held by the one process that uses the wallet
 *
 * Every file is written durably: a temporary file, fsynced, renamed over the old one, then the directory fsynced. A write has returned only
 * once it survives a power loss, which is what the journal contract asks of `putIf`.
 *
 * Every key derives from the one secret: the EVM key is the secret itself, the bridge key k_w and the Unicity owner keys are tagged hashes
 * of it. That is a test derivation; a production wallet derives them from its own seed scheme.
 */
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { ITrustBaseSource } from '@unicitylabs/state-transition-sdk/lib/api/ITrustBaseSource.js';
import { AggregatorClient } from '@unicitylabs/state-transition-sdk/lib/api/AggregatorClient.js';
import { CertificationData } from '@unicitylabs/state-transition-sdk/lib/api/CertificationData.js';
import { RootTrustBaseV2 } from '@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/RootTrustBaseV2.js';
import { StateId } from '@unicitylabs/state-transition-sdk/lib/api/StateId.js';
import { ShardRouting } from '@unicitylabs/state-transition-sdk/lib/consolidation/ShardRouting.js';

import { concat, eq, toHex } from '../packages/native-bridge-plugin/src/bytes.js';
import {
  discoverIssuer, domainOf, EvmReader, HttpJsonRpc, LocalKeySigner, NativeBridgeV2, PRODUCTION_TRUST_FRESHNESS_MS, TESTNET_TRUST_FRESHNESS_MS, Nb2Error, RpcError, WalletError, appendTransfer, certifyChecked, decodeToken, deriveBridgeKey, evidenceOf, lineageId,
  B1_ADMISSION_SCHEMA, bindsSpecification, DEADLINE_TERMS_SPECIFICATION, DEFAULT_KEY_SCHEME, freshMask, HOLDER_TERMS_SPECIFICATION, isReadRpcMethod, JOURNAL_FORMAT, JOURNAL_VERSION, localOwner, transferRequest, verifyHeld,
  type Aggregator, type DepositPlan, type DeploymentPins, type GasModel, type JournalStore, type JsonRpc, type ReconcileResult, type ReturnAdmission, type ReturnPlan,
  type IntentsRecord, type ReturnRecord,
} from '../packages/native-bridge-plugin/src/nb2/index.js';
import { renewProofs } from '../packages/native-bridge-plugin/src/nb2/aggregator.js';
import { parseKey } from '../packages/native-bridge-plugin/src/nb2/crypto.js';
import { cBytes } from '../packages/native-bridge-plugin/src/nb2/cbor.js';
import { signaturePredicate, stateId, tokenIdOf } from '../packages/native-bridge-plugin/src/nb2/token.js';
import { headOf, transferProofLimit } from '../packages/native-bridge-plugin/src/nb2/tokenops.js';
import { isCertificationTrustPending } from '../packages/native-bridge-plugin/src/nb2/trust.js';
import { verifyCertifiedSpend } from '../packages/native-bridge-plugin/src/nb2/verify.js';
import { TrustInput } from '../packages/native-bridge-plugin/src/trust.js';
import { localIssuerRelease, pinnedBytes, readIssuerPolicy, type IssuerProfilePin } from './issuer.js';
import { hasPeerComplete, checkLocalRecoverySends, pollOrdinaryPayout, readOrdinaryRanges, readRecoveryRelease, reconcileReturn, redeemOrdinary, recoverStep, retainTerminal, returnHeadroom, walletAdmission, type PayerPolicy, type RecoveryResult } from './recovery.js';
import { Installation, verifyDeployment, type DeploymentEvidence } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { missingNativeRelease, nativeAddresses } from './deployment.js';
import { refreshAll } from './trust.js';

export const unhex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s.trim().replace(/^0x/, ''), 'hex'));
export const hx = (b: Uint8Array): string => `0x${toHex(b)}`;
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// ---- amounts -------------------------------------------------------------------------------------------------------------------------------

const DECIMALS = 18n;

/** AMOUNT UCT as wei: a decimal with at most 18 fractional digits. */
export function parseAmount(s: string): bigint {
  const m = /^(\d+)(?:\.(\d{1,18}))?$/.exec(s);
  if (!m) throw new Error(`not an amount: ${s} (UCT, for example 0.25)`);
  const wei = BigInt(m[1]) * 10n ** DECIMALS + BigInt((m[2] ?? '').padEnd(Number(DECIMALS), '0') || '0');
  if (wei === 0n) throw new Error('an amount is positive');
  return wei;
}

/** wei as a UCT decimal, without trailing zeros (what parseAmount reads back). */
export function uct(wei: bigint | string): string {
  const w = BigInt(wei);
  const whole = w / 10n ** DECIMALS;
  const frac = (w % 10n ** DECIMALS).toString().padStart(Number(DECIMALS), '0').replace(/0+$/, '');
  return `${whole}${frac ? `.${frac}` : ''}`;
}

// ---- the deployment ------------------------------------------------------------------------------------------------------------------------

/** A release's ERC20 payout log policy as the manifest states it: a list of {topics, dataLength, firstByte?} integers. */
function payoutLogsOf(v: unknown): { topics: number; dataLength: number; firstByte?: number }[] {
  const int = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x);
  if (!Array.isArray(v) || !v.every((e) => e !== null && typeof e === 'object' && int(e.topics) && int(e.dataLength)
      && (e.firstByte === undefined || int(e.firstByte)) && Object.keys(e).every((k) => ['topics', 'dataLength', 'firstByte'].includes(k)))) {
    throw new Error('release pins.erc20.payoutLogs is not a list of {topics, dataLength, firstByte?} integers');
  }
  return v.map((e) => ({ topics: e.topics, dataLength: e.dataLength, ...(e.firstByte === undefined ? {} : { firstByte: e.firstByte }) }));
}

/** The wallet binary and an independently approved envelope binding. */
function localB1Identity(): { walletRevision?: string; expectedBinding?: string } {
  const expectedBinding = process.env.NB2_ADMISSION_BINDING;
  if (!expectedBinding) return {};
  try {
    const cwd = fileURLToPath(new URL('..', import.meta.url));
    const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
    if (git('status', '--porcelain', '--untracked-files=no')) return {};
    const walletRevision = git('rev-parse', 'HEAD');
    return { walletRevision, expectedBinding };
  } catch { return {}; }
}

/** Funding flags can appear at any depth in the release. */
export function testValueFlags(value: unknown): boolean {
  return value === null || typeof value !== 'object' || Object.entries(value).every(([key, item]) =>
    key === 'fundingQualified' || key === 'realValueAuthorized' ? item === false : testValueFlags(item));
}

function nativeTestEnvelope(value: unknown): boolean {
  if (value === undefined) return true;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const { qualification, status, binding, bounds } = value as Record<string, unknown>;
  return (qualification === undefined || qualification === 'unqualified') &&
    (status === undefined || status === 'testnet-provisional') && bounds == null &&
    (binding == null || typeof binding === 'object' && !Array.isArray(binding) &&
      (binding as Record<string, unknown>).token == null && (binding as Record<string, unknown>).tokenRuntime == null);
}

/** Both versions of the terms mark a release that is not disposable. */
const bindsHolderTerms = (specification: unknown): boolean =>
  bindsSpecification(specification) || bindsSpecification(specification, DEADLINE_TERMS_SPECIFICATION);

/** The wallet pins of a release manifest (nb2-release.json `pins`, spec section 4.3). */
export function pinsOf(release: { pins: Record<string, unknown>; [key: string]: unknown }, generationProfile?: Uint8Array,
  manifestSha256?: string, releaseSha256?: string): DeploymentPins {
  if (releaseSha256 !== undefined && (!/^[0-9a-f]{64}$/.test(releaseSha256) || manifestSha256 !== releaseSha256)) {
    throw new WalletError('BadDeployment', 'release manifest SHA-256 does not match the configured pin');
  }
  const p = release.pins as Record<string, string | boolean | number>;
  if (p?.build !== 'production' && p?.build !== 'test') {
    throw new Nb2Error('CapacityPreflight', 'release manifest build must be production or test');
  }
  const erc20 = release.pins.erc20 as { factory: string; factoryRuntimeHash: string; vaultInitcodeHash: string; recoveryInitcodeHash: string; activationTx: string;
    payoutLogs?: unknown } | undefined;
  const envelope = release.admissionEnvelope as NonNullable<DeploymentPins['b1Admission']>['envelope'];
  // Releases before the payer budget carried two envelopes. Their returns can still be read, and never count as disposable.
  const envelopes = [envelope, release.feeEnvelope, release.peakWindowEnvelope] as ({ schema?: unknown; binding?: { specification?: unknown } } | undefined)[];
  const profile = release.profile as { specification?: unknown } | undefined;
  const deployment = release.deployment as { erc20?: unknown } | undefined;
  const provisional = release.status === 'testnet-provisional' && release.realValueAuthorized === false;
  const needsAdmission = bindsHolderTerms(profile?.specification) || release.realValueAuthorized === true ||
    envelopes.some((item) => bindsHolderTerms(item?.binding?.specification) ||
      ['unicity-nb2-fee-v1', 'unicity-nb2-peak-v1', B1_ADMISSION_SCHEMA].includes(item?.schema as string));
  const pinnedTest = releaseSha256 !== undefined && provisional && testValueFlags(release) &&
    release.admissionMode === undefined && release.erc20 === undefined && p.erc20 === undefined && deployment?.erc20 === undefined &&
    envelopes.every(nativeTestEnvelope);
  const qualifiedAdmission = needsAdmission && !pinnedTest;
  const disposableTestnet = pinnedTest || (!needsAdmission && provisional && release.admissionMode === undefined);
  const present = envelopes.filter((item) => item !== undefined);
  // A release with the earlier envelopes keeps its own terms. Its returns can be read, and nothing new is signed under it.
  const terms = envelope === undefined ? DEADLINE_TERMS_SPECIFICATION : HOLDER_TERMS_SPECIFICATION;
  if (qualifiedAdmission && (present.length === 0 ||
      ![profile?.specification, ...present.map((item) => item?.binding?.specification)].every((bound) => bindsSpecification(bound, terms)))) {
    throw new Nb2Error('CapacityPreflight', 'the release profile and envelope must bind the same holder terms');
  }
  const sealSpacingBlocks = p.sealSpacingBlocks;
  if (sealSpacingBlocks !== undefined &&
      (typeof sealSpacingBlocks !== 'number' || !Number.isSafeInteger(sealSpacingBlocks) || sealSpacingBlocks < 0)) {
    throw new Nb2Error('CapacityPreflight', 'invalid deployment sealSpacingBlocks pin');
  }
  if (qualifiedAdmission && envelope?.qualification === 'qualified' && sealSpacingBlocks !== envelope.binding.sealSpacingBlocks) {
    throw new Nb2Error('CapacityPreflight', 'the deployment and the admission envelope have different seal spacing');
  }
  const gamma = unhex(p.gamma as string);
  const vaultRuntimeCodeHash = unhex(p.vaultRuntimeCodeHash as string);
  const circulation = qualifiedAdmission && envelope?.qualification === 'qualified' &&
    envelope.bounds?.assetClass === 'native-eoa' && release.recovery !== undefined
    ? { calibration: readRecoveryRelease(release, vaultRuntimeCodeHash, domainOf(gamma)).calibration, ordinaryRanges: readOrdinaryRanges(release) }
    : undefined;
  return {
    ...(qualifiedAdmission ? { b1Admission: { envelope, generationProfile, circulation, ...localB1Identity() } }
      : disposableTestnet ? { disposableTestnet: true } : {}),
    gamma, build: p.build, vaultRuntimeCodeHash,
    ...(sealSpacingBlocks === undefined ? {} : { sealSpacingBlocks }),
    maxEncodedTxBytes: BigInt(p.maxEncodedTxBytes as number), userGasLimit: BigInt(p.userGasLimit as string), gasReserve: BigInt(p.gasReserve as string),
    returnReserveSegments: BigInt(p.returnReserveSegments as number), deploymentBlock: BigInt(p.deploymentBlock as number), stateReadOnly: p.stateReadOnly as boolean,
    ...(erc20 ? { erc20: {
      factory: unhex(erc20.factory), factoryRuntimeHash: unhex(erc20.factoryRuntimeHash),
      vaultInitcodeHash: unhex(erc20.vaultInitcodeHash), recoveryInitcodeHash: unhex(erc20.recoveryInitcodeHash),
      activationTx: unhex(erc20.activationTx),
      // the release's payout log policy (bft-core#1355): the SDK validates its shape and bounds the payout receipt with it
      ...(erc20.payoutLogs === undefined ? {} : { payoutLogs: payoutLogsOf(erc20.payoutLogs) }),
    } } : {}),
    ...(typeof p.nativeGasSchedule === 'string' ? { nativeGasSchedule: p.nativeGasSchedule } : {}),
  };
}

/** Where a wallet finds its deployment: the release manifest, the trust bundle and its pin, and the public gateway. */
export interface Connection {
  /** nb2-release.json, as the operator publishes it */
  release: string;
  /** Required for native wallets. Issuer wallets instead pin their network profile. */
  releaseSha256?: string;
  /** the trust-base bundle and its genesis EntryID pin, published beside the manifest */
  trustBundle: string;
  trustPin: string;
  rpc: string;
  aggregator: string;
  issuerProfile?: IssuerProfilePin;
}

/** config.json of a wallet directory: the connection, and where the secret comes from. */
export interface WalletConfig extends Connection {
  /** the environment variable holding the secret (hex); without it the secret is secret.hex in the wallet directory */
  keyEnv?: string;
}

/** A connection with the manifest's neighbours as defaults: the bundle and pin the manifest names, the gateway's /aggregator route, a sibling of the RPC path (the release names no aggregator URL). */
export function connectionOf(o: { release: string; releaseSha256?: string; rpc: string; trustBundle?: string; trustPin?: string; aggregator?: string; issuerProfile?: IssuerProfilePin }): Connection {
  const invalidRpc = 'Invalid RPC URL. Use an absolute HTTP or HTTPS URL for --rpc.';
  let rpcUrl: URL;
  try { rpcUrl = new URL(o.rpc); } catch { throw new Error(invalidRpc); }
  if (rpcUrl.protocol !== 'http:' && rpcUrl.protocol !== 'https:') throw new Error(invalidRpc);
  const release = resolve(o.release);
  if (o.releaseSha256 !== undefined && !/^[0-9a-f]{64}$/.test(o.releaseSha256)) {
    throw new Error('Use 64 lowercase hex characters for --release-sha256');
  }
  const m = JSON.parse(readFileSync(release, 'utf8')) as { trust?: { bundle?: string } };
  const here = dirname(release);
  return {
    release,
    ...(o.releaseSha256 !== undefined ? { releaseSha256: o.releaseSha256 } : {}),
    ...(o.issuerProfile ? { issuerProfile: o.issuerProfile } : {}),
    trustBundle: resolve(o.trustBundle ?? join(here, m.trust?.bundle ?? 'trust-base.bundle.cbor')),
    trustPin: resolve(o.trustPin ?? join(here, 'trust-base.genesis.entryid')),
    rpc: o.rpc,
    aggregator: o.aggregator ?? `${rpcUrl.origin}/aggregator`,
  };
}

// ---- storage ---------------------------------------------------------------------------------------------------------------------------------

/** Test seams: the fsync the durable writes use, and a hook told when a file's new content is durable (what survives a power loss). */
export const io = {
  fsync: (fd: number): void => fsyncSync(fd),
  durable: (_file: string, _data: string | Uint8Array | null): void => undefined,
};

export function fsyncDir(dir: string): void {
  const fd = openSync(dir, 'r');
  try {
    io.fsync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Write FILE durably: a temporary file, fsynced, renamed over the old one, then the directory fsynced. A crash or a power loss leaves the old
 * or the new content, never a torn one, and the new content survives once this returns. MODE applies to a new file.
 */
export function writeDurable(file: string, data: string | Uint8Array, mode = 0o600): void {
  const tmp = `${file}.${process.pid}.tmp`;
  const fd = openSync(tmp, 'w', mode);
  try {
    const b = typeof data === 'string' ? Buffer.from(data) : data;
    for (let at = 0; at < b.length;) at += writeSync(fd, b, at, b.length - at);
    io.fsync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, file);
  fsyncDir(dirname(file));
  io.durable(file, data);
}

/** Remove FILE durably (the directory fsynced). */
export function removeDurable(file: string): void {
  if (!existsSync(file)) return;
  unlinkSync(file);
  fsyncDir(dirname(file));
  io.durable(file, null);
}

function intentsBackupFile(dir: string, domain: string): string {
  if (!/^0x[0-9a-f]{64}$/.test(domain)) throw new Error('invalid issuance backup domain');
  return join(dir, `backup-${domain.slice(2)}.json`);
}

function readIntentsBackup(file: string, domain?: string): IntentsRecord | undefined {
  if (!existsSync(file)) return undefined;
  const record = JSON.parse(readFileSync(file, 'utf8')) as IntentsRecord;
  if (record?.format !== JOURNAL_FORMAT || record.version !== JOURNAL_VERSION || record.kind !== 'intents'
    || typeof record.domain !== 'string' || (domain !== undefined && record.domain !== domain)
    || typeof record.keyScheme !== 'string' || typeof record.next !== 'string' || !/^(0|[1-9][0-9]*)$/.test(record.next)) {
    throw new Error('invalid issuance backup');
  }
  return record;
}

function saveIntentsBackup(dir: string, record: IntentsRecord): void {
  const file = intentsBackupFile(dir, record.domain);
  const previous = readIntentsBackup(file, record.domain);
  if (previous && previous.keyScheme !== record.keyScheme) throw new Error('issuance backup key derivation changed');
  if (!previous || BigInt(previous.next) < BigInt(record.next)) writeDurable(file, JSON.stringify(record));
}

/**
 * The exclusive lock of a wallet directory: the file `lock` holds the owner's process ID and host. A lock left by a process that no longer
 * runs on this host is taken over; one held elsewhere (another live process, or another host or container, whose liveness this process
 * cannot see) refuses, naming the file to delete once nothing else uses the wallet. Release it when the work ends, with process exit as a fallback.
 */
export function lockWallet(dir: string): () => void {
  const file = join(dir, 'lock');
  const me = { pid: process.pid, host: hostname() };
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(file, 'wx', 0o600);
      const owner = JSON.stringify({ ...me, at: new Date().toISOString() });
      let released = false;
      const release = () => {
        if (released) return;
        try {
          if (readFileSync(file, 'utf8') === owner) unlinkSync(file);
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
        }
        released = true;
        process.removeListener('exit', release);
      };
      try {
        try {
          writeSync(fd, owner);
          io.fsync(fd);
        } finally { closeSync(fd); }
      } catch (e) {
        unlinkSync(file);
        throw e;
      }
      process.once('exit', release);
      return release;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    }
    let held: { pid?: number; host?: string; at?: string } = {};
    try {
      held = JSON.parse(readFileSync(file, 'utf8'));
    } catch { /* a torn lock file is treated as held */ }
    if (held.pid === me.pid && held.host === me.host) {
      throw new Error(`the wallet ${dir} is already open in this process`);
    }
    let alive = true;
    if (held.host === me.host && typeof held.pid === 'number') {
      try {
        process.kill(held.pid, 0);
      } catch (e) {
        alive = (e as NodeJS.ErrnoException).code === 'EPERM';
      }
    }
    if (alive) throw new Error(`the wallet ${dir} is in use by process ${held.pid ?? '?'} on ${held.host ?? '?'} (since ${held.at ?? '?'}): one process per wallet. If nothing else uses it, delete ${file}`);
    unlinkSync(file); // its owner no longer runs
  }
  throw new Error(`could not lock the wallet ${dir}`);
}

/**
 * The wallet lock excludes other writers. Small journals are single JSON files.
 * When a large value is stored, subsequent writes go to individual files over
 * the original journal so a nonce or fee update never rewrites a large return.
 */
export class FileJournalStore implements JournalStore {
  private readonly changes = new Map<string, string>();
  private base: Record<string, string> = {};
  private baseBytes = 0;
  private signature?: string;
  private split = false;

  public constructor(private readonly file: string) {}

  private changeFile(key: string): string {
    return join(this.file + '.d', toHex(sha256(new TextEncoder().encode(key))));
  }

  private load(): void {
    if (this.split) return;
    const info = statSync(this.file, { bigint: true, throwIfNoEntry: false });
    const signature = info ? `${info.ino}/${info.size}/${info.mtimeNs}/${info.ctimeNs}` : '';
    if (signature !== this.signature) {
      this.base = info ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
      this.baseBytes = Number(info?.size ?? 0n);
      this.signature = signature;
    }
    if (!existsSync(this.file + '.d')) return;
    this.changes.clear();
    for (const name of readdirSync(this.file + '.d')) {
      if (name.endsWith('.tmp')) continue; // interrupted atomic replacement
      const path = join(this.file + '.d', name);
      const [key, value] = JSON.parse(readFileSync(path, 'utf8')) as [string, string];
      if (typeof key !== 'string' || typeof value !== 'string' || path !== this.changeFile(key)) {
        throw new Error('invalid wallet journal entry');
      }
      this.changes.set(key, value);
    }
    this.split = true;
  }

  private value(key: string): string | null {
    return this.changes.get(key) ?? (Object.hasOwn(this.base, key) ? this.base[key] : null);
  }

  public get(key: string): Promise<string | null> {
    this.load();
    return Promise.resolve(this.value(key));
  }

  public putIf(key: string, expected: string | null, value: string): Promise<boolean> {
    this.load();
    if (this.value(key) !== expected) return Promise.resolve(false);
    if (!this.split && Math.max(this.baseBytes, value.length) >= 1024 * 1024) {
      mkdirSync(this.file + '.d', { mode: 0o700 });
      fsyncDir(dirname(this.file));
      this.split = true;
    }
    if (this.split) {
      try { writeDurable(this.changeFile(key), JSON.stringify([key, value])); }
      catch (error) {
        // A failure can occur after rename. Read the committed state on retry.
        this.split = false;
        this.changes.clear();
        throw error;
      }
      this.changes.set(key, value);
    } else {
      writeDurable(this.file, JSON.stringify({ ...this.base, [key]: value }));
    }
    return Promise.resolve(true);
  }

  private keys(prefix: string): string[] {
    return [...new Set([...Object.keys(this.base), ...this.changes.keys()])].filter((k) => k.startsWith(prefix)).sort();
  }

  public list(prefix: string): Promise<string[]> {
    this.load();
    return Promise.resolve(this.keys(prefix));
  }

  public entries(prefix: string): Promise<[string, string][]> {
    this.load();
    return Promise.resolve(this.keys(prefix).map((key) => [key, this.value(key)!]));
  }
}

/** A token the wallet holds, by the name the user gave it. `spent` says why it is no longer held (split, transferred, burned, sent). */
export interface TokenEntry { file: string; domain?: string; receivedState?: string; requested?: string; minCredit?: string; owner: number; amount: string; intent?: string; returnId?: string; authorizedRecipient?: string; note?: string; spent?: string; splitInto?: string[] }

/** A transfer between its request and its saved result: tokens/<to>.pending.json. */
interface PendingTransfer { from: string; to: string; owner: number; toKey?: string; tx: string; cd: string; proof?: string }

const NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const PENDING = 'transfer pending as ';
const BURNED = 'burned for its return';
const BURNING = 'burn in progress';
/** A spent mark a return's own steps may pass: the token is being, or has been, burned for it. */
const burnMark = (sp: string | undefined): boolean => sp === BURNED || sp === BURNING;

// ---- the aggregator ------------------------------------------------------------------------------------------------------------------------

/** The SDK aggregator client through the gateway's /aggregator route: submit, then poll for the proof of exactly this request; a busy route is retried. */
export class GatewayAggregator {
  private readonly client: AggregatorClient;
  public constructor(url: string) {
    this.client = new AggregatorClient(url);
  }
  public async submit(request: Uint8Array): Promise<void> {
    const cd = CertificationData.fromCBOR(request);
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await this.client.submitCertificationRequest(cd);
        if (!r.isAccepted && !r.isAlreadySubmitted && !r.isStateIdQueued) throw new WalletError('Reverted', `aggregator: ${r.status}`);
        return;
      } catch (e) {
        if (e instanceof WalletError || attempt >= 20) throw e;
        await sleep(1000 * (attempt + 1));
      }
    }
  }
  public async proof(request: Uint8Array, timeoutMs = 300_000): Promise<Uint8Array> {
    const cd = CertificationData.fromCBOR(request);
    const sid = await StateId.fromCertificationData(cd);
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        const p = (await this.client.getInclusionProof(sid, { waitMs: 2_000 })).inclusionProof;
        if (p !== null) {
          if (!eq(p.certificationData.toCBOR(), request)) throw new WalletError('ProviderFault', 'the aggregator certified another request for this state');
          return p.toCBOR();
        }
      } catch (e) {
        if (e instanceof WalletError) throw e;
      }
      if (Date.now() > deadline) throw new WalletError('Unconfirmed', 'no inclusion proof in time');
      await sleep(1_000);
    }
  }
  public async certify(request: Uint8Array): Promise<Uint8Array> {
    const cd = CertificationData.fromCBOR(request);
    const sid = await StateId.fromCertificationData(cd);
    let existing;
    try {
      existing = (await this.client.getInclusionProof(sid, { waitMs: 0 })).inclusionProof;
    } catch {
      // The exact same request can be submitted if the read is unavailable.
    }
    if (existing) {
      if (!eq(existing.certificationData.toCBOR(), request)) throw new WalletError('ProviderFault', 'the aggregator certified another request for this state');
      return existing.toCBOR();
    }
    await this.submit(request);
    return this.proof(request);
  }

  public renew(proofs: readonly Uint8Array[], trust: TrustInput): Promise<Uint8Array[]> {
    return renewProofs(ShardRouting.single(this.client), proofs, trust);
  }

  public async lookupCertifiedSpend(sid: Uint8Array): Promise<Uint8Array | undefined> {
    const request = StateId.fromCBOR(cBytes(sid));
    const { inclusionProof } = await this.client.getInclusionProof(request, { waitMs: 0, signal: AbortSignal.timeout(2_000) });
    return inclusionProof?.toCBOR();
  }
}

// ---- the wallet ------------------------------------------------------------------------------------------------------------------------------

const tag = (s: string): Uint8Array => new TextEncoder().encode(s);

export interface OpenOptions {
  now?: () => number;
  trustFreshnessMs?: number;
  /** Permit returns and reconciliation when table verification is unavailable. */
  allowReturnsOnly?: boolean;
  /** Require a deposit-capable wallet on creation. False never disables verification. */
  check?: boolean;
  /** Take the wallet directory's exclusive lock. Defaults to true. */
  lock?: boolean;
  /** wrap the gateway RPC (the lane counts and injects broadcasts through it) */
  wrapRpc?: (rpc: HttpJsonRpc) => JsonRpc;
  /** test seams: another RPC and aggregator than the connection's, and a gas model in place of the plug-in's default */
  rpc?: JsonRpc;
  aggregator?: Aggregator;
  trustSource?: ITrustBaseSource;
  gas?: GasModel;
}

export class Wallet {
  public readonly signer: LocalKeySigner;
  public bridge!: NativeBridgeV2;
  public trust!: TrustInput;
  public aggregator!: Aggregator;
  #pins!: DeploymentPins;
  #release!: Record<string, unknown> & { pins: Record<string, unknown> };
  readonly #manifestDigest: string;
  #issuerLocator?: {token: Uint8Array; creationTx: Uint8Array; activationTx: Uint8Array};
  #unlock?: () => void;

  public get pins() { return this.#pins; }
  public get release() { return this.#release; }

  /**
   * A deliberate retry of a payout or recovery packet the bridge-receipt limit refused before (bft-core#1355): simulate the same
   * signed recipient's settlement again even if its inputs are unchanged (`--retry-receipt-limit`).
   */
  public retryReceiptLimit = false;

  /** A wallet in DIR with SECRET (32 bytes) on CONNECTION. Nothing is written until a step runs. */
  public constructor(public readonly dir: string, private readonly secret: Uint8Array, public readonly conn: Connection) {
    if (secret.length !== 32) throw new Error('the wallet secret is 32 bytes');
    const manifest = readFileSync(conn.release);
    this.#manifestDigest = toHex(sha256(manifest));
    const file = JSON.parse(manifest.toString('utf8'));
    if (conn.issuerProfile) {
      if (file.schema !== 'unicity-nb2-issuer-wallet-v1' || file.issuerProfileSha256 !== conn.issuerProfile.sha256) {
        throw new Nb2Error('CapacityPreflight', 'issuer wallet does not match its pinned private network profile');
      }
      this.#issuerLocator = {token: pinnedBytes(file.token, 20, 'token locator'),
        creationTx: pinnedBytes(file.creationTx, 32, 'creation locator'), activationTx: pinnedBytes(file.activationTx, 32, 'activation locator')};
    } else {
      this.#release = file;
      const profilePath = join(dirname(conn.release), 'b1-profile.json');
      this.#pins = pinsOf(file, existsSync(profilePath) ? readFileSync(profilePath) : undefined,
        this.#manifestDigest, conn.releaseSha256);
    }
    const created = mkdirSync(join(dir, 'tokens'), { recursive: true, mode: 0o700 });
    if (created !== undefined) {
      // Persist both directory entries before any journal or transaction can depend on them.
      fsyncDir(join(dir, 'tokens'));
      fsyncDir(dir);
      for (let parent = dirname(dir);; parent = dirname(parent)) {
        fsyncDir(parent);
        if (parent === dirname(created) || parent === dirname(parent)) break;
      }
    }
    this.signer = new LocalKeySigner(secret);
  }

  /** The secret a config names: the environment variable, or secret.hex in DIR. */
  private static secretOf(dir: string, c: WalletConfig): Uint8Array {
    if (c.keyEnv) {
      const v = process.env[c.keyEnv];
      if (!v) throw new Error(`the wallet's secret is in ${c.keyEnv}, which is not set`);
      return unhex(v);
    }
    return unhex(readFileSync(join(dir, 'secret.hex'), 'utf8'));
  }

  /** The wallet in DIR as its config.json describes it. */
  public static load(dir: string): Wallet {
    const f = join(dir, 'config.json');
    if (!existsSync(f)) throw new Error(`${dir} is not a wallet: run init first`);
    const c = JSON.parse(readFileSync(f, 'utf8')) as WalletConfig;
    return new Wallet(dir, Wallet.secretOf(dir, c), c);
  }

  /** Add an independently supplied pin to a legacy native wallet. Never replace a pin. */
  public static pinRelease(dir: string, digest: string): void {
    const unlock = lockWallet(dir);
    try {
      const path = join(dir, 'config.json');
      const config = JSON.parse(readFileSync(path, 'utf8')) as WalletConfig;
      if (config.issuerProfile || config.releaseSha256 !== undefined) throw new Error('pin-release requires an unpinned native wallet');
      if (!/^[0-9a-f]{64}$/.test(digest) || digest !== toHex(sha256(readFileSync(config.release)))) {
        throw new WalletError('BadDeployment', 'release manifest SHA-256 does not match the supplied pin');
      }
      writeDurable(path, JSON.stringify({...config, releaseSha256: digest}, null, 2) + '\n');
    } finally { unlock(); }
  }

  /**
   * A new wallet in DIR for CONFIG: the installation check runs first, and only once it passed are the secret (a new random one, unless the
   * config names an environment variable) and config.json written. A refused check leaves no wallet behind.
   */
  public static async create(dir: string, config: WalletConfig, random: () => Uint8Array, opts: OpenOptions = {}): Promise<Wallet> {
    if (existsSync(join(dir, 'config.json'))) throw new Error(`${dir} is already a wallet`);
    const secret = config.keyEnv ? Wallet.secretOf(dir, config) : random();
    const w = await new Wallet(dir, secret, config).open({ ...opts, check: true });
    try {
      if (!config.keyEnv) {
        if (existsSync(join(dir, 'secret.hex'))) throw new Error(`${dir} already holds a secret`);
        writeDurable(join(dir, 'secret.hex'), `${hx(secret)}\n`, 0o600);
      }
      writeDurable(join(dir, 'config.json'), JSON.stringify(config, null, 2) + '\n');
      return w;
    } catch (e) {
      w.close();
      throw e;
    }
  }

  /** The EVM key (the wallet secret): the lane signs its own measurement transactions with it. */
  public get evmKey(): Uint8Array {
    return this.secret;
  }
  /** Unicity owner key i of this wallet. */
  public ownerKey(i: number): Uint8Array {
    return sha256(concat(tag(`nb2-reference-wallet/owner/${i}/`), this.secret));
  }
  public owner(i: number) {
    return localOwner(this.ownerKey(i));
  }
  public ownerPub(i: number): Uint8Array {
    return secp256k1.getPublicKey(this.ownerKey(i), true);
  }
  public get historyFile(): string {
    return join(this.dir, 'trust-history.cbor');
  }

  /**
   * Open the plug-in: the wallet lock, the held trust (the shipped bundle under its pin, extended by the wallet's own history), the journal,
   * the backup of the intent high-water mark, the trust refresh through the gateway's trust-base pages, and the installation check.
   */
  private source!: ITrustBaseSource;
  private get authorityFile(): string { return join(this.dir, 'recovery-authority.json'); }

  /** These entries were locally authenticated when saved. Replay them under the shipped pin on reopen. */
  public async persistAuthority(trust: TrustInput): Promise<void> {
    writeDurable(this.authorityFile, JSON.stringify({ entries: trust.history.entries.map((entry) => hx(entry.encode())) }));
  }

  private refreshingAuthority?: Promise<TrustInput>;

  public refreshAuthority(): Promise<TrustInput> {
    return this.refreshingAuthority ??= this.syncAuthority().finally(() => { this.refreshingAuthority = undefined; });
  }

  private async syncAuthority(): Promise<TrustInput> {
    const next = await this.trust.snapshot();
    try {
      await refreshAll(next, this.source, 64, () => undefined, AbortSignal.timeout(15_000));
    } catch (error) {
      if (next.history.tip!.epoch > this.trust.history.tip!.epoch) {
        await this.persistAuthority(next);
        this.trust = next;
      }
      throw error;
    }
    try {
      await this.persistAuthority(next);
    } catch (e) {
      throw new WalletError('TrustInput', 'could not persist the authority extension', e);
    }
    this.trust = next;
    return next;
  }

  public async open(opts: OpenOptions = {}): Promise<this> {
    if (!this.#issuerLocator && this.pins.erc20 && !opts.rpc) {
      throw new Nb2Error('CapacityPreflight', 'issuer token: import by address with a pinned receipt-rule-v2 network profile');
    }
    if (this.#unlock) throw new Error(`the wallet ${this.dir} is already open in this process`);
    const unlock = (opts.lock ?? true) ? lockWallet(this.dir) : undefined;
    try {
      await this.openWithLock(opts);
    } catch (e) {
      unlock?.();
      throw e;
    }
    this.#unlock = unlock;
    return this;
  }

  /** Release the writer lock after all operations using this wallet have ended. */
  public close(): void {
    this.#unlock?.();
    this.#unlock = undefined;
  }

  public [Symbol.dispose](): void { this.close(); }

  private async openWithLock(opts: OpenOptions): Promise<void> {
    fsyncDir(this.dir);
    fsyncDir(dirname(this.dir));
    const pin = unhex(readFileSync(this.conn.trustPin, 'utf8'));
    const shipped = await TrustInput.fromBundle(Uint8Array.from(readFileSync(this.conn.trustBundle)), pin);
    this.trust = shipped;
    if (existsSync(this.historyFile)) {
      const held = await TrustInput.fromBundle(Uint8Array.from(readFileSync(this.historyFile)), pin);
      for (const e of shipped.history.entries) await held.history.append(e);
      this.trust = held;
    }
    const saved = existsSync(this.authorityFile) ? JSON.parse(readFileSync(this.authorityFile, 'utf8')) as {
      entries: string[];
    } : undefined;
    if (saved) for (const entry of saved.entries) await this.trust.history.append(RootTrustBaseV2.decode(unhex(entry)));
    if (saved?.entries.length !== this.trust.history.entries.length) await this.persistAuthority(this.trust);
    this.source = opts.trustSource ?? new AggregatorClient(this.conn.aggregator);
    const http = new HttpJsonRpc(this.conn.rpc, { timeoutMs: 120_000 });
    this.aggregator = opts.aggregator ?? new GatewayAggregator(this.conn.aggregator);
    const live = opts.rpc ?? readRetrying(opts.wrapRpc ? opts.wrapRpc(http) : http);
    const id = toHex(sha256(concat(pin, tag(this.#manifestDigest))));
    const file = join(this.dir, `bridge-evidence-${id}.json`);
    const disabled = this.#issuerLocator || this.pins.erc20
      ? missingNativeRelease(this.conn.issuerProfile?.path ?? this.conn.release)
      : this.conn.releaseSha256 !== this.#manifestDigest ? 'Native deposits require the independent SHA-256 pin for the release. Use pin-release --release-sha256 HEX.' : undefined;
    if (disabled && opts.check) throw new WalletError('BadDeployment', disabled);

    const install = async (cached?: DeploymentEvidence, unverified?: string) => {
      const rpc = new Installation(live, cached);
      const evm = new EvmReader(rpc);
      const certified = async <T>(read: (trust: TrustInput) => Promise<T>): Promise<T> => {
        try { return await read(this.trust); }
        catch (error) {
          if (cached || !isCertificationTrustPending(error)) throw error;
          return read(await this.refreshAuthority());
        }
      };
      if (this.#issuerLocator && this.conn.issuerProfile) {
        const policy = readIssuerPolicy(this.conn.issuerProfile);
        const { token, creationTx, activationTx } = this.#issuerLocator;
        const discover = (trust: TrustInput) => discoverIssuer(evm, trust, policy.network, token, {creationTx, activationTx});
        const identity = await certified(discover);
        this.#release = localIssuerRelease(identity, policy, this.conn.issuerProfile);
        this.#pins = pinsOf(this.#release, policy.generationProfile);
        this.#pins.erc20!.issuer = {policy, creationTx};
        Object.assign(this.#pins.b1Admission!, {walletRevision: policy.planner, expectedBinding: this.#release.issuerBinding});
      }
      // The digest pins release limits. The table proof has its own trust anchor.
      const native = this.pins.erc20 && !unverified
        ? cached?.native ?? nativeAddresses(this.conn.issuerProfile?.path ?? this.conn.release) : undefined;
      if (!unverified) await certified(trust => verifyDeployment(evm, trust, this.pins, this.release, native));
      this.bridge = await NativeBridgeV2.open({
        depositsDisabled: disabled ?? unverified, receiveDisabled: unverified,
        pins: this.pins, trust: this.trust, rpc, aggregator: this.aggregator,
        journal: new FileJournalStore(join(this.dir, 'journal.json')),
        bridgeKey: deriveBridgeKey(sha256(concat(tag('nb2-reference-wallet/seed/'), this.secret))),
        // the intent high-water mark goes with the seed backup before any deposit is sent (section 12.1): here a file beside the journal
        backup: async (intents) => saveIntentsBackup(this.dir, intents),
        refreshTrust: () => this.refreshAuthority(),
        unsafeTestTrust: !!opts.rpc, now: opts.now,
        trustFreshnessMs: opts.trustFreshnessMs ?? (opts.rpc ? undefined :
          this.release.status === 'testnet-provisional' ? TESTNET_TRUST_FRESHNESS_MS : PRODUCTION_TRUST_FRESHNESS_MS),
        receiptTimeoutMs: 180_000, pollMs: 1_000, ...(opts.gas ? { gas: opts.gas } : {}),
      });
      const evidence = rpc.finish(native);
      return unverified ? undefined : evidence;
    };

    let opened = false;
    if (existsSync(file)) {
      try {
        const saved = JSON.parse(readFileSync(file, 'utf8')) as DeploymentEvidence;
        await install(saved);
        opened = true;
      } catch {
        // A torn file, failed proof or changed read set is a cache miss. Never mix old and new replies.
      }
    }
    if (!opened) {
      let evidence: DeploymentEvidence | undefined;
      try {
        evidence = await install();
      } catch (error) {
        if (opts.check || (!disabled && !opts.allowReturnsOnly)) throw error;
        await install(undefined, `Bridge verification unavailable. Reopen with a verified deployment to deposit or receive. ${String(error)}`);
      }
      if (evidence) writeDurable(file, JSON.stringify(evidence));
    }
    if (this.bridge.cfg.erc20 || this.pins.b1Admission) await checkLocalRecoverySends(this);
    const legacyFile = join(this.dir, 'backup.json');
    const legacy = readIntentsBackup(legacyFile);
    if (legacy) {
      saveIntentsBackup(this.dir, legacy);
      removeDurable(legacyFile);
    }
  }

  /** Restore issuance intents by scanning to the current redemption domain's backed-up counter. */
  public async recoverDeposits(): Promise<bigint[]> {
    const domain = hx(this.bridge.domain);
    const backup = readIntentsBackup(intentsBackupFile(this.dir, domain), domain);
    if (!backup) throw new Error('no issuance backup for this redemption domain');
    if (backup.keyScheme !== DEFAULT_KEY_SCHEME) throw new Error('unsupported issuance backup key derivation');
    return this.bridge.recoverDeposits(BigInt(backup.next));
  }

  private get index(): Record<string, TokenEntry> {
    const f = this.indexFile();
    return existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : {};
  }
  private set index(idx: Record<string, TokenEntry>) {
    writeDurable(this.indexFile(), JSON.stringify(idx, null, 2));
  }
  private indexFile(): string {
    return join(this.dir, this.bridge?.cfg.erc20 ? `tokens-${toHex(this.bridge.domain)}.json` : 'tokens.json');
  }
  private tokenFile(label: string): string {
    return this.bridge?.cfg.erc20 ? `${toHex(this.bridge.domain)}-${label}` : label;
  }
  public labels(): string[] {
    return Object.keys(this.index).sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
  }
  public has(label: string): boolean {
    return this.index[label] !== undefined;
  }
  public entry(label: string): TokenEntry {
    const e = this.index[label];
    if (!e) throw new Error(`the wallet holds no token named ${label}`);
    if (this.bridge?.cfg.erc20 && e.domain !== hx(this.bridge.domain)) throw new Error('token storage belongs to another redemption domain');
    return e;
  }
  public token(label: string): Uint8Array {
    return Uint8Array.from(readFileSync(join(this.dir, 'tokens', this.entry(label).file)));
  }
  private checkTokenFileAlias(label: string, index: Record<string, TokenEntry>): void {
    const file = `${this.tokenFile(label)}.cbor`.toLowerCase();
    const other = Object.entries(index).find(([name, entry]) => name !== label && entry.file.toLowerCase() === file);
    if (other) throw new Error(`the token name ${label} uses the same file name as ${other[0]} when case is ignored`);
  }
  /** Refuse LABEL as the name of a new token: not a valid name, already held, or the target of a pending transfer. */
  public checkNewName(label: string): void {
    if (!NAME.test(label)) throw new Error(`a token name is 1 to 64 letters, digits, '.', '_' or '-': ${JSON.stringify(label)}`);
    const index = this.index;
    if (index[label]) throw new Error(`the wallet already has a token named ${label}`);
    this.checkTokenFileAlias(label, index);
    const pending = `${this.tokenFile(label)}.pending.json`.toLowerCase();
    if (readdirSync(join(this.dir, 'tokens')).some((name) => name.toLowerCase() === pending)) {
      throw new Error(`a transfer to ${label} or a case variant is pending: finish it first (status)`);
    }
    // the parts of an unfinished split are reserved: its resume saves them under these names
    for (const [name, entry] of Object.entries(index)) {
      if (entry.spent?.endsWith('(in progress)') && entry.splitInto?.some((part) => part.toLowerCase() === label.toLowerCase())) {
        throw new Error(`${label} is reserved by the unfinished split of ${name}: finish it first (status)`);
      }
    }
  }
  /** LABEL as a token that can be spent: held, minted, and not spent already. */
  public spendable(label: string): TokenEntry {
    const e = this.entry(label);
    if (e.spent) throw new Error(`${label} is spent (${e.spent})`);
    if (this.token(label).length === 0) throw new Error(`${label} is not minted yet (status)`);
    return e;
  }
  public keep(label: string, token: Uint8Array, owner: number, extra: Partial<TokenEntry> = {}): void {
    if (!NAME.test(label)) throw new Error(`a token name is 1 to 64 letters, digits, '.', '_' or '-': ${JSON.stringify(label)}`);
    const idx = this.index;
    this.checkTokenFileAlias(label, idx);
    const file = `${this.tokenFile(label)}.cbor`;
    writeDurable(join(this.dir, 'tokens', file), token);
    idx[label] = { ...(idx[label] ?? {}), file, owner, amount: '0', ...extra, ...(this.bridge?.cfg.erc20 ? { domain: hx(this.bridge.domain) } : {}) };
    this.index = idx;
  }

  /** Commit the receipt identity with its holding. Spent labels retain it. */
  public keepReceived(label: string, token: Uint8Array, owner: number,
    held: { tokenId: Uint8Array; state: Uint8Array; amount: bigint }): void {
    this.checkNewName(label);
    const domain = hx(this.bridge.domain);
    const identity = (tokenId: Uint8Array, state: Uint8Array) => `${domain}/${hx(tokenId)}/${hx(state)}`;
    const receivedState = identity(held.tokenId, held.state);
    for (const [name, entry] of Object.entries(this.index)) {
      if (entry.domain && entry.domain !== domain) continue;
      let existing = entry.receivedState;
      if (existing === undefined) {
        // A legacy or locally created holding still retains its token after spending.
        const saved = this.token(name);
        if (!saved.length) continue;
        const part = decodeToken(saved);
        existing = identity(tokenIdOf(part.mint.salt, part.mint.network), headOf(part).state);
      }
      if (existing === receivedState) throw new Error(`this payment state is already recorded as ${name}`);
    }
    this.keep(label, token, owner, { amount: String(held.amount), receivedState });
  }
  public update(label: string, extra: Partial<TokenEntry>): void {
    const idx = this.index;
    idx[label] = { ...this.entry(label), ...extra };
    this.index = idx;
  }
  public pendingFile(to: string): string {
    return join(this.dir, 'tokens', `${this.tokenFile(to)}.pending.json`);
  }
  /** Every transfer between its request and its saved result. */
  public pendingTransfers(): PendingTransfer[] {
    const out: PendingTransfer[] = [];
    for (const l of this.labels()) {
      const sp = this.entry(l).spent;
      if (!sp?.startsWith(PENDING)) continue;
      const f = this.pendingFile(sp.slice(PENDING.length));
      if (existsSync(f)) out.push(JSON.parse(readFileSync(f, 'utf8')));
    }
    return out;
  }
  public async returnRecord(label: string): Promise<ReturnRecord> {
    const id = this.entry(label).returnId;
    if (!id) throw new Error(`${label} has no planned return`);
    const r = await this.bridge.journal.ret(id);
    if (r === null) throw new Error(`${label}: return ${id} is not journaled`);
    return r;
  }
}

// ---- the steps ---------------------------------------------------------------------------------------------------------------------------------

/** The rule or reason of a plug-in refusal ('' for anything else). */
export const reasonOf = (e: unknown): string => (e instanceof WalletError ? e.reason : e instanceof Nb2Error ? e.rule : '');

/** The refusals a step that reads chain evidence waits out (a certificate or a proof not served yet, a trust history to extend). */
const NOT_YET = ['CompanionUnknown', 'Unconfirmed', 'NoEntryForEpoch', 'HistoryPending', 'AggregatorUnavailable'];
/** The refusals that mean "not yet": call again after a block or a moment. */
export const RETRYABLE = [...NOT_YET, 'NotPending'];

export interface TransportRetryOptions { budgetMs?: number; baseMs?: number; capMs?: number; sleep?: (ms: number) => Promise<void>; random?: () => number }

/**
 * Wait out retryable transport errors for known reads. Other calls pass through once.
 */
export function readRetrying(rpc: JsonRpc, note?: (reason: string) => void, o?: TransportRetryOptions): JsonRpc {
  return {
    call: <T>(method: string, params: unknown[]): Promise<T> =>
      isReadRpcMethod(method) ? transportRetry(() => rpc.call<T>(method, params), note, o) : rpc.call<T>(method, params),
  };
}

/**
 * F again while it fails with a retryable transport error (HTTP 429/502/503/504, a network failure), with exponential backoff and jitter,
 * for about 100 s in all (the old per-call absorption). Anything else, and a retryable error after the budget, is thrown at once. The
 * transport itself retries only briefly; this is the one outer loop, and it is only for idempotent reads and polls.
 */
export async function transportRetry<T>(f: () => Promise<T>, note: (reason: string) => void = () => undefined, o: TransportRetryOptions = {}): Promise<T> {
  const nap = o.sleep ?? sleep;
  const random = o.random ?? Math.random;
  const budget = o.budgetMs ?? 100_000;
  let waited = 0;
  for (let i = 0; ; i++) {
    try {
      return await f();
    } catch (e) {
      if (!(e instanceof RpcError && e.retryable)) throw e;
      const step = Math.min(o.capMs ?? 20_000, (o.baseMs ?? 2_000) * 2 ** i);
      const delay = Math.max(e.retryAfterMs ?? 0, Math.round(step / 2 + random() * step / 2));
      if (waited + delay > budget) throw e;
      if (i % 5 === 0) note('RPC rate-limited, waiting');
      waited += delay;
      await nap(delay);
    }
  }
}

/**
 * F again while it refuses with a reason in WHICH, up to TRIES times; NOTE is told the first time and every tenth. A retryable transport
 * error is waited out separately (`transportRetry`, its own budget) unless TRANSPORT is false, and never counts as a refusal.
 */
export async function retry<T>(f: () => Promise<T>, note: (reason: string) => void = () => undefined, tries = 120, ms = 2_000, which = RETRYABLE, transport = true): Promise<T> {
  for (let i = 0; ; i++) {
    try {
      return await (transport ? transportRetry(f, note) : f());
    } catch (e) {
      const reason = reasonOf(e);
      if (i >= tries || !which.includes(reason)) throw e;
      if (i % 10 === 0) note(reason);
      await sleep(ms);
    }
  }
}

/** Deposit: plan an intent (the secret is derived, the high-water mark backed up) and journal it under LABEL. Nothing is sent. */
export async function planDeposit(w: Wallet, label: string, amount: bigint, minCredit?: bigint): Promise<DepositPlan> {
  w.checkNewName(label); // before an intent is used up
  const plan = await w.bridge.planDeposit(amount, w.ownerPub(0), minCredit);
  w.keep(label, new Uint8Array(), 0, { intent: plan.intent.toString(), amount: amount.toString(), note: 'deposit planned', ...(minCredit === undefined ? {} : { requested: String(amount), minCredit: String(minCredit) }) });
  return plan;
}

/**
 * Deposit: send LABEL's planned deposit, or reconcile an earlier send (a retry never deposits twice; a deposit sent elsewhere with this
 * intent's rho is adopted). The receipt's deposit number and block.
 */
export async function sendDeposit(w: Wallet, label: string): Promise<{ txHash: Uint8Array; depositNumber: bigint; blockNumber: bigint }> {
  const e = w.entry(label);
  if (e.intent === undefined) throw new Error(`${label} is not a deposit`);
  // A reset can reuse a chain ID and vault address. Check the connected node before sending new value.
  await w.bridge.checkEndpoint();
  const r = await w.bridge.submitDeposit(BigInt(e.intent), w.signer);
  const rec = await w.bridge.journal.deposit(BigInt(e.intent));
  w.update(label, { note: 'deposited', ...(rec ? { amount: rec.amount } : {}) });
  return r;
}

/**
 * Mint: the deposit's receipt proof J once its block is certified (waited out while the certificate is not served yet), then the mint. A
 * deposit that has not landed is refused at once (NotPending): send it first.
 */
export async function mint(w: Wallet, label: string, note?: (reason: string) => void, recoverProof = false): Promise<{ intent: bigint; depositNumber: bigint; reasonBytes: number; tokenId: Uint8Array; amount: bigint }> {
  const e = w.entry(label);
  if (e.intent === undefined) throw new Error(`${label} is not a deposit`);
  const intent = BigInt(e.intent);
  const p = await retry(() => w.bridge.collectDepositProof(intent), note, 120, 2_000, NOT_YET);
  const v = await w.bridge.verifyToken(await w.bridge.mint(intent, { recoverProof }));
  w.keep(label, v.token, 0, { intent: e.intent, amount: v.amount.toString(), note: undefined });
  return { intent, depositNumber: p.depositNumber, reasonBytes: p.reason.length, tokenId: v.tokenId, amount: v.amount };
}

/**
 * An ordinary Unicity transfer of FROM, kept as TO: to the wallet's own owner key OWNER, or to another wallet's key TOKEY (the result is then
 * kept as sent: hand tokens/TO.cbor to its owner). The CLI keeps the signed request under its destination name:
 *   1. TO is checked (a valid, new name) and FROM must be spendable, before anything is submitted;
 *   2. the exact request (its random mask included) is written durably to tokens/TO.pending.json, and FROM is marked spent;
 *   3. the request is certified, the result verified and saved as TO, and the pending file removed.
 * A rerun resumes the same signed request and uses the retained proof once one has been saved.
 */
export async function transfer(w: Wallet, from: string, to: string, owner: number, toKey?: Uint8Array, recoverProof = false, allowUnreturnable = false): Promise<Uint8Array> {
  let p: PendingTransfer;
  const file = w.pendingFile(to);
  if (NAME.test(to) && existsSync(file)) {
    p = JSON.parse(readFileSync(file, 'utf8'));
    if (p.to !== to) throw new Error(`a transfer to ${p.to} is pending: use that exact name to finish it (status)`);
    if (p.from !== from) throw new Error(`a transfer of ${p.from} to ${to} is pending: run transfer ${p.from} ${to} to finish it`);
  } else {
    w.checkNewName(to);
    const e = w.spendable(from);
    if (to === from) throw new Error('a transfer needs a new name for its result');
    const src = w.token(from);
    await w.bridge.verifyToken(src);
    if (!allowUnreturnable) w.bridge.checkCirculation(src, 'transfer');
    const key = toKey ?? w.ownerPub(owner);
    parseKey(key);
    const req = await transferRequest(src, w.owner(e.owner), { recipient: signaturePredicate(key), mask: freshMask(), data: null, deadline: null });
    p = { from, to, owner, ...(toKey ? { toKey: hx(toKey) } : {}), tx: hx(req.tx), cd: hx(req.cd) };
    w.checkNewName(to);
    writeDurable(file, JSON.stringify(p));
    w.update(from, { spent: `${PENDING}${to}` });
  }
  const tx = unhex(p.tx);
  const verify = async (proof: Uint8Array, heldOnly = false) => {
    const token = appendTransfer(w.token(p.from), tx, proof);
    if (!heldOnly) return (await w.bridge.verifyToken(token)).token;
    return w.bridge.verifyWithTrust(async (trust) => {
      const current = await w.bridge.withCurrentSeals(token, trust);
      await verifyHeld(w.bridge.cfg, w.bridge.domain, trust, decodeToken(current));
      return current;
    }, false);
  };
  let t: Uint8Array | undefined;
  let rejected = false;
  if (p.proof !== undefined) {
    try { t = await verify(unhex(p.proof), recoverProof); } catch (error) {
      if (!(error instanceof Nb2Error) || (isCertificationTrustPending(error) && !recoverProof)) throw error;
      rejected = !isCertificationTrustPending(error);
    }
  }
  if (t === undefined) {
    const proof = await certifyChecked(w.aggregator, unhex(p.cd), transferProofLimit(tx));
    const save = () => {
      p.proof = hx(proof);
      writeDurable(file, JSON.stringify(p));
    };
    if (p.proof !== undefined) {
      try { t = await verify(proof, true); } catch (error) {
        if (!rejected || !isCertificationTrustPending(error)) throw error;
      }
    }
    save();
    t ??= await verify(proof);
  }
  const e = w.entry(p.from);
  w.keep(to, t, p.owner, { amount: e.amount, ...(p.toKey ? { spent: `sent to ${p.toKey}` } : {}) });
  w.update(p.from, { spent: `transferred as ${to}` });
  removeDurable(file);
  return t;
}

/**
 * Split FROM into whole parts (name, amount), all to the wallet's owner key OWNER. The names are checked before anything is submitted; the
 * plug-in journals the split itself (its ID derives from FROM), and FROM records the names, so a rerun with the same parts resumes.
 */
export async function split(w: Wallet, from: string, owner: number, parts: { label: string; amount: bigint }[], allowUnreturnable = false): Promise<Uint8Array[]> {
  const names = parts.map((p) => p.label);
  if (new Set(names.map((name) => name.toLowerCase())).size !== names.length) throw new Error('the parts need distinct names when case is ignored');
  const e = w.entry(from);
  const resuming = e.splitInto !== undefined && e.splitInto.join(',') === names.join(',');
  if (!resuming) {
    w.spendable(from);
    for (const n of names) w.checkNewName(n);
    if (!allowUnreturnable) w.bridge.checkCirculation(w.token(from), 'split');
    w.update(from, { splitInto: names, spent: `split into ${names.join(', ')} (in progress)` });
  }
  const res = await w.bridge.split(w.token(from), w.owner(e.owner), parts.map((p) => ({ ownerKey: w.ownerPub(owner), amount: p.amount })), undefined, {allowUnreturnable});
  res.forEach((t, i) => w.keep(parts[i].label, t, owner, { amount: parts[i].amount.toString() }));
  w.update(from, { spent: `split into ${names.join(', ')}` });
  return res;
}

/**
 * Return, step 1: plan LABEL's return to RECIPIENT (default: the wallet's EVM address) and run the capacity preflight. Nothing is burned;
 * a refusal (CapacityPreflight, InsufficientFunds, RecipientRefused) leaves the token as it was.
 */
export async function planReturn(w: Wallet, label: string, recipient?: Uint8Array, note?: (reason: string) => void, policy?: PayerPolicy): Promise<ReturnPlan> {
  const e = w.entry(label);
  if (e.spent && !burnMark(e.spent)) throw new Error(`${label} is spent (${e.spent})`);
  const target = Uint8Array.from(recipient ?? w.signer.address);
  const plan = await retry(() => w.bridge.planReturn(w.token(label), target, w.signer.address, { admission: walletAdmission(w, policy) }), note, 30, 2_000, NOT_YET, false);
  w.update(label, { returnId: hx(plan.returnId), authorizedRecipient: hx(target) });
  return plan;
}

/**
 * Return, step 2: burn LABEL. The plan is made again first, so the preflight runs on fresh chain state right before the irreversible step
 * (a limit measured earlier is never reused); the plug-in repeats it once more before it signs. Without RECIPIENT the burn keeps the one
 * plan-return chose. A burned return resumes.
 */
export async function burn(w: Wallet, label: string, recipient?: Uint8Array, note?: (reason: string) => void, policy?: PayerPolicy, backup?: string, showPrice?: ReturnAdmission['showPrice']): Promise<{ plan: ReturnPlan | null; burned: Uint8Array; eta: Uint8Array; evidenceBytes: number }> {
  const e = w.entry(label);
  if (e.spent && !burnMark(e.spent)) throw new Error(`${label} is spent (${e.spent})`);
  let plan: ReturnPlan | null = null;
  const source = w.token(label);
  const idOf = (token: Uint8Array) => hx(lineageId(decodeToken(token)));
  const sourceId = idOf(source);
  const lookupId = e.returnId ?? sourceId;
  const rec = await w.bridge.journal.ret(lookupId);
  if (rec && (rec.returnId !== sourceId || rec.returnId !== lookupId || rec.returnId !== idOf(unhex(rec.source)))) {
    throw new WalletError('BadInput', 'journaled return does not match the labeled source');
  }
  let expectedRecipient: Uint8Array | undefined;
  if (rec === null || rec.status === 'planned') {
    if (recipient === undefined && (e.returnId || rec) && !e.authorizedRecipient) {
      throw new WalletError('BadInput', 'resume requires the holder to authorize the recipient explicitly');
    }
    const held = e.authorizedRecipient && unhex(e.authorizedRecipient);
    if (recipient === undefined && rec && held && !eq(unhex(rec.recipient), held)) {
      throw new WalletError('BadInput', 'planned recipient differs from the saved holder authorization');
    }
    expectedRecipient = Uint8Array.from(recipient ?? (held || w.signer.address));
    plan = await planReturn(w, label, expectedRecipient, note, policy);
  }
  // the token is marked before its burn request is journaled, so nothing else can spend the state the burn spends; a burn that never got
  // that far (a refused last preflight) takes the mark back
  const id = plan ? hx(plan.returnId) : lookupId;
  if (!e.returnId && !plan) w.update(label, { returnId: id });
  const authorization = join(w.dir, `backup-${id.slice(2)}.txt`);
  if (backup) {
    const target = resolve(backup);
    if (existsSync(authorization) && readFileSync(authorization, 'utf8') !== target) throw new Error('return already has an authorized backup destination');
    writeDurable(authorization, target);
  }
  const authorized = existsSync(authorization) ? readFileSync(authorization, 'utf8') : undefined;
  w.update(label, { spent: BURNING });
  let b: Awaited<ReturnType<typeof w.bridge.burn>>;
  try {
    b = await retry(() => w.bridge.burn(unhex(id), w.owner(e.owner), walletAdmission(w, policy, authorized, undefined, showPrice), expectedRecipient), note, 120, 2_000, RETRYABLE, false);
  } catch (err) {
    const r = await w.bridge.journal.ret(id);
    if (r === null || r.status === 'planned') w.update(label, { spent: undefined });
    throw err;
  }
  const confirmed = (await w.bridge.journal.ret(id))!;
  if (confirmed.status !== 'paid') await retainTerminal(w, confirmed);
  w.update(label, { note: confirmed.status === 'paid' ? 'paid' : 'burned', spent: BURNED });
  return { plan, burned: b.burned, eta: b.eta, evidenceBytes: evidenceOf(b.burned).length };
}

/**
 * The deployed verifier reports QuorumNotMet for both a seal awaiting import and an invalid quorum. Only the
 * vault's wrapped refusal is eligible for the bounded seal-import wait.
 */
export function isRegistryLag(e: unknown): e is Nb2Error | WalletError {
  return e instanceof WalletError && e.reason === 'ImportLag' || e instanceof Nb2Error && e.rule === 'VerifierRefused' && e.inner?.rule === 'QuorumNotMet';
}

/** How long a redemption waits out the registry lag (#1125) before it reports the refusal. */
export const REGISTRY_LAG_MS = 120_000;

/** The refusal of a redemption that waited out REGISTRY_LAG_MS: the burn is intact, and `redeem` can run again. */
export class RegistryLagExpired extends Error {
  public constructor(public readonly label: string, public readonly refusal: unknown) {
    super(`the B1 registry is still unavailable for this return after ${REGISTRY_LAG_MS / 1000} s (bft-core#1125). The burn is intact: run redeem ${label} again later. If it persists, the certificate may really lack its quorum: report it`);
  }
}

/**
 * Return, step 3: redeem LABEL's burn on the EVM: the witness (one SegmentSealed log per segment since the burn's index, the gap proofs) is
 * built from the chain, sent, and reconciled until the payment's block is certified. A paid return answers paid without a send.
 * Wrapped QuorumNotMet may be seal import lag. Start retries only within REGISTRY_LAG_MS, then report RegistryLagExpired if still refused.
 * A node or an aggregator that can't give a proof yet is waited out as long. An in-flight attempt may finish later. LAG, when given, is told how long the wait took.
 */
export async function redeem(w: Wallet, label: string, polls = 60, pollMs = 3_000, note: (reason: string) => void = () => undefined, lag?: (ms: number) => void, policy?: PayerPolicy): Promise<ReconcileResult> {
  const rec = await w.returnRecord(label);
  const started = performance.now();
  const deadline = started + REGISTRY_LAG_MS;
  let r: ReconcileResult;
  let lastRefusal: Nb2Error | WalletError | undefined;
  for (;;) {
    if (lastRefusal !== undefined) {
      const remaining = deadline - performance.now();
      if (remaining > 0) await sleep(Math.min(pollMs, remaining));
      if (performance.now() >= deadline) throw isRegistryLag(lastRefusal) ? new RegistryLagExpired(label, lastRefusal) : lastRefusal;
    }
    try {
      r = await transportRetry(() => redeemOrdinary(w, rec, policy), note);
      break;
    } catch (e) {
      const later = e instanceof WalletError && (e.reason === 'HistoryPending' || e.reason === 'AggregatorUnavailable');
      if (!later && !isRegistryLag(e)) throw e;
      if (lastRefusal === undefined && performance.now() < deadline) {
        note(later ? e.reason : e instanceof WalletError ? 'waiting for B1 registry import' : 'waiting for possible seal registry lag');
      }
      lastRefusal = e;
    }
  }
  if (lastRefusal !== undefined) lag?.(performance.now() - started);
  for (let i = 0; r.state === 'pending' && i < polls; i++) {
    await sleep(pollMs);
    const txHash = r.txHash;
    r = await transportRetry(() => pollOrdinaryPayout(w, rec, txHash, policy), note);
  }
  if (r.state === 'paid') w.update(label, { note: 'paid' });
  return r;
}

/** The CLI routes a signed cold return through the durable packet runner. */
export async function resumePayout(w: Wallet, rec: ReturnRecord, policy: PayerPolicy, ordinary = false, cold = false): Promise<RecoveryResult | ReconcileResult> {
  rec = (await w.bridge.journal.ret(rec.returnId)) ?? rec;
  const used = new Set(rec.sends.map(({ nonce }) => nonce)).size;
  const ordinaryExhausted = rec.recovery?.admission && used >= Number(rec.recovery.ordinary?.attemptsBeforeFallback ?? '0');
  const preferRecovery = cold || hasPeerComplete(w, rec) || ordinaryExhausted || (rec.recovery && !rec.recovery.ordinary);
  try {
    return await (preferRecovery && !ordinary ? recoverStep(w, rec, policy) : redeemOrdinary(w, rec, policy));
  } catch (error) {
    const alreadyPaid = error instanceof WalletError && error.reason === 'AlreadyPaid' ||
      error instanceof Nb2Error && error.rule === 'AlreadyPaid';
    if (!alreadyPaid) throw error;
    // The payout may have landed between the receipt read and the simulation. Wait for its proof without offering any more bytes.
    const deadline = performance.now() + 120_000;
    do {
      const { result } = await reconcileReturn(w, rec, policy, undefined, false);
      if (result.state !== 'pending' && result.state !== 'not-paid') return result;
      const remaining = deadline - performance.now();
      if (remaining <= 0) break;
      await sleep(Math.min(2_000, remaining));
    } while (performance.now() < deadline);
    throw new WalletError('Unconfirmed', 'the vault reports a payment, but its certified Paid receipt is still unavailable. Repeat the command to continue reconciliation', error);
  }
}

/** Receive and verify the complete held lineage before adding it to spendable storage. */
export async function receive(w: Wallet, label: string, token: Uint8Array, owner: number, allowUnreturnable = false): Promise<string> {
  w.checkNewName(label);
  const snapshot = Uint8Array.from(token);
  const held = await w.bridge.verifyReceivedToken(snapshot, {allowUnreturnable});
  if (!held.owner || !eq(held.owner, w.ownerPub(owner))) throw new Error('the verified token belongs to another owner');
  const sid = stateId(signaturePredicate(held.owner), held.state);
  const confirmedSpent = await (async () => {
    try {
      const proof = await w.aggregator.lookupCertifiedSpend?.(sid);
      if (!proof) return false;
      await w.bridge.verifyWithTrust((trust) => verifyCertifiedSpend(w.bridge.cfg, trust, sid, proof));
      return true;
    } catch { return false; } // A missing or unverified proof is not evidence of spendability.
  })();
  if (confirmedSpent) throw new Error('certified evidence shows this payment state was already spent');
  const headroom = await returnHeadroom(w, held.token);
  w.keepReceived(label, held.token, owner, held);
  return `${headroom}\nOwnership verified. Whether this state was already spent in another wallet is unknown.`;
}

/** What to run next for a deposit or a return, by its journal status. */
const NEXT_RETURN: Record<string, string> = { planned: 'burn', 'burn-requested': 'burn', burned: 'redeem', submitted: 'redeem' };

/**
 * Where every deposit, transfer and return stands, by token name: the plug-in's wording (bridge.status), the command that moves it on, and
 * for a burn the history its redemption owes (one gap proof per sealed segment since its index).
 */
export async function status(w: Wallet): Promise<string[]> {
  const byIntent = new Map<string, string>();
  const byReturn = new Map<string, string>();
  for (const l of w.labels()) {
    const e = w.entry(l);
    if (e.intent !== undefined && !byIntent.has(e.intent)) byIntent.set(e.intent, l);
    if (e.returnId !== undefined) byReturn.set(e.returnId.toLowerCase(), l);
  }
  const st = await w.bridge.evm.vaultState(w.bridge.cfg.vault);
  const asset = w.bridge.cfg.erc20 ? `${st.outstanding} base units of ${hx(w.bridge.cfg.erc20.token)} on chain ${w.bridge.cfg.chainId}` : `${uct(st.outstanding)} UCT`;
  const lines: string[] = [`vault ${hx(w.bridge.cfg.vault)}: segment ${st.segment}, ${st.deposits} deposits, ${asset} outstanding`];
  const words = await w.bridge.status();
  const deposits = await w.bridge.journal.deposits();
  const returns = await w.bridge.journal.returns();
  deposits.forEach((d, i) => {
    const l = byIntent.get(d.intent);
    const next = !l ? '' : d.status === 'planned' || d.status === 'submitted' ? `deposit ${l}` : d.status === 'deposited' || d.status === 'proven' ? `mint ${l}` : '';
    lines.push(`${l ?? '?'}: ${words[i]}${d.depositNumber ? ` (deposit ${d.depositNumber}, block ${d.blockNumber})` : ''}${next ? `; next: ${next}` : ''}`);
  });
  for (const p of w.pendingTransfers()) lines.push(`${p.to}: transfer of ${p.from} requested, not saved yet; next: transfer ${p.from} ${p.to}`);
  for (const l of w.labels()) {
    const e = w.entry(l);
    if (e.splitInto && e.spent?.endsWith('(in progress)')) lines.push(`${l}: split into ${e.splitInto.join(', ')} not finished; next: split ${l} with the same parts`);
  }
  returns.forEach((r, i) => {
    const l = byReturn.get(r.returnId.toLowerCase());
    const abandoned = r.status === 'planned' && l !== undefined && w.entry(l).spent !== undefined && !burnMark(w.entry(l).spent);
    const next = abandoned ? undefined : NEXT_RETURN[r.status];
    const owed = r.status === 'burned' || r.status === 'submitted' ? `; the witness proves ${st.segment - BigInt(r.a)} sealed segments` : '';
    lines.push(`${l ?? '?'}: ${words[deposits.length + i]}${owed}${next && l ? `; next: ${next} ${l}` : ''}`);
  });
  return lines;
}
