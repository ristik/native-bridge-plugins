/** Replay a current issuer wallet's admission from offline evidence. No signer, RPC endpoint or writes. */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { B1_RECEIPT_BYTES, b1CalibrationDigest, checkB1Lineage, decodeB1Held, requireB1Envelope } from '../packages/native-bridge-plugin/src/nb2/admission.js';
import { NativeBridgeV2, TESTNET_TRUST_FRESHNESS_MS } from '../packages/native-bridge-plugin/src/nb2/bridge.js';
import { fail } from '../packages/native-bridge-plugin/src/nb2/errors.js';
import { MemoryJournalStore } from '../packages/native-bridge-plugin/src/nb2/journal.js';
import { isReadRpcMethod, RpcError, type JsonRpc } from '../packages/native-bridge-plugin/src/nb2/rpc.js';
import { TrustInput } from '../packages/native-bridge-plugin/src/nb2/trust.js';
import { pinsOf, testValueFlags, unhex, type Wallet } from '../wallet/core.js';
import { pinnedBytes, readIssuerPolicy, type IssuerProfilePin } from '../wallet/issuer.js';
import { b1WalletAdmission, readPayerPolicy, type PayerPolicy } from '../wallet/recovery.js';

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

export type RecordedRead = { method: string; params: unknown[] } & (
  { result: unknown; error?: never } | { error: { status: number; code: number; message: string; data?: unknown }; result?: never }
);
export interface PromotionProbe {
  trustBundle: string;
  reads: RecordedRead[];
  returns: { held: string; recipient: string; payer: string }[];
}

/** One recorded answer per read at the observed snapshot. An omitted reply is an error, never a miss. */
function replayReads(reads: RecordedRead[]): JsonRpc {
  if (!Array.isArray(reads)) fail('CapacityPreflight', 'offline RPC reads are required');
  const replies = new Map<string, RecordedRead>();
  for (const row of reads) {
    if (!row || !isReadRpcMethod(row.method) || !Array.isArray(row.params) ||
        Object.hasOwn(row, 'error') === Object.hasOwn(row, 'result') ||
        (row.error !== undefined && (!row.error || !Number.isInteger(row.error.status) ||
          !Number.isInteger(row.error.code) || typeof row.error.message !== 'string'))) {
      fail('CapacityPreflight', 'invalid offline RPC read');
    }
    const key = b1CalibrationDigest([row.method, row.params]);
    if (replies.has(key)) fail('CapacityPreflight', 'duplicate offline RPC read');
    replies.set(key, row);
  }
  return { async call<T>(method: string, params: unknown[]): Promise<T> {
    const row = isReadRpcMethod(method) && replies.get(b1CalibrationDigest([method, params]));
    if (!row) fail('CapacityPreflight', `no offline RPC reply for ${method}`);
    if (row.error) throw new RpcError(row.error.status, row.error.code, row.error.message, row.error.data);
    return structuredClone(row.result) as T;
  } };
}

export async function checkErc20PromotionCandidate(raw: Uint8Array, expectedSha256: string, probe: PromotionProbe, payer: PayerPolicy,
  issuerProfile: IssuerProfilePin) {
  const manifestSha256 = sha256(raw);
  if (!/^[0-9a-f]{64}$/.test(expectedSha256) || expectedSha256 !== manifestSha256) {
    fail('CapacityPreflight', 'offline candidate manifest digest does not match the configured pin');
  }
  const release = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) as Wallet['release'];
  if (!testValueFlags(release) || release.pins?.build !== 'production' || release.pins.stateReadOnly !== false ||
      (release.pins.maxEncodedTxBytes !== 131_072 && release.pins.maxEncodedTxBytes !== 524_288)) {
    fail('CapacityPreflight', 'offline candidate requires production pins and disabled funding');
  }
  if (!issuerProfile || release.issuerProfileSha256 !== issuerProfile.sha256 || typeof release.issuerBinding !== 'string') {
    fail('CapacityPreflight', 'offline candidate requires an issuer locator and the pinned wallet issuer profile');
  }
  if (!Array.isArray(probe.returns) || probe.returns.length === 0 || payer.renewal) {
    fail('CapacityPreflight', 'offline admission requires held cases and an initial payer policy');
  }
  const policy = readIssuerPolicy(issuerProfile);
  const pins = pinsOf(release, policy.generationProfile, manifestSha256, expectedSha256);
  const admission = pins.b1Admission;
  const bounds = requireB1Envelope(admission?.envelope);
  if (!pins.erc20 || bounds.assetClass !== 'erc20-exact' || bounds.reserveSegments < 64) {
    fail('CapacityPreflight', 'offline candidate requires ERC20 admission and a reserve of at least 64 seals');
  }
  const locator = release.pins.erc20 as { creationTx?: unknown };
  pins.erc20.issuer = { policy, creationTx: pinnedBytes(locator.creationTx, 32, 'creation transaction') };
  Object.assign(admission!, { walletRevision: policy.planner, expectedBinding: release.issuerBinding });
  const trust = await TrustInput.fromBundle(unhex(probe.trustBundle), policy.network.rootGenesis);
  const rpc = replayReads(probe.reads);
  // Admission uses the authority history supplied with these observations. Opening and planning still verify all certificates.
  const bridge = await NativeBridgeV2.open({
    pins, trust, rpc, journal: new MemoryJournalStore(), bridgeKey: new Uint8Array(32),
    requireBackup: false, refreshTrust: async () => trust,
    ...(release.status === 'testnet-provisional' ? { trustFreshnessMs: TESTNET_TRUST_FRESHNESS_MS } : {}),
    aggregator: { certify: async () => { throw new Error('offline admission cannot certify a burn'); } },
  });
  const b1 = b1WalletAdmission(release, pins, bridge.domain, payer);
  const quotes = [];
  let fresh = false;
  for (const item of probe.returns) {
    const source = unhex(item.held);
    const recipient = pinnedBytes(item.recipient, 20, 'recipient');
    const address = pinnedBytes(item.payer, 20, 'payer');
    const plan = await bridge.planReturn(source, recipient, address, { admission: { b1 } });
    const recovery = plan.record.recovery!;
    const operations = checkB1Lineage(decodeB1Held(source), true);
    fresh ||= operations === 2;
    quotes.push({ heldSha256: sha256(source), operations, runCuts: recovery.runCuts,
      signedStart: plan.a.toString(), certifiedSegment: plan.cObs.toString(), certifiedBlock: recovery.admission!.blockHash,
      startingNonce: recovery.admission!.startingNonce, calls: recovery.calls, totalFee: recovery.totalFee });
  }
  if (!fresh) fail('CapacityPreflight', 'offline scope must include a fresh mint and its prospective burn');
  return { status: 'offline-quote-compatible', manifestSha256, bindingDigest: release.issuerBinding, walletRevision: policy.planner,
    evidenceSha256: bounds.evidenceSha256, predecessorReceiptBytes: B1_RECEIPT_BYTES, ordinaryEnabled: false, quotes };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [manifest, expected, observationFile, policyFile, issuerFile, issuerSha256] = process.argv.slice(2);
    if (process.argv.length !== 8) {
      throw new Error('usage: check_erc20_promotion.ts MANIFEST MANIFEST_SHA256 OBSERVATIONS PAYER_POLICY ISSUER_PROFILE ISSUER_PROFILE_SHA256');
    }
    const raw = readFileSync(observationFile);
    const probe = JSON.parse(raw.toString('utf8')) as PromotionProbe;
    const payer = readPayerPolicy(policyFile);
    const result = await checkErc20PromotionCandidate(readFileSync(manifest), expected, probe, payer, { path: issuerFile, sha256: issuerSha256 });
    process.stdout.write(JSON.stringify({ ...result, observationSha256: sha256(raw), payerPolicyDigest: b1CalibrationDigest(payer) }, null, 2) + '\n');
  } catch (error) {
    process.stderr.write((error instanceof Error ? error.message : String(error)) + '\n');
    process.exitCode = 1;
  }
}
