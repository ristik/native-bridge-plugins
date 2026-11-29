/**
 * The bridge-receipt limit (bft-core#1355): on a generation with the rule, a successful transaction whose final logs include a
 * proof-bearing event of a pinned bridge emitter is invalid in a block unless its canonical receipt is at most 4,083 bytes. The
 * builder excludes such a transaction (no state change, no fee), so the wallet checks the payout it is about to sign:
 *
 * - before an irreversible burn, it bounds the receipt of a payout to the chosen recipient that also seals a segment (Paid, the
 *   K-identifier SegmentSealed, the token's Transfer for ERC20, and the recipient's own callback logs for native UCT);
 * - before signing a payout, it simulates the exact transaction (type 2, the final padded gas) and reads ureth's named diagnostic.
 *
 * The length rules are ureth's (crates/unicity/execution/src/bridge_receipts.rs).
 */

/** R: the limit on the canonical encoded receipt. */
export const MAX_BRIDGE_RECEIPT_BYTES = 4083;

/** The JSON-RPC code of ureth's prospective receipt-limit diagnostic on eth_call and eth_estimateGas. */
export const RECEIPT_LIMIT_RPC_CODE = -32055;

/** A log's shape: its topic count and its data length (the value of a one-byte datum decides its RLP form). */
export interface LogShape { topics: number; dataLength: number; firstByte?: number }

/** The largest data length a stated log bound may name: a 2^24-byte log cannot occur under any block gas limit. */
export const MAX_LOG_DATA_BYTES = 1 << 24;

/**
 * Checks a caller's log bounds before any arithmetic: topic counts 0..4, data lengths whole numbers in 0..2^24, a first byte 0..255.
 * A negative or fractional entry could otherwise offset another and pass an oversized bound. Returns the bounds or throws.
 */
export function validateLogShapes(logs: readonly LogShape[]): readonly LogShape[] {
  if (!Array.isArray(logs) || logs.length > 1024) throw new RangeError('at most 1,024 log bounds');
  for (const l of logs) {
    const ok = Number.isSafeInteger(l?.topics) && l.topics >= 0 && l.topics <= 4
      && Number.isSafeInteger(l.dataLength) && l.dataLength >= 0 && l.dataLength <= MAX_LOG_DATA_BYTES
      && (l.firstByte === undefined || (Number.isSafeInteger(l.firstByte) && l.firstByte >= 0 && l.firstByte <= 255));
    if (!ok) throw new RangeError(`invalid log bound ${JSON.stringify(l)}`);
  }
  return logs;
}

const beLen = (x: number): number => {
  let n = 0;
  for (let v = BigInt(x); v > 0n; v >>= 8n) n++;
  return n;
};
const header = (len: number): number => (len < 56 ? 1 : 1 + beLen(len));
const u64Len = (v: bigint): number => {
  if (v < 0x80n) return 1;
  let n = 0;
  for (let x = v; x > 0n; x >>= 8n) n++;
  return 1 + n;
};
const bytesLen = (len: number, first?: number): number => (len === 1 && first !== undefined && first < 0x80 ? 1 : header(len) + len);

/** The RLP length of one log [address, [topics], data]. */
export function logLength(log: LogShape): number {
  const topics = 33 * log.topics;
  const payload = 21 + header(topics) + topics + bytesLen(log.dataLength, log.firstByte);
  return header(payload) + payload;
}

/** The receipt trie value length: the type byte of a typed receipt, then [status, cumulativeGas, bloom (259), logs]. */
export function receiptLength(type: number, cumulativeGas: bigint, logs: readonly LogShape[]): number {
  const logsPayload = logs.reduce((n, l) => n + logLength(l), 0);
  const payload = 1 + u64Len(cumulativeGas) + 259 + header(logsPayload) + logsPayload;
  return (type === 0 ? 0 : 1) + header(payload) + payload;
}

/** The widest cumulative ordinary gas a receipt can carry (a u64). */
const WORST_CUMULATIVE = (1n << 64n) - 1n;

/**
 * The worst-case receipt of a direct payout that seals a segment of K identifiers: Paid(eta, recipient, amount), SegmentSealed with
 * 128 + 32K bytes of data, the token's Transfer (ERC20), and `callbackLogs` the recipient or token emits besides. Logs of a wrapper
 * around the payout are not counted: a direct submission has none.
 */
export function payoutReceiptBound(K: bigint, erc20: boolean, callbackLogs: readonly LogShape[] = [], seals = true): number {
  validateLogShapes(callbackLogs);
  const logs: LogShape[] = [
    { topics: 3, dataLength: 32 },
    ...(seals ? [{ topics: 2, dataLength: 128 + 32 * Number(K) }] : []),
    ...(erc20 ? [{ topics: 3, dataLength: 32 }] : []),
    ...callbackLogs,
  ];
  return receiptLength(2, WORST_CUMULATIVE, logs);
}

/** The diagnostic ureth returns for a successful simulation whose receipt would exceed the limit, or null. */
export function receiptLimitOf(error: unknown): { length?: number; limit: number; message: string } | null {
  const e = error as { code?: number; data?: unknown; message?: string } | null;
  if (!e || e.code !== RECEIPT_LIMIT_RPC_CODE) return null;
  const data = (e.data ?? {}) as Record<string, unknown>;
  const num = (v: unknown) => (typeof v === 'number' ? v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : undefined);
  return { length: num(data.length), limit: num(data.limit) ?? MAX_BRIDGE_RECEIPT_BYTES, message: e.message ?? 'bridge receipt limit' };
}
