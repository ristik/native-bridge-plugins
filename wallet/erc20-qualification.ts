import { createHash, verify } from 'node:crypto';

/** Review statements contain objects and strings. The compact key-sorted JSON uses ASCII escapes. */
function canonicalReview(value: unknown): string {
  if (typeof value === 'string') {
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid ERC20 qualification review record');
  const record = value as Record<string, unknown>;
  return '{' + Object.keys(record).sort().map((key) => `${canonicalReview(key)}:${canonicalReview(record[key])}`).join(',') + '}';
}

export function verifyErc20Review(review: Record<string, unknown>, reviewers: Record<string, unknown>, manifest?: Uint8Array): void {
  const { signature, reviewer, ...statement } = review;
  const key = typeof reviewer === 'string' && Object.hasOwn(reviewers, reviewer) ? reviewers[reviewer] : undefined;
  if (typeof key !== 'string' || !/^302a300506032b6570032100[0-9a-f]{64}$/.test(key)) {
    throw new Error('unknown independent ERC20 qualification reviewer');
  }
  if (manifest && statement.walletManifestSha256 !== createHash('sha256').update(manifest).digest('hex')) {
    throw new Error('independent ERC20 qualification review does not cover this wallet manifest');
  }
  if (typeof signature !== 'string' || !/^[0-9a-f]{128}$/.test(signature) ||
      !verify(null, Buffer.from('unicity/erc20-funding-review/v1\n' + canonicalReview({ ...statement, reviewer })),
        { key: Buffer.from(key, 'hex'), type: 'spki', format: 'der' }, Buffer.from(signature, 'hex'))) {
    throw new Error('invalid independent ERC20 qualification review signature');
  }
}
