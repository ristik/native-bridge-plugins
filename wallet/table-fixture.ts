import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { toHex } from '../packages/native-bridge-plugin/src/bytes.js';
import type { FakeChain } from '../packages/native-bridge-plugin/test/nb2/world.js';

export const tableKey = 'ff000000000000000000000000000000000000e1';

export async function publishTable(chain: FakeChain, vault: Uint8Array, recovery: Uint8Array, factory: Uint8Array) {
  const slots = new Map([[0n, 3n]]);
  const rows = [vault, recovery, factory].map((addr, i) => ({ addr, role: [1, 2, 5][i] }));
  rows.sort((a, b) => Buffer.compare(a.addr, b.addr)).forEach(({ addr, role }, i) => {
    slots.set(BigInt(i + 1), BigInt('0x0' + role + toHex(addr)));
  });
  chain.code.set(tableKey, Uint8Array.of(0xfe));
  chain.accountSlots.set(tableKey, slots);
  await chain.mine([]);
  await chain.mine([]);
}

export async function issuerTable(chain: FakeChain, dir: string, factory: Uint8Array) {
  const vault = new Uint8Array(20).fill(0xaa);
  const recovery = new Uint8Array(20).fill(7);
  writeFileSync(join(dir, 'nb2-release.json'), JSON.stringify({
    pins: { vaultAddress: '0x' + toHex(vault) }, recovery: { address: '0x' + toHex(recovery) },
  }));
  await publishTable(chain, vault, recovery, factory);
}
