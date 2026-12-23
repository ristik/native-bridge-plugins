import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { refuse } from '../packages/native-bridge-plugin/src/nb2/errors.js';
import type { NativeAddresses } from '../packages/native-bridge-plugin/src/nb2/deployment.js';

/** The issuer profile has only the factory. The two native address hints come from the public file beside it. */
export function missingNativeRelease(profilePath: string): string | undefined {
  const path = join(dirname(profilePath), 'nb2-release.json');
  if (!existsSync(path)) return 'Deposits need nb2-release.json beside the issuer profile. From that directory run ' +
    'curl -fsS "$RELEASE_URL/nb2-release.json" -o nb2-release.json using the operator’s release URL for this generation.';
}

export function nativeAddresses(profilePath: string): NativeAddresses {
  const missing = missingNativeRelease(profilePath);
  if (missing) return refuse('BadDeployment', missing);
  const file = JSON.parse(readFileSync(join(dirname(profilePath), 'nb2-release.json'), 'utf8'));
  return { vault: file.pins?.vaultAddress, recovery: file.recovery?.address };
}
