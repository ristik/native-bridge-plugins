import { HE } from './crypto.js';
import type { IssuerAdmissionPolicy } from './issuer.js';

/** A release pins the factory and templates. The locator can come from any activator. */
export interface Erc20ActivationPins {
  factory: Uint8Array;
  factoryRuntimeHash: Uint8Array;
  vaultInitcodeHash: Uint8Array;
  recoveryInitcodeHash: Uint8Array;
  activationTx: Uint8Array;
  issuer?: { policy: IssuerAdmissionPolicy; creationTx?: Uint8Array };
  /**
   * The release-bound log policy of the token's payout transfer (bft-core#1355): every log a payout's token call can emit, the
   * Transfer included. A qualified release must pin it; the wallet bounds the sealing payout receipt with it before a burn.
   */
  payoutLogs?: readonly { topics: number; dataLength: number; firstByte?: number }[];
}

export const ERC20_DEPOSIT_RISKS =
  'Outbound taxes, rebases, confiscation and token upgrades can prevent redemption. Token metadata is display only.';
export const ERC20_RETURN_RISKS =
  'The burn fixes this recipient. A permanent block or outbound tax can strand the claim. Anyone can retry the same signed burn to this recipient.';

export function erc20Create2(factory: Uint8Array, salt: Uint8Array, initcodeHash: Uint8Array): Uint8Array {
  return HE(Uint8Array.of(0xff), factory, salt, initcodeHash).slice(12);
}
