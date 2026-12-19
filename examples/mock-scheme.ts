import { DefinitelyNotSignedError } from "../src/outcome.js";
import { randomBytes, randomUUID } from "node:crypto";
import type { PaymentRequirements, SchemeNetworkClient } from "@x402/core/types";

/**
 * Offline stand-in for the real EVM "exact" scheme: it "signs" with a random token instead of an
 * EIP-3009 signature, so demos and tests need no wallet, no RPC and no network.
 * The guard cannot tell the difference; it only sees payment requirements.
 */
export class MockExactScheme implements SchemeNetworkClient {
  readonly scheme = "exact";
  signed: PaymentRequirements[] = [];
  /** Make the next N signing attempts throw, as a locked wallet or a dead remote signer would. */
  failNext = 0;
  /** Like the real EVM scheme, recognise USDC on Base Sepolia as a "default asset" so the SDK's own spend controls apply to it. */
  findDefaultAsset = (asset: string, network: string) =>
    network === "eip155:84532" && asset.toLowerCase() === "0x036cbd53842c5426634e7929541ec2318f3dcf7e"
      ? { asset, decimals: 6, symbol: "USDC" }
      : undefined;
  async createPaymentPayload(x402Version: number, req: PaymentRequirements) {
    if (this.failNext > 0) {
      this.failNext--;
      throw new DefinitelyNotSignedError("mock signer unavailable");
    }
    this.signed.push(req);
    // `authorization.nonce` is where the real EIP-3009 payload carries its unique nonce; the guard matches responses by it.
    return {
      x402Version,
      payload: {
        signature: `mock-sig:${randomUUID()}`,
        amount: req.amount,
        payTo: req.payTo,
        authorization: { nonce: `0x${randomBytes(32).toString("hex")}` },
      },
    };
  }
}
