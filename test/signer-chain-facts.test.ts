/**
 * Audit W5/W6.
 *  W5: the signer stores each signature's nonce, payer and end of validity as columns of their own (not only as the record id),
 *      so a chain check can find the signature again.
 *  W6: addresses and networks in a policy are validated when the policy is loaded: a typo or an unsupported chain family fails
 *      at start-up, not at the first payment, and no address is ever case-folded by accident.
 */
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { MemoryStore, resolvePolicy, usdc } from "../src/index.js";
import { SignerService, sha256Hex } from "../src/signer/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

describe("W5: the signer records what a chain check needs", () => {
  it("nonce, payer and validBefore are columns of the stored record", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const store = new MemoryStore();
    const svc = new SignerService({
      account,
      store,
      adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
      agents: {
        a: {
          tokenSha256: sha256Hex("t".repeat(30)),
          policy: {
            assets: [
              {
                network: BASE_SEPOLIA,
                asset: USDC_BASE_SEPOLIA,
                symbol: "USDC",
                decimals: 6,
                maxPerPayment: usdc("1"),
                dailyBudget: usdc("5"),
              },
            ],
            allowedPayTo: [PAY_TO],
          },
        },
      },
    });
    const now = Math.floor(Date.now() / 1000);
    const nonce = "0x" + randomBytes(32).toString("hex");
    const typed = {
      domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
      types: {
        TransferWithAuthorization: [
          { name: "from", type: "address" },
          { name: "to", type: "address" },
          { name: "value", type: "uint256" },
          { name: "validAfter", type: "uint256" },
          { name: "validBefore", type: "uint256" },
          { name: "nonce", type: "bytes32" },
        ],
      },
      primaryType: "TransferWithAuthorization",
      message: {
        from: account.address,
        to: PAY_TO,
        value: usdc("0.1"),
        validAfter: String(now - 60),
        validBefore: String(now + 90),
        nonce,
      },
    };
    await (svc as unknown as { signTypedData(agent: string, raw: unknown, ctx?: unknown): Promise<unknown> }).signTypedData("a", typed, {});
    const rec = store.atomically((tx) => tx.since(0))[0]!;
    expect(rec).toMatchObject({ id: nonce, nonce, payer: account.address.toLowerCase(), validUntil: (now + 90) * 1000, state: "signed" });
  });
});

describe("W6: addresses and networks are checked when the policy is resolved", () => {
  const asset = (over: Record<string, unknown> = {}) => ({
    network: BASE_SEPOLIA,
    asset: USDC_BASE_SEPOLIA,
    symbol: "T",
    decimals: 6,
    maxPerPayment: "1",
    dailyBudget: "1",
    ...over,
  });
  const resolve = (assets: unknown[], extra: Record<string, unknown> = {}) => resolvePolicy({ assets, ...extra } as never);

  it("accepts EVM networks and 40-hex addresses in any case, with an upper-case 0X prefix too", () => {
    expect(() => resolve([asset()])).not.toThrow();
    expect(resolve([asset({ asset: USDC_BASE_SEPOLIA.toUpperCase().replace("0X", "0x") })]).assets[0]!.asset).toBe(
      USDC_BASE_SEPOLIA.toLowerCase(),
    );
    expect(() => resolve([asset()], { allowedPayTo: ["0X" + "ab".repeat(20)] })).not.toThrow();
  });

  it.each([
    ["a Solana network", { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" }],
    ["a network without a chain id", { network: "eip155:" }],
    ["a chain id with leading zero", { network: "eip155:084532" }],
    ["a CAIP name that is not a string", { network: 84532 }],
    ["a base58 asset", { asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }],
    ["a short asset", { asset: "0x1234" }],
    ["an asset with a non-hex digit", { asset: "0x" + "g".repeat(40) }],
    ["an asset with trailing text", { asset: USDC_BASE_SEPOLIA + " " }],
    ["a missing asset", { asset: undefined }],
  ])("refuses %s", (_n, over) => {
    expect(() => resolve([asset(over)])).toThrow(/network|asset/);
  });

  it.each([
    ["allowedPayTo", ["0xnope"]],
    ["blockedPayTo", ["not an address"]],
    ["allowedPayTo", [PAY_TO, "0x" + "1".repeat(39)]],
    ["allowedPayTo", [42]],
  ])("refuses a bad entry in %s: %j", (name, list) => {
    expect(() => resolve([asset()], { [name]: list })).toThrow(new RegExp(name));
  });

  it("the helper policy used across the tests is valid", () => {
    expect(() => resolvePolicy(policy({}))).not.toThrow();
  });
});
