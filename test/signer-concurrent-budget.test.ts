/** A budget oracle for the signer itself, independently of the guard and the HTTP layer. */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { SqliteStore } from "../src/store-sqlite.js";
import { SignerService, sha256Hex } from "../src/signer/index.js";
import { usdc } from "../src/index.js";
import { PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { rule } from "./helpers.js";

const account = privateKeyToAccount(generatePrivateKey());
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const typed = (nonce: number, now = NOW) => ({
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
    value: usdc("1"),
    validAfter: String(Math.floor(now / 1000) - 10),
    validBefore: String(Math.floor(now / 1000) + 60),
    nonce: "0x" + nonce.toString(16).padStart(64, "0"),
  },
});

const build = (store: SqliteStore, now = NOW) =>
  new SignerService({
    account,
    now: () => now,
    store,
    adminTokenSha256: sha256Hex("admin-local-budget-test"),
    agents: {
      a: {
        tokenSha256: sha256Hex("a-local-budget-test"),
        policy: { assets: [rule({ dailyBudget: usdc("5"), totalBudget: usdc("5") })], allowedPayTo: [PAY_TO] },
      },
      b: { tokenSha256: sha256Hex("b-local-budget-test"), policy: { assets: [rule({ dailyBudget: usdc("3") })], allowedPayTo: [PAY_TO] } },
    },
  });

describe("signer budget and nonce oracle (no chain, wallet or network)", () => {
  it("128 simultaneous authorizations shared by two services have exactly the per-agent limits, including after reopen", async () => {
    const dir = mkdtempSync(join(tmpdir(), "signer-burst-"));
    const file = join(dir, "signer.db");
    const stores = [new SqliteStore(file), new SqliteStore(file)];
    try {
      const svcs = stores.map((s) => build(s));
      const input = Array.from({ length: 128 }, (_, i) => ({ nonce: i, agent: i % 2 === 0 ? "a" : "b", instance: Math.floor(i / 2) % 2 }));
      const results = await Promise.allSettled(input.map((x) => svcs[x.instance]!.signTypedData(x.agent, typed(x.nonce))));
      for (const [id, expected] of [
        ["a", 5],
        ["b", 3],
      ] as const) {
        const signed = results.filter((r, i) => r.status === "fulfilled" && input[i]!.agent === id);
        expect(signed).toHaveLength(expected);
        const rejected = results.filter((r, i) => r.status === "rejected" && input[i]!.agent === id);
        for (const r of rejected) {
          if (r.status === "rejected") expect(r.reason).toMatchObject({ code: "OVER_DAILY_BUDGET" });
        }
      }
      const rows = stores[0]!.atomically((tx) => tx.since(0));
      expect(rows.filter((r) => r.state === "signed")).toHaveLength(8);
      expect(new Set(rows.map((r) => r.nonce)).size).toBe(8);
      const used = input[results.findIndex((r) => r.status === "fulfilled")]!;
      await expect(svcs[1]!.signTypedData(used.agent === "a" ? "b" : "a", typed(used.nonce))).rejects.toMatchObject({
        code: "NONCE_REUSED",
      });
      stores.splice(0).forEach((s) => s.close());

      // Reopen well after the daily window; even after a maintenance prune the lifetime cap and nonce history persist.
      const reopened = new SqliteStore(file);
      stores.push(reopened);
      expect(reopened.prune(3 * DAY, NOW + 10 * DAY)).toBe(0);
      const svc = build(reopened, NOW + 10 * DAY);
      await expect(svc.signTypedData("a", typed(999, NOW + 10 * DAY))).rejects.toMatchObject({ code: "OVER_TOTAL_BUDGET" });
      await expect(svc.signTypedData("b", typed(used.nonce, NOW + 10 * DAY))).rejects.toMatchObject({ code: "NONCE_REUSED" });
      await expect(svc.signTypedData("b", typed(1000, NOW + 10 * DAY))).resolves.toMatch(/^0x[0-9a-f]{130}$/i);
    } finally {
      stores.forEach((s) => s.close());
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
