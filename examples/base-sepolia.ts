/**
 * Real wiring: official x402 client + EVM "exact" scheme on Base Sepolia (testnet USDC) + Spend Guard.
 *
 *   AGENT_PRIVATE_KEY=0x... API_URL=https://some-x402-api.example/endpoint npx tsx examples/base-sepolia.ts
 *
 * Use a throwaway testnet key funded from a faucet. Never put a mainnet key with real funds in an env var
 * on a machine you do not fully control; use the signer-service pattern described in the README instead.
 *
 * Status: type-checked against @x402/evm 2.x; the offline demo and test-suite exercise the same code path
 * with a mock scheme. This file has not been run against a live facilitator yet.
 */
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { toClientEvmSigner } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";
import { createPublicClient, http } from "viem";
import { baseSepolia } from "viem/chains";
import { SqliteStore } from "../src/store-sqlite.js";
import { SpendGuard, usdc } from "../src/index.js";

const key = process.env.AGENT_PRIVATE_KEY as `0x${string}` | undefined;
const url = process.env.API_URL;
if (!key || !url) throw new Error("Set AGENT_PRIVATE_KEY (testnet!) and API_URL");

const account = privateKeyToAccount(key);
const signer = toClientEvmSigner(account, createPublicClient({ chain: baseSepolia, transport: http() }));
const client = new x402Client().register("eip155:84532", new ExactEvmScheme(signer));

const guard = new SpendGuard({
  policy: {
    assets: [
      {
        network: "eip155:84532",
        asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", // USDC on Base Sepolia
        symbol: "USDC",
        decimals: 6,
        maxPerPayment: usdc("0.25"),
        dailyBudget: usdc("2"),
        approvalAbove: usdc("0.10"),
      },
    ],
    allowedHosts: [new URL(url).hostname],
    allowedPayTo: [process.env.RECEIVER_ADDRESS ?? ""].filter(Boolean), // set RECEIVER_ADDRESS to the address that should be paid
  },
  allowAnyPayee: !process.env.RECEIVER_ADDRESS, // without it, accept any recipient (testnet demo only)
  store: new SqliteStore(process.env.GUARD_DB ?? "./data/spend.db"),
  auditPath: process.env.GUARD_AUDIT ?? "./data/audit.jsonl",
  killSwitchFile: "./data/STOP",
  approver: async (q) => {
    // Plug in Slack, a webhook, a CLI prompt... Here: refuse by default.
    console.log(`approval needed: ${q.display} to ${q.payTo} for ${q.host} (${q.reason})`);
    return false;
  },
});
guard.attach(client);

const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
const res = await pay(url);
console.log(res.status, await res.text());
console.log(guard.stats());
