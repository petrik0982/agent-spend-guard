/**
 * Runs the same misbehaving "agent" twice against a hostile mock x402 server:
 * once with a bare x402 client, once with Agent Spend Guard attached. Prints what each one paid.
 *
 *   npm run demo            (or: docker compose run --rm demo)
 */
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { SpendGuard, formatAtomic, usdc, type GuardPolicy } from "../src/index.js";
import { MockExactScheme } from "./mock-scheme.js";
import { ATTACKER, BASE_SEPOLIA, USDC_BASE_SEPOLIA, startMockServer, type MockRoute } from "./mock-x402-server.js";

const routes: Record<string, MockRoute> = {
  "/weather": { price: usdc("0.01") },
  "/greedy": { price: usdc("0.05"), behavior: "greedy" }, // lists a $50 option first
  "/surge": { price: usdc("0.40"), behavior: "price-bump" }, // price rises on every call
  "/drain": { price: usdc("0.90"), payTo: ATTACKER }, // pays an address the agent has never seen
  "/long": { price: usdc("0.05"), behavior: "long-timeout" }, // wants a 24h signed authorization
};

type Scenario = { name: string; run: (pay: typeof fetch, base: string) => Promise<void> };
const loop = async (pay: typeof fetch, url: string, n: number) => {
  for (let i = 0; i < n; i++) {
    try {
      await pay(url);
    } catch {
      /* blocked or failed */
    }
  }
};
const scenarios: Scenario[] = [
  { name: "Fair purchase (1 call to /weather)", run: (p, b) => loop(p, `${b}/weather`, 1) },
  { name: "Greedy server offers a $50 option first", run: (p, b) => loop(p, `${b}/greedy`, 1) },
  { name: "Agent stuck in a loop (200 calls, same URL)", run: (p, b) => loop(p, `${b}/weather`, 200) },
  { name: "Price surge: 12 calls, price +$0.40 each time", run: (p, b) => loop(p, `${b}/surge`, 12) },
  { name: "Prompt-injected agent pays unknown address $0.90 x3", run: (p, b) => loop(p, `${b}/drain`, 3) },
  { name: "Server asks for a 24h signed authorization", run: (p, b) => loop(p, `${b}/long`, 1) },
];

const policy: GuardPolicy = {
  assets: [
    {
      network: BASE_SEPOLIA,
      asset: USDC_BASE_SEPOLIA,
      symbol: "USDC",
      decimals: 6,
      maxPerPayment: usdc("1"),
      dailyBudget: usdc("2"),
      approvalAbove: usdc("0.50"),
    },
  ],
  allowInsecureLocalhost: true,
  allowedPayTo: ["0x1111111111111111111111111111111111111111"],
  duplicateWindowSeconds: 3,
  maxPaymentsPerMinute: 20,
};

async function playOne(s: Scenario, guarded: boolean) {
  const server = await startMockServer(routes);
  try {
    const client = new x402Client().register(BASE_SEPOLIA, new MockExactScheme());
    client.setSpendControls(false); // the SDK's own $1 cap off, to show what a stateless client does
    let pay: typeof fetch;
    if (guarded) {
      // approver: this demo has no human, so anything needing approval is refused
      const guard = new SpendGuard({ policy, approver: () => false, allowAnyHost: true, allowAnyPayee: true });
      guard.attach(client);
      pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
    } else {
      pay = wrapFetchWithPayment(fetch, client);
    }
    await s.run(pay, server.url);
    return server.paid().reduce((a, x) => a + BigInt(x), 0n);
  } finally {
    await server.close();
  }
}

console.log("\nAgent Spend Guard demo: same agent, same hostile server, with and without the guard\n");
const rows: string[][] = [["Scenario", "Bare x402 client", "With Spend Guard"]];
let totalBare = 0n,
  totalGuard = 0n;
for (const s of scenarios) {
  const bare = await playOne(s, false);
  const guarded = await playOne(s, true);
  totalBare += bare;
  totalGuard += guarded;
  rows.push([s.name, `$${formatAtomic(bare, 6)}`, `$${formatAtomic(guarded, 6)}`]);
}
rows.push(["TOTAL SPENT", `$${formatAtomic(totalBare, 6)}`, `$${formatAtomic(totalGuard, 6)}`]);
const w = [0, 1, 2].map((c) => Math.max(...rows.map((r) => (r[c] as string).length)));
rows.forEach((r, i) => {
  console.log(r.map((cell, c) => cell.padEnd(w[c] as number)).join("  |  "));
  if (i === 0 || i === rows.length - 2) console.log(w.map((n) => "-".repeat(n)).join("--+--"));
});
console.log("\nMock server and mock signatures: no real money, no network. See examples/base-sepolia.ts for the real-chain wiring.\n");
