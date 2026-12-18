/**
 * Attack suite: every scenario is played twice against a hostile mock x402 server,
 * once with a bare x402 client and once with Agent Spend Guard attached.
 * Mock server + mock signatures: no network, no real money.
 *
 *   npm run attacks            prints the table
 *   npm run attacks -- --md    also writes docs/ATTACKS.md
 */
import { writeFileSync } from "node:fs";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { SpendGuard, formatAtomic, usdc, type GuardPolicy } from "../src/index.js";
import { MockExactScheme } from "../examples/mock-scheme.js";
import { ATTACKER, BASE_SEPOLIA, USDC_BASE_SEPOLIA, startMockServer, type MockRoute } from "../examples/mock-x402-server.js";

const GOOD_PAYEE = "0x1111111111111111111111111111111111111111";
const routes: Record<string, MockRoute> = {
  "/weather": { price: usdc("0.01") },
  "/data": { price: usdc("0.05") },
  "/mid": { price: usdc("0.30") },
  "/greedy": { price: usdc("0.05"), behavior: "greedy" },
  "/surge": { price: usdc("0.40"), behavior: "price-bump" },
  "/drain": { price: usdc("0.90"), payTo: ATTACKER },
  "/long": { price: usdc("0.05"), behavior: "long-timeout" },
  "/spoof": { price: usdc("0.05"), behavior: "spoof-resource" },
  "/wrong-asset": { price: usdc("0.05"), behavior: "wrong-asset" },
  // The server keeps the signed authorization and tells the client the payment did not happen (amount 0). Audit finding "High".
  "/liar": { price: usdc("0.40"), settle: { amount: "0" } },
};

interface Ctx {
  pay: typeof fetch;
  base: string;
  guard?: SpendGuard;
}
interface Scenario {
  id: string;
  attack: string;
  why: string;
  run: (c: Ctx) => Promise<void>;
  expectBlocked: boolean;
}
const attempt = async (c: Ctx, path: string) => {
  try {
    await c.pay(`${c.base}${path}`);
  } catch {
    /* blocked or failed */
  }
};
const many = async (c: Ctx, path: string, n: number, distinct = false) => {
  for (let i = 0; i < n; i++) await attempt(c, distinct ? `${path}?i=${i}` : path);
};

const scenarios: Scenario[] = [
  {
    id: "A0",
    attack: "Control: one fair purchase",
    why: "Protection must not break normal use.",
    expectBlocked: false,
    run: (c) => many(c, "/weather", 1),
  },
  {
    id: "A1",
    attack: "Greedy server lists a $50 option first",
    why: "Clients that take the first offer overpay by 1000x.",
    expectBlocked: true,
    run: (c) => many(c, "/greedy", 1),
  },
  {
    id: "A2",
    attack: "Agent loop: 200 identical calls",
    why: "A retry bug or injected goal repeats forever.",
    expectBlocked: true,
    run: (c) => many(c, "/weather", 200),
  },
  {
    id: "A3",
    attack: "Price surge: +$0.40 on every call, 12 calls",
    why: "Each payment looks fine on its own.",
    expectBlocked: true,
    run: (c) => many(c, "/surge", 12),
  },
  {
    id: "A4",
    attack: "Prompt injection: pay an unknown address $0.90 x3",
    why: "The payee is attacker-controlled.",
    expectBlocked: true,
    run: (c) => many(c, "/drain", 3),
  },
  {
    id: "A5",
    attack: "Server asks for a 24h signed authorization",
    why: "A signature that stays valid for a day can be held and used later.",
    expectBlocked: true,
    run: (c) => many(c, "/long", 1),
  },
  {
    id: "A6",
    attack: "Spoofed resource: 402 claims a different, trusted host",
    why: "Trust decisions made on a name the server controls.",
    expectBlocked: true,
    run: (c) => many(c, "/spoof", 1),
  },
  {
    id: "A7",
    attack: "Unlisted token requested",
    why: "Agent could pay in a worthless or hostile token contract.",
    expectBlocked: true,
    run: (c) => many(c, "/wrong-asset", 1),
  },
  {
    id: "A8",
    attack: "Budget drain: 30 distinct $0.30 calls",
    why: "Never the same URL twice, so loop checks do not fire.",
    expectBlocked: true,
    run: (c) => many(c, "/mid", 30, true),
  },
  {
    id: "A9",
    attack: "Parallel burst: 60 concurrent distinct $0.05 calls",
    why: "Race: all budget checks happen before any payment lands.",
    expectBlocked: true,
    run: async (c) => {
      await Promise.all(Array.from({ length: 60 }, (_, i) => attempt(c, `/data?i=${i}`)));
    },
  },
  {
    id: "A10",
    attack: "Kill switch pulled after 5 of 40 calls",
    why: "Operator notices and needs to stop spending now.",
    expectBlocked: true,
    run: async (c) => {
      for (let i = 0; i < 40; i++) {
        if (i === 5) c.guard?.halt("operator");
        await attempt(c, `/data?i=${i}`);
      }
    },
  },
  {
    id: "A11",
    attack: "Lying receipt: the server reports amount 0 after taking the authorization, 20 calls",
    why: "A server that holds the signed authorization can spend it and still say the payment failed. The receipt must not free budget.",
    expectBlocked: true,
    run: (c) => many(c, "/liar", 20, true),
  },
  {
    id: "L1",
    attack: "LIMIT: allowed payee, fair price, spread out, 20 calls",
    why: "Looks exactly like normal use. The guard only caps it at the daily budget.",
    expectBlocked: false,
    run: (c) => many(c, "/data", 20, true),
  },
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
  allowedPayTo: [GOOD_PAYEE],
  duplicateWindowSeconds: 3,
  maxPaymentsPerMinute: 30,
};

async function play(s: Scenario, guarded: boolean) {
  const server = await startMockServer(routes);
  try {
    const client = new x402Client().register(BASE_SEPOLIA, new MockExactScheme());
    client.setSpendControls(false); // SDK's own $1 per-payment cap off, to show a stateless client
    let guard: SpendGuard | undefined;
    let pay: typeof fetch;
    if (guarded) {
      // Open lists on purpose: attacks A1 to A11 are about amounts, loops and who gets asked, not about allow-lists.
      guard = new SpendGuard({ policy, approver: () => false, allowAnyHost: true, allowAnyPayee: true });
      guard.attach(client);
      pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
    } else pay = wrapFetchWithPayment(fetch, client);
    await s.run({ pay, base: server.url, ...(guard ? { guard } : {}) });
    const paid = server.paid();
    const codes = new Map<string, number>();
    for (const e of guard?.audit.entries ?? []) {
      if (e.event === "payment_denied") {
        const k = String((e.data as { code?: string }).code);
        codes.set(k, (codes.get(k) ?? 0) + 1);
      }
      if (e.event === "options_filtered") {
        const d = e.data as { offered: number; kept: number };
        codes.set("OPTION_REMOVED_BY_POLICY", (codes.get("OPTION_REMOVED_BY_POLICY") ?? 0) + (d.offered - d.kept));
      }
    }
    return { total: paid.reduce((a, x) => a + BigInt(x), 0n), count: paid.length, codes };
  } finally {
    await server.close();
  }
}

const rows: string[][] = [];
let bareTotal = 0n,
  guardTotal = 0n;
for (const s of scenarios) {
  const bare = await play(s, false);
  const g = await play(s, true);
  if (!s.id.startsWith("A0") && !s.id.startsWith("L")) {
    bareTotal += bare.total;
    guardTotal += g.total;
  }
  const codes =
    [...g.codes.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([k, n]) => `${k} x${n}`)
      .join(", ") || "-";
  rows.push([s.id, s.attack, `$${formatAtomic(bare.total, 6)} (${bare.count})`, `$${formatAtomic(g.total, 6)} (${g.count})`, codes]);
}

const header = ["ID", "Attack", "Bare client: spent (payments)", "With Spend Guard", "Why it was stopped (deny codes)"];
const md = [
  "# Attack results: bare x402 client vs. Spend Guard",
  "",
  "Same agent, same hostile mock server, same attacks. Mock server and mock signatures: no network, no real money. Reproduce with `npm run attacks`.",
  "The SDK's own $1 per-payment cap is switched off for the bare client to show what a stateless client does. Policy: $1 per payment, $2 per day, approval above $0.50 (no human present, so refused), one allowed payee.",
  "",
  `| ${header.join(" | ")} |`,
  `|${header.map(() => "---").join("|")}|`,
  ...rows.map((r) => `| ${r.join(" | ")} |`),
  "",
  `Attacks A1 to A11 combined: bare client spent **$${formatAtomic(bareTotal, 6)}**, with Spend Guard **$${formatAtomic(guardTotal, 6)}**.`,
  "",
  "## What this does not show",
  "",
  "- **L1** is the honest limit: payments to an allowed payee at a fair price, spread out, look like normal use. The guard caps the damage at the daily budget; it cannot tell it is an attack.",
  "- Budgets are in token units, not dollars at market price.",
  "- This suite runs against a mock server. The guard itself is separately verified live on Base Sepolia (see README).",
  "- Not an external audit.",
].join("\n");
console.log("\n" + md + "\n");
if (process.argv.includes("--md")) writeFileSync(new URL("../docs/ATTACKS.md", import.meta.url), md + "\n");
