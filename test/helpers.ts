import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { SpendGuard, usdc, type GuardOptions, type GuardPolicy } from "../src/index.js";
import { MockExactScheme } from "../examples/mock-scheme.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, startMockServer, type MockRoute, type MockServer } from "../examples/mock-x402-server.js";

export const rule = (over: Partial<GuardPolicy["assets"][number]> = {}): GuardPolicy["assets"][number] => ({
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  symbol: "USDC",
  decimals: 6,
  maxPerPayment: usdc("1"),
  dailyBudget: usdc("5"),
  ...over,
});

export const policy = (over: Partial<GuardPolicy> = {}, assetOver: Partial<GuardPolicy["assets"][number]> = {}): GuardPolicy => ({
  assets: [rule(assetOver)],
  allowInsecureLocalhost: true,
  requireHttps: true,
  ...over,
});

export interface Rig {
  guard: SpendGuard;
  scheme: MockExactScheme;
  server: MockServer;
  pay: typeof fetch;
  /** The same client without the guard's request-context layer (for the "forgot to use guard.fetch" attack). */
  payWithoutContext: typeof fetch;
  codes(): string[];
}

export async function rig(routes: Record<string, MockRoute>, pol: GuardPolicy, extra: Partial<GuardOptions> = {}): Promise<Rig> {
  const server = await startMockServer(routes);
  const scheme = new MockExactScheme();
  const client = new x402Client().register(BASE_SEPOLIA, scheme);
  // Isolate the guard from the SDK's own per-payment cap (covered by a dedicated compatibility test).
  client.setSpendControls(false);
  // Most tests are about amounts, rates and loops, not allow-lists: they opt out explicitly. test/strict-allowlists.test.ts
  // covers the strict default.
  const guard = new SpendGuard({ policy: pol, allowAnyHost: true, allowAnyPayee: true, ...extra });
  guard.attach(client);
  const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
  const payWithoutContext = wrapFetchWithPayment(fetch, client);
  return {
    guard,
    scheme,
    server,
    pay,
    payWithoutContext,
    codes: () => guard.audit.entries.filter((e) => e.event === "payment_denied").map((e) => String(e.data.code)),
  };
}
