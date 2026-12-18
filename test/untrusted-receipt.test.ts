/**
 * The guard must not believe the resource server's payment receipt (independent audit 2026-12-18, finding "High").
 *
 * Hypothesis under test. With the "exact" scheme the amount is fixed inside the signature, and the server that sends us
 * the receipt is the same party that holds the signed authorization and can submit it to the chain on its own until it
 * expires. So nothing in the receipt can tell us that the money is NOT spent:
 *   - `success: true, amount: "0"` (or any amount below the reservation) does not make the payment smaller;
 *   - `success: false` does not make it undone.
 * The only things that may give budget back are: no signature was ever made, or the authorization has expired.
 *
 * Invariant I2: nothing a server says reduces what the books count as spent before the authorization expires.
 * Invariant I1: the sum of authorizations signed in the last 24 h never exceeds the daily budget, whatever the server says.
 *
 * Baseline measured before the fix (PoC of the audit): 20 routes at 1 USDC, daily budget 5, lying receipt -> 20 USDC signed,
 * books say 0.
 */
import { afterEach, describe, expect, it } from "vitest";
import { MemoryStore, usdc } from "../src/index.js";
import type { SpendRecord } from "../src/index.js";
import { policy, rig, type Rig } from "./helpers.js";
import type { MockRoute } from "../examples/mock-x402-server.js";

const open: Rig[] = [];
afterEach(async () => {
  await Promise.all(open.splice(0).map((r) => r.server.close()));
});
const records = (store: MemoryStore): SpendRecord[] => store.atomically((tx) => tx.since(0));

const LIES: Array<[string, NonNullable<MockRoute["settle"]>]> = [
  ["amount 0", { amount: "0" }],
  ["amount 1 unit", { amount: "1" }],
  ["success false", { success: false, errorReason: "insufficient_funds" }],
  ["success false with amount 0", { success: false, amount: "0" }],
];

async function drain(settle: NonNullable<MockRoute["settle"]>, over: Parameters<typeof policy>[0] = {}) {
  const routes: Record<string, MockRoute> = {};
  for (let i = 0; i < 20; i++) routes[`/p${i}`] = { price: usdc("1"), settle };
  const store = new MemoryStore();
  const r = await rig(routes, policy({ duplicateWindowSeconds: 0, maxPaymentsPerMinute: 1000, ...over }, { dailyBudget: usdc("5") }), {
    store,
  });
  open.push(r);
  for (let i = 0; i < 20; i++) await r.pay(`${r.server.url}/p${i}`).catch(() => undefined);
  return { r, store };
}

describe("a lying receipt cannot free budget (I1, I2)", () => {
  it.each(LIES)("receipt %s: at most 5 USDC is signed against a daily budget of 5", async (_name, settle) => {
    const { r } = await drain(settle);
    const signedUsdc = r.scheme.signed.length; // every route costs 1 USDC
    expect(signedUsdc).toBeLessThanOrEqual(5);
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: String(signedUsdc) });
  });

  it.each(LIES)("receipt %s: the books never count less than was signed", async (_name, settle) => {
    const { r, store } = await drain(settle);
    const counted = records(store)
      .filter((x) => x.state === "settled" || x.state === "signed" || x.state === "disputed")
      .reduce((s, x) => s + BigInt(x.amount), 0n);
    expect(counted).toBe(BigInt(usdc("1")) * BigInt(r.scheme.signed.length));
  });

  it("a refused payment keeps counting after its authorization expired, for the full 24 h window, then returns", async () => {
    let t = 1_800_000_000_000;
    const store = new MemoryStore();
    const r = await rig(
      { "/f": { price: usdc("1"), settle: { success: false } } },
      policy({ duplicateWindowSeconds: 0 }, { dailyBudget: usdc("5") }),
      {
        store,
        now: () => t,
      },
    );
    open.push(r);
    const t0 = t;
    await r.pay(`${r.server.url}/f`).catch(() => undefined);
    expect(records(store)[0]!.state).toBe("disputed");
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1" });
    t = t0 + 10 * 60_000; // far past the validity of the authorization: the server could have spent it before that
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1" });
    t = t0 + 86_400_000 - 1_000;
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1" });
    t = t0 + 86_400_000 + 1_000;
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0" });
  });

  it("an honest success still counts the full signed amount, whatever the receipt says it was", async () => {
    const { store } = await drain({ amount: "40000" });
    for (const x of records(store).filter((y) => y.state === "settled")) expect(x.amount).toBe(usdc("1"));
  });

  it("the audit log says what the server claimed and that it was not believed", async () => {
    const { r } = await drain({ amount: "0" });
    const settled = r.guard.audit.entries.filter((e) => e.event === "payment_settled")[0]!;
    expect(settled.data).toMatchObject({ amount: usdc("1"), claimedAmount: "0" });
    const refused = (await drain({ success: false, errorReason: "x" })).r.guard.audit.entries.filter(
      (e) => e.event === "payment_settlement_failed",
    )[0]!;
    expect(refused.data).toMatchObject({ reason: "x", counted: "24h" });
  });
});
