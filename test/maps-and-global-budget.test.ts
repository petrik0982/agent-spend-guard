/**
 * P13: memory that must not grow without bound, a stale queue entry that used to mis-attribute the next payment, and a
 * spending ceiling that spans every asset.
 *
 * Hypotheses
 *  1. A payment that was signed but never got a response (dropped connection, crashed caller) used to stay in the guard's
 *     queue for good. It grew without limit, and it sat at the head, so the NEXT identical payment settled the dead record
 *     and left its own record unsettled. After the fix expired entries are forgotten and the right record is settled.
 *  2. The signer's failed-login table has a size ceiling and gives up expired entries first, then the oldest.
 *  3. With `globalDailyBudgetUsd` the sum over all assets is capped even if each asset's own budget would allow more.
 */
import { afterEach, describe, expect, it } from "vitest";
import type { x402Client } from "@x402/core/client";
import { MemoryStore, SpendGuard, evaluate, resolvePolicy, usdc, type GuardPolicy, type SpendRecord } from "../src/index.js";
import { AuthFailureTracker } from "../src/signer/server.js";
import { toUsdMicro } from "../src/policy.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy, rig, rule, type Rig } from "./helpers.js";

const rigs: Rig[] = [];
afterEach(async () => {
  await Promise.all(rigs.splice(0).map((r) => r.server.close()));
});

// ------------------------------------------------------------------------------------------------------------------
// 1. The guard's queue of unanswered payments, driven hook by hook with a clock we control.
// ------------------------------------------------------------------------------------------------------------------
type Hook = (ctx: unknown) => unknown;
function fakeClient() {
  const hooks: Record<string, Hook> = {};
  const client = {
    registerPolicy: () => client,
    onBeforePaymentCreation: (h: Hook) => ((hooks.before = h), client),
    onAfterPaymentCreation: (h: Hook) => ((hooks.after = h), client),
    onPaymentCreationFailure: (h: Hook) => ((hooks.failure = h), client),
    onPaymentResponse: (h: Hook) => ((hooks.response = h), client),
  };
  return { client: client as unknown as x402Client, hooks };
}

function harness() {
  let clock = Date.UTC(2026, 5, 1);
  const store = new MemoryStore();
  const guard = new SpendGuard({
    policy: policy({ requireResourceHostMatch: false, duplicateWindowSeconds: 0 }),
    store,
    now: () => clock,
    allowAnyHost: true,
    allowAnyPayee: true,
  });
  const f = fakeClient();
  guard.attach(f.client);
  const req = (amount: string) => ({
    scheme: "exact",
    network: BASE_SEPOLIA,
    asset: USDC_BASE_SEPOLIA,
    amount,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
  });
  const ctx = (amount: string) => ({
    paymentRequired: { resource: { url: "https://api.example.com/x" } },
    selectedRequirements: req(amount),
  });
  return {
    guard,
    store,
    advance: (ms: number) => (clock += ms),
    records: () => store.atomically((tx) => tx.since(0)),
    /** A payment that is reserved and signed but whose response never arrives. */
    async signedWithoutResponse(amount: string) {
      expect(await f.hooks.before?.(ctx(amount))).toBeUndefined();
      await f.hooks.after?.(ctx(amount));
    },
    async settle(amount: string, tx: string) {
      await f.hooks.response?.({
        paymentPayload: { resource: { url: "https://api.example.com/x" } },
        paymentRequired: { resource: { url: "https://api.example.com/x" } },
        requirements: req(amount),
        settleResponse: { success: true, transaction: tx },
      });
    },
    async fullPayment(amount: string, tx: string) {
      await this.signedWithoutResponse(amount);
      await this.settle(amount, tx);
    },
    pendingSize: () => (guard as unknown as { pending: Map<string, unknown[]> }).pending.size,
    signedIdsSize: () => (guard as unknown as { signedIds: Set<string> }).signedIds.size,
  };
}

describe("the queue of unanswered payments", () => {
  it("settles the right record when an earlier identical payment never got a response", async () => {
    const h = harness();
    await h.signedWithoutResponse("1000"); // the dead one
    h.advance(10 * 60_000); // far past its validity plus grace
    await h.fullPayment("1000", "0xlive"); // the live one, same key

    const [dead, live] = h.records();
    expect(dead?.state).toBe("signed"); // untouched: it expired, nothing ever answered for it
    expect(live?.state).toBe("settled");
    expect(live?.txHash).toBe("0xlive");
  });

  it("does not grow when responses never arrive", async () => {
    const h = harness();
    for (let i = 0; i < 200; i++) {
      await h.signedWithoutResponse(String(1000 + i)); // a different key every time
      h.advance(5 * 60_000);
    }
    expect(h.pendingSize()).toBeLessThanOrEqual(2);
    expect(h.signedIdsSize()).toBeLessThanOrEqual(2);
  });

  it("keeps a reservation that is still valid and settles it when its response comes", async () => {
    const h = harness();
    await h.signedWithoutResponse("1000");
    h.advance(30_000); // still inside the 60 s validity
    await h.signedWithoutResponse("2000"); // another key triggers a sweep
    await h.settle("1000", "0xfirst");
    expect(h.records().find((r) => r.amount === "1000")?.state).toBe("settled");
    expect(h.records().find((r) => r.amount === "2000")?.state).toBe("signed");
  });

  it("an answer that arrives after the validity ended is ignored, not applied to another record", async () => {
    const h = harness();
    await h.signedWithoutResponse("1000");
    h.advance(10 * 60_000);
    await h.settle("1000", "0xlate");
    expect(h.records().map((r) => r.state)).toEqual(["signed"]);
  });
});

// ------------------------------------------------------------------------------------------------------------------
// 2. The signer's failed-login table.
// ------------------------------------------------------------------------------------------------------------------
describe("AuthFailureTracker", () => {
  const mk = (over: Partial<ConstructorParameters<typeof AuthFailureTracker>[0]> = {}) => {
    let t = 0;
    const tracker = new AuthFailureTracker({ maxFailures: 3, maxAddresses: 5, now: () => t, ...over });
    return { tracker, at: (ms: number) => (t = ms) };
  };

  it("locks an address after the limit and not before", () => {
    const { tracker } = mk();
    tracker.fail("a");
    tracker.fail("a");
    expect(tracker.locked("a")).toBe(false);
    tracker.fail("a");
    expect(tracker.locked("a")).toBe(true);
    expect(tracker.locked("b")).toBe(false);
  });

  it("lets the lock expire after a minute", () => {
    const { tracker, at } = mk({ maxFailures: 1 });
    tracker.fail("a");
    expect(tracker.locked("a")).toBe(true);
    at(60_001);
    expect(tracker.locked("a")).toBe(false);
    expect(tracker.size).toBe(0);
  });

  it("never holds more addresses than its ceiling, however many attack", () => {
    const { tracker } = mk();
    for (let i = 0; i < 1000; i++) tracker.fail(`addr-${i}`);
    expect(tracker.size).toBeLessThanOrEqual(5);
  });

  it("drops the oldest entry first when full", () => {
    const { tracker } = mk({ maxFailures: 1 });
    for (const ip of ["a", "b", "c", "d", "e"]) tracker.fail(ip);
    tracker.fail("f");
    expect(tracker.locked("a")).toBe(false); // the oldest is gone
    expect(tracker.locked("e")).toBe(true); // the newer ones are kept
    expect(tracker.locked("f")).toBe(true);
  });

  it("gives up expired entries before it touches live ones", () => {
    const { tracker, at } = mk({ maxFailures: 1, maxAddresses: 3 });
    tracker.fail("a");
    tracker.fail("b");
    at(30_000);
    tracker.fail("c");
    at(61_000); // a and b have expired, c has not
    tracker.fail("d");
    expect(tracker.locked("c")).toBe(true);
    expect(tracker.locked("d")).toBe(true);
    expect(tracker.size).toBe(2); // both expired entries were cleared together, not just the one that made room
  });

  it("an address that keeps failing inside its window is counted once, not re-added", () => {
    const { tracker } = mk({ maxFailures: 100 });
    for (let i = 0; i < 50; i++) tracker.fail("same");
    expect(tracker.size).toBe(1);
  });
});

// ------------------------------------------------------------------------------------------------------------------
// 3. One ceiling across all assets.
// ------------------------------------------------------------------------------------------------------------------
describe("globalDailyBudgetUsd", () => {
  const DAI = "0x00000000000000000000000000000000000da111";
  const NET2 = "eip155:8453";
  const two = (over: Partial<GuardPolicy> = {}) =>
    resolvePolicy({
      assets: [
        rule({ usdPegged: true, dailyBudget: usdc("100"), maxPerPayment: usdc("100") }),
        {
          network: NET2,
          asset: DAI,
          symbol: "DAI",
          decimals: 18,
          maxPerPayment: "100" + "0".repeat(18),
          dailyBudget: "100" + "0".repeat(18),
          usdPegged: true,
        },
      ],
      allowInsecureLocalhost: true,
      requireResourceHostMatch: false,
      globalDailyBudgetUsd: usdc("10"),
      ...over,
    });
  const NOW = Date.UTC(2026, 5, 1);
  const rec = (over: Partial<SpendRecord>): SpendRecord => ({
    id: Math.random().toString(36),
    createdAt: NOW - 1000,
    expiresAt: NOW + 60_000,
    state: "settled",
    network: BASE_SEPOLIA,
    asset: USDC_BASE_SEPOLIA,
    amount: usdc("6"),
    payTo: PAY_TO,
    scheme: "exact",
    host: "h",
    url: "https://h/x",
    ...over,
  });
  const pay = (network: string, asset: string, amount: string) => ({
    url: "https://h/x",
    network,
    asset,
    amount,
    payTo: PAY_TO,
    scheme: "exact",
    maxTimeoutSeconds: 60,
  });
  const dai = (whole: string) => whole + "0".repeat(18);
  const check = (p: ReturnType<typeof two>, records: SpendRecord[], network: string, asset: string, amount: string) =>
    evaluate(p, pay(network, asset, amount), { records, now: NOW });

  it("denies a payment in one asset that, added to another asset's spend, passes the ceiling", () => {
    const d = check(two(), [rec({})], NET2, DAI, dai("5")); // 6 USDC spent, 5 DAI more: 11 dollars
    expect(d).toMatchObject({ action: "deny", code: "OVER_GLOBAL_BUDGET" });
  });

  it("allows up to the ceiling exactly, in either direction", () => {
    expect(check(two(), [rec({})], NET2, DAI, dai("4")).action).toBe("allow"); // 6 + 4 = 10
    expect(check(two(), [rec({ network: NET2, asset: DAI, amount: dai("6") })], BASE_SEPOLIA, USDC_BASE_SEPOLIA, usdc("4")).action).toBe(
      "allow",
    );
    expect(
      check(two(), [rec({ network: NET2, asset: DAI, amount: dai("6") })], BASE_SEPOLIA, USDC_BASE_SEPOLIA, usdc("4.000001")).action,
    ).toBe("deny");
  });

  it("rounds up when it converts: one wei of an 18-decimal token costs a millionth of a dollar", () => {
    expect(toUsdMicro(1n, 18)).toBe(1n);
    expect(toUsdMicro(10n ** 12n, 18)).toBe(1n);
    expect(toUsdMicro(10n ** 12n + 1n, 18)).toBe(2n);
    expect(toUsdMicro(5n, 6)).toBe(5n);
    expect(toUsdMicro(5n, 2)).toBe(50_000n);
    expect(check(two(), [rec({ amount: usdc("10") })], NET2, DAI, "1").action).toBe("deny");
  });

  it("does not count failed, expired or older than 24 hours records", () => {
    const old = rec({ createdAt: NOW - 25 * 3_600_000, expiresAt: NOW - 24 * 3_600_000 });
    const failed = rec({ state: "failed" });
    const expired = rec({ state: "signed", expiresAt: NOW - 1 });
    expect(check(two(), [old, failed, expired], NET2, DAI, dai("10")).action).toBe("allow");
  });

  it("counts a signed record that has not expired", () => {
    expect(check(two(), [rec({ state: "signed" })], NET2, DAI, dai("5")).action).toBe("deny");
  });

  it("is off when not configured: the per-asset budgets alone decide", () => {
    const p = resolvePolicy({
      ...two(),
      assets: two().assets.map((a) => ({ ...a })),
      globalDailyBudgetUsd: undefined,
    } as unknown as GuardPolicy);
    expect(p.globalDailyBudgetUsd).toBeUndefined();
    expect(check(p, [rec({})], NET2, DAI, dai("50")).action).toBe("allow");
  });

  it("refuses a policy where an asset is not marked as dollar-pegged", () => {
    expect(() => resolvePolicy({ assets: [rule()], globalDailyBudgetUsd: usdc("10") })).toThrow(/usdPegged: true.*USDC/s);
  });
  it.each(["10.5", "-1", "abc", "1e6", ""])("refuses globalDailyBudgetUsd %j", (bad) => {
    expect(() => resolvePolicy({ assets: [rule({ usdPegged: true })], globalDailyBudgetUsd: bad })).toThrow(/globalDailyBudgetUsd/);
  });
  it("refuses a usdPegged that is not a boolean", () => {
    expect(() => resolvePolicy({ assets: [rule({ usdPegged: "yes" as unknown as boolean })] })).toThrow(/usdPegged must be true or false/);
  });

  it("end to end: the third payment is stopped by the combined ceiling although the asset's own budget has room", async () => {
    const r = await rig(
      { "/a": { price: usdc("0.1") }, "/b": { price: usdc("0.1") }, "/c": { price: usdc("0.1") } },
      policy({ globalDailyBudgetUsd: usdc("0.25") }, { usdPegged: true, dailyBudget: usdc("5") }),
    );
    rigs.push(r);
    expect((await r.pay(`${r.server.url}/a`)).status).toBe(200);
    expect((await r.pay(`${r.server.url}/b`)).status).toBe(200);
    await expect(r.pay(`${r.server.url}/c`)).rejects.toThrow(/OVER_GLOBAL_BUDGET/);
    expect(r.server.paid()).toHaveLength(2);
  });
});
