/**
 * The chain decides what a signature was, not the server (audit P0.1, second half).
 *
 * Hypotheses
 *  1. A signature without a receipt, or with a lying one, keeps counting for 24 h; only the chain can change that.
 *  2. Chain says USED  -> the record becomes settled at the full signed amount (the server's silence or lie does not matter).
 *  3. Chain says UNUSED -> the budget is given back, but ONLY after validBefore + grace: before that the signature can still be
 *     submitted, so "unused" is true now and false a second later.
 *  4. Chain unreachable, throws, answers garbage, or has no client for the network -> "unknown": nothing is released. An
 *     attacker who can make the RPC fail must not be able to free budget.
 *  5. A receipt that arrives while the chain call is in flight wins the race: reconcile never overwrites a decided record.
 *  6. Facts the check needs (nonce, payer, validBefore) are stored with the signature, in both stores.
 *  7. Reconcile is idempotent and never moves a record twice (settled once, counted once in the lifetime totals).
 */
import { describe, expect, it } from "vitest";
import { MemoryStore, SpendGuard, usdc, viemChainVerifier } from "../src/index.js";
import type { AuthorizationQuery, AuthorizationStatus, ChainVerifier, ReadContractClient, SpendRecord } from "../src/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

type Hook = (ctx: never) => Promise<unknown>;
const URL_ = "https://api.example.com/x";
const N1 = "0x" + "11".repeat(32);
const PAYER = "0x" + "ab".repeat(20);
const T0 = Date.UTC(2026, 5, 1, 12);
const reqs = {
  scheme: "exact",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("1"),
  payTo: PAY_TO,
  maxTimeoutSeconds: 60,
  extra: {},
};

function setup(verifier: ChainVerifier | undefined, grace?: number) {
  let now = T0;
  const store = new MemoryStore();
  const guard = new SpendGuard({
    policy: policy(
      { duplicateWindowSeconds: 0, requireResourceHostMatch: false, maxPaymentsPerMinute: 1000 },
      { dailyBudget: usdc("2"), totalBudget: usdc("100") },
    ),
    allowAnyHost: true,
    allowAnyPayee: true,
    store,
    now: () => now,
    ...(verifier ? { chainVerifier: verifier } : {}),
    ...(grace !== undefined ? { reconcileGraceSeconds: grace } : {}),
  });
  const h: Record<string, Hook> = {};
  const client: Record<string, unknown> = { registerPolicy: () => client };
  for (const [n, k] of [
    ["onBeforePaymentCreation", "before"],
    ["onAfterPaymentCreation", "after"],
    ["onPaymentCreationFailure", "failure"],
    ["onPaymentResponse", "response"],
  ] as const)
    client[n] = (fn: Hook) => ((h[k] = fn), client);
  guard.attach(client as never);
  const validBefore = (offsetSec: number) => String(Math.floor(T0 / 1000) + offsetSec);
  const payload = (nonce: string, vb = validBefore(60)) => ({
    x402Version: 2,
    accepted: reqs,
    payload: { authorization: { nonce, from: PAYER.toUpperCase().replace("0X", "0x"), validBefore: vb } },
    resource: { url: URL_ },
  });
  const spend = async (nonce = N1, vb?: string) => {
    const r = await h.before!({ paymentRequired: { resource: { url: URL_ }, accepts: [] }, selectedRequirements: reqs } as never);
    expect(r).toBeUndefined();
    await h.after!({
      paymentRequired: { resource: { url: URL_ } },
      selectedRequirements: reqs,
      paymentPayload: payload(nonce, vb),
    } as never);
  };
  const tryPay = () =>
    h.before!({ paymentRequired: { resource: { url: URL_ }, accepts: [] }, selectedRequirements: reqs } as never) as Promise<
      { abort?: boolean } | undefined
    >;
  const respond = (settle: unknown, nonce = N1) =>
    h.response!({ paymentPayload: payload(nonce), requirements: reqs, settleResponse: settle } as never);
  const rows = (): SpendRecord[] => store.atomically((tx) => tx.since(0));
  const advance = (sec: number) => void (now += sec * 1000);
  return { guard, spend, tryPay, respond, rows, advance, store };
}
const answers = (s: AuthorizationStatus): ChainVerifier => ({ authorizationState: async () => s });

describe("reconcile", () => {
  it("stores nonce, payer (lower case) and validBefore with the signature", async () => {
    const s = setup(undefined);
    await s.spend();
    expect(s.rows()[0]).toMatchObject({ state: "signed", nonce: N1, payer: PAYER, validUntil: (T0 / 1000 + 60) * 1000 });
  });

  it("without a verifier nothing is ever released, however much time passes", async () => {
    const s = setup(undefined);
    await s.spend();
    s.advance(3600);
    expect(await s.guard.reconcile()).toEqual({ settled: 0, released: 0, unknown: 0 });
    expect(s.rows()[0]!.state).toBe("signed");
  });

  it("USED on chain -> settled at the full amount, even if the server said 'failed'", async () => {
    const s = setup(answers("used"));
    await s.spend();
    await s.respond({ success: false, transaction: "", errorReason: "lie" });
    expect(s.rows()[0]!.state).toBe("disputed");
    expect(await s.guard.reconcile()).toEqual({ settled: 1, released: 0, unknown: 0 });
    expect(s.rows()[0]).toMatchObject({ state: "settled", amount: usdc("1") });
    expect(s.store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(BigInt(usdc("1")));
    expect(await s.guard.reconcile()).toEqual({ settled: 0, released: 0, unknown: 0 }); // idempotent
    expect(s.store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(BigInt(usdc("1")));
  });

  it("UNUSED is not believed while the signature can still be submitted, nor inside the grace period", async () => {
    const s = setup(answers("unused"), 300);
    await s.spend(); // valid 60 s
    s.advance(30);
    expect((await s.guard.reconcile()).unknown).toBe(1);
    s.advance(60 + 300); // exactly validBefore + grace: still not believed (strictly after)
    s.advance(-30); // we already advanced 30
    expect((await s.guard.reconcile()).unknown).toBe(1);
    expect(s.rows()[0]!.state).toBe("signed");
    s.advance(1);
    expect(await s.guard.reconcile()).toEqual({ settled: 0, released: 1, unknown: 0 });
    expect(s.rows()[0]!.state).toBe("failed");
  });

  it("released budget can be spent again; unreleased cannot (budget 2, price 1)", async () => {
    const s = setup(answers("unused"), 0);
    await s.spend(N1);
    await s.spend("0x" + "22".repeat(32));
    expect((await s.tryPay())?.abort).toBe(true); // 2 of 2 used
    s.advance(61);
    await s.guard.reconcile();
    expect(await s.tryPay()).toBeUndefined();
  });

  it.each([
    ["unknown", answers("unknown")],
    ["a throwing verifier", { authorizationState: async () => Promise.reject(new Error("rpc down")) }],
    [
      "a verifier that throws synchronously",
      {
        authorizationState: () => {
          throw new Error("boom");
        },
      } as unknown as ChainVerifier,
    ],
  ])("%s never releases", async (_n, v) => {
    const s = setup(v, 0);
    await s.spend();
    s.advance(86_000);
    expect(await s.guard.reconcile()).toEqual({ settled: 0, released: 0, unknown: 1 });
    expect(s.rows()[0]!.state).toBe("signed");
  });

  it("a receipt that arrives during the chain call wins; reconcile does not overwrite it", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const v: ChainVerifier = { authorizationState: async () => (await gate, "unused" as const) };
    const s = setup(v, 0);
    await s.spend();
    s.advance(120);
    const pending = s.guard.reconcile();
    await Promise.resolve();
    await s.respond({ success: true, transaction: "0xtx" }); // settles while the chain call is open
    release();
    expect(await pending).toEqual({ settled: 0, released: 0, unknown: 0 });
    expect(s.rows()[0]!.state).toBe("settled"); // not turned into "failed": the payment really happened
  });

  it("records without nonce or payer (a scheme that has none) are left alone", async () => {
    const s = setup(answers("unused"), 0);
    await s.tryPay();
    expect(await s.guard.reconcile()).toEqual({ settled: 0, released: 0, unknown: 0 });
  });

  it("never moves a record twice: a late receipt after release finds nothing to settle", async () => {
    const s = setup(answers("unused"), 0);
    await s.spend();
    s.advance(120);
    await s.guard.reconcile();
    await s.respond({ success: true, transaction: "0xlate" });
    expect(s.rows()).toHaveLength(1);
    expect(s.rows()[0]!.state).toBe("failed");
  });
});

describe("signatures nobody resolved", () => {
  it("a late receipt (after the validity, before 24 h) still finds its record when the nonce is known", async () => {
    const s = setup(undefined);
    await s.spend();
    s.advance(3600);
    await s.respond({ success: true, transaction: "0xlate" });
    expect(s.rows()[0]).toMatchObject({ state: "settled", txHash: "0xlate" });
  });

  it("after 24 h an unresolved signature is presumed spent: it leaves the daily window but not the lifetime books", async () => {
    const s = setup(undefined);
    await s.spend();
    expect(s.store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(0n);
    s.advance(24 * 3600 + 1);
    await s.tryPay(); // any decision runs the sweep
    expect(s.rows()[0]!.state).toBe("settled");
    expect(s.store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(BigInt(usdc("1")));
    expect(s.store.atomically((tx) => tx.isKnownPayee(PAY_TO))).toBe(true);
  });

  it("a signature younger than 24 h is not presumed anything", async () => {
    const s = setup(undefined);
    await s.spend();
    s.advance(24 * 3600 - 5);
    await s.tryPay();
    expect(s.rows()[0]!.state).toBe("signed");
  });

  it("only signed and disputed records are presumed; failed ones stay failed", async () => {
    const s = setup(answers("unused"), 0);
    await s.spend();
    s.advance(120);
    await s.guard.reconcile(); // -> failed
    s.advance(25 * 3600);
    await s.tryPay();
    expect(s.rows().find((r) => r.nonce === N1)!.state).toBe("failed");
    expect(s.store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(0n);
  });
});

describe("viemChainVerifier", () => {
  const q = (over: Partial<AuthorizationQuery> = {}): AuthorizationQuery => ({
    network: BASE_SEPOLIA,
    asset: USDC_BASE_SEPOLIA,
    payer: PAYER,
    nonce: N1,
    ...over,
  });
  const client = (fn: ReadContractClient["readContract"]): ReadContractClient => ({ readContract: fn });

  it("asks the token contract authorizationState(payer, nonce) and maps true/false", async () => {
    const seen: unknown[] = [];
    const v = viemChainVerifier(() => client(async (a) => (seen.push(a), true)));
    expect(await v.authorizationState(q())).toBe("used");
    expect(seen[0]).toMatchObject({ address: USDC_BASE_SEPOLIA, functionName: "authorizationState", args: [PAYER, N1] });
    expect(await viemChainVerifier(() => client(async () => false)).authorizationState(q())).toBe("unused");
  });

  it.each([
    ["no client for the network", () => undefined, q()],
    ["a non-boolean answer", () => client(async () => 1n), q()],
    ["a thrown error", () => client(async () => Promise.reject(new Error("x"))), q()],
    ["a short nonce", () => client(async () => false), q({ nonce: "0x12" })],
    ["a bad payer", () => client(async () => false), q({ payer: "0xnope" })],
    ["a bad asset", () => client(async () => false), q({ asset: "usdc" })],
  ])("%s is unknown, never unused", async (_n, f, query) => {
    expect(await viemChainVerifier(f as never).authorizationState(query)).toBe("unknown");
  });

  it("does not call the client at all for malformed input", async () => {
    let calls = 0;
    const v = viemChainVerifier(() => client(async () => (calls++, false)));
    await v.authorizationState(q({ nonce: "0x12" }));
    expect(calls).toBe(0);
  });
});
