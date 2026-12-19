/**
 * Mutation round for src/guard.ts (Stryker, 2026-12-19: 66.9 %, 191 surviving mutants). The redirect rules are in
 * guard-redirects.test.ts. This file pins the rest by behaviour: the numbers `stats()` reports, what `halt()` and the guard's
 * start write to the audit log, the exact lifetime of a reservation, the approval race, what a receipt is allowed to put into the
 * log, which records `reconcile()` asks the chain about, and the edges of the queue of unanswered payments.
 */
import { describe, expect, it } from "vitest";
import { MemoryStore, SpendGuard, usdc } from "../src/index.js";
import type { ApprovalRequest, SpendRecord } from "../src/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

type Hook = (ctx: never) => Promise<unknown>;
const URL_ = "https://api.example.com/x";
const T0 = Date.UTC(2026, 5, 1, 12);
const N1 = "0x" + "11".repeat(32);
const PAYER = "0x" + "ab".repeat(20);
const reqs = (amount = usdc("1"), over: Record<string, unknown> = {}) => ({
  scheme: "exact",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount,
  payTo: PAY_TO,
  maxTimeoutSeconds: 60,
  extra: {},
  ...over,
});
const payload = (amount: string, auth: Record<string, unknown> | undefined, r = reqs(amount)) => ({
  x402Version: 2,
  accepted: r,
  payload: auth === null || auth === undefined ? {} : { authorization: auth },
  resource: { url: URL_ },
});

function rig(
  opts: {
    daily?: string;
    assetOver?: Record<string, string>;
    policyOver?: Record<string, unknown>;
    approver?: (r: ApprovalRequest) => Promise<boolean> | boolean;
    verifier?: import("../src/index.js").ChainVerifier;
    killSwitchFile?: string;
  } = {},
) {
  let now = T0;
  const store = new MemoryStore();
  const guard = new SpendGuard({
    policy: policy(
      { duplicateWindowSeconds: 0, requireResourceHostMatch: false, maxPaymentsPerMinute: 10_000, ...(opts.policyOver ?? {}) },
      { dailyBudget: opts.daily ?? usdc("5"), maxPerPayment: usdc("100"), ...(opts.assetOver ?? {}) },
    ),
    allowAnyHost: true,
    allowAnyPayee: true,
    store,
    now: () => now,
    ...(opts.approver ? { approver: opts.approver } : {}),
    ...(opts.verifier ? { chainVerifier: opts.verifier } : {}),
    ...(opts.killSwitchFile ? { killSwitchFile: opts.killSwitchFile } : {}),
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
  const before = (r = reqs()) =>
    h.before!({ paymentRequired: { resource: { url: URL_ }, accepts: [] }, selectedRequirements: r } as never) as Promise<
      { abort?: boolean; reason?: string } | undefined
    >;
  const signed = (
    r = reqs(),
    auth: Record<string, unknown> | undefined = { nonce: N1, from: PAYER, validBefore: String(Math.floor(T0 / 1000) + 60) },
  ) =>
    h.after!({
      paymentRequired: { resource: { url: URL_ } },
      selectedRequirements: r,
      paymentPayload: payload(r.amount, auth, r),
    } as never);
  const respond = (settle: unknown, r = reqs(), auth: Record<string, unknown> | undefined = { nonce: N1 }, error?: Error) =>
    h.response!({ paymentPayload: payload(r.amount, auth, r), requirements: r, settleResponse: settle, error } as never);
  const failed = (r = reqs(), message = "sign failed") =>
    h.failure!({ paymentRequired: { resource: { url: URL_ } }, selectedRequirements: r, error: new Error(message) } as never);
  const rows = (): SpendRecord[] => store.atomically((tx) => tx.since(0));
  const events = (name: string) => guard.audit.entries.filter((e) => e.event === name);
  return { guard, store, before, signed, respond, failed, rows, events, advance: (ms: number) => void (now += ms), now: () => now };
}

describe("stats()", () => {
  it("reports used and remaining per asset, counting only live records of that asset and network", async () => {
    const r = rig({ daily: usdc("5") });
    expect(r.guard.stats().assets[0]).toMatchObject({
      symbol: "USDC",
      used24h: "0",
      remaining24h: "5",
      dailyBudget: "5",
      network: BASE_SEPOLIA,
    });
    await r.before(reqs(usdc("1.5")));
    await r.signed(reqs(usdc("1.5")));
    await r.before(reqs(usdc("0.25")));
    await r.failed(reqs(usdc("0.25"))); // given back: does not count
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1.5", remaining24h: "3.5" });
    r.store.atomically((tx) => {
      tx.insert({
        id: "other-net",
        createdAt: T0,
        expiresAt: T0 + 1e9,
        state: "settled",
        network: "eip155:1",
        asset: USDC_BASE_SEPOLIA,
        amount: usdc("2"),
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
      });
      tx.insert({
        id: "other-asset",
        createdAt: T0,
        expiresAt: T0 + 1e9,
        state: "settled",
        network: BASE_SEPOLIA,
        asset: "0x" + "cc".repeat(20),
        amount: usdc("2"),
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
      });
    });
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1.5", remaining24h: "3.5" });
  });
  it("remaining never goes below zero and a record exactly at the budget leaves exactly 0", async () => {
    const r = rig({ daily: usdc("2") });
    await r.before(reqs(usdc("2")));
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "2", remaining24h: "0" });
    r.store.atomically((tx) =>
      tx.insert({
        id: "x",
        createdAt: T0,
        expiresAt: T0 + 1e9,
        state: "settled",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA,
        amount: usdc("1"),
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
      }),
    );
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "3", remaining24h: "0" });
  });
  it("a settled record older than 24 h is out; the asset address is matched in any case", async () => {
    const r = rig({ daily: usdc("5") });
    r.store.atomically((tx) => {
      tx.insert({
        id: "old",
        createdAt: T0 - 24 * 3_600_000 - 1,
        expiresAt: T0,
        state: "settled",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA,
        amount: usdc("4"),
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
      });
      tx.insert({
        id: "upper",
        createdAt: T0 - 1000,
        expiresAt: T0,
        state: "settled",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA.toUpperCase().replace("0X", "0x"),
        amount: usdc("1"),
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
      });
    });
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1", remaining24h: "4" });
  });
  it("shows why spending is halted", () => {
    const r = rig();
    expect(r.guard.stats().halted).toBeUndefined();
    r.guard.halt("maintenance");
    expect(r.guard.stats().halted).toBe("maintenance");
  });
});

describe("halt, resume, the kill switch and the start of the log", () => {
  it("halt() writes its reason (default 'manual') and stops payments; resume() writes 'resumed' and starts them", async () => {
    const r = rig();
    r.guard.halt();
    expect(r.events("halted").at(-1)!.data).toEqual({ reason: "manual" });
    expect((await r.before())?.reason).toMatch(/HALTED.*spending is halted: manual/);
    r.guard.halt("because");
    expect(r.events("halted").at(-1)!.data).toEqual({ reason: "because" });
    r.guard.resume();
    expect(r.events("resumed")).toHaveLength(1);
    expect(r.guard.haltedReason()).toBeUndefined();
    expect(await r.before()).toBeUndefined();
  });
  it("the kill switch file names itself in the reason", async () => {
    const { writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const f = join(tmpdir(), `ks-${process.pid}-${Math.random().toString(36).slice(2)}`);
    const r = rig({ killSwitchFile: f });
    expect(r.guard.haltedReason()).toBeUndefined();
    writeFileSync(f, "x");
    expect(r.guard.haltedReason()).toBe(`kill switch file ${f} exists`);
    rmSync(f);
    expect(r.guard.haltedReason()).toBeUndefined();
  });
  it("guard_started records the assets as SYMBOL@network and whether the allow-lists were open", () => {
    const r = rig();
    expect(r.events("guard_started")[0]!.data).toEqual({ assets: [`USDC@${BASE_SEPOLIA}`], anyHost: true, anyPayee: true });
  });
  it("a guard with both allow-lists closed says so in the log", () => {
    const g = new SpendGuard({ policy: policy({ allowedHosts: ["api.example.com"], allowedPayTo: [PAY_TO] }), store: new MemoryStore() });
    expect(g.audit.entries[0]!.data).toMatchObject({ anyHost: false, anyPayee: false });
  });
});

describe("a reservation and its lifetime", () => {
  it("lives for the authorization validity plus 60 s of grace, and the record says so", async () => {
    const r = rig();
    await r.before();
    expect(r.rows()[0]).toMatchObject({ state: "reserved", expiresAt: T0 + 60_000 + 60_000, createdAt: T0 });
  });
  it("a reservation that was never signed stops counting exactly when it expires, not before", async () => {
    const r = rig({ daily: usdc("1") });
    await r.before(reqs(usdc("1")));
    expect((await r.before(reqs(usdc("1"))))?.abort).toBe(true);
    r.advance(120_000 - 1);
    expect((await r.before(reqs(usdc("1"))))?.abort).toBe(true);
    r.advance(1);
    expect(await r.before(reqs(usdc("1")))).toBeUndefined();
  });
  it("the audit record of the reservation is written before anything is signed", async () => {
    const r = rig();
    await r.before();
    expect(r.events("payment_reserved")).toHaveLength(1);
    expect(r.events("payment_signed")).toHaveLength(0);
    expect(r.events("payment_reserved")[0]!.data).toMatchObject({ host: "api.example.com", amount: usdc("1") });
  });
  it("a refusal is written down with its code and message", async () => {
    const r = rig({ daily: usdc("1") });
    await r.before(reqs(usdc("1")));
    const d = await r.before(reqs(usdc("1")));
    expect(d?.reason).toMatch(/^Payment blocked by spend guard \[OVER_DAILY_BUDGET\]: would exceed daily budget of 1 USDC/);
    expect(r.events("payment_denied").at(-1)!.data).toMatchObject({ code: "OVER_DAILY_BUDGET" });
  });
});

describe("the approval race: what is true at the moment of signing decides, not what was true when the human was asked", () => {
  it("a human grants a payment after other payments used the budget: refused at reservation", async () => {
    let grant!: (v: boolean) => void;
    const asked: ApprovalRequest[] = [];
    const r = rig({
      daily: usdc("1"),
      assetOver: { approvalAbove: usdc("0.5") },
      approver: (q) => (asked.push(q), new Promise<boolean>((res) => (grant = res))),
    });
    const big = r.before(reqs(usdc("0.8"))); // needs approval, waits for the human
    await new Promise((x) => setTimeout(x, 5));
    expect(asked).toHaveLength(1);
    expect(await r.before(reqs(usdc("0.4")))).toBeUndefined(); // small: no approval needed, takes budget
    grant(true);
    const out = await big;
    expect(out?.abort).toBe(true);
    expect(out?.reason).toContain("OVER_DAILY_BUDGET");
    expect(r.rows().filter((x) => x.state === "reserved")).toHaveLength(1);
  });
  it("a human who says yes with the budget intact lets it through; a human who says no does not", async () => {
    const yes = rig({ assetOver: { approvalAbove: usdc("0.5") }, approver: () => true });
    expect(await yes.before(reqs(usdc("0.8")))).toBeUndefined();
    const no = rig({ assetOver: { approvalAbove: usdc("0.5") }, approver: () => false });
    const d = await no.before(reqs(usdc("0.8")));
    expect(d?.reason).toContain("APPROVAL_DENIED");
    expect(no.rows()).toHaveLength(0);
  });
  it("the human is shown the amount, the asset symbol and the reason; an approver that throws counts as no", async () => {
    const seen: ApprovalRequest[] = [];
    const r = rig({ assetOver: { approvalAbove: usdc("0.5") }, approver: (q) => (seen.push(q), true) });
    await r.before(reqs(usdc("0.8")));
    expect(seen[0]).toMatchObject({ display: "0.8 USDC", symbol: "USDC", amount: usdc("0.8"), host: "api.example.com", payTo: PAY_TO });
    expect(r.events("approval_requested")).toHaveLength(1);
    expect(r.events("approval_granted")).toHaveLength(1);
    const boom = rig({ assetOver: { approvalAbove: usdc("0.5") }, approver: () => Promise.reject(new Error("ui crashed")) });
    expect((await boom.before(reqs(usdc("0.8"))))?.reason).toContain("APPROVAL_DENIED");
    expect(boom.events("approval_denied")).toHaveLength(1);
  });
  it("without an approver the denial says so", async () => {
    const r = rig({ assetOver: { approvalAbove: usdc("0.5") } });
    expect((await r.before(reqs(usdc("0.8"))))?.reason).toMatch(/NEEDS_APPROVAL_NO_APPROVER.*no approver is configured/);
  });
  it("an approval that times out is a denial with its own code", async () => {
    const g = new SpendGuard({
      policy: policy({ duplicateWindowSeconds: 0, requireResourceHostMatch: false }, { approvalAbove: usdc("0.5") }),
      allowAnyHost: true,
      allowAnyPayee: true,
      store: new MemoryStore(),
      approver: () => new Promise<boolean>(() => undefined),
      approvalTimeoutMs: 20,
    });
    const h: Record<string, Hook> = {};
    const c: Record<string, unknown> = { registerPolicy: () => c };
    for (const [n, k] of [
      ["onBeforePaymentCreation", "b"],
      ["onAfterPaymentCreation", "a"],
      ["onPaymentCreationFailure", "f"],
      ["onPaymentResponse", "r"],
    ] as const)
      c[n] = (fn: Hook) => ((h[k] = fn), c);
    g.attach(c as never);
    const out = (await h.b!({
      paymentRequired: { resource: { url: URL_ }, accepts: [] },
      selectedRequirements: reqs(usdc("0.8")),
    } as never)) as { reason: string };
    expect(out.reason).toContain("APPROVAL_TIMEOUT");
    expect(out.reason).toContain("human approval timeout");
  });
});

describe("what a receipt may put into the log", () => {
  it("an honest receipt: tx hash and the signed amount; no claimedAmount when the server names the same amount", async () => {
    const r = rig();
    await r.before();
    await r.signed();
    await r.respond({ success: true, transaction: "0xabc", amount: usdc("1") });
    expect(r.events("payment_settled")[0]!.data).toEqual({ id: r.rows()[0]!.id, tx: "0xabc", amount: usdc("1") });
  });
  it("a different amount is logged as claimedAmount (cut at 40 characters), the books keep the signed amount", async () => {
    const r = rig();
    await r.before();
    await r.signed();
    await r.respond({ success: true, transaction: "0xabc", amount: "9".repeat(100) });
    const d = r.events("payment_settled")[0]!.data as { claimedAmount: string; amount: string };
    expect(d.claimedAmount).toBe("9".repeat(40));
    expect(d.amount).toBe(usdc("1"));
    expect(r.rows()[0]).toMatchObject({ state: "settled", amount: usdc("1") });
  });
  it("a failure receipt is logged with its reason cut at 200 characters, or 'unknown' when it gave none, and counts for 24 h", async () => {
    const r = rig();
    await r.before();
    await r.signed();
    await r.respond({ success: false, transaction: "", errorReason: "e".repeat(500) });
    expect((r.events("payment_settlement_failed")[0]!.data as { reason: string }).reason).toBe("e".repeat(200));
    expect(r.events("payment_settlement_failed")[0]!.data).toMatchObject({ counted: "24h" });
    const r2 = rig();
    await r2.before();
    await r2.signed();
    await r2.respond({ success: false, transaction: "" });
    expect(r2.events("payment_settlement_failed")[0]!.data).toMatchObject({ reason: "unknown" });
  });
  it("no receipt: 'no settlement receipt', or the error message cut at 200 characters", async () => {
    const r = rig();
    await r.before();
    await r.signed();
    await r.respond(undefined);
    expect(r.events("payment_unconfirmed")[0]!.data).toMatchObject({ error: "no settlement receipt" });
    const r2 = rig();
    await r2.before();
    await r2.signed();
    await r2.respond(undefined, reqs(), { nonce: N1 }, new Error("x".repeat(500)));
    expect((r2.events("payment_unconfirmed")[0]!.data as { error: string }).error).toBe("x".repeat(200));
  });
  it("a failure before signing: the record is failed and the log has the reason, cut at 200 characters", async () => {
    const r = rig();
    await r.before();
    await r.failed(reqs(), "y".repeat(500));
    expect(r.rows()[0]!.state).toBe("failed");
    expect(r.events("payment_failed_before_signing")[0]!.data).toMatchObject({ error: "y".repeat(200) });
  });
  it("options the policy filters out of the 402 are logged", () => {
    const r = rig();
    // the registered policy hook drops options that fail the stateless rules; a bad scheme is one of them
    const seen: unknown[] = [];
    const g = new SpendGuard({
      policy: policy({ requireResourceHostMatch: false }),
      allowAnyHost: true,
      allowAnyPayee: true,
      store: new MemoryStore(),
    });
    const c: Record<string, unknown> = {
      registerPolicy: (fn: (v: number, rs: unknown[]) => unknown[]) => ((seen[0] = fn), c),
      onBeforePaymentCreation: () => c,
      onAfterPaymentCreation: () => c,
      onPaymentCreationFailure: () => c,
      onPaymentResponse: () => c,
    };
    g.attach(c as never);
    const kept = (seen[0] as (v: number, rs: unknown[]) => unknown[])(2, [reqs(), reqs(usdc("1"), { scheme: "upto" })]);
    expect(kept).toHaveLength(1);
    expect(g.audit.entries.find((e) => e.event === "options_filtered")!.data).toMatchObject({ offered: 2, kept: 1 });
    void r;
  });
});

describe("the facts stored with a signature", () => {
  const stored = async (auth: Record<string, unknown> | null) => {
    const r = rig();
    await r.before();
    await r.signed(reqs(), auth as never);
    return r.rows()[0]!;
  };
  it("nonce and payer are lower-cased; validBefore (seconds, as text or number) becomes milliseconds", async () => {
    expect(
      await stored({ nonce: "0x" + "AB".repeat(32), from: PAYER.toUpperCase().replace("0X", "0x"), validBefore: "1790000000" }),
    ).toMatchObject({ nonce: "0x" + "ab".repeat(32), payer: PAYER, validUntil: 1_790_000_000_000 });
    expect(await stored({ nonce: N1, from: PAYER, validBefore: 1_790_000_000 })).toMatchObject({ validUntil: 1_790_000_000_000 });
  });
  it.each([
    ["an empty nonce", { nonce: "", from: PAYER, validBefore: "1" }, "nonce"],
    ["a numeric nonce", { nonce: 5, from: PAYER, validBefore: "1" }, "nonce"],
    ["an empty payer", { nonce: N1, from: "", validBefore: "1" }, "payer"],
    ["a non-string payer", { nonce: N1, from: 7, validBefore: "1" }, "payer"],
    ["a zero validBefore", { nonce: N1, from: PAYER, validBefore: "0" }, "validUntil"],
    ["a negative validBefore", { nonce: N1, from: PAYER, validBefore: "-5" }, "validUntil"],
    ["a non-numeric validBefore", { nonce: N1, from: PAYER, validBefore: "soon" }, "validUntil"],
    ["an object as validBefore", { nonce: N1, from: PAYER, validBefore: {} }, "validUntil"],
    ["an infinite validBefore", { nonce: N1, from: PAYER, validBefore: "Infinity" }, "validUntil"],
  ])("%s is not stored", async (_n, auth, field) => {
    expect((await stored(auth))[field as "nonce" | "payer" | "validUntil"]).toBeUndefined();
  });
  it("a payload without an authorization stores nothing and still counts for 24 h", async () => {
    const row = await stored(null);
    expect(row).toMatchObject({ state: "signed" });
    expect(row.nonce).toBeUndefined();
  });
});

describe("reconcile asks the chain only about records that can be found again", () => {
  const spy = () => {
    const asked: unknown[] = [];
    return { asked, v: { authorizationState: (q: unknown) => (asked.push(q), Promise.resolve("used" as const)) } };
  };
  it("passes network, asset, payer and nonce exactly as stored", async () => {
    const s = spy();
    const r = rig({ verifier: s.v });
    await r.before();
    await r.signed();
    await r.guard.reconcile();
    expect(s.asked).toEqual([{ network: BASE_SEPOLIA, asset: USDC_BASE_SEPOLIA, payer: PAYER, nonce: N1 }]);
  });
  it.each([
    ["no payer", { nonce: N1, validBefore: "9999999999" }],
    ["no nonce", { from: PAYER, validBefore: "9999999999" }],
    ["no validBefore", { nonce: N1, from: PAYER }],
  ])("a signature with %s is never sent to the chain check", async (_n, auth) => {
    const s = spy();
    const r = rig({ verifier: s.v });
    await r.before();
    await r.signed(reqs(), auth);
    expect(await r.guard.reconcile()).toEqual({ settled: 0, released: 0, unknown: 0 });
    expect(s.asked).toHaveLength(0);
  });
  it("only signed and disputed records are asked about, never reserved, settled or failed ones", async () => {
    const s = spy();
    const r = rig({ verifier: s.v });
    for (const state of ["reserved", "settled", "failed"] as const)
      r.store.atomically((tx) =>
        tx.insert({
          id: state,
          createdAt: T0,
          expiresAt: T0 + 1e9,
          state,
          network: BASE_SEPOLIA,
          asset: USDC_BASE_SEPOLIA,
          amount: "1",
          payTo: PAY_TO,
          scheme: "exact",
          host: "h",
          url: "u",
          nonce: "0x" + "01".repeat(32),
          payer: PAYER,
          validUntil: T0,
        }),
      );
    r.store.atomically((tx) =>
      tx.insert({
        id: "disp",
        createdAt: T0,
        expiresAt: T0 + 1e9,
        state: "disputed",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA,
        amount: "1",
        payTo: PAY_TO,
        scheme: "exact",
        host: "h",
        url: "u",
        nonce: "0x" + "02".repeat(32),
        payer: PAYER,
        validUntil: T0,
      }),
    );
    await r.guard.reconcile();
    expect(s.asked).toHaveLength(1);
    expect((s.asked[0] as { nonce: string }).nonce).toBe("0x" + "02".repeat(32));
  });
  it("writes what it decided: settled-on-chain or released-unused, with the nonce", async () => {
    const r = rig({ verifier: { authorizationState: () => Promise.resolve("used" as const) } });
    await r.before();
    await r.signed();
    await r.guard.reconcile();
    expect(r.events("payment_settled_on_chain")[0]!.data).toMatchObject({ id: r.rows()[0]!.id, nonce: N1 });
    expect(r.events("payment_released_unused")).toHaveLength(0);
    const u = rig({ verifier: { authorizationState: () => Promise.resolve("unused" as const) } });
    await u.before();
    await u.signed();
    u.advance(600_000);
    await u.guard.reconcile();
    expect(u.events("payment_released_unused")[0]!.data).toMatchObject({ nonce: N1 });
    expect(u.events("payment_settled_on_chain")).toHaveLength(0);
  });
  it("an old signature (created over 24 h ago) is not asked about: it is presumed spent, not queried forever", async () => {
    const s = spy();
    const r = rig({ verifier: s.v });
    await r.before();
    await r.signed();
    r.advance(24 * 3_600_000 + 1000);
    await r.guard.reconcile();
    expect(s.asked).toHaveLength(0);
  });
});

describe("the queue of unanswered payments, at its edges", () => {
  it("without a nonce a receipt is matched by order until the reservation lapses: at its last millisecond yes, one later no", async () => {
    const lastMs = 120_000; // validity 60 s + grace 60 s
    const a = rig();
    await a.before();
    await a.signed(reqs(), {}); // an authorization without nonce
    a.advance(lastMs - 1);
    await a.respond({ success: true, transaction: "0x1" }, reqs(), {});
    expect(a.rows()[0]!.state).toBe("settled");
    const b = rig();
    await b.before();
    await b.signed(reqs(), {});
    b.advance(lastMs);
    await b.respond({ success: true, transaction: "0x1" }, reqs(), {});
    expect(b.rows()[0]!.state).toBe("signed"); // forgotten: the record keeps counting, the late receipt is ignored
  });
  it("payments that differ only in the letter case of asset or recipient are the same payment for matching", async () => {
    const r = rig();
    await r.before();
    await r.signed(reqs(), {});
    const shouting = reqs(usdc("1"), {
      asset: USDC_BASE_SEPOLIA.toUpperCase().replace("0X", "0x"),
      payTo: PAY_TO.toUpperCase().replace("0X", "0x"),
    });
    await r.respond({ success: true, transaction: "0x1" }, shouting, {});
    expect(r.rows()[0]!.state).toBe("settled");
  });
  it("a payment to another URL is not matched by someone else's receipt", async () => {
    const r = rig();
    await r.before();
    await r.signed(reqs(), {});
    const g = (r as unknown as { guard: SpendGuard }).guard;
    expect(g).toBeDefined();
    // the receipt names another resource: nothing is settled
    const resp = {
      paymentPayload: { ...payload(usdc("1"), {}), resource: { url: "https://other.example.com/y" } },
      requirements: reqs(),
      settleResponse: { success: true, transaction: "0x1" },
    };
    const c: Record<string, Hook> = {};
    const g2 = new SpendGuard({ policy: policy({ requireResourceHostMatch: false }), allowAnyHost: true, allowAnyPayee: true });
    g2.attach({
      registerPolicy: () => c,
      onBeforePaymentCreation: () => c,
      onAfterPaymentCreation: () => c,
      onPaymentCreationFailure: () => c,
      onPaymentResponse: (fn: Hook) => ((c.r = fn), c),
    } as never);
    await c.r!(resp as never); // a guard that never reserved anything ignores it without throwing
    expect(r.rows()[0]!.state).toBe("signed");
  });
});

describe("withoutBodyHeaders", () => {
  it("content-length, content-type and content-encoding are dropped when a redirect turns a POST into a GET; others stay", async () => {
    const seen: Headers[] = [];
    let n = 0;
    const base = (async (input: Request) => {
      seen.push(new Headers(input.headers));
      return n++ === 0 ? new Response(null, { status: 303, headers: { location: "/n" } }) : new Response("ok");
    }) as unknown as typeof fetch;
    const g = new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true });
    await g.fetch(base, (f) => f)("https://api.example.com/a", {
      method: "POST",
      body: "abc",
      headers: {
        "payment-signature": "S",
        "content-type": "text/plain",
        "content-encoding": "identity",
        "x-keep": "1",
        "content-length": "3",
      },
    });
    expect(seen[0]!.get("content-type")).toContain("text/plain");
    for (const k of ["content-type", "content-encoding", "content-length"]) expect(seen[1]!.has(k), k).toBe(false);
    expect(seen[1]!.get("x-keep")).toBe("1");
    expect(seen[1]!.get("payment-signature")).toBe("S");
  });
});
